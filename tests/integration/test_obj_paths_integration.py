"""
`obj_path` into JSON fields, sequences of paths, `allow_blank` in lists, and
`CompositePermDef.filter_queryset` as one WHERE, against a real database.

`visible()` compares the list (`filter_queryset`) with the per-object check
(`check_obj`), so the two cannot drift apart.
"""

import json
import uuid
from functools import reduce
from operator import and_, or_

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.db import connection, models
from django.db.models import Count
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import QueryDict
from django.test.utils import CaptureQueriesContext

from permissible.models import PermissibleMixin, assign_short_perms
from permissible.perm_def import p
from permissible.perm_def.composite import CompositePermDef

TARGET = "tests.PathTarget"


class PathTarget(PermissibleMixin, models.Model):
    """The object the permission is held on."""

    name = models.CharField(max_length=20)

    class Meta:
        app_label = "tests"


class PathTargetProxy(PathTarget):
    class Meta:
        proxy = True
        app_label = "tests"


class PathUuidTarget(PermissibleMixin, models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    target = models.ForeignKey(
        PathTarget, null=True, on_delete=models.DO_NOTHING, db_constraint=False
    )

    class Meta:
        app_label = "tests"


class PathUuidChild(PathUuidTarget):
    """Multi-table inheritance: its pk is a one-to-one link to a UUID pk."""

    class Meta:
        app_label = "tests"


class PathUuidGrandchild(PathUuidChild):
    """Two levels of multi-table inheritance down from a UUID pk."""

    class Meta:
        app_label = "tests"


class PathBigTarget(PermissibleMixin, models.Model):
    """A 64-bit pk set by hand: ids of 19 digits."""

    id = models.BigIntegerField(primary_key=True)

    class Meta:
        app_label = "tests"


class PathIntTarget(PermissibleMixin, models.Model):
    """A 32-bit pk: a JSON id too big for it names no object."""

    id = models.AutoField(primary_key=True)

    class Meta:
        app_label = "tests"


# The FKs to PathTarget have no constraint, so a deleted target leaves its id behind.
def _target_fk():
    return models.ForeignKey(
        PathTarget,
        null=True,
        on_delete=models.DO_NOTHING,
        db_constraint=False,
        related_name="+",
    )


class PathBatch(PermissibleMixin, models.Model):
    target = _target_fk()
    meta = models.JSONField(default=dict)

    class Meta:
        app_label = "tests"


class PathItem(PermissibleMixin, models.Model):
    name = models.CharField(max_length=20)
    meta = models.JSONField(default=dict)
    batch = models.ForeignKey(PathBatch, null=True, on_delete=models.CASCADE)
    target = _target_fk()
    uuid_target = models.ForeignKey(
        PathUuidTarget, null=True, on_delete=models.DO_NOTHING, db_constraint=False
    )
    proxy_target = models.ForeignKey(
        PathTargetProxy, null=True, on_delete=models.DO_NOTHING, db_constraint=False
    )

    class Meta:
        app_label = "tests"


class PathNote(models.Model):
    item = models.ForeignKey(PathItem, on_delete=models.CASCADE, related_name="notes")

    class Meta:
        app_label = "tests"


@pytest.fixture
def user(db):
    return get_user_model().objects.create_user(username="u")


@pytest.fixture
def targets(user):
    """`granted` (the user holds view on it), `other`, and the id of a deleted one."""
    granted, other, gone = (PathTarget.objects.create(name=n) for n in "abc")
    assign_short_perms(["view"], user, granted)
    gone_pk = gone.pk
    gone.delete()
    return granted.pk, other.pk, gone_pk


@pytest.fixture
def items(targets):
    granted, other, gone = targets
    # b_other first, so no batch's pk equals its target's
    b_other = PathBatch.objects.create(target_id=other, meta={"root": other})
    b_granted = PathBatch.objects.create(target_id=granted, meta={"root": granted})
    rows = {
        "exec": dict(meta={"execution": {"root": granted}}),
        "capture": dict(meta={"capture": {"root": granted}}),
        "batch": dict(batch=b_granted),
        "exec_other": dict(meta={"execution": {"root": other}}),
        # The first path with a value is the one checked, even if its object is gone
        "first_wins": dict(
            meta={"execution": {"root": other}, "capture": {"root": granted}}
        ),
        "first_gone": dict(
            meta={"execution": {"root": gone}, "capture": {"root": granted}}
        ),
        "batch_other": dict(batch=b_other),
        "blank": dict(),
        "exec_gone": dict(meta={"execution": {"root": gone}}),
        "not_dict": dict(meta={"execution": "x"}),
        "fk": dict(target_id=granted),
        "fk_other": dict(target_id=other),
        "fk_gone": dict(target_id=gone),
    }
    for name, fields in rows.items():
        PathItem.objects.create(name=name, **fields)


def visible(perm, user):
    """Names `perm` lets `user` see; the list and the per-object check agree."""
    listed = {i.name for i in perm.filter_queryset(PathItem.objects.all(), user)}
    checked = {i.name for i in PathItem.objects.all() if perm.check_obj(i, user)}
    assert listed == checked
    return listed


def names(queryset):
    return {i.name for i in queryset}


ALL = {
    "exec",
    "capture",
    "batch",
    "exec_other",
    "first_wins",
    "first_gone",
    "batch_other",
    "blank",
    "exec_gone",
    "not_dict",
    "fk",
    "fk_other",
    "fk_gone",
}
PATHS = ("meta.execution.root", "meta.capture.root", "batch.target")
BLANK_FOR_PATHS = {"blank", "exec_gone", "first_gone", "not_dict"} | {
    "fk",
    "fk_other",
    "fk_gone",
}

BY_FK = p(["view"], "target")
BY_BATCH = p(["view"], "batch.target")
BY_EXEC = p(["view"], "meta.execution.root", model_label=TARGET)
BY_BATCH_JSON = p(["view"], "batch.meta.root", model_label=TARGET)
BY_PATHS = p(["view"], PATHS, model_label=TARGET)
NOT_BLANK = p([], obj_filter=("name", "!=", "blank"))
NO_PERMS = p(None)
CONDITION_FAILS = p([], global_condition_checker=lambda u, c: False)
IS_A = ("name", "==", "a")  # obj_filter: the granted target


@pytest.mark.parametrize(
    "perm, seen",
    [
        # A string `obj_path` through foreign keys behaves as before
        (BY_FK, {"fk"}),
        (BY_BATCH, {"batch"}),
        # 1. `obj_path` runs into a JSON field (on the object, or after a foreign key)
        (BY_EXEC, {"exec"}),
        (BY_BATCH_JSON, {"batch"}),
        # A missing key, a non-dict on the way, and a deleted object are all blank
        (
            p(["view"], "meta.execution.root", model_label=TARGET, allow_blank=True),
            ALL - {"exec_other", "first_wins"},
        ),
        # 2. A sequence of paths: the first with a value
        (BY_PATHS, {"exec", "capture", "batch"}),
        (
            p(["view"], PATHS, model_label=TARGET, allow_blank=True),
            {"exec", "capture", "batch"} | BLANK_FOR_PATHS,
        ),
        (p(["view"], ["target", "batch.target"]), {"fk", "batch"}),
        # 3. `allow_blank` holds in lists; a dangling id is blank
        (p(["view"], "target", allow_blank=True), ALL - {"fk_other"}),
        (p(None, "target", allow_blank=True), ALL - {"fk", "fk_other"}),
        # The target exists but fails obj_filter: denied, not blank
        (p([], "target", obj_filter=IS_A, allow_blank=True), ALL - {"fk_other"}),
        # model_label may name a proxy of the model the path leads to
        (
            p([], "target", model_label="tests.PathTargetProxy", obj_filter=IS_A),
            {"fk"},
        ),
        # 4. Composites (each child aliases its own pk; `&` / `|` keep each child's)
        ((BY_FK | BY_BATCH) & NOT_BLANK, {"fk", "batch"}),
        (BY_EXEC | BY_BATCH_JSON, {"exec", "batch"}),
        (BY_EXEC & BY_BATCH_JSON, set()),
        (BY_EXEC & NOT_BLANK, {"exec"}),
        (BY_EXEC & BY_PATHS, {"exec"}),
    ],
)
def test_visible(items, user, perm, seen):
    assert visible(perm, user) == seen


@pytest.mark.parametrize(
    "perm, match",
    [
        (p(["view"], "meta.execution.root"), "model_label"),
        (p(["view"], "meta", model_label=TARGET), "needs keys"),
        (p(["view"], "meta. 1", model_label=TARGET), "not indexes"),
        (p(["view"], "meta.roots.0", model_label=TARGET), "not indexes"),
        (p(["view"], "meta.1_000", model_label=TARGET), "not indexes"),
        (p(["view"], "meta.roots.-1", model_label=TARGET), "not indexes"),
        (p(["view"], "name"), "leads to no model"),
        (p(["view"], "batch", model_label=TARGET), "tests.PathTarget"),
        (p(["view"], ["target", "batch"]), "tests.PathTarget"),
        (p(["view"], ["target", "name"]), "tests.PathTarget"),
        (p(["view"], "batch.target", model_label="tests.PathBatch"), "tests.PathBatch"),
    ],
)
def test_misconfigured_path(items, user, perm, match):
    with pytest.raises(AssertionError, match=match):
        perm.filter_queryset(PathItem.objects.all(), user)
    with pytest.raises(AssertionError, match=match):
        perm.check_obj(PathItem.objects.get(name="fk"), user)
    with pytest.raises(AssertionError, match=match):
        perm.check_global(PathItem, user)


@pytest.mark.parametrize("path", [("_context.target_id",), ["target", "_context.x"]])
def test_context_path_is_not_in_a_sequence(path):
    with pytest.raises(AssertionError, match="_context"):
        p(["view"], path, model_label=TARGET)


def test_model_label_needs_obj_path_in_check_obj(items, user):
    with pytest.raises(AssertionError, match="model_label"):
        p(["view"], model_label=TARGET).check_obj(PathItem.objects.first(), user)


def test_check_global_with_paths(user):
    user.user_permissions.add(Permission.objects.get(codename="view_pathtarget"))
    assert p(["view"], ["target", "batch.target"]).check_global(PathItem, user)


# A value that is not an id's exact text names no object, in lists and checks alike
# (digits out of the pk's range too).
MALFORMED = ["1abc", True, 1.0, "", " 1", "1\n", [1], "9" * 19, "9" * 20]


@pytest.mark.parametrize("allow_blank", [False, True])
def test_malformed_json_id_is_blank(user, allow_blank):
    assign_short_perms(["view"], user, PathTarget.objects.create(pk=1, name="one"))
    for name, root in [("text", "1"), ("int", 1), *enumerate(MALFORMED)]:
        PathItem.objects.create(name=name, meta={"root": root}, target_id=1)
    perm = p(["view"], "meta.root", model_label=TARGET, allow_blank=allow_blank)
    blank = {str(i) for i in range(len(MALFORMED))}
    assert visible(perm, user) == {"text", "int"} | (blank if allow_blank else set())
    # The first path with a value is the one checked, even if it is no id
    perm = p(["view"], ("meta.root", "target"), model_label=TARGET)
    assert visible(perm, user) == {"text", "int"}


def test_json_id_of_19_digits(user):
    granted, other = (PathBigTarget.objects.create(pk=10**18 + i) for i in (5, 6))
    assign_short_perms(["view"], user, granted)
    for name, root in [("granted", granted.pk), ("other", str(other.pk))]:
        PathItem.objects.create(name=name, meta={"root": root})
    for allow_blank in (False, True):
        perm = p(
            ["view"],
            "meta.root",
            model_label="tests.PathBigTarget",
            allow_blank=allow_blank,
        )
        assert visible(perm, user) == {"granted"}


def test_json_id_too_big_for_a_32_bit_pk(user):
    target = PathIntTarget.objects.create()
    assign_short_perms(["view"], user, target)
    for name, root in [("granted", target.pk), ("too_big", 2**31), ("huge", 10**17)]:
        PathItem.objects.create(name=name, meta={"root": root})
    label = "tests.PathIntTarget"
    assert visible(p(["view"], "meta.root", model_label=label), user) == {"granted"}
    perm = p(None, "meta.root", model_label=label, allow_blank=True)
    assert visible(perm, user) == {"too_big", "huge"}


# Lists match a JSON id to str(uuid), the id's text on PostgreSQL only
@pytest.mark.skipif(connection.vendor != "postgresql", reason="UUIDs as text")
@pytest.mark.parametrize("model", [PathUuidTarget, PathUuidChild, PathUuidGrandchild])
def test_json_path_to_uuid_pk(user, model):
    granted, other = (model.objects.create() for _ in "ab")
    assign_short_perms(["view"], user, granted)
    for name, root in [
        ("plain", str(granted.pk)),
        ("upper", str(granted.pk).upper()),
        ("hex", granted.pk.hex),
        ("other", str(other.pk)),
        ("prefix", f"{granted.pk}x"),
        ("newline", f"{granted.pk}\n"),
        ("int", 1),
        ("true", True),
    ]:
        PathItem.objects.create(name=name, meta={"root": root})
    perm = p(["view"], "meta.root", model_label=model._meta.label)
    assert visible(perm, user) == {"plain"}
    perm = p(["view"], "meta.root", model_label=model._meta.label, allow_blank=True)
    assert visible(perm, user) == {"plain", "upper", "hex", "prefix", "newline"} | {
        "int",
        "true",
    }


# A malformed or missing foreign-key id in request data: no 500; it names no object.
@pytest.mark.parametrize("junk", ["abc", {"id": 1}, [1]])
@pytest.mark.parametrize("allow_blank", [False, True])
def test_malformed_fk_id(user, allow_blank, junk):
    data = {"name": "new", "target": junk, "batch": junk, "uuid_target": junk}
    (obj,) = PathItem.make_objs_from_data(data)
    kw = dict(allow_blank=allow_blank)
    perms = [
        p(["view"], "target", **kw),
        p([], "target", **kw),
        p([], "target", obj_filter=("name", "!=", "x"), **kw),
        p(["view"], "batch.target", **kw),
        p(["view"], "batch.meta.root", model_label=TARGET, **kw),
        p(["view"], "uuid_target", **kw),
        p(["view"], "uuid_target.target", **kw),
    ]
    for perm in perms:
        assert not perm.check_obj(obj, user), perm  # a slug may be behind it


def test_json_path_through_a_missing_fk(user):
    (obj,) = PathItem.make_objs_from_data({"name": "new", "batch": 999999})
    for allow_blank in (False, True):
        perm = p(
            ["view"], "batch.meta.root", model_label=TARGET, allow_blank=allow_blank
        )
        assert perm.check_obj(obj, user) == allow_blank


# An object built from just its id (data_paths "transform_flat_list_with_key")
def test_json_path_on_an_object_built_from_its_id(targets, user):
    granted, other, _ = targets
    batch = PathBatch.objects.create(meta={"root": other})
    item = PathItem.objects.create(
        name="i", meta={"root": other}, batch=batch, target_id=other
    )
    (obj,) = PathItem.make_objs_from_data([{"id": item.pk}])
    for path in ("meta.root", "batch.meta.root", "target"):
        perm = p(["view"], path, model_label=TARGET, allow_blank=True)
        assert not perm.check_obj(obj, user)
    assert p(["view"], "meta.root", model_label=TARGET).check_obj(
        PathItem.make_objs_from_data([{"id": item.pk, "meta": {"root": granted}}])[0],
        user,
    )


def test_fk_to_a_proxy_with_the_concrete_label(targets, user):
    granted, other, _ = targets
    PathItem.objects.create(name="granted", proxy_target_id=granted)
    PathItem.objects.create(name="other", proxy_target_id=other)
    assert visible(p(["view"], "proxy_target", model_label=TARGET), user) == {"granted"}


@pytest.mark.parametrize("root", [-5, 0])
def test_json_id_without_an_object_takes_precedence(targets, user, root):
    granted, _, _ = targets
    PathItem.objects.create(name="item", meta={"root": root}, target_id=granted)
    assert (
        visible(p(["view"], ("meta.root", "target"), model_label=TARGET), user) == set()
    )


def test_context_path_with_no_perms_and_allow_blank_lists_nothing(items, user):
    perm = p(None, "_context.target_id", model_label=TARGET, allow_blank=True)
    queryset = perm.filter_queryset(PathItem.objects.all(), user, {"target_id": 1})
    assert not queryset.exists()


def test_json_keys_in_order(targets, user):
    granted, _, _ = targets
    PathItem.objects.create(name="ab", meta={"a": {"b": {"root": granted}}})
    PathItem.objects.create(name="ba", meta={"b": {"a": {"root": granted}}})
    assert visible(p(["view"], "meta.a.b.root", model_label=TARGET), user) == {"ab"}
    PathItem.objects.create(name="2a", meta={"2a": granted})  # a key, not an index
    assert visible(p(["view"], "meta.2a", model_label=TARGET), user) == {"2a"}


def test_file_under_a_json_field_name(user):
    data = QueryDict(mutable=True)
    data.update({"name": "new", "meta": SimpleUploadedFile("m.json", b"{}")})
    (obj,) = PathItem.make_objs_from_data(data)
    perm = p(["view"], "meta.execution.root", model_label=TARGET, allow_blank=True)
    assert perm.check_obj(obj, user)


@pytest.mark.parametrize(
    "form, data, meta, name",
    [
        (False, {"meta": '{"a": 1}'}, '{"a": 1}', ""),  # a JSON body keeps its string
        (True, {"meta": "{"}, "{", ""),  # bad JSON is kept, for DRF to reject
        (True, {"name": "1"}, {}, "1"),  # only JSON fields are parsed
    ],
)
def test_make_obj_from_data_json_fields(form, data, meta, name):
    if form:
        data, query_dict = QueryDict(mutable=True), data
        data.update(query_dict)
    (obj,) = PathItem.make_objs_from_data(data)
    assert (obj.meta, obj.name) == (meta, name)


def test_json_field_from_form_data(targets, user):
    # DRF parses a JSON field sent as form data; so does the object checked
    granted, other, _ = targets
    perm = p(["view"], "meta.execution.root", model_label=TARGET, allow_blank=True)
    for root, allowed in [(granted, True), (other, False)]:
        data = QueryDict(mutable=True)
        data.update({"name": "new", "meta": json.dumps({"execution": {"root": root}})})
        (obj,) = PathItem.make_objs_from_data(data)
        assert perm.check_obj(obj, user) == allowed


def test_check_obj_queries(items, user, django_assert_num_queries):
    gone, live, exec_item = (
        PathItem.objects.get(name=n) for n in ("fk_gone", "fk_other", "exec")
    )
    # No lookup without allow_blank: a deleted target passes `[]`, as before
    with django_assert_num_queries(0):
        assert p([], "target").check_obj(gone, user)
        # ...and a JSON field on the object itself is read in place
        assert not p(None, PATHS, model_label=TARGET).check_obj(exec_item, user)
    # One lookup with allow_blank: a deleted target is blank, a live one is not
    allow_blank = p(None, "target", allow_blank=True)
    with django_assert_num_queries(1):
        assert allow_blank.check_obj(gone, user)
    with django_assert_num_queries(1):
        assert not allow_blank.check_obj(live, user)


def test_and_composite_runs_no_query(items, user, django_assert_num_queries):
    BY_FK.filter_queryset(PathItem.objects.all(), user)  # caches the content type
    with django_assert_num_queries(0):
        for perm in (BY_FK & NO_PERMS & BY_BATCH, BY_FK & NOT_BLANK & BY_BATCH_JSON):
            perm.filter_queryset(PathItem.objects.all(), user)


# --- `CompositePermDef.filter_queryset`: one WHERE, same objects as union()/intersection()


@pytest.mark.parametrize("op", ["and", "or"])
@pytest.mark.parametrize(
    "children",
    [
        [BY_FK, NOT_BLANK],
        [BY_FK, BY_BATCH],
        [BY_FK, BY_BATCH, NOT_BLANK],
        [BY_FK, NO_PERMS],
        [CONDITION_FAILS, BY_BATCH],
        [NO_PERMS, CONDITION_FAILS],
    ],
)
def test_composite_same_objects_as_before(items, user, op, children):
    composite = reduce(and_ if op == "and" else or_, children)
    parts = [c.filter_queryset(PathItem.objects.all(), user) for c in children]
    before = parts[0].intersection if op == "and" else parts[0].union
    assert visible(composite, user) == names(before(*parts[1:]))


@pytest.mark.parametrize("op", [and_, or_])
def test_composite_result_is_a_plain_queryset(
    items, user, op, django_assert_num_queries
):
    result = op(BY_FK, NOT_BLANK).filter_queryset(PathItem.objects.all(), user)
    with django_assert_num_queries(1):
        list(result)
    narrowed = result.filter(name__startswith="f").order_by("-name")
    assert narrowed.count() == (1 if op is and_ else 5)
    assert [i.name for i in narrowed[:1]] == (["fk"] if op is and_ else ["fk_other"])


@pytest.mark.parametrize("op", [and_, or_])
def test_composite_keeps_the_input_query(items, user, op):
    fk = PathItem.objects.get(name="fk")
    for _ in range(3):
        PathNote.objects.create(item=fk)
    qs = PathItem.objects.annotate(n=Count("notes"))
    listed = op(BY_FK, NOT_BLANK).filter_queryset(qs, user)
    assert [i.n for i in listed if i.name == "fk"] == [3]


def test_composite_context(items, user):
    guard = p([], global_condition_checker=lambda u, c: bool(c))
    by_name = p([], obj_filter=("name", "==", "_context.name"))
    qs, context = PathItem.objects.all(), {"name": "fk"}
    # Children get the context; AND stops at an empty child, as check_obj does,
    # so the child that needs the context never runs without it
    assert names((guard & by_name).filter_queryset(qs, user, context)) == {"fk"}
    assert names((by_name | BY_BATCH).filter_queryset(qs, user, context)) == {
        "fk",
        "batch",
    }
    assert not (guard & by_name).filter_queryset(qs, user, {}).exists()


# --- Operand order: a PermDef and a composite combine either way at the same cost

SYMBOL = {and_: "&", or_: "|"}
ORDERS = [
    pytest.param(
        lone,
        outer,
        inner,
        id=f"{name}{SYMBOL[outer]}(FK{SYMBOL[inner]}BATCH)",
    )
    for lone, name in ((BY_EXEC, "EXEC"), (BY_BATCH_JSON, "BATCH_JSON"))
    for outer in (and_, or_)
    for inner in (and_, or_)
]


def both_orders(lone, outer, inner):
    return outer(lone, inner(BY_FK, BY_BATCH)), outer(inner(BY_FK, BY_BATCH), lone)


def sql(perm, user, qs=None):
    return str(perm.filter_queryset(qs or PathItem.objects.all(), user).query)


def leaf_cost(perm, method, obj, user):
    """(result, queries) of `perm.<method>`: its leaves' own, short-circuited."""
    if isinstance(perm, CompositePermDef):
        queries, stop = 0, perm.operator == "or"
        for child in perm.perm_defs:
            ok, n = leaf_cost(child, method, obj, user)
            queries += n
            if ok == stop:
                return stop, queries
        return not stop, queries
    with CaptureQueriesContext(connection) as captured:
        ok = getattr(perm, method)(obj, user)
    return ok, len(captured)


def fresh(instance):
    """`instance` (a user or a row) without its caches."""
    return type(instance).objects.get(pk=instance.pk)


@pytest.mark.parametrize("lone, outer, inner", ORDERS)
def test_operand_order_same_rows_and_sql(items, user, lone, outer, inner):
    first, last = both_orders(lone, outer, inner)
    assert visible(first, user) == visible(last, user)
    first_sql, last_sql = sql(first, user), sql(last, user)
    # Each leaf's permission subqueries appear once, however it is nested
    perms = connection.ops.quote_name("guardian_userobjectpermission")
    leaves = sum(sql(leaf, user).count(perms) for leaf in (lone, BY_FK, BY_BATCH))
    assert first_sql.count(perms) == last_sql.count(perms) == leaves == 3
    # `batch` is joined once, except where an AND sibling joined it before an OR
    # child joins it too: Django never reuses a join when it ANDs two querysets
    twice = lone is BY_BATCH_JSON and (outer, inner) == (and_, or_)
    join = "JOIN " + connection.ops.quote_name("tests_pathbatch")
    assert (first_sql.count(join), last_sql.count(join)) == (1 + twice, 1)
    if not twice:  # The same clauses, at most in another order
        assert sorted(first_sql) == sorted(last_sql)


@pytest.mark.parametrize("lone, outer, inner", ORDERS)
@pytest.mark.parametrize(
    "qs",
    [
        pytest.param(lambda: PathItem.objects.all(), id="all"),
        pytest.param(lambda: PathItem.objects.exclude(name="blank"), id="filtered"),
        pytest.param(lambda: PathItem.objects.distinct(), id="distinct"),
    ],
)
def test_operand_order_one_list_query(
    items, user, lone, outer, inner, qs, django_assert_num_queries
):
    qs = qs()
    blank = int(bool(qs.query.where))
    BY_FK.filter_queryset(PathItem.objects.all(), user)  # caches the content type
    for perm in both_orders(lone, outer, inner):
        with django_assert_num_queries(1) as captured:
            listed = names(perm.filter_queryset(qs, user))
        assert listed == visible(perm, user) - ({"blank"} if blank else set())
        # The incoming WHERE is not copied into each OR branch
        assert captured.captured_queries[0]["sql"].count("'blank'") == blank


@pytest.mark.parametrize("lone, outer, inner", ORDERS)
@pytest.mark.parametrize("values", [("name",), ("name", "batch_id")])
def test_operand_order_values_queryset(items, user, lone, outer, inner, values):
    for perm in both_orders(lone, outer, inner):
        rows = perm.filter_queryset(PathItem.objects.values(*values), user)
        assert {row["name"] for row in rows} == visible(perm, user)
        assert all(set(row) == set(values) for row in rows)


@pytest.mark.parametrize("method", ["check_obj", "check_global"])
@pytest.mark.parametrize("lone, outer, inner", ORDERS)
def test_operand_order_checks_cost_only_their_leaves(
    items, user, lone, outer, inner, method
):
    """Composing adds no query: each check costs what its leaves cost, short-circuited."""
    objs = list(PathItem.objects.all()) if method == "check_obj" else [PathItem]
    again = fresh if method == "check_obj" else lambda model: model
    for perm in both_orders(lone, outer, inner):
        for obj in objs:
            leaves = leaf_cost(perm, method, again(obj), fresh(user))
            obj, checker = again(obj), fresh(user)
            with CaptureQueriesContext(connection) as captured:
                ok = getattr(perm, method)(obj, checker)
            assert (ok, len(captured)) == leaves, obj


def test_operators_run_no_query(items, user, django_assert_num_queries):
    with django_assert_num_queries(0):
        BY_EXEC & (BY_FK | BY_BATCH), (BY_FK | BY_BATCH) & BY_EXEC
