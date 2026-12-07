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
from django.db import models
from django.db.models import Count
from django.http import QueryDict

from permissible.models import PermissibleMixin, assign_short_perms
from permissible.perm_def import p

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

    class Meta:
        app_label = "tests"


class PathUuidChild(PathUuidTarget):
    """Multi-table inheritance: its pk is a one-to-one link to a UUID pk."""

    class Meta:
        app_label = "tests"


class PathIntTarget(PermissibleMixin, models.Model):
    """A 32-bit pk: a JSON id too big for it must not fail the cast."""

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
    b_granted = PathBatch.objects.create(target_id=granted, meta={"root": granted})
    b_other = PathBatch.objects.create(target_id=other, meta={"root": other})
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
        (p(["view"], "meta", model_label=TARGET), "followed by keys"),
        (p(["view"], "meta.roots.0", model_label=TARGET), "not indexes"),
        (p(["view"], "batch", model_label=TARGET), "tests.PathTarget"),
        (p(["view"], ["target", "batch"]), "tests.PathTarget"),
        (p(["view"], ["target", "name"]), "tests.PathTarget"),
    ],
)
def test_misconfigured_path(items, user, perm, match):
    with pytest.raises(AssertionError, match=match):
        perm.filter_queryset(PathItem.objects.all(), user)
    with pytest.raises(AssertionError, match=match):
        perm.check_obj(PathItem.objects.get(name="fk"), user)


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


# A value that is not a well-formed id names no object, in lists and checks alike:
# PostgreSQL failed the whole list on one, SQLite and MySQL matched "1abc" to 1.
MALFORMED = ["1abc", True, 1.0, "", " 1", "1\n", [1], "9" * 20]


@pytest.mark.parametrize("allow_blank", [False, True])
def test_malformed_json_id_is_blank(user, allow_blank):
    assign_short_perms(["view"], user, PathTarget.objects.create(pk=1, name="one"))
    for name, root in [("text", "1"), ("int", 1), *enumerate(MALFORMED)]:
        PathItem.objects.create(name=name, meta={"root": root}, target_id=1)
    perm = p(["view"], "meta.root", model_label=TARGET, allow_blank=allow_blank)
    blank = {str(i) for i in range(len(MALFORMED))}
    assert visible(perm, user) == {"text", "int"} | (blank if allow_blank else set())
    # ...so the next path is the one checked
    perm = p(["view"], ("meta.root", "target"), model_label=TARGET)
    assert visible(perm, user) == {"text", "int"} | blank


def test_json_id_too_big_for_a_32_bit_pk(user):
    target = PathIntTarget.objects.create()
    assign_short_perms(["view"], user, target)
    for name, root in [("granted", target.pk), ("too_big", 2**31), ("huge", 10**17)]:
        PathItem.objects.create(name=name, meta={"root": root})
    label = "tests.PathIntTarget"
    assert visible(p(["view"], "meta.root", model_label=label), user) == {"granted"}
    perm = p(None, "meta.root", model_label=label, allow_blank=True)
    assert visible(perm, user) == {"too_big", "huge"}


@pytest.mark.parametrize("model", [PathUuidTarget, PathUuidChild])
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
    granted_names = {"plain", "upper", "hex"}
    perm = p(["view"], "meta.root", model_label=model._meta.label)
    assert visible(perm, user) == granted_names
    perm = p(["view"], "meta.root", model_label=model._meta.label, allow_blank=True)
    assert visible(perm, user) == granted_names | {"prefix", "newline", "int", "true"}


# A malformed foreign-key id in request data is denied, as before: no lookup, no 500
@pytest.mark.parametrize("allow_blank", [False, True])
def test_malformed_fk_id_is_denied(user, allow_blank):
    (obj,) = PathItem.make_objs_from_data({"name": "new", "target": "abc"})
    assert not p(["view"], "target", allow_blank=allow_blank).check_obj(obj, user)


def test_json_keys_in_order(targets, user):
    granted, _, _ = targets
    PathItem.objects.create(name="ab", meta={"a": {"b": {"root": granted}}})
    PathItem.objects.create(name="ba", meta={"b": {"a": {"root": granted}}})
    assert visible(p(["view"], "meta.a.b.root", model_label=TARGET), user) == {"ab"}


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
