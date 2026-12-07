"""
`obj_path` into JSON fields, sequences of paths, `allow_blank` in lists, and
`CompositePermDef.filter_queryset` as one WHERE, against a real database.

Every check compares the list (`filter_queryset`) with the per-object check
(`check_obj`), so the two cannot drift apart.
"""

import uuid
from functools import reduce
from operator import and_, or_

import pytest
from django.contrib.auth import get_user_model
from django.db import models

from permissible.models import PermissibleMixin, assign_short_perms
from permissible.perm_def import p

TARGET = "tests.PathTarget"


class PathTarget(PermissibleMixin, models.Model):
    """The object the permission is held on."""

    name = models.CharField(max_length=20)

    class Meta:
        app_label = "tests"


class PathUuidTarget(PermissibleMixin, models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)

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
        # The first path that names an object is the one checked
        "first_wins": dict(
            meta={"execution": {"root": other}, "capture": {"root": granted}}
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


ALL = {
    "exec",
    "capture",
    "batch",
    "exec_other",
    "first_wins",
    "batch_other",
    "blank",
    "exec_gone",
    "not_dict",
    "fk",
    "fk_other",
    "fk_gone",
}
NAMED_BY_EXEC = {"exec", "exec_other", "first_wins", "exec_gone"}  # a live or dead id
PATHS = ("meta.execution.root", "meta.capture.root", "batch.target")
BLANK_FOR_PATHS = {"blank", "exec_gone", "not_dict", "fk", "fk_other", "fk_gone"}


# --- A string `obj_path` through foreign keys behaves as before


@pytest.mark.parametrize(
    "path, seen",
    [
        ("target", {"fk"}),
        ("batch.target", {"batch"}),
    ],
)
def test_fk_path_unchanged(items, user, path, seen):
    assert visible(p(["view"], path), user) == seen


# --- 1. `obj_path` runs into a JSON field


def test_json_path(items, user):
    assert visible(p(["view"], "meta.execution.root", model_label=TARGET), user) == {
        "exec"
    }


def test_json_path_after_fk(items, user):
    assert visible(p(["view"], "batch.meta.root", model_label=TARGET), user) == {
        "batch"
    }


def test_json_path_allow_blank(items, user):
    perm = p(["view"], "meta.execution.root", model_label=TARGET, allow_blank=True)
    # A missing key, a non-dict on the way, and a deleted object are all blank
    assert visible(perm, user) == {"exec"} | (ALL - NAMED_BY_EXEC) | {"exec_gone"}


def test_json_path_needs_model_label(items, user):
    with pytest.raises(AssertionError, match="model_label"):
        p(["view"], "meta.execution.root").filter_queryset(PathItem.objects.all(), user)


def test_json_path_to_uuid_pk(user):
    granted, other = (PathUuidTarget.objects.create() for _ in "ab")
    assign_short_perms(["view"], user, granted)
    for name, value in [
        ("plain", str(granted.pk)),
        ("upper", str(granted.pk).upper()),
        ("other", str(other.pk)),
    ]:
        PathItem.objects.create(name=name, meta={"execution": {"root": value}})
    perm = p(["view"], "meta.execution.root", model_label="tests.PathUuidTarget")
    assert visible(perm, user) == {"plain", "upper"}


# --- 2. `obj_path` as a sequence of paths: the first that names an object


def test_paths_in_order(items, user):
    perm = p(["view"], PATHS, model_label=TARGET)
    assert visible(perm, user) == {"exec", "capture", "batch"}


def test_paths_in_order_allow_blank(items, user):
    perm = p(["view"], PATHS, model_label=TARGET, allow_blank=True)
    assert visible(perm, user) == {"exec", "capture", "batch"} | BLANK_FOR_PATHS


def test_fk_paths_in_order_without_model_label(items, user):
    assert visible(p(["view"], ["target", "batch.target"]), user) == {"fk", "batch"}


# --- 3. `allow_blank` holds in lists; a dangling id is blank


def test_fk_path_allow_blank(items, user):
    perm = p(["view"], "target", allow_blank=True)
    assert visible(perm, user) == ALL - {"fk_other"}


def test_check_obj_looks_up_the_target_only_with_allow_blank(
    items, user, django_assert_num_queries
):
    gone, live = (PathItem.objects.get(name=n) for n in ("fk_gone", "fk_other"))
    # No lookup: a deleted target passes `[]`, as before
    with django_assert_num_queries(0):
        assert p([], "target").check_obj(gone, user)
    # One lookup: a deleted target is blank, a live one is checked
    allow_blank = p(None, "target", allow_blank=True)
    with django_assert_num_queries(1):
        assert allow_blank.check_obj(gone, user)
    with django_assert_num_queries(1):
        assert not allow_blank.check_obj(live, user)


def test_allow_blank_with_no_perms_lists_only_blanks(items, user):
    perm = p(None, "target", allow_blank=True)
    assert visible(perm, user) == ALL - {"fk", "fk_other"}


def test_obj_filter_on_target_is_not_blank(items, user):
    # The target exists but fails obj_filter: denied, not blank
    perm = p([], "target", obj_filter=("name", "==", "a"), allow_blank=True)
    assert visible(perm, user) == ALL - {"fk_other"}


# --- 4. `CompositePermDef.filter_queryset`: one WHERE, same objects as before

BY_FK = p(["view"], "target")
BY_BATCH = p(["view"], "batch.target")
NOT_BLANK = p([], obj_filter=("name", "!=", "blank"))
NO_PERMS = p(None)
CONDITION_FAILS = p([], global_condition_checker=lambda u, c: False)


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
    qs = PathItem.objects.all()
    parts = [{i.name for i in c.filter_queryset(qs, user)} for c in children]
    expected = reduce(set.__and__ if op == "and" else set.__or__, parts)
    assert visible(composite, user) == expected


def test_composite_matches_union_and_intersection(items, user):
    qs = PathItem.objects.all()
    a, b = (d.filter_queryset(qs, user) for d in (BY_FK, NOT_BLANK))
    assert set((BY_FK | NOT_BLANK).filter_queryset(qs, user)) == set(a.union(b))
    assert set((BY_FK & NOT_BLANK).filter_queryset(qs, user)) == set(a.intersection(b))


@pytest.mark.parametrize("op", [and_, or_])
def test_composite_result_is_a_plain_queryset(items, user, op):
    result = op(BY_FK, NOT_BLANK).filter_queryset(PathItem.objects.all(), user)
    assert "UNION" not in str(result.query)
    assert "INTERSECT" not in str(result.query)
    narrowed = result.filter(name__startswith="f").order_by("-name")
    assert narrowed.count() == (1 if op is and_ else 4)
    assert [i.name for i in narrowed[:1]] == (["fk"] if op is and_ else ["fk_other"])


def test_nested_composite_under_and(items, user):
    # An OR composite inside an AND composite
    composite = (BY_FK | BY_BATCH) & NOT_BLANK
    assert visible(composite, user) == {"fk", "batch"}


def test_composite_of_json_paths(items, user):
    # Both children alias the pk they name; `&` / `|` keep each child's own
    by_exec = p(["view"], "meta.execution.root", model_label=TARGET)
    by_batch = p(["view"], "batch.meta.root", model_label=TARGET)
    assert visible(by_exec | by_batch, user) == {"exec", "batch"}
    assert visible(by_exec & by_batch, user) == set()
    assert visible(by_exec & NOT_BLANK, user) == {"exec"}


@pytest.mark.parametrize(
    "perm",
    [
        p(["view"], "batch", model_label=TARGET),
        p(["view"], ["target", "batch"]),
    ],
)
def test_fk_path_must_end_at_the_target_model(items, user, perm):
    with pytest.raises(AssertionError, match="tests.PathTarget"):
        perm.filter_queryset(PathItem.objects.all(), user)
    with pytest.raises(AssertionError, match="tests.PathTarget"):
        perm.check_obj(PathItem.objects.get(name="batch"), user)
