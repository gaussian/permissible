"""
How `PermDef.filter_queryset` asks guardian for the permitted objects, against a
real database: a one-perm rule skips guardian's match of each permission row
against every row of a queryset, and a list keeps the rows and the order its own
queryset holds, even rows the model's default manager hides.
"""

import pytest
from django.contrib.auth import get_user_model
from django.db import connection, models

from permissible.models import PermissibleMixin, assign_short_perms
from permissible.perm_def import p
from tests.integration.test_obj_paths_integration import BY_FK, PathItem


class Alive(models.Manager):
    def get_queryset(self):
        return super().get_queryset().filter(deleted=False)


class ByName(models.Manager):
    def get_queryset(self):
        return super().get_queryset().order_by("name")


class SoftThing(PermissibleMixin, models.Model):
    name = models.CharField(max_length=20)
    deleted = models.BooleanField(default=False)
    objects = Alive()  # the default manager: hides deleted rows
    all_objects = models.Manager()
    by_name = ByName()  # the base manager: hides no row, but orders them

    class Meta:
        app_label = "tests"
        base_manager_name = "by_name"


SOFT = {"live", "deleted", "live_other", "deleted_other"}  # `user` holds the first two
ONE_PERM = p(["view"])
TWO_PERMS = p(["view", "change"])  # guardian lists these ids in Python
RULES = [ONE_PERM, TWO_PERMS, ONE_PERM | TWO_PERMS]
RULE_IDS = ["one_perm", "two_perms", "or"]


@pytest.fixture
def user(db):
    return get_user_model().objects.create_user(username="u")


@pytest.fixture
def superuser(db):
    return get_user_model().objects.create_superuser(username="su")


@pytest.fixture
def things(user):
    for name in sorted(SOFT):
        thing = SoftThing.all_objects.create(name=name, deleted="deleted" in name)
        if not name.endswith("_other"):
            assign_short_perms(["view", "change"], user, thing)


def names(perm, queryset, who):
    return {thing.name for thing in perm.filter_queryset(queryset, who)}


@pytest.mark.parametrize("perm", [ONE_PERM, TWO_PERMS], ids=["one_perm", "two_perms"])
def test_list_keeps_rows_the_default_manager_hides(things, user, superuser, perm):
    every = SoftThing.all_objects.all()
    trash = SoftThing.all_objects.filter(deleted=True)
    assert names(perm, every, user) == {"live", "deleted"}
    assert names(perm, trash, user) == {"deleted"}
    assert names(perm, every, superuser) == SOFT
    assert names(perm, trash, superuser) == {"deleted", "deleted_other"}
    assert names(perm, SoftThing.objects.all(), user) == {"live"}


@pytest.mark.parametrize("perm", [ONE_PERM, TWO_PERMS], ids=["one_perm", "two_perms"])
@pytest.mark.parametrize("shape", ["values", "distinct"])
def test_list_of_values_or_distinct_rows(things, user, perm, shape):
    trash = SoftThing.all_objects.filter(deleted=True)  # its own filter must stay
    trash = trash.values("name") if shape == "values" else trash.distinct()
    rows = perm.filter_queryset(trash, user)
    names = {row["name"] if shape == "values" else row.name for row in rows}
    assert names == {"deleted"}


@pytest.mark.parametrize(
    "perm, table",
    [(ONE_PERM, "tests_pathitem"), (BY_FK, "tests_pathtarget")],
    ids=["own_perm", "path"],
)
def test_one_perm_skips_guardians_match_against_every_row(db, user, perm, table):
    sql = str(perm.filter_queryset(PathItem.objects.all(), user).query)
    assert connection.ops.quote_name("guardian_userobjectpermission") in sql
    # Given a queryset, guardian matches object_pk against every row of it, as text
    assert "AS " + connection.ops.quote_name("_pk") not in sql
    # Guardian's WHERE sits on the table itself, in no second subquery of its ids:
    # inside an OR, PostgreSQL misjudges that one's size and rescans it for each row
    assert sql.count("FROM " + connection.ops.quote_name(table)) == 1


@pytest.mark.parametrize("perm", [ONE_PERM, TWO_PERMS, BY_FK])
def test_superuser_list_reads_no_permission(db, superuser, perm):
    sql = str(perm.filter_queryset(PathItem.objects.all(), superuser).query)
    assert "guardian" not in sql


@pytest.mark.parametrize("perm", RULES, ids=RULE_IDS)
def test_list_from_a_manager_in_its_own_order(things, user, perm):
    # A DRF view may set `queryset = Model.objects`: DRF passes the Manager on
    assert names(perm, SoftThing.all_objects, user) == {"live", "deleted"}
    listed = perm.filter_queryset(SoftThing.all_objects.order_by("-name"), user)
    assert [thing.name for thing in listed] == ["live", "deleted"]
