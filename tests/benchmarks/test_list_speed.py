"""
List speed of `filter_queryset`, as a DRF list request uses it: the ids of a 50-row
page, and the paginator's count. Skipped unless PERMISSIBLE_BENCH names a size (S, M, L, XL);
README.md here says how to run it and holds the results.

    PERMISSIBLE_BENCH=M PERMISSIBLE_BENCH_OUT=results.jsonl uv run --all-extras \\
        pytest tests/benchmarks -s
"""

import hashlib
import json
import os
import statistics
import time

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from guardian.models import GroupObjectPermission, UserObjectPermission

from permissible.perm_def import p
from tests.integration.test_obj_paths_integration import PathBatch, PathItem, PathTarget

SIZE = os.environ.get("PERMISSIBLE_BENCH")
pytestmark = pytest.mark.skipif(not SIZE, reason="set PERMISSIBLE_BENCH=S|M|L|XL")

# targets, items, users; each user holds view on 1% of targets; the measured user
# also view and change on 1% of items, and is in 3 groups; each group views 1% of targets
SIZES = {
    "S": (1_000, 10_000, 100),
    "M": (10_000, 100_000, 500),
    "L": (50_000, 500_000, 2_000),
    "XL": (200_000, 2_000_000, 1_000),
}
RULES = {
    "path (FK)": p(["view"], "target"),
    "own perm": p(["view"]),
    "JSON path": p(["view"], "meta.execution.root", model_label="tests.PathTarget"),
    "OR": p(["view"]) | p(["view"], "target"),
    "composite": p(["view"], "target") & (p(["view"]) | p(["view"], "batch.target")),
    "own perm, 2 perms": p(["view", "change"]),
}
LISTS = {  # the queryset each case lists from
    "own perm, values()": lambda: PathItem.objects.values("pk", "name"),
    "own perm, distinct": lambda: PathItem.objects.distinct(),
}
RUNS = 5


def load(n_targets, n_items, n_users):
    """Rows in bulk; every id is spread by a prime stride, so no range is dense."""
    User = get_user_model()
    User.objects.bulk_create(User(username=f"u{i}") for i in range(n_users))
    users = list(User.objects.order_by("pk"))
    PathTarget.objects.bulk_create(PathTarget(name=f"t{i}") for i in range(n_targets))
    t = list(PathTarget.objects.order_by("pk").values_list("pk", flat=True))
    PathBatch.objects.bulk_create(
        PathBatch(target_id=t[i * 7919 % n_targets]) for i in range(n_targets // 2)
    )
    b = list(PathBatch.objects.order_by("pk").values_list("pk", flat=True))
    PathItem.objects.bulk_create(
        (
            PathItem(
                name=f"i{i}",
                target_id=t[i * 31 % n_targets],
                batch_id=b[i % len(b)] if i % 2 else None,
                meta={"execution": {"root": t[i * 104729 % n_targets]}},
            )
            for i in range(n_items)
        ),
        batch_size=5_000,
    )
    items = list(PathItem.objects.order_by("pk").values_list("pk", flat=True))
    view_t = Permission.objects.get(codename="view_pathtarget")
    item_perms = Permission.objects.filter(
        codename__in=["view_pathitem", "change_pathitem"]
    )
    ct_t, ct_i = (ContentType.objects.get_for_model(m) for m in (PathTarget, PathItem))
    share = n_targets // 100

    def perm(user, permission, ct, pk):
        return UserObjectPermission(
            user=user, permission=permission, content_type=ct, object_pk=str(pk)
        )

    UserObjectPermission.objects.bulk_create(
        (
            perm(u, view_t, ct_t, t[(u.pk * 997 + k * 101) % n_targets])
            for u in users
            for k in range(share)
        ),
        batch_size=5_000,
        ignore_conflicts=True,
    )
    me = users[0]
    UserObjectPermission.objects.bulk_create(
        (
            perm(me, permission, ct_i, items[k * 97 % n_items])
            for permission in item_perms
            for k in range(n_items // 100)
        ),
        batch_size=5_000,
        ignore_conflicts=True,
    )
    Group.objects.bulk_create(Group(name=f"g{i}") for i in range(max(n_users // 10, 3)))
    groups = list(Group.objects.order_by("pk"))
    for k in range(3):
        groups[k].user_set.add(me)
    GroupObjectPermission.objects.bulk_create(
        (
            GroupObjectPermission(
                group=g,
                permission=view_t,
                content_type=ct_t,
                object_pk=str(t[(g.pk * 389 + k * 211) % n_targets]),
            )
            for g in groups
            for k in range(share)
        ),
        batch_size=5_000,
        ignore_conflicts=True,
    )
    with connection.cursor() as cursor:  # fresh statistics, so plans do not flip
        if connection.vendor == "postgresql":
            cursor.execute("ANALYZE")
        elif connection.vendor == "mysql":
            tables = connection.introspection.table_names()
            cursor.execute("ANALYZE TABLE " + ", ".join(tables))
    return me


def median_ms(fn):
    fn()  # warm the plan and the caches
    times = []
    for _ in range(RUNS):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000)
    return round(statistics.median(times), 1)


@pytest.mark.django_db(transaction=True)
def test_list_speed():
    n_targets, n_items, n_users = SIZES[SIZE]
    me = load(n_targets, n_items, n_users)
    boss = get_user_model().objects.create_superuser(username="boss")
    out = os.environ.get("PERMISSIBLE_BENCH_OUT")
    every = PathItem.objects.all
    cases = [(name, rule, me, every) for name, rule in RULES.items()]
    cases += [(name, RULES["own perm"], me, base) for name, base in LISTS.items()]
    cases.append(("superuser", RULES["path (FK)"], boss, every))
    for name, rule, user, base in cases:

        def listed():
            return rule.filter_queryset(base(), user)

        def page():
            return list(listed().order_by("pk").values_list("pk", flat=True)[:50])

        first = page()
        row = {
            "label": os.environ.get("PERMISSIBLE_BENCH_LABEL", "current"),
            "db": connection.vendor,
            "size": SIZE,
            "rule": name,
            "rows": listed().count(),
            "page_ids": hashlib.sha1(str(first).encode()).hexdigest()[:10],
            "page_ms": median_ms(page),
            "count_ms": median_ms(lambda: listed().count()),
        }
        print(json.dumps(row))
        if out:
            with open(out, "a") as f:
                f.write(json.dumps(row) + "\n")
