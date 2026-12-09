# List performance

How long `filter_queryset` takes to list permitted objects, as a DRF list request
uses it: the ids of the first page of 50 rows, and the paginator's count. "Before" is this
branch before the guardian change (`c78e3e7`); "after" adds it. In every case below,
before and after list the same rows and the same first page.

## What changed

For a one-permission rule, `PermDef.filter_queryset` now passes guardian the base
manager, not the queryset to list, and ANDs guardian's WHERE onto that queryset.
Handed a queryset, guardian matched every permission row against every row of it,
as text, so each list read the whole table. Two or more permissions still go to
guardian as before.

## The machine

- CPU: AMD Ryzen AI 9 HX 470 (12 cores, 24 threads, up to 4.5 GHz)
- Memory: 60 GiB
- OS: Debian 13, Linux 6.12
- PostgreSQL 17.11 and MySQL 8.4.10 in Docker with default settings, except for
  1 GiB of shared memory for PostgreSQL. With Docker's default 64 MB, the old code
  failed at 2M items (`could not resize shared memory segment`); the new code does not
  need it.
- SQLite 3.53.1 (Django's test database, in memory)
- Python 3.12.13, Django 6.0.7, django-guardian 3.3.2
- The machine also ran other work (load average about 2.4), so times under about
  10 ms vary by a few ms from run to run.

## The data

`tests/benchmarks/test_list_speed.py` loads the test models in bulk:

| Size | Items | Targets | Users | User permission rows (about) |
|---|---|---|---|---|
| S | 10,000 | 1,000 | 100 | 1,200 |
| M | 100,000 | 10,000 | 500 | 52,000 |
| L | 500,000 | 50,000 | 2,000 | 1,010,000 |
| XL | 2,000,000 | 200,000 | 1,000 | 2,040,000 |

Each user holds view on 1% of the targets. The measured user also holds view and
change on 1% of the items, and is in 3 groups, each with view on 1% of the targets.
Each time is the median of 5 runs after one warm-up run; where a case ran twice
(PostgreSQL and MySQL, S and M), the table shows the faster of the two.

The rules:

- **path (FK)**: `p(["view"], "target")`
- **own perm**: `p(["view"])`
- **JSON path**: `p(["view"], "meta.execution.root", model_label="tests.PathTarget")`
- **OR**: `p(["view"]) | p(["view"], "target")`
- **composite**: `p(["view"], "target") & (p(["view"]) | p(["view"], "batch.target"))`
- **own perm, 2 perms**: `p(["view", "change"])`
- **own perm, values()** / **distinct**: `p(["view"])` on `PathItem.objects.values(...)`
  / `PathItem.objects.distinct()`
- **superuser**: path (FK), for a superuser

"own perm, 2 perms" and "superuser" run the same SQL before and after: their
differences show the noise. In the other rows, a time is bold where it fell by more
than 20% and 2 ms.

## Results

Before → after, in ms.

### PostgreSQL 17.11

First page of 50, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 4.1 → 4.3 | 12 → **2.5** | 47 → **27** | 246 → **82** |
| own perm | 43 → **1.9** | 13 → **1.8** | 125 → **2.8** | 310 → **7.5** |
| JSON path | 4.6 → 3 | 16 → 14 | 54 → **41** | 410 → **141** |
| OR | 43 → **3.1** | 22 → **4.3** | 114 → **9.6** | 390 → **33** |
| composite | 47 → **6.1** | 36 → **18** | 164 → **40** | 612 → **180** |
| own perm, 2 perms | 3.2 → 3 | 14 → 17 | 114 → 96 | 371 → 366 |
| own perm, values() | 42 → **2.3** | 12 → **2.2** | 96 → **3.2** | 304 → **8.3** |
| own perm, distinct | 4.2 → 2.4 | 38 → **2.1** | 516 → **5** | 1,182 → **12** |
| superuser | 0.5 → 0.5 | 0.5 → 0.5 | 1.5 → 0.7 | 0.5 → 0.6 |

Count, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 4.2 → 4.4 | 10 → **6.4** | 80 → **21** | 170 → **59** |
| own perm | 40 → **2.1** | 19 → **8.7** | 149 → **24** | 448 → **72** |
| JSON path | 4.6 → 3.1 | 17 → **13** | 52 → **38** | 391 → **163** |
| OR | 44 → **4** | 30 → **15** | 176 → **40** | 662 → **173** |
| composite | 46 → **4.7** | 26 → **12** | 159 → **40** | 621 → **121** |
| own perm, 2 perms | 3.4 → 3.1 | 18 → 15 | 111 → 112 | 398 → 416 |
| own perm, values() | 39 → **2.6** | 20 → **12** | 133 → **35** | 436 → **183** |
| own perm, distinct | 4.8 → **2.7** | 46 → **13** | 997 → **67** | 1,335 → **307** |
| superuser | 1.3 → 1.2 | 6.9 → 7.4 | 53 → 23 | 73 → 77 |

### MySQL 8.4.10

First page of 50, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 3.1 → 2 | 6.6 → **2.4** | 27 → **2.4** | 390 → **3.6** |
| own perm | 5.4 → **1.7** | 40 → **1.8** | 676 → **3.1** | 3,067 → **5.1** |
| JSON path | 2.9 → 2.2 | 8.6 → **4** | 34 → **13** | 2,084 → **46** |
| OR | 8.5 → **3.8** | 50 → **3.4** | 731 → **4.2** | 3,485 → **8.1** |
| composite | 15 → **9.4** | 76 → **26** | 1,018 → **36** | 6,746 → **81** |
| own perm, 2 perms | 5.4 → 11 | 28 → 25 | 567 → 556 | 2,736 → 2,801 |
| own perm, values() | 6 → 5.8 | 43 → **5.7** | 680 → **6.8** | 3,056 → **9** |
| own perm, distinct | 5.6 → 4.6 | 43 → **5** | 728 → **6.9** | 3,043 → **8.9** |
| superuser | 0.3 → 0.3 | 0.3 → 0.4 | 0.4 → 0.5 | 0.4 → 0.4 |

Count, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 2.4 → 1.5 | 8.9 → **5.2** | 46 → **15** | 2,143 → **237** |
| own perm | 6.8 → **2.5** | 56 → **15** | 3,382 → **70** | 13,888 → **418** |
| JSON path | 5.5 → 5.4 | 37 → 33 | 184 → 163 | 3,419 → **1,440** |
| OR | 9.5 → **4.3** | 70 → **23** | 3,298 → **98** | 16,122 → **591** |
| composite | 11 → **5.3** | 62 → **13** | 869 → **52** | 16,316 → **1,516** |
| own perm, 2 perms | 6.1 → 9.1 | 26 → 28 | 583 → 559 | 2,942 → 2,927 |
| own perm, values() | 6.1 → 8.7 | 57 → 74 | 3,368 → **399** | 13,611 → **2,227** |
| own perm, distinct | 8 → 10 | 77 → 92 | 3,809 → **468** | 14,206 → **2,188** |
| superuser | 1.3 → 1.3 | 12 → 13 | 69 → 67 | 493 → 516 |

### SQLite 3.53.1

First page of 50, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 2.3 → 1 | 6.6 → **1.4** | 30 → **2.3** | 123 → **9** |
| own perm | 5.1 → **0.8** | 34 → **1.1** | 160 → **3.2** | 652 → **16** |
| JSON path | 4.9 → **1.6** | 7.7 → **1.9** | 30 → **2.5** | 118 → **6** |
| OR | 11 → **2** | 49 → **3.8** | 201 → **9.4** | 788 → **36** |
| composite | 24 → **2.9** | 44 → **4.7** | 228 → **18** | 944 → **67** |
| own perm, 2 perms | 6.2 → 3.4 | 31 → 32 | 191 → 167 | 701 → 697 |
| own perm, values() | 7.2 → **0.9** | 31 → **1.3** | 178 → **3.8** | 654 → **17** |
| own perm, distinct | 10 → **0.9** | 53 → **1.4** | 320 → **4.4** | 1,200 → **16** |
| superuser | 0.6 → 0.3 | 1.5 → 1.7 | 9.4 → 8.8 | 34 → 34 |

Count, ms, before → after:

| Rule | S (10k) | M (100k) | L (500k) | XL (2M) |
|---|---|---|---|---|
| path (FK) | 2.5 → 1 | 6.6 → **1.3** | 30 → **2.6** | 126 → **10** |
| own perm | 5.6 → **0.7** | 35 → **1.1** | 159 → **3** | 661 → **15** |
| JSON path | 13 → **4.8** | 48 → 47 | 269 → 220 | 1,043 → 939 |
| OR | 12 → **1.9** | 36 → **4.1** | 225 → **9.2** | 796 → **34** |
| composite | 14 → **2.9** | 44 → **4.6** | 263 → **18** | 932 → **66** |
| own perm, 2 perms | 7 → 3.4 | 33 → 33 | 196 → 170 | 709 → 712 |
| own perm, values() | 7.1 → **0.9** | 31 → **1.6** | 182 → **5.2** | 655 → **27** |
| own perm, distinct | 9 → **0.9** | 56 → **1.8** | 357 → **5.9** | 1,218 → **27** |
| superuser | 0.6 → 0.4 | 2.7 → 2.8 | 15 → 15 | 60 → 63 |

## Where it is slower

On MySQL, the count of a `values()` or `distinct` list is slower up to 100k items:
2–3 ms at 10k, 15–17 ms at 100k. These lists get the permitted ids as a subquery,
as `&` refuses them. At 100k their first page is 7.5–8.6× faster, and from 500k items
their count is 6–8× faster. Every other time more than 1 ms slower is in a row that runs the same
SQL before and after: noise.

## Run it

The benchmark is skipped unless `PERMISSIBLE_BENCH` names a size:

```sh
PERMISSIBLE_BENCH=L PERMISSIBLE_BENCH_OUT=results.jsonl \
    uv run --all-extras pytest tests/benchmarks -s
# PostgreSQL (MySQL: mysql for postgresql, and your port):
PERMISSIBLE_BENCH=L DB_VENDOR=postgresql DB_PORT=5432 DB_USER=root \
    uv run --all-extras --group postgres pytest tests/benchmarks -s \
    --nomigrations --create-db
```

Each case prints one JSON line: the rows listed, a hash of the first page's ids,
and the two times. `PERMISSIBLE_BENCH_LABEL` names the code under test.
