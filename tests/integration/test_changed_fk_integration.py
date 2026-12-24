"""
An action is checked on the record it would leave: a body that changes a foreign
key needs the action's own policy to pass on the new value too.
"""

import json
import uuid
from functools import cached_property

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import models
from django.http import QueryDict
from rest_framework import serializers
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory, force_authenticate
from rest_framework.viewsets import ModelViewSet

from permissible.models import PermissibleMixin, assign_short_perms
from permissible.perm_def import ALLOW_ALL, p
from permissible.perm_def.base import BasePermDef
from permissible.permissions import PermissiblePerms


class MoveTeam(PermissibleMixin, models.Model):
    class Meta:
        app_label = "tests"
        permissions = [("add_on_moveteam", "Can add on team")]


class MoveParent(PermissibleMixin, models.Model):
    team = models.ForeignKey(MoveTeam, on_delete=models.CASCADE)
    meta = models.JSONField(default=dict)

    class Meta:
        app_label = "tests"


class MoveLabel(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)

    class Meta:
        app_label = "tests"


class MoveItem(PermissibleMixin, models.Model):
    name = models.CharField(max_length=20)
    meta = models.JSONField(default=dict)
    team = models.ForeignKey(MoveTeam, null=True, on_delete=models.CASCADE)
    parent = models.ForeignKey(MoveParent, null=True, on_delete=models.CASCADE)
    label = models.ForeignKey(MoveLabel, null=True, on_delete=models.CASCADE)
    user = models.ForeignKey("auth.User", null=True, on_delete=models.CASCADE)
    request = models.ForeignKey(
        MoveLabel, null=True, on_delete=models.CASCADE, related_name="+"
    )
    photo = models.ImageField(null=True, width_field="photo_width")
    photo_width = models.IntegerField(null=True)
    defaulted = models.ForeignKey(
        MoveTeam, default=-1, null=True, on_delete=models.CASCADE, related_name="+"
    )

    policy = p(["change"], "team")  # each test may set its own

    class Meta:
        app_label = "tests"

    @cached_property
    def team_pk(self):
        return self.team_id

    @classmethod
    def get_policies(cls):  # no "create": the check must not need one
        actions = ("update", "partial_update", "move")
        return {
            "global": dict.fromkeys(actions, ALLOW_ALL),
            "object": {"retrieve": ALLOW_ALL, **dict.fromkeys(actions, cls.policy)},
        }


class MoveSubItem(MoveItem):
    class Meta:
        app_label = "tests"


class MoveProfile(PermissibleMixin, models.Model):
    item = models.OneToOneField(MoveItem, primary_key=True, on_delete=models.CASCADE)

    class Meta:
        app_label = "tests"


class MoveItemSerializer(serializers.ModelSerializer):
    team_id = serializers.PrimaryKeyRelatedField(
        source="team", queryset=MoveTeam.objects.all(), required=False, allow_null=True
    )
    name = serializers.CharField(required=False)

    class Meta:
        model = MoveItem
        fields = ["name", "team_id", "parent", "label", "user", "photo", "meta"]
        read_only_fields = ["photo"]


class MoveItemViewSet(ModelViewSet):
    queryset = MoveItem.objects.all()
    serializer_class = MoveItemSerializer

    @action(detail=True, methods=["post"])
    def move(self, request, pk=None):
        item = self.get_object()
        item.team_id = request.data.get("team") or request.data["team_id"]
        item.save()
        return Response()


ONLY_WHEN_CHANGED = p([], obj_filter=("team_id", "==", "_context.saved.team_id")) | p(
    ["add_on"], "team"
)


@pytest.fixture
def user(db):
    return get_user_model().objects.create_user("mover")


@pytest.fixture
def teams(user):
    """The item's team, another the user may change, and one they may not."""
    home, granted, other = (MoveTeam.objects.create() for _ in range(3))
    for team in (home, granted):
        assign_short_perms(["change"], user, team)
    return home, granted, other


@pytest.fixture
def item(teams):
    parent = MoveParent.objects.create(team=teams[0])
    home = {"team": teams[0], "parent": parent, "meta": {"team": teams[0].pk}}
    return MoveItem.objects.create(name="old", defaulted=None, **home)


@pytest.fixture
def send(user, item):
    def send(data, method="patch", format="json", query="", **actions):
        request = getattr(APIRequestFactory(), method)(f"/x/{query}", data, format)
        force_authenticate(request, user)
        actions = actions or {"patch": "partial_update", "put": "update"}
        response = MoveItemViewSet.as_view(actions, detail=True)(request, pk=item.pk)
        item.refresh_from_db()
        return response.status_code

    return send


# One foreign key, one id

TEAM = "tests.MoveTeam"
NO_IDS = ["", None, {}, {"id": 2}]


@pytest.mark.parametrize("form", [False, True])
@pytest.mark.parametrize(
    "data, team_id",
    [
        ({"team": 1, "team_id": 2}, PermissionDenied),
        ({"team_id": 2, "team": 1}, PermissionDenied),
        ({"team": 1, "team_id": "1"}, "1"),
        *[({"team": 1, "team_id": no_id}, "1") for no_id in NO_IDS],
        *[({"team_id": 1, "team": no_id}, "1") for no_id in NO_IDS],
        ({"team_id": ""}, ""),
    ],
)
def test_one_foreign_key_one_id(data, team_id, form):
    if form:
        data, sent = QueryDict(mutable=True), data
        data.update(sent)
    if team_id is PermissionDenied:
        with pytest.raises(PermissionDenied):
            MoveItem.make_obj_from_data(data)
    else:
        assert str(MoveItem.make_obj_from_data(data).team_id) == team_id


# An action is checked on the record it would leave


@pytest.mark.parametrize("method", ["patch", "put"])
@pytest.mark.parametrize("format", ["json", "multipart"])
def test_edit_moves_only_where_the_policy_passes(teams, item, send, method, format):
    home, granted, other = teams
    sent = {"name": "new", "team_id": other.pk}
    assert send(sent, method, format) == 403
    assert send({"team": granted.pk, "team_id": other.pk}, method, format) == 403
    assert (item.name, item.team_id) == ("old", home.pk)
    assert send({**sent, "team_id": home.pk}, method, format) == 200
    assert send({**sent, "team_id": granted.pk}, method, format) == 200
    assert (item.name, item.team_id) == ("new", granted.pk)


@pytest.mark.parametrize("format", ["json", "multipart"])
def test_create(teams, user, monkeypatch, format):
    policy = p(["change"], "team") & ONLY_WHEN_CHANGED  # on create, `saved` is new
    policies = {"global": {"create": ALLOW_ALL}, "object": {"create": policy}}
    monkeypatch.setattr(MoveItem, "get_policies", lambda: policies)
    view = MoveItemViewSet.as_view({"post": "create"}, perform_create=lambda s: None)
    home, granted, other = (team.pk for team in teams)
    for data, status in [
        ({"team_id": granted}, 201),
        ({"team_id": other}, 403),
        ({"team": home, "team_id": granted}, 403),  # two ids, each allowed
        ({"team": granted, "team_id": granted}, 201),
        ({"team": {"id": other}, "team_id": granted}, 201),
        ({"team_id": other, "team": {"id": granted}}, 403),
    ]:
        if format == "multipart" and isinstance(data.get("team"), dict):
            continue  # a form has no nested objects
        request = APIRequestFactory().post("/x/", data, format)
        force_authenticate(request, user)
        assert view(request).status_code == status, data


@pytest.mark.parametrize("cast", [int, str])
@pytest.mark.parametrize("format", ["json", "multipart"])
@pytest.mark.parametrize("operator, statuses", [("==", (201, 403)), ("!=", (403, 201))])
@pytest.mark.parametrize("in_query", [False, True])
def test_create_compares_ids_not_their_text(
    teams, user, monkeypatch, cast, format, operator, statuses, in_query
):
    home, granted, _ = teams
    needed = "_context.home" if in_query else home.pk  # text in a query
    policy = p([], obj_filter=("team_id", operator, needed))
    policies = {"global": {"create": ALLOW_ALL}, "object": {"create": policy}}
    monkeypatch.setattr(MoveItem, "get_policies", lambda: policies)
    view = MoveItemViewSet.as_view({"post": "create"}, perform_create=lambda s: None)
    for team, status in zip((home, granted), statuses):
        data = {"team_id": cast(team.pk)}
        request = APIRequestFactory().post(f"/x/?home={home.pk}", data, format)
        force_authenticate(request, user)
        assert view(request).status_code == status


@pytest.mark.parametrize("operator, mine, theirs", [("==", 200, 404), ("!=", 404, 200)])
def test_obj_filter_takes_an_object_for_its_id(
    teams, item, user, send, monkeypatch, operator, mine, theirs
):
    policy = p([], obj_filter=("user_id", operator, "_context.request.user"))
    policies = {"partial_update": policy, "retrieve": policy}
    policies = {"global": dict.fromkeys(policies, ALLOW_ALL), "object": policies}
    monkeypatch.setattr(MoveItem, "get_policies", lambda: policies)
    other = get_user_model().objects.create_user("other")
    for owner, status in [(user, mine), (other, theirs)]:
        MoveItem.objects.filter(pk=item.pk).update(user=owner)
        assert send({"name": "new"}) == status


def test_list_body_is_left_to_the_serializer(send):
    assert send([{"team_id": 1}]) == 400


def test_policy_of_a_custom_perm_def(teams, send, monkeypatch):
    class Always(BasePermDef):
        def check_obj(self, obj, user, context=None):
            return True

    for policy in (Always(), Always() & p(["change"], "team")):
        monkeypatch.setattr(MoveItem, "policy", policy)
        assert send({"name": "new"}) == 200


def test_custom_detail_action(teams, item, send, monkeypatch):
    policies = {"global": {"move": ALLOW_ALL}, "object": {"retrieve": ALLOW_ALL}}
    policies["object"]["move"] = MoveItem.policy  # its own, and no other action's
    monkeypatch.setattr(MoveItem, "get_policies", lambda: policies)
    home, granted, other = teams
    assert send({"team": other.pk}, "post", post="move") == 403
    assert item.team_id == home.pk
    assert send({"team": granted.pk}, "post", post="move") == 200
    assert item.team_id == granted.pk


def test_two_step_path(teams, item, send, monkeypatch):
    monkeypatch.setattr(MoveItem, "policy", p(["change"], "parent.team"))
    _, granted, other = teams
    to_other, to_granted = (MoveParent.objects.create(team=t) for t in (other, granted))
    assert send({"parent": to_other.pk}) == 403
    assert item.parent_id != to_other.pk
    assert send({"parent": to_granted.pk}) == 200
    assert item.parent_id == to_granted.pk


@pytest.mark.parametrize("in_body", ["team", "team_id"])
@pytest.mark.parametrize("in_policy", ["team", "team_id"])
def test_context_path(teams, item, send, monkeypatch, in_policy, in_body):
    policy = p(["change"], f"_context.{in_policy}", model_label="tests.MoveTeam")
    monkeypatch.setattr(MoveItem, "policy", policy)
    home, granted, other = teams
    # The query may satisfy the first check, but does not speak for the body
    query = f"?{in_policy}={granted.pk}"
    assert send({in_body: other.pk}, "post", query=query, post="move") == 403
    assert item.team_id == home.pk
    assert send({in_body: granted.pk}, "post", query=query, post="move") == 200
    assert item.team_id == granted.pk
    if in_body == in_policy:
        for bad in ("abc", {"id": 1}, 99999):
            assert send({in_body: bad}) == 403


def test_foreign_key_named_user_does_not_hide_the_user(item, user, send, monkeypatch):
    mine = p([], obj_filter=("user_id", "==", "_context.user.id"))
    monkeypatch.setattr(MoveItem, "policy", mine)
    item.user = user
    item.save()
    other = get_user_model().objects.create_user("other")
    assert send({"user": user.pk}) == 200
    assert send({"user": other.pk}) == 403
    by_me = p(
        [], "team", global_condition_checker=lambda u, c: c["user"] == c["request"].user
    )
    monkeypatch.setattr(MoveItem, "policy", by_me)
    assert send({"user": other.pk, "request": str(uuid.uuid4())}) == 200


def test_foreign_key_the_policy_does_not_use(teams, item, send):
    parent = MoveParent.objects.create(team=teams[2])
    label = MoveLabel.objects.create()
    assert send({"parent": parent.pk, "label": str(label.pk)}) == 200
    assert (item.parent_id, item.label_id) == (parent.pk, label.pk)


@pytest.mark.parametrize("format, empty", [("json", None), ("multipart", "")])
def test_clearing_a_foreign_key(teams, item, send, monkeypatch, format, empty):
    home, granted, other = teams
    policies = {
        p(["change"], "team"): 403,  # names no team, as on create
        ONLY_WHEN_CHANGED: 403,
        p([], obj_filter=("team_id", ">", 0)): 403,
        p([], obj_filter=("team_id", "<", 10**9)): 403,
        p(["change"], "team", allow_blank=True): 200,
        p(["change"], "parent.team"): 200,
    }
    for policy, status in policies.items():
        monkeypatch.setattr(MoveItem, "policy", policy)
        assert send({"team_id": empty}, format=format) == status
        assert item.team_id == (home.pk if status == 403 else None)
        MoveItem.objects.update(team=home)


@pytest.mark.parametrize("path", ["parent.team", "parent.meta.team"])
def test_clearing_a_foreign_key_uncovers_the_next_path(
    teams, item, send, monkeypatch, path
):
    policy = p(["change"], ("team", path), model_label="tests.MoveTeam")
    monkeypatch.setattr(MoveItem, "policy", policy)
    for team, status in [(teams[2], 403), (teams[1], 200)]:
        parent = MoveParent.objects.create(team=team, meta={"team": team.pk})
        assert send({"team_id": None, "parent": parent.pk}) == status
    # The team no longer comes from the saved parent either
    assert send({"parent": None}) == 403
    assert item.parent_id == parent.pk


@pytest.mark.parametrize("bad", ["abc", {"id": 1}, [1]])
def test_not_an_id(item, send, monkeypatch, bad):
    """The policy decides, as on create; one that passes leaves it to the serializer."""
    assert send({"label": bad}) == 400  # not used by the policy
    for policy, status in [
        (p(["change"], "team"), 403),
        (p(["change"], "team", allow_blank=True), 403),  # a slug would be saved
        (ONLY_WHEN_CHANGED, 403),
        (p([], obj_filter=("team_id", "!=", -1)), 403),
        (p([], obj_filter=("team_id", ">", -1)), 403),
        (p([]), 400),
    ]:
        monkeypatch.setattr(MoveItem, "policy", policy)
        assert send({"team_id": bad}) == status
    monkeypatch.setattr(MoveItem, "policy", p(["change"], "parent.team"))
    assert send({"parent": bad}) == 403
    for policy in (
        p([], "_context.label", model_label="tests.MoveLabel"),
        p([], obj_filter=("label.pk", "!=", -1)),
    ):
        assert not policy.check_obj(MoveItem(label_id=bad), None, {"label": bad})


@pytest.mark.parametrize(
    "body, policy",
    [
        ('{"team_id": 1e999}', p(["change"], "team")),
        ('{"team_id": 1e999}', p([], obj_filter=("team_id", "!=", -1))),
        ('{"parent": 1e999}', p(["change"], "parent.team")),
        ('{"parent": 1e999}', p([], obj_filter=("parent.team_id", "!=", -1))),
        ('{"meta": {"team": 1e999}}', p(["change"], "meta.team", model_label=TEAM)),
        ('{"team": 1e999}', p(["change"], "_context.team", model_label=TEAM)),
    ],
)
@pytest.mark.parametrize("method", ["patch", "post"])
def test_infinity_is_no_id(item, user, monkeypatch, body, policy, method):
    """JSON reads 1e999 as infinity, which int() refuses with an OverflowError."""
    actions = ("create", "partial_update")
    rules = {"retrieve": ALLOW_ALL, **dict.fromkeys(actions, policy)}
    policies = {"global": dict.fromkeys(actions, ALLOW_ALL), "object": rules}
    monkeypatch.setattr(MoveItem, "get_policies", lambda: policies)
    query = f"/x/?team={item.team_id}"  # so that an edit passes its first check
    request = getattr(APIRequestFactory(), method)(
        query, body, content_type="application/json"
    )
    force_authenticate(request, user)
    view = MoveItemViewSet.as_view({"patch": "partial_update", "post": "create"})
    detail = {"pk": item.pk} if method == "patch" else {}
    assert view(request, **detail).status_code == 403


def test_infinity_in_a_key_nothing_uses(item, user, monkeypatch):
    request = APIRequestFactory().patch(
        "/x/", '{"defaulted": 1e999}', content_type="application/json"
    )
    force_authenticate(request, user)
    view = MoveItemViewSet.as_view({"patch": "partial_update"})
    assert view(request, pk=item.pk).status_code == 200


@pytest.mark.parametrize(
    "path", ["team_id", "team.id", "team.pk", "parent.team_id", "parent.team.pk"]
)
def test_obj_filter_compares_ids_at_the_end_of_a_path(teams, item, path):
    home, granted, _ = teams
    for team, same in [(home, True), (granted, False)]:
        for needed in (team.pk, str(team.pk), team):
            for operator, passes in [("==", same), ("!=", not same)]:
                policy = p([], obj_filter=(path, operator, "_context.x"))
                assert policy.check_obj(item, None, {"x": needed}) is passes


@pytest.mark.parametrize("path", ["pk", "id"])
def test_obj_filter_compares_the_objects_own_id(item, path):
    for needed, same in [(str(item.pk), True), (item, True), (str(item.pk + 1), False)]:
        for operator, passes in [("==", same), ("!=", not same)]:
            policy = p([], obj_filter=(path, operator, "_context.x"))
            assert policy.check_obj(item, None, {"x": needed}) is passes


@pytest.mark.parametrize("path", ["pk", "item_id"])
def test_obj_filter_takes_an_object_whose_key_is_one_to_one(path):
    mine, other = MoveProfile(item_id=1), MoveProfile(item_id=2)
    for needed, same in [(mine, True), (MoveItem(pk=1), True), (other, False)]:
        for operator, passes in [("==", same), ("!=", not same)]:
            policy = p([], obj_filter=(path, operator, "_context.x"))
            assert policy.check_obj(mine, None, {"x": needed}) is passes


def test_obj_filter_where_a_package_wraps_the_foreign_key(monkeypatch):
    item = MoveItem(team_id="5")  # as django-model-utils' FieldTracker does
    monkeypatch.setattr(MoveItem, "team_id", property(lambda self: "5"))
    assert not p([], obj_filter=("team_id", "!=", 5)).check_obj(item, None)
    assert p([], obj_filter=("team_id", "==", 5)).check_obj(item, None)


def test_obj_filter_reads_the_new_id_as_the_database_would(teams, send, monkeypatch):
    not_other = p([], obj_filter=("team_id", "!=", teams[2].pk))
    assert not_other.check_obj(MoveItem(team_id=""), None)  # blank, as forms send it
    monkeypatch.setattr(MoveItem, "policy", not_other)
    assert send({"team_id": teams[1].pk}, format="multipart") == 200
    assert send({"team_id": teams[2].pk}, format="multipart") == 403


def test_same_uuid_spelled_differently_is_no_change(item, send, monkeypatch):
    item.label = MoveLabel.objects.create()
    item.save()
    same = p([], obj_filter=("label_id", "==", "_context.saved.label_id"))
    monkeypatch.setattr(MoveItem, "policy", same)
    assert send({"label": str(item.label_id).upper()}) == 200


@pytest.mark.parametrize("format", ["json", "multipart"])
def test_only_a_changed_foreign_key_is_checked_again(
    teams, item, send, monkeypatch, format
):
    checks = []
    count = p([], global_condition_checker=lambda u, c: checks.append(c) or True)
    monkeypatch.setattr(MoveItem, "policy", count)
    for data, expected in [
        ({"name": "new"}, 1),
        ({"team_id": teams[0].pk}, 1),
        ({"label": ""}, 1),  # already empty
        ({"meta": '{"note": 1}'}, 1),  # JSON that no path runs into
        # Building an item with a photo would open the file, to measure it
        ({"photo": "gone.jpg", "team_id": teams[0].pk}, 1),
        ({"team_id": teams[1].pk}, 2),
        ({"team_id": ""}, 2),
    ]:
        checks.clear()
        assert send(data, format=format) == 200
        assert len(checks) == expected


@pytest.mark.parametrize("format", ["json", "multipart"])
def test_json_field_a_path_runs_into(teams, item, send, monkeypatch, format):
    home, granted, other = teams
    paths = ("defaulted", "meta.team", "defaulted")
    policy = p(["change"], paths, model_label="tests.MoveTeam")
    monkeypatch.setattr(MoveItem, "policy", p(None) | policy | p(None))
    for meta, status in [
        ({"team": home.pk, "note": 1}, 200),
        ({"team": other.pk}, 403),
        ({"note": 1}, 403),
        ({}, 403),
        ({"team": granted.pk}, 200),
    ]:
        sent = meta if format == "json" else json.dumps(meta)
        assert send({"meta": sent}, format=format) == status
        assert (item.meta == meta) == (status == 200)


def test_json_in_the_name_of_a_file(teams, item, send, monkeypatch):
    # DRF reads a JSON field from the name of an uploaded file
    path = {"obj_path": "meta.team", "model_label": "tests.MoveTeam"}
    monkeypatch.setattr(MoveItem, "policy", p(["change"], allow_blank=True, **path))
    name = f"{{&quot;team&quot;: {teams[2].pk}}}"
    file = SimpleUploadedFile(name, b"x")
    assert send({"meta": file}, format="multipart") == 403


def test_null_foreign_key_is_trusted_only_on_a_loaded_record(
    teams, item, user, django_assert_num_queries
):
    policy = p(["change"], "team", allow_blank=True)
    in_json = p(["change"], "meta.team", model_label="tests.MoveTeam", allow_blank=True)
    MoveItem.objects.update(team=teams[2], meta={"team": teams[2].pk})
    # Django gives this one a database too, though its fields were never read
    built = MoveItem(pk=item.pk, parent=item.parent)
    assert not policy.check_obj(built, user) and not in_json.check_obj(built, user)
    MoveItem.objects.update(team=None)
    item.refresh_from_db()
    with django_assert_num_queries(0):
        assert policy.check_obj(item, user)


def test_superuser_needs_no_policy(teams, item, user, send, monkeypatch):
    user.is_superuser = True
    monkeypatch.setattr(MoveItem, "policy", None)
    assert send({"team_id": teams[2].pk}) == 200


def test_cached_property_is_read_again(teams, item, send, monkeypatch):
    at_home = p([], obj_filter=("team_pk", "==", teams[0].pk))
    monkeypatch.setattr(MoveItem, "policy", at_home)
    assert send({"team_id": teams[1].pk}) == 403


def test_parent_link_does_not_name_another_record(teams, user, monkeypatch):
    mine, theirs = (MoveSubItem.objects.create(name=n, defaulted=None) for n in "ab")
    in_place = p([], obj_filter=("pk", "==", theirs.pk))
    monkeypatch.setattr(MoveItem, "policy", in_place)
    view = MoveItemViewSet(action_map={"patch": "partial_update"}, detail=True)
    body = {"moveitem_ptr": mine.pk, "team_id": teams[2].pk}
    request = view.initialize_request(APIRequestFactory().patch("/x/", body, "json"))
    request.user = user
    assert PermissiblePerms().has_object_permission(request, view, theirs)


@pytest.mark.parametrize("team_id", [None, "abc", 99999, {"id": 1}])
def test_obj_filter_through_a_foreign_key_to_no_object(send, monkeypatch, team_id):
    through = p([], obj_filter=("team.pk", "!=", -1))
    monkeypatch.setattr(MoveItem, "policy", through)
    assert send({"team_id": team_id}) == 403


# `_context.saved`


def test_policy_only_when_the_foreign_key_changes(teams, item, user, send, monkeypatch):
    monkeypatch.setattr(MoveItem, "policy", ONLY_WHEN_CHANGED)
    home, granted, other = teams
    assert send({"name": "new"}) == 200  # no "add_on" on any team
    assert send({"name": "newer", "team_id": home.pk}) == 200
    assert send({"team_id": other.pk}) == 403
    assert item.team_id == home.pk
    assign_short_perms(["add_on"], user, granted)
    assert send({"team_id": granted.pk}) == 200
    assert item.team_id == granted.pk


def test_saved_path_through_a_null_foreign_key(teams, send, monkeypatch):
    names = ("parent.team_id", "==", "_context.saved.parent.team_id")
    monkeypatch.setattr(MoveItem, "policy", p([], obj_filter=names))
    assert send({"name": "new"}) == 200
    MoveItem.objects.update(parent=None)
    assert send({"name": "newer"}) == 403


def test_request_cannot_supply_saved(teams, item, send, monkeypatch):
    # The item as it is fails this policy, whatever the request says is saved
    locked = p([], obj_filter=("team_id", "!=", "_context.saved.team_id"))
    monkeypatch.setattr(MoveItem, "policy", locked)
    fake = {"team_id": teams[2].pk}
    assert send({"saved": fake}) == 403
    assert send({"saved": "1"}, format="multipart") == 403
    assert send({"name": "new"}, query="?saved=1") == 403
    monkeypatch.setattr(MoveItem, "policy", ONLY_WHEN_CHANGED)
    assert send({"saved": fake, "team_id": teams[2].pk}) == 403
    assert item.team_id == teams[0].pk
