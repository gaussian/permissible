`permissible` is a module to make it easier to configure object-level permissions,
and to help unify the different places performing permissions checks (including DRF
and Django admin) to create a full permissions check that can work without any
further architectural pondering.

It is built on top of django-guardian but can be easily configured for other
object-level libraries.


# Introduction

This module allows us to define permission requirements in our Models
(similarly to how django-rules does it in Model.Meta). Given that different
view engines (e.g. DRF vs Django's admin) have different implementations for
checking permissions, this allows us to centralize the permissions
configuration and keep the code clear and simple. This approach also allows
us to unify permissions checks across both Django admin and DRF (and indeed
any other place you use PermissibleMixin).

# Installation

1. Install the package (use of `django-guardian` is optional but needed for most Features below):
   ```sh
   pip install permissible               # Django, djangorestframework
   pip install permissible[guardian]     # Same + django-guardian, djangorestframework-guardian
   ```

2. If using `django-guardian`, make sure to add the `ObjectPermissionsBackend` to your `AUTHENTICATION_BACKENDS` (otherwise enable object permissions in your own desired way):
    ```
    AUTHENTICATION_BACKENDS = (
        'django.contrib.auth.backends.ModelBackend',  # default
        'guardian.backends.ObjectPermissionBackend',
    )
    ```


# Features

## Feature 1: Consistent, policy-based permissions configuration

In its simplest form, `permissible` can be used just for its permissions
configuration. This has no impact on your database, and does not rely on any
particular object-level permissions library. (It does require one; we prefer
django-guardian.)

Here, we add the `PermissibleMixin` to each model we want to protect, and
define policies for ach that define what permissions are needed for each action
that is taken on an object in the model (e.g. a "retrieve" action on a "survey").

Policies are defined in a `policies.py`, in a dict called `ACTION_POLICIES`, eg:
```
ACTION_POLICIES = {
    "surveys.Survey": {
        "global": {
            "create": NO_RESTRICTION,
            "retrieve": NO_RESTRICTION,
            ...
        },
        "object": {
            "create": NO_RESTRICTION,
            "retrieve": p(["view"]),
            ...
        },
    }
}
```

Every action must have an explicit policy — if a request resolves to an action
with no policy defined, permission is denied and an assertion is raised (a
deliberate guardrail against forgetting to configure an action).

The one exception is DRF's implicit `"metadata"` action, which DRF sets for
every `OPTIONS` request on every ViewSet. It never corresponds to a policy, so
it is **denied by default** (returning `403`, and logging a warning) rather than
raising. If you want `OPTIONS`/introspection to work for a model, opt in by
defining an explicit `"metadata"` policy for it, e.g.:
```
ACTION_POLICIES = {
    "surveys.Survey": {
        "global": {
            ...
            "metadata": NO_RESTRICTION,  # or IS_AUTHENTICATED, etc.
        },
        ...
    }
}
```

With the permissions configured, now we can force different views to use them:
- If you would like the permissions to work for API views (via
`django-rest-framework`): Add `PermissiblePerms` to the `permission_classes` for
the viewsets for our models
- If you would like the permissions to work in the Django admin: Add
`PermissibleAdminMixin` to the admin classes for our models

That's it. Actions are now protected by permissions checks. But there is no easy
way to create the permissions in the first place. That's where the next two
features come in.


## Feature 2: Simple, role-based permissions assignment using "domain" models (RBAC)

The `permissible` library can also help automatically assign permissions based on
certain "domain" models. The domain model is the model we should check permissions
against. For instance, the domain model for a "project file" might be a "project",
in which case having certain permissions on the "project" would confer other
permissions for the "project files", even though no specific permission exists
for the "project file". Loosely speaking, a domain "owns" other models. The concept of
"domains" is fairly consistent in RBAC.

Of course, it's easy to link a "project" to a "project file" through a foreign key.
But `permissible` solves the problem of tying this to the Django `Group` model,
which is what we use for permissions, according to **roles**.
Each resulting `Group` (managed on the backend) corresponds to a single role.

To accomplish this, `permissible` provides 3 base model classes that you should use:
1. **`PermDomain`**: Make the domain model (e.g. `Team`) derive from `PermDomain`
2. **`PermDomainRole`**: Create a new model that derives from `PermDomainRole`
and has a `ForeignKey` to the domain model - and defines `ROLE_DEFINITIONS`
3. **`PermDomainMember`**: Create a new model that derives from `PermDomainMember`
and has a `ForeignKey` to the domain model (this model automatically adds and
removes records when a user is a member of the appropriate `PermDomainRole`)

Then, set up the `ACTION_POLICIES` appropriately. For instance, for a model class
"surveys.Survey" owned by its Survey.project.team, we might have the following:
```
ACTION_POLICIES = {
    "surveys.Survey": {
        "global": {
            "create": NO_RESTRICTION,
            "retrieve": NO_RESTRICTION,
            ...
        },
        "object": {
            "create": p(["add_on"], "project.team"),
            "retrieve": p(["view_on"], "project.team"),
            ...
        },
    }
}
```

You can adjust `ACTION_POLICIES` to incorporate checking of the domain model for
permissions. See the documentation for `PermDef` and
`PermissibleMixin.has_object_permissions` for info and examples.

Data paths (request data lookup)

If your object-level checks need to validate permissions based on values
coming from the request body (for example when creating objects), you can
specify a `data_paths` mapping in `ACTION_POLICIES`. This lets the
permission system extract nested keys from `request.data` and build dummy
objects for object-level permission checks. `PermissiblePerms` will use the
`data_paths` entry for the current action when a non-detail action (e.g.
`create`) includes request data.

Example:

```
ACTION_POLICIES = {
  "surveys.Survey": {
    "data_paths": {
      # For the create action, use request.data['survey'] as the object data
      "create": "survey",
      # Or to read a nested value: request.data['payload']['survey']
      "batch_create": "payload.survey",
    },
    "object": {
      "create": p(["add_on"], "project.team"),
      "retrieve": p(["view_on"], "project.team"),
      ...
    },
  },
}
```

Behavior:
- When `PermissiblePerms.has_permission` sees a non-detail action with
  `request.data`, it will look up `data_paths[action]`. If present it will
  pull that nested portion of the payload and pass it to
  `Model.make_objs_from_data(...)` to build dummy model instances. Those
  instances are then checked using the object-level `PermDef` rules (same as
  for detail actions).

If no `data_paths` entry exists for the action, the entire `request.data` is
used as input to `make_objs_from_data`, which is the previous/default
behavior.

Remember: `PermDomain` is the core model on which roles are defined (eg Project or
Team) and `PermDomainRole` is the model that represents a single role (and
therefore a single Django `auth.Group`) for a single `PermDomain` - eg Team Admins.
The `PermDomainRole.ROLE_DEFINITIONS` defines what object permissions will be
given to each role/group for every `PermDomain`.

You can also use `PermDomainAdminMixin` to help you manage the `PermDomain` records
and the subsequent role-based access control:

![RBAC admin](admin_1.png)


## Feature 3: Assignment on record creation

`permissible` can automatically assign object permissions on object creation,
through use of 3 view-related mixins:
- `admin.PermissibleObjectAssignMixin` (for admin classes - give creating user all
permissions)
- `serializers.PermissibleObjectAssignMixin` (for serializers - give creating user
all permissions)
- `serializers.PermDomainObjectAssignMixin` (for serializers for domain models
like "Team" or "Project - add creating user to all domain model's Groups)

NOTE: this feature is dependent on django-guardian, as it uses the `assign_perm`
shortcut. Also, `admin.PermissibleObjectAssignMixin` extends the
`ObjectPermissionsAssignmentMixin` mixin from djangorestframework-guardian.


# Core concepts

## PermissibleMixin:

- Add `PermissibleMixin` to any model you want to protect
- Define `ACTION_POLICIES` in `policies.py` for each app, where each key is the
  full model label (eg `accounts.User`), see example above
  - Remember that (just like Django's permission checking normally) both global
    and object permissions must pass
  - Both `"global"` and `"object"` keys use the same format: a map of actions
    to a list of `PermDef` objects
  - Actions are the same as those defined by DRF (for convenience):
    `create`, `retrieve`, `update`, `partial_update`, `destroy`, and any others
    you want to define and check later (`list` uses `retrieve` permissions
    by default but can also define its own if needed)
- With `PermissiblePerms`, an action on a record is checked on the record it would
  leave: if the request body changes or clears a foreign key, the action's own object
  policy must pass on the record as it is **and** as the body would make it, or the
  request is refused. This holds for every detail action, custom ones too.
  - The body is read by model field name (`team` or `team_id`), at its top level,
    even where the serializer ignores the field. So do not let a policy pass on a
    read-only foreign key alone: in `p([], obj_filter=("owner_id", ...)) | p(["change"], "team")`
    a body can name the caller as `owner` to move the record to any team. For edits, `&`
    that policy with `p([], obj_filter=("owner_id", "==", "_context.saved.owner_id"))`;
    for create, leave the owner out of it.
  - The body is applied to every object the view passes to `check_object_permissions`,
    a related one too. To check a related object as it is, call
    `related.has_object_permission(request.user, self.action, make_context_from_request(request))`
    (from `permissible.utils.views`).
  - Two different ids for one foreign key are refused with a 403, on create too.
  - Clearing a foreign key fails a policy that needs the object it named, unless
    that has `allow_blank=True`.
  - A value that is not an id (a slug, a nested object) fails a policy that uses the
    foreign key, on create too, even if it names the same object. The exception is a
    text primary key: there any such value reads as the id of an object that does not
    exist, which passes with `allow_blank=True` or a `!=` filter. Use neither if the
    serializer accepts anything but ids.
  - A JSON field is checked like a foreign key if the policy's `obj_path` runs into it.
- See below for `PermDef` explanation


## PermDef

- A simple data structure to hold permissions configuration.
- Each `PermDef` is defined with the following:
    - `short_perm_codes`: A list of short permission codes, e.g. ["view", "change"]
    - `obj_path`: An optional string path (e.g. "project.team") from the original object to
      a **potentially different** object on whom we will actually check permissions.
      (For instance if you want to check a related parent object to determine whether
      the user has access to the child object. This is critical for PermDomain behavior.)
        - After any foreign keys, the path may run into a `JSONField` and on through
          its keys, not array indexes (e.g. "batch.meta.execution.root"): the value
          at the last key is the id of an object of the model `model_label` names,
          as its exact text (`5`, `"5"`, `str(uuid)`). Anything else there (`"1abc"`,
          `true`, `""`, an uppercase UUID) names no object. Lists match a JSON id to
          a UUID primary key on PostgreSQL only.
        - It may also be a sequence of paths. The first path with a value is the one
          checked, even if it names no object: precedence, not OR. E.g.
          `p(["view"], ("meta.execution.root", "batch.root"), model_label="app.Root")`
    - `allow_blank`: If `True`, the check passes when `obj_path` (through the object,
      not `_context`) names no object: no value, a JSON value that is no id, or the id of
      an object that no longer exists. This holds for single objects and in lists
      (`PermissibleFilter`). A foreign key given a value that is no id fails, except
      where ids are text.
    - `global_condition_checker`: An ADDITIONAL check, on top of the usual
      permissions-checking (`user.has_perms`). Is passed the user instance and the
      context object (by default, the values inside the `request` object)
    - `obj_filter`: A tuple of `(attr, operator, needed_value)` to further check the
      object - e.g. `("is_public", "==", True)`. For `PermissibleFilter`, this is
      also used to filter the queryset down to permitted objects.
        - `needed_value` may be a path into the context. `_context.saved` is the
          record before the action, so a policy can ask for a permission only when a
          foreign key changes (a request cannot supply `saved`):
          `p([], obj_filter=("team_id", "==", "_context.saved.team_id")) | p(["add_on"], "team")`.
          Alone this lets anyone make an edit that keeps the team: `&` it with the
          permission that every edit needs.
        - Use `_context.saved` for actions on a saved record only. On create it is the
          new object itself, so the filter above always passes; lists have no `saved`.
    - `model_label`: A fully qualified model label to use a different model class
      for checks. Required if the `obj_path` points to the context
      (e.g. `obj_path="_context.team_id"`, to check permissions based on what is
      inside the request object), or its first path runs into a JSON field. With
      foreign-key paths it may be given, and they must lead to that model.
- PermDef objects can be combined with each other, either with `|` or `&` - e.g.
  `PermDef(["view"]) | PermDef(["custom_perm"])`. In lists the children's
  filters combine into one WHERE, so the result still takes `.filter()`,
  `.order_by()`, `.count()` and slicing.


# Example flow

- The application has the following models:
    - `User` (inherits Django's base abstract user model)
    - `Group` (Django's model)
    - `Team` (inherits `PermDomain`)
    - `TeamGroup` (inherits `PermDomainRole`)
    - `TeamUser` (inherits `PermDomainMember`)
    - `TeamInfo` (contains a foreign key to `Team`)
   
### Create a team
 - A new team is created (via Django admin), which triggers the creation of appropriate
 groups and assignment of permissions:
    - `Team.save()` creates several `TeamGroup` records, one for each possible role
    (e.g. member, owner)
    - For each `TeamGroup`, the `save()` method triggers the creation of a new `Group`,
    and assigns permissions to each of these groups, in accordance with
    `PermDomainRole.role_definitions`:
        - `TeamGroup` with "Member" role is given no permissions
        - `TeamGroup` with "Viewer" role is given "view_team" permission
        - `TeamGroup` with "Contributor" role is given "contribute_to_team" and "view_team"
        permissions
        - `TeamGroup` with "Admin" role is given "change_team", "contribute_to_team" and
        "view_team" permissions
        - `TeamGroup` with "Owner" role is given "delete", "change_team", "contribute_to_team"
        and "view_team" permissions
        - (NOTE: this behavior can be customized)
    - Note that no one is given permission to create `Team` to begin with - it must have
    been created by a superuser or someone who was manually given such permission in the admin

### Create a user
- A new user is created (via Django admin), and added to the relevant groups (e.g. members, admins)
- A `TeamUser` record is added automatically when this user joins those groups.
  Note that if the user is removed from ALL of those groups for this `Team`, they will
  automatically have their `TeamUser` record removed.

### Edit a team-related record
- The user tries to edit a `TeamInfo` record, either via API (django-rest-framework) or Django
 admin, triggering the following checks:
    - View/viewset checks global permissions
    - View/viewset checks object permissions:
        - Checking object permission directly FAILS (as this user was not given any permission for
        this object in particular)
        - Checking permission for domain object (i.e. team) SUCCEEDS if the user was added to the
        correct groups

### Create a team-related record
- The user tries to create a `TeamInfo` record, either via API (django-rest-framework) or Django
 admin, triggering the following checks:
    - View/viewset checks global permissions
    - View/viewset checks creation permissions:
        - Checking object permission directly FAILS as this object doesn't have an ID yet, so
        can't have any permissions associated with it
        - Checking permission for domain object (i.e. team) SUCCEEDS if the user was added to the
        correct groups
    - View/viewset does not check object permission (this is out of our control, and makes sense
    as there is no object)
