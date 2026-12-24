"""
`permissible` (a `neutron` module by Gaussian)
Author: Kut Akdogan & Gaussian Holdings, LLC. (2016-)
"""

from __future__ import annotations

import logging
from contextlib import suppress
from copy import copy
from typing import TYPE_CHECKING, Type

from django.core.exceptions import ValidationError
from django.http import Http404
from rest_framework import exceptions, permissions

from permissible.utils.views import CheckViewConfigMixin, make_context_from_request

if TYPE_CHECKING:
    from permissible.models import PermissibleMixin

logger = logging.getLogger(__name__)


class PermissiblePerms(CheckViewConfigMixin, permissions.DjangoModelPermissions):
    """
    Restricts DRF access to on an object using advanced configuration.

    Models that are to be protected in this way should use `PermissibleMixin`, and
    the necessary permissions should be configured using
    `policies.ACTION_POLICIES[<model_label>]`.

    Must pass global AND object permissions.

    Requires use of an object-level permissions library/schema such as
    django-guardian.

    NOTE: much is copied from `permissions.DjangoObjectPermissions`.
    """

    def has_permission(self, request, view):
        """
        Global permissions check (i.e. not object specific). Runs for all
        actions.

        Return `True` if permission is granted, `False` otherwise.

        All permissions checks (including this) must pass for permission to
        be granted.
        """

        if getattr(view, "action_map", None) and view.action is None:  # unmapped
            raise exceptions.MethodNotAllowed(request.method)

        # Workaround to ensure DjangoModelPermissions are not applied to the
        # root view when using DefaultRouter. Must run before `_queryset()`,
        # which asserts the view has a queryset (APIRootView has none).
        if getattr(view, "_ignore_model_permissions", False):
            return True

        # We require PermissibleFilter to be used on the view
        queryset = self._queryset(view)
        self._check_view_config(view, queryset)

        assert getattr(request, "user", None), (
            "User object must be available in request for PermissiblePerms"
        )

        model_class: Type[PermissibleMixin] = queryset.model
        perm_check_kwargs = {
            "user": request.user,
            "action": view.action,
            "context": make_context_from_request(request),
        }

        # Check if user has permission to do this action on this model type
        if not model_class.has_global_permission(**perm_check_kwargs):
            logger.debug(
                "Global permission denied for user=%s, model=%s, action=%s",
                request.user,
                model_class.__name__,
                view.action,
            )
            return False

        # Global permission check suceeeded - but now do additional checks for
        # certain non-detail actions (i.e. actions that do not have an instance,
        # and so will not call `has_object_permission` below).
        # We only do this for "create" actions (or similar, where there there is
        # request.data). We do NOT do it for "list" actions, as these are
        # expected to be filtered by the filter backend.

        if not self.is_detail_view(view) and request.data:
            # We must create a dummy object from request data and pass it into
            # `has_object_permission`, as this function will normally not be called
            # NOTE: multiple objects are allowed, hence the list of objects checked
            # NOTE: sometimes the path to the data is provided
            data = request.data

            # Transform the request data based on the data_paths config
            data_path_config = model_class.get_data_path(view.action)
            if data_path_config:
                if isinstance(data_path_config, dict):
                    data_path = data_path_config.get("path")
                    transform_flat_list_with_key = data_path_config.get(
                        "transform_flat_list_with_key"
                    )
                    if not isinstance(transform_flat_list_with_key, str):
                        transform_flat_list_with_key = None
                elif isinstance(data_path_config, str):
                    data_path = data_path_config
                    transform_flat_list_with_key = None
                else:
                    data_path = None
                if data_path:
                    data = model_class.get_nested_key(data, data_path)
                    if (
                        transform_flat_list_with_key
                        and isinstance(data, list)
                        and all(isinstance(item, str) for item in data)
                    ):
                        # Special case - make into primary keys
                        data = [{transform_flat_list_with_key: item} for item in data]

            # Check permissions on an (unsaved) object created from each item in the data
            return all(
                self.has_object_permission(request=request, view=view, obj=o)
                for o in model_class.make_objs_from_data(data)
            )

        return True

    def has_object_permission(self, request, view, obj: PermissibleMixin):
        """
        Object-specific permissions check. Runs for any actions where the
        primary key is present (e.g. "retrieve", "update", "destroy").

        On a detail action whose body changes or clears a foreign key (or a JSON
        field that names the object to check), the action's policy must pass twice:
        on the record as it is, and as the body would make it.

        Return `True` if permission is granted, `False` otherwise.

        All permissions checks (including this AND `has_permission` above)
        must pass for permission to be granted.
        """

        assert getattr(request, "user", None), (
            "User object must be available in request for PermissiblePerms"
        )

        queryset = self._queryset(view)
        model_cls = queryset.model
        user = request.user
        context = make_context_from_request(request)
        after = copy(obj)  # before a policy fills its cached properties

        # Check if user has permission to do this action on this object
        if not obj.has_object_permission(
            user=user, action=view.action, context=context
        ):
            # PERMISSION CHECK FAILED
            logger.debug(
                "Object permission denied for user=%s, obj=%s (id=%s), action=%s",
                user,
                obj.__class__.__name__,
                obj.pk if hasattr(obj, "pk") else "N/A",
                view.action,
            )

            # If user is not authenticated, then return False to raise a 403
            # (instead of 404 per the logic below)
            if not user.is_authenticated:
                return False

            # If the user does not have permissions we need to determine if
            # they have read permissions to see 403, or not, and simply see
            # a 404 response
            # NOTE: object MUST EXIST for a 404 to be thrown (might not be the case,
            # e.g. if we're checking during "create" action)

            if obj._state.adding:
                return False

            if view.action in ("retrieve",):
                # Read permissions already checked and failed, no need
                # to make another lookup.
                raise Http404

            if not obj.has_object_permission(
                user=user, action="retrieve", context=context
            ):
                raise Http404

            # Has read permissions.
            return False

        data = request.data
        if not (self.is_detail_view(view) and data and isinstance(data, dict)):
            return True
        # What names an object: a foreign key, or a JSON field some obj_path runs into
        policy = obj.get_object_perm_def(view.action)  # a superuser needs none
        perm_defs = policy.iter_perm_defs() if policy else ()
        roots = {path.split(".")[0] for perm in perm_defs for path in perm.obj_paths}
        changed = {}
        for f in obj._meta.concrete_fields:
            keys = {f.name, f.attname} & data.keys()
            is_fk = f.is_relation and not f.remote_field.parent_link
            if not keys or not (is_fk or f.name in roots):
                continue
            sent = copy(data)  # the copy of a form is a form, whose JSON is parsed
            for key in data.keys() - keys:
                del sent[key]
            new = getattr(obj.make_obj_from_data(sent), f.attname) or None
            with suppress(OverflowError, ValidationError):  # the policy decides
                new = f.to_python(new)
            if new != (getattr(obj, f.attname) or None):
                setattr(after, f.attname, new)
                changed[f.name] = changed[f.attname] = new
        # `user` after `changed`: a foreign key named "user" must not hide the user
        context.update(changed, request=request, user=user, saved=obj)
        return not changed or after.has_object_permission(user, view.action, context)
