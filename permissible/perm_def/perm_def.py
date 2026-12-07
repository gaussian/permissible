"""
`permissible` (a `neutron` module by Gaussian)
Author: Kut Akdogan & Gaussian Holdings, LLC. (2016-)
"""

import logging
import re
from contextlib import suppress
from typing import Any, Type, Optional, Callable, Sequence, Union

from django.apps import apps
from django.contrib.auth.models import PermissionsMixin
from django.core.exceptions import ValidationError
from django.db.models import BigIntegerField, Case, Exists, IntegerField, OuterRef, Q
from django.db.models import TextField, UUIDField, Value, When
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Cast, Coalesce, Concat, Lower, Replace
from django.db.models.lookups import Regex

from .base import BasePermDefObj, BasePermDef

logger = logging.getLogger(__name__)

# A JSON value names an object only as a well-formed id, else it is null (blank): a
# cast of it could fail (PostgreSQL) or match another id. The ";" ends the text, as
# some databases let "$" match before a final newline.
INT_ID, UUID_ID = r"^-?[0-9]{1,18};$", r"^[0-9a-f]{32};$"


class PermDef(BasePermDef):
    """
    A simple data structure to hold instructions for permissions configuration.

    This class allows defining permissions using short permission codes, object getters,
    and condition checkers. It supports both global and object-level permission checks.

    Examples:
        Define a permission that checks for "view" permission on the object's project's team
        `PermDef(["view"], obj_path="project.team")`

        Define a permission on the block whose id is in a JSON field, else behind a foreign key
        `PermDef(["view"], ("meta.block_id", "batch.block"), model_label="blocks.Block")`

        Define a permission that checks if the object is public
        `PermDef([], global_condition_checker=lambda o, u, c: o.is_public)`

        Define a permission that checks for "view" and "change" permissions and if the user is a superuser
        `PermDef(["view", "change"], condition_checker=lambda o, u: not o.is_public and u.is_superuser)`
    """

    def __init__(
        self,
        short_perm_codes: Optional[list[str]],
        obj_path: Optional[Union[str, Sequence[str]]] = None,
        *,
        obj_filter: Optional[tuple[str, str, Any]] = None,
        global_condition_checker: Optional[Callable[[object, object], bool]] = None,
        allow_blank: bool = False,
        model_label: Optional[str] = None,
    ):
        """
        Initialize.
        :param short_perm_codes: A list of short permission codes, e.g. ["view", "change"].
        :param obj_path: A string that is a path of attributes to get the object from the
        input object, excluding the initial class (e.g. "survey.project.team" for a Question
        model). If not provided, the input object will be used. If the first element is "_context",
        then we will try to get the object from the context that is also provided to the check.
        After any foreign keys, the path may name a JSONField followed by keys (e.g.
        "batch.meta.root"): the value at the last key is the id (e.g. integer or UUID) of an
        object of `model_label`. May be a sequence of paths: the first with an id is
        checked (precedence, not OR).
        :param obj_filter: A tuple of strings for additional filtering on the object in the format of (obj_attr, operator, needed_value)). Needed value can also be a path starting with "_context" to get the value from the context (e.g. ("project_id", "==", "_context.project_id")).
        :param global_condition_checker: A function/str that takes the user and additional
        context, and returns a boolean, which is AND'd with the result of user.has_perms to
        return whether permission is successful.
        :param allow_blank: If True, the object permission will pass if `obj_path` names no
        object (no valid id, or one whose object is gone), in lists too.
        :param model_label: A string that is the label of the model to be used in the permission
        check. If not provided, the model of the input object will be used. Required when
        `obj_path` starts with "_context." or runs into a JSON field.
        """
        self.short_perm_codes = short_perm_codes
        self.obj_filter = obj_filter
        self.global_condition_checker = global_condition_checker
        self.allow_blank = allow_blank
        self.model_label = model_label

        # Parse the obj_path
        # (if the first element is "_context", then we will try to get the object
        # from the context when it is provided to the check functions)
        self.obj_path = obj_path
        self.obj_paths = (
            (obj_path,) if isinstance(obj_path, str) else tuple(obj_path or ())
        )
        self.obj_path_chain = obj_path.split(".") if isinstance(obj_path, str) else []
        self.key_to_obj_in_context = None
        if self.obj_path_chain and self.obj_path_chain[0] == "_context":
            assert len(self.obj_path_chain) == 2, (
                f"If obj_path starts with '_context', it must have exactly one more key in the chain, got {self.obj_path_chain}"
            )
            assert self.model_label, (
                "If obj_path starts with '_context', model_label must be provided"
            )
            self.key_to_obj_in_context = self.obj_path_chain[1]
        assert isinstance(obj_path, str) or not any(
            path.startswith("_context.") for path in self.obj_paths
        ), "A '_context' obj_path cannot be one of a sequence of paths"

    def __repr__(self):
        """
        String representation of the permission definition.
        """
        return (
            f"PermDef(short_perm_codes={self.short_perm_codes}, "
            f"obj_path={self.obj_path}, "
            f"obj_filter={self.obj_filter}, "
            f"global_condition_checker={self.global_condition_checker}, "
            f"allow_blank={self.allow_blank}, "
            f"model_label={self.model_label})"
        )

    def check_global(
        self,
        obj_class: Type[BasePermDefObj],
        user: PermissionsMixin,
        context: Optional[dict] = None,
    ):
        """
        Check global permissions.
        """

        # Check the "condition checker" (and fail if it does not pass)
        if not self.check_global_condition(user=user, context=context):
            return False

        # Try to get the necessary object class
        if self.model_label or self.obj_path:
            obj_class = self._target(obj_class)

        # Fail if no object class
        if not obj_class:
            return False

        assert not self.obj_filter, (
            "Object filter not supported for global checks, check your ACTION_POLICIES"
        )

        # Actually check global permissions
        return self._check_perms(user=user, obj_class=obj_class)

    def check_obj(
        self,
        obj: BasePermDefObj,
        user: PermissionsMixin,
        context=None,
    ):
        """
        Check object permissions.
        """

        assert obj, "Object must be provided to check object permissions"
        assert self.obj_path or not self.model_label, (
            f"model_label ({self.model_label}) needs an obj_path for object checks"
        )

        # Check the "condition checker" (and fail if it does not pass)
        if not self.check_global_condition(user=user, context=context):
            return False

        # Get the necessary object, if not the current one
        # Get from context...
        if self.key_to_obj_in_context:
            assert context, "Context must be provided to get object from"
            obj_pk = context.get(self.key_to_obj_in_context)
            if not obj_pk:
                logger.debug(
                    "Permission check failed: no %s found in context",
                    self.key_to_obj_in_context,
                )
                return False
            obj_class = apps.get_model(self.model_label)
            try:
                obj = obj_class.objects.get(pk=obj_pk)
            except obj_class.DoesNotExist:
                logger.debug(
                    "Permission check failed: %s object with PK %s does not exist",
                    obj_class.__name__,
                    obj_pk,
                )
                return False

        # ...or get by following the attribute path from the input object
        elif self.obj_path:
            obj = self._find_obj(obj)

        # No object was discovered (i.e. via obj_path or context), which means
        # no more checks are possible. The question is whether to allow or deny...
        if self.key_to_obj_in_context or self.obj_path:
            if not obj or not obj.pk:
                # ...which depends on self.allow_blank
                return self.allow_blank

        # Check object conditions
        if not self._check_obj_filter(obj, context):
            return False

        # Actually check object permissions
        return self._check_perms(user=user, obj=obj)

    def filter_queryset(
        self,
        queryset,
        user: PermissionsMixin,
        context=None,
    ):
        """
        Filter a queryset down to permitted objects.
        """
        from guardian.shortcuts import get_objects_for_user

        # Check the "condition checker" (and fail if it does not pass)
        if not self.check_global_condition(user=user, context=context):
            return queryset.none()

        # Choose the appropriate model for permissions checking
        obj_class: Type[BasePermDefObj] = queryset.model

        # If obj_path is set, we need to change our model class by following the path
        obj_query_path = None
        if self.obj_path and not self.key_to_obj_in_context:
            # eg obj_path = "survey.project.team" for a Question model: obj_class
            # is Team, and obj_query_path is "survey__project__team_id"
            obj_class = self._target(obj_class)
            queryset, obj_query_path = self._alias_obj_pk(queryset, obj_class)
            # Get the queryset of all objects
            obj_queryset = obj_class.objects.all()

        # If obj_path is not set, we don't need to change our model class and can
        # use the original queryset
        else:
            obj_queryset = queryset

        # Apply the self.obj_filter
        obj_queryset = self._apply_obj_filter_to_queryset(obj_queryset, context)

        # In some cases we don't even need to check perms
        # If pre-check fails, return an empty queryset, but if it passes, continue
        # without doing perm checking (the reason we don't return immediately if
        # the pre-check succeeds is that we may still need to translate the
        # obj_queryset to the original model's queryset)
        perm_precheck = self._pre_check_perms()
        if perm_precheck is False:
            if not (obj_query_path and self.allow_blank):  # else blanks still pass
                return queryset.none()
            obj_queryset = obj_queryset.none()

        # Pre-check didn't give an auto-success or failure:
        # Filter down to the objects that pass permissions
        elif perm_precheck is None:
            perms = obj_class.get_permission_codenames(self.short_perm_codes, True)
            obj_queryset = get_objects_for_user(
                klass=obj_queryset,
                user=user,
                perms=perms,
                accept_global_perms=False,
            )

        # If obj_path is set, we need to translate this queryset to the original
        # model's queryset
        if self.obj_path:
            # Filter the original queryset down to the objects that pass permissions
            permitted = Q(**{f"{obj_query_path}__in": obj_queryset.values_list("pk")})
            if self.allow_blank:  # ...or that name no object
                permitted |= ~Exists(
                    obj_class.objects.filter(pk=OuterRef(obj_query_path))
                )
            queryset = queryset.filter(permitted)

        # Otherwise, we can just return the queryset we were manipulating
        else:
            queryset = obj_queryset

        return queryset

    def _target(self, obj_class: Type[BasePermDefObj]) -> Type[BasePermDefObj]:
        """The model of the object the paths name."""
        if self.model_label:
            return apps.get_model(self.model_label)
        target = obj_class.get_unretrieved_class(self.obj_paths[0])
        assert target, (
            f"obj_path {self.obj_paths[0]} leads to no model (it runs into a JSON "
            "field, or ends at a non-relation): model_label must name the model"
        )
        return target

    @staticmethod
    def _chain(model, path: str, target) -> dict:
        """`model.resolve_chain(path)`, asserting a foreign-key path leads to `target`."""
        chain = model.resolve_chain(path)
        final = chain["final_model_class"]
        assert "json_at" in chain or (
            final and (issubclass(final, target) or issubclass(target, final))
        ), f"obj_path {path} must lead to {target._meta.label}"
        return chain

    def _find_obj(self, obj: BasePermDefObj) -> Optional[BasePermDefObj]:
        """
        The object the first path with an id names, unretrieved (loaded for obj_filter),
        or None; with allow_blank, also None if it is gone.
        """
        target = self._target(obj.__class__)
        chains = [(p, self._chain(obj.__class__, p, target)) for p in self.obj_paths]
        pks = (self._read_pk(obj, path, chain, target) for path, chain in chains)
        pk = next((pk for pk in pks if pk is not None), None)
        if pk is None:
            return None
        # A malformed foreign-key id (request data) is not looked up: its check fails
        with suppress(ValueError, ValidationError):
            found = target.objects.filter(pk=pk)
            if self.obj_filter:
                return found.first()
            if self.allow_blank and not found.exists():
                return None
        return target(pk=pk)

    @staticmethod
    def _read_pk(obj: BasePermDefObj, path: str, chain: dict, target) -> Any:
        """The id `path` names on `obj`, or None. Loads no object on the way."""
        if "json_at" not in chain:
            return getattr(obj.get_unretrieved(path), "pk", None)

        # A JSON field (on obj, or on the object its foreign keys lead to)
        keys, at = path.split("."), chain["json_at"]
        if not at:
            value = getattr(obj, keys[0])
        elif holder := obj.get_unretrieved(".".join(keys[:at])):
            holders = holder.__class__.objects.filter(pk=holder.pk)
            value = holders.values_list(keys[at], flat=True).first()
        else:
            return None
        for key in keys[at + 1 :]:  # a non-dict on the way is blank
            value = value.get(key) if isinstance(value, dict) else None
        _, pattern, uuid = _json_id_rule(target)
        text = str(value).replace("-", "").lower() if uuid else str(value)
        if value is None or (pattern and not re.match(pattern, text + ";")):
            return None
        with suppress(ValidationError):
            return target._meta.pk.to_python(text)

    def _alias_obj_pk(self, queryset, target):
        """
        (queryset, lookup) giving each row's `target` id, that of the first path with
        one: the plain lookup for one foreign-key path (eg "survey__project__team_id").
        """
        exprs = []
        for path in self.obj_paths:
            chain = self._chain(queryset.model, path, target)
            if "json_at" in chain:  # read as _read_pk does
                lookup, _, key = path.rpartition(".")
                text = KeyTextTransform(key, lookup.replace(".", "__"))
                cast_to, pattern, uuid = _json_id_rule(target)
                if uuid:
                    text = Lower(Replace(text, Value("-"), output_field=TextField()))
                pk = Cast(text, cast_to)
                if pattern:
                    well_formed = Regex(
                        Concat(text, Value(";"), output_field=TextField()), pattern
                    )
                    pk = Case(When(well_formed, then=pk))
                chain["full_query_path"] = pk
            exprs.append(chain["full_query_path"])
        if len(exprs) == 1 and isinstance(exprs[0], str):
            return queryset, exprs[0]
        obj_pk = Coalesce(*exprs, Value(None), output_field=target._meta.pk)
        return queryset.alias(_permissible_obj_pk=obj_pk), "_permissible_obj_pk"

    def _check_obj_filter(
        self,
        obj: BasePermDefObj,
        context: Optional[dict] = None,
    ):
        if self.obj_filter:
            obj_attr, operator, _ = self.obj_filter
            needed_value = self._get_needed_value_for_obj_filter(context)
            obj_attr_chain = obj_attr.split(".")
            current_value = obj
            for attr in obj_attr_chain:
                current_value = getattr(current_value, attr)
            if operator == "==":
                if current_value != needed_value:
                    return False
            elif operator == "!=":
                if current_value == needed_value:
                    return False
            elif operator == ">":
                if current_value <= needed_value:
                    return False
            elif operator == "<":
                if current_value >= needed_value:
                    return False
            else:
                raise ValueError(f"Operator {operator} not supported")

        # Return True if there's no filter or if all checks pass
        return True

    def _apply_obj_filter_to_queryset(
        self,
        queryset,
        context: Optional[dict] = None,
    ):
        if self.obj_filter:
            obj_attr, operator, _ = self.obj_filter
            needed_value = self._get_needed_value_for_obj_filter(context)
            queryset_kwarg = obj_attr.replace(".", "__")
            if operator == "==":
                queryset = queryset.filter(**{queryset_kwarg: needed_value})
            elif operator == "!=":
                queryset = queryset.exclude(**{queryset_kwarg: needed_value})
            elif operator == ">":
                queryset = queryset.filter(**{queryset_kwarg + "__gt": needed_value})
            elif operator == "<":
                queryset = queryset.filter(**{queryset_kwarg + "__lt": needed_value})
            else:
                raise ValueError(f"Operator {operator} not supported")
        return queryset

    def _get_needed_value_for_obj_filter(
        self,
        context: Optional[dict] = None,
    ):
        if self.obj_filter:
            _, _, needed_value = self.obj_filter

            # If it's not a string, return it directly (handles numbers, booleans, etc)
            if not isinstance(needed_value, str):
                return needed_value

            # Otherwise, handle string values which might be context paths
            needed_value_chain = needed_value.split(".")
            if needed_value_chain[0] == "_context":
                assert context, "Context must be provided to get object from"
                current_value = context[needed_value_chain[1]]
                # Use getattr for the remaining path components (after context lookup)
                for key in needed_value_chain[2:]:
                    if hasattr(current_value, key):
                        current_value = getattr(current_value, key)
                    else:
                        current_value = current_value[key]
                return current_value
            else:
                # Regular string value (not a context path)
                return needed_value

    def _pre_check_perms(self):
        # If short_perm_codes is None, we cannot pass permissions
        if self.short_perm_codes is None:
            return False

        # If short_perm_codes is [] (empty), permissions WILL ALWAYS pass
        # (this is useful for objects that are always public, or when we
        # want to check a condition eg "is authenticated" earlier without
        # checking permissions)
        if len(self.short_perm_codes) == 0:
            return True

        return None

    def _check_perms(
        self,
        user: PermissionsMixin,
        obj_class: Optional[Type[BasePermDefObj]] = None,
        obj: Optional[BasePermDefObj] = None,
    ):
        assert obj or obj_class, "Either obj or obj_class must be provided"
        obj_class = obj_class or obj.__class__
        assert obj_class

        assert not obj or hasattr(obj, "pk"), "The object must have a primary key."

        # In some cases we don't even need to check perms
        perm_precheck = self._pre_check_perms()
        if perm_precheck is not None:
            return perm_precheck

        # Get full permission codenames
        perms = obj_class.get_permission_codenames(self.short_perm_codes, True)

        # Check perms (if obj is None, we are checking global perms)
        return user.has_perms(perms, obj)

    def get_obj_to_check(
        self,
        obj: Optional[BasePermDefObj],
    ) -> Optional[BasePermDefObj]:
        """
        Using the provided object and context, return the actual object for which we will
        be checking permissions.

        :param obj: Initial object, from which to find the object to check perms on
        :param context: Context dictionary for additional context
        :return: Object for which permissions will be checked
        """
        # Obj path is set (i.e. a chain of attributes)...
        if self.obj_path:
            assert obj, "Object must be provided to get object from"
            return self._find_obj(obj)

        # Getter function is not set - return the original object
        return obj

    def check_global_condition(self, user, context=None) -> bool:
        """
        Using the provided object, context, and user, perform the condition check
        for this `PermDef`, if one was provided.

        :param user: Authenticating user
        :param context: Context dictionary for additional context
        :return: Did check pass?
        """
        # No checker - check passes by default
        if not self.global_condition_checker:
            return True

        # Ryun checker function
        return self.global_condition_checker(user, context)

    def iter_perm_defs(self):
        """Yield myself so I acts like a 1-element collection."""
        yield self

    def __or__(self, other):
        """
        Overloaded | operator for combining permissions with OR logic.

        This allows for a more readable syntax when combining permission definitions:
        `perm1 | perm2` instead of `CompositePermDef([perm1, perm2], "or")`

        Args:
            other: Another PermDef instance to combine with this one

        Returns:
            CompositePermDef: A new composite with OR logic
        """
        from .composite import CompositePermDef

        if not isinstance(other, PermDef):
            return NotImplemented
        return CompositePermDef([self, other], "or")

    def __and__(self, other):
        """
        Overloaded & operator for combining permissions with AND logic.

        This allows for a more readable syntax when combining permission definitions:
        `perm1 & perm2` instead of `CompositePermDef([perm1, perm2], "and")`

        Args:
            other: Another PermDef instance to combine with this one

        Returns:
            CompositePermDef: A new composite with AND logic
        """
        from .composite import CompositePermDef

        if not isinstance(other, PermDef):
            return NotImplemented
        return CompositePermDef([self, other], "and")


# Shorthand alias for the class
p = PermDef


def _json_id_rule(model) -> tuple:
    """
    How a JSON value is read as an id of `model`: (field to cast it to, pattern it must
    match, or None for any, and whether it is a UUID, compared as 32 lowercase hex digits).
    """
    field = model._meta.pk
    while field.remote_field:  # a multi-table child's pk is its parent's
        field = field.target_field
    if isinstance(field, IntegerField):  # as bigint, no 18-digit cast overflows
        return BigIntegerField(), INT_ID, False
    if isinstance(field, UUIDField):
        return field, UUID_ID, True
    return field, None, False
