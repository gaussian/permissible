"""
`permissible` (a `neutron` module by Gaussian)
Author: Kut Akdogan & Gaussian Holdings, LLC. (2016-)
"""

import logging
from contextlib import suppress
from typing import Any, Type, Optional, Callable, Sequence, Union

from django.apps import apps
from django.contrib.auth.models import PermissionsMixin
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db.models import Exists, F, Model, OuterRef, Q, TextField, Value
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Cast, Coalesce

from .base import BasePermDefObj, BasePermDef

# What Django raises for a value that is no id (OverflowError: infinity)
NOT_AN_ID = (OverflowError, TypeError, ValueError, ValidationError)

logger = logging.getLogger(__name__)


class PermDef(BasePermDef):
    """
    A simple data structure to hold instructions for permissions configuration.

    This class allows defining permissions using short permission codes, object getters,
    and condition checkers. It supports both global and object-level permission checks.

    Examples:
        Define a permission that checks for "view" permission on the object's project's team
        `PermDef(["view"], obj_path="project.team")`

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
        It may end in a JSONField's keys (e.g. "batch.meta.root": the exact text of the id of
        a `model_label` object), or be a sequence of paths: the first with a value is checked.
        :param obj_filter: A tuple of strings for additional filtering on the object in the format of (obj_attr, operator, needed_value)). Needed value can also be a path starting with "_context" to get the value from the context (e.g. ("project_id", "==", "_context.project_id")).
        :param global_condition_checker: A function/str that takes the user and additional
        context, and returns a boolean, which is AND'd with the result of user.has_perms to
        return whether permission is successful.
        :param allow_blank: If True, the object permission passes if `obj_path` names no object.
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
            obj_class = self._get_obj_class(obj_class)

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
            except (ObjectDoesNotExist, *NOT_AN_ID):
                logger.debug(
                    "Permission check failed: no %s object with PK %s",
                    obj_class.__name__,
                    obj_pk,
                )
                return False

        # ...or get by following the attribute path from the input object
        elif self.obj_path:
            try:
                obj = self._find_obj(obj)
            except NOT_AN_ID:
                return False  # not an id, but a serializer may take it (a slug)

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
            obj_class = self._get_obj_class(obj_class)
            queryset, obj_query_path, obj_key = self._alias_obj_pk(queryset, obj_class)
            # Get the queryset of all objects
            obj_queryset = obj_class.objects.all()

        # If obj_path is not set, we don't need to change our model class and can
        # use the original queryset
        else:
            obj_queryset = queryset.all()  # a view may pass a Manager

        # Apply the self.obj_filter
        obj_queryset = self._apply_obj_filter_to_queryset(obj_queryset, context)

        # In some cases we don't even need to check perms
        # If pre-check fails, return an empty queryset (with allow_blank, only the rows
        # that name no object), but if it passes, continue
        # without doing perm checking (the reason we don't return immediately if
        # the pre-check succeeds is that we may still need to translate the
        # obj_queryset to the original model's queryset)
        perm_precheck = self._pre_check_perms()
        if perm_precheck is False:
            if not (obj_query_path and self.allow_blank):
                return queryset.none()
            obj_queryset = obj_queryset.none()

        # Pre-check didn't give an auto-success or failure:
        # Filter down to the objects that pass permissions
        elif perm_precheck is None:
            perms = obj_class.get_permission_codenames(self.short_perm_codes, True)
            if not user.is_superuser:  # guardian gives a superuser every object
                # One perm: pass the base manager, not the queryset, which guardian
                # matches row by row as text; `&` its WHERE (PostgreSQL misjudges pk__in)
                one = len(perms) == 1
                permitted = get_objects_for_user(
                    klass=obj_class._base_manager if one else obj_queryset,
                    user=user,
                    perms=perms,
                    accept_global_perms=False,
                )
                if not one:
                    obj_queryset = permitted
                elif obj_queryset._fields is None and not obj_queryset.query.distinct:
                    # else `&` takes the base manager's order; a distinct one raises here
                    obj_queryset &= permitted.order_by()
                else:  # `&` refuses values() and distinct querysets
                    obj_queryset = obj_queryset.filter(pk__in=permitted.values("pk"))

        # If obj_path is set, we need to translate this queryset to the original
        # model's queryset
        if self.obj_path:
            # Filter the original queryset down to the objects that pass permissions
            ids = obj_queryset.values_list(obj_key)
            permitted = Q(**{f"{obj_query_path}__in": ids})
            if self.allow_blank:  # or names no object
                objs = obj_class.objects.alias(_obj_key=obj_key)
                permitted |= ~Exists(objs.filter(_obj_key=OuterRef(obj_query_path)))
            queryset = queryset.filter(permitted)

        # Otherwise, we can just return the queryset we were manipulating
        else:
            queryset = obj_queryset

        return queryset

    def _get_obj_class(self, obj_class: Type[BasePermDefObj]) -> Type[BasePermDefObj]:
        """The model of the object the paths name; asserts each path leads to it."""
        if self.model_label:
            target = apps.get_model(self.model_label)
        else:
            target = obj_class.get_unretrieved_class(self.obj_paths[0])
            assert target, (
                f"obj_path {self.obj_paths[0]} leads to no model: model_label?"
            )
        for path in [] if self.key_to_obj_in_context else self.obj_paths:
            chain = obj_class.resolve_chain(path)
            final = target if "json_at" in chain else chain["final_model_class"]
            assert final and (issubclass(final, target) or issubclass(target, final)), (
                f"obj_path {path} must lead to {target._meta.label}"
            )
        return target

    def _find_obj(self, obj: BasePermDefObj) -> Optional[BasePermDefObj]:
        """The object the first path with a value names. None if a JSON value is no
        id, or if the object is gone (with allow_blank). A foreign key that is no id
        raises."""
        target = self._get_obj_class(obj.__class__)
        with suppress(ObjectDoesNotExist):
            pks = (self._read_pk(obj, path, target) for path in self.obj_paths)
            pk = next((pk for pk in pks if pk is not None), None)
            found = target.objects.filter(pk=pk)  # raises if pk is no id
            if pk is None or (self.allow_blank and not found.exists()):
                return None
            return found.first() if self.obj_filter else target(pk=pk)
        return None

    @staticmethod
    def _read_pk(obj: BasePermDefObj, path: str, target: Type[BasePermDefObj]) -> Any:
        """The id `path` names on `obj`, or None if it holds no value."""
        chain = obj.resolve_chain(path)
        if "json_at" not in chain:
            return getattr(obj.get_unretrieved(path), "pk", None)
        keys, value, at = path.split("."), obj, chain["json_at"]
        unset = not getattr(obj, obj._meta.get_field(keys[0]).attname)
        # built from its id, not from the database: read the row, as FKs do
        loaded = obj._state.db and not obj._state.adding
        if unset and obj.pk is not None and not loaded:
            rows = obj.__class__.objects.filter(pk=obj.pk)
            value = rows.values_list("__".join(keys[: at + 1]), flat=True).first()
        else:
            for key in keys[: at + 1]:  # foreign keys, then the JSON field
                value = getattr(value, key, None)
        for key in keys[at + 1 :]:  # keys in its value
            value = value.get(key) if isinstance(value, dict) else None
        with suppress(OverflowError, ValidationError):
            pk = target._meta.pk.to_python(value)  # None stays None
            if str(pk) == str(value):  # lists match the id's exact text
                return pk
        raise ObjectDoesNotExist(f"{value!r} is not an id")

    def _alias_obj_pk(self, queryset, target):
        """(queryset, lookup of each row's `target` id, what it matches on `target`).
        JSON ids, and sequences of paths (the first with a value), match as text."""
        chains = [queryset.model.resolve_chain(path) for path in self.obj_paths]
        if len(chains) == 1 and "json_at" not in chains[0]:  # one foreign key
            return queryset, chains[0]["full_query_path"], F("pk")
        texts = []  # as text, even where a database reads a JSON number as a number
        for path, chain in zip(self.obj_paths, chains):
            lookup, _, key = path.rpartition(".")
            json_value = KeyTextTransform(key, lookup.replace(".", "__"))
            value = json_value if "json_at" in chain else F(chain["full_query_path"])
            texts.append(Cast(value, TextField()))
        obj_id = Coalesce(*texts, Value(None), output_field=TextField())
        queryset = queryset.alias(_permissible_obj_id=obj_id)
        return queryset, "_permissible_obj_id", Cast("pk", TextField())

    def _check_obj_filter(
        self,
        obj: BasePermDefObj,
        context: Optional[dict] = None,
    ):
        if self.obj_filter:
            obj_attr, operator, _ = self.obj_filter
            obj_attr_chain = obj_attr.split(".")
            current_value = obj
            try:
                needed_value = self._get_needed_value_for_obj_filter(context)
                for attr in obj_attr_chain:
                    if current_value is None:  # a null foreign key
                        return False
                    holder = current_value
                    current_value = getattr(holder, attr)
                field = None
                if isinstance(holder, Model):
                    fields = {f.attname: f for f in holder._meta.concrete_fields}
                    field = holder._meta.pk if attr == "pk" else fields.get(attr)
                if field and (field.is_relation or field.primary_key):
                    # An id, which a request may send as text. Raises if it is none
                    field = getattr(field, "target_field", field)
                    current_value = field.to_python(current_value or None)
                    if isinstance(needed_value, Model):
                        pk = needed_value.pk
                        needed_value = getattr(needed_value, field.attname, pk)
                    needed_value = field.to_python(needed_value)
            except (ObjectDoesNotExist, *NOT_AN_ID):
                return False  # a foreign key that names no object
            if current_value is None and operator in (">", "<"):
                return False  # as in lists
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


# Shorthand alias for the class
p = PermDef
