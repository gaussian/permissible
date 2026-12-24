from typing import Optional, Type

from django.contrib.auth.models import PermissionsMixin

from .short_perms import ShortPermsMixin
from .model_resolver import LazyModelResolverMixin


class BasePermDefObj(ShortPermsMixin, LazyModelResolverMixin):
    pass


class BasePermDef:
    obj_paths = ()

    def iter_perm_defs(self):
        """Yield myself so I act like a 1-element collection."""
        yield self

    def check_global(
        self,
        obj_class: Type[BasePermDefObj],
        user: PermissionsMixin,
        context: Optional[dict] = None,
    ):
        raise NotImplementedError

    def check_obj(
        self,
        obj: BasePermDefObj,
        user: PermissionsMixin,
        context: Optional[dict] = None,
    ):
        raise NotImplementedError

    def filter_queryset(self, queryset, user, context=None):
        raise NotImplementedError

    def _combine(self, other, operator):
        """`a | b` / `a & b` for any perm defs; a side of the same operator flattens."""
        from .composite import CompositePermDef

        if not isinstance(other, BasePermDef):
            return NotImplemented
        sides = [
            s.perm_defs if getattr(s, "operator", None) == operator else [s]
            for s in (self, other)
        ]
        return CompositePermDef([d for side in sides for d in side], operator)

    def __or__(self, other):
        return self._combine(other, "or")

    def __and__(self, other):
        return self._combine(other, "and")
