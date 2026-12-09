import unittest
from operator import and_, or_
from unittest.mock import MagicMock
import pytest
from django.db.models.query import QuerySet

from permissible.perm_def import PermDef
from permissible.perm_def.composite import CompositePermDef


# Reuse dummy classes from test_perm_def for consistency
class DummyUser:
    def __init__(self, id, perms_result=True, pk=1):
        self.id = id
        self.perms_result = perms_result
        self.pk = pk

    def has_perms(self, perms, obj):
        return self.perms_result


class DummyShortPermsMixin:
    @classmethod
    def get_permission_codenames(cls, short_perm_codes, include_app_label):
        if short_perm_codes is None:
            return []
        app_label = "testapp" if include_app_label else ""
        prefix = f"{app_label}." if app_label else ""
        return [f"{prefix}{code}_dummy" for code in short_perm_codes]


class DummyObj(DummyShortPermsMixin):
    _meta = type("Meta", (), {"app_label": "testapp", "model_name": "dummy"})

    def __init__(self, pk, allowed=True, **kwargs):
        self.pk = pk
        self.allowed = allowed
        for key, val in kwargs.items():
            setattr(self, key, val)


class TestCompositePermDef(unittest.TestCase):
    """Test cases for the CompositePermDef class and operator overloading."""

    def setUp(self):
        """Set up test fixtures."""
        self.dummy_obj = DummyObj(pk=123)
        self.user = DummyUser(id=1)
        self.context = {"test_key": "test_value"}

        # Create basic permission definitions for testing
        self.true_perm = PermDef(
            short_perm_codes=["view"], global_condition_checker=lambda u, c: True
        )
        self.false_perm = PermDef(
            short_perm_codes=["view"], global_condition_checker=lambda u, c: False
        )

    def test_composite_or_check_obj(self):
        """Test OR composite behavior for object checks."""
        # Create composite with OR operator
        composite = CompositePermDef([self.true_perm, self.false_perm], "or")

        # Should pass because at least one permission (true_perm) passes
        self.assertTrue(composite.check_obj(self.dummy_obj, self.user))

        # Create composite with only failing permissions
        all_false = CompositePermDef([self.false_perm, self.false_perm], "or")

        # Should fail because no permissions pass
        self.assertFalse(all_false.check_obj(self.dummy_obj, self.user))

    def test_composite_and_check_obj(self):
        """Test AND composite behavior for object checks."""
        # Create composite with AND operator
        composite = CompositePermDef([self.true_perm, self.false_perm], "and")

        # Should fail because not all permissions pass
        self.assertFalse(composite.check_obj(self.dummy_obj, self.user))

        # Create composite with all passing permissions
        all_true = CompositePermDef([self.true_perm, self.true_perm], "and")

        # Should pass because all permissions pass
        self.assertTrue(all_true.check_obj(self.dummy_obj, self.user))

    def test_composite_or_check_global(self):
        """Test OR composite behavior for global checks."""
        composite = CompositePermDef([self.true_perm, self.false_perm], "or")

        # Should pass because at least one permission passes
        self.assertTrue(composite.check_global(DummyObj, self.user))

        all_false = CompositePermDef([self.false_perm, self.false_perm], "or")

        # Should fail because no permissions pass
        self.assertFalse(all_false.check_global(DummyObj, self.user))

    def test_composite_and_check_global(self):
        """Test AND composite behavior for global checks."""
        composite = CompositePermDef([self.true_perm, self.false_perm], "and")

        # Should fail because not all permissions pass
        self.assertFalse(composite.check_global(DummyObj, self.user))

        all_true = CompositePermDef([self.true_perm, self.true_perm], "and")

        # Should pass because all permissions pass
        self.assertTrue(all_true.check_global(DummyObj, self.user))

    def test_or_operator_overloading(self):
        """Test the | operator for combining permissions with OR logic."""
        # Create combined permission using | operator
        combined = self.true_perm | self.false_perm

        # Check that the combined permission is a CompositePermDef with OR logic
        self.assertIsInstance(combined, CompositePermDef)
        self.assertEqual(combined.operator, "or")
        self.assertEqual(len(combined.perm_defs), 2)

        # Check that the combined permission works correctly
        self.assertTrue(combined.check_obj(self.dummy_obj, self.user))

    def test_and_operator_overloading(self):
        """Test the & operator for combining permissions with AND logic."""
        # Create combined permission using & operator
        combined = self.true_perm & self.false_perm

        # Check that the combined permission is a CompositePermDef with AND logic
        self.assertIsInstance(combined, CompositePermDef)
        self.assertEqual(combined.operator, "and")
        self.assertEqual(len(combined.perm_defs), 2)

        # Check that the combined permission works correctly
        self.assertFalse(combined.check_obj(self.dummy_obj, self.user))

    def test_or_operator_flattening(self):
        """Test that | operator flattens OR composites appropriately."""
        # Create an initial OR composite
        or_composite = self.true_perm | self.false_perm

        # Add another permission with |
        flattened = or_composite | self.true_perm

        # Should have all three permissions in a single OR composite
        self.assertIsInstance(flattened, CompositePermDef)
        self.assertEqual(flattened.operator, "or")
        self.assertEqual(len(flattened.perm_defs), 3)

        # The result should still pass the permission check
        self.assertTrue(flattened.check_obj(self.dummy_obj, self.user))

    def test_and_operator_flattening(self):
        """Test that & operator flattens AND composites appropriately."""
        # Create an initial AND composite
        and_composite = self.true_perm & self.true_perm

        # Add another permission with &
        flattened = and_composite & self.false_perm

        # Should have all three permissions in a single AND composite
        self.assertIsInstance(flattened, CompositePermDef)
        self.assertEqual(flattened.operator, "and")
        self.assertEqual(len(flattened.perm_defs), 3)

        # The result should fail the permission check (due to false_perm)
        self.assertFalse(flattened.check_obj(self.dummy_obj, self.user))

    def test_complex_composition(self):
        """Test complex compositions with multiple levels of operations."""
        # Create a more complex composition: (true & true) | (true & false)
        complex_perm = (self.true_perm & self.true_perm) | (
            self.true_perm & self.false_perm
        )

        # Should be an OR at the top level
        self.assertIsInstance(complex_perm, CompositePermDef)
        self.assertEqual(complex_perm.operator, "or")
        self.assertEqual(len(complex_perm.perm_defs), 2)

        # First element should be an AND composite
        self.assertIsInstance(complex_perm.perm_defs[0], CompositePermDef)
        self.assertEqual(complex_perm.perm_defs[0].operator, "and")

        # Second element should be an AND composite
        self.assertIsInstance(complex_perm.perm_defs[1], CompositePermDef)
        self.assertEqual(complex_perm.perm_defs[1].operator, "and")

        # The overall result should pass (because the first AND passes)
        self.assertTrue(complex_perm.check_obj(self.dummy_obj, self.user))

    def test_operator_with_non_perm_def(self):
        """Test that operators with non-PermDef objects return NotImplemented."""
        with self.assertRaises(TypeError):
            self.true_perm | "not a perm_def"

        with self.assertRaises(TypeError):
            self.true_perm & 42

    def test_invalid_operator(self):
        """Test that CompositePermDef raises ValueError for invalid operators."""
        with self.assertRaises(ValueError):
            CompositePermDef([self.true_perm, self.false_perm], "invalid_operator")

    # filter_queryset against a real database (and the objects it returned
    # before it combined children with `&` / `|`): see
    # tests/integration/test_obj_paths_integration.py

    def test_empty_composite(self):
        # Test that an empty composite behaves correctly
        for operator in ("or", "and"):
            composite = CompositePermDef([], operator)
            queryset = MagicMock(spec=QuerySet)
            none_qs = MagicMock(spec=QuerySet)
            queryset.none.return_value = none_qs
            result = composite.filter_queryset(queryset, self.user, self.context)
            self.assertEqual(result, none_qs)


A, B, C = PermDef(["a"]), PermDef(["b"]), PermDef(["c"])


def tree(perm):
    """`perm` as nested `(operator, [children])`, with each leaf as the very object."""
    if isinstance(perm, CompositePermDef):
        return perm.operator, [tree(child) for child in perm.perm_defs]
    return perm


@pytest.mark.parametrize(
    "perm, expected",
    [
        # A PermDef on either side of a composite (`PermDef & composite` used to raise)
        (C & (A | B), ("and", [C, ("or", [A, B])])),
        ((A | B) & C, ("and", [("or", [A, B]), C])),
        (C | (A & B), ("or", [C, ("and", [A, B])])),
        ((A & B) | C, ("or", [("and", [A, B]), C])),
        # The same operator flattens on either side, so nesting never reaches SQL
        (C & (A & B), ("and", [C, A, B])),
        ((A & B) & C, ("and", [A, B, C])),
        (C | (A | B), ("or", [C, A, B])),
        ((A | B) | C, ("or", [A, B, C])),
        ((A & B) & (C & A), ("and", [A, B, C, A])),
        ((A | B) | (C | A), ("or", [A, B, C, A])),
        ((A | B) & (C | A), ("and", [("or", [A, B]), ("or", [C, A])])),
        ((A & B) | (C & A), ("or", [("and", [A, B]), ("and", [C, A])])),
        (CompositePermDef([A, B], "and") & C, ("and", [A, B, C])),
        (C & CompositePermDef([A, B], "and"), ("and", [C, A, B])),
        (A & A, ("and", [A, A])),
    ],
)
def test_operators_build_the_tree(perm, expected):
    assert tree(perm) == expected


def test_operators_leave_their_operands_alone():
    left, right = A & B, B & C
    left & right, right | left, C & left, left | C
    assert (tree(left), tree(right)) == (("and", [A, B]), ("and", [B, C]))


@pytest.mark.parametrize("perm", [A, A | B, A & B])
@pytest.mark.parametrize("other", [42, "view", None, [A], {A}])
@pytest.mark.parametrize("op", [and_, or_])
def test_operators_reject_non_perm_defs_on_either_side(perm, other, op):
    with pytest.raises(TypeError):
        op(perm, other)
    with pytest.raises(TypeError):
        op(other, perm)


if __name__ == "__main__":
    unittest.main()
