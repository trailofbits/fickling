import pickle
import unittest

import fickling
from fickling import hook
from fickling.exception import UnsafeFileError
from test._helpers import blocked_pickle, pickle_loaders


class TestContextManager(unittest.TestCase):
    def setUp(self):
        self.entry_points = hook.snapshot_entry_points()

    def tearDown(self):
        hook.restore_entry_points(self.entry_points)

    def assert_entry_points_restored(self):
        for module, attr, original in self.entry_points:
            with self.subTest(entry_point=f"{module.__name__}.{attr}"):
                self.assertIs(getattr(module, attr), original)

    def test_all_entry_points_hooked(self):
        data = blocked_pickle()
        with fickling.check_safety():
            for name, call in pickle_loaders(data).items():
                with (
                    self.subTest(entry_point=name),
                    self.assertRaises(UnsafeFileError, msg=f"{name} was not intercepted"),
                ):
                    call()

    def test_all_entry_points_restored(self):
        with fickling.check_safety():
            pass
        self.assert_entry_points_restored()

    def test_entry_points_restored_on_exception(self):
        with self.assertRaises(UnsafeFileError), fickling.check_safety():
            pickle.loads(blocked_pickle())
        self.assert_entry_points_restored()

    def test_preexisting_hook_is_restored(self):
        hook.activate_safe_ml_environment()
        ml_entry_points = hook.snapshot_entry_points()
        with fickling.check_safety():
            pass
        for module, attr, ml_value in ml_entry_points:
            with self.subTest(entry_point=f"{module.__name__}.{attr}"):
                self.assertIs(getattr(module, attr), ml_value)

    def test_nested(self):
        with fickling.check_safety():
            outer = hook.snapshot_entry_points()
            with fickling.check_safety():
                pass
            for module, attr, outer_value in outer:
                with self.subTest(entry_point=f"{module.__name__}.{attr}"):
                    self.assertIs(getattr(module, attr), outer_value)
        self.assert_entry_points_restored()

    def test_out_of_order_exit(self):
        """https://github.com/trailofbits/fickling/issues/361"""
        first = fickling.check_safety()
        second = fickling.check_safety()
        first.__enter__()
        second.__enter__()
        first.__exit__(None, None, None)
        with self.assertRaises(UnsafeFileError):
            pickle.loads(blocked_pickle())
        second.__exit__(None, None, None)
        self.assert_entry_points_restored()

    def test_reentered_context(self):
        context = fickling.check_safety()
        with context:
            with context:
                pass
            with self.assertRaises(UnsafeFileError):
                pickle.loads(blocked_pickle())
        self.assert_entry_points_restored()


if __name__ == "__main__":
    unittest.main()
