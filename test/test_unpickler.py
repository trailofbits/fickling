import io
import pickle
import unittest
from collections import Counter

import numpy
import torch

from fickling import hook
from fickling.exception import UnsafeFileError
from fickling.ml import ML_ALLOWLIST, FicklingMLUnpickler
from test._helpers import blocked_pickle


class OuterPayload:
    """Payload to execute arbitrary pickle payload through pickle.loads"""

    def __init__(self, data):
        self.data = data

    def __reduce__(self):
        return (pickle.loads, (self.data,))


class Bypass:
    """Payload to execute arbitrary pickle payload through torch.storage_load_from_bytes"""

    def __init__(self, data):
        self.data = data

    def __reduce__(self):
        return (torch.storage._load_from_bytes, (self.data,))


class TestUnpicklerAllowlist(unittest.TestCase):
    def test_also_allow_is_local_to_one_unpickler(self):
        data = pickle.dumps(Counter)
        self.assertNotIn("Counter", ML_ALLOWLIST["collections"])
        self.addCleanup(ML_ALLOWLIST["collections"].pop, "Counter", None)

        custom = FicklingMLUnpickler(io.BytesIO(data), also_allow=["collections.Counter"])
        self.assertIs(custom.load(), Counter)
        self.assertNotIn("Counter", ML_ALLOWLIST["collections"])
        with self.assertRaises(UnsafeFileError):
            FicklingMLUnpickler(io.BytesIO(data)).load()


class TestNestedUnpicklers(unittest.TestCase):
    def test_standalone_rejects_nested_unpickler(self):
        data = pickle.dumps(torch.storage._load_from_bytes)
        with self.assertRaises(UnsafeFileError):
            FicklingMLUnpickler(io.BytesIO(data)).load()

    def test_hook_nested_unpickler_option(self):
        helper = torch.storage._load_from_bytes
        data = pickle.dumps(helper)
        self.addCleanup(hook.restore_entry_points, hook.snapshot_entry_points())
        loaders = {
            "load": lambda: pickle.load(io.BytesIO(data)),
            "loads": lambda: pickle.loads(data),
            "Unpickler": lambda: pickle.Unpickler(io.BytesIO(data)).load(),
        }

        hook.activate_safe_ml_environment()
        for name, load in loaders.items():
            with self.subTest(entry_point=name, policy="default"):
                self.assertIs(load(), helper)

        hook.activate_safe_ml_environment(allow_nested_unpicklers=False)
        for name, load in loaders.items():
            with (
                self.subTest(entry_point=name, policy="disabled"),
                self.assertRaises(UnsafeFileError),
            ):
                load()


class TestUnpickler(unittest.TestCase):
    def setUp(self):
        # Create bad pickle bytes before hooking the pickle module because the
        # nested bad file uses the pickle functions.
        self.simple_unsafe_bytes = blocked_pickle()

        inner = self.simple_unsafe_bytes
        self.nested_unsafe_bytes = pickle.dumps(OuterPayload(pickle.dumps(Bypass(inner))))

        inner = pickle.dumps(numpy.dtype(">i4"))
        self.allowed_unsafe_bytes = pickle.dumps(OuterPayload(inner))

        # Set up global fickling hook using unpickler
        hook.activate_safe_ml_environment(also_allow=["pickle.loads", "_pickle.loads"])

    def tearDown(self):
        # Remove fickling hooks
        hook.remove_hook()

    def test_safe_pickle(self):
        # Fickling can check a pickle file for safety prior to running it
        test_list = [1, 2, 3]
        data = pickle.dumps(test_list)
        loaded_data = pickle.load(io.BytesIO(data))
        self.assertEqual(loaded_data, test_list)

    def test_simple_unsafe_pickle(self):
        with self.assertRaises(UnsafeFileError):
            pickle.load(io.BytesIO(self.simple_unsafe_bytes))

    def test_nested_unsafe_pickle(self):
        """This makes sure it catches malicious code in a pickle-inside-pickle situation"""
        with self.assertRaises(UnsafeFileError):
            pickle.load(io.BytesIO(self.nested_unsafe_bytes))

    def test_allowed_unsafe_pickle(self):
        """This checks whether allowing additional imports works in the custom Unpickler"""
        a = pickle.load(io.BytesIO(self.allowed_unsafe_bytes))
        self.assertIsInstance(a, numpy.dtype)
