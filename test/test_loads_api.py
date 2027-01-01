import pickle
import unittest

import fickling
from fickling.analysis import Severity
from fickling.exception import UnsafeFileError
from test._helpers import blocked_pickle


class TestLoadsAPI(unittest.TestCase):
    """Test the fickling.loads() public API function"""

    def test_loads_safe_data(self):
        """Test that fickling.loads() works with safe pickle data"""
        test_list = [1, 2, 3, {"key": "value"}]

        # Create pickle bytes
        data = pickle.dumps(test_list)

        # Load using fickling.loads()
        loaded_data = fickling.loads(data)

        # Assert that the loaded data matches the original
        self.assertEqual(loaded_data, test_list)

    def test_loads_protocol5_bytearray(self):
        value = bytearray(b"abc")
        loaded = fickling.loads(pickle.dumps(value, protocol=5))
        self.assertIsInstance(loaded, bytearray)
        self.assertEqual(loaded, value)

    def test_loads_unsafe_data(self):
        """Test that fickling.loads() rejects unsafe pickle data"""
        with self.assertRaises(UnsafeFileError):
            fickling.loads(blocked_pickle())

    def test_loads_matches_pickle_signature(self):
        """Test that fickling.loads() accepts the same arguments as pickle.loads()"""
        test_data = {"a": 1, "b": 2}

        # Create pickle with protocol 2
        data = pickle.dumps(test_data, protocol=2)

        # Should work with extra args like pickle.loads()
        loaded_data = fickling.loads(data, encoding="ASCII", errors="strict")

        self.assertEqual(loaded_data, test_data)

    def test_loads_with_custom_severity(self):
        """Test that fickling.loads() respects custom severity levels"""
        loaded_data = fickling.loads(
            blocked_pickle(), max_acceptable_severity=Severity.LIKELY_OVERTLY_MALICIOUS
        )
        self.assertEqual(loaded_data, 0)

    def test_loads_repeated_labels(self):
        """Test that fickling.loads() accepts flat data that reuses a few memoized strings"""
        names = ["cat", "dog", "bird"]
        value = {"labels": [names[i % 3] for i in range(10_000)]}
        self.assertEqual(fickling.loads(pickle.dumps(value)), value)
