"""Tests for ExpandedSizeAnalysis, which sizes the value that a pickle's opcodes build."""

import pickle
from collections import OrderedDict
from unittest import TestCase

from fickling.analysis import AnalysisContext, ExpandedSizeAnalysis, Severity
from fickling.fickle import BinGet, BinPut, List, Mark, Pickled, Proto, ShortBinUnicode, Stop


class Node:
    """A plain object, which pickle builds with a call and BUILD."""

    def __init__(self, children):
        self.children = children


KINDS = (list, tuple, dict, OrderedDict, frozenset, Node)


def nest(kind, layers, fan=10):
    """A value with `layers` levels that each reference the level below `fan` times."""
    value = "lol"
    for _ in range(layers):
        if kind is list:
            value = [value] * fan
        elif kind is tuple:
            value = (value,) * fan
        elif kind is frozenset:
            value = frozenset((key, value) for key in range(fan))
        elif kind is Node:
            value = Node([value] * fan)
        else:
            value = kind((str(key), value) for key in range(fan))
    return value


class TestExpandedSizeAnalysis(TestCase):
    @staticmethod
    def findings(pickled, **thresholds):
        return AnalysisContext(pickled).analyze(ExpandedSizeAnalysis(**thresholds))

    def assert_flagged(self, pickled, **thresholds):
        results = self.findings(pickled, **thresholds)
        self.assertEqual([r.severity for r in results], [Severity.LIKELY_UNSAFE])
        self.assertTrue(results[0].trigger.startswith("expanded size: >"))

    def test_nested_containers(self):
        """10 layers of 10 references: at least 10**10 objects from a few hundred opcodes."""
        for kind in KINDS:
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(kind=kind.__name__, protocol=protocol):
                    self.assert_flagged(Pickled.load(pickle.dumps(nest(kind, 10), protocol)))

    def test_billion_laughs_alt(self):
        """The opcodes of billionLaughsAlt.pkl: 10 layers, 10 PUTs and 90 GETs."""
        opcodes = [Proto.create(4), *(Mark() for _ in range(10)), ShortBinUnicode("lol")]
        for memo_id in range(10):
            opcodes += [BinPut(memo_id), *(BinGet(memo_id) for _ in range(9)), List()]
        self.assert_flagged(Pickled([*opcodes, Stop()]))

    def test_shallow_nesting(self):
        for kind in KINDS:
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(kind=kind.__name__, protocol=protocol):
                    pickled = Pickled.load(pickle.dumps(nest(kind, 3), protocol))
                    self.assertEqual(self.findings(pickled), [])

    def test_shared_rows(self):
        """A million objects is well below the default size."""
        rows = [[0] * 1000] * 1000
        self.assertEqual(self.findings(Pickled.load(pickle.dumps(rows))), [])

    def test_large_pickle_with_ordinary_sharing(self):
        """A value over the size threshold must also exceed the expansion factor."""
        vocabulary = [str(word) for word in range(200)]
        # About 10 million objects from about 50,000 opcodes: an expansion factor near 200
        pickled = Pickled.load(pickle.dumps([vocabulary] * 50_000, 4))
        self.assertEqual(self.findings(pickled, max_expanded_size=1_000_000), [])
        self.assert_flagged(pickled, max_expanded_size=1_000_000, max_expansion_factor=100)

    def test_thresholds(self):
        """A value is flagged only if it exceeds both thresholds."""
        # 1,111 objects from 44 opcodes: an expansion factor of 25.25
        pickled = Pickled.load(pickle.dumps(nest(list, 3), 4))
        self.assertEqual(len(pickled), 44)
        self.assert_flagged(pickled, max_expanded_size=1_110, max_expansion_factor=25)
        self.assertEqual(
            self.findings(pickled, max_expanded_size=1_111, max_expansion_factor=25), []
        )
        self.assertEqual(
            self.findings(pickled, max_expanded_size=1_110, max_expansion_factor=26), []
        )

    def test_cycles(self):
        """A reference back to an enclosing object counts once, so a cycle is not expansion."""
        direct = ["lol"]
        direct.append(direct)
        mutual = ["lol"]
        mutual.append([mutual])
        through_dict = {}
        through_dict["k"] = ["lol", through_dict]
        for name, value in (("direct", direct), ("mutual", mutual), ("dict", through_dict)):
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(name, protocol=protocol):
                    pickled = Pickled.load(pickle.dumps(value, protocol))
                    results = self.findings(pickled, max_expanded_size=10, max_expansion_factor=0)
                    self.assertEqual(results, [])

    def test_cycle_inside_nesting(self):
        inner = ["lol"]
        inner.append(inner)
        value = inner
        for _ in range(10):
            value = [value] * 10
        self.assert_flagged(Pickled.load(pickle.dumps(value)))

    def test_size_saturates(self):
        """The walk stops at the threshold, so even 10**300 objects are sized at once."""
        self.assert_flagged(Pickled.load(pickle.dumps(nest(list, 300))))

    def test_unmeasurable(self):
        """Opcodes that the unpickler would reject add no finding here."""
        nothing = {"max_expanded_size": 0, "max_expansion_factor": 0}
        # Any pickle that can be measured exceeds these thresholds
        self.assert_flagged(Pickled([ShortBinUnicode("lol"), Stop()]), **nothing)
        cases = {
            "missing memo entry": [Mark(), BinGet(0), List(), Stop()],
            "no STOP": [Mark(), ShortBinUnicode("lol"), BinPut(0), BinGet(0), List()],
            "below the mark": [ShortBinUnicode("lol"), Mark(), BinPut(0), Stop()],
        }
        for name, opcodes in cases.items():
            with self.subTest(name):
                self.assertEqual(self.findings(Pickled(opcodes), **nothing), [])
