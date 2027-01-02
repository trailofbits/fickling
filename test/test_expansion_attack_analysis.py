"""
Tests for static detection of expansion attacks (Billion Laughs style)
via the ExpansionAttackAnalysis heuristic in check_safety().
"""

import pickle
from unittest import TestCase

from fickling.analysis import AnalysisContext, ExpansionAttackAnalysis, Severity, check_safety
from fickling.exception import ExpansionAttackError
from fickling.fickle import (
    Append,
    BinBytes,
    BinFloat,
    BinGet,
    BinInt1,
    BinPut,
    BinUnicode,
    Build,
    Dup,
    EmptyDict,
    EmptyList,
    Global,
    Interpreter,
    List,
    Long4,
    Mark,
    Memoize,
    NewFalse,
    NewTrue,
    NoneOpcode,
    Pickled,
    Pop,
    PopMark,
    Proto,
    Reduce,
    SetItem,
    SetItems,
    ShortBinUnicode,
    Stop,
    TupleOne,
    TupleTwo,
)


class TestExpansionAttackAnalysis(TestCase):
    """Test static detection of expansion attacks via ExpansionAttackAnalysis.

    These tests verify that check_safety() detects suspicious opcode patterns
    indicative of Billion Laughs style DoS attacks without executing the pickle.
    """

    def test_memo_expansion_detection(self):
        """Test detection of high GET/PUT ratio patterns.

        Creates a pickle with many GET operations relative to PUT operations,
        which is characteristic of expansion attacks.
        """
        # Create a pickle with high GET/PUT ratio
        # 1 PUT followed by many GETs
        opcodes = [
            Proto.create(4),
            EmptyList(),
            Memoize(),  # PUT to memo[0]
        ]
        # Add many GETs
        for _ in range(60):
            opcodes.append(BinGet(0))
            opcodes.append(Append())
        opcodes.append(Stop())

        pickled = Pickled(opcodes)
        result = check_safety(pickled)

        # Should detect the suspicious pattern
        self.assertGreaterEqual(result.severity.severity, Severity.SUSPICIOUS.severity)

    def test_dup_expansion_detection(self):
        """Test detection of excessive DUP operations.

        Creates a pickle with many DUP operations which could be used
        to exponentially expand the stack.
        """
        # Create a pickle with many DUP operations
        opcodes = [
            Proto.create(4),
            EmptyList(),
        ]
        # Add many DUPs (over threshold)
        opcodes.extend(Dup() for _ in range(150))
        opcodes.append(Stop())

        pickled = Pickled(opcodes)
        result = check_safety(pickled)

        # Should detect the suspicious pattern
        self.assertGreaterEqual(result.severity.severity, Severity.SUSPICIOUS.severity)

    def test_legitimate_data_not_flagged(self):
        """Test that legitimate pickle data is not falsely flagged.

        Large but legitimate data should pass without being flagged
        as an expansion attack.
        """
        large_list = list(range(100))
        data = pickle.dumps(large_list)

        pickled = Pickled.load(data)
        result = check_safety(pickled)

        self.assertEqual(result.severity, Severity.LIKELY_SAFE)

    def test_dup_nested_expansion_pattern(self):
        """Minimal reproduction of globalLaughs.pt DUP-based expansion attack.
        See: https://github.com/coldwaterq/pickle_injector/blob/main/globalLaughs.pt

        Original: 9 layers x 9 DUPs = 81 DUPs, 10^9 expansion from ~200 bytes.
        Minimal: 3 layers x 3 DUPs = 9 DUPs, 4^3 = 64 elements.
        """
        pickled = Pickled(
            [
                Proto.create(4),
                Mark(),
                Mark(),
                Mark(),
                ShortBinUnicode("lol"),
                Dup(),
                Dup(),
                Dup(),
                List(),
                Dup(),
                Dup(),
                Dup(),
                List(),
                Dup(),
                Dup(),
                Dup(),
                List(),
                Stop(),
            ]
        )

        analysis = ExpansionAttackAnalysis(dup_count_threshold=5)
        context = AnalysisContext(pickled)
        results = context.analyze(analysis)

        self.assertGreater(len(results), 0)
        self.assertTrue(any("DUP" in r.trigger for r in results if r.trigger))
        self.assertGreater(results[0].severity, Severity.LIKELY_SAFE)

    def test_memo_nested_expansion_pattern(self):
        """Minimal reproduction of billionLaughsAlt.pkl memo-based expansion attack.
        See: https://github.com/coldwaterq/pickle_injector/blob/main/billionLaughsAlt.pkl

        Uses BINPUT/BINGET instead of DUP to bypass parsers that disable DUP.
        Original: 10 layers, 10 PUTs, 90 GETs, ratio 9:1, 10^10 expansion.
        Minimal: 3 layers, 3 PUTs, 9 GETs, ratio 3:1, 4^3 = 64 elements.
        """
        pickled = Pickled(
            [
                Proto.create(4),
                Mark(),
                Mark(),
                Mark(),
                ShortBinUnicode("lol"),
                BinPut(0),
                BinGet(0),
                BinGet(0),
                BinGet(0),
                List(),
                BinPut(1),
                BinGet(1),
                BinGet(1),
                BinGet(1),
                List(),
                BinPut(2),
                BinGet(2),
                BinGet(2),
                BinGet(2),
                List(),
                Stop(),
            ]
        )

        analysis = ExpansionAttackAnalysis(
            get_put_ratio_threshold=2, high_get_put_ratio_threshold=5
        )
        context = AnalysisContext(pickled)
        results = context.analyze(analysis)

        self.assertGreater(len(results), 0)
        self.assertTrue(any("GET/PUT ratio" in r.trigger for r in results if r.trigger))
        self.assertGreater(results[0].severity, Severity.LIKELY_SAFE)

    def test_check_safety_catches_resource_exhaustion(self):
        """Test that check_safety returns a result instead of propagating
        ResourceExhaustionError when the pickle triggers resource limits."""
        opcodes = [
            Proto.create(4),
            EmptyList(),
            Memoize(),
        ]
        # 200 GETs with 1 PUT = ratio 200:1, exceeds default max_get_ratio=50
        for _ in range(200):
            opcodes.append(BinGet(0))
            opcodes.append(Append())
        opcodes.append(Stop())

        pickled = Pickled(opcodes)
        result = check_safety(pickled)

        # Static detection and/or runtime limits should flag this
        self.assertGreaterEqual(result.severity.severity, Severity.SUSPICIOUS.severity)


class TestFlatMemoReuse(TestCase):
    """Test that a high GET/PUT ratio is cleared only when the reuse provably cannot expand."""

    # GETs that exceed only the analysis threshold, and also the interpreter limit
    REPEATS = (45, 1000)

    @staticmethod
    def padding(repeats, memo_id=0):
        """A list that references one memoized string many times."""
        return [
            Mark(),
            ShortBinUnicode("x"),
            BinPut(memo_id),
            *(BinGet(memo_id) for _ in range(repeats)),
            List(),
        ]

    def assert_safe(self, pickled):
        result = check_safety(pickled)
        self.assertEqual(result.severity, Severity.LIKELY_SAFE, str(result))

    def assert_ratio_flagged(self, pickled):
        results = AnalysisContext(pickled).analyze(ExpansionAttackAnalysis())
        ratios = [r for r in results if "GET/PUT ratio" in (r.trigger or "")]
        self.assertEqual(len(ratios), 1)
        self.assertGreaterEqual(ratios[0].severity, Severity.SUSPICIOUS)
        if ratios[0].severity >= Severity.LIKELY_UNSAFE:
            self.assertTrue(pickled.has_resource_exhaustion)

    def assert_padded_flagged(self, *body):
        """Check that padding with flat reuse does not clear `body`, which uses memo IDs > 0."""
        for repeats in self.REPEATS:
            with self.subTest(repeats=repeats):
                self.assert_ratio_flagged(
                    Pickled([Proto.create(4), *self.padding(repeats), *body, Stop()])
                )

    def test_flat_lists(self):
        for repeats in (12, 30, 50, 52, 120, 1000):
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(repeats=repeats, protocol=protocol):
                    text = "x"
                    self.assert_safe(Pickled.load(pickle.dumps([text] * repeats, protocol)))

    def test_flat_labels(self):
        names = ["cat", "dog", "bird"]
        data = pickle.dumps({"labels": [names[i % 3] for i in range(10_000)]})
        self.assert_safe(Pickled.load(data))

    # The only clearing test that reaches the SetItems path: protocols 1+ write dicts of 2-1,000
    # keys with SETITEMS (larger dicts batch), while protocol 0 writes per key with SETITEM
    def test_flat_labels_across_lists(self):
        names = ["cat", "dog", "bird"]
        data = {split: [names[i % 3] for i in range(5_000)] for split in ("train", "test")}
        self.assert_safe(Pickled.load(pickle.dumps(data)))

    def test_flat_bytes(self):
        # Protocols below 3 have no bytes opcodes and encode bytes as a call
        for repeats in self.REPEATS:
            for protocol in range(3, pickle.HIGHEST_PROTOCOL + 1):
                with self.subTest(repeats=repeats, protocol=protocol):
                    data = b"x"
                    self.assert_safe(Pickled.load(pickle.dumps([data] * repeats, protocol)))

    def test_flat_scalars(self):
        """pickle never memoizes these itself, but other picklers may."""
        for opcode in (BinInt1(1), BinFloat(1.5), NoneOpcode(), NewTrue(), NewFalse()):
            for repeats in self.REPEATS:
                with self.subTest(opcode=opcode.name, repeats=repeats):
                    gets = [BinGet(0) for _ in range(repeats)]
                    self.assert_safe(Pickled([Mark(), opcode, BinPut(0), *gets, List(), Stop()]))

    def test_nested_lists_still_pass(self):
        text = "x"
        self.assert_safe(Pickled.load(pickle.dumps([[[text] * 10] * 10] * 10)))

    def test_large_memoized_constants(self):
        size = 1_000_000
        for opcode in (BinUnicode("x" * size), BinBytes(b"x" * size), Long4(1 << (8 * size))):
            for repeats in self.REPEATS:
                with self.subTest(opcode=opcode.name, repeats=repeats):
                    gets = [BinGet(0) for _ in range(repeats)]
                    self.assert_ratio_flagged(
                        Pickled([Mark(), opcode, BinPut(0), *gets, List(), Stop()])
                    )

    def test_shared_containers(self):
        for shared in ([], ["x"], ("x",), {"k": "x"}, {"x"}):
            for repeats in self.REPEATS:
                with self.subTest(shared=shared, repeats=repeats):
                    text = "x"
                    value = [*[text] * repeats, shared, shared]
                    self.assert_ratio_flagged(Pickled.load(pickle.dumps(value)))

    def test_nested_dicts_built_from_empty(self):
        """SETITEMS on an empty dict leaves the memo pointing at the old, empty node."""
        layers = [EmptyDict(), BinPut(1)]
        for memo_id in range(2, 4):
            # {"a": previous, "b": previous}
            layers += [
                EmptyDict(),
                BinPut(memo_id),
                Mark(),
                ShortBinUnicode("a"),
                BinGet(memo_id - 1),
                ShortBinUnicode("b"),
                BinGet(memo_id - 1),
                SetItems(),
            ]
        # The layers also remain on the stack, so gather everything into one list
        for repeats in self.REPEATS:
            with self.subTest(repeats=repeats):
                self.assert_ratio_flagged(
                    Pickled([Mark(), *self.padding(repeats), *layers, List(), Stop()])
                )

    def test_dict_shared_through_replaced_node(self):
        filled = [EmptyDict(), BinPut(1), ShortBinUnicode("k"), BinInt1(1), SetItem()]
        again = [BinGet(1), ShortBinUnicode("j"), BinInt1(2), SetItem()]
        self.assert_padded_flagged(*filled, BinGet(1), TupleTwo(), TupleTwo())
        self.assert_padded_flagged(*filled, *again, TupleTwo(), TupleTwo())

    def test_dict_shared_through_node_replaced_by_setitems(self):
        """The old node appears once in the result, so only SETITEMS tracking can catch it."""
        item = [Mark(), ShortBinUnicode("k"), BinInt1(1), SetItems()]
        filled = [EmptyDict(), BinPut(1), *item]
        self.assert_padded_flagged(*filled, BinGet(1), TupleTwo(), TupleTwo())
        self.assert_padded_flagged(*filled, BinGet(1), *item, TupleTwo(), TupleTwo())

    def test_nested_dicts_built_from_nonempty(self):
        item = [ShortBinUnicode("k"), BinInt1(1)]
        for update in ([*item, SetItem()], [Mark(), *item, SetItems()]):
            self.assert_padded_flagged(EmptyDict(), BinPut(1), *update, *update, TupleTwo())

    def test_cycles(self):
        for repeats in self.REPEATS:
            text = "x"
            direct = [text] * repeats
            direct.append(direct)
            mutual = [text] * repeats
            mutual.append([mutual])
            through_dict = {}
            through_dict["k"] = [*[text] * repeats, through_dict]
            for name, value in (("direct", direct), ("mutual", mutual), ("dict", through_dict)):
                with self.subTest(name, repeats=repeats):
                    self.assert_ratio_flagged(Pickled.load(pickle.dumps(value)))

    def test_calls(self):
        call = [Global.create("builtins", "len"), ShortBinUnicode("x"), TupleOne(), Reduce()]
        self.assert_padded_flagged(*call, TupleTwo())
        self.assert_padded_flagged(*call, EmptyDict(), Build(), TupleTwo())

    def test_discarded_values(self):
        shared = [EmptyList(), BinPut(1), BinGet(1), TupleTwo()]
        self.assert_padded_flagged(*shared, Pop())
        self.assert_padded_flagged(Mark(), *shared, PopMark())
        # An unpaired key is dropped from the AST
        self.assert_padded_flagged(EmptyDict(), Mark(), *shared, SetItems(), TupleTwo())
        # Only the top of the stack is the result
        self.assert_padded_flagged(*shared, ShortBinUnicode("x"))

    def test_missing_memo_entry(self):
        self.assert_padded_flagged(BinGet(9), TupleTwo())

    def test_truncated(self):
        for repeats in self.REPEATS:
            with self.subTest(repeats=repeats):
                self.assert_ratio_flagged(Pickled([Proto.create(4), *self.padding(repeats)]))

    def test_later_error_keeps_verdict(self):
        pickled = Pickled([Proto.create(4), *self.padding(400), List(), Stop()])
        self.assert_ratio_flagged(pickled)
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_OVERTLY_MALICIOUS)

    def test_cleared_ratio_does_not_escalate_dup(self):
        for repeats in self.REPEATS:
            with self.subTest(repeats=repeats):
                opcodes = self.padding(repeats)
                opcodes[-1:-1] = [Dup() for _ in range(150)]
                result = check_safety(Pickled([Proto.create(4), *opcodes, Stop()]))
                self.assertEqual(result.severity, Severity.SUSPICIOUS)
                self.assertEqual([r.trigger for r in result.results], ["DUP count: 150"])

    def test_get_without_put_is_never_cleared(self):
        opcodes = [Mark(), *(BinGet(0) for _ in range(20)), List(), Stop()]
        result = check_safety(Pickled(opcodes))
        self.assertEqual(result.severity, Severity.LIKELY_UNSAFE)

    def test_ratio_exceeded_only_by_prefix(self):
        puts = [op for i in range(1, 100) for op in (BinInt1(i), BinPut(i))]
        flat = [Mark(), *self.padding(400), *puts, List(), Stop()]
        self.assert_safe(Pickled(flat))
        shared = [Mark(), *self.padding(400), BinPut(200), BinGet(200), *puts, List(), Stop()]
        self.assertEqual(check_safety(Pickled(shared)).severity, Severity.LIKELY_OVERTLY_MALICIOUS)

    def test_step_matches_run(self):
        def step_through(opcodes):
            interpreter = Interpreter(Pickled(opcodes))
            try:
                while True:
                    interpreter.step()
            except StopIteration:
                return interpreter.to_ast()

        self.assertEqual(len(step_through([*self.padding(400), Stop()]).body), 1)
        with self.assertRaises(ExpansionAttackError) as ctx:
            step_through([*self.padding(400), BinPut(1), BinGet(1), TupleTwo(), Stop()])
        self.assertEqual(ctx.exception.limit, 50)
