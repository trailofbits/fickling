import ast
import pickle
from ast import unparse
from collections import OrderedDict, deque
from contextlib import redirect_stdout
from functools import wraps
from pathlib import Path
from pickle import dumps, loads
from tempfile import NamedTemporaryFile
from unittest import TestCase

import fickling
from fickling import fickle as fpickle
from fickling.analysis import Severity, check_safety
from fickling.cli import main
from fickling.fickle import Interpreter, Pickled, StackedPickle


class _ListSubclass(list):
    pass


def get_result(pickled: Pickled):
    ast = pickled.ast
    global_vars = {}
    local_vars = {}
    code = unparse(ast)
    exec(code, global_vars, local_vars)
    return local_vars["result"]


def correctness_test(to_pickle):
    def decorator(func):
        @wraps(func)
        def wrapper(self: TestCase):
            pickled = dumps(to_pickle)
            self.assertEqual(to_pickle, get_result(Pickled.load(pickled)))

        return wrapper

    return decorator


def stacked_correctness_test(*to_pickle):
    def decorator(func):
        @wraps(func)
        def wrapper(self: TestCase):
            to_pickle_list = list(to_pickle)
            stacked = [dumps(p) for p in to_pickle_list]
            stacked_pickle = StackedPickle.load(b"".join(stacked))
            self.assertEqual(len(stacked_pickle), len(stacked))
            for pickled, p_bytes, original in zip(
                stacked_pickle, stacked, to_pickle_list, strict=True
            ):
                stacked_ast = pickled.ast
                true_ast = Pickled.load(p_bytes).ast
                stacked_code = unparse(stacked_ast)
                true_code = unparse(true_ast)
                self.assertEqual(stacked_code, true_code)
                global_vars = {}
                local_vars = {}
                exec(stacked_code, global_vars, local_vars)
                self.assertIn("result", local_vars)
                self.assertEqual(original, local_vars["result"])

        return wrapper

    return decorator


class TestInterpreter(TestCase):
    @correctness_test(1337)
    def test_int(self):
        pass

    @correctness_test([1, 2, 3, 4, 5])
    def test_lists(self):
        pass

    @correctness_test((1, 2, 3, 4, 5))
    def test_tuples(self):
        pass

    def test_set_round_trip(self):
        value = {1, 2, 3}
        pickled = Pickled.load(dumps(value, protocol=4))
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)
        result = get_result(pickled)
        self.assertIsInstance(result, set)
        self.assertEqual(result, value)

    def test_frozenset_round_trip(self):
        value = frozenset({1, (2, 3), frozenset()})
        pickled = Pickled.load(dumps(value, protocol=4))
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)
        compile(ast.fix_missing_locations(pickled.ast), "<frozenset>", "exec")
        result = get_result(pickled)
        self.assertIsInstance(result, frozenset)
        self.assertEqual(result, value)

    @correctness_test({"a": 1, "b": 2})
    def test_dicts(self):
        pass

    def test_dict_with_multiple_setitems_batches(self):
        # Three batches exercise both the first update and a subsequent update.
        value: dict[tuple[int], str | dict[int, None]] = {(i,): str(i) for i in range(2001)}
        # Constructing the final value also takes two batches.
        value[(2000,)] = dict.fromkeys(range(1001))
        pickled = Pickled.load(dumps(value, protocol=4))
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)
        self.assertEqual(get_result(pickled), value)

    def test_populated_ordered_dict_round_trip(self):
        items = [("second", 2), ("first", 1)]
        pickled = Pickled.load(dumps(OrderedDict(items), protocol=4))
        result = get_result(pickled)
        self.assertIsInstance(result, OrderedDict)
        self.assertEqual(list(result.items()), items)

        methods = [
            call.func.attr
            for call in pickled.properties.calls
            if isinstance(call.func, ast.Attribute)
        ]
        self.assertIn("update", methods)
        self.assertLess(check_safety(pickled).severity, Severity.LIKELY_OVERTLY_MALICIOUS)

    def test_deque_append_and_appends_round_trip(self):
        cases = [
            (deque([1]), "append"),
            (deque([1, 2]), "extend"),
            (deque([1, 2], maxlen=5), "extend"),
        ]
        for value, expected_method in cases:
            with self.subTest(value=value, maxlen=value.maxlen):
                pickled = Pickled.load(dumps(value, protocol=4))
                self.assertFalse(pickled.has_interpretation_error)
                result = get_result(pickled)
                self.assertIsInstance(result, deque)
                self.assertEqual(result, value)
                self.assertEqual(result.maxlen, value.maxlen)

                methods = [
                    call.func.attr
                    for call in pickled.properties.calls
                    if isinstance(call.func, ast.Attribute)
                ]
                self.assertIn(expected_method, methods)
                self.assertLess(check_safety(pickled).severity, Severity.LIKELY_OVERTLY_MALICIOUS)

        shared = deque([1, 2])
        pickled_shared = Pickled.load(dumps([shared, shared], protocol=4))
        self.assertFalse(pickled_shared.has_interpretation_error)
        first, second = get_result(pickled_shared)
        self.assertIs(first, second)
        self.assertEqual(first, shared)

    def test_list_subclass_append_and_appends_round_trip(self):
        for items, expected_method in (([1], "append"), ([1, 2], "extend")):
            with self.subTest(items=items):
                value = _ListSubclass(items)
                pickled = Pickled.load(dumps(value, protocol=4))
                self.assertFalse(pickled.has_interpretation_error)
                result = get_result(pickled)
                self.assertIsInstance(result, _ListSubclass)
                self.assertEqual(result, value)

                methods = [
                    call.func.attr
                    for call in pickled.properties.calls
                    if isinstance(call.func, ast.Attribute)
                ]
                self.assertIn(expected_method, methods)

    def test_append_and_appends_reject_missing_or_mark_target(self):
        malformed_cases = [
            ("append_empty_stack", [fpickle.Proto(4), fpickle.BinInt1(1), fpickle.Append()]),
            (
                "append_mark_target",
                [fpickle.Proto(4), fpickle.Mark(), fpickle.BinInt1(1), fpickle.Append()],
            ),
            (
                "appends_empty_stack",
                [fpickle.Proto(4), fpickle.Mark(), fpickle.BinInt1(1), fpickle.Appends()],
            ),
            (
                "appends_mark_target",
                [
                    fpickle.Proto(4),
                    fpickle.Mark(),
                    fpickle.Mark(),
                    fpickle.BinInt1(1),
                    fpickle.Appends(),
                ],
            ),
        ]
        for label, opcodes in malformed_cases:
            with self.subTest(case=label):
                pickled = Pickled([*opcodes, fpickle.Stop()])
                _ = pickled.ast
                self.assertTrue(pickled.has_interpretation_error)
                self.assertGreater(check_safety(pickled).severity, Severity.LIKELY_SAFE)

    @correctness_test("abcdefg")
    def test_strings(self):
        pass

    @correctness_test(b"abcdefg")
    def test_bytes(self):
        pass

    def test_bytearray8_round_trip(self):
        for size in (0, 256, 65536):
            with self.subTest(size=size):
                value = bytearray(range(256)) * (size // 256)
                original = dumps([value, value, value.copy()], protocol=5)
                pickled = Pickled.load(original)
                self.assertEqual(pickled.dumps(), original)
                self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)
                self.assertFalse(pickled.has_import)
                self.assertFalse(pickled.has_call)

                first, shared, separate = get_result(pickled)
                self.assertIsInstance(first, bytearray)
                self.assertEqual(first, value)
                self.assertIs(first, shared)
                first.append(42)
                self.assertEqual(separate, value)

    def test_bytearray8_mutations_through_memo(self):
        data = Pickled(
            [
                fpickle.Proto.create(5),
                fpickle.ByteArray8(b"ab"),
                fpickle.Memoize(),
                fpickle.BinGet(0),
                fpickle.BinInt1(0),
                fpickle.BinInt1(ord("A")),
                fpickle.SetItem(),
                fpickle.BinInt1(0),
                fpickle.Append(),
                fpickle.Mark(),
                fpickle.BinInt1(255),
                fpickle.BinInt1(ord("B")),
                fpickle.Appends(),
                fpickle.Mark(),
                fpickle.BinInt(-1),
                fpickle.BinInt1(ord("C")),
                fpickle.BinInt1(1),
                fpickle.BinInt1(ord("X")),
                fpickle.BinInt1(1),
                fpickle.BinInt1(ord("Y")),
                fpickle.SetItems(),
                fpickle.Mark(),
                fpickle.SetItems(),
                fpickle.Mark(),
                fpickle.Appends(),
                fpickle.TupleTwo(),
                fpickle.Stop(),
            ]
        ).dumps()
        pickled = Pickled.load(data)
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)
        for result in (get_result(pickled), loads(data), pickle._loads(data), fickling.loads(data)):
            first, shared = result
            self.assertIs(first, shared)
            self.assertIsInstance(first, bytearray)
            self.assertEqual(first, b"AY\x00\xffC")

    def test_bytearray8_mutations_with_computed_operand(self):
        for opcode, prefix, method in (
            (fpickle.Append(), [], "extend"),
            (fpickle.Appends(), [fpickle.Mark()], "extend"),
            (fpickle.SetItem(), [fpickle.BinInt1(0)], "__setitem__"),
            (fpickle.SetItems(), [fpickle.Mark(), fpickle.BinInt1(0)], "__setitem__"),
        ):
            with self.subTest(opcode=opcode.name):
                pickled = Pickled(
                    [
                        fpickle.Proto.create(5),
                        fpickle.ByteArray8(b"a"),
                        *prefix,
                        fpickle.Global.create("builtins", "int"),
                        fpickle.EmptyTuple(),
                        fpickle.Reduce(),
                        opcode,
                        fpickle.Stop(),
                    ]
                )
                self.assertEqual(get_result(pickled), loads(pickled.dumps()))
                self.assertGreater(check_safety(pickled).severity, Severity.LIKELY_SAFE)
                methods = [
                    call.func.attr
                    for call in pickled.properties.calls
                    if isinstance(call.func, ast.Attribute)
                ]
                self.assertEqual(methods, [method])

    def test_bytearray8_setitems_resizes_before_next_write(self):
        data = Pickled(
            [
                fpickle.Proto.create(5),
                fpickle.ByteArray8(b"abc"),
                fpickle.Mark(),
                fpickle.Global.create("builtins", "slice"),
                fpickle.BinInt1(1),
                fpickle.BinInt1(2),
                fpickle.TupleTwo(),
                fpickle.Reduce(),
                fpickle.ShortBinBytes(b"XY"),
                fpickle.BinInt1(3),
                fpickle.BinInt1(ord("Z")),
                fpickle.SetItems(),
                fpickle.Stop(),
            ]
        ).dumps()
        for result in (get_result(Pickled.load(data)), loads(data), pickle._loads(data)):
            self.assertEqual(result, bytearray(b"aXYZ"))

    def test_bytearray8_setitems_requires_pairs(self):
        pickled = Pickled(
            [
                fpickle.ByteArray8(b"a"),
                fpickle.Mark(),
                fpickle.BinInt1(0),
                fpickle.SetItems(),
                fpickle.Stop(),
            ]
        )
        with self.assertRaises(fpickle.InterpretationError):
            Interpreter(pickled).to_ast()

    def test_bytearray8_encoding(self):
        value = bytearray(b"123")
        pickled = Pickled([fpickle.Proto.create(5), fpickle.Stop()])
        pickled.insert_python_obj(1, value)
        self.assertIsInstance(pickled[1], fpickle.ByteArray8)
        value.clear()
        encoded = pickle.BYTEARRAY8 + (3).to_bytes(8, "little") + b"123"
        self.assertEqual(pickled[1].data, encoded)
        for load in (loads, pickle._loads):
            result = load(pickled.dumps())
            self.assertIsInstance(result, bytearray)
            self.assertEqual(result, b"123")

    def test_bytearray8_preserves_real_calls(self):
        pickled = Pickled(
            [
                fpickle.Proto.create(5),
                fpickle.ByteArray8(b"unused"),
                fpickle.Pop(),
                fpickle.Global.create("builtins", "bytearray"),
                fpickle.EmptyTuple(),
                fpickle.Reduce(),
                fpickle.Stop(),
            ]
        )
        self.assertEqual([unparse(call.func) for call in pickled.properties.calls], ["bytearray"])
        self.assertNotIn(
            "UnusedVariables", [r.analysis_name for r in check_safety(pickled).results]
        )

    def test_bytearray8_truncated_payload(self):
        pickled = Pickled([fpickle.Proto.create(5), fpickle.ByteArray8(b"abc"), fpickle.Stop()])
        truncated = pickled.dumps()[:-2]
        with self.assertRaises(fpickle.PickleDecodeError):
            Pickled.load(truncated)
        self.assertTrue(Pickled.load(truncated, fail_on_decode_error=False).has_invalid_opcode)

    def test_call(self):
        pickled = Pickled(
            [
                fpickle.Global.create("builtins", "eval"),
                fpickle.Mark(),
                fpickle.Unicode("(lambda:1234)()"),
                fpickle.Tuple(),
                fpickle.Reduce(),
                fpickle.Stop(),
            ]
        )
        self.assertEqual(1234, get_result(pickled))

    def test_inst(self):
        pickled = Pickled(
            [
                fpickle.Mark(),
                fpickle.Unicode("1234"),
                fpickle.Inst.create("builtins", "int"),
                fpickle.Stop(),
            ]
        )
        self.assertEqual(1234, get_result(pickled))

    def test_dumps(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertEqual(pickled, loaded.dumps())

    def test_insert(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        loaded.insert_python_eval("[5, 6, 7, 8]", use_output_as_unpickle_result=True)
        self.assertIsInstance(loaded[-1], fpickle.Stop)

        # Make sure the injected code cleans up the stack after itself:
        interpreter = Interpreter(loaded)
        interpreter.run()
        self.assertEqual(len(interpreter.stack), 0)

        # Make sure the output is correct
        evaluated = loads(loaded.dumps())
        self.assertEqual([5, 6, 7, 8], evaluated)

    def test_insert_list_arg(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        loaded.insert_python(
            [1, 2, ["a", "b"], 3],
            module="builtins",
            attr="tuple",
            use_output_as_unpickle_result=True,
            run_first=False,
        )
        self.assertIsInstance(loaded[-1], fpickle.Stop)

        # Make sure the injected code cleans up the stack after itself:
        interpreter = Interpreter(loaded)
        interpreter.run()
        self.assertEqual(len(interpreter.stack), 0)

        # Make sure the output is correct
        evaluated = loads(loaded.dumps())
        self.assertEqual((1, 2, ["a", "b"], 3), evaluated)

    def test_insert_run_last(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        loaded.insert_python_eval(
            "[5, 6, 7, 8]", run_first=False, use_output_as_unpickle_result=False
        )
        self.assertEqual(sum(1 for op in loaded if isinstance(op, fpickle.Stop)), 1)
        self.assertIsInstance(loaded[-1], fpickle.Stop)

        # Make sure the injected code cleans up the stack after itself:
        interpreter = Interpreter(loaded)
        interpreter.run()
        self.assertEqual(len(interpreter.stack), 0)

        # Make sure the output is correct
        evaluated = loads(loaded.dumps())
        self.assertEqual([1, 2, 3, 4], evaluated)

    def test_insert_run_last_replace_output(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        loaded.insert_python_eval(
            "[5, 6, 7, 8]", run_first=False, use_output_as_unpickle_result=True
        )
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        evaluated = loads(loaded.dumps())
        self.assertEqual([5, 6, 7, 8], evaluated)

    def test_unused_variables(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        self.assertIsInstance(loaded[-1], fpickle.Stop)
        # The injected eval's output is discarded, so `_var0` really is unused.
        loaded.insert_python_eval("[5, 6, 7, 8]", run_first=False)
        interpreter = Interpreter(loaded)
        unused = interpreter.unused_variables()
        self.assertEqual(len(unused), 1)
        self.assertIn("_var0", unused)
        test_unused_variables_results = check_safety(loaded).to_dict()
        self.assertEqual(test_unused_variables_results["severity"], "OVERTLY_MALICIOUS")

    def test_variable_used_only_in_result(self):
        # `unused_assignments()` must scan the `result = ...` assignment it stops at. Here the
        # injected eval's output becomes the unpickling result, which is `_var0`'s only use.
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        loaded.insert_python_eval(
            "[5, 6, 7, 8]", run_first=False, use_output_as_unpickle_result=True
        )
        self.assertEqual(len(Interpreter(loaded).unused_variables()), 0)

    def test_variable_used_only_inside_a_tuple(self):
        # `ast.walk()` only descends into node fields that are lists, so the tuple opcodes must
        # build `ast.Tuple` with a list of elements. Otherwise the interpreter cannot see the use
        # of `_var0` below, and UnusedVariables reports it as unused.
        pickled = Pickled(
            [
                fpickle.Proto.create(2),
                fpickle.EmptyList(),
                fpickle.ShortBinUnicode("decimal"),
                fpickle.ShortBinUnicode("Decimal"),
                fpickle.StackGlobal(),
                fpickle.EmptyTuple(),
                fpickle.Reduce(),  # _var0 = Decimal()
                fpickle.TupleOne(),
                fpickle.Build(),  # _var1.__setstate__((_var0,))
                fpickle.Stop(),
            ]
        )
        self.assertEqual(len(Interpreter(pickled).unused_variables()), 0)
        self.assertEqual(check_safety(pickled).to_dict()["severity"], "LIKELY_SAFE")

    def test_variable_used_only_in_an_assignment_target(self):
        # `unused_assignments()` must scan compound assignment targets: `SETITEM` on a non-empty
        # dict emits `_var1[_var0] = '2'`, so both the dict and the key are used from the target
        # rather than from the value. The first `SETITEM` below takes the empty-dict branch that
        # builds an `ast.Dict`; only the second one emits the subscript assignment.
        pickled = Pickled(
            [
                fpickle.Proto.create(2),
                fpickle.EmptyDict(),
                fpickle.ShortBinUnicode("a"),
                fpickle.ShortBinUnicode("1"),
                fpickle.SetItem(),  # _var1 = {'a': '1'}
                fpickle.ShortBinUnicode("decimal"),
                fpickle.ShortBinUnicode("Decimal"),
                fpickle.StackGlobal(),
                fpickle.ShortBinUnicode("1"),
                fpickle.TupleOne(),
                fpickle.Reduce(),  # _var0 = Decimal('1')
                fpickle.ShortBinUnicode("2"),
                fpickle.SetItem(),  # _var1[_var0] = '2'
                fpickle.Stop(),
            ]
        )
        self.assertEqual(len(Interpreter(pickled).unused_variables()), 0)
        self.assertEqual(check_safety(pickled).to_dict()["severity"], "LIKELY_SAFE")

    def test_injection_recomputes_frame_lengths(self):
        # `pickle._loads` is the pure-Python unpickler, which enforces frames on every version;
        # the C one only started doing so in CPython 3.14.7 / 3.13.15.
        for description, inject, expected in (
            (
                "insert_python_eval",
                lambda p: p.insert_python_eval("[5, 6, 7, 8]", use_output_as_unpickle_result=True),
                [5, 6, 7, 8],
            ),
            (
                "insert_python run last",
                lambda p: p.insert_python_eval(
                    "[5, 6, 7, 8]", run_first=False, use_output_as_unpickle_result=False
                ),
                [1, 2, 3, 4],
            ),
            (
                "append_python",
                lambda p: p.append_python("[9]", pop_result=True),
                [1, 2, 3, 4],
            ),
            (
                "insert_magic_int",
                lambda p: p.insert_magic_int(0xDEADBEEF),
                [1, 2, 3, 4],
            ),
        ):
            with self.subTest(description):
                loaded = Pickled.load(dumps([1, 2, 3, 4], protocol=5))
                inject(loaded)
                self.assertEqual(expected, pickle._loads(loaded.dumps()))

    def test_dumps_is_byte_identical_without_edits(self):
        for description, obj in (
            ("small list", [1, 2, 3, 4]),
            ("large unframed bytes", b"x" * 100000),
            # Framed, then unframed, then framed again: CPython puts large objects outside frames.
            ("interleaved framed and unframed", [1, b"y" * 100000, 2]),
            ("several full frames", list(range(200000))),
        ):
            for protocol in (2, 4, 5):
                with self.subTest(f"{description}, protocol {protocol}"):
                    original = dumps(obj, protocol=protocol)
                    self.assertEqual(original, Pickled.load(original).dumps())

    def test_injection_preserves_unframed_regions(self):
        # Same interleaved shape as above, but edited, so the frames get recomputed.
        obj = [1, b"y" * 100000, 2]
        loaded = Pickled.load(dumps(obj, protocol=5))
        loaded.insert_python_eval("None", run_first=False, use_output_as_unpickle_result=False)
        self.assertEqual(obj, pickle._loads(loaded.dumps()))

    @stacked_correctness_test([1, 2, 3, 4], [5, 6, 7, 8])
    def test_stacked_pickles(self):
        pass

    def test_insert_stacked(self):
        tmpfile = NamedTemporaryFile("wb", delete=False)
        try:
            tmpfile.write(dumps([1, 2, 3, 4]))
            tmpfile.write(dumps(["a", "b", "c", "d"]))
            tmpfile.write(dumps(1234567))
            tmpfile.close()

            # Ensure it fails if we try and inject into the fourth stacked pickle (there are only 3)
            self.assertNotEqual(
                main(["", tmpfile.name, "--inject", 'print("foo")', "--inject-target", "3"]), 0
            )

            # Inject into the second pickle (this should work)
            try:
                with NamedTemporaryFile("wb", delete=False) as outfile, redirect_stdout(outfile):
                    retval = main(
                        [
                            "",
                            tmpfile.name,
                            "--inject",
                            "(lambda:7654321)()",
                            "--inject-target",
                            "1",
                            "--replace-result",
                        ]
                    )
                    self.assertEqual(retval, 0)
                    outfile.close()
                with open(outfile.name, "rb") as f:
                    stacked = StackedPickle.load(f)
            finally:
                Path(outfile.name).unlink()

            self.assertEqual(len(stacked), 3)
            self.assertEqual(7654321, get_result(stacked[1]))

        finally:
            Path(tmpfile.name).unlink()

    def test_duplicate_proto(self):
        pickled = dumps([1, 2, 3, 4])
        loaded = Pickled.load(pickled)
        test_duplicate_proto_one_results = check_safety(loaded).to_dict()
        print(test_duplicate_proto_one_results)
        self.assertEqual(test_duplicate_proto_one_results["severity"], "LIKELY_SAFE")
        loaded.insert(-1, fpickle.Proto.create(1))
        loaded.insert(-1, fpickle.Proto.create(2))
        test_duplicate_proto_two_results = check_safety(loaded).to_dict()
        self.assertEqual(test_duplicate_proto_two_results["severity"], "LIKELY_UNSAFE")

    def test_ext1(self):
        """Test EXT1 opcode (1-byte extension code)."""
        import copyreg
        import io

        # Register extension for test
        copyreg.add_extension("collections", "OrderedDict", 42)
        try:
            # Build raw pickle bytes: PROTO 2, EXT1(42), EMPTY_TUPLE, REDUCE, STOP
            pickle_bytes = bytes(
                [
                    0x80,
                    0x02,  # PROTO 2
                    0x82,
                    42,  # EXT1 with code 42
                    0x29,  # EMPTY_TUPLE
                    0x52,  # REDUCE
                    0x2E,  # STOP
                ]
            )
            pickled = Pickled.load(io.BytesIO(pickle_bytes))
            result = get_result(pickled)
            self.assertIsInstance(result, OrderedDict)
            self.assertEqual(result, OrderedDict())

            # Compare with real pickle
            real_result = loads(pickle_bytes)
            self.assertEqual(type(result), type(real_result))
        finally:
            copyreg.remove_extension("collections", "OrderedDict", 42)

    def test_ext2(self):
        """Test EXT2 opcode (2-byte extension code)."""
        import copyreg
        import io
        import struct
        from collections import Counter

        # Register extension with code > 255 (requires EXT2)
        copyreg.add_extension("collections", "Counter", 1000)
        try:
            # Build raw pickle bytes: PROTO 2, EXT2(1000), EMPTY_TUPLE, REDUCE, STOP
            pickle_bytes = (
                bytes([0x80, 0x02, 0x83])  # PROTO 2, EXT2
                + struct.pack("<H", 1000)  # 1000 as 2-byte little-endian
                + bytes([0x29, 0x52, 0x2E])  # EMPTY_TUPLE, REDUCE, STOP
            )
            pickled = Pickled.load(io.BytesIO(pickle_bytes))
            result = get_result(pickled)
            self.assertIsInstance(result, Counter)
            self.assertEqual(result, Counter())

            # Compare with real pickle
            real_result = loads(pickle_bytes)
            self.assertEqual(type(result), type(real_result))
        finally:
            copyreg.remove_extension("collections", "Counter", 1000)

    def test_ext4(self):
        """Test EXT4 opcode (4-byte extension code)."""
        import copyreg
        import io
        import struct
        from collections import deque

        # Register extension with code > 65535 (requires EXT4)
        copyreg.add_extension("collections", "deque", 100000)
        try:
            # Build raw pickle bytes: PROTO 2, EXT4(100000), EMPTY_TUPLE, REDUCE, STOP
            pickle_bytes = (
                bytes([0x80, 0x02, 0x84])  # PROTO 2, EXT4
                + struct.pack("<I", 100000)  # 100000 as 4-byte little-endian
                + bytes([0x29, 0x52, 0x2E])  # EMPTY_TUPLE, REDUCE, STOP
            )
            pickled = Pickled.load(io.BytesIO(pickle_bytes))
            result = get_result(pickled)
            self.assertIsInstance(result, deque)
            self.assertEqual(result, deque())

            # Compare with real pickle
            real_result = loads(pickle_bytes)
            self.assertEqual(type(result), type(real_result))
        finally:
            copyreg.remove_extension("collections", "deque", 100000)

    def test_ext_with_function(self):
        """Test EXT opcode with a function (not just classes)."""
        import copyreg
        import io
        import os.path

        # Register a function as extension
        copyreg.add_extension("os.path", "join", 200)
        try:
            # Build raw pickle bytes:
            # PROTO 2, EXT1(200), SHORT_BINUNICODE("/home"),
            # SHORT_BINUNICODE("user"), TUPLE2, REDUCE, STOP
            pickle_bytes = bytes(
                [
                    0x80,
                    0x02,  # PROTO 2
                    0x82,
                    200,  # EXT1 with code 200
                    0x8C,
                    5,
                    ord("/"),
                    ord("h"),
                    ord("o"),
                    ord("m"),
                    ord("e"),  # SHORT_BINUNICODE "/home"
                    0x8C,
                    4,
                    ord("u"),
                    ord("s"),
                    ord("e"),
                    ord("r"),  # SHORT_BINUNICODE "user"
                    0x86,  # TUPLE2 (creates tuple from top 2 stack items)
                    0x52,  # REDUCE
                    0x2E,  # STOP
                ]
            )
            pickled = Pickled.load(io.BytesIO(pickle_bytes))
            result = get_result(pickled)
            self.assertEqual(result, os.path.join("/home", "user"))  # noqa: PTH118

            # Compare with real pickle
            real_result = loads(pickle_bytes)
            self.assertEqual(result, real_result)
        finally:
            copyreg.remove_extension("os.path", "join", 200)
