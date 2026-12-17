"""
This test module checks against inputs that previously caused crashes
"""

import io
import pickle
from ast import unparse
from base64 import b64decode
from functools import wraps
from unittest import TestCase

from fickling.analysis import Severity, check_safety
from fickling.exception import ExpansionAttackError, ResourceExhaustionError
from fickling.fickle import (
    AddItems,
    Append,
    BinGet,
    BinInt1,
    BinPut,
    BinUnicode,
    Dup,
    EmptyDict,
    EmptyList,
    EmptySet,
    Get,
    Global,
    Inst,
    Interpreter,
    InterpreterLimits,
    Mark,
    Memoize,
    Pickled,
    Pop,
    Proto,
    Reduce,
    SetItem,
    ShortBinUnicode,
    StackGlobal,
    Stop,
    Tuple,
)


def unparse_test(pickled: bytes):
    def decorator(func):
        @wraps(func)
        def wrapper(self: TestCase):
            ast = Pickled.load(pickled).ast
            _ = unparse(ast)

        return wrapper

    return decorator


class TestCrashes(TestCase):
    @unparse_test(
        b64decode(
            """gAJ9cQAoWA8AAABzdHJpbmdfdG9fdG9rZW5xAX1xAlgBAAAAKnEDY3RvcmNoLl91dGlscwpfcmVi
dWlsZF90ZW5zb3JfdjIKcQQoKFgHAAAAc3RvcmFnZXEFY3RvcmNoCkxvbmdTdG9yYWdlCnEGWAEA
AAAwcQdYAwAAAGNwdXEIS010cQlRSwEpKYljY29sbGVjdGlvbnMKT3JkZXJlZERpY3QKcQopUnEL
dHEMUnENc1gPAAAAc3RyaW5nX3RvX3BhcmFtcQ5jdG9yY2gubm4ubW9kdWxlcy5jb250YWluZXIK
UGFyYW1ldGVyRGljdApxDymBcRB9cREoWAgAAAB0cmFpbmluZ3ESiFgLAAAAX3BhcmFtZXRlcnNx
E2gKKVJxFGgDY3RvcmNoLl91dGlscwpfcmVidWlsZF9wYXJhbWV0ZXIKcRVoBCgoaAVjdG9yY2gK
RmxvYXRTdG9yYWdlCnEWWAEAAAAxcRdYBgAAAGN1ZGE6MHEYTQADdHEZUUsASwFNAAOGcRpNAANL
AYZxG4loCilScRx0cR1ScR6IaAopUnEfh3EgUnEhc1gIAAAAX2J1ZmZlcnNxImgKKVJxI1gbAAAA
X25vbl9wZXJzaXN0ZW50X2J1ZmZlcnNfc2V0cSRjX19idWlsdGluX18Kc2V0CnElXXEmhXEnUnEo
WA8AAABfYmFja3dhcmRfaG9va3NxKWgKKVJxKlgWAAAAX2lzX2Z1bGxfYmFja3dhcmRfaG9va3Er
TlgOAAAAX2ZvcndhcmRfaG9va3NxLGgKKVJxLVgSAAAAX2ZvcndhcmRfcHJlX2hvb2tzcS5oCilS
cS9YEQAAAF9zdGF0ZV9kaWN0X2hvb2tzcTBoCilScTFYGgAAAF9sb2FkX3N0YXRlX2RpY3RfcHJl
X2hvb2tzcTJoCilScTNYGwAAAF9sb2FkX3N0YXRlX2RpY3RfcG9zdF9ob29rc3E0aAopUnE1WAgA
AABfbW9kdWxlc3E2aAopUnE3WAUAAABfa2V5c3E4fXE5aANOc3VidS4="""
        )
    )
    def test_stable_diffusion(self):
        """Reproduces https://github.com/trailofbits/fickling/issues/22"""

    @unparse_test(
        io.BytesIO(
            b"\x80\x04\x95\x82\x00\x00\x00\x00\x00\x00\x00(\x8c\x05numpy\x8c\x06poly1d\x93\x94\x8c\x05numpy\x8c\x04size\x93\x94\x8c\x05numpy\x8c\x0c__builtins__\x93\x94h\x00N\x85R\x94h\x03\x94h\x02\x94h\x04(\x8c\x05shapeh\x05dbh\x01h\x04\x8c\x04eval\x86R\x8c\x1d__import__('os').system('id')\x85R1N."
        )
    )
    def test_pop_mark(self):
        """Tests the correctness of the POP_MARK opcode by using the bytecode from https://github.com/mindspore-ai/mindspore/issues/183
        This can be simplified to allow for the correctness of additional opcodes to be tested"""

    @unparse_test(io.BytesIO(b'(cos\nsystem\nS"whoami"\no.'))
    def test_obj(self):
        """Tests the correctness of the OBJ opcode"""

    # Based on the CTF challenge shared in https://github.com/trailofbits/fickling/issues/125.
    def test_stack_global_dynamic_import(self):
        alphabet = (
            "Jw~[v5QpA(BY%aKnyT&*x0r9-OpfF}HN4$GU2VhS@XEq!Zt>6_R7#]1b{z3M^D?)d8eImgckPLiuoClW<js"
        )
        pickled = Pickled(
            [
                Proto.create(4),
                # Save itemgetter to memo[0]
                Global.create("operator", "itemgetter"),
                BinPut(0),
                Pop(),
                # _var0 = getattr('', 'join')
                Global.create("builtins", "getattr"),
                Mark(),
                ShortBinUnicode(""),
                ShortBinUnicode("join"),
                Tuple(),
                Reduce(),
                Memoize(),  # memo[1] = join method
                # _var1 = itemgetter(77, 83)(ALPHABET) -> ('o', 's')
                BinGet(0),
                Mark(),
                BinInt1(77),
                BinInt1(83),
                Tuple(),
                Reduce(),  # itemgetter(77, 83)
                Mark(),
                BinUnicode(alphabet),
                Tuple(),
                Reduce(),
                Memoize(),  # memo[2] = ('o', 's')
                # _var2 = ''.join(_var1) -> "os"
                BinGet(1),
                Mark(),
                BinGet(2),
                Tuple(),
                Reduce(),
                Memoize(),  # memo[3] = "os"
                # _var3 = itemgetter(83, 16, 83, 47, 67, 69)(ALPHABET) -> ('s','y','s','t','e','m')
                BinGet(0),
                Mark(),
                BinInt1(83),
                BinInt1(16),
                BinInt1(83),
                BinInt1(47),
                BinInt1(67),
                BinInt1(69),
                Tuple(),
                Reduce(),  # itemgetter(...)
                Mark(),
                BinUnicode(alphabet),
                Tuple(),
                Reduce(),
                Memoize(),  # memo[4] = ('s','y','s','t','e','m')
                # _var4 = ''.join(_var3) -> "system"
                BinGet(1),
                Mark(),
                BinGet(4),
                Tuple(),
                Reduce(),
                Memoize(),  # memo[5] = "system"
                # from _var2 import _var4 (dynamic import via StackGlobal)
                BinGet(3),  # "os"
                BinGet(5),  # "system"
                StackGlobal(),
                Stop(),
            ]
        )
        unparse(pickled.ast)

    def test_missing_mark_before_tuple(self):
        """Reproduces https://github.com/trailofbits/fickling/issues/188"""
        # PROTO 4, TUPLE (0x74='t', requires preceding MARK), STOP
        malformed_bytes = b"\x80\x04t."
        loaded = Pickled.load(io.BytesIO(malformed_bytes))

        # Should not crash when accessing AST
        _ = loaded.ast

        # Should flag as having interpretation error
        self.assertTrue(loaded.has_interpretation_error)

        # Safety check should flag it
        results = check_safety(loaded)
        self.assertGreater(results.severity, Severity.LIKELY_SAFE)

    def test_cyclic_pickle(self):
        """Reproduces https://github.com/trailofbits/fickling/issues/196"""
        # List with itself as value: L = []; L.append(L)
        pickled = Pickled(
            [
                Proto(2),
                EmptyList(),
                Memoize(),
                Get(0),
                Append(),
                Stop(),
            ]
        )

        # Should detect cycles
        self.assertTrue(pickled.has_cycles)

        # Should complete without RecursionError
        result = check_safety(pickled)
        self.assertIsNotNone(result)

        # Cyclic reference should be replaced with placeholders
        code = unparse(pickled.ast)
        self.assertEqual("result = [[...]]", code)

        # Dict with itself as value: d = {}; d["self"] = d
        dict_value_cycle = Pickled(
            [
                Proto(2),
                EmptyDict(),
                Memoize(),
                ShortBinUnicode("self"),
                Get(0),
                SetItem(),
                Stop(),
            ]
        )
        self.assertTrue(dict_value_cycle.has_cycles)
        self.assertEqual("result = {'self': {...}}", unparse(dict_value_cycle.ast))

    def test_impossible_cyclic_pickle(self):
        """Test that impossible cyclic structures raise InterpretationError."""
        # Dict with itself as key: d = {}; d[d] = "value"
        # Python raises: TypeError: unhashable type: 'dict'
        dict_key_cycle = Pickled(
            [
                Proto(2),
                EmptyDict(),
                Memoize(),
                Get(0),
                ShortBinUnicode("value"),
                SetItem(),
                Stop(),
            ]
        )
        # Should flag as having interpretation error
        self.assertTrue(dict_key_cycle.has_interpretation_error)

        # Safety check should flag it
        results = check_safety(dict_key_cycle)
        self.assertGreater(results.severity, Severity.LIKELY_SAFE)

        # Set containing itself: s = set(); s.add(s)
        # Python raises: TypeError: unhashable type: 'set'
        set_cycle = Pickled(
            [
                Proto(4),
                EmptySet(),
                Memoize(),
                Mark(),
                Get(0),
                AddItems(),
                Stop(),
            ]
        )
        # Should flag as having interpretation error
        self.assertTrue(set_cycle.has_interpretation_error)

        # Safety check should flag it
        results = check_safety(set_cycle)
        self.assertGreater(results.severity, Severity.LIKELY_SAFE)

    @staticmethod
    def nested_references(layers: int) -> Pickled:
        """A list whose items are all the previous list: 10**layers strings once expanded."""
        value = "lol"
        for _ in range(layers):
            value = [value] * 10
        return Pickled.load(pickle.dumps(value, protocol=2))

    def test_nested_references(self):
        # Each layer is one memoized list and nine GETs of the layer below.
        pickled = self.nested_references(40)
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)

    def test_call_with_nested_references(self):
        nested = list(self.nested_references(40))[1:-1]  # without PROTO and STOP
        pickled = Pickled(
            [Proto(2), Global.create("example", "f"), Mark(), *nested, Tuple(), Reduce(), Stop()]
        )
        result = check_safety(pickled)
        self.assertGreater(result.severity, Severity.LIKELY_SAFE)
        self.assertIn("f(...)", [r.trigger for r in result.results])


class TestOpcodeEncoding(TestCase):
    def test_inst_encode_round_trips(self):
        """Inst.encode named an attribute the class does not define.

        The property is `cls`; `run` uses it correctly, `encode` did not, so
        encoding any INST opcode raised AttributeError.
        """
        self.assertEqual(Inst.create("os", "system").encode(), b"ios\nsystem\n")


class TestInterpreterLimits(TestCase):
    """Test runtime resource limit enforcement during pickle interpretation.

    These tests verify that InterpreterLimits correctly caps opcodes,
    stack depth, memo size, and GET/PUT ratio during Interpreter.run().
    """

    def test_opcode_limit_enforcement(self):
        """Test that the max_opcodes limit is enforced during interpretation."""
        opcodes = [
            Proto.create(4),
            EmptyList(),
            Memoize(),
        ]
        for _ in range(100):
            opcodes.append(BinGet(0))
            opcodes.append(Append())
        opcodes.append(Stop())

        pickled = Pickled(opcodes)

        strict_limits = InterpreterLimits(max_opcodes=10)
        interpreter = Interpreter(pickled, limits=strict_limits)

        with self.assertRaises(ResourceExhaustionError) as ctx:
            interpreter.run()
        self.assertEqual(ctx.exception.resource_type, "opcodes")

    def test_stack_depth_limit_enforcement(self):
        """Test that the max_stack_depth limit is enforced."""
        # Push many items without popping (DUP duplicates top of stack)
        opcodes = [Proto.create(4), EmptyList()]
        opcodes.extend(Dup() for _ in range(50))
        opcodes.append(Stop())

        pickled = Pickled(opcodes)
        strict_limits = InterpreterLimits(max_stack_depth=10)
        interpreter = Interpreter(pickled, limits=strict_limits)

        with self.assertRaises(ResourceExhaustionError) as ctx:
            interpreter.run()
        self.assertEqual(ctx.exception.resource_type, "stack_depth")

    def test_memo_size_limit_enforcement(self):
        """Test that the max_memo_size limit is enforced."""
        opcodes = [Proto.create(4), EmptyList()]
        # Each Memoize adds a new memo entry
        opcodes.extend(Memoize() for _ in range(20))
        opcodes.append(Stop())

        pickled = Pickled(opcodes)
        strict_limits = InterpreterLimits(max_memo_size=5)
        interpreter = Interpreter(pickled, limits=strict_limits)

        with self.assertRaises(ResourceExhaustionError) as ctx:
            interpreter.run()
        self.assertEqual(ctx.exception.resource_type, "memo_size")

    def test_get_ratio_enforcement(self):
        """Test that GET/PUT ratio limits trigger ExpansionAttackError."""
        opcodes = [
            Proto.create(4),
            EmptyList(),
            Memoize(),  # 1 PUT
        ]
        for _ in range(60):
            opcodes.append(BinGet(0))
            opcodes.append(Append())
        opcodes.append(Stop())

        pickled = Pickled(opcodes)

        strict_limits = InterpreterLimits(max_get_ratio=5)
        interpreter = Interpreter(pickled, limits=strict_limits)

        with self.assertRaises(ExpansionAttackError) as ctx:
            interpreter.run()
        self.assertEqual(ctx.exception.resource_type, "get_ratio")
        self.assertEqual(ctx.exception.limit, 5)

    def test_interpreter_limits_validation(self):
        """Test that InterpreterLimits rejects invalid values."""
        with self.assertRaises(ValueError):
            InterpreterLimits(max_opcodes=0)
        with self.assertRaises(ValueError):
            InterpreterLimits(max_stack_depth=-1)
