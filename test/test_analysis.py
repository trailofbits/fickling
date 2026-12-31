import pickle
from collections import defaultdict
from functools import partial
from unittest import TestCase

import fickling.fickle as op
from fickling.analysis import Severity, check_safety
from fickling.fickle import Pickled
from test._helpers import stack_global_reference, triggers_for


class TestAnalysis(TestCase):
    def test_suspicious_text_in_literal_data(self):
        data = [{"__reduce__": "import os"}]
        pickled = Pickled.load(pickle.dumps(data, protocol=4))
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)

    def test_starmap_callback(self):
        pickled = Pickled(
            [
                op.Global.create("itertools", "starmap"),
                op.Global.create("builtins", "int"),
                op.EmptyTuple(),
                op.TupleTwo(),
                op.Reduce(),
                op.Stop(),
            ]
        )
        result = check_safety(pickled)
        self.assertEqual(result.severity, Severity.POSSIBLY_UNSAFE)
        self.assertIn("CallbackArguments", [r.analysis_name for r in result.results])

    def test_defaultdict_factories(self):
        for protocol in (2, 4):
            for factory in (list, int, set, None):
                with self.subTest(protocol=protocol, factory=factory):
                    pickled = Pickled.load(pickle.dumps(defaultdict(factory), protocol=protocol))
                    result = check_safety(pickled)
                    self.assertNotIn("CallbackArguments", [r.analysis_name for r in result.results])
                    self.assertEqual(result.severity, Severity.LIKELY_SAFE)

    def test_computed_factory(self):
        pickled = Pickled.load(pickle.dumps(defaultdict(partial(int)), protocol=4))
        findings = [r.analysis_name for r in check_safety(pickled).results]
        self.assertIn("CallbackArguments", findings)

    def test_callback_from_memo_keeps_its_module(self):
        # An import of the same name after memoization cannot change the stored factory.
        pickled = Pickled(
            [
                op.Proto.create(4),
                op.Global.create("example", "list"),
                op.Memoize(),
                op.Pop(),
                op.Global.create("builtins", "list"),
                op.Pop(),
                op.ShortBinUnicode("collections"),
                op.ShortBinUnicode("defaultdict"),
                op.StackGlobal(),
                op.BinGet(0),
                op.TupleOne(),
                op.Reduce(),
                op.Stop(),
            ]
        )
        findings = [
            r for r in check_safety(pickled).results if r.analysis_name == "CallbackArguments"
        ]
        self.assertEqual([r.severity for r in findings], [Severity.POSSIBLY_UNSAFE])

    # Protocols 0-2 write Python 2 names, which the unpickler maps back to Python 3 modules.
    def test_python2_names_of_stdlib_modules(self):
        for protocol in (0, 1, 2):
            with self.subTest(protocol=protocol):
                data = pickle.dumps(
                    {"counts": defaultdict(int), "tags": defaultdict(list)}, protocol
                )
                self.assertIn(b"__builtin__", data)
                result = check_safety(Pickled.load(data))
                self.assertEqual(result.severity, Severity.LIKELY_SAFE)

    def test_python2_names_of_unsafe_modules(self):
        for module, name in (
            ("cPickle", "loads"),
            ("thread", "start_new_thread"),
            ("SocketServer", "TCPServer"),
            ("Tkinter", "Tk"),
            ("__builtin__", "reduce"),
        ):
            with self.subTest(module=module):
                pickled = Pickled([op.Global.create(module, name), op.Stop()])
                result = check_safety(pickled)
                self.assertEqual(result.severity, Severity.LIKELY_OVERTLY_MALICIOUS)
                self.assertIn(f"from {module} import {name}", triggers_for(result, "UnsafeImports"))

    def test_python2_name_of_private_stdlib_function(self):
        pickled = Pickled([op.Global.create("copy_reg", "_slotnames"), op.Stop()])
        self.assertGreater(check_safety(pickled).severity, Severity.LIKELY_SAFE)

    def test_file_opener_reference(self):
        pickled = Pickled([op.Global.create("codecs", "open"), op.Stop()])
        self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_OVERTLY_MALICIOUS)

    def test_benign_pickle(self):
        for module, name in (
            ("collections", "deque"),
            ("collections.abc", "Iterable"),
            ("itertools", "starmap"),
        ):
            with self.subTest(module=module):
                pickled = stack_global_reference(module, name)
                self.assertEqual(check_safety(pickled).severity, Severity.LIKELY_SAFE)

    # EXT opcodes generate ast.Import nodes, which have no module attribute.
    def test_extension_opcodes_do_not_crash_analysis(self):
        for opcode in (op.Ext1, op.Ext2, op.Ext4):
            with self.subTest(opcode=opcode.name):
                pickled = Pickled([op.Proto.create(2), opcode(1), op.Stop()])
                self.assertGreater(check_safety(pickled).severity, Severity.LIKELY_SAFE)
