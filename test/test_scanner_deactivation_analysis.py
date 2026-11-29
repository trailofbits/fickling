from unittest import TestCase

import fickling.fickle as op
from fickling.analysis import ScannerDeactivation, Severity, check_safety
from fickling.fickle import Pickled
from test._helpers import stack_global_call, triggers_for


class TestScannerDeactivationAnalysis(TestCase):
    def test_fickling_remove_hook(self):
        """Pickle calling fickling.hook.remove_hook to strip safety hooks."""
        pickled = stack_global_call("fickling.hook", "remove_hook")
        res = check_safety(pickled)
        self.assertEqual(res.severity, Severity.OVERTLY_MALICIOUS)
        self.assertTrue(triggers_for(res, "ScannerDeactivation"))

    def test_fickling_deactivate_safe_ml(self):
        """Pickle calling fickling.hook.deactivate_safe_ml_environment."""
        pickled = stack_global_call("fickling.hook", "deactivate_safe_ml_environment")
        res = check_safety(pickled)
        self.assertEqual(res.severity, Severity.OVERTLY_MALICIOUS)
        self.assertTrue(triggers_for(res, "ScannerDeactivation"))

    def test_fickling_remove_hook_via_global_opcode(self):
        """Older Global opcode path should also trigger detection."""
        pickled = Pickled(
            [
                op.Global.create("fickling.hook", "remove_hook"),
                op.EmptyTuple(),
                op.Reduce(),
                op.Stop(),
            ]
        )
        res = check_safety(pickled)
        self.assertEqual(res.severity, Severity.OVERTLY_MALICIOUS)
        self.assertTrue(triggers_for(res, "ScannerDeactivation"))

    def test_benign_import_not_flagged(self):
        """A benign stdlib import should not trigger ScannerDeactivation."""
        pickled = stack_global_call("collections", "OrderedDict")
        res = check_safety(pickled)
        self.assertFalse(triggers_for(res, "ScannerDeactivation"))

    def test_all_scanner_modules_covered(self):
        """Every module in SCANNER_MODULES should be detected by ScannerDeactivation."""
        for module in ScannerDeactivation.SCANNER_MODULES:
            with self.subTest(module=module):
                pickled = stack_global_call(module, "some_func")
                res = check_safety(pickled)
                self.assertTrue(
                    triggers_for(res, "ScannerDeactivation"),
                    f"{module} was not detected by ScannerDeactivation",
                )
