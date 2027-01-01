import pickle
from unittest import TestCase

import fickling.fickle as op
from fickling.analysis import AnalysisResult, AnalysisResults, Severity, check_safety
from fickling.fickle import Pickled


class TestSarifExport(TestCase):
    def test_safe_pickle_has_no_results(self):
        pickled = Pickled.load(pickle.dumps([1, 2, 3]))
        sarif = check_safety(pickled).to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "fickling")
        self.assertEqual(driver["rules"], [])
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_malicious_pickle_maps_to_error_with_location_and_trigger(self):
        pickled = Pickled(
            [
                op.Proto.create(4),
                op.ShortBinUnicode("os"),
                op.ShortBinUnicode("system"),
                op.StackGlobal(),
                op.Stop(),
            ]
        )
        sarif = check_safety(pickled).to_sarif(artifact_uri="evil.pkl")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result["ruleId"], "UnsafeImports")
        self.assertEqual(result["level"], "error")
        self.assertEqual(
            result["properties"]["severity"], "LIKELY_OVERTLY_MALICIOUS"
        )
        self.assertIn("trigger", result["properties"])
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "evil.pkl")
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual([rule["id"] for rule in rules], ["UnsafeImports"])
        self.assertEqual(rules[0]["defaultConfiguration"]["level"], "error")

    def test_severity_level_mapping(self):
        expected = {
            Severity.LIKELY_SAFE: "note",
            Severity.POSSIBLY_UNSAFE: "note",
            Severity.SUSPICIOUS: "warning",
            Severity.LIKELY_UNSAFE: "warning",
            Severity.LIKELY_OVERTLY_MALICIOUS: "error",
            Severity.OVERTLY_MALICIOUS: "error",
        }
        pickled = Pickled([op.Stop()])
        for severity, level in expected.items():
            with self.subTest(severity=severity):
                results = AnalysisResults(
                    pickled,
                    [AnalysisResult(severity, "message", "SomeAnalysis")],
                )
                sarif_result = results.to_sarif()["runs"][0]["results"][0]
                self.assertEqual(sarif_result["level"], level)
                self.assertEqual(
                    sarif_result["properties"]["severity"], severity.name
                )

    def test_rules_deduplicated_at_highest_level_and_fallback_name(self):
        pickled = Pickled([op.Stop()])
        results = AnalysisResults(
            pickled,
            [
                AnalysisResult(Severity.SUSPICIOUS, "first", "SomeAnalysis"),
                AnalysisResult(
                    Severity.OVERTLY_MALICIOUS, "second", "SomeAnalysis"
                ),
                AnalysisResult(Severity.LIKELY_SAFE, "third", None),
            ],
        )
        sarif = results.to_sarif()
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 2)
        rules_by_id = {rule["id"]: rule for rule in rules}
        self.assertEqual(
            rules_by_id["SomeAnalysis"]["defaultConfiguration"]["level"],
            "error",
        )
        self.assertIn("FicklingAnalysis", rules_by_id)
        self.assertEqual(
            [result["ruleId"] for result in sarif["runs"][0]["results"]],
            ["SomeAnalysis", "SomeAnalysis", "FicklingAnalysis"],
        )
