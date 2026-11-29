import os
import pickle
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fickling.analysis import Severity
from fickling.fickle import PickleDecodeError
from fickling.loader import RelaxedZipFile, ScanResult, scan_file, scan_zip_archive
from test._helpers import blocked_pickle


class ScanFixtureCase(unittest.TestCase):
    def setUp(self):
        self.tempdir = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write_file(self, name: str, data: bytes) -> str:
        path = self.tempdir / name
        path.write_bytes(data)
        return str(path)

    def write_zip(self, members: dict[str, bytes]) -> str:
        path = self.tempdir / "model.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return str(path)


class TestScanFile(ScanFixtureCase):
    def test_detects_malicious_payload(self):
        path = self.write_file("model.txt", blocked_pickle())
        result = scan_file(path)
        self.assertFalse(result.is_safe)
        self.assertGreater(result.severity, Severity.LIKELY_SAFE)
        self.assertGreater(len(result.results), 0)
        self.assertEqual(result.filepath, path)

    def test_safe_data(self):
        path = self.write_file("model.pkl", pickle.dumps([1, 2, 3]))
        result = scan_file(path)
        self.assertTrue(result.is_safe)
        self.assertEqual(result.severity, Severity.LIKELY_SAFE)
        self.assertEqual(result.errors, [])

    def test_graceful_corrupted(self):
        path = self.write_file("model.pkl", b"\x00\x01\x02\x03corrupt")
        result = scan_file(path, graceful=True)
        self.assertIsInstance(result, ScanResult)
        self.assertFalse(bool(result))
        self.assertGreater(len(result.errors), 0)

    def test_non_graceful_corrupted_raises(self):
        path = self.write_file("model.pkl", b"\x00\x01\x02\x03corrupt")
        with self.assertRaises(PickleDecodeError):
            scan_file(path, graceful=False)

    def test_nonexistent_graceful(self):
        result = scan_file(str(self.tempdir / "missing.pkl"), graceful=True)
        self.assertIsInstance(result, ScanResult)
        self.assertFalse(bool(result))
        self.assertGreater(len(result.errors), 0)
        self.assertEqual(result.severity, Severity.SUSPICIOUS)

    def test_nonexistent_non_graceful_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_file(str(self.tempdir / "missing.pkl"), graceful=False)

    def test_graceful_analysis_error_escalates_to_likely_unsafe(self):
        path = self.write_file("model.pkl", pickle.dumps([1, 2, 3]))
        with patch(
            "fickling.loader.check_safety",
            side_effect=RuntimeError("analysis bug"),
        ):
            result = scan_file(path, graceful=True)
        self.assertGreaterEqual(result.severity, Severity.LIKELY_UNSAFE)
        self.assertFalse(bool(result))
        self.assertTrue(any("Analysis error" in e for e in result.errors))


class TestScanZipArchive(ScanFixtureCase):
    def test_detects_malicious_pkl(self):
        zip_path = self.write_zip({"model.pkl": blocked_pickle()})
        results = scan_zip_archive(zip_path)
        self.assertIn("model.pkl", results)
        self.assertFalse(results["model.pkl"].is_safe)

    def test_skips_non_pickle_extensions(self):
        zip_path = self.write_zip({"readme.txt": b"hello", "model.pkl": pickle.dumps([1, 2, 3])})
        results = scan_zip_archive(zip_path)
        self.assertNotIn("readme.txt", results)
        self.assertIn("model.pkl", results)

    def test_scans_all_pickle_extensions(self):
        safe_data = pickle.dumps(42)
        zip_path = self.write_zip({f"model.{ext}": safe_data for ext in ("pkl", "pickle", "bin")})
        results = scan_zip_archive(zip_path)
        self.assertEqual(len(results), 3)

    def test_bad_zip_graceful(self):
        bad_path = self.write_file("bad.zip", b"not a zip file at all")
        results = scan_zip_archive(bad_path, graceful=True)
        self.assertIn("<archive>", results)
        self.assertGreater(len(results["<archive>"].errors), 0)

    def test_bad_zip_non_graceful_raises(self):
        bad_path = self.write_file("bad.zip", b"not a zip file at all")
        with self.assertRaises(zipfile.BadZipFile):
            scan_zip_archive(bad_path, graceful=False)

    def test_nonexistent_graceful(self):
        results = scan_zip_archive(str(self.tempdir / "missing.zip"), graceful=True)
        self.assertIn("<archive>", results)
        self.assertGreater(len(results["<archive>"].errors), 0)

    def test_nonexistent_non_graceful_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_zip_archive(str(self.tempdir / "missing.zip"), graceful=False)

    def test_graceful_mixed_good_and_bad_members(self):
        zip_path = self.write_zip(
            {"good.pkl": pickle.dumps([1, 2, 3]), "bad.pkl": b"\x00\x01corrupt_pickle"}
        )
        results = scan_zip_archive(zip_path, graceful=True)
        self.assertIn("good.pkl", results)
        self.assertIn("bad.pkl", results)
        self.assertTrue(results["good.pkl"].is_safe)
        self.assertGreater(len(results["bad.pkl"].errors), 0)


class TestScanResult(unittest.TestCase):
    def test_bool_contract(self):
        safe = ScanResult(
            filepath="a.pkl",
            severity=Severity.LIKELY_SAFE,
            results=[],
            errors=[],
        )
        self.assertTrue(bool(safe))

        unsafe = ScanResult(
            filepath="b.pkl",
            severity=Severity.LIKELY_UNSAFE,
            results=[],
            errors=[],
        )
        self.assertFalse(bool(unsafe))

        with_errors = ScanResult(
            filepath="c.pkl",
            severity=Severity.LIKELY_SAFE,
            results=[],
            errors=["some error"],
        )
        self.assertFalse(bool(with_errors))

    def test_is_safe_boundary_at_possibly_unsafe(self):
        result = ScanResult(
            filepath="x.pkl",
            severity=Severity.POSSIBLY_UNSAFE,
            results=[],
            errors=[],
        )
        self.assertFalse(result.is_safe)

    def test_repr(self):
        sr = ScanResult(
            filepath="test.pkl",
            severity=Severity.SUSPICIOUS,
            results=[],
            errors=["err"],
        )
        r = repr(sr)
        self.assertIn("test.pkl", r)
        self.assertIn("SUSPICIOUS", r)
        self.assertIn("results=0", r)
        self.assertIn("errors=1", r)


class TestRelaxedZipFile(ScanFixtureCase):
    def test_reads_valid_files(self):
        zip_path = self.write_zip({"data.pkl": pickle.dumps({"key": "value"})})
        with RelaxedZipFile(zip_path, "r") as rzf:
            data = rzf.read("data.pkl")
            self.assertIsNotNone(data)
            obj = pickle.loads(data)
            self.assertEqual(obj, {"key": "value"})

    def test_reads_and_scans_member_with_bad_crc(self):
        content = pickle.dumps(os.system)
        zip_path = self.write_zip(
            {"model/data.pkl": content, "model/metadata.pkl": pickle.dumps({"version": 1})}
        )

        # Corrupt the CRC-32 in the first member's central directory entry
        # (offset 16 from PK\x01\x02 signature)
        raw = bytearray(Path(zip_path).read_bytes())
        cd_sig = b"PK\x01\x02"
        cd_idx = raw.find(cd_sig)
        crc_offset = cd_idx + 16
        raw[crc_offset : crc_offset + 4] = struct.pack("<I", 0xDEADBEEF)
        Path(zip_path).write_bytes(raw)

        # Standard ZipFile should raise on read
        with (
            zipfile.ZipFile(zip_path, "r") as zf,
            self.assertRaises(zipfile.BadZipFile),
        ):
            zf.read("model/data.pkl")

        # RelaxedZipFile should succeed
        with RelaxedZipFile(zip_path, "r") as rzf:
            data = rzf.read("model/data.pkl")
            self.assertEqual(data, content)

        results = scan_zip_archive(zip_path)
        flagged = results["model/data.pkl"]
        self.assertEqual(flagged.errors, [])
        self.assertGreaterEqual(flagged.severity, Severity.LIKELY_OVERTLY_MALICIOUS)
        sibling = results["model/metadata.pkl"]
        self.assertEqual(sibling.errors, [])
        self.assertEqual(sibling.severity, Severity.LIKELY_SAFE)
