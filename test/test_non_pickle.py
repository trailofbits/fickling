"""Files that are clearly not pickles should not be reported as suspicious pickles."""

import contextlib
import io
import json
import pickle
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

from fickling import scan_file
from fickling.analysis import Severity, is_likely_safe
from fickling.cli import main
from fickling.fickle import EmptyPickleError
from fickling.non_pickle import (
    _is_safetensors,
    _pickle_decoding_is_inert,
    identify_non_pickle_format,
)
from test._helpers import blocked_pickle


def safetensors_bytes(tensor_bytes: int = 8, trailing: bytes = b"") -> bytes:
    header = json.dumps(
        {
            "__metadata__": {"format": "pt"},
            "w": {"dtype": "F32", "shape": [tensor_bytes // 4], "data_offsets": [0, tensor_bytes]},
        }
    ).encode()
    return struct.pack("<Q", len(header)) + header + b"\0" * tensor_bytes + trailing


def gguf_bytes() -> bytes:
    key = b"general.name"
    value = b"tiny"
    kv = struct.pack("<Q", len(key)) + key + struct.pack("<IQ", 8, len(value)) + value
    tensor = struct.pack("<Q", 1) + b"t" + struct.pack("<IQIQ", 1, 4, 0, 0)
    return b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + kv + tensor


def varint(n: int) -> bytes:
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out


def onnx_bytes() -> bytes:
    graph = b"\x12\x01g"  # GraphProto.name
    producer = b"pytorch"
    return (
        b"\x08\x08"  # ir_version = 8
        + b"\x12"
        + varint(len(producer))
        + producer
        + b"\x3a"
        + varint(len(graph))
        + graph
    )


GOOD_FIXTURES = {
    "JSON": b'{"model_type": "bert", "hidden_size": 768}\n',
    "safetensors": safetensors_bytes(),
    "GGUF": gguf_bytes(),
    "ONNX": onnx_bytes(),
}


class NonPickleFixtureCase(unittest.TestCase):
    def setUp(self):
        self.tempdir = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, name: str, data: bytes) -> str:
        path = self.tempdir / name
        path.write_bytes(data)
        return str(path)


class TestNonPickleFormats(NonPickleFixtureCase):
    def test_recognised_formats(self):
        for expected, data in GOOD_FIXTURES.items():
            with self.subTest(expected):
                self.assertEqual(identify_non_pickle_format(data), expected)

    def test_scan_file_skips_them(self):
        for expected, data in GOOD_FIXTURES.items():
            for graceful in (True, False):
                with self.subTest(expected, graceful=graceful):
                    result = scan_file(self.write("f.bin", data), graceful=graceful)
                    self.assertEqual(result.not_pickle_format, expected)
                    self.assertEqual(result.severity, Severity.LIKELY_SAFE)
                    self.assertEqual(result.errors, [])
                    self.assertEqual(result.results, [])

    def test_is_likely_safe(self):
        for expected, data in GOOD_FIXTURES.items():
            with self.subTest(expected):
                self.assertTrue(is_likely_safe(self.write("f", data)))

    def test_cli_check_safety(self):
        for expected, data in GOOD_FIXTURES.items():
            with self.subTest(expected):
                proc = subprocess.run(
                    [sys.executable, "-m", "fickling", "--check-safety", self.write("f", data)],
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(f"Not a pickle (detected {expected})", proc.stdout)
                self.assertNotIn("DO NOT TRUST", proc.stderr)

    def test_json_output_records_the_skip(self):
        path = self.write("f", GOOD_FIXTURES["GGUF"])
        for name, run in (
            ("api.json", lambda out: scan_file(path, json_output_path=out)),
            (
                "cli.json",
                lambda out: subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "fickling",
                        "--check-safety",
                        "--json-output",
                        out,
                        path,
                    ],
                    capture_output=True,
                    check=True,
                ),
            ),
        ):
            with self.subTest(name):
                out = self.tempdir / name
                run(str(out))
                self.assertEqual(json.loads(out.read_text())["not_pickle_format"], "GGUF")

    def test_huggingface_scan_reports_the_skip(self):
        path = self.write("config.bin", GOOD_FIXTURES["JSON"])
        api = mock.Mock()
        api.repo_info.return_value.siblings = [SimpleNamespace(rfilename="config.bin")]
        hub = ModuleType("huggingface_hub")
        hub.HfApi = mock.Mock(return_value=api)
        hub.hf_hub_download = mock.Mock(return_value=path)
        out = io.StringIO()
        with (
            mock.patch.dict(sys.modules, {"huggingface_hub": hub}),
            contextlib.redirect_stdout(out),
        ):
            code = main(["fickling", "--huggingface", "org/repo", "--print-results"])
        self.assertEqual(code, 0)
        self.assertIn("not a pickle (detected JSON); skipped", out.getvalue())


class TestStillAlarming(NonPickleFixtureCase):
    """Anything that is not a strict match keeps the previous behaviour."""

    def assert_alarming(self, data: bytes):
        self.assertIsNone(identify_non_pickle_format(data))
        result = scan_file(self.write("f", data), graceful=True)
        self.assertIsNone(result.not_pickle_format)
        self.assertGreater(result.severity, Severity.LIKELY_SAFE)
        proc = subprocess.run(
            [sys.executable, "-m", "fickling", "--check-safety", self.write("f", data)],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_broken_json(self):
        self.assert_alarming(b'{"model_type": "bert", ')

    def test_unknown_binary_junk(self):
        self.assert_alarming(b"\xff\xfe\xfd garbage that is nothing we know")

    def test_safetensors_with_extra_trailing_bytes(self):
        self.assert_alarming(safetensors_bytes(trailing=b"\x80\x04N."))

    def test_safetensors_header_longer_than_file(self):
        data = safetensors_bytes()
        self.assert_alarming(data[:20])

    def test_truncated_gguf(self):
        self.assert_alarming(gguf_bytes()[:-3])

    def test_gguf_magic_alone(self):
        self.assert_alarming(b"GGUF" + b"\0" * 12)

    def test_onnx_without_graph(self):
        self.assert_alarming(b"\x08\x08\x12\x07pytorch")

    def test_real_pickle_is_still_analysed(self):
        result = scan_file(self.write("f", blocked_pickle()), graceful=True)
        self.assertIsNone(result.not_pickle_format)
        self.assertGreater(result.severity, Severity.LIKELY_SAFE)
        self.assertTrue(
            scan_file(self.write("g", pickle.dumps([1, 2, 3]))).is_safe,
        )

    def test_empty_file_is_not_recognised(self):
        self.assertIsNone(identify_non_pickle_format(b""))

    def test_numpy_is_never_skipped(self):
        # .npy files can embed a pickle (object arrays), so they are not on the list.
        self.assertIsNone(identify_non_pickle_format(b"\x93NUMPY\x01\x00v\x00{'descr': '|O'}"))


class TestBothConditionsRequired(NonPickleFixtureCase):
    def test_valid_safetensors_without_inert_decoding_is_still_suspicious(self):
        # The file starts with its header length. 80 is also the opcode PERSID ("P").
        header = b'{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}'.ljust(80)
        data = struct.pack("<Q", len(header)) + header + b"\0" * 8
        self.assertTrue(_is_safetensors(data))
        result = scan_file(self.write("model.safetensors", data), graceful=True)
        self.assertIsNone(result.not_pickle_format)
        self.assertGreaterEqual(result.severity, Severity.SUSPICIOUS)

    def test_format_match_without_inert_decoding(self):
        with mock.patch(
            "fickling.non_pickle._pickle_decoding_is_inert", return_value=False
        ) as inert:
            for expected, data in GOOD_FIXTURES.items():
                with self.subTest(expected):
                    self.assertIsNone(identify_non_pickle_format(data))
        self.assertEqual(inert.call_count, len(GOOD_FIXTURES))

    def test_inert_decoding_without_format_match(self):
        self.assertTrue(_pickle_decoding_is_inert(b"N\xff"))
        self.assertIsNone(identify_non_pickle_format(b"N\xff"))


class TestInertGate(unittest.TestCase):
    """Execution of a pickle is streaming, so a bad tail does not undo an earlier call."""

    def test_first_opcode_invalid(self):
        self.assertTrue(_pickle_decoding_is_inert(b"{}"))

    def test_constant_prefix_then_error(self):
        self.assertTrue(_pickle_decoding_is_inert(b"N\xff"))

    def test_call_before_the_error(self):
        self.assertFalse(_pickle_decoding_is_inert(b"cos\nsystem\n(S'id'\ntR\xff"))

    def test_import_before_the_error(self):
        self.assertFalse(_pickle_decoding_is_inert(b"cos\nsystem\n\xff"))

    def test_text_argument_opcodes_are_never_inert(self):
        # The C unpickler reads hexadecimal INT arguments, which other parsers reject.
        data = b"I0x1\ncbuiltins\nlen\n(S'x'\ntR."
        self.assertEqual(pickle.loads(data), 1)
        self.assertFalse(_pickle_decoding_is_inert(data))

    def test_frames_are_never_inert(self):
        # An argument crossing the end of a frame can move the C unpickler past a linear walk.
        frame = b"\x95" + struct.pack("<Q", 3) + b"JAAAA\xff\xffcbuiltins\nprint\n."
        payload = b"xxx" + frame
        onnx_shaped = b"J" + bytes([len(payload)]) + payload + b"\x08\x07\x3a\x00"
        for data in (frame, onnx_shaped):
            self.assertFalse(_pickle_decoding_is_inert(data))
            self.assertIsNone(identify_non_pickle_format(data))

    def test_inert_never_reaches_an_import_in_cpython(self):
        class Recorder(pickle.Unpickler):
            reached = False

            def find_class(self, module, name):
                Recorder.reached = True
                raise pickle.UnpicklingError("blocked")

            def persistent_load(self, pid):
                return self.find_class("persistent", "load")

        rng = random.Random(382)
        pieces = [b"N", b"(", b"0", b"1", b"J", b"K", b"G", b"T", b"U", b"X", b"\x8a", b"\x8c"]
        pieces += [b"I0x1\n", b"I1\n", b"cos\nsep\n", b"\x93", b"P1\n", b"\x95", b"\x80", b"."]
        pieces += [bytes([n]) for n in (0, 1, 2, 4, 8, 255)]
        for _ in range(20000):
            data = b"".join(rng.choices(pieces, k=rng.randint(1, 12)))
            if not _pickle_decoding_is_inert(data):
                continue
            Recorder.reached = False
            with contextlib.suppress(Exception):  # any load failure is fine here
                Recorder(io.BytesIO(data)).load()
            self.assertFalse(Recorder.reached, data)

    def test_complete_pickle(self):
        self.assertFalse(_pickle_decoding_is_inert(pickle.dumps([1, 2])))

    def test_first_opcode_error_matches_loader(self):
        with self.assertRaises(EmptyPickleError):
            from fickling.fickle import Pickled

            Pickled.load(b"{}", fail_on_decode_error=False)


if __name__ == "__main__":
    unittest.main()
