import io
import random
import stat
import string
import struct
import tarfile
import tempfile
import unittest
import zipfile
from binascii import crc32
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import py7zr
import torch
from torchvision import models

from fickling import polyglot
from fickling.exception import ResourceExhaustionError
from fickling.polyglot import FileProperties

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_properties(**overrides):
    return {**dict.fromkeys(FileProperties.__required_keys__, False), **overrides}


def create_pytorch_legacy_tar(tmpdir: Path, tar_file_name: Path):
    # This is an intentional polymock
    storages = tmpdir / "storages"
    tensors = tmpdir / "tensors"
    pickle_file = tmpdir / "pickle"

    storages.mkdir(exist_ok=True)
    tensors.mkdir(exist_ok=True)
    pickle_file.write_text("dummy content")

    with tarfile.open(tar_file_name, mode="w:") as tar:
        tar.add(pickle_file, arcname="pickle")
        tar.add(storages, arcname="storages/")
        tar.add(tensors, arcname="tensors/")

    pickle_file.unlink()
    storages.rmdir()
    tensors.rmdir()


def create_random_zip(tmpdir: Path, filename: Path, size=1024):
    tmp_filename = tmpdir / (
        "".join(random.choices(string.ascii_letters + string.digits, k=10)) + ".tmp"
    )
    tmp_filename.write_bytes(random.randbytes(size))
    with zipfile.ZipFile(filename, "w") as zipf:
        zipf.write(tmp_filename, tmp_filename.name)
    tmp_filename.unlink()


def prepend_random_string(filename: Path, str_length=20):
    random_string = "".join(random.choices(string.ascii_letters + string.digits, k=str_length))
    data = filename.read_bytes()
    filename.write_bytes(random_string.encode() + data)


class TestPolyglotModule(unittest.TestCase):
    def setUp(self):
        random.seed(42)  # Deterministic test data
        self.tmpdir = tempfile.TemporaryDirectory()
        tmppath = Path(self.tmpdir.name)

        # Not covered: PyTorch MAR & earlier TorchScript versions

        # PyTorch v1.3
        model = models.mobilenet_v2()
        self.filename_v1_3 = tmppath / "model_v1_3.pth"
        torch.save(model, self.filename_v1_3)

        # PyTorch v1.3 Dup (for testing)
        self.filename_v1_3_dup = tmppath / "model_v1_3_dup.pth"
        torch.save(model, self.filename_v1_3_dup)

        # PyTorch v0.1.10 (Stacked pickle files)
        self.filename_legacy_pickle = tmppath / "model_legacy_pickle.pth"
        torch.save(model, self.filename_legacy_pickle, _use_new_zipfile_serialization=False)

        # TorchScript v1.4 (pre-generated fixtures to avoid torch.jit deprecation warnings)
        self.filename_torchscript = FIXTURES_DIR / "squeezenet1_0_torchscript_v1_4.pt"
        self.standard_torchscript_polyglot_name = tmppath / "test_polyglot.pt"

        # PyTorch v0.1.1
        self.filename_legacy_tar = tmppath / "model_legacy_tar.pth"
        create_pytorch_legacy_tar(tmppath, self.filename_legacy_tar)

        # Random ZIP file
        self.zip_filename = tmppath / "test_random.zip"
        create_random_zip(tmppath, self.zip_filename)
        prepend_random_string(self.zip_filename)

        # Numpy Not Pickles
        self.numpy_not_pickle = tmppath / "not_pickle.npy"
        np.save(self.numpy_not_pickle, [1, 2, 3])

        self.numpy_pickle = tmppath / "pickle.npy"
        np.save(self.numpy_pickle, {"test": [1, 2, 3]})

        self.tar_numpy_pickle = tmppath / "testtar.anything"
        archive = tarfile.open(self.tar_numpy_pickle, "w")
        archive.add(self.numpy_pickle, arcname="pickle.npy")
        archive.close()

        self.zip_numpy_pickle = tmppath / "testzip.anything"
        archive = zipfile.ZipFile(self.zip_numpy_pickle, "w")
        archive.write(self.numpy_pickle, "pickle.npy")
        archive.close()

        self.sevenz_numpy_pickle = tmppath / "test7z.anything"
        with py7zr.SevenZipFile(self.sevenz_numpy_pickle, "w") as archive:
            archive.write(self.numpy_pickle, "pickle.npy")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_v1_3(self):
        formats = polyglot.identify_pytorch_file_format(self.filename_v1_3)
        self.assertEqual(formats, ["PyTorch v1.3"])

    def test_legacy_pickle(self):
        formats = polyglot.identify_pytorch_file_format(self.filename_legacy_pickle)
        self.assertEqual(formats, ["PyTorch v0.1.10"])

    def test_torchscript(self):
        formats = polyglot.identify_pytorch_file_format(self.filename_torchscript)
        self.assertEqual(formats, ["TorchScript v1.4", "TorchScript v1.3", "PyTorch v1.3"])

    def test_legacy_tar(self):
        with redirect_stdout(io.StringIO()) as output:
            formats = polyglot.identify_pytorch_file_format(self.filename_legacy_tar)
        self.assertEqual(formats, ["PyTorch v0.1.1"])
        self.assertEqual(output.getvalue(), "")

    def test_zip(self):
        formats = polyglot.identify_pytorch_file_format(self.zip_filename)
        self.assertEqual(len(formats), 0)

    def test_recursive_tar(self):
        properties = polyglot.find_file_properties_recursively(self.tar_numpy_pickle)
        proper_result = _make_properties(
            is_tar=True,
            children={"pickle.npy": _make_properties(is_numpy=True, is_numpy_pickle=True)},
        )
        self.assertEqual(properties, proper_result)

    def test_recursive_zip(self):
        properties = polyglot.find_file_properties_recursively(self.zip_numpy_pickle)
        proper_result = _make_properties(
            is_torch_zip=True,
            is_standard_zip=True,
            children={"pickle.npy": _make_properties(is_numpy=True, is_numpy_pickle=True)},
        )
        self.assertEqual(properties, proper_result)

    def test_recursive_7z(self):
        properties = polyglot.find_file_properties_recursively(self.sevenz_numpy_pickle)
        proper_result = _make_properties(
            is_7z=True,
            children={"pickle.npy": _make_properties(is_numpy=True, is_numpy_pickle=True)},
        )
        self.assertEqual(properties, proper_result)

    def test_7z_properties(self):
        properties = polyglot.find_file_properties(self.sevenz_numpy_pickle)
        self.assertEqual(properties, _make_properties(is_7z=True))

    def test_is_7z_file(self):
        self.assertTrue(polyglot.is_7z_file(self.sevenz_numpy_pickle))
        self.assertFalse(polyglot.is_7z_file(self.numpy_pickle))

    def test_numpy_non_pickle(self):
        properties = polyglot.find_file_properties(self.numpy_not_pickle)
        self.assertEqual(properties, _make_properties(is_numpy=True))

    def test_numpy_pickle(self):
        properties = polyglot.find_file_properties(self.numpy_pickle)
        self.assertEqual(properties, _make_properties(is_numpy=True, is_numpy_pickle=True))

    def test_v1_3_properties(self):
        properties = polyglot.find_file_properties(self.filename_v1_3)
        proper_result = _make_properties(
            is_torch_zip=True, is_standard_zip=True, has_data_pkl=True, has_version=True
        )
        self.assertEqual(properties, proper_result)

    def test_legacy_pickle_properties(self):
        properties = polyglot.find_file_properties(self.filename_legacy_pickle)
        proper_result = _make_properties(is_valid_pickle=True)
        self.assertEqual(properties, proper_result)

    def test_torchscript_properties(self):
        properties = polyglot.find_file_properties(self.filename_torchscript)
        proper_result = _make_properties(
            is_torch_zip=True,
            is_standard_zip=True,
            has_data_pkl=True,
            has_constants_pkl=True,
            has_version=True,
        )
        self.assertEqual(properties, proper_result)

    # Previously skipped for Python 3.13 due to numpy private API usage in check_numpy().
    # Fixed in commit 50e206b by switching to public numpy.lib.format APIs.
    def test_zip_properties(self):
        properties = polyglot.find_file_properties(self.zip_filename)
        proper_result = _make_properties(is_standard_zip=True, is_standard_not_torch=True)
        self.assertEqual(properties, proper_result)

    def test_create_standard_torchscript_polyglot(self):
        polyglot.create_polyglot(
            self.filename_v1_3_dup,
            self.filename_torchscript,
            self.standard_torchscript_polyglot_name,
            print_results=False,
        )
        formats = polyglot.identify_pytorch_file_format(self.standard_torchscript_polyglot_name)
        self.assertTrue({"PyTorch v1.3", "TorchScript v1.4"}.issubset(formats))


class TestRecursiveStreams(unittest.TestCase):
    def test_nested_archives_share_one_budget(self):
        leaf = b"I1\nI2\n."
        sevenz = io.BytesIO()
        with py7zr.SevenZipFile(sevenz, "w") as archive:
            archive.writestr(leaf, "value.pkl")
            archive.writestr(b"x", "sibling")

        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w:") as archive:
            entry = tarfile.TarInfo("inner.7z")
            entry.size = len(sevenz.getvalue())
            sevenz.seek(0)
            archive.addfile(entry, sevenz)

        root = io.BytesIO()
        with zipfile.ZipFile(root, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("inner.tar", tar.getvalue())

        total = len(tar.getvalue()) + len(sevenz.getvalue()) + len(leaf) + 1
        root.seek(3)
        with patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("wrote to disk")):
            properties = polyglot.find_file_properties_recursively(root, max_extraction_bytes=total)
        children = properties["children"]["inner.tar"]["children"]["inner.7z"]["children"]
        self.assertTrue(children["value.pkl"]["is_valid_pickle"])
        self.assertIn("sibling", children)
        self.assertEqual(root.tell(), 3)
        with self.assertRaises(ResourceExhaustionError) as error:
            polyglot.find_file_properties_recursively(root, max_extraction_bytes=total - 1)
        self.assertEqual((error.exception.limit, error.exception.actual), (total - 1, total))
        self.assertEqual(root.tell(), 3)

    def test_compressed_tar_is_detected_but_raw_tar_recursion_rejects_it(self):
        root = io.BytesIO()
        with tarfile.open(fileobj=root, mode="w:gz") as archive:
            archive.addfile(tarfile.TarInfo("empty"))

        self.assertTrue(polyglot.find_file_properties(root)["is_tar"])
        with self.assertRaises(tarfile.ReadError):
            polyglot.find_file_properties_recursively(root)

    def test_zip_uses_last_entry_for_duplicate_name_and_type(self):
        root = io.BytesIO()
        with zipfile.ZipFile(root, "w") as archive:
            archive.writestr("entry", "first")
            link = zipfile.ZipInfo("entry")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            with self.assertWarnsRegex(UserWarning, "Duplicate name"):
                archive.writestr(link, "target")

        self.assertEqual(polyglot.find_file_properties_recursively(root)["children"], {})

    def test_7z_uses_listed_name_for_duplicate_members(self):
        root = io.BytesIO()
        with py7zr.SevenZipFile(root, "w") as archive:
            archive.writestr(b"I1\nI2\n.", "entry")
            archive.writestr(b"second", "entry")

        self.assertEqual(
            polyglot.find_file_properties_recursively(root)["children"],
            {"entry": _make_properties(is_valid_pickle=True)},
        )

    def test_7z_unnamed_member_uses_input_basename(self):
        # py7zr's writer requires a name. Build a 7z whose FilesInfo omits the Name property.
        payload = b"abc"
        next_header = bytes.fromhex(
            "01 04 "  # Header, MainStreamsInfo
            "06 00 01 09 03 00 "  # PackInfo: one 3-byte stream at offset 0
            "07 0b 01 00 01 01 00 "  # UnpackInfo: one inline folder with a Copy coder
            "0c 03 00 "  # Unpacked size 3, end UnpackInfo
            "08 00 00 "  # Default substream, end MainStreamsInfo
            "05 01 00 "  # FilesInfo: one file, end of properties
            "00"  # End Header
        )
        # The next-header offset is measured from the start of the payload.
        start_header = struct.pack("<QQI", len(payload), len(next_header), crc32(next_header))
        # 7z magic, major and minor version, then the start-header checksum.
        prefix = struct.pack("<6sBBI", b"7z\xbc\xaf'\x1c", 0, 4, crc32(start_header))
        data = prefix + start_header + payload + next_header

        stream = io.BytesIO(data)
        stream.name = "weights.7z"
        self.assertEqual(
            set(polyglot.find_file_properties_recursively(stream)["children"]), {"weights"}
        )

        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as archive:
            archive.writestr("inner.7z", data)
        inner = polyglot.find_file_properties_recursively(outer)["children"]["inner.7z"]
        (name,) = inner["children"]
        self.assertTrue(name.startswith(tempfile.gettempprefix()))
        self.assertEqual(inner["children"][name], _make_properties())

    def test_member_reader_seeks_like_a_file(self):
        with tempfile.TemporaryFile("w+b") as file, io.BytesIO(b"abc") as buffer:
            file.write(b"abc")
            with polyglot._open_input(buffer) as stream:
                for origin in (io.SEEK_SET, io.SEEK_CUR, io.SEEK_END):
                    with self.subTest(origin=origin):
                        file.seek(1)
                        stream.seek(1)
                        with self.assertRaises(OSError) as expected:
                            file.seek(-4, origin)
                        with self.assertRaises(OSError) as actual:
                            stream.seek(-4, origin)
                        self.assertEqual(actual.exception.errno, expected.exception.errno)
                        self.assertEqual(stream.read(), file.read())

    def test_limit_checks_bytes_delivered_by_reader(self):
        root = io.BytesIO()
        with zipfile.ZipFile(root, "w") as archive:
            archive.writestr("member", b"x")
        # Keep the archive valid and simulate a reader returning more than its declared size.
        with (
            patch.object(zipfile.ZipFile, "open", return_value=io.BytesIO(b"xx")),
            self.assertRaises(ResourceExhaustionError) as error,
        ):
            polyglot.find_file_properties_recursively(root, max_extraction_bytes=1)
        self.assertEqual(error.exception.actual, 2)

    def test_7z_writer_checks_actual_output_and_preserves_caller_stream(self):
        # NamedTemporaryFile provides a seekable wrapper rather than an IOBase.
        payload = io.BytesIO()
        with py7zr.SevenZipFile(payload, "w") as archive:
            archive.writestr(b"xx", "member")
        with tempfile.NamedTemporaryFile() as root:
            root.write(payload.getvalue())
            root.seek(0)
            entry = SimpleNamespace(
                filename="member", is_file=True, is_symlink=False, uncompressed=1
            )
            with (
                patch.object(py7zr.SevenZipFile, "list", return_value=[entry]),
                self.assertRaises(ResourceExhaustionError) as error,
            ):
                polyglot.find_file_properties_recursively(root, max_extraction_bytes=1)
            self.assertEqual(error.exception.actual, 2)
            self.assertEqual(root.tell(), 0)

    def test_skips_torch_members_and_links(self):
        torch_zip = io.BytesIO()
        with zipfile.ZipFile(torch_zip, "w") as archive:
            archive.writestr("model/data.pkl", b"x")

        root = io.BytesIO()
        with zipfile.ZipFile(root, "w") as archive:
            archive.writestr("inner.pt", torch_zip.getvalue())
            archive.mkdir("dir/")
            link = zipfile.ZipInfo("link")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "inner.pt")

        properties = polyglot.find_file_properties_recursively(
            root, max_extraction_bytes=len(torch_zip.getvalue())
        )
        self.assertEqual(set(properties["children"]), {"inner.pt"})
        torch_properties = properties["children"]["inner.pt"]
        self.assertTrue(torch_properties["has_data_pkl"])
        self.assertNotIn("children", torch_properties)
