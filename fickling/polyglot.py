import errno
import io
import os
import shutil
import stat
import tarfile
import zipfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from tempfile import gettempprefix
from typing import NotRequired, TypedDict

import numpy.lib.format as npformat

from fickling.exception import ResourceExhaustionError
from fickling.fickle import Pickled, StackedPickle

# Optional 7z support
try:
    import py7zr
    import py7zr.exceptions
    from py7zr.io import BytesIOFactory, Py7zBytesIO

    HAS_7Z_SUPPORT = True
    _7Z_ARCHIVE_ERROR: type[BaseException] = py7zr.exceptions.ArchiveError
except ImportError:
    HAS_7Z_SUPPORT = False
    _7Z_ARCHIVE_ERROR = Exception  # Fallback, won't be used if HAS_7Z_SUPPORT is False

"""
PyTorch file format identification:

We currently support the following PyTorch file formats:
• PyTorch v0.1.1: Tar file with sys_info, pickle, storages, and tensors
• PyTorch v0.1.10: Stacked pickle files
• TorchScript v1.0: ZIP file with model.json
• TorchScript v1.1: ZIP file with model.json and attributes.pkl (a JSON file and a pickle file)
• TorchScript v1.3: ZIP file with data.pkl and constants.pkl (2 pickle files)
• TorchScript v1.4: ZIP file with data.pkl, constants.pkl, and version set at 2 or higher
• PyTorch v1.3: ZIP file containing data.pkl (1 pickle file)
• PyTorch model archive format[ZIP]: ZIP file that includes Python code files and pickle files

This description draws from this PyTorch GitHub issue: https://github.com/pytorch/pytorch/issues/31877.
If any inaccuracies in that description are found, that should be reflected in this code.
If any new PyTorch file formats are made, that should be added to this code.
Another useful reference is https://github.com/lutzroeder/netron/blob/main/source/pytorch.js.
"""

try:
    from torch.serialization import _is_zipfile
except ModuleNotFoundError as e:
    raise ImportError(
        "The 'torch' module is required for this functionality."
        "PyTorch is now an optional dependency in Fickling."
        "Please use `pip install fickling[torch]`"
    ) from e


def check_and_find_in_zip(
    zip_path, file_name_or_extension, return_path=False, check_extension=False
):
    """Check for a file in the zip and return its path or boolean if found."""
    try:
        if not (return_path):
            with zipfile.ZipFile(zip_path, "r") as zip_file:
                if check_extension:
                    return any(
                        entry.endswith(file_name_or_extension) for entry in zip_file.namelist()
                    )
                return any(file_name_or_extension in entry for entry in zip_file.namelist())
        else:
            return next(
                (entry for entry in zip_path.namelist() if entry.endswith(file_name_or_extension)),
                None,
            )
    except zipfile.BadZipFile:
        print(f"Invalid ZIP file: {zip_path}")
        return None if return_path else False
    except FileNotFoundError:
        print(f"File not found: {zip_path}")
        return None if return_path else False


class _MemberBuffer(io.BytesIO):
    def __init__(self, data=b""):
        super().__init__(data)
        # py7zr uses the input basename for an unnamed entry. Nested archives used
        # to get a generated temporary basename. Only the name is needed here.
        self.name = f"{gettempprefix()}{token_hex(4)}"


class _MemoryReader(io.BufferedIOBase):
    """A read-only view that rejects seeks before the start, as a regular file does."""

    def __init__(self, buffer: io.BytesIO):
        self._buffer = buffer
        self.name = getattr(buffer, "name", None)
        self._size = buffer.seek(0, io.SEEK_END)
        buffer.seek(0)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._buffer.tell()

    def seek(self, offset, whence=io.SEEK_SET, /):
        if offset < 0 and whence in (io.SEEK_SET, io.SEEK_CUR, io.SEEK_END):
            if whence == io.SEEK_CUR:
                offset += self.tell()
            elif whence == io.SEEK_END:
                offset += self._size
            if offset < 0:
                raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
            return self._buffer.seek(offset)
        return self._buffer.seek(offset, whence)

    def read(self, size=-1, /):
        return self._buffer.read(size)

    def readinto(self, buffer, /):
        return self._buffer.readinto(buffer)

    def readline(self, size=-1, /):
        return self._buffer.readline(size)


@contextmanager
def _open_input(source):
    """Open a path or borrow a seekable binary stream from its beginning."""
    if isinstance(source, (str, bytes, os.PathLike)):
        with open(source, "rb") as stream:
            yield stream
    else:
        position = source.tell()
        try:
            source.seek(0)
            if isinstance(source, io.BytesIO):
                with _MemoryReader(source) as reader:
                    yield reader
            else:
                yield source
        finally:
            source.seek(position)


def is_7z_file(file_path) -> bool:
    """Recognize the 7z signature on a path or seekable stream."""
    try:
        with _open_input(file_path) as file:
            return file.read(6) == b"7z\xbc\xaf'\x1c"
    except OSError:
        return False


def check_and_find_in_7z(
    archive_path, file_name_or_extension, return_path=False, check_extension=False
):
    """Check for a file in a 7z archive and return its path or boolean if found."""
    if not HAS_7Z_SUPPORT:
        return None if return_path else False

    try:
        with py7zr.SevenZipFile(archive_path, mode="r") as archive:
            names = [f.filename for f in archive.list() if not f.is_symlink]
            if not return_path:
                if check_extension:
                    return any(entry.endswith(file_name_or_extension) for entry in names)
                return any(file_name_or_extension in entry for entry in names)
            return next(
                (entry for entry in names if entry.endswith(file_name_or_extension)),
                None,
            )
    except (OSError, _7Z_ARCHIVE_ERROR):
        return None if return_path else False


def check_numpy(file):  # returns isNumpy,isNumpyPickle
    """Checks if the numpy magic bytes are there, and if they are, if the header
    claims the data is an object"""
    file.seek(0)
    try:
        version = npformat.read_magic(file)
    except ValueError:
        return False, False  # not numpy

    # Use numpy's public API to read the array header
    # This replaces the previous use of private _header_size_info variable
    try:
        if version == (1, 0):
            _shape, _fortran_order, dtype = npformat.read_array_header_1_0(file)
        elif version == (2, 0):
            _shape, _fortran_order, dtype = npformat.read_array_header_2_0(file)
        elif version == (3, 0):
            # Version 3.0 uses the same 4-byte header format as 2.0
            _shape, _fortran_order, dtype = npformat.read_array_header_2_0(file)
        else:
            # Unknown version
            return False, False
    except (ValueError, OSError):
        # Header parsing failed
        return False, False

    if dtype.hasobject:
        return True, True  # numpy pickle
    return True, False  # numpy non-pickle


def check_pickle(file, min_length=0):
    """Checks if a file can be pickled; this does not directly determine the file is a pickle"""
    file.seek(0)
    try:
        p = Pickled.load(file)
        return len(p) > min_length
    except Exception:  # noqa
        file.seek(0)
        try:
            sp = StackedPickle.load(file)
            return any(len(p) > min_length for p in sp.pickled)
        except Exception:  # noqa
            return False


class FileProperties(TypedDict):
    is_torch_zip: bool
    is_tar: bool
    is_valid_pickle: bool
    is_numpy: bool
    is_numpy_pickle: bool
    is_standard_zip: bool
    is_standard_not_torch: bool
    has_constants_pkl: bool
    has_data_pkl: bool
    has_version: bool
    has_model_json: bool
    has_attributes_pkl: bool
    is_7z: bool
    children: NotRequired[dict[str, "FileProperties | None"]]


def find_file_properties(file_path, print_properties=False) -> FileProperties:
    """Identify formats on a path or seekable stream, preserving a caller's position."""
    properties = {}
    with _open_input(file_path) as file:
        # PyTorch's torch.load() enforces a specific magic number at offset 0 for ZIP
        is_torch_zip = _is_zipfile(file)
        properties["is_torch_zip"] = is_torch_zip

        # This tarfile check has many false positives. It is not a determinant of PyTorch v0.1.1.
        is_tar = tarfile.is_tarfile(file)
        properties["is_tar"] = is_tar

        # Similar to tar, this is not a robust verification.
        # tar files often start with . which is a 1 operator pickle
        is_valid_pickle = check_pickle(file, min_length=2)
        properties["is_valid_pickle"] = is_valid_pickle

        # Numpy has a special header and magic bytes,
        # mimics Numpy code to check if the file is Numpy
        # and if it claims to contain a pickle
        is_numpy, is_numpy_pickle = check_numpy(file)
        properties["is_numpy"] = is_numpy
        properties["is_numpy_pickle"] = is_numpy_pickle

        # PyTorch MAR can be a standard ZIP, but not a PyTorch ZIP
        # Some other non-PyTorch file formats rely on ZIP without PyTorch's limitations
        is_standard_zip = zipfile.is_zipfile(file)
        properties["is_standard_zip"] = is_standard_zip

        is_standard_not_torch = is_standard_zip and not is_torch_zip
        properties["is_standard_not_torch"] = is_standard_not_torch

        torch_zip_results = {
            "has_constants_pkl": False,
            "has_data_pkl": False,
            "has_version": False,
            "has_model_json": False,
            "has_attributes_pkl": False,
        }
        if is_torch_zip:
            torch_zip_checks = [
                "data.pkl",
                "constants.pkl",
                "version",
                "model.json",
                "attributes.pkl",
            ]
            torch_zip_results = {
                f"has_{'_'.join(f.split('.'))}": check_and_find_in_zip(
                    file, f, check_extension=False
                )
                for f in torch_zip_checks
            }
        properties.update(torch_zip_results)

        properties["is_7z"] = is_7z_file(file)

    if print_properties:
        print("\nproperties:", properties, "\n")
    return properties


# Shared by all archive members in one recursive scan, including nested archives.
DEFAULT_MAX_EXTRACTION_BYTES = 128 * 1024 * 1024  # 128 MiB


@dataclass
class _ExtractionBudget:
    limit: int
    used: int = 0

    def check(self, size: int) -> None:
        if self.used + size > self.limit:
            raise ResourceExhaustionError("archive extraction bytes", self.limit, self.used + size)

    def charge(self, size: int) -> None:
        self.check(size)
        self.used += size


if HAS_7Z_SUPPORT:

    class _SevenZipMember(Py7zBytesIO):
        def __init__(self, filename, limit, budget):
            super().__init__(filename, limit)
            self.budget = budget

        def write(self, s: bytes | bytearray) -> int:
            self.budget.charge(len(s))
            return super().write(s)

    class _SevenZipFactory(BytesIOFactory):
        def __init__(self, limit, budget):
            super().__init__(limit)
            self.budget = budget

        def create(self, filename):
            member = self.products[filename] = _SevenZipMember(filename, self.limit, self.budget)
            return member

    @contextmanager
    def _open_7z_members(file, budget):
        with ExitStack() as streams:
            # py7zr requires an IOBase even for a caller-owned binary file wrapper.
            if not isinstance(file, io.IOBase):
                file = io.BufferedReader(file)
                streams.callback(file.detach)
            with py7zr.SevenZipFile(file, mode="r") as archive:
                entries = archive.list()
                targets = [
                    entry.filename for entry in entries if entry.is_file and not entry.is_symlink
                ]
                if targets:
                    target_names = set(targets)
                    sizes = [
                        entry.uncompressed for entry in entries if entry.filename in target_names
                    ]
                    budget.check(sum(sizes))
                    factory = _SevenZipFactory(max(sizes), budget)
                    archive.extract(targets=targets, factory=factory)
                    # py7zr can rename duplicate output buffers. Look up the original
                    # target names in listing order, as the path-based scanner does.
                    yield ((name, factory.get(name)) for name in targets)
                else:
                    yield ()


def find_file_properties_recursively(
    file_path, print_properties=False, *, max_extraction_bytes: int = DEFAULT_MAX_EXTRACTION_BYTES
) -> FileProperties:
    """Scan a path or seekable binary stream, including its archive members.

    max_extraction_bytes limits the total member bytes extracted across all levels.
    The root input is excluded. Exceeding the limit raises ResourceExhaustionError.
    """
    if max_extraction_bytes < 0:
        raise ValueError("max_extraction_bytes must be nonnegative")
    return _scan_input(file_path, print_properties, _ExtractionBudget(max_extraction_bytes))


def _scan_input(source, print_properties, budget):
    with _open_input(source) as file:
        return _scan_stream(file, print_properties, budget)


def _scan_stream(file, print_properties, budget) -> FileProperties:
    properties = find_file_properties(file, print_properties)

    def scan_member(source):
        # Format probes seek repeatedly. Decompress once and give them a seekable stream.
        with _MemberBuffer() as member:
            while chunk := source.read(io.DEFAULT_BUFFER_SIZE):
                budget.charge(len(chunk))
                member.write(chunk)
            return _scan_input(member, print_properties, budget)

    torch_archive = properties["is_torch_zip"] and any(
        value for key, value in properties.items() if key.startswith("has_")
    )
    if properties["is_standard_zip"] and not torch_archive:
        children = properties["children"] = {}
        with zipfile.ZipFile(file) as archive:
            # The path-based scanner resolves duplicate names through ZipFile.getinfo.
            for name in archive.namelist():
                entry = archive.getinfo(name)
                file_type = stat.S_IFMT(entry.external_attr >> 16)
                if entry.is_dir() or file_type not in (0, stat.S_IFREG):
                    continue
                budget.check(entry.file_size)
                with archive.open(name) as source:
                    children[name] = scan_member(source)

    if properties["is_tar"]:
        children = properties["children"] = {}
        file.seek(0)
        # Detection accepts compressed TARs. Recursive extraction historically opens raw TAR only.
        with tarfile.TarFile(fileobj=file) as archive:
            for entry in archive.getmembers():
                if entry.isfile():
                    budget.check(entry.size)
                    source = archive.extractfile(entry)
                    if source is None:
                        children[entry.name] = None
                    else:
                        with source:
                            children[entry.name] = scan_member(source)

    if HAS_7Z_SUPPORT and properties["is_7z"]:
        children = properties.setdefault("children", {})
        file.seek(0)
        try:
            with _open_7z_members(file, budget) as members:
                for name, member in members:
                    member.seek(0)
                    with _MemberBuffer(member.read()) as stream:
                        children[name] = _scan_input(stream, print_properties, budget)
        except (OSError, _7Z_ARCHIVE_ERROR):
            pass

    return properties


def check_if_legacy_format(file: str | os.PathLike[str]) -> bool:
    """PyTorch v0.1.1: Tar file with sys_info, pickle, storages, and tensors"""
    required_entries = {"pickle", "storages", "tensors"}
    found_entries = set()
    try:
        with tarfile.open(file, mode="r:", format=tarfile.PAX_FORMAT) as tar:
            for member in iter(tar.next, None):
                found_entries.add(member.name)
                if required_entries.issubset(found_entries):
                    return True
    except Exception:  # noqa
        return False
    return False


def check_if_model_archive_format(file: str | os.PathLike[str], properties: FileProperties) -> bool:
    """
    PyTorch model archive format: ZIP file that includes Python code files and pickle files

    References for the PyTorch Model Archive Format:
    1. https://pytorch.org/serve/getting_started.html
    2. https://github.com/pytorch/serve/tree/master/model-archiver
    """
    if properties["is_standard_zip"]:
        has_json = check_and_find_in_zip(file, ".json", check_extension=True)
        has_serialized_model = check_and_find_in_zip(
            file, ".pt", check_extension=True
        ) or check_and_find_in_zip(file, ".pth", check_extension=True)
        has_code = check_and_find_in_zip(file, ".py", check_extension=True)
        return has_json and has_serialized_model and has_code
    if properties.get("is_7z"):
        has_json = check_and_find_in_7z(file, ".json", check_extension=True)
        has_serialized_model = check_and_find_in_7z(
            file, ".pt", check_extension=True
        ) or check_and_find_in_7z(file, ".pth", check_extension=True)
        has_code = check_and_find_in_7z(file, ".py", check_extension=True)
        return has_json and has_serialized_model and has_code
    return False


def check_for_corruption(properties):
    """Checks for corruption at the PyTorch file format level"""
    corrupted = False
    reason = ""
    # We expect this to be expanded upon
    if (
        properties["is_torch_zip"]
        and properties["has_model_json"]
        and not properties["has_attributes_pkl"]
        and not properties["has_constants_pkl"]
    ):
        corrupted = True
        reason = """Your file may be corrupted. It contained a
            model.json file without an attributes.pkl or constants.pkl file."""
    return corrupted, reason


def identify_pytorch_file_format(
    file: str | os.PathLike[str],
    print_properties: bool = False,
    print_results: bool = False,
) -> list[str]:
    """
    We are intentionally matching the semantics of the PyTorch reference parsers.
    To be polyglot-aware, we show the file formats ranked by likelihood.
    Our parsing depth is at the file structure level;
    However, it can be at the full parsing level if necessary.

    Returns the identified formats ranked by likelihood, so index 0 is the primary
    format. The list is empty when the file is not identified as a PyTorch file.
    """
    properties = find_file_properties(file, print_properties)
    formats: list[str] = []
    corrupted = False
    # The order of this identification is intentional and tries to match PyTorch
    if properties["is_torch_zip"]:
        format_conditions = [
            (["has_data_pkl", "has_constants_pkl", "has_version"], "TorchScript v1.4"),
            (["has_data_pkl", "has_constants_pkl"], "TorchScript v1.3"),
            (["has_model_json", "has_constants_pkl"], "TorchScript v1.0"),
            (["has_model_json", "has_attributes_pkl"], "TorchScript v1.1"),
            (["has_data_pkl"], "PyTorch v1.3"),
        ]
        formats = [
            format_name
            for keys, format_name in format_conditions
            if all(properties[key] for key in keys)
        ]

    if properties["is_tar"]:
        is_pytorch_legacy_format = check_if_legacy_format(file)
        if is_pytorch_legacy_format:
            formats.append("PyTorch v0.1.1")
    if properties["is_valid_pickle"]:
        formats.append("PyTorch v0.1.10")
    if properties["is_standard_zip"] or properties.get("is_7z"):
        is_model_archive_format = check_if_model_archive_format(file, properties)
        if is_model_archive_format:
            formats.append("PyTorch model archive format")
    corrupted, reason = check_for_corruption(properties)

    # Show results to user
    if corrupted:
        print(reason)
    if len(formats) != 0:
        primary = formats[0]
        if print_results:
            print("Your file is most likely of this format: ", primary, "\n")
        secondary = formats[1:]
        if len(secondary) != 0 and print_results:
            print("It is also possible that your file can be validly interpreted as: ", secondary)
    else:
        if print_results:
            print(
                """Your file may not be a PyTorch file.
                No valid file formats were detected.
                If this is a mistake, raise an issue on our GitHub."""
            )
    return formats


def append_file(source_filename, destination_filename):
    with open(source_filename, "rb") as source_file:
        content = source_file.read()
    with open(destination_filename, "ab") as destination_file:
        destination_file.write(content)
    return destination_filename


def create_zip_pickle_polyglot(zip_file, pickle_file):
    append_file(zip_file, pickle_file)


def create_mar_legacy_pickle_polyglot(
    files, print_results=False, polyglot_file_name="polyglot.mar.pt"
):
    files.sort(key=lambda x: x[1] != "PyTorch model archive format")
    if print_results:
        print("Making a PyTorch MAR/PyTorch v0.1.10 polyglot")
    polyglot_file = append_file(*[file[0] for file in files])
    shutil.copy(polyglot_file, polyglot_file_name)
    return True


def create_standard_torchscript_polyglot(
    files, print_results=False, polyglot_file_name="polyglot.pt"
):
    if print_results:
        print("Making a PyTorch v1.3/TorchScript v1.4 polyglot")
        print("Warning: For some parsers, this may generate polymocks instead of polyglots.")
    standard_pytorch_file = next(file[0] for file in files if file[1] == "PyTorch v1.3")
    torchscript_file = next(file[0] for file in files if file[1] == "TorchScript v1.4")
    if polyglot_file_name is None:
        polyglot_file_name = "polyglot.pt"
    shutil.copy(standard_pytorch_file, polyglot_file_name)

    with zipfile.ZipFile(torchscript_file, "r") as zip_b:
        constants_pkl_path = check_and_find_in_zip(
            zip_b, "constants.pkl", check_extension=False, return_path=True
        )
        version_path = check_and_find_in_zip(zip_b, "version", return_path=True)
        if constants_pkl_path and version_path:
            constants_data = zip_b.read(constants_pkl_path)
            version_data = zip_b.read(version_path)

            with zipfile.ZipFile(polyglot_file_name, "a") as zip_out:
                zip_out.writestr("constants.pkl", constants_data)
                zip_out.writestr("version", version_data)

    return True


def create_mar_legacy_tar_polyglot(
    files, print_results=False, polyglot_file_name="polyglot.mar.tar"
):
    if print_results:
        print("Making a PyTorch v0.1.1/PyTorch MAR polyglot")
    mar_file = next(file[0] for file in files if file[1] == "PyTorch model archive format")
    tar_file = next(file[0] for file in files if file[1] == "PyTorch v0.1.1")
    polyglot_file = append_file(mar_file, tar_file)
    shutil.copy(polyglot_file, polyglot_file_name)
    return True


def create_polyglot(first_file, second_file, polyglot_file_name=None, print_results=True):
    polyglot_found = False
    temp_first_file = "temp_" + Path(first_file).name
    temp_second_file = "temp_" + Path(second_file).name
    shutil.copy(first_file, temp_first_file)
    shutil.copy(second_file, temp_second_file)
    files: list[tuple[str, str]] = []
    for original, temp in ((first_file, temp_first_file), (second_file, temp_second_file)):
        # An unidentified file has no primary format, so it cannot be paired into a polyglot
        temp_formats = identify_pytorch_file_format(temp)
        if not temp_formats:
            raise ValueError(
                f"{original} has not been identified as a PyTorch file, "
                "so it cannot be used to create a polyglot."
            )
        files.append((temp, temp_formats[0]))
    formats = set(map(lambda x: x[1], files))  # noqa
    if {"PyTorch model archive format", "PyTorch v0.1.10"}.issubset(formats):
        if polyglot_file_name is None:
            polyglot_file_name = "polyglot.mar.pt"
        polyglot_found = create_mar_legacy_pickle_polyglot(files, print_results, polyglot_file_name)
    if {"PyTorch v1.3", "TorchScript v1.4"}.issubset(formats):
        if polyglot_file_name is None:
            polyglot_file_name = "polyglot.pt"
        polyglot_found = create_standard_torchscript_polyglot(
            files, print_results, polyglot_file_name
        )
    if {"PyTorch model archive format", "PyTorch v0.1.1"}.issubset(formats):
        if polyglot_file_name is None:
            polyglot_file_name = "polyglot.mar.tar"
        polyglot_found = create_mar_legacy_tar_polyglot(files, print_results, polyglot_file_name)
    if print_results:
        if polyglot_found is False:
            print(
                """Fickling was not able to create any polyglots.
                  If you think this is a mistake, raise an issue on our GitHub."""
            )
        else:
            print(f"The polyglot is contained in {polyglot_file_name}")
    Path(temp_first_file).unlink()
    Path(temp_second_file).unlink()
    return polyglot_found
