import pickle
import warnings
import zipfile
from io import BytesIO
from pathlib import PurePosixPath

from fickling.analysis import AnalysisResults, Severity, check_safety
from fickling.exception import UnsafeFileError
from fickling.fickle import Pickled, PickleDecodeError, StackedPickle
from fickling.non_pickle import identify_non_pickle_format, record_skip


class RelaxedZipFile(zipfile.ZipFile):
    """A ZipFile subclass that ignores CRC validation errors.

    Matches PyTorch's lenient ZIP parsing behavior. Uses CPython's
    internal _expected_crc attribute on ZipExtFile — guarded by hasattr
    so it degrades to standard CRC-checked behavior if the attribute
    is renamed in a future Python version.
    """

    def open(self, name, mode="r", pwd=None, *, force_zip64=False):
        """Open a member with CRC validation disabled."""
        f = super().open(name, mode, pwd, force_zip64=force_zip64)
        if hasattr(f, "_expected_crc"):
            f._expected_crc = None
        else:
            warnings.warn(
                "RelaxedZipFile: _expected_crc not found on ZipExtFile. "
                "CRC validation is still enabled. This may cause failures "
                "scanning PyTorch model files with CRC mismatches.",
                RuntimeWarning,
                stacklevel=2,
            )
        return f


# Save the original pickle.loads before any hooks can replace it.
# loader.load() must use the real pickle.loads for final deserialization,
# otherwise hooking pickle.loads causes infinite recursion.
_original_pickle_loads = pickle.loads


def load(
    file,
    max_acceptable_severity=Severity.LIKELY_SAFE,
    print_results=False,
    json_output_path=None,
    *args,
    **kwargs,
):
    """Exposed as fickling.load()"""
    pickled_data = Pickled.load(file, fail_on_decode_error=False)
    result = check_safety(pickled=pickled_data, json_output_path=json_output_path)
    if result.severity <= max_acceptable_severity and not pickled_data.has_invalid_opcode:
        # We don't do pickle.load(file) because it could allow for a race
        # condition where the file we check is not the same that gets
        # loaded after the analysis.
        return _original_pickle_loads(pickled_data.dumps(), *args, **kwargs)
    if pickled_data.has_invalid_opcode:
        raise UnsafeFileError(
            file,
            "This file contains an invalid opcode sequence. It is "
            "either corrupted or maliciously attempting to bypass "
            "pickle analysis tools",
        )
    raise UnsafeFileError(file, result.to_dict())


def loads(
    data,
    max_acceptable_severity=Severity.LIKELY_SAFE,
    print_results=False,
    json_output_path=None,
    *args,
    **kwargs,
):
    """Exposed as fickling.loads()

    Safely loads a pickle from bytes data after performing security analysis.

    Args:
        data: Bytes data containing the pickled object
        max_acceptable_severity: Maximum acceptable severity level (default: LIKELY_SAFE)
        print_results: Whether to print analysis results (default: False)
        json_output_path: Optional path to write JSON analysis results
        *args: Additional arguments passed to pickle.loads()
        **kwargs: Additional keyword arguments passed to pickle.loads()

    Returns:
        The unpickled object

    Raises:
        UnsafeFileError: If the pickle data is unsafe or contains invalid opcodes
    """
    # Convert bytes to file-like object
    file = BytesIO(data)

    # Reuse existing load() function which already handles all the logic
    return load(
        file,
        *args,
        max_acceptable_severity=max_acceptable_severity,
        print_results=print_results,
        json_output_path=json_output_path,
        **kwargs,
    )


class ScanResult:
    """Result of scanning a file or archive for malicious pickle content."""

    def __init__(
        self,
        filepath: str,
        severity: Severity,
        results: list[AnalysisResults],
        errors: list[str],
        not_pickle_format: str | None = None,
    ):
        self.filepath = filepath
        self.severity = severity
        self.results = results
        self.errors = errors
        # Set (e.g. "safetensors") when the file is a recognised non-pickle format and was
        # skipped rather than analysed. The severity then says nothing about the file's contents.
        self.not_pickle_format = not_pickle_format

    @property
    def is_safe(self) -> bool:
        return self.severity <= Severity.LIKELY_SAFE

    def __bool__(self) -> bool:
        return self.is_safe and not self.errors

    def __repr__(self) -> str:
        return (
            f"ScanResult(filepath={self.filepath!r}, "
            f"severity={self.severity.name}, "
            f"results={len(self.results)}, errors={len(self.errors)})"
        )


def scan_file(
    filepath: str,
    graceful: bool = False,
    json_output_path: str | None = None,
) -> ScanResult:
    """Scan a file for malicious pickle content.

    Args:
        filepath: Path to the file to scan
        graceful: If True, continue on parse errors and report them.
                  If False, raise exceptions on parse errors.
        json_output_path: Optional path to write JSON analysis results

    Returns:
        ScanResult with severity, results list, and errors list
    """
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except OSError as e:
        if graceful:
            return ScanResult(
                filepath=filepath,
                severity=Severity.SUSPICIOUS,
                results=[],
                errors=[f"File error ({type(e).__name__}): {e!s}"],
            )
        raise
    return _scan_bytes(filepath, data, graceful, json_output_path)


def scan_zip_archive(
    filepath: str,
    graceful: bool = False,
    json_output_path: str | None = None,
) -> dict[str, ScanResult]:
    """Scan a ZIP archive for malicious raw pickle content.

    Scans each file within the archive that has a raw pickle-related extension
    (.pkl, .pickle, .bin).

    This uses Python's zipfile parser, so use it for archives that will also be
    read with zipfile. For PyTorch checkpoints, use PyTorchModelWrapper instead.

    Only ZIP archives are supported; for TAR or 7z archives, see fickling.polyglot.

    Args:
        filepath: Path to the ZIP archive to scan
        graceful: If True, continue on parse errors and report them
        json_output_path: Optional path to write JSON analysis results

    Returns:
        Dict mapping archive member names to their ScanResults
    """
    results: dict[str, ScanResult] = {}
    pickle_extensions = {".pkl", ".pickle", ".bin"}

    try:
        with RelaxedZipFile(filepath, "r") as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                ext = PurePosixPath(info.filename).suffix.lower()
                if ext not in pickle_extensions:
                    continue

                try:
                    data = archive.read(info)
                except (zipfile.BadZipFile, OSError) as e:
                    if graceful:
                        results[info.filename] = ScanResult(
                            filepath=info.filename,
                            severity=Severity.SUSPICIOUS,
                            results=[],
                            errors=[f"Read error ({type(e).__name__}): {e!s}"],
                        )
                        continue
                    raise

                results[info.filename] = _scan_bytes(
                    info.filename, data, graceful, json_output_path
                )
    except (zipfile.BadZipFile, OSError) as e:
        if not graceful:
            raise
        results["<archive>"] = ScanResult(
            filepath=filepath,
            severity=Severity.SUSPICIOUS,
            results=[],
            errors=[f"Archive error ({type(e).__name__}): {e!s}"],
        )

    return results


def _scan_bytes(
    name: str,
    data: bytes,
    graceful: bool,
    json_output_path: str | None,
) -> ScanResult:
    """Scan bytes data for malicious pickle content."""
    results: list[AnalysisResults] = []
    errors: list[str] = []
    overall_severity = Severity.LIKELY_SAFE

    not_pickle_format = identify_non_pickle_format(data)
    if not_pickle_format is not None:
        if json_output_path:
            record_skip(json_output_path, not_pickle_format)
        return ScanResult(
            filepath=name,
            severity=overall_severity,
            results=results,
            errors=errors,
            not_pickle_format=not_pickle_format,
        )

    try:
        stacked = StackedPickle.load(BytesIO(data), fail_on_decode_error=not graceful)
        for pickled in stacked:
            try:
                result = check_safety(pickled, json_output_path=json_output_path)
                results.append(result)
                overall_severity = max(overall_severity, result.severity)
            except Exception as e:
                if graceful:
                    errors.append(f"Analysis error ({type(e).__name__}): {e!s}")
                    overall_severity = max(overall_severity, Severity.LIKELY_UNSAFE)
                else:
                    raise
    except PickleDecodeError as e:
        if graceful:
            errors.append(f"Parse error ({type(e).__name__}): {e!s}")
            overall_severity = max(overall_severity, Severity.SUSPICIOUS)
        else:
            raise
    except Exception as e:
        if graceful:
            errors.append(f"Unexpected error ({type(e).__name__}): {e!s}")
            overall_severity = max(overall_severity, Severity.LIKELY_UNSAFE)
        else:
            raise

    return ScanResult(
        filepath=name,
        severity=overall_severity,
        results=results,
        errors=errors,
    )
