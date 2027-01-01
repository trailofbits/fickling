from __future__ import annotations

import json
import pickletools
from abc import ABC, abstractmethod
from ast import Constant, Import, ImportFrom, unparse
from collections import defaultdict
from collections.abc import Iterable, Iterator
from enum import Enum
from typing import ClassVar

from fickling.exception import ResourceExhaustionError
from fickling.fickle import (
    BUILTIN_MODULE_NAMES,
    SAFE_BUILTINS,
    BinGet,
    BinPut,
    Dup,
    Get,
    InterpretationError,
    Interpreter,
    LongBinGet,
    LongBinPut,
    Memoize,
    Pickled,
    Proto,
    Put,
)

# Calls that are almost never legitimate in a pickle. These are matched against the
# unparsed call expression, so the opening parenthesis is part of every entry.
OVERTLY_BAD_CALL_PREFIXES: frozenset[str] = frozenset(
    {"eval(", "exec(", "compile(", "open(", "_run_code(", "execWrapper("}
)


class AnalyzerMeta(type):
    _DEFAULT_INSTANCE: Analyzer | None = None

    @property
    def default_instance(cls) -> Analyzer:
        if cls._DEFAULT_INSTANCE is None:
            cls._DEFAULT_INSTANCE = Analyzer(Analysis.ALL)
        return cls._DEFAULT_INSTANCE


class AnalysisContext:
    def __init__(self, pickled: Pickled):
        self.pickled: Pickled = pickled
        self.reported_shortened_code: set[str] = set()
        self.previous_results: list[AnalysisResult] = []
        self.results_by_analysis: dict[type[Analysis], list[AnalysisResult]] = defaultdict(list)

    def analyze(self, analysis: Analysis) -> list[AnalysisResult]:
        try:
            results = list(analysis.analyze(self))
        except ResourceExhaustionError as e:
            # Resource limits exceeded - this is a DoS attack indicator
            results = [
                AnalysisResult(
                    Severity.LIKELY_OVERTLY_MALICIOUS,
                    f"Resource exhaustion detected during analysis: {e}; "
                    f"this is indicative of an expansion attack (Billion Laughs style)",
                    "ResourceExhaustion",
                    trigger=f"{e.resource_type}: {e.actual}",
                )
            ]
        except (ValueError, IndexError, RecursionError) as e:
            # Malformed pickle caused an interpretation error
            results = [
                AnalysisResult(
                    Severity.LIKELY_UNSAFE,
                    f"The pickle file has malformed opcode sequences ({type(e).__name__}: {e}); "
                    f"it is either corrupted or attempting to bypass the pickle security analysis",
                    "InterpretationError",
                )
            ]
        if not results:
            self.results_by_analysis[type(analysis)].append(AnalysisResult(Severity.LIKELY_SAFE))
        else:
            self.previous_results.extend(results)
            self.results_by_analysis[type(analysis)].extend(results)
        return results

    @property
    def results(self) -> AnalysisResults:
        return AnalysisResults(pickled=self.pickled, results=self.previous_results)

    def shorten_code(self, ast_node) -> str:
        """Return a short, human-readable form of an AST node for use in
        analysis messages. Pure formatter — does not touch dedup state.
        """
        code = unparse(ast_node).strip()
        if len(code) > 32:
            cutoff = code.find("(")
            if cutoff >= 0:
                return f"{code[:cutoff].strip()}(...)"
        return code

    def mark_reported(self, shortened: str) -> bool:
        """Mark a shortened code fragment as reported. Returns True if
        this was the first mark, False if a prior call already marked it.
        """
        if shortened in self.reported_shortened_code:
            return False
        self.reported_shortened_code.add(shortened)
        return True


class Analyzer(metaclass=AnalyzerMeta):
    def __init__(self, analyses: Iterable[Analysis]):
        self.analyses: tuple[Analysis, ...] = tuple(analyses)

    def analyze(self, pickled: Pickled) -> AnalysisResults:
        context = AnalysisContext(pickled=pickled)
        for a in self.analyses:
            context.analyze(a)
        return context.results


class Severity(Enum):
    LIKELY_SAFE = (0, "No Unsafe Operations Discovered")
    POSSIBLY_UNSAFE = (1, "Possibly Unsafe")
    SUSPICIOUS = (2, "Suspicious")
    LIKELY_UNSAFE = (3, "Likely Unsafe")
    LIKELY_OVERTLY_MALICIOUS = (4, "Likely Overtly Malicious")
    OVERTLY_MALICIOUS = (5, "Overtly Malicious")

    def __lt__(self, other):
        return isinstance(other, Severity) and self.value < other.value

    def __gt__(self, other):
        return not isinstance(other, Severity) or other < self

    def __eq__(self, other):
        return isinstance(other, Severity) and other.value == self.value

    def __hash__(self):
        return hash(self.value)

    def __ge__(self, other):
        return self > other or self == other

    def __le__(self, other):
        return self < other or self == other

    def __init__(self, severity: int, message: str):
        self.severity: int = severity
        self.message: str = message


class AnalysisResult:
    def __init__(
        self,
        severity: Severity,
        message: str | None = None,
        analysis_name: str | None = None,
        trigger: str | None = None,
    ):
        self.severity: Severity = severity
        self.message: str | None = message
        self.analysis_name: str | None = analysis_name
        self.trigger: str | None = trigger  # Field to store the trigger code fragment or artifact

    def __lt__(self, other):
        return isinstance(other, AnalysisResult) and (
            self.severity < other.severity
            or (self.severity == other.severity and str(self) < str(other))
        )

    def __bool__(self):
        """Returns True if there is no evidence that this result is unsafe"""
        return self.severity == Severity.LIKELY_SAFE

    def __str__(self):
        if self.message is None:
            return "No issues found"
        return self.message


class Analysis(ABC):
    ALL: ClassVar[list[Analysis]] = []

    def __init_subclass__(cls, *, register: bool = True, **kwargs):
        super().__init_subclass__(**kwargs)
        if register:
            Analysis.ALL.append(cls())

    @abstractmethod
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        raise NotImplementedError()


class DuplicateProtoAnalysis(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        had_proto = False
        proto_versions: set[int] = set()
        for i, opcode in enumerate(context.pickled):
            if isinstance(opcode, Proto):
                if had_proto:
                    suffix = self._get_suffix(i)
                    if opcode.version in proto_versions:
                        yield AnalysisResult(
                            Severity.LIKELY_UNSAFE,
                            f"The {i + 1}{suffix} opcode is a duplicate PROTO, which is unusual and may be indicative of a tampered pickle",
                            "DuplicateProtoAnalysis",
                            trigger=str(i + 1),
                        )
                    else:
                        yield AnalysisResult(
                            Severity.LIKELY_UNSAFE,
                            f"The {i + 1}{suffix} opcode is a duplicate PROTO with a different "
                            f"version than reported in the previous PROTO opcode, which is almost "
                            f"certainly a sign of a tampered pickle",
                            "DuplicateProtoAnalysis",
                            trigger=str(i + 1),
                        )
                else:
                    had_proto = True
                proto_versions.add(opcode.version)

    @staticmethod
    def _get_suffix(index: int) -> str:
        return {0: "st", 1: "nd", 2: "rd"}.get(index, "th")


class MisplacedProtoAnalysis(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for i, opcode in enumerate(context.pickled):
            if isinstance(opcode, Proto) and opcode.version >= 2 and i > 0:
                yield AnalysisResult(
                    Severity.LIKELY_UNSAFE,
                    f"The protocol version is {opcode.version}, but the PROTO opcode is not "
                    f"the first opcode in the pickle, as required for versions 2 and later; "
                    f"this may be indicative of a tampered pickle",
                    "MisplacedProtoAnalysis",
                    trigger=str(opcode.version),
                )


class InvalidOpcode(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        if context.pickled.has_invalid_opcode:
            yield AnalysisResult(
                Severity.LIKELY_UNSAFE,
                "The file has invalid opcode(s). It is either corrupted or attempting to bypass the pickle security analysis",
            )


class InterpretationErrorAnalysis(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        # Access ast to trigger interpretation and set has_interpretation_error if needed
        _ = context.pickled.ast
        if context.pickled.has_interpretation_error:
            yield AnalysisResult(
                Severity.LIKELY_UNSAFE,
                "The pickle file has malformed opcode sequences. "
                "It is either corrupted or attempting to bypass the pickle security analysis",
            )


class ResourceExhaustionAnalysis(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        if context.pickled.has_resource_exhaustion:
            yield AnalysisResult(
                Severity.LIKELY_OVERTLY_MALICIOUS,
                "Resource limits were exceeded during interpretation; "
                "this is indicative of an expansion attack (Billion Laughs style)",
                "ResourceExhaustion",
            )


class DottedGlobals(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.properties.dotted_globals:
            shortened = context.shorten_code(node)
            yield AnalysisResult(
                Severity.POSSIBLY_UNSAFE,
                f"Fickling cannot verify the target of the dotted attribute in `{shortened}`.",
                "DottedGlobals",
                trigger=shortened,
            )


class CallbackArguments(Analysis):
    # Each entry maps a callback position to the globals allowed in that position.
    CALLBACKS: ClassVar[dict[tuple[str, str], dict[int, frozenset[tuple[str, str]]]]] = {
        ("itertools", "starmap"): {0: frozenset()},
        ("collections", "defaultdict"): {
            0: frozenset(
                (module, factory)
                for module in ("builtins", "__builtin__")
                for factory in ("list", "int", "set")
            )
            | {("__builtin__", "long")}  # Legacy spelling emitted for int in protocols 0-2.
        },
    }

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        pickled = context.pickled
        for call in pickled.properties.calls:
            caller = pickled.global_origin(call.func)
            if caller is None or caller not in self.CALLBACKS:
                continue
            for index, allowed in self.CALLBACKS[caller].items():
                if index >= len(call.args):
                    continue
                arg = call.args[index]
                if isinstance(arg, Constant) and arg.value is None:
                    continue
                origin = pickled.global_origin(arg)
                if origin is not None and origin in allowed:
                    continue
                callback = ".".join(origin) if origin else context.shorten_code(arg)
                yield AnalysisResult(
                    Severity.POSSIBLY_UNSAFE,
                    f"`{'.'.join(caller)}` can invoke the supplied callback `{callback}`.",
                    "CallbackArguments",
                    trigger=context.shorten_code(call),
                )


class NonStandardImports(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        sources = (
            (
                context.pickled.non_standard_imports(),
                (
                    "imports a Python module that is not a part of the standard "
                    "library; this can execute arbitrary code and is inherently unsafe"
                ),
            ),
            (
                context.pickled.private_stdlib_imports(),
                (
                    "imports a private, underscore-prefixed name from the Python "
                    "standard library; private modules and attributes can expose "
                    "unsafe implementation details, so this is treated as unsafe"
                ),
            ),
        )
        for nodes, reason in sources:
            for node in nodes:
                shortened = context.shorten_code(node)
                if context.mark_reported(shortened):
                    yield AnalysisResult(
                        Severity.LIKELY_UNSAFE,
                        f"`{shortened}` {reason}",
                        "NonStandardImports",
                        trigger=shortened,
                    )


class UnsafeImportsML(Analysis):
    # ML-specific unsafe modules only; general-purpose modules (os, subprocess,
    # socket, pickle, etc.) are already covered by fickle.py's UNSAFE_IMPORTS
    # frozenset and caught by the UnsafeImports analysis.
    UNSAFE_MODULES: ClassVar[dict[str, str]] = {
        "torch.hub": (
            "This module can load untrusted files from the web, exposing the system to "
            "arbitrary code execution."
        ),
        "torch._dynamo": "This module can compile and execute arbitrary code via JIT.",
        "torch._inductor": "This module can generate and execute compiled code.",
        "torch.jit": "This module can compile and execute arbitrary code.",
        "torch.compile": "This module can compile and execute arbitrary code.",
        "numpy.f2py": "This module can compile and execute arbitrary Fortran/C code.",
        "numpy.distutils": "This module can execute arbitrary build commands.",
    }

    # ML-specific unsafe imports (function-level granularity); general-purpose
    # modules are blocked at the module level by fickle.py's UNSAFE_IMPORTS.
    # _io/io are kept here because blocking the entire io module would flag
    # io.BytesIO which is ubiquitous in ML model loading.
    UNSAFE_IMPORTS: ClassVar[dict[str, dict[str, str]]] = {
        "torch": {
            "load": "This function can load untrusted files and code from arbitrary web sources.",
            "compile": "This function can compile and execute arbitrary code.",
        },
        "torch.storage": {
            "_load_from_bytes": (
                "This function calls `torch.load()` which can load and execute arbitrary code "
                "from an untrusted file. In this case, the argument is explicitly converted to "
                "`io.BytesIO` and hence treated as a bytestream. A malicious file can "
                "supply a pickle opcode bytestring as argument to this function to cause the "
                "underlying `torch.load()` call to unpickle that bytestring and execute arbitrary "
                "code through nested pickle calls. Fickling's ML hook applies its allowlist "
                "to those nested calls."
            ),
        },
        "torch.utils._config_module": {
            "ConfigModule": "This class can load configuration which may execute code.",
        },
        "torch.distributed.elastic.rendezvous.api": {
            "basichandlers": "This can execute network handlers.",
        },
        "numpy.testing._private.utils": {"runstring": "This function can execute arbitrary code."},
        "_io": {
            "FileIO": "This class can read/write arbitrary files.",
            "open": "This function can open arbitrary files.",
            "open_code": "This function returns a readable stream for arbitrary files.",
        },
        "io": {
            "FileIO": "This class can read/write arbitrary files.",
            "open": "This function can open arbitrary files.",
            "open_code": "This function returns a readable stream for arbitrary files.",
        },
    }

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.properties.imports:
            shortened = context.shorten_code(node)
            if isinstance(node, ImportFrom):
                modules = [node.module] if node.module else []
            else:
                modules = [alias.name for alias in node.names]
            all_modules = [
                module.rsplit(".", i)[0] for module in modules for i in range(module.count(".") + 1)
            ]
            for module_name in all_modules:
                if module_name in self.UNSAFE_MODULES:
                    # Special handling for builtins - check specific function names
                    if module_name in BUILTIN_MODULE_NAMES:
                        for n in node.names:
                            if n.name not in SAFE_BUILTINS:
                                risk_info = self.UNSAFE_MODULES[module_name]
                                yield AnalysisResult(
                                    Severity.LIKELY_OVERTLY_MALICIOUS,
                                    f"`{shortened}` imports `{n.name}` from `{module_name}` "
                                    f"which can execute arbitrary code. {risk_info}",
                                    "UnsafeImportsML",
                                    trigger=shortened,
                                )
                    else:
                        # All other unsafe modules are fully blocked
                        risk_info = self.UNSAFE_MODULES[module_name]
                        yield AnalysisResult(
                            Severity.LIKELY_OVERTLY_MALICIOUS,
                            f"`{shortened}` uses `{module_name}` that is indicative of a malicious pickle file. {risk_info}",
                            "UnsafeImportsML",
                            trigger=shortened,
                        )
            if isinstance(node, ImportFrom) and node.module in self.UNSAFE_IMPORTS:
                for n in node.names:
                    if n.name in self.UNSAFE_IMPORTS[node.module]:
                        risk_info = self.UNSAFE_IMPORTS[node.module][n.name]
                        yield AnalysisResult(
                            Severity.LIKELY_OVERTLY_MALICIOUS,
                            f"`{shortened}` imports `{n.name}` that is indicative of a malicious pickle file. {risk_info}",
                            "UnsafeImportsML",
                            trigger=shortened,
                        )
            # NOTE(boyan): Special case with eval?
            # Copy pasted from pickled.unsafe_imports() original implementation
            elif "eval" in (n.name for n in node.names):
                yield AnalysisResult(
                    Severity.LIKELY_OVERTLY_MALICIOUS,
                    f"`{shortened}` imports `eval` which can execute arbitrary code",
                    "UnsafeImportsML",
                    trigger=shortened,
                )


class BadCalls(Analysis):
    BAD_CALLS: ClassVar[list[str]] = ["exec", "eval", "compile", "open"]

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.properties.calls:
            shortened = context.shorten_code(node)
            if any(shortened.startswith(f"{c}(") for c in self.BAD_CALLS):
                yield AnalysisResult(
                    Severity.OVERTLY_MALICIOUS,
                    f"Call to `{shortened}` is almost certainly evidence of a malicious pickle file",
                    "OvertlyBadEval",
                    trigger=shortened,
                )


class OvertlyBadEvals(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.properties.non_setstate_calls:
            if (
                hasattr(node.func, "id")
                and node.func.id in context.pickled.properties.likely_safe_imports
            ):
                # if the call is to a constructor of an object imported from the Python
                # standard library, it's probably okay
                continue
            shortened = context.shorten_code(node)
            if any(shortened.startswith(prefix) for prefix in OVERTLY_BAD_CALL_PREFIXES):
                # this is overtly bad, so record it and print it at the end
                yield AnalysisResult(
                    Severity.OVERTLY_MALICIOUS,
                    f"Call to `{shortened}` is almost certainly evidence of a malicious pickle file",
                    "OvertlyBadEval",
                    trigger=shortened,
                )
            elif context.mark_reported(shortened):
                yield AnalysisResult(
                    Severity.LIKELY_UNSAFE,
                    f"Call to `{shortened}` can execute arbitrary code and is inherently unsafe",
                    "OvertlyBadEval",
                    trigger=shortened,
                )


class UnsafeImports(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.unsafe_imports():
            if (
                isinstance(node, ImportFrom)
                and node.module in BUILTIN_MODULE_NAMES
                and all(n.name in SAFE_BUILTINS for n in node.names)
            ):
                continue
            shortened = context.shorten_code(node)
            yield AnalysisResult(
                Severity.LIKELY_OVERTLY_MALICIOUS,
                f"`{shortened}` is suspicious and indicative of an overtly malicious pickle file",
                "UnsafeImports",
                trigger=shortened,
            )


class UnusedVariables(Analysis):
    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        interpreter = Interpreter(context.pickled)
        try:
            unused = interpreter.unused_assignments()
        except (InterpretationError, ResourceExhaustionError):
            # Malformed pickle or resource exhaustion - dedicated analyses will report this
            return
        for varname, asmt in unused.items():
            if asmt.value in interpreter.literal_nodes:
                continue
            shortened = context.shorten_code(asmt.value)
            yield AnalysisResult(
                Severity.SUSPICIOUS,
                f"Variable `{varname}` is assigned value `{shortened}` but unused afterward; "
                f"this is suspicious and indicative of a malicious pickle file",
                "UnusedVariables",
                trigger=f"{varname}: {shortened}",
            )


class ScannerDeactivation(Analysis):
    """Detects pickles that attempt to import pickle security scanning libraries."""

    SCANNER_MODULES: frozenset[str] = frozenset(
        {
            "fickling",
            "picklescan",
            "modelscan",
            "model_unpickler",
            "saferpickle",
            "modelaudit",
        }
    )

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        for node in context.pickled.properties.imports:
            module_name = self._get_top_level_module(node)
            if module_name and module_name in self.SCANNER_MODULES:
                shortened = context.shorten_code(node)
                yield AnalysisResult(
                    Severity.OVERTLY_MALICIOUS,
                    f"`{shortened}` imports a pickle security scanning library; "
                    "this is an attempt to deactivate or interfere with security analysis",
                    "ScannerDeactivation",
                    trigger=shortened,
                )

    @staticmethod
    def _get_top_level_module(node: Import | ImportFrom) -> str | None:
        if isinstance(node, ImportFrom) and node.module:
            return node.module.split(".")[0]
        if isinstance(node, Import) and node.names:
            return node.names[0].name.split(".")[0]
        return None


class ExpansionAttackAnalysis(Analysis):
    """Detects potential exponential expansion attacks (Billion Laughs style).

    These attacks use:
    - High GET/PUT ratio: Many GET operations retrieving memoized values
    - Excessive DUP operations: Duplicating stack items repeatedly
    """

    # Thresholds for pattern detection
    DEFAULT_GET_PUT_RATIO_THRESHOLD = 10  # GETs per PUT that is suspicious
    DEFAULT_HIGH_GET_PUT_RATIO_THRESHOLD = 50  # Extremely high ratio
    DEFAULT_DUP_COUNT_THRESHOLD = 100  # Number of DUPs that is suspicious

    def __init__(
        self,
        *,
        get_put_ratio_threshold: int = DEFAULT_GET_PUT_RATIO_THRESHOLD,
        high_get_put_ratio_threshold: int = DEFAULT_HIGH_GET_PUT_RATIO_THRESHOLD,
        dup_count_threshold: int = DEFAULT_DUP_COUNT_THRESHOLD,
    ):
        self._get_put_ratio_threshold = get_put_ratio_threshold
        self._high_get_put_ratio_threshold = high_get_put_ratio_threshold
        self._dup_count_threshold = dup_count_threshold

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        get_count = 0
        put_count = 0
        dup_count = 0

        for opcode in context.pickled:
            if isinstance(opcode, BinGet | LongBinGet | Get):
                get_count += 1
            elif isinstance(opcode, BinPut | LongBinPut | Put | Memoize):
                put_count += 1
            elif isinstance(opcode, Dup):
                dup_count += 1

        findings: list[AnalysisResult] = []

        # Check for high GET/PUT ratio
        if put_count > 0:
            ratio = get_count / put_count
            if ratio > self._high_get_put_ratio_threshold:
                findings.append(
                    AnalysisResult(
                        Severity.LIKELY_UNSAFE,
                        f"Extremely high GET/PUT ratio ({ratio:.1f}:1) detected; "
                        f"this pattern is indicative of an exponential expansion attack "
                        f"(Billion Laughs style) that could cause DoS",
                        "ExpansionAttackAnalysis",
                        trigger=f"GET/PUT ratio: {ratio:.1f}:1",
                    )
                )
            elif ratio > self._get_put_ratio_threshold:
                findings.append(
                    AnalysisResult(
                        Severity.SUSPICIOUS,
                        f"High GET/PUT ratio ({ratio:.1f}:1) detected; "
                        f"this may indicate an expansion attack pattern",
                        "ExpansionAttackAnalysis",
                        trigger=f"GET/PUT ratio: {ratio:.1f}:1",
                    )
                )
        elif get_count > self._get_put_ratio_threshold:
            # GETs with no PUTs is inherently malformed/malicious
            findings.append(
                AnalysisResult(
                    Severity.LIKELY_UNSAFE,
                    f"GET operations ({get_count}) with no PUT operations detected; "
                    f"this is indicative of a malformed or malicious pickle",
                    "ExpansionAttackAnalysis",
                    trigger=f"GET count: {get_count}, PUT count: 0",
                )
            )

        # Check for excessive DUP operations
        if dup_count > self._dup_count_threshold:
            findings.append(
                AnalysisResult(
                    Severity.SUSPICIOUS,
                    f"Excessive DUP operations ({dup_count}) detected; "
                    f"this may indicate a stack duplication attack",
                    "ExpansionAttackAnalysis",
                    trigger=f"DUP count: {dup_count}",
                )
            )

        # Multiple indicators together are more severe
        if len(findings) > 1:
            for finding in findings:
                finding.severity = max(finding.severity, Severity.LIKELY_UNSAFE)

        yield from findings


_OPCODE_INFO: dict[str, pickletools.OpcodeInfo] = {info.name: info for info in pickletools.opcodes}
# Opcodes that add references to an object already on the stack and leave it there
_MUTATING_OPCODES = frozenset({"APPEND", "APPENDS", "SETITEM", "SETITEMS", "ADDITEMS", "BUILD"})


def _object_graph(pickled: Pickled) -> tuple[list[list[int]], int] | None:
    """Follow the stack and memo to find the objects that each object references.

    Objects are numbered in the order they are created. Returns the references of every
    object and the number of the result, or None if the unpickler would reject the opcodes.
    """
    references: list[list[int]] = []
    stack: list[int] = []
    marks: list[int] = []  # The stack height at each MARK
    memo: dict[int, int] = {}
    for opcode in pickled:
        name = opcode.name
        floor = marks[-1] if marks else 0
        if name == "MARK":
            marks.append(len(stack))
            continue
        if isinstance(opcode, BinGet | LongBinGet | Get):
            if opcode.arg not in memo:
                return None
            stack.append(memo[opcode.arg])
            continue
        if name == "POP" and marks and len(stack) == floor:
            marks.pop()  # With nothing above the mark, POP discards the mark
            continue
        if name == "STOP" or isinstance(opcode, BinPut | LongBinPut | Put | Memoize | Dup):
            if len(stack) == floor:
                return None
            if name == "STOP":
                return references, stack[-1]
            if isinstance(opcode, Dup):
                stack.append(stack[-1])
            else:
                memo[len(memo) if isinstance(opcode, Memoize) else opcode.arg] = stack[-1]
            continue
        info = _OPCODE_INFO.get(name)
        if info is None:
            return None
        if pickletools.markobject in info.stack_before:
            if not marks:
                return None
            top = marks.pop()
            floor = marks[-1] if marks else 0
            below = info.stack_before.index(pickletools.markobject)
        else:
            top = len(stack)
            below = len(info.stack_before)
        if top - below < floor:
            return None
        popped = stack[top - below :]
        del stack[top - below :]
        if name in _MUTATING_OPCODES:
            references[popped[0]].extend(popped[1:])
            stack.append(popped[0])
        elif info.stack_after:
            stack.append(len(references))
            references.append(popped)
    return None


def _expanded_size_exceeds(pickled: Pickled, limit: int) -> bool:
    """Whether a full traversal of the unpickled value visits more than `limit` objects.

    Memo references let one object appear many times in a value, so a small pickle can
    build a value whose traversal (by json.dumps() or repr(), for example) grows
    exponentially. Each object is sized once, as 1 plus the sizes of the objects that it
    references, and the walk stops once the size exceeds `limit`. A reference back to an
    object that is still being sized closes a cycle and counts 0, so a cycle alone is not
    an expansion. Opcodes that the unpickler would reject are not measured.
    """
    graph = _object_graph(pickled)
    if graph is None:
        return False
    references, root = graph
    sizes = [0] * len(references)
    state = bytearray(len(references))  # 0: not visited, 1: being sized, 2: sized
    pending = [root]
    while pending:
        node = pending[-1]
        if state[node] == 0:
            state[node] = 1
            pending.extend(child for child in references[node] if state[child] == 0)
            continue
        pending.pop()
        if state[node] == 1:
            state[node] = 2
            sizes[node] = 1 + sum(sizes[child] for child in references[node])
            if sizes[node] > limit:
                return True
    return False


class ExpandedSizeAnalysis(Analysis):
    """Detects pickles whose value is exponentially larger than the pickle itself.

    Nesting memoized values does not need a high GET/PUT ratio: 10 layers that each
    reference the layer below 10 times build about 10**10 objects from about 130 opcodes,
    at a ratio of 9:1. A value is flagged only if it exceeds both thresholds, so that small
    shared structures and large pickles with ordinary sharing are not.
    """

    DEFAULT_MAX_EXPANDED_SIZE = 100_000_000  # Objects visited by a full traversal
    DEFAULT_MAX_EXPANSION_FACTOR = 1_000  # Objects visited per opcode

    def __init__(
        self,
        *,
        max_expanded_size: int = DEFAULT_MAX_EXPANDED_SIZE,
        max_expansion_factor: int = DEFAULT_MAX_EXPANSION_FACTOR,
    ):
        self._max_expanded_size = max_expanded_size
        self._max_expansion_factor = max_expansion_factor

    def analyze(self, context: AnalysisContext) -> Iterator[AnalysisResult]:
        opcode_count = len(context.pickled)
        limit = max(self._max_expanded_size, self._max_expansion_factor * opcode_count)
        if _expanded_size_exceeds(context.pickled, limit):
            yield AnalysisResult(
                Severity.LIKELY_UNSAFE,
                f"Memo references expand {opcode_count} opcodes to a value of more than "
                f"{limit} objects; this pattern is indicative of an exponential expansion "
                f"attack (Billion Laughs style) that could cause DoS",
                "ExpandedSizeAnalysis",
                trigger=f"expanded size: >{limit}",
            )


class AnalysisResults:
    def __init__(self, pickled: Pickled, results: Iterable[AnalysisResult]):
        self.pickled: Pickled = pickled
        self.results: tuple[AnalysisResult, ...] = tuple(results)

    @property
    def severity(self) -> Severity:
        if not self.results:
            return Severity.LIKELY_SAFE
        return max(r.severity for r in self.results)

    def __bool__(self):
        """Returns True if all analyses failed to find any unsafe operations"""
        return all(map(bool, sorted(self.results)))

    def detailed_results(self) -> dict[str, dict[str, str]]:
        detailed = defaultdict(dict)
        for result in self.results:
            if result.trigger:
                detailed["AnalysisResult"][result.analysis_name] = result.trigger
        return dict(detailed)

    def to_string(self, verbosity: Severity = Severity.POSSIBLY_UNSAFE):
        return "\n".join(str(r) for r in self.results if verbosity <= r.severity)

    __str__ = to_string

    def to_dict(self, verbosity: Severity = Severity.POSSIBLY_UNSAFE):
        analysis_message = self.to_string(verbosity)
        return {
            "severity": self.severity.name,
            "analysis": (
                analysis_message
                if analysis_message.strip()
                else "Warning: Fickling failed to detect any overtly unsafe code,"
                "but the pickle file may still be unsafe."
                "Do not unpickle this file if it is from an untrusted source!\n\n"
            ),
            "detailed_results": self.detailed_results(),
        }


def check_safety(
    pickled: Pickled,
    analyzer: Analyzer | None = None,
    verbosity: Severity = Severity.POSSIBLY_UNSAFE,
    json_output_path: str | None = None,
) -> AnalysisResults:
    if analyzer is None:
        analyzer = Analyzer.default_instance

    results = analyzer.analyze(pickled)

    if json_output_path:
        severity_data = results.to_dict(verbosity)
        # This is intentionally "a" to handle the case of stacked pickles
        with open(json_output_path, "a") as json_file:
            json.dump(severity_data, json_file, indent=4)
    return results


def is_likely_safe(filepath: str):
    with open(filepath, "rb") as f:
        pickled = Pickled.load(f, fail_on_decode_error=False)
        if pickled.has_invalid_opcode:
            # Invalid pickle file, likely not safe
            return False
        return check_safety(pickled).severity == Severity.LIKELY_SAFE
