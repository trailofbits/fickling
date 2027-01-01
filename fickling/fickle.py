from __future__ import annotations

import ast
import keyword
import marshal
import re
import struct
import sys
from abc import ABC, abstractmethod
from ast import expr
from collections.abc import Iterable, Iterator, MutableSequence, Sequence
from dataclasses import dataclass
from enum import Enum
from io import BytesIO
from pickletools import OpcodeInfo, genops, opcodes
from typing import (
    Any,
    BinaryIO,
    ClassVar,
    Generic,
    Self,
    TypeGuard,
    TypeVar,
    overload,
)

from fickling.exception import ExpansionAttackError, ResourceExhaustionError, WrongMethodError

T = TypeVar("T")

if sys.version_info < (3, 12):
    from typing_extensions import Buffer
else:
    from collections.abc import Buffer


@dataclass(frozen=True)
class InterpreterLimits:
    """Resource limits to prevent DoS attacks during pickle interpretation."""

    max_opcodes: int = 1_000_000
    max_stack_depth: int = 10_000
    max_memo_size: int = 100_000
    max_get_ratio: int = 50  # Maximum GETs per PUT threshold

    def __post_init__(self) -> None:
        for field_name in ("max_opcodes", "max_stack_depth", "max_memo_size", "max_get_ratio"):
            value = getattr(self, field_name)
            if value < 1:
                raise ValueError(f"{field_name} must be positive, got {value}")


# Default limits instance (frozen, so safe as a global singleton)
DEFAULT_INTERPRETER_LIMITS = InterpreterLimits()

# Most str/bytes/int payload, counted once per reference, that memo reuse may expand to
# and still be considered harmless
MAX_FLAT_REUSE_PAYLOAD = 10_000_000


OpcodeSequence = MutableSequence["Opcode"]
GenericSequence = Sequence[T]
make_constant = ast.Constant

BUILTIN_STDLIB_MODULE_NAMES: frozenset[str] = sys.stdlib_module_names

OPCODES_BY_NAME: dict[str, type[Opcode]] = {}
OPCODE_INFO_BY_NAME: dict[str, OpcodeInfo] = {opcode.name: opcode for opcode in opcodes}

UNSAFE_IMPORTS: frozenset[str] = frozenset(
    [
        # Builtins - can execute arbitrary code
        "__builtin__",
        "__builtins__",
        "builtins",
        # System/process execution
        "os",
        "argparse",  # _os.system is reachable through dotted pickle globals
        "optparse",  # Values.read_file executes Python source from a file
        "tkinter",  # Tcl/Tk profile loading can execute Python and Tcl scripts
        "posix",
        "nt",
        "winreg",  # Can read and modify the Windows registry
        "_winreg",  # Python 2 name for winreg in legacy pickles
        "msvcrt",  # Provides Windows file descriptor and console operations
        "subprocess",
        "sys",
        "pty",
        "commands",  # Legacy Python 2 module
        "multiprocessing",
        "_posixsubprocess",
        # Code execution/compilation
        "code",
        "codeop",
        "runpy",
        "marshal",
        "types",
        "compile",
        "exec",
        "eval",
        "doctest",
        "dataclasses",  # Internal helpers compile and execute generated code
        # Subinterpreters (execute arbitrary code in a fresh interpreter)
        "_interpreters",  # 3.13+
        "_xxsubinterpreters",  # <=3.12
        # Import manipulation
        "importlib",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_imp",
        "imp",  # imp.load_source executes arbitrary files; removed in 3.12
        "pkgutil",
        "zipimport",
        "gc",
        "site",
        "unittest",
        # Attribute access (getattr equivalent bypasses)
        "inspect",
        "test",
        # Operator module bypasses
        "_operator",
        "operator",
        "functools",
        # Profiling/debugging (can execute code)
        "cProfile",
        "profile",
        "pdb",
        "bdb",
        "timeit",
        "trace",
        # Network - data exfiltration/download
        "socket",
        "ssl",
        "httplib",
        "http",
        "urllib",
        "urllib2",
        "xml",  # XML APIs can read and write files or open URLs
        "sax",  # XML SAX loaders can open attacker-controlled URLs
        "xmlbuilder",  # DOM entity resolution can open attacker-controlled URLs
        "requests",
        "aiohttp",
        "asyncio",  # Can run arbitrary coroutines
        "webbrowser",  # Can open arbitrary URLs
        "antigravity",  # Opens a fixed XKCD URL on import
        "smtplib",
        "imaplib",
        "ftplib",
        "poplib",
        "telnetlib",
        "nntplib",
        # FFI/native code execution
        "ctypes",
        "_ctypes",
        # Pickle recursion (nested pickle attacks)
        "pickle",
        "_pickle",
        "tracemalloc",  # Snapshot.load unpickles arbitrary files
        "dill",
        "cloudpickle",
        "joblib",
        # File system operations
        "fcntl",  # Controls file descriptors and devices on Unix
        "shutil",
        "tempfile",
        "filecmp",
        "gzip",
        "bz2",
        "netrc",  # Parses credentials from attacker-chosen files
        "zipapp",  # Copies source files to attacker-chosen destinations
        "aifc",  # Reader/writer constructors open attacker-chosen files
        "sunau",  # Reader/writer constructors open attacker-chosen files
        "wave",  # Reader/writer constructors open attacker-chosen files
        "pstats",  # Stats.dump_stats writes attacker-chosen files
        "uu",  # Legacy encode/decode functions read and write files
        "ElementInclude",  # XML inclusion loader reads attacker-chosen files
        "minidom",  # XML parser reads attacker-chosen files
        "expatbuilder",  # XML parser reads attacker-chosen files
        "mimetypes",  # MIME table readers open attacker-chosen files
        "shlex",  # sourcehook opens attacker-chosen files
        "distutils",
        "mailbox",  # Mailbox APIs can read/write arbitrary files
        # Shell/terminal
        "termios",  # Changes Unix terminal settings
        "tty",  # Changes Unix terminal modes
        "curses",  # Changes terminal settings and writes escape sequences
        "pydoc",  # Can run code via pydoc.pager
        "pexpect",
        "pipes",  # pipes.Template runs shell commands; removed in 3.13
        "readline",  # History functions can read/write arbitrary files
        "mailcap",  # findmatch executes shell commands; removed in 3.13
        # Virtual environments (can install packages)
        "venv",
        "ensurepip",
        "pip",
        # Documentation testing (can run code)
        "doctest",
        # IDLE modules (code execution)
        "idlelib",
        # Parser generators (code execution)
        "lib2to3",
        # Network services (constructors bind/listen)
        "socketserver",
        "smtpd",  # SMTPServer binds a socket; PureProxy relays messages (<=3.11)
        "xmlrpc",
        "wsgiref",  # simple_server constructors bind and listen on a socket
        # Process/thread control
        "resource",  # Changes process resource limits
        "signal",
        "_signal",
        "threading",
        "_thread",
        "atexit",
        # Database/file creation
        "dbm",  # Database backends can open, create, or replace files
        "sqlite3",
        "_sqlite3",
        # File reading/enumeration
        "tokenize",  # tokenize.open reads a file to detect its encoding
        "fileinput",
        "glob",
        "platform",
        "linecache",
        "traceback",  # StackSummary reads file lines through linecache
        "difflib",
        # Code compilation (writes .pyc files)
        "compileall",
        "py_compile",
        # Memory mapping
        "mmap",
        # I/O multiplexing (enables network operations)
        "select",
        "selectors",
        # Logging (can open files and network sockets via handlers)
        "logging",
        "syslog",
        # Archive manipulation (can create/extract files)
        "tarfile",
        "zipfile",
        "lzma",
        "compression",  # Compression file APIs, including compression.zstd (3.14+)
        # Shelve (opens database files)
        "shelve",
        # Stdlib modules with hidden subprocess/os.system calls
        "uuid",
        "_osx_support",
        "_aix_support",
    ]
)

# Exact targets for modules that also contain commonly serialized, benign objects.
# Dotted names are resolved as attribute paths by protocol 4+ unpicklers.
UNSAFE_GLOBALS: frozenset[tuple[str, str]] = frozenset(
    {
        ("codecs", "open"),
        ("typing", "get_type_hints"),
        ("typing", "evaluate_forward_ref"),  # Python 3.15+
        ("typing", "ForwardRef.evaluate"),  # Python 3.15+
        ("annotationlib", "ForwardRef.evaluate"),  # Python 3.15+
    }
    | {
        ("configparser", f"{parser}.read")
        for parser in ("RawConfigParser", "ConfigParser", "SafeConfigParser")
    }
    | {
        ("pathlib", f"{path_class}.{method}")
        for path_class in ("Path", "PosixPath", "WindowsPath")
        for method in (
            "open",
            "read_bytes",
            "read_text",
            "write_bytes",
            "write_text",
            "touch",
            "mkdir",
            "unlink",
            "rmdir",
            "rename",
            "replace",
            "chmod",
            "lchmod",
            "symlink_to",
            "hardlink_to",
            "copy",  # Python 3.15+
            "copy_into",  # Python 3.15+
            "move",  # Python 3.15+
            "move_into",  # Python 3.15+
        )
    }
)
UNSAFE_GLOBAL_PATHS: frozenset[str] = frozenset(
    f"{module}.{name}" for module, name in UNSAFE_GLOBALS
)

BUILTIN_MODULE_NAMES: frozenset[str] = frozenset(["builtins", "__builtins__", "__builtin__"])

# Builtins that are safe to import - pure functions and type constructors
# that cannot be used for code execution or system access.
# Dangerous builtins NOT in this list (and thus blocked):
# - eval, exec, compile: direct code execution
# - open: file system access
# - __import__, __loader__, __spec__: import machinery
# - getattr, setattr, delattr, hasattr: attribute access (can call any method)
# - globals, locals, vars: namespace access
# - input: user input (could be abused)
# - breakpoint: debugger access
# - memoryview: low-level memory access
SAFE_BUILTINS: frozenset[str] = frozenset(
    [
        # Type constructors (create data, cannot execute code)
        "bool",
        "int",
        "float",
        "complex",
        "str",
        "bytes",
        "bytearray",
        "list",
        "tuple",
        "set",
        "frozenset",
        "dict",
        # Pure functions (no side effects, no code execution)
        "len",
        "abs",
        "sum",
        "min",
        "max",
        "round",
        "pow",
        "divmod",
        "sorted",
        "reversed",
        "enumerate",
        "zip",
        "range",
        "map",
        "filter",
        "slice",
        "iter",
        "next",
        "all",
        "any",
        "hash",
        "id",
        "repr",
        "ascii",
        "bin",
        "hex",
        "oct",
        "ord",
        "chr",
        "isinstance",
        "issubclass",
        "object",
        "callable",
        "format",
    ]
)


# Exact (module, name) private-stdlib imports that legitimate serializers emit.
# The ML allowlist supplies additional exact-name exceptions at analysis time.
PRIVATE_STDLIB_IMPORT_ALLOWLIST: frozenset[tuple[str, str]] = frozenset({("_codecs", "encode")})

# Whole underscore-prefixed stdlib modules that any name may be imported from.
# `__future__` is a dunder module (so is_private_or_dunder_stdlib_module flags it) whose
# attributes are all inert feature-flag objects, so it can legitimately appear in
# a pickle (e.g. what `pickle.dumps(__future__.annotations)` emits).
PRIVATE_STDLIB_MODULE_ALLOWLIST: frozenset[str] = frozenset({"__future__"})


def is_std_module(module_name: str) -> bool:
    return module_name.partition(".")[0] in BUILTIN_STDLIB_MODULE_NAMES


def is_private_or_dunder_stdlib_module(name: str) -> bool:
    """A stdlib module with a leading underscore (`_socket`, `_pickle`,
    `__future__`, …): internal or non-public, so it should never appear in a
    pickle. Benign exceptions are handled in _is_allowed_private_import.
    """
    return name.startswith("_") and name in BUILTIN_STDLIB_MODULE_NAMES


def import_name_components(node: ast.Import | ast.ImportFrom) -> Iterator[str]:
    """Yield every dotted component of an import's module and imported names.

    Pickle resolves dotted names, so every component of the module and of each
    imported name is independently reachable (see GHSA-5j3x-jp52-966f).
    """
    if isinstance(node, ast.ImportFrom) and node.module:
        yield from node.module.split(".")
    for alias in node.names:
        yield from alias.name.split(".")


def _is_unsafe_global(module: str, name: str) -> bool:
    # A package and its submodule can be split differently across the two
    # find_class() arguments (e.g. pkg + submodule.func). Compare the
    # combined path so all such spellings get the same classification.
    return f"{module}.{name}" in UNSAFE_GLOBAL_PATHS


def _is_allowed_private_import(node: ast.Import | ast.ImportFrom) -> bool:
    # Exact-shape match only: dotted modules (`foo._codecs`) and dotted names
    # (`_codecs.encode.<x>`, `__future__._ssl.<x>`) never match.
    if not isinstance(node, ast.ImportFrom) or node.module is None or len(node.names) != 1:
        return False
    if not is_std_module(node.module):
        return False
    name = node.names[0].name
    # A whole-module allowlist entry permits any simple (non-dotted) name.
    if node.module in PRIVATE_STDLIB_MODULE_ALLOWLIST and "." not in name:
        return True
    if (node.module, name) in PRIVATE_STDLIB_IMPORT_ALLOWLIST:
        return True
    if "." in name:
        return False
    from fickling.ml import ML_ALLOWLIST

    return name in ML_ALLOWLIST.get(node.module, {})


def _has_private_stdlib_import(node: ast.Import | ast.ImportFrom) -> bool:
    if _is_allowed_private_import(node):
        return False
    components = tuple(import_name_components(node))
    if any(is_private_or_dunder_stdlib_module(c) for c in components):
        return True
    if isinstance(node, ast.ImportFrom):
        return bool(node.module and is_std_module(node.module)) and any(
            c.startswith("_") for c in components
        )
    return any(
        is_std_module(alias.name) and any(c.startswith("_") for c in alias.name.split("."))
        for alias in node.names
    )


def extract_identifier_from_ast_node(
    node: ast.expr | str, fallback_prefix: str = "_malformed"
) -> str:
    """
    Extract a valid Python identifier from an AST node.

    For malformed pickle files where STACK_GLOBAL receives complex AST nodes
    instead of strings, this function attempts to extract a meaningful identifier
    or generates a safe fallback.

    Args:
        node: An AST expression node or string
        fallback_prefix: Prefix for generated fallback identifiers

    Returns:
        A valid Python identifier string
    """
    # If already a string, validate and return or fix it
    if isinstance(node, str):
        if node.isidentifier() and not keyword.iskeyword(node):
            return node
        # For invalid string identifiers, create a safe fallback
        node_hash = abs(hash(node)) % 100000
        return f"{fallback_prefix}_str_{node_hash}"

    # Handle ast.Name - extract the id attribute
    if isinstance(node, ast.Name):
        return node.id

    # Handle ast.Attribute - return the attribute name
    if isinstance(node, ast.Attribute):
        return node.attr

    # Handle ast.Call - extract identifier from the function being called
    if isinstance(node, ast.Call):
        return extract_identifier_from_ast_node(node.func, fallback_prefix)

    # Handle ast.Constant - extract value if it's a valid identifier string
    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, str):
            if value.isidentifier() and not keyword.iskeyword(value):
                return value
            # For invalid constant strings, create a deterministic fallback
            value_hash = abs(hash(value)) % 100000
            return f"{fallback_prefix}_const_{value_hash}"
        # For non-string constants (int, float, etc.), create a type-based fallback
        type_name = type(value).__name__
        value_hash = abs(hash(value)) % 100000
        return f"{fallback_prefix}_{type_name}_{value_hash}"

    # For any other complex node types, generate a safe placeholder
    node_type = type(node).__name__.lower()
    node_hash = abs(hash(id(node))) % 100000
    return f"{fallback_prefix}_{node_type}_{node_hash}"


class MarkObject:
    pass


class Opcode:
    name: str
    info: OpcodeInfo

    def __init__(
        self,
        argument: Any | None = None,
        position: int | None = None,
        data: bytes | None = None,
        *,
        info: OpcodeInfo | None = None,
    ):
        if self.__class__ is Opcode:
            if info is None:
                raise TypeError("The Opcode class must be constructed with the `info` argument")
        elif info is not None and info != self.info:
            raise ValueError(
                f"Invalid info type for {self.__class__.__name__}; expected {self.info!r} but got "
                f"{info!r}"
            )
        self.arg: Any = argument
        self.pos: int | None = position
        self._data: bytes | None = data

    def has_data(self) -> bool:
        return self._data is not None

    @property
    def data(self) -> bytes:
        if self._data is None:
            return self.encode()
        return self._data

    @data.setter
    def data(self, value: bytes):
        self._data = value

    def encode(self) -> bytes:
        return self.encode_opcode() + self.encode_body()

    def encode_opcode(self) -> bytes:
        return self.info.code.encode("latin-1")

    def encode_body(self) -> bytes:
        if self.info.arg is None or self.info.arg.n == 0:
            return b""
        raise NotImplementedError(
            f"encode_body() is not yet implemented for opcode {self.__class__.__name__}"
        )

    def __new__(cls, *args, **kwargs):
        if cls is Opcode:
            if "info" not in kwargs:
                raise ValueError(f"You must provide an `info` argument to construct {cls.__name__}")
            info = kwargs["info"]
            if info.name in OPCODES_BY_NAME:
                del kwargs["info"]
                return OPCODES_BY_NAME[info.name](*args, **kwargs)
            raise NotImplementedError(f"TODO: Add support for Opcode {info.name}")
        return super().__new__(cls)

    def run(self, interpreter: Interpreter):
        raise NotImplementedError(f"TODO: Add support for Pickle opcode {self.info.name}")

    def __init_subclass__(cls, **kwargs):
        if cls.__name__ not in (
            "NoOp",
            "StackSliceOpcode",
            "ConstantOpcode",
            "DynamicLength",
            "ConstantInt",
        ):
            if not hasattr(cls, "name") or cls.name is None:
                raise TypeError("Opcode subclasses must define a name")
            if cls.name in OPCODES_BY_NAME:
                raise TypeError(f"An Opcode named {cls.name} is already defined")
            if cls.name not in OPCODE_INFO_BY_NAME:
                raise TypeError(f"An Opcode named {cls.name} is not defined in `pickletools`")
            OPCODES_BY_NAME[cls.name] = cls
            cls.info = OPCODE_INFO_BY_NAME[cls.name]
            # find the associated `pickletools` OpcodeInfo:
        return super().__init_subclass__(**kwargs)

    def __repr__(self):
        p = "" if self.pos is None else f", position={self.pos!r}"
        d = f", data={self.data!r}" if self.has_data() else ""
        return f"{self.__class__.__name__}(info={self.info!r}, argument={self.arg!r}{d}{p})"


class Endianness(Enum):
    Little = "<"
    Big = ">"


class DynamicLength(Opcode, ABC):
    length_signed: bool = False
    length_bytes: int = 4
    length_endianness: Endianness = Endianness.Little
    struct_types: ClassVar[dict[int, str]] = {1: "b", 2: "h", 4: "i", 8: "q"}
    min_value: int
    max_value: int

    def __init_subclass__(cls, **kwargs):
        ret = super().__init_subclass__(**kwargs)
        length_bits = cls.length_bytes * 8
        if cls.length_signed:
            cls.min_value = 1 << (length_bits - 1)
            cls.max_value = cls.min_value ^ (2**length_bits - 1)
        else:
            cls.min_value = 0
            cls.max_value = 2**length_bits - 1
        return ret

    @classmethod
    def encode_length(cls, length: int) -> bytes:
        if cls.length_bytes not in cls.struct_types:
            raise TypeError(
                f"{cls.__name__}.struct_types does not include a value for "
                f"{cls.__name__}.length_bytes = {cls.length_bytes}"
            )
        if length < cls.min_value or length > cls.max_value:
            raise ValueError(
                f"Invalid length {length}: {cls.__name__} can only represent lengths in the range "
                f"[{cls.min_value}, {cls.max_value}]"
            )
        st = cls.struct_types[cls.length_bytes]
        if not cls.length_signed:
            st = st.upper()
        return struct.pack(f"{cls.length_endianness.value}{st}", length)

    def encode(self) -> bytes:
        body = self.encode_body()
        return self.encode_opcode() + self.encode_length(len(body)) + body

    @classmethod
    def validate(cls, obj):
        length = len(cls(obj).encode_body())
        if length < cls.min_value or length > cls.max_value:
            raise ValueError(
                f"Invalid object {obj!r}: {cls.__name__} can only represent objects with lengths "
                f"in the range [{cls.min_value}, {cls.max_value}]"
            )
        return obj


class NoOp(Opcode):
    def run(self, interpreter: Interpreter):
        pass


def raw_unicode_escape(byte_string: bytes) -> str:
    s = []
    for b in byte_string:
        if 32 <= b <= 128:
            # this is printable ASCII
            s.append(chr(b))
        elif b == ord("\n"):
            s.append("\\n")
        elif b == ord("\r"):
            s.append("\\r")
        elif b == ord("\\"):
            s.append("\\\\")
        else:
            s.append(f"\\u{b:04x}")
    s.append("\n")
    return "".join(s)


class ConstantOpcode(Opcode):
    ConstantOpcodePriorities: ClassVar[dict[type[ConstantOpcode], int]] = {}
    priority: int

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(make_constant(self.arg))

    def __init_subclass__(cls, **kwargs):
        ret = super().__init_subclass__(**kwargs)
        if cls.__name__ != "ConstantInt":
            if cls.validate.__code__ == ConstantOpcode.validate.__code__:
                raise TypeError(f"{cls.__name__} must implement the validate method")
            if (
                not hasattr(cls, "priority")
                or not isinstance(cls.priority, int)
                or cls.priority is None
            ):
                raise TypeError(
                    f"{cls.__name__} must define an integer priority used for auto-instantiation "
                    "from ConstantOpcode.new(...)"
                )
            ConstantOpcode.ConstantOpcodePriorities[cls] = cls.priority
        return ret

    @classmethod
    def validate(cls, obj):
        """
        Validates whether obj can be used to instantiate a new instance of this class using new(...)

        Returning the value of the object to be saved to the constant
        Or throwing a ValueError if obj cannot be used to instantiate this type of constant
        """
        raise NotImplementedError()

    @classmethod
    def new(cls, obj) -> Self:
        for subclass, _ in sorted(
            ConstantOpcode.ConstantOpcodePriorities.items(), key=lambda kv: kv[1]
        ):
            if not issubclass(subclass, cls):
                continue
            try:
                return subclass(subclass.validate(obj))
            except ValueError:
                pass
        raise ValueError(
            "There is no subclass of ConstantOpcode that handles objects of type "
            f"{type(obj)!r} for {obj!r}"
        )


class ConstantInt(ConstantOpcode, ABC):
    signed: bool = False
    num_bytes: int = 4
    endianness: Endianness = Endianness.Little
    struct_types: ClassVar[dict[int, str]] = {1: "b", 2: "h", 4: "i", 8: "q"}
    min_value: int
    max_value: int

    def __init_subclass__(cls, **kwargs):
        ret = super().__init_subclass__(**kwargs)
        length_bits = cls.num_bytes * 8
        if cls.signed:
            cls.min_value = 1 << (length_bits - 1)
            cls.max_value = cls.min_value ^ (2**length_bits - 1)
        else:
            cls.min_value = 0
            cls.max_value = 2**length_bits - 1
        return ret

    def encode_body(self) -> bytes:
        st = self.struct_types[self.num_bytes]
        if not self.signed:
            st = st.upper()
        return struct.pack(f"{self.endianness.value}{st}", self.arg)

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, int):
            raise ValueError(f"{cls.__name__} can only be instantiated from integers, not {obj!r}")
        if cls.num_bytes not in cls.struct_types:
            raise TypeError(
                f"{cls.__name__}.struct_types does not include a value for "
                f"{cls.__name__}.length_bytes = {cls.num_bytes}"
            )
        if obj < cls.min_value or obj > cls.max_value:
            raise ValueError(
                f"Invalid value {obj!r}: {cls.__name__} can only represent lengths in the range "
                f"[{cls.min_value}, {cls.max_value}]"
            )
        return obj


class StackSliceOpcode(Opcode):
    def run(self, interpreter: Interpreter, stack_slice: list[ast.expr]):
        raise NotImplementedError(f"{self.__class__.__name__} must implement run()")

    def __init_subclass__(cls, **kwargs):
        ret = super().__init_subclass__(**kwargs)
        orig_run = cls.run

        def run_wrapper(self, interpreter: Interpreter):
            args = []
            while True:
                if not interpreter.stack:
                    raise InterpretationError(
                        "Exhausted the stack while searching for a MarkObject!"
                    )
                obj = interpreter.stack.pop()
                if isinstance(obj, MarkObject):
                    break
                args.append(obj)
            args = list(reversed(args))
            return orig_run(self, interpreter, args)

        cls.run = run_wrapper

        return ret


class ASTProperties(ast.NodeVisitor):
    def __init__(self, literal_nodes: Iterable[ast.AST] = ()):
        self.imports: list[ast.Import | ast.ImportFrom] = []
        self.dotted_globals: list[ast.ImportFrom] = []
        self.calls: list[ast.Call] = []
        self.non_setstate_calls: list[ast.Call] = []
        self.likely_safe_imports: set[str] = set()
        # Skip generated imports and calls for literal construction and integer-only mutations.
        self._visited = {id(node) for node in literal_nodes}

    def visit(self, node: ast.AST) -> Any:
        """Override visit to detect and skip cycles in the AST.

        Pickle files can create cyclic AST structures via MEMOIZE + GET opcodes.
        Without cycle detection, visiting such structures causes infinite recursion.
        """
        node_id = id(node)
        if node_id in self._visited:
            return None  # Skip already-visited nodes
        self._visited.add(node_id)
        return super().visit(node)

    def _process_import(self, node: ast.Import | ast.ImportFrom):
        self.imports.append(node)
        if not isinstance(node, ast.ImportFrom) or node.module is None:
            return
        # A dot in the global's name can traverse a re-exported object, even in the stdlib.
        if any("." in n.name for n in node.names):
            self.dotted_globals.append(node)
            return
        if (
            is_std_module(node.module)
            and not _has_private_stdlib_import(node)
            and not any(c in UNSAFE_IMPORTS for c in node.module.split("."))
        ):
            self.likely_safe_imports |= {
                n.name
                for n in node.names
                if not _is_unsafe_global(node.module, n.name) and n.name not in UNSAFE_IMPORTS
            }

    def visit_Import(self, node: ast.Import):
        self._process_import(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        self._process_import(node)

    def visit_Call(self, node: ast.Call):
        self.calls.append(node)
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "__setstate__":
            self.non_setstate_calls.append(node)


class PickleDecodeError(ValueError):
    pass


class EmptyPickleError(PickleDecodeError):
    pass


class InterpretationError(PickleDecodeError):
    """Raised when pickle interpretation fails due to malformed opcode sequences."""


@dataclass(frozen=True)
class OpcodeCrossesFrame:
    """An opcode whose bytes run past the end of the frame containing it."""

    opcode_name: str
    offset: int
    span: int
    frame_end: int

    def __str__(self) -> str:
        return (
            f"opcode {self.opcode_name} at offset {self.offset} spans {self.span} bytes "
            f"and runs past the end of its frame at offset {self.frame_end}"
        )


@dataclass(frozen=True)
class FrameReopened:
    """A FRAME opcode that begins before the preceding frame ended."""

    offset: int
    frame_end: int

    def __str__(self) -> str:
        return (
            f"a new frame begins at offset {self.offset} before the one ending at {self.frame_end}"
        )


# The two shapes CPython 3.14.7 and 3.13.15 reject. They carry the offsets rather than a
# rendered sentence so callers can report them however they like; `str()` gives the sentence.
FrameViolation = OpcodeCrossesFrame | FrameReopened


class Pickled(OpcodeSequence):
    def __init__(self, opcodes: Iterable[Opcode], has_invalid_opcode: bool = False):
        self._opcodes: list[Opcode] = list(opcodes)
        self._ast: ast.Module | None = None
        self._properties: ASTProperties | None = None
        self._global_origins: dict[expr, tuple[str, str]] = {}
        self._literal_nodes: set[ast.AST] = set()
        # Whether the pickled sequence was interrupted because of
        # an invalid opcode
        self._has_invalid_opcode: bool = has_invalid_opcode
        # Whether the pickle contains cyclic references
        self._has_cycles: bool = False
        self._has_flat_reuse: bool = False
        self._has_interpretation_error: bool = False
        self._has_resource_exhaustion: bool = False

    def __len__(self) -> int:
        return len(self._opcodes)

    def __iter__(self) -> Iterator[Opcode]:
        return iter(self._opcodes)

    def __getitem__(self, index: int) -> Opcode:
        return self._opcodes[index]

    def insert(self, index: int, opcode: Opcode):
        self._opcodes.insert(index, opcode)
        self._ast = None
        self._properties = None

    def _is_constant_type(self, obj: Any) -> bool:
        return isinstance(obj, int | float | str | bytes | bytearray)

    def _encode_python_obj(self, obj: Any) -> List[Opcode]:
        """Create an opcode sequence that builds an arbitrary python object on the top of the
        pickle VM stack"""
        if self._is_constant_type(obj):
            return [ConstantOpcode.new(obj)]
        if isinstance(obj, list):
            res = [Mark()]
            for item in obj:
                if self._is_constant_type(item):
                    res.append(ConstantOpcode.new(item))
                else:
                    res += self._encode_python_obj(item)
            res.append(List())
            return res
        if isinstance(obj, dict):
            if len(obj) == 0:
                res = [EmptyDict()]
            else:
                res = [Mark()]
                for key, val in obj.items():
                    res.append(ConstantOpcode.new(key))  # Assume key is constant
                    if self._is_constant_type(val):
                        res.append(ConstantOpcode.new(val))
                    else:
                        res += self._encode_python_obj(val)
                res.append(Dict())
            return res
        raise ValueError(f"Type {type(obj)} not supported")

    def insert_python_obj(self, index: int, obj: Any) -> int:
        """Insert an opcode sequence that constructs a python object on the stack.
        Returns the number of opcodes inserted"""
        self.validate_frames()
        opcodes = self._encode_python_obj(obj)
        for i, opcode in enumerate(opcodes):
            self.insert(index + i, opcode)
        return len(opcodes)

    def insert_python(
        self,
        *args,
        module: str = "builtins",
        attr: str = "eval",
        run_first: bool = True,
        use_output_as_unpickle_result: bool = False,
    ) -> int:
        if not isinstance(self[-1], Stop):
            raise ValueError("Expected the last opcode to be STOP")
        self.validate_frames()
        # we need to add the call to GLOBAL before the preexisting code, because the following code
        # can sometimes mess up module lookup (somehow? I, Evan, don't fully understand why yet).
        # So we set up the "import" of `__builtin__.eval` first, then set up the stack for a call
        # to it, and then either immediately call the `eval` with a `Reduce` opcode (the default)
        # or optionally insert the `Reduce` at the end (and hope that the existing code cleans up
        # its stack so it remains how we left it!
        # TODO: Add code to emulate the code afterward and confirm that the stack is sane!
        i = 0
        while isinstance(self[i], Proto | Frame):
            i += 1
        self.insert(i, Global.create(module, attr))
        i += 1
        self.insert(i, Mark())
        i += 1
        for arg in args:
            i += self.insert_python_obj(i, arg)
            # self.insert(i, ConstantOpcode.new(arg))
            # i += 1
        self.insert(i, Tuple())
        i += 1
        if run_first:
            self.insert(i, Reduce())
            if use_output_as_unpickle_result:
                self.insert(-1, Pop())  # Just discard the original unpickle
            else:
                # At the end, the stack will contain [reduce_res, original_obj].
                # We need to remove everything below original_obj:
                # NOTE(boyan): using an arbitrary MEMO key here seems to work. If not,
                # then switch to using the interpreter() to determine the correct MEMO key to use here
                self.insert(-1, Put(321987))  # Put obj in memo
                self.insert(-1, Pop())  # Pop obj and reduce_res under
                self.insert(-1, Pop())
                self.insert(-1, Get.create(321987))  # Get back obj
            return i + 1
        # Inject call
        if use_output_as_unpickle_result:
            # the top of the stack should be the original unpickled value, but we can throw
            # that away because we are replacing it with the result of calling eval:
            self.insert(-1, Pop())
            # now the top of the stack should be our original Global, Mark, Unicode,
            # Tuple setup, ready for Reduce:
            self.insert(-1, Reduce())
        else:
            # we need to preserve the "real" output of the preexisting unpickling, which should
            # be at the top of the stack, directly above our Tuple, Unicode, Mark, and Global
            # stack items we added above.
            # So, we have to save the original result to the memo. First, interpret the existing
            # code to see which memo location it would be saved to:
            interpreter = Interpreter(self)
            interpreter.run()
            memo_id = len(interpreter.memory)
            self.insert(-1, Memoize())
            self.insert(-1, Pop())
            self.insert(-1, Reduce())
            self.insert(-1, Pop())
            self.insert(-1, Get.create(memo_id))
        return -1

    insert_python_eval = insert_python

    def append_python(
        self,
        *args,
        module: str = "builtins",
        attr: str = "eval",
        pop_result: bool = False,
    ) -> None:
        """Append python code to run at the end of the pickle.

        :param pop_result: whether to pop the result of the run off the stack. Appends
        a POP instruction if True"""
        if not isinstance(self[-1], Stop):
            raise ValueError("Expected the last opcode to be STOP")
        self.validate_frames()
        # NOTE(boyan): this seems to work even without insert GLOBAL at the beginning
        # of the pickle, but see comment in 'insert_python'
        self.insert(-1, Global.create(module, attr))
        self.insert(-1, Mark())
        for arg in args:
            self.insert(-1, ConstantOpcode.new(arg))
        self.insert(-1, Tuple())
        self.insert(-1, Reduce())
        if pop_result:
            self.insert(-1, Pop())

    def insert_magic_int(self, magic: int, index: int = -1):
        """Insert and pop a specific integer value. This is used for persistent
        injections to locate the injection payload in the pickled file. The value
        is artificially added by using a dummy INT + POP combination that doesn't
        affect the stack when executed

        :param magic: magic integer value to add
        :param index: index in opcodes list where to insert the magic"""
        self.validate_frames()
        self.insert(index, Int(magic))
        self.insert(-1 if index == -1 else index + 1, Pop())

    def insert_function_call_on_unpickled_object(
        self,
        function_definition: str,
        constant_args: List[Any] | None = None,
        compile_code: bool = False,
    ):
        """Insert and call a function that takes the unpickled object as parameter.

        :param function_definition: a string containing the full python definiton of the function
        to call, including the `def` keyword. The function prototype must be `myfunc(obj)` where
        `obj` is the object being unpickled. The function return value is used as the unpickling
        output.

        :param compile_code: whether the function definition should be precompiled into
        Python bytecode, for increased obfuscation. Note that the function name will still be
        exposed as plaintext sourcecode as this is required to make the function callable through
        a call to (pseudocode) "eval(function_name)".
        """

        if not isinstance(self[-1], Stop):
            raise ValueError("Expected the last opcode to be STOP")
        self.validate_frames()

        # Get function name
        fn_match = list(re.match(r"def\s+(.*?)\s*\(", function_definition).groups())
        if not fn_match:
            raise ValueError("Failed to extract function name from function definition")
        function_name = fn_match[0]

        # Insert exec of the function definition in advance
        if compile_code:
            # Compile the function definition
            code_obj = compile(function_definition, "<string>", "exec")
            bytecode = marshal.dumps(code_obj)  # marshal is required to get literal bytes

            # Instructions:
            ## Current stack status: [model]
            ## Add the compiled bytes to the stack, then unmarshal them back into a code object
            self.append_python(bytecode, module="marshal", attr="loads", pop_result=False)
            ## [model, def func]
            ## Slide exec instructions under the function definition on the stack
            self.insert(-1, Put(1))  # Move function def off the stack and into memory
            self.insert(-1, Pop())
            ## [model]
            if not isinstance(self[-1], Stop):  # sanity check akin to the one in append_python
                raise ValueError("Expected the last opcode to be STOP")
            ### NOTE(boyan): this seems to work even without insert GLOBAL at the beginning
            ### of the pickle, but see comment in 'insert_python'
            self.insert(-1, Global.create("builtins", "exec"))
            ## [model, exec]
            self.insert(-1, Mark())
            ## [model, exec, mark]
            self.insert(-1, Get.create(1))  # Place the function def back
            ## [model, exec, mark, def func]
            self.insert(-1, Tuple())
            ## [model, exec, (def func)]
            self.insert(-1, Reduce())
            ## [model, exec return value]
            self.insert(-1, Pop())  # Remove extraneous return value from the stack
            ## [model]
        else:
            ## Current stack status: [model]
            self.append_python(function_definition, attr="exec", pop_result=True)
            ## [model]

        # Eval the function name get the callable object
        # If we inject myfunc() this will return eval(myfunc) which is the myfunc callable object
        self.append_python(function_name, attr="eval")
        # [model, func]

        # At the end of all of the above operations, the stack contains [model, func].
        # We swap them on the stack:
        self.insert(-1, Put(1))  # Put func in memo
        self.insert(-1, Pop())
        # [model]
        self.insert(-1, Put(2))  # Put model in memo
        self.insert(-1, Pop())
        # []
        self.insert(-1, Get.create(1))
        # [func]
        self.insert(-1, Mark())
        # [func, mark]
        self.insert(-1, Get.create(2))
        # [func, mark, model]

        # Add constant arguments
        if constant_args:
            for arg in constant_args:
                self.insert(-1, ConstantOpcode.new(arg))
        # [func, mark, model, arg1, ..., argn]

        # We need to add TUPLE which
        # packs the function arguments from the stack and then call REDUCE, which calls the injected
        # function.
        # Note: precondition says the function must return the final object so no need to save the
        # object before calling reduce.
        self.insert(-1, Tuple())
        # [func, (model, arg1, ..., argn)]
        self.insert(-1, Reduce())
        # [func return value]

    def insert_python_exec(
        self,
        *args,
        run_first: bool = True,
        use_output_as_unpickle_result: bool = False,
    ):
        return self.insert_python(
            *args,
            module="builtins",
            attr="exec",
            run_first=run_first,
            use_output_as_unpickle_result=use_output_as_unpickle_result,
        )

    def __setitem__(self, index: int | slice, item: Opcode | Iterable[Opcode]):
        self._opcodes[index] = item
        self._ast = None
        self._properties = None

    def __delitem__(self, index: int):
        del self._opcodes[index]
        self._ast = None
        self._properties = None

    def _reframed_opcodes(self) -> Iterator[bytes]:
        """Yield the serialization of each opcode, recomputing FRAME lengths as needed.

        FRAME declares how many bytes follow it. Editing the opcode sequence invalidates that
        count, and the result no longer loads. CPython 3.14.7 and 3.13.15 enforce this in the C
        unpickler, and the pure-Python unpickler always has.

        For an unedited pickle every recomputed length matches the one already there, so this is
        also the identity transform on anything that came out of `Pickled.load()`.

        Frame membership uses each frame's original extent, not everything up to the next FRAME.
        Frames are not necessarily contiguous: CPython writes large objects outside any frame, so a
        pickle can be framed, then unframed, then framed again.

        Two kinds of opcode land in a frame:
        - a parsed opcode, if its position precedes the frame's original end
        - an inserted opcode, which has no position, if the frame encloses it
        """
        opcodes = self._opcodes
        i = 0
        while i < len(opcodes):
            opcode = opcodes[i]
            if not isinstance(opcode, Frame) or opcode.pos is None or opcode.arg is None:
                yield opcode.data
                i += 1
                continue
            frame_end = opcode.pos + len(opcode.data) + opcode.arg
            body: list[bytes] = []
            j = i + 1
            while j < len(opcodes):
                member = opcodes[j]
                if member.pos is not None and member.pos >= frame_end:
                    break
                body.append(member.data)
                j += 1
            yield Frame.create(sum(len(b) for b in body)).data
            yield from body
            i = j

    def _output_chunks(self, reframe: bool) -> Iterator[bytes]:
        if not reframe:
            return (opcode.data for opcode in self)
        return self._reframed_opcodes()

    def dumps(self, reframe: bool = True) -> bytes:
        """Serialize the opcode sequence back to bytes.

        :arg reframe: recompute the byte lengths declared by FRAME opcodes. Any edit to the
            opcode sequence invalidates those lengths, and a pickle carrying a stale one no
            longer loads. Recomputing is the identity transform on an unedited pickle, so it is
            on by default. Pass False to emit each opcode's bytes verbatim, which preserves the
            input exactly even when its frames are inconsistent.
        """
        b = bytearray()
        for chunk in self._output_chunks(reframe):
            b.extend(chunk)
        return bytes(b)

    def dump(self, file: BinaryIO, reframe: bool = True):
        """Serialize the opcode sequence to `file`. See `dumps()` for `reframe`."""
        file.writelines(self._output_chunks(reframe))

    def dumps_partial(self, from_idx: int, to_idx: int) -> bytes:
        """Dump bytecode only between two opcodes

        :param from_idx: index of opcode from which we dump (included)
        :param to_idx: index of opcode until which we dump (included). If -1, dump to end of file
        """
        # Sanity check
        assert from_idx >= 0 and (to_idx >= from_idx or to_idx == -1)

        b = bytearray()
        for opcode in self._opcodes[from_idx:to_idx]:
            b.extend(opcode.data)
        return bytes(b)

    @property
    def opcodes(self) -> Iterator[Opcode]:
        return iter(self)

    @property
    def has_invalid_opcode(self) -> bool:
        return self._has_invalid_opcode

    @property
    def has_interpretation_error(self) -> bool:
        _ = self.ast  # Ensure interpretation ran
        return self._has_interpretation_error

    @property
    def has_resource_exhaustion(self) -> bool:
        _ = self.ast  # Ensure interpretation ran
        return self._has_resource_exhaustion

    def _find_frame_violation(self) -> FrameViolation | None:
        """Return the first FRAME boundary violation in the parsed byte stream, or None.

        Two shapes count as violations, the same two CPython 3.14.7 and 3.13.15 now reject:
        - an opcode whose bytes run past the end of its frame (`OpcodeCrossesFrame`)
        - a FRAME opening before the previous one closed (`FrameReopened`)

        Before those versions the C unpickler read straight past a frame end and executed whatever
        followed. A linear reader such as this parser or `pickletools` instead counts those bytes
        as part of the oversized argument, so an undersized frame hides the opcodes a pickle really
        runs. See python/cpython#154848.

        One case here is deliberately stricter than CPython, which checks per read rather than per
        opcode and so allows a frame to end exactly between an opcode's header and its payload.
        That case is benign, since the payload read falls through to the file and returns the same
        bytes a linear reader takes. It is still reported, for two reasons:
        - matching it means modelling per-opcode read granularity, which differs between CPython's
          two unpickler implementations
        - no pickler emits it, because `_Framer.write_large_bytes()` commits the frame before
          writing an opcode header, so emitted frames always end on an opcode boundary

        Inserted opcodes have no position and are skipped. They are not part of the byte stream
        under validation, and `_reframed_opcodes()` recomputes their lengths on output.
        """
        frame_end: int | None = None
        for opcode in self._opcodes:
            if opcode.pos is None:
                continue
            start = opcode.pos
            end = start + (len(opcode.data) if opcode.has_data() else len(opcode.info.code))
            if frame_end is not None:
                if start >= frame_end:
                    frame_end = None  # The frame ended cleanly before this opcode.
                elif end > frame_end:
                    return OpcodeCrossesFrame(
                        opcode_name=opcode.info.name,
                        offset=start,
                        span=end - start,
                        frame_end=frame_end,
                    )
            if isinstance(opcode, Frame) and opcode.arg is not None:
                if frame_end is not None:
                    return FrameReopened(offset=start, frame_end=frame_end)
                frame_end = end + opcode.arg
        return None

    def validate_frames(self) -> None:
        """Raise InterpretationError if any opcode crosses a FRAME boundary.

        Interpretation and the injection APIs both call this. Rewriting a pickle whose frames are
        inconsistent would recompute the offending FRAME length and hand back a well-formed file,
        laundering away the very divergence that makes it worth flagging.
        """
        violation = self._find_frame_violation()
        if violation is not None:
            raise InterpretationError(str(violation))

    @staticmethod
    def make_stream(data: Buffer | BinaryIO) -> BinaryIO:
        if isinstance(data, bytes | bytearray | Buffer):
            data = BytesIO(data)
        elif (not hasattr(data, "seekable") or not data.seekable()) and hasattr(data, "read"):
            data = BytesIO(data.read())
        return data

    @staticmethod
    def load(pickled: Buffer | BinaryIO, fail_on_decode_error: bool = True) -> Pickled:
        """
        :arg fail_on_decode_error: If a decoding error such as unknown opcode happens
            and this parameter is set to False, then the error is ignored and the
            returns the list of opcodes decoded until the error. If set to True,
            then raises a decode error exception
        """

        pickled = Pickled.make_stream(pickled)
        first_pos = pickled.tell()
        opcodes: List[Opcode] = []
        has_invalid_opcode = False

        try:
            for info, arg, pos in genops(pickled):
                pos_before = pickled.tell()
                try:
                    if (
                        pos is not None
                        and opcodes
                        and opcodes[-1].pos is not None
                        and not opcodes[-1].has_data()
                        and opcodes[-1].pos < pos
                    ):
                        pickled.seek(opcodes[-1].pos)
                        opcodes[-1].data = pickled.read(pos - opcodes[-1].pos)
                    if pos is not None:
                        pickled.seek(pos)
                    if info.arg is None or info.arg.n == 0:
                        data = info.code.encode("utf-8") if pos is None else None
                    elif info.arg.n > 0 and pos is not None:
                        data = pickled.read(len(info.code) + info.arg.n)
                        if len(data) != len(info.code) + info.arg.n:
                            raise PickleDecodeError(
                                f"Error decoding opcode {info.name} at offset {pos}: "
                                f"Expected {len(info.code) + info.arg.n} bytes of data but only "
                                f"read {len(data)}"
                            )
                    else:
                        data = None
                    opcodes.append(Opcode(info=info, argument=arg, data=data, position=pos))
                finally:
                    # Need to reset the position within the file so as not to confuse genops
                    pickled.seek(pos_before)
        except ValueError as e:
            if opcodes:
                if fail_on_decode_error:
                    raise PickleDecodeError(e) from e
                has_invalid_opcode = True
            else:
                raise EmptyPickleError() from e
        if opcodes:
            if opcodes[-1].pos is not None:
                if opcodes[-1].has_data():
                    last_pos = opcodes[-1].pos + len(opcodes[-1].data)
                else:
                    last_pos = opcodes[-1].pos + len(opcodes[-1].info.code)
                pickled.seek(last_pos)
        else:
            pickled.seek(first_pos)
        return Pickled(opcodes, has_invalid_opcode=has_invalid_opcode)

    @property
    def properties(self) -> ASTProperties:
        if self._properties is None:
            module = self.ast
            self._properties = ASTProperties(self._literal_nodes)
            self._properties.visit(module)
        return self._properties

    def global_origin(self, node: expr) -> tuple[str, str] | None:
        """Return the pickle global that produced this AST node, if known."""
        _ = self.ast
        return self._global_origins.get(node)

    @property
    def has_import(self) -> bool:
        """Checks whether unpickling would cause an import to be run"""
        return bool(self.properties.imports)

    @property
    def has_call(self) -> bool:
        """Checks whether unpickling would cause a function call"""
        return bool(self.properties.calls)

    @property
    def has_non_setstate_call(self) -> bool:
        """Checks whether unpickling would cause a call to a function other than
        object.__setstate__"""
        return bool(self.properties.non_setstate_calls)

    def check_safety(self):
        raise WrongMethodError(
            """This method has been removed. Use fickling.analysis.check_safety()
on the Pickled object instead"""
        )

    def is_likely_safe(self):
        raise WrongMethodError(
            "This method has been removed. Use fickling.is_likely_safe() on the pickle file instead"
        )

    def unsafe_imports(self) -> Iterator[ast.Import | ast.ImportFrom]:
        for node in self.properties.imports:
            unsafe_module = any(c in UNSAFE_IMPORTS for c in import_name_components(node))
            unsafe_global = (
                isinstance(node, ast.ImportFrom)
                and node.module is not None
                and any(_is_unsafe_global(node.module, n.name) for n in node.names)
            )
            imports_eval = "eval" in (n.name for n in node.names)
            if unsafe_module or unsafe_global or imports_eval:
                yield node

    def non_standard_imports(self) -> Iterator[ast.Import | ast.ImportFrom]:
        for node in self.properties.imports:
            if isinstance(node, ast.ImportFrom):
                # from module import x - check if module is standard
                # module can be None for relative imports (from . import x)
                if node.module is None or not is_std_module(node.module):
                    yield node
            else:
                # import x, y, z - check if any name is non-standard
                if any(not is_std_module(alias.name) for alias in node.names):
                    yield node

    def private_stdlib_imports(self) -> Iterator[ast.Import | ast.ImportFrom]:
        for node in self.properties.imports:
            if _has_private_stdlib_import(node):
                yield node

    @property
    def ast(self) -> ast.Module:
        if self._ast is None:
            self._has_flat_reuse = False
            try:
                interpreter = Interpreter(self)
                self._global_origins = interpreter.global_origins
                self._literal_nodes = interpreter.literal_nodes
                self._ast = interpreter.to_ast()
                self._has_cycles = interpreter._has_cycle
                self._has_flat_reuse = interpreter._has_flat_reuse
            except InterpretationError as e:
                self._has_interpretation_error = True
                sys.stderr.write(
                    f"Warning: malformed pickle file. {e!s}; "
                    f"returning empty AST to continue analysis\n"
                )
                self._ast = ast.Module(body=[], type_ignores=[])
            except ResourceExhaustionError:
                self._has_resource_exhaustion = True
                sys.stderr.write(
                    "Warning: resource limits exceeded during interpretation; "
                    "returning empty AST to continue analysis\n"
                )
                self._ast = ast.Module(body=[], type_ignores=[])
        return self._ast

    @property
    def has_cycles(self) -> bool:
        """Check if the pickle contains cyclic references."""
        _ = self.ast  # Ensure interpretation ran
        return self._has_cycles

    @property
    def has_flat_reuse(self) -> bool:
        """Check if memo reuse provably repeats only constants, so that it cannot expand."""
        try:
            _ = self.ast  # Ensure interpretation ran
        except Exception:  # noqa: BLE001
            return False
        return self._has_flat_reuse

    @property
    def nb_opcodes(self) -> int:
        return len(self._opcodes)


class Stack(GenericSequence, Generic[T]):
    def __init__(self, initial_value: Iterable[T] = ()):
        self._stack: List[T] = list(initial_value)
        self.opcode: Opcode | None = None

    @overload
    @abstractmethod
    def __getitem__(self, i: int) -> T: ...

    @overload
    @abstractmethod
    def __getitem__(self, s: slice) -> GenericSequence: ...

    def __getitem__(self, i: int) -> T:
        return self._stack[i]

    def __len__(self) -> int:
        return len(self._stack)

    def pop(self):
        if not self._stack:
            if self.opcode is None:
                raise IndexError("Stack is empty")
            raise IndexError(f"Opcode {self.opcode!s} attempted to pop from an empty stack")
        return self._stack.pop()

    def push(self, obj: T):
        self._stack.append(obj)

    append = push

    def __str__(self):
        return str(self._stack)

    def __repr__(self):
        return f"{self.__class__.__name__}(initial_value={self._stack!r})"


class ModuleBody:
    def __init__(self, interpreter: Interpreter):
        self._list: List[ast.stmt] = []
        self.interpreter: Interpreter = interpreter

    def append(self, stmt: ast.stmt):
        lineno = len(self._list) + 1
        if hasattr(stmt, "lineno") and stmt.lineno is not None and stmt.lineno != lineno:
            raise ValueError(
                f"Statement {stmt} was expected to have line number {lineno} but instead has "
                f"{stmt.lineno}"
            )
        stmt.lineno = lineno
        self._list.append(stmt)

    def extend(self, stmts: Iterable[ast.stmt]):
        for stmt in stmts:
            self.append(stmt)

    def __iter__(self) -> Iterator[ast.stmt]:
        return iter(self._list)

    def __len__(self):
        return len(self._list)

    def __getitem__(self, index: int | slice) -> ast.stmt:
        return self._list[index]


class Interpreter:
    def __init__(
        self,
        pickled: Pickled,
        first_variable_id: int = 0,
        result_variable: str = "result",
        limits: InterpreterLimits | None = None,
    ):
        self.pickled: Pickled = pickled
        self.memory: dict[int, ast.expr] = {}
        self.global_origins: dict[expr, tuple[str, str]] = {}
        self.literal_nodes: set[ast.AST] = set()
        self.bytearray_refs: set[ast.Name] = set()
        self.literal_frozensets: set[ast.Name] = set()
        self.literal_key_dicts: set[ast.Name] = set()
        self.dict_keys_checked_through = 0
        self.stack: Stack[ast.expr | MarkObject] = Stack()
        self.module_body: ModuleBody = ModuleBody(self)
        self.result_variable: str = result_variable
        self._module: ast.Module | None = None
        self._var_counter: int = first_variable_id
        self._opcodes: Iterator[Opcode] = iter(pickled)
        self._has_cycle: bool = False

        # Resource limits and tracking for DoS protection
        self.limits: InterpreterLimits = limits or DEFAULT_INTERPRETER_LIMITS
        self._opcode_count: int = 0
        self._get_count: int = 0
        self._put_count: int = 0
        # The first GET/PUT ratio over the limit, which is only an error if reuse is not flat
        self._exceeded_ratio: int | None = None
        self._has_flat_reuse: bool = False
        # Whether the result omits something that the pickle built or referenced
        self._has_untracked_value: bool = False
        # Empty dicts that SETITEM(S) replaced with a new node; the memo still has the old one
        self._replaced_dicts: set[ast.Dict] = set()

    @property
    def next_variable_id(self) -> int:
        return self._var_counter

    def to_ast(self) -> ast.Module:
        if self._module is None:
            self.run()
        return self._module

    def unused_assignments(self) -> dict[str, ast.Assign]:
        if self._module is None:
            self.run()
        used: set[str] = set()
        assignments: dict[str, ast.Assign] = {}

        def record_uses(node: ast.AST) -> None:
            for child in ast.walk(node):
                if isinstance(child, ast.Name):
                    used.add(child.id)

        for statement in self.module_body:
            if isinstance(statement, ast.Assign):
                for target in statement.targets:
                    if not isinstance(target, ast.Name):
                        # A compound target is a *use* of every name it mentions, not a
                        # definition: in the `d[k] = v` that `SETITEM` emits, the target reads
                        # both `d` and `k`. (`v` is the value, scanned below.)
                        record_uses(target)
                        continue
                    if target.id == self.result_variable:
                        # This is the return value of the program, which the program itself
                        # never uses, so do not record it as defined.
                        continue
                    if target.id in assignments:
                        # This should never happen, since Fickling constructs the AST.
                        sys.stderr.write(
                            f"Warning: Duplicate declaration of variable {target.id}\n"
                        )
                    assignments[target.id] = statement
                statement = statement.value
            if statement is not None:
                record_uses(statement)
        return {name: asmt for name, asmt in assignments.items() if name not in used}

    def unused_variables(self) -> frozenset[str]:
        return self.unused_assignments().keys()  # type: ignore

    def stop(self):
        self._opcodes = iter(())

    def run(self):
        self.pickled.validate_frames()
        try:
            while True:
                self.step()
        except StopIteration:
            pass

    def step(self) -> Opcode:
        try:
            opcode = next(self._opcodes)
            finished = False
        except StopIteration:
            # we finished running the program
            finished = True
        if finished:
            if self._exceeded_ratio is not None or self._get_count > self._put_count:
                self._has_flat_reuse = self._is_reuse_flat()
            if self._exceeded_ratio is not None and not self._has_flat_reuse:
                raise ExpansionAttackError(self.limits.max_get_ratio, self._exceeded_ratio)
            for i, stmt in enumerate(self.module_body):
                stmt.lineno = stmt.end_lineno = i + 1
                stmt.col_offset = 0
            self._module = ast.Module(list(self.module_body), type_ignores=[])
            raise StopIteration()
        self._opcode_count += 1
        self.stack.opcode = opcode
        try:
            opcode.run(self)
            self._check_limits()
        except Exception as e:
            if self._exceeded_ratio is None:
                raise
            # A later failure must not hide that the ratio was already exceeded
            raise ExpansionAttackError(self.limits.max_get_ratio, self._exceeded_ratio) from e
        return opcode

    def _check_limits(self) -> None:
        """Check resource limits and raise if exceeded."""
        if self._opcode_count > self.limits.max_opcodes:
            raise ResourceExhaustionError("opcodes", self.limits.max_opcodes, self._opcode_count)
        if len(self.stack) > self.limits.max_stack_depth:
            raise ResourceExhaustionError(
                "stack_depth", self.limits.max_stack_depth, len(self.stack)
            )
        if len(self.memory) > self.limits.max_memo_size:
            raise ResourceExhaustionError("memo_size", self.limits.max_memo_size, len(self.memory))
        # Check for suspicious GET/PUT ratio (expansion attack indicator)
        # This is only recorded here; step() raises at the end unless the reuse was flat
        if self._put_count > 0 and self._exceeded_ratio is None:
            ratio = self._get_count / self._put_count
            if ratio > self.limits.max_get_ratio:
                self._exceeded_ratio = round(ratio)

    def _is_reuse_flat(self) -> bool:
        """Check that the result is a tree of plain containers that shares only constants.

        This clears a high GET/PUT ratio, so anything that cannot be measured is not flat.
        """
        if (
            self._has_cycle
            or self._has_untracked_value
            or len(self.module_body) != 1
            or not all(isinstance(item, ast.Constant) for item in self.stack)
        ):
            return False
        result = self.module_body[0]
        if not isinstance(result, ast.Assign):
            return False
        target = result.targets[0]
        if not isinstance(target, ast.Name) or target.id != self.result_variable:
            return False  # there was no STOP
        payload = 0
        seen: set[ast.expr] = set()
        pending: list[ast.expr | None] = [result.value]
        while pending:
            node = pending.pop()
            if isinstance(node, ast.Constant):
                if isinstance(node.value, str | bytes):
                    payload += len(node.value)
                elif isinstance(node.value, int):
                    payload += node.value.bit_length() // 8
                elif node.value is not None and not isinstance(node.value, float):
                    return False
                if payload > MAX_FLAT_REUSE_PAYLOAD:
                    return False
                continue
            # Revisiting a container means that it is shared or part of a cycle
            if (
                not isinstance(node, ast.List | ast.Tuple | ast.Set | ast.Dict)
                or node in seen
                or node in self._replaced_dicts
            ):
                return False
            seen.add(node)
            pending.extend([*node.keys, *node.values] if isinstance(node, ast.Dict) else node.elts)
        return True

    def track_replaced_dict(self, target: ast.Dict) -> None:
        """Track an empty dict whose memoized node no longer reflects its contents."""
        if target in self._replaced_dicts:
            self._has_untracked_value = True
        self._replaced_dicts.add(target)

    def track_get(self) -> None:
        """Track a GET operation for DoS protection."""
        self._get_count += 1

    def track_put(self) -> None:
        """Track a PUT operation for DoS protection."""
        self._put_count += 1

    def import_global(self, module: str, name: str) -> ast.Name:
        self.module_body.append(ast.ImportFrom(module=module, names=[ast.alias(name)], level=0))
        ref = ast.Name(name, ast.Load())
        # A memoized reference keeps its origin even if a later import has the same name.
        self.global_origins[ref] = (module, name)
        return ref

    def new_variable(self, value: ast.expr, name: str | None = None) -> str:
        if name is None:
            name = f"_var{self._var_counter}"
            self._var_counter += 1
        self.module_body.append(ast.Assign([ast.Name(name, ast.Store())], value))
        return name

    def is_bytearray(self, target: ast.expr | MarkObject) -> TypeGuard[ast.Name]:
        return isinstance(target, ast.Name) and target in self.bytearray_refs

    def forget_possibly_modified_dicts(self) -> None:
        # A user-defined operation may have inserted a key with custom equality.
        # Compiler-generated literal construction leaves existing dictionaries alone.
        if self.literal_key_dicts:
            for i in range(self.dict_keys_checked_through, len(self.module_body)):
                stmt = self.module_body[i]
                value = stmt.value if isinstance(stmt, (ast.Assign, ast.Expr)) else stmt
                if value not in self.literal_nodes:
                    self.literal_key_dicts.clear()
                    break
        self.dict_keys_checked_through = len(self.module_body)

    def can_hash_as_literals(self, elements: Iterable[ast.expr | None]) -> bool:
        """Can each element be hashed and compared without invoking user code?"""
        pending = list(elements)
        seen: set[ast.Tuple] = set()
        while pending:
            element = pending.pop()
            if isinstance(element, ast.Constant) or element in self.literal_frozensets:
                continue
            if not isinstance(element, ast.Tuple):
                return False
            if element not in seen:
                seen.add(element)
                pending.extend(element.elts)
        return True

    def mutate_bytearray(self, target: ast.Name, method: str, operands: list[ast.expr]) -> None:
        literal_ints = all(
            isinstance(item, ast.Constant) and isinstance(item.value, int) for item in operands
        )
        if method == "__setitem__" and literal_ints:
            key, value = operands
            self.module_body.append(ast.Assign([ast.Subscript(target, key, ast.Store())], value))
            return
        args = [ast.List(operands, ast.Load())] if method == "extend" else operands
        call = ast.Call(ast.Attribute(target, method, ast.Load()), args, [])
        # A computed operand can run user code during index conversion.
        if literal_ints:
            self.literal_nodes.add(call)
        self.module_body.append(ast.Expr(call))

    @staticmethod
    def interpret(pickled: Pickled) -> ast.Module:
        return Interpreter(pickled).to_ast()

    def __str__(self):
        return ast.dump(self.to_ast())


class Proto(NoOp):
    name = "PROTO"

    @staticmethod
    def create(version: int) -> Proto:
        return Proto(version)

    def encode_body(self) -> bytes:
        return bytes([self.version])

    @property
    def version(self) -> int:
        if self.arg is None:
            return 0
        if isinstance(self.arg, int):
            return self.arg
        # Endianness shouldn't really matter here because there is only one byte for the version
        return int.from_bytes(self.arg, "big", signed=False)


class Global(Opcode):
    name = "GLOBAL"

    @staticmethod
    def create(module: str, attr: str) -> Global:
        return Global(f"{module} {attr}")

    @property
    def module(self) -> str:
        return next(iter(self.arg.split(" ")))

    @property
    def attr(self) -> str:
        _, attribute, *_ = self.arg.split(" ")
        return attribute

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(interpreter.import_global(self.module, self.attr))

    def encode(self) -> bytes:
        return f"c{self.module}\n{self.attr}\n".encode()


class StackGlobal(NoOp):
    name = "STACK_GLOBAL"

    def run(self, interpreter: Interpreter):
        attr = interpreter.stack.pop()
        module = interpreter.stack.pop()

        # Extract values from ast.Constant nodes
        if isinstance(module, ast.Constant):
            module = module.value
        if isinstance(attr, ast.Constant):
            attr = attr.value

        # Normalize module and attr to strings, extracting meaningful identifiers from AST nodes
        module_needs_extraction = not isinstance(module, str)
        attr_needs_extraction = not isinstance(attr, str)

        if module_needs_extraction or attr_needs_extraction:
            sys.stdout.write(
                f"Warning: malformed pickle file. STACK_GLOBAL called with invalid types. "
                f"'Module' is {type(module).__name__} ({module!r}), 'Attr' is {type(attr).__name__} ({attr!r}). "
                f"Expected str; extracting identifiers to continue analysis.\n"
            )

            if module_needs_extraction:
                module = extract_identifier_from_ast_node(
                    module, fallback_prefix="_malformed_module"
                )
            if attr_needs_extraction:
                attr = extract_identifier_from_ast_node(attr, fallback_prefix="_malformed_attr")

        # Final validation: ensure both are valid identifier strings
        if not isinstance(module, str) or not isinstance(attr, str):
            raise TypeError(
                f"Failed to extract valid identifiers from STACK_GLOBAL arguments. "
                f"Module: {type(module).__name__}, Attr: {type(attr).__name__}"
            )

        if not all(m.isidentifier() for m in module.split(".")) or not all(
            a.isidentifier() for a in attr.split(".")
        ):
            raise ValueError(
                f"Extracted identifiers are not valid Python identifiers. "
                f"Module: {module!r}, Attr: {attr!r}"
            )

        interpreter.stack.append(interpreter.import_global(module, attr))


class Ext1(Opcode):
    name = "EXT1"

    def run(self, interpreter: Interpreter):
        code = self.arg

        # Generate: import copyreg, sys
        interpreter.module_body.append(
            ast.Import(names=[ast.alias("copyreg", None), ast.alias("sys", None)])
        )

        # Look up (module, name) from _inverted_registry
        # Generate: _reg_entry = copyreg._inverted_registry.get(code, (None, None))
        lookup_call = ast.Call(
            ast.Attribute(
                ast.Attribute(ast.Name("copyreg", ast.Load()), "_inverted_registry", ast.Load()),
                "get",
                ast.Load(),
            ),
            [
                ast.Constant(code),
                ast.Tuple([ast.Constant(None), ast.Constant(None)], ast.Load()),
            ],
            [],
        )
        registry_var = interpreter.new_variable(lookup_call)

        # Generate: __import__(_reg_entry[0])
        import_call = ast.Call(
            ast.Name("__import__", ast.Load()),
            [ast.Subscript(ast.Name(registry_var, ast.Load()), ast.Constant(0), ast.Load())],
            [],
        )
        interpreter.module_body.append(ast.Expr(import_call))

        # Generate: var = getattr(sys.modules[_reg_entry[0]], _reg_entry[1])
        getattr_call = ast.Call(
            ast.Name("getattr", ast.Load()),
            [
                ast.Subscript(
                    ast.Attribute(ast.Name("sys", ast.Load()), "modules", ast.Load()),
                    ast.Subscript(ast.Name(registry_var, ast.Load()), ast.Constant(0), ast.Load()),
                    ast.Load(),
                ),
                ast.Subscript(ast.Name(registry_var, ast.Load()), ast.Constant(1), ast.Load()),
            ],
            [],
        )
        var_name = interpreter.new_variable(getattr_call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))


class Ext2(Ext1):
    name = "EXT2"


class Ext4(Ext1):
    name = "EXT4"


class Inst(StackSliceOpcode):
    name = "INST"

    @staticmethod
    def create(module: str, classname: str) -> Inst:
        return Inst(f"{module} {classname}")

    @property
    def module(self) -> str:
        return next(iter(self.arg.split(" ")))

    @property
    def cls(self) -> str:
        _, classname, *_ = self.arg.split(" ")
        return classname

    def run(self, interpreter: Interpreter, stack_slice: List[ast.expr]):
        cls = interpreter.import_global(self.module, self.cls)
        call = ast.Call(cls, stack_slice, [])
        var_name = interpreter.new_variable(call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))

    def encode(self) -> bytes:
        return f"i{self.module}\n{self.cls}\n".encode()


class Put(Opcode):
    name = "PUT"

    def run(self, interpreter: Interpreter):
        interpreter.track_put()
        interpreter.memory[self.arg] = interpreter.stack[-1]

    def encode_body(self) -> bytes:
        # Encode memo_id as decimal \n terminated string
        return f"{self.arg}\n".encode()


class BinPut(Opcode):
    name = "BINPUT"

    def run(self, interpreter: Interpreter):
        interpreter.track_put()
        interpreter.memory[self.arg] = interpreter.stack[-1]

    def encode_body(self):
        assert self.arg <= 255, "BINPUT only supports 1-byte memo indexing"
        return bytes([self.arg])


class LongBinPut(BinPut):
    name = "LONG_BINPUT"


class EmptyTuple(Opcode):
    name = "EMPTY_TUPLE"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(ast.Tuple([], ast.Load()))


class TupleOne(Opcode):
    name = "TUPLE1"

    def run(self, interpreter: Interpreter):
        stack_top = interpreter.stack.pop()
        interpreter.stack.push(ast.Tuple([stack_top], ast.Load()))


class TupleTwo(Opcode):
    name = "TUPLE2"

    def run(self, interpreter: Interpreter):
        arg2 = interpreter.stack.pop()
        arg1 = interpreter.stack.pop()
        interpreter.stack.append(ast.Tuple([arg1, arg2], ast.Load()))


class TupleThree(Opcode):
    name = "TUPLE3"

    def run(self, interpreter: Interpreter):
        top = interpreter.stack.pop()
        mid = interpreter.stack.pop()
        bot = interpreter.stack.pop()
        interpreter.stack.append(ast.Tuple([bot, mid, top], ast.Load()))


class AddItems(Opcode):
    name = "ADDITEMS"

    def run(self, interpreter: Interpreter):
        to_add = []
        while interpreter.stack:
            obj = interpreter.stack.pop()
            if isinstance(obj, MarkObject):
                break
            to_add.append(obj)
        else:
            raise InterpretationError("Exhausted the stack while searching for a MarkObject!")
        if not interpreter.stack:
            raise InterpretationError("Stack was empty; expected a pyset")
        pyset = interpreter.stack[-1]
        if not isinstance(pyset, ast.Set):
            raise InterpretationError(
                f"{pyset!r} was expected to be a set-like object with an `add` function"
            )
        # Check for cyclic references - sets cannot contain themselves (unhashable)
        for elem in to_add:
            if elem is pyset:
                raise InterpretationError("Set cannot contain itself (unhashable type)")
        pyset.elts.extend(reversed(to_add))


class Reduce(Opcode):
    name = "REDUCE"

    def run(self, interpreter: Interpreter):
        args = interpreter.stack.pop()
        func = interpreter.stack.pop()
        if isinstance(args, ast.Tuple):
            call = ast.Call(func, list(args.elts), [])
        else:
            call = ast.Call(func, [ast.Starred(args)], [])
        # Any call to reduce can have global side effects, since it runs arbitrary Python code.
        # However, if we just save it to the stack, then it might not make it to the final AST
        # unless the stack value is actually used. So save the result to a temp variable, and then
        # put that on the stack:
        var_name = interpreter.new_variable(call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))


class Mark(Opcode):
    name = "MARK"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(MarkObject())


class Pop(Opcode):
    name = "POP"

    def run(self, interpreter: Interpreter):
        if not isinstance(interpreter.stack.pop(), ast.Constant):
            interpreter._has_untracked_value = True


class PopMark(Opcode):
    name = "POP_MARK"

    def run(self, interpreter: Interpreter):
        objs = []
        while interpreter.stack:
            obj = interpreter.stack.pop()
            if isinstance(obj, MarkObject):
                break
            objs.append(obj)
        else:
            raise InterpretationError("Exhausted the stack while searching for a MarkObject!")
        if not all(isinstance(obj, ast.Constant) for obj in objs):
            interpreter._has_untracked_value = True
        return objs


class Obj(Opcode):
    name = "OBJ"

    def run(self, interpreter: Interpreter):
        args = []
        while interpreter.stack:
            arg = interpreter.stack.pop()
            if isinstance(arg, MarkObject):
                break
            args.insert(0, arg)
        else:
            raise InterpretationError("Exhausted the stack while searching for a MarkObject!")
        kls = args.pop(0)
        if args or hasattr(kls, "__getinitargs__") or not isinstance(kls, type):
            call = ast.Call(kls, args, [])
        else:
            # No args and kls is a plain type: CPython does kls.__new__(kls)
            call = ast.Call(ast.Attribute(kls, "__new__", ast.Load()), [kls], [])
        # OBJ calls can have global side effects, just like REDUCE.
        # Persist the call to the AST via new_variable() so it remains visible
        # to safety analysis even if the stack value is discarded by POP.
        var_name = interpreter.new_variable(call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))


class ShortBinUnicode(DynamicLength, ConstantOpcode):
    name = "SHORT_BINUNICODE"
    priority = 5000
    length_bytes = 1

    @classmethod
    def validate(cls, obj: str) -> bytes:
        if not isinstance(obj, str):
            raise ValueError(f"obj must be of type str, not {obj!r}")
        return super().validate(obj.encode("utf-8"))

    def encode_body(self) -> bytes:
        text = self.arg
        if isinstance(text, str):
            text = text.encode("utf-8")
        return text


class BinUnicode(ShortBinUnicode):
    name = "BINUNICODE"
    priority = ShortBinUnicode.priority + 1
    length_bytes = 4


class BinUnicode8(BinUnicode):
    name = "BINUNICODE8"
    priority = BinUnicode.priority + 1
    length_bytes = 8


class Unicode(ConstantOpcode):
    name = "UNICODE"
    priority = BinUnicode8.priority + 1

    @classmethod
    def validate(cls, obj: str) -> bytes:
        if not isinstance(obj, str):
            raise ValueError(f"{cls.__name__}.new expects a str object, not {obj!r}")
        return obj.encode("utf-8")

    def encode_body(self) -> bytes:
        return raw_unicode_escape(self.arg).encode("utf-8")


class String(ConstantOpcode):
    name = "STRING"
    priority = Unicode.priority + 1

    def encode_body(self) -> bytes:
        return repr(self.arg).encode("utf-8")

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, str):
            raise ValueError(f"String must be instantiated from a str, not {obj!r}")
        return obj


class NewObj(Opcode):
    name = "NEWOBJ"

    def run(self, interpreter: Interpreter):
        args = interpreter.stack.pop()
        class_type = interpreter.stack.pop()
        # CPython's NEWOBJ calls cls.__new__(cls, *args), not cls(*args).
        # __new__ is allocation only (no __init__ side effects).
        func = ast.Attribute(class_type, "__new__", ast.Load())
        if isinstance(args, ast.Tuple):
            call = ast.Call(func, [class_type, *list(args.elts)], [])
        else:
            call = ast.Call(func, [class_type, ast.Starred(args)], [])
        # Persist the call to the AST via new_variable() so it remains visible
        # to safety analysis even if the stack value is discarded by POP.
        var_name = interpreter.new_variable(call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))


class NewObjEx(Opcode):
    name = "NEWOBJ_EX"

    def run(self, interpreter: Interpreter):
        kwargs = interpreter.stack.pop()
        args = interpreter.stack.pop()
        class_type = interpreter.stack.pop()
        # CPython's NEWOBJ_EX calls cls.__new__(cls, *args, **kwargs), not cls(*args, **kwargs).
        func = ast.Attribute(class_type, "__new__", ast.Load())
        if isinstance(args, ast.Tuple):
            call = ast.Call(func, [class_type, *list(args.elts)], kwargs)
        else:
            call = ast.Call(func, [class_type, ast.Starred(args)], kwargs)
        # Persist the call to the AST via new_variable() so it remains visible
        # to safety analysis even if the stack value is discarded by POP.
        var_name = interpreter.new_variable(call)
        interpreter.stack.append(ast.Name(var_name, ast.Load()))


class BinPersId(Opcode):
    name = "BINPERSID"

    def run(self, interpreter: Interpreter):
        pid = interpreter.stack.pop()
        interpreter.stack.append(
            ast.Call(
                ast.Attribute(ast.Name("UNPICKLER", ast.Load()), "persistent_load"),
                [pid],
                [],
            )
        )


class PersId(Opcode):
    name = "PERSID"


class NoneOpcode(Opcode):
    name = "NONE"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(make_constant(None))


class NewTrue(Opcode):
    name = "NEWTRUE"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(make_constant(True))


class NewFalse(Opcode):
    name = "NEWFALSE"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(make_constant(False))


class Tuple(StackSliceOpcode):
    name = "TUPLE"

    def run(self, interpreter: Interpreter, stack_slice: List[ast.expr]):
        interpreter.stack.append(ast.Tuple(list(stack_slice), ast.Load()))


class Build(Opcode):
    name = "BUILD"

    def run(self, interpreter: Interpreter):
        argument = interpreter.stack.pop()
        obj = interpreter.stack.pop()
        obj_name = interpreter.new_variable(obj)
        interpreter.module_body.append(
            ast.Expr(
                ast.Call(
                    ast.Attribute(ast.Name(obj_name, ast.Load()), "__setstate__"),
                    [argument],
                    [],
                )
            )
        )
        interpreter.stack.append(ast.Name(obj_name, ast.Load()))


class BinGet(Opcode):
    name = "BINGET"

    def run(self, interpreter: Interpreter):
        interpreter.track_get()
        if self.arg not in interpreter.memory:
            sys.stderr.write(
                f"Warning: malformed pickle file. BINGET references non-existent memo key {self.arg}; "
                f"using placeholder None value to continue analysis\n"
            )
            interpreter._has_untracked_value = True
            interpreter.stack.append(ast.Constant(value=None))
        else:
            interpreter.stack.append(interpreter.memory[self.arg])

    def encode_body(self):
        assert self.arg <= 255, "BINGET only supports 1-byte memo indexing"
        return bytes([self.arg])


class LongBinGet(Opcode):
    name = "LONG_BINGET"

    def run(self, interpreter: Interpreter):
        interpreter.track_get()
        if self.arg not in interpreter.memory:
            sys.stderr.write(
                f"Warning: malformed pickle file. LONG_BINGET references non-existent memo key {self.arg}; "
                f"using placeholder None value to continue analysis\n"
            )
            interpreter._has_untracked_value = True
            interpreter.stack.append(ast.Constant(value=None))
        else:
            interpreter.stack.append(interpreter.memory[self.arg])


class Get(Opcode):
    name = "GET"

    @property
    def memo_id(self) -> int:
        return int(self.arg)

    def run(self, interpreter: Interpreter):
        interpreter.track_get()
        if self.memo_id not in interpreter.memory:
            sys.stderr.write(
                f"Warning: malformed pickle file. BINGET references non-existent memo key {self.memo_id}; "
                f"using placeholder None value to continue analysis\n"
            )
            interpreter._has_untracked_value = True
            interpreter.stack.append(ast.Constant(value=None))
        else:
            interpreter.stack.append(interpreter.memory[self.memo_id])

    def encode_body(self) -> bytes:
        return f"{self.memo_id}\n".encode()

    @staticmethod
    def create(memo_id: int) -> Get:
        return Get(f"{memo_id}\n".encode())


class SetItems(StackSliceOpcode):
    name = "SETITEMS"

    def run(self, interpreter: Interpreter, stack_slice: list[ast.expr]):
        target = interpreter.stack.pop()
        if interpreter.is_bytearray(target):
            if len(stack_slice) % 2:
                raise InterpretationError("SETITEMS requires key/value pairs")
            for i in range(0, len(stack_slice), 2):
                interpreter.mutate_bytearray(target, "__setitem__", stack_slice[i : i + 2])
            interpreter.stack.append(target)
            return
        if len(stack_slice) % 2:
            interpreter._has_untracked_value = True  # zip() drops the unpaired key
        update_dict_keys = []
        update_dict_values = []
        for key, value in zip(stack_slice[::2], stack_slice[1::2], strict=False):
            # Check for cyclic references
            if key is target:
                raise InterpretationError("Dict cannot use itself as key (unhashable type)")
            if value is target:
                value = ast.Set(elts=[ast.Constant(value=...)])
                interpreter._has_cycle = True
            update_dict_keys.append(key)
            update_dict_values.append(value)
        if isinstance(target, ast.Dict) and not target.keys:
            # the dict is empty, so add a new one
            interpreter.track_replaced_dict(target)
            interpreter.stack.append(ast.Dict(keys=update_dict_keys, values=update_dict_values))
        else:
            interpreter.forget_possibly_modified_dicts()
            literal_dict = (
                isinstance(target, ast.Dict) and interpreter.can_hash_as_literals(target.keys)
            ) or target in interpreter.literal_key_dicts
            dict_name = interpreter.new_variable(target)
            ref = ast.Name(dict_name, ast.Load())
            update_dict = ast.Dict(keys=update_dict_keys, values=update_dict_values)
            if literal_dict and interpreter.can_hash_as_literals(update_dict_keys):
                interpreter.module_body.append(
                    ast.AugAssign(ast.Name(dict_name, ast.Store()), ast.BitOr(), update_dict)
                )
                interpreter.literal_key_dicts.add(ref)
                interpreter.dict_keys_checked_through = len(interpreter.module_body)
            else:
                call = ast.Call(ast.Attribute(ref, "update", ast.Load()), [update_dict], [])
                interpreter.module_body.append(ast.Expr(call))
            interpreter.stack.append(ref)


class SetItem(Opcode):
    name = "SETITEM"

    def run(self, interpreter: Interpreter):
        value = interpreter.stack.pop()
        key = interpreter.stack.pop()
        target = interpreter.stack.pop()
        if interpreter.is_bytearray(target):
            interpreter.mutate_bytearray(target, "__setitem__", [key, value])
            interpreter.stack.append(target)
            return
        # Check for cyclic references
        if key is target:
            raise InterpretationError("Dict cannot use itself as key (unhashable type)")
        if value is target:
            value = ast.Set(elts=[ast.Constant(value=...)])
            interpreter._has_cycle = True
        if isinstance(target, ast.Dict) and not target.keys:
            # the dict is empty, so add a new one
            interpreter.track_replaced_dict(target)
            interpreter.stack.append(ast.Dict(keys=[key], values=[value]))
        else:
            dict_name = interpreter.new_variable(target)
            assignment = ast.Assign(
                [ast.Subscript(ast.Name(dict_name, ast.Load()), key, ast.Store())],
                value,
            )
            interpreter.module_body.append(assignment)
            interpreter.stack.append(ast.Name(dict_name, ast.Load()))


class Stop(Opcode):
    name = "STOP"

    def run(self, interpreter: Interpreter):
        interpreter.new_variable(interpreter.stack.pop(), name=interpreter.result_variable)
        interpreter.stop()


class Frame(NoOp):
    name = "FRAME"

    @staticmethod
    def create(length: int) -> Frame:
        return Frame(length)

    def encode_body(self) -> bytes:
        if self.arg is None:
            raise ValueError("Cannot encode a FRAME opcode without a length")
        return int(self.arg).to_bytes(8, "little", signed=False)


class BinInt1(ConstantInt):
    name = "BININT1"
    priority = 100
    num_bytes = 1


class BinInt2(BinInt1):
    name = "BININT2"
    priority = BinInt1.priority + 1
    num_bytes = 2


class BinInt(ConstantInt):
    name = "BININT"
    priority = BinInt2.priority + 1
    num_bytes = 4
    signed = True


class EmptySet(Opcode):
    name = "EMPTY_SET"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(ast.Set([]))


class EmptyList(Opcode):
    name = "EMPTY_LIST"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(ast.List([], ast.Load()))


class EmptyDict(Opcode):
    name = "EMPTY_DICT"

    def run(self, interpreter: Interpreter):
        interpreter.stack.append(ast.Dict(keys=[], values=[]))


class Memoize(Opcode):
    name = "MEMOIZE"

    def run(self, interpreter: Interpreter):
        interpreter.track_put()
        interpreter.memory[len(interpreter.memory)] = interpreter.stack[-1]


class Append(Opcode):
    name = "APPEND"

    def run(self, interpreter: Interpreter):
        value = interpreter.stack.pop()
        list_obj = interpreter.stack[-1]
        if isinstance(list_obj, ast.List):
            if value is list_obj:
                value = ast.List(elts=[ast.Constant(value=...)], ctx=ast.Load())
                interpreter._has_cycle = True
            list_obj.elts.append(value)
        elif interpreter.is_bytearray(list_obj):
            # CPython's C unpickler uses extend([value]) even for a single APPEND.
            interpreter.mutate_bytearray(list_obj, "extend", [value])
        else:
            raise InterpretationError(
                f"Expected a list on the stack, but instead found {list_obj!r}"
            )


class Appends(StackSliceOpcode):
    name = "APPENDS"

    def run(self, interpreter: Interpreter, stack_slice: list[ast.expr]):
        list_obj = interpreter.stack[-1]
        if isinstance(list_obj, ast.List):
            for i, elem in enumerate(stack_slice):
                if elem is list_obj:
                    stack_slice[i] = ast.List(elts=[ast.Constant(value=...)], ctx=ast.Load())
                    interpreter._has_cycle = True
            list_obj.elts.extend(stack_slice)
        elif interpreter.is_bytearray(list_obj):
            interpreter.mutate_bytearray(list_obj, "extend", stack_slice)
        else:
            raise InterpretationError(
                f"Expected a list on the stack, but instead found {list_obj!r}"
            )


class BinFloat(ConstantOpcode):
    name = "BINFLOAT"
    priority = BinInt1.priority * 2

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, float):
            raise ValueError(f"{cls.__name__} expects a float, but received {obj!r}")
        return obj


class ShortBinBytes(DynamicLength, ConstantOpcode):
    name = "SHORT_BINBYTES"
    priority = Unicode.priority + 1
    length_bytes = 1

    def encode_body(self) -> bytes:
        return self.arg

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, bytes):
            raise ValueError(
                f"{cls.__name__} must be instantiated with an object of type bytes, not {obj!r}"
            )
        return super().validate(obj)


class ShortBinString(DynamicLength, ConstantOpcode):
    name = "SHORT_BINSTRING"
    priority = Unicode.priority + 1
    length_bytes = 1

    def encode_body(self) -> bytes:
        return repr(self.arg).encode("utf-8")

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, str):
            raise ValueError(f"String must be instantiated from a str, not {obj!r}")
        return obj


class BinString(DynamicLength, ConstantOpcode):
    name = "BINSTRING"
    priority = ShortBinBytes.priority + 1
    length_bytes = 4
    signed = True

    def encode_body(self) -> bytes:
        return repr(self.arg).encode("utf-8")

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, str):
            raise ValueError(f"String must be instantiated from a str, not {obj!r}")
        return super().validate(obj)


class BinBytes(ShortBinBytes):
    name = "BINBYTES"
    priority = ShortBinBytes.priority + 1
    length_bytes = 4


class BinBytes8(BinBytes):
    name = "BINBYTES8"
    priority = BinBytes.priority + 1
    length_bytes = 8


class ByteArray8(DynamicLength, ConstantOpcode):
    name = "BYTEARRAY8"
    length_bytes = 8
    priority = BinInt1.priority  # INT also accepts buffers containing decimal digits.

    def __init__(self, argument: bytes | bytearray, *args, **kwargs):
        if not isinstance(argument, bytes | bytearray):
            raise ValueError("BYTEARRAY8 requires a bytes or bytearray payload")
        # Snapshot mutable input so interpretation and serialization use the same bytes.
        super().__init__(bytes(argument), *args, **kwargs)

    @classmethod
    def validate(cls, obj):
        if not isinstance(obj, bytearray):
            raise ValueError("BYTEARRAY8 requires a bytearray")
        return obj

    def encode_body(self) -> bytes:
        return self.arg

    def run(self, interpreter: Interpreter):
        # Bind the builtin locally so a pickle global named bytearray cannot shadow it.
        alias = f"_bytearray{interpreter.next_variable_id}"
        binding = ast.ImportFrom("builtins", [ast.alias("bytearray", alias)], 0)
        interpreter.module_body.append(binding)
        value = ast.Call(ast.Name(alias, ast.Load()), [ast.Constant(self.encode_body())], [])
        interpreter.literal_nodes.update((binding, value))
        # Memo reads must refer to the same mutable object.
        ref = ast.Name(interpreter.new_variable(value), ast.Load())
        interpreter.bytearray_refs.add(ref)
        interpreter.stack.append(ref)


class Long1(ConstantInt):
    name = "LONG1"
    num_bytes = 1
    signed = True
    priority = BinInt.priority + 1


class Long4(ConstantInt):
    name = "LONG4"
    num_bytes = 4
    signed = True
    priority = Long1.priority + 1


class Int(ConstantOpcode):
    name = "INT"
    priority = Long4.priority + 1

    def encode_body(self) -> bytes:
        return f"{int(self.arg)}\n".encode()

    @classmethod
    def validate(cls, obj):
        _ = int(obj)
        return obj


class Long(Int):
    name = "LONG"
    priority = Int.priority + 1


class Dict(Opcode):
    name = "DICT"

    def run(self, interpreter: Interpreter):
        i = 0
        keys = []
        values = []

        while interpreter.stack:
            obj = interpreter.stack.pop()
            if isinstance(obj, MarkObject):
                break
            if i == 0:
                values.append(obj)
            elif i == 1:
                keys.append(obj)
            i = (i + 1) % 2
        else:
            raise InterpretationError("Exhausted the stack while searching for a MarkObject!")

        if len(keys) != len(values):
            raise ValueError(
                f"Number of keys ({len(keys)}) and values ({len(values)}) for DICT do not match"
            )

        interpreter.stack.append(ast.Dict(keys=list(reversed(keys)), values=list(reversed(values))))


PickledSequence = Sequence[Pickled]


class StackedPickle(PickledSequence):
    def __init__(self, pickled: Iterable[Pickled]):
        self.pickled: tuple[Pickled, ...] = tuple(pickled)

    def __getitem__(self, index: int) -> Pickled:
        return self.pickled[index]

    def __len__(self) -> int:
        return len(self.pickled)

    @staticmethod
    def load(pickled: Buffer | BinaryIO, fail_on_decode_error: bool = True) -> StackedPickle:
        pickled = Pickled.make_stream(pickled)
        pickles: List[Pickled] = []
        while True:
            try:
                p = Pickled.load(pickled, fail_on_decode_error=fail_on_decode_error)
                if len(p) == 0:
                    break
                pickles.append(p)
            except EmptyPickleError:
                break
        if not pickles:
            raise EmptyPickleError("No pickle files detected")
        return StackedPickle(pickles)


class List(Opcode):
    name = "LIST"

    def run(self, interpreter: Interpreter):
        objs = []
        while interpreter.stack:
            obj = interpreter.stack.pop()
            if isinstance(obj, MarkObject):
                break
            objs.append(obj)
        else:
            raise InterpretationError("Exhausted the stack while searching for a MarkObject!")

        interpreter.stack.append(ast.List(elts=objs[::-1], ctx=ast.Load()))


class FrozenSet(StackSliceOpcode):
    name = "FROZENSET"

    def run(self, interpreter: Interpreter, stack_slice: list[ast.expr]):
        # Bind the builtin at the opcode so a pickle global cannot shadow the constructor.
        alias = f"_frozenset{interpreter.next_variable_id}"
        binding = ast.ImportFrom("builtins", [ast.alias("frozenset", alias)], 0)
        interpreter.module_body.append(binding)
        interpreter.literal_nodes.add(binding)
        value = ast.Call(ast.Name(alias, ast.Load()), [ast.Tuple(stack_slice, ast.Load())], [])
        ref = ast.Name(interpreter.new_variable(value), ast.Load())
        if interpreter.can_hash_as_literals(stack_slice):
            interpreter.literal_nodes.add(value)
            interpreter.literal_frozensets.add(ref)
        interpreter.stack.append(ref)


class Dup(Opcode):
    name = "DUP"

    def run(self, interpreter: Interpreter):
        stack_len = len(interpreter.stack)
        if stack_len == 0:
            raise IndexError(
                f"Opcode {self.opcode!s} \
                attempted to duplicate the topmost entry on the stack, but it is empty"
            )
        obj = interpreter.stack[stack_len - 1]
        interpreter.stack.append(obj)
