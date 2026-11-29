import _pickle
import io
import operator
import pickle
from collections.abc import Callable

import fickling.fickle as op
from fickling.analysis import AnalysisResults
from fickling.fickle import Pickled


def _stack_global_prefix(module: str, name: str) -> list[op.Opcode]:
    return [
        op.Proto.create(4),
        op.ShortBinUnicode(module),
        op.ShortBinUnicode(name),
        op.StackGlobal(),
    ]


def stack_global_reference(module: str, name: str) -> Pickled:
    return Pickled([*_stack_global_prefix(module, name), op.Stop()])


def stack_global_call(module: str, name: str) -> Pickled:
    """Build a protocol 4 pickle that calls the named global with no arguments."""
    return Pickled([*_stack_global_prefix(module, name), op.EmptyTuple(), op.Reduce(), op.Stop()])


def triggers_for(result: AnalysisResults, analysis_name: str) -> list[str]:
    return [
        finding.trigger
        for finding in result.results
        if finding.analysis_name == analysis_name and finding.trigger
    ]


class _BlockedCall:
    def __reduce__(self):
        # The scanner blocks _operator. This call returns zero when loading is permitted.
        return operator.index, (0,)


def blocked_pickle() -> bytes:
    return pickle.dumps(_BlockedCall())


def pickle_loaders(data: bytes) -> dict[str, Callable[[], object]]:
    """Resolve each loader when called so it sees the currently installed hook."""
    return {
        "pickle.load": lambda: pickle.load(io.BytesIO(data)),
        "pickle.loads": lambda: pickle.loads(data),
        "pickle.Unpickler": lambda: pickle.Unpickler(io.BytesIO(data)).load(),
        # CPython exposes these two entry points at runtime. The pickle stubs omit them.
        "pickle._load": lambda: vars(pickle)["_load"](io.BytesIO(data)),
        "pickle._loads": lambda: vars(pickle)["_loads"](data),
        "pickle._Unpickler": lambda: pickle._Unpickler(io.BytesIO(data)).load(),
        "_pickle.load": lambda: _pickle.load(io.BytesIO(data)),
        "_pickle.loads": lambda: _pickle.loads(data),
        "_pickle.Unpickler": lambda: _pickle.Unpickler(io.BytesIO(data)).load(),
    }
