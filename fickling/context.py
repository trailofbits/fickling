from fickling import hook

# One [context, snapshot] entry per active `with` block, in the order they were entered.
# Each snapshot holds the entry points to put back when that block exits.
_active_contexts: list[list] = []


class FicklingContextManager:
    def __init__(self, *, warn_on_stale_references: bool = False):
        self.warn_on_stale_references = warn_on_stale_references

    def __enter__(self):
        if self.warn_on_stale_references:
            hook._warn_stale_references()
        # Snapshot instead of calling remove_hook() on exit, so we restore a
        # hook that was already installed rather than unhooking pickle.
        _active_contexts.append([self, hook.snapshot_entry_points()])
        hook.run_hook()
        return self

    def __exit__(self, *exc_info):
        index = next(
            (i for i in reversed(range(len(_active_contexts))) if _active_contexts[i][0] is self),
            None,
        )
        if index is None:
            return
        _, snapshot = _active_contexts.pop(index)
        if index < len(_active_contexts):
            # A context entered later is still active, so keep its hook installed and
            # pass it what this one would have restored.
            _active_contexts[index][1] = snapshot
        else:
            hook.restore_entry_points(snapshot)


def check_safety(*, warn_on_stale_references: bool = False):
    return FicklingContextManager(warn_on_stale_references=warn_on_stale_references)
