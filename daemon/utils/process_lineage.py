"""
Process lineage helpers.

The daemon scans the process table (suspicious-process tripwires) and, in
LOCKDOWN, terminates suspicious processes. Neither may act on the daemon
itself or on the chain of processes that launched it: the documented way to
start the daemon is ``sudo python run_daemon.py``, so its own ``sudo`` parent
is always running, and killing an ancestor (sudo, a service wrapper, the init
system) can take the daemon down with it.
"""

import os
import sys
from typing import FrozenSet

_MAX_DEPTH = 64  # guard against pathological / cyclic parent chains


def _parent_pid_from_proc(pid: int) -> int:
    """Return the parent PID of ``pid`` from /proc (Linux), or 0 if unknown."""
    with open(f'/proc/{pid}/stat', 'r') as f:
        stat = f.read()
    # Field 2 (comm) is parenthesised and may contain spaces or ')';
    # the parent PID is the second field after the last ')'.
    return int(stat.rsplit(')', 1)[1].split()[1])


def own_process_lineage() -> FrozenSet[int]:
    """
    PIDs of the current process and all of its ancestors.

    Returns:
        Frozen set containing os.getpid() plus every ancestor PID that could be
        resolved (parent, grandparent, ... up to init). PID 0 is never included.
    """
    pids = {os.getpid()}
    try:
        import psutil
        for parent in psutil.Process().parents():
            if parent.pid > 0:
                pids.add(parent.pid)
        return frozenset(pids)
    except Exception:  # psutil missing or process table unreadable
        pass

    pid = os.getppid()
    depth = 0
    while pid > 0 and pid not in pids and depth < _MAX_DEPTH:
        pids.add(pid)
        if not sys.platform.startswith('linux'):
            break
        try:
            pid = _parent_pid_from_proc(pid)
        except (OSError, ValueError, IndexError):
            break
        depth += 1
    return frozenset(pids)
