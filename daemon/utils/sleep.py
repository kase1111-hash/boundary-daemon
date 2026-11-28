"""
Interruptible sleep for background monitor loops.
"""

import threading
import time

# Longest single Event.wait() slice (seconds)
_SLICE = 0.5


def sleep_unless_stopped(stop_event: threading.Event, seconds: float) -> bool:
    """
    Sleep for ``seconds`` of monotonic time, returning early once stop_event is set.

    Lets stop() wake a monitor thread immediately instead of joining it with a
    timeout while it finishes a long sleep (the daemon took 27-41s to stop).
    The wait is sliced against a monotonic deadline because, before Python
    3.11, Event.wait() timeouts follow the wall clock (bpo-41710): setting the
    clock back would otherwise stall the loop - including the clock monitor
    that exists to detect such manipulation.

    Returns:
        True if stop_event was set, False if the full interval elapsed.
    """
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return stop_event.is_set()
        if stop_event.wait(min(remaining, _SLICE)):
            return True
