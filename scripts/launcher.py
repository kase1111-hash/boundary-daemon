#!/usr/bin/env python3
"""
Start the Boundary Daemon and its dashboard from a source checkout.

run.bat runs this. It checks that the packages the daemon needs are installed
(offering to install them), starts the daemon as a child process, waits until
its API answers, opens the dashboard, and stops the daemon when the dashboard
closes.

Only the standard library is imported here: this runs before the project's
dependencies are installed, and importing the ``daemon`` package needs them.

The daemon is started with --dev-mode because a source checkout has no signed
integrity manifest, and without that flag the daemon refuses to start (README,
"Production integrity manifest").
"""

import argparse
import importlib.util
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS_FILE = ROOT / "requirements.txt"
DAEMON_LOG = ROOT / "logs" / "daemon.log"

IS_WINDOWS = sys.platform == "win32"
MIN_PYTHON = (3, 9)

# Where the daemon's API listens. Keep in step with api/boundary_api.py and
# daemon/tui/client.py, which cannot be imported before the dependencies are
# installed (tests/test_launcher.py checks the port against the client's).
API_HOST = "127.0.0.1"
API_PORT = 19847
API_SOCKET = ROOT / "api" / "boundary.sock"

# requirements.txt name -> module it provides. The daemon cannot start without
# these; everything else in requirements.txt (yara-python, PyYAML) only adds
# detection features and the daemon runs without it.
REQUIRED_PACKAGES: Dict[str, str] = {
    "psutil": "psutil",
    "pynacl": "nacl",
    "cryptography": "cryptography",
}

MODES = ("open", "restricted", "trusted", "airgap", "coldroom", "lockdown")

STARTUP_TIMEOUT = 90.0   # seconds to wait for the daemon's API
SHUTDOWN_TIMEOUT = 12.0  # seconds to wait for an orderly shutdown (it takes about 5)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NO_DASHBOARD = 3    # this Python cannot run the dashboard (no curses)


def confirm(question: str, assume_yes: bool) -> bool:
    """Ask a yes/no question; Enter means yes. No terminal to ask on means no."""
    if assume_yes:
        return True
    try:
        answer = input(f"{question} [Y/n] ").strip().lower()
    except EOFError:
        print()
        return False
    return answer in ("", "y", "yes")


def module_available(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def missing_packages(required: Optional[Dict[str, str]] = None) -> List[str]:
    """Names (as written in requirements.txt) of required packages not installed."""
    required = REQUIRED_PACKAGES if required is None else required
    return [name for name, module in required.items() if not module_available(module)]


def requirement_name(line: str) -> str:
    """'PyYAML==6.0.2' -> 'pyyaml'."""
    return re.split(r"[\s=<>!~;\[]", line.strip(), maxsplit=1)[0].lower()


def read_requirements(path: Path) -> List[str]:
    """Requirement lines of a requirements file, without comments or options."""
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and not line.startswith("-"):
            lines.append(line)
    return lines


def pip_install(args: Sequence[str]) -> int:
    cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", *args]
    return subprocess.call(cmd, cwd=str(ROOT))


def install_requirements(path: Path) -> Tuple[bool, List[str]]:
    """
    Install requirements.txt.

    One package without a build for this Python version (yara-python has none
    for the newest releases on Windows) makes `pip install -r` install nothing,
    so on failure each requirement is installed on its own and only the
    required ones have to succeed.

    Returns (required packages installed, optional requirements skipped).
    """
    if pip_install(["-r", str(path)]) == 0:
        return True, []

    print()
    print("Installing everything at once failed; trying the packages one at a time.")
    skipped: List[str] = []
    ok = True
    for requirement in read_requirements(path):
        if pip_install([requirement]) == 0:
            continue
        if requirement_name(requirement) in REQUIRED_PACKAGES:
            ok = False
        else:
            skipped.append(requirement)
    return ok, skipped


def ensure_dependencies(assume_yes: bool) -> bool:
    missing = missing_packages()
    if not missing:
        return True

    print(f"The daemon needs Python packages that are not installed: {', '.join(missing)}")
    manual = f'"{sys.executable}" -m pip install -r requirements.txt'
    if not confirm("Install the packages in requirements.txt now with pip?", assume_yes):
        print(f"Not installed. To install them yourself, run:\n  {manual}")
        return False
    if not module_available("pip"):
        print(f'pip is not available for this Python. Run:\n  "{sys.executable}" -m ensurepip\nthen run this again.')
        return False

    ok, skipped = install_requirements(REQUIREMENTS_FILE)
    importlib.invalidate_caches()
    still_missing = missing_packages()
    if not ok or still_missing:
        print()
        print(f"Could not install: {', '.join(still_missing) or 'required packages'}")
        print(f"See the pip output above. To retry by hand, run:\n  {manual}")
        return False
    if skipped:
        print()
        print(f"Skipped optional packages that have no build for this Python: {', '.join(skipped)}")
        print("The daemon runs without them; the detection features they add stay off.")
    return True


def ensure_curses(assume_yes: bool) -> bool:
    """The dashboard draws with curses, which Windows Python does not include."""
    if module_available("_curses"):
        return True
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    if not IS_WINDOWS:
        print(f"The dashboard needs the curses module, which this Python ({version}) was built without.")
        return False

    print("The dashboard needs the windows-curses package, which is not installed.")
    if not confirm("Install it now with pip?", assume_yes):
        print(f'Not installed. To install it yourself, run:\n  "{sys.executable}" -m pip install windows-curses')
        return False
    if pip_install(["windows-curses"]) == 0:
        importlib.invalidate_caches()
        if module_available("_curses"):
            return True

    print()
    print(f"windows-curses is not available for this Python ({version}).")
    print("It is published per Python version and can lag behind a new release:")
    print("  https://pypi.org/project/windows-curses/#files")
    print("Install a Python version it supports, then start the launcher with it, e.g.:")
    print("  py -3.13 scripts\\launcher.py")
    return False


def api_is_up() -> bool:
    """True if something accepts connections where the daemon's API listens."""
    try:
        if IS_WINDOWS:
            # The daemon's API is a TCP port on Windows, a Unix socket elsewhere
            with socket.create_connection((API_HOST, API_PORT), timeout=1.0):
                return True
        if not API_SOCKET.exists():
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect(str(API_SOCKET))
            return True
    except OSError:
        return False


def start_daemon(mode: str, log_path: Path) -> "subprocess.Popen[bytes]":
    """Start the daemon with its output going to log_path."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    # The output goes to a file, where Windows Python would otherwise use the
    # legacy code page and raise on any character outside it.
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    # Windows: a process group of its own, so that Ctrl+C in the dashboard does
    # not also hit the daemon and so that stop_daemon() can send it Ctrl+Break.
    # It stays attached to this console and ends with it if the window is closed.
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    with open(log_path, "wb") as log:
        return subprocess.Popen(
            [sys.executable, "-m", "daemon", "--dev-mode", "--mode", mode],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
        )


def wait_for_daemon(proc: "subprocess.Popen[bytes]", timeout: float = STARTUP_TIMEOUT,
                    interval: float = 0.5) -> str:
    """Wait for the daemon's API. Returns 'ready', 'exited' or 'timeout'."""
    deadline = time.monotonic() + timeout
    while True:
        if proc.poll() is not None:
            return "exited"
        if api_is_up():
            return "ready"
        if time.monotonic() >= deadline:
            return "timeout"
        print(".", end="", flush=True)
        time.sleep(interval)


def stop_daemon(proc: "subprocess.Popen[bytes]", timeout: float = SHUTDOWN_TIMEOUT) -> None:
    """Ask the daemon to shut down in order; end it if it does not."""
    if proc.poll() is not None:
        return
    try:
        if IS_WINDOWS:
            proc.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
        else:
            proc.send_signal(signal.SIGINT)
        proc.wait(timeout=timeout)
        return
    except OSError:
        pass  # no console to deliver Ctrl+Break through
    except subprocess.TimeoutExpired:
        pass
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def tail(path: Path, lines: int = 40) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def show_daemon_log(reason: str) -> None:
    print()
    print(reason)
    output = tail(DAEMON_LOG)
    if output:
        print(f"Last lines of {DAEMON_LOG}:")
        print("-" * 70)
        print(output)
        print("-" * 70)
    else:
        print(f"The daemon wrote nothing to {DAEMON_LOG}.")


def running_as_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Start the Boundary Daemon and its dashboard from a source checkout.")
    parser.add_argument("mode", nargs="?", default="open", choices=MODES,
                        help="boundary mode to start the daemon in (default: open)")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="install missing packages without asking")
    return parser


def main(argv: Optional[Sequence[str]] = None,
         dashboard_cmd: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if sys.version_info < MIN_PYTHON:
        print(f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer is required; this is {sys.version.split()[0]}.")
        return EXIT_ERROR

    os.chdir(ROOT)
    print("=" * 70)
    print(" Boundary Daemon")
    print("=" * 70)
    if IS_WINDOWS:
        print("On Windows the daemon monitors and logs. It does not block anything.")
        if running_as_admin():
            print("NOTE: this window is running as Administrator, which the daemon does")
            print("      not need on Windows. Prefer starting it from a normal window.")
    print()

    if not ensure_dependencies(args.yes):
        return EXIT_ERROR
    if dashboard_cmd is None:
        if not ensure_curses(args.yes):
            return EXIT_NO_DASHBOARD
        dashboard_cmd = [sys.executable, "-m", "daemon.tui.dashboard", "--matrix"]

    daemon: Optional["subprocess.Popen[bytes]"] = None
    try:
        if api_is_up():
            print("A Boundary Daemon is already running; opening the dashboard for it.")
            print("It was not started from this window and keeps running when the dashboard closes.")
        else:
            print(f"Starting the Boundary Daemon in {args.mode.upper()} mode", end="", flush=True)
            daemon = start_daemon(args.mode, DAEMON_LOG)
            state = wait_for_daemon(daemon)
            print()
            if state == "exited":
                show_daemon_log(f"The daemon stopped during startup (exit code {daemon.returncode}).")
                return EXIT_ERROR
            if state == "timeout":
                show_daemon_log(f"The daemon did not answer within {STARTUP_TIMEOUT:.0f} seconds.")
                return EXIT_ERROR
            print(f"Daemon ready. Its output goes to {DAEMON_LOG}")

        print("Opening the dashboard...")
        try:
            result = subprocess.call(list(dashboard_cmd), cwd=str(ROOT))
        except KeyboardInterrupt:
            result = EXIT_OK
        if result != 0:
            print(f"The dashboard exited with an error (code {result}).")

        if daemon is not None and daemon.poll() is not None:
            show_daemon_log(f"The daemon stopped on its own (exit code {daemon.returncode}).")
            return EXIT_ERROR
        return result
    except KeyboardInterrupt:
        print()
        return EXIT_OK
    finally:
        if daemon is not None and daemon.poll() is None:
            print("Stopping the daemon...")
            stop_daemon(daemon)
            print("Daemon stopped.")


if __name__ == "__main__":
    sys.exit(main())
