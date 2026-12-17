"""
Tests for scripts/launcher.py, which run.bat uses to start the daemon and its
dashboard from a source checkout.

The launcher is exercised with fakes for pip, the daemon process and the
dashboard, so nothing is installed and no daemon is started here.
"""

import importlib.util
import re
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


def _load_launcher():
    spec = importlib.util.spec_from_file_location("launcher", REPO_ROOT / "scripts" / "launcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class FakeDaemon:
    """Stands in for the daemon's Popen object."""

    def __init__(self, exit_code=None, stops_on_signal=True, signal_error=None):
        self.returncode = exit_code
        self.stops_on_signal = stops_on_signal
        self.signal_error = signal_error
        self.calls = []

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.calls.append(("send_signal", sig))
        if self.signal_error:
            raise self.signal_error
        if self.stops_on_signal:
            self.returncode = 0

    def wait(self, timeout=None):
        self.calls.append(("wait", timeout))
        if self.returncode is None:
            raise subprocess.TimeoutExpired("daemon", timeout)
        return self.returncode

    def terminate(self):
        self.calls.append(("terminate",))
        self.returncode = 1

    def kill(self):
        self.calls.append(("kill",))
        self.returncode = 1


class TestConfigurationStaysInStep:
    def test_api_address_matches_the_dashboard_client(self):
        from daemon.tui.client import DashboardClient
        assert launcher.API_PORT == DashboardClient.WINDOWS_PORT
        assert launcher.API_HOST == DashboardClient.WINDOWS_HOST

    def test_api_port_matches_the_api_server(self):
        source = (REPO_ROOT / "api" / "boundary_api.py").read_text(encoding="utf-8")
        ports = {int(p) for p in re.findall(r"_tcp_port = (\d+)", source)}
        assert ports == {launcher.API_PORT}

    def test_required_packages_are_listed_in_requirements(self):
        listed = {launcher.requirement_name(line)
                  for line in launcher.read_requirements(launcher.REQUIREMENTS_FILE)}
        assert set(launcher.REQUIRED_PACKAGES) <= listed

    def test_modes_match_the_daemon(self):
        from daemon.boundary_daemon import build_arg_parser
        mode_action = next(a for a in build_arg_parser()._actions if a.dest == "mode")
        assert tuple(mode_action.choices) == launcher.MODES

    def test_run_bat_hands_over_to_the_launcher_without_elevating(self):
        text = (REPO_ROOT / "run.bat").read_text(encoding="utf-8")
        assert "scripts\\launcher.py" in text
        # The old launcher re-ran itself as Administrator; nothing on Windows needs it
        assert "runas" not in text.lower()


class TestRequirements:
    def test_read_requirements_skips_comments_and_options(self, tmp_path):
        req = tmp_path / "requirements.txt"
        req.write_text("# comment\n\n-r other.txt\npsutil==5.9.8  # trailing\nPyYAML==6.0.2\n")
        assert launcher.read_requirements(req) == ["psutil==5.9.8", "PyYAML==6.0.2"]

    @pytest.mark.parametrize("line,name", [
        ("psutil==5.9.8", "psutil"),
        ("PyYAML>=6", "pyyaml"),
        ("yara-python==4.5.1", "yara-python"),
        ('windows-curses; sys_platform == "win32"', "windows-curses"),
    ])
    def test_requirement_name(self, line, name):
        assert launcher.requirement_name(line) == name

    def test_missing_packages(self):
        required = {"present": "os", "absent": "no_such_module_for_the_launcher_test"}
        assert launcher.missing_packages(required) == ["absent"]

    def test_optional_package_without_a_build_does_not_block(self, monkeypatch):
        """yara-python has no Windows build for new Python versions; `pip install -r`
        then installs nothing at all, which used to leave the daemon unable to start."""
        attempts = []

        def fake_pip(args):
            attempts.append(list(args))
            return 1 if args[0] == "-r" or args[0].startswith("yara-python") else 0

        monkeypatch.setattr(launcher, "pip_install", fake_pip)
        ok, skipped = launcher.install_requirements(launcher.REQUIREMENTS_FILE)

        assert ok is True
        assert [launcher.requirement_name(s) for s in skipped] == ["yara-python"]
        assert ["psutil" in a[0] for a in attempts].count(True) == 1

    def test_required_package_that_fails_is_an_error(self, monkeypatch):
        monkeypatch.setattr(launcher, "pip_install",
                            lambda args: 1 if args[0] == "-r" or args[0].startswith("psutil") else 0)
        ok, _ = launcher.install_requirements(launcher.REQUIREMENTS_FILE)
        assert ok is False

    def test_nothing_is_installed_when_nothing_is_missing(self, monkeypatch):
        monkeypatch.setattr(launcher, "missing_packages", lambda required=None: [])
        monkeypatch.setattr(launcher, "pip_install", lambda args: pytest.fail("pip must not run"))
        assert launcher.ensure_dependencies(assume_yes=False) is True

    def test_declining_the_install_stops_without_running_pip(self, monkeypatch, capsys):
        monkeypatch.setattr(launcher, "missing_packages", lambda required=None: ["psutil"])
        monkeypatch.setattr(launcher, "pip_install", lambda args: pytest.fail("pip must not run"))
        monkeypatch.setattr("builtins.input", lambda prompt="": "n")
        assert launcher.ensure_dependencies(assume_yes=False) is False
        assert "pip install -r requirements.txt" in capsys.readouterr().out

    def test_no_terminal_to_ask_on_means_no(self, monkeypatch):
        def no_stdin(prompt=""):
            raise EOFError
        monkeypatch.setattr("builtins.input", no_stdin)
        assert launcher.confirm("Install?", assume_yes=False) is False
        assert launcher.confirm("Install?", assume_yes=True) is True


class TestDaemonLifecycle:
    def test_daemon_is_started_in_dev_mode_with_output_in_the_log(self, monkeypatch, tmp_path):
        """Without --dev-mode a source checkout (no signed manifest) refuses to start."""
        started = {}

        def fake_popen(cmd, **kwargs):
            started["cmd"] = cmd
            started.update(kwargs)
            return FakeDaemon()

        monkeypatch.setattr(launcher.subprocess, "Popen", fake_popen)
        log = tmp_path / "logs" / "daemon.log"
        launcher.start_daemon("trusted", log)

        assert started["cmd"] == [sys.executable, "-m", "daemon", "--dev-mode", "--mode", "trusted"]
        assert started["cwd"] == str(launcher.ROOT)
        assert started["env"]["PYTHONIOENCODING"] == "utf-8"
        assert started["stderr"] == subprocess.STDOUT
        assert log.exists()

    def test_wait_reports_a_daemon_that_died(self, monkeypatch):
        monkeypatch.setattr(launcher, "api_is_up", lambda: False)
        assert launcher.wait_for_daemon(FakeDaemon(exit_code=1), timeout=5) == "exited"

    def test_wait_reports_ready_once_the_api_answers(self, monkeypatch):
        answers = iter([False, False, True])
        monkeypatch.setattr(launcher, "api_is_up", lambda: next(answers))
        assert launcher.wait_for_daemon(FakeDaemon(), timeout=5, interval=0) == "ready"

    def test_wait_gives_up_after_the_timeout(self, monkeypatch):
        monkeypatch.setattr(launcher, "api_is_up", lambda: False)
        assert launcher.wait_for_daemon(FakeDaemon(), timeout=0, interval=0) == "timeout"

    @pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix sockets only")
    def test_api_is_up_follows_the_socket(self, monkeypatch, tmp_path):
        monkeypatch.setattr(launcher, "IS_WINDOWS", False)
        monkeypatch.setattr(launcher, "API_SOCKET", tmp_path / "boundary.sock")
        assert launcher.api_is_up() is False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(tmp_path / "boundary.sock"))
            server.listen(1)
            assert launcher.api_is_up() is True
        assert launcher.api_is_up() is False

    def test_stop_asks_first_and_leaves_a_daemon_that_complies_alone(self):
        daemon = FakeDaemon()
        launcher.stop_daemon(daemon, timeout=1)
        assert daemon.calls[0][0] == "send_signal"
        assert ("terminate",) not in daemon.calls

    def test_stop_sends_ctrl_break_on_windows(self, monkeypatch):
        """Ctrl+Break is the only console signal one Windows process can send another."""
        monkeypatch.setattr(launcher, "IS_WINDOWS", True)
        monkeypatch.setattr(signal, "CTRL_BREAK_EVENT", 1, raising=False)
        daemon = FakeDaemon()
        launcher.stop_daemon(daemon, timeout=1)
        assert daemon.calls[0] == ("send_signal", 1)

    def test_stop_ends_a_daemon_that_ignores_the_request(self):
        daemon = FakeDaemon(stops_on_signal=False)
        launcher.stop_daemon(daemon, timeout=0.01)
        assert ("terminate",) in daemon.calls
        assert daemon.poll() is not None

    def test_stop_ends_the_daemon_when_the_signal_cannot_be_sent(self):
        """No console (e.g. output redirected by a scheduler): Ctrl+Break raises OSError."""
        daemon = FakeDaemon(signal_error=OSError("no console"))
        launcher.stop_daemon(daemon, timeout=30)
        assert ("terminate",) in daemon.calls
        assert ("wait", 30) not in daemon.calls  # did not sit out the full timeout first

    def test_stop_does_nothing_to_a_daemon_that_already_exited(self):
        daemon = FakeDaemon(exit_code=0)
        launcher.stop_daemon(daemon)
        assert daemon.calls == []


class TestMain:
    @pytest.fixture
    def harness(self, monkeypatch, tmp_path):
        """main() with dependencies satisfied and the daemon/dashboard faked."""
        state = {"daemon": FakeDaemon(), "started": [], "stopped": [], "dashboard": [],
                 "api_up": False, "wait": "ready", "dashboard_rc": 0}
        monkeypatch.setattr(launcher, "ensure_dependencies", lambda assume_yes: True)
        monkeypatch.setattr(launcher, "ensure_curses", lambda assume_yes: True)
        monkeypatch.setattr(launcher, "api_is_up", lambda: state["api_up"])
        monkeypatch.setattr(launcher, "DAEMON_LOG", tmp_path / "daemon.log")
        monkeypatch.setattr(launcher.os, "chdir", lambda path: None)

        def start(mode, log_path):
            state["started"].append(mode)
            return state["daemon"]

        def call(cmd, **kwargs):
            state["dashboard"].append(cmd)
            return state["dashboard_rc"]

        monkeypatch.setattr(launcher, "start_daemon", start)
        monkeypatch.setattr(launcher, "wait_for_daemon", lambda proc: state["wait"])
        monkeypatch.setattr(launcher, "stop_daemon", lambda proc: state["stopped"].append(proc))
        monkeypatch.setattr(launcher.subprocess, "call", call)
        return state

    def test_starts_the_daemon_opens_the_dashboard_and_stops_the_daemon(self, harness):
        assert launcher.main([]) == 0
        assert harness["started"] == ["open"]
        assert harness["dashboard"] == [[sys.executable, "-m", "daemon.tui.dashboard", "--matrix"]]
        assert harness["stopped"] == [harness["daemon"]]

    def test_mode_argument_is_passed_to_the_daemon(self, harness):
        assert launcher.main(["trusted"]) == 0
        assert harness["started"] == ["trusted"]

    def test_unknown_mode_is_rejected(self, harness):
        with pytest.raises(SystemExit):
            launcher.main(["bogus"])
        assert harness["started"] == []

    def test_daemon_that_dies_during_startup_is_reported_with_its_log(self, harness, capsys):
        harness["wait"] = "exited"
        harness["daemon"].returncode = 1
        launcher.DAEMON_LOG.write_text("RuntimeError: Daemon integrity verification failed\n")

        assert launcher.main([]) == launcher.EXIT_ERROR
        out = capsys.readouterr().out
        assert "stopped during startup" in out
        assert "Daemon integrity verification failed" in out
        assert harness["dashboard"] == []

    def test_daemon_that_never_answers_is_stopped(self, harness):
        harness["wait"] = "timeout"
        assert launcher.main([]) == launcher.EXIT_ERROR
        assert harness["dashboard"] == []
        assert harness["stopped"] == [harness["daemon"]]

    def test_a_daemon_that_is_already_running_is_reused_and_left_running(self, harness):
        harness["api_up"] = True
        assert launcher.main([]) == 0
        assert harness["started"] == []
        assert len(harness["dashboard"]) == 1
        assert harness["stopped"] == []

    def test_daemon_is_stopped_even_if_the_dashboard_fails(self, harness):
        harness["dashboard_rc"] = 1
        assert launcher.main([]) == 1
        assert harness["stopped"] == [harness["daemon"]]

    def test_no_curses_means_no_daemon_is_started(self, harness, monkeypatch):
        monkeypatch.setattr(launcher, "ensure_curses", lambda assume_yes: False)
        assert launcher.main([]) == launcher.EXIT_NO_DASHBOARD
        assert harness["started"] == []

    def test_missing_dependencies_stop_before_anything_starts(self, harness, monkeypatch):
        monkeypatch.setattr(launcher, "ensure_dependencies", lambda assume_yes: False)
        assert launcher.main([]) == launcher.EXIT_ERROR
        assert harness["started"] == []
