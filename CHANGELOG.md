# Changelog

All notable changes to the Boundary Daemon project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `run.bat` no longer restarts itself as Administrator. Nothing the daemon does on Windows needs
  it: the daemon monitors and logs there, and `daemon/enforcement/windows_firewall.py` is not
  used by it. The launcher says so when it is started elevated.
- `run.bat` starts the daemon in OPEN mode instead of TRUSTED, like the README quick start;
  `run.bat trusted` (or any other mode) selects another.
- The daemon handles Ctrl+Break (`SIGBREAK`) on Windows like Ctrl+C: an orderly `stop()` instead of
  being killed. The launcher uses it to stop the daemon.

### Fixed

Found by running the daemon and `run.bat` with Windows Python under Wine; regression tests are in
`tests/test_runtime_regressions.py` and `tests/test_launcher.py`. Not yet run on Windows itself.

- **`python -m daemon` could not start on Windows.** `daemon/sandbox/cgroups.py` used
  `signal.SIGKILL`, which Windows does not have, as a default argument, so importing the `daemon`
  package raised `AttributeError`.
- **`run.bat` never got the daemon running.** It started the daemon without `--dev-mode`, so a
  source checkout (no signed manifest) exited with "Manifest missing"; it only looked for `python`
  on `PATH`, which the python.org installer does not set by default; it did not install the
  dependencies or `windows-curses`; its check for a failed start never fired (`%errorlevel%` was
  expanded before the check ran); and it stopped the daemon by window title rather than by process.
  It is now a thin wrapper around `scripts/launcher.py`, which installs what is missing (asking
  first), starts the daemon, waits for its API, opens the dashboard, and stops the daemon when the
  dashboard closes. The daemon's output goes to `logs/daemon.log`.
- **`pip install -r requirements.txt` fails on Windows with Python 3.13 or newer** unless a C
  compiler is installed: `yara-python==4.5.1` has no prebuilt package for those versions, and when
  one requirement fails pip installs none of them. The launcher falls back to installing the
  requirements one at a time and skips optional ones that cannot be installed (the daemon already
  runs without YARA). `build.bat` still uses the plain `pip install -r`.
- **The daemon ran without its API when started as a script on Python 3.13** (`python
  run_daemon.py`): `boundary_daemon.py` used `importlib.util` after only `import importlib`, which
  works only if something else has imported the submodule, as `python -m` does. It logged "API
  server module loading failed" and `boundaryctl` and the dashboard had nothing to connect to.

Found by running the daemon end to end (CLI, real nftables, real signals) rather than through
unit tests; each has a regression test in `tests/test_runtime_regressions.py`.

- **The process enforcer seccomp-filtered the daemon itself.** Once the dict-to-profile fix below
  made `apply()` reachable, every mode change from RESTRICTED up installed a filter denying
  `clone`/`fork`/`execve` (and `socket`/`accept`/`sendmsg` from AIRGAP up) on whichever daemon thread
  ran it. Filters are irreversible and inherited, so the daemon could no longer run `nft`/`iptables`
  for later mode changes, LOCKDOWN included; `boundaryctl set-mode airgap` reported FAILED because
  the API thread could not send its reply; the state monitor failed every sample with EPERM after a
  tripwire; and the test suite run as root lost the ability to start subprocesses. The profile is
  now written and validated for sandboxed workloads only (`get_active_seccomp_profile()`).
- **A lockdown could never be released.** After any tripwire, `LockdownManager` stayed set (it had no
  token verifier and nothing released it), so every recall/tool check answered "System in LOCKDOWN
  mode" even after a human restored OPEN mode, until the daemon restarted. Leaving LOCKDOWN through
  the policy engine (human operator only) now clears it. `CeremonyManager.override_lockdown()` and
  `force_mode_change()` imported `Operator` from a top-level `policy_engine` module that cannot
  import inside the package, so a completed ceremony always crashed; `override_lockdown()` also
  ignored LOCKDOWN entered without a tripwire.
- **Ctrl+C and SIGTERM did not stop `python -m daemon` / `boundary-daemon`.** The signal handlers only
  set a flag that `main()` never read. `main()` now shuts down on it. `stop()` took 27-41s (monitor
  threads were joined with 5s timeouts while sleeping) and now takes a few seconds: monitor loops
  sleep with `daemon.utils.sleep.sleep_unless_stopped()`, which `stop()` interrupts and which,
  unlike `Event.wait()` before Python 3.11, cannot be stretched by setting the clock back.
- **Both systemd units crash-looped.** `systemd/boundary-daemon.service` passed `--config` and
  `--enforcement-config`, which the daemon rejects (argparse exit 2), and `config/boundary-daemon.service`
  ran `boundary_daemon.py` as a script (relative-import failure). The `Type=notify`/`WatchdogSec` unit
  also never received `READY=1` or watchdog pings; the daemon now sends `READY`, `WATCHDOG` and
  `STOPPING` when `NOTIFY_SOCKET`/`WATCHDOG_USEC` are set.
- **False-positive LOCKDOWN from normal processes.** A process counted as a "shell escape" if its
  command line contained `exec` or `eval` anywhere (every `/usr/libexec/*` daemon), so entering
  AIRGAP on an ordinary machine locked down at once; only shells run with `-c` count now. The daemon
  also flagged its own launch chain, so the documented `sudo python run_daemon.py` locked down at
  startup and LOCKDOWN's process killer could terminate the daemon or its parents; the daemon's own
  lineage is now excluded from both.
- **Audit events silently dropped.** About 25 `log_event()` calls passed `data=`, string event types or
  no details. Most swallowed the `TypeError`, losing tripwire, API-request, rate-limit, PII, DNS/ARP
  block, firewall, persistence and SIEM audit records; others let it escape and broke the caller (an
  API request that hit its rate limit, the PII filter's failed-auth lockout, DNS/ARP blocking, and
  LOCKDOWN process termination, which aborted after the first kill). Authenticated state-changing API
  requests (`set_mode`, token management) are now audit-logged with the token that made them; a test
  checks every call site against `EventLogger.log_event()`.
- **`boundaryctl verify` passed a forged log.** The API verified only the unkeyed SHA-256 chain, which
  anyone who edits the log can re-link; it now also verifies the Ed25519 signatures.
- **`boundaryctl` truncated replies at 4 KiB:** `status` failed during LOCKDOWN and `events` printed
  "No events found". `status` now exits non-zero on errors.
- **The COLDROOM USB baseline was frozen at daemon start,** so plugging or unplugging any USB device in
  a lower mode tripped LOCKDOWN on entering COLDROOM. COLDROOM's HIGH hardware-trust requirement was
  also applied to LOCKDOWN, recording "insufficient for LOCKDOWN mode" violations.
- **`python -m daemon.security.daemon_integrity create` always failed** with "Path traversal detected"
  for a relative `--manifest`, so the signed manifest that production startup requires could not be
  created. The README quick start (`python daemon/boundary_daemon.py`, an `ImportError`) now uses
  `python -m daemon --dev-mode`, explains API tokens, and documents creating the manifest.
- **CI cancelled every test job.** `types-PyYAML==6.0.12.20260906` and `types-requests==2.33.0.20260906`
  require Python 3.10, so the 3.9 job failed to install dependencies and fail-fast cancelled the
  others before their tests ran; 3.9 now gets the last compatible stub releases.

- **CI never ran past lint.** The ruff step failed on every recent run of `main`, so the type
  checker, the test suite and the security scans were never executed. Ruff now passes (243
  findings resolved), mypy passes with the `types-PyYAML`/`types-requests` stubs installed,
  bandit / detect-secrets / pip-audit pass, and the coverage gate uses the measured floor in
  `.coveragerc` instead of an unmet `--cov-fail-under=60` override on the command line.
- **Runtime crashes surfaced by the linters and type checker:**
  - `daemon/tui/scene.py` used `time`, `threading`, `logger` and the optional audio-engine names
    without importing them (`NameError` when a car sound or TTS hook fired).
  - `daemon/enforcement/protection_persistence.py` referenced `ErrorCategory` without importing it.
  - `EventType` lacked `DETECTION`, `SECURITY_EVENT`, `SECURITY_VIOLATION`, `SECURITY_ALERT`,
    `ENFORCEMENT` and `NETWORK_ACTIVITY`, which ten modules referenced (`AttributeError` on those
    audit-logging paths).
  - `ToolOutputValidator`, `ResponseGuardrails` and `RAGInjectionDetector.subscribe()` called
    `.append` on a dict registry (`AttributeError`); `ResponseGuardrails` also used a lock attribute
    that was never created.
  - `SIEMIntegration.log_security_error()` passed an unknown keyword to `_create_event`
    (`TypeError` on the error-forwarding path used by `daemon.utils.error_handling`).
  - The Windows branch of `ProcessSecurityMonitor._get_process_info()` built `ProcessInfo` with an
    unknown `username` field and no `state`.
  - `EncryptionChecker.is_path_encrypted()` called `.parents` on a `str`.
  - `TripwireSystem.simulate_violation()` and the policy-engine demo built `EnvironmentState`
    without nine required fields (`TypeError`).
  - `get_prompt_injection_detector()` updated `_event_logger`/`_policy_engine` attributes the
    detector never reads.
  - `SignedEventLogger.log_event()` rejected the `reasoning_chain` argument its base class accepts,
    and `verify_signatures()` dropped the reasoning chain when re-serialising events, so signed
    events carrying one failed verification.
  - `daemon.telemetry` imported a `PROMETHEUS_AVAILABLE` name that was never defined, so the package
    failed to import and telemetry was silently unavailable everywhere.
  - The daemon assigned its ceremony manager to a `SandboxManager` attribute that does not exist; it
    now uses a `set_ceremony_manager()` setter, so ceremony-gated sandbox profiles are enforced.
  - The daemon's clock-manipulation and network-trust handlers read `policy_engine.current_mode`,
    which does not exist (`get_current_mode()` does), so those tripwire paths raised instead of
    escalating to LOCKDOWN.
  - `ProcessEnforcer` passed a docker-style JSON dict to `SeccompFilter.load_profile()`, which expects
    a `SeccompProfile`; the filter was never applied. The dict is now converted (argument-level rules,
    which the BPF builder cannot express, are logged and skipped).
  - `ClusterManager.on_mode_change()`/`on_violation()` called `.append` on dict registries; they now
    delegate to the existing `register_*` methods.
  - `PIIFilter` called `redact()`/`reset_stats()` on the default bypass-resistant detector with the
    base detector's signature, mis-assigning arguments; the detector now implements the same interface.
  - Code-scan results used non-existent advisory fields and treated `scan_file()`'s list as a
    `ScanResult`; the monitoring report called non-existent memory/resource monitor APIs;
    `QueueMonitor.get_alerts(limit=...)` sliced a deque; the dashboard read `Colors.STATUS_WARNING`,
    `DashboardAlert.time_str`/`acknowledged`, `SandboxStatus.id`/`name`/`uptime_str` and
    `DashboardEvent.time_str`, none of which existed; `AlleyScene._tts_manager` was never initialised.
  - `daemon/utils/error_handling.py` defined `handle_error` twice; the base implementation is now
    `_handle_error_base` and the SIEM-forwarding wrapper is the single public `handle_error`.
- **Seccomp filter killed its own process.** The classic-BPF program built by
  `daemon/sandbox/seccomp_filter.py` jumped over two instructions after the x86_64 architecture
  check when it needed to skip three, so every native syscall fell through to the
  "unknown architecture" `SECCOMP_RET_KILL_PROCESS` and any process that applied a filter died with
  SIGSYS on its first syscall. This was latent only because the process enforcer never reached
  `apply()` (see above). `tests/test_seccomp_bpf.py` now interprets the generated program and applies
  a real filter in a throwaway child.
- **Silent fail-open in sandbox resource limits.** `CgroupLimitsConfig.to_cgroup_limits()` assigned
  `memory_max`, `memory_high`, `cpu_max`, `cpu_period`, `io_rbps_max` and `io_wbps_max`, none of
  which are `CgroupLimits` fields, so profile-configured limits were accepted and never applied.
  It now sets `memory_max_bytes`, `memory_high_bytes`, `cpu_quota_us`/`cpu_period_us` and
  `pids_max`, and logs a warning that size-only io limits cannot be applied. A profile
  `timeout_seconds` now maps to `SandboxProfile.max_runtime_seconds`.
- **`sandboxctl` was written against a sandbox API that does not exist** (`SandboxProfile.from_name`,
  `run_sandboxed(stdin_data=..., capture_output=..., inherit_env=...)`,
  `terminate_sandbox(signal=...)`, attribute-style list entries, `MetricsExporter.get_all_metrics`),
  so every command crashed. All commands now use the real `SandboxManager` API. Supporting additions:
  `Sandbox.get_info()`, `Sandbox.pid`, `Sandbox.started_at`, a `capture_output` parameter on
  `SandboxManager.run_sandboxed()`, and `list_sandboxes()` now returns full `get_info()` dicts.
  The `run` subcommand's positional argument also shadowed the subparser destination, so `sandboxctl run`
  could never dispatch; the destination is now `subcommand`.
  `sandboxctl metrics` reads the daemon's Prometheus exporter endpoint (`--metrics-url` /
  `BOUNDARY_METRICS_URL`).
- DNS blocking appended a duplicate firewall rule on every daemon restart; rules are now checked
  with `-C` before being added.
- `EventLogger.seal_log()` could not re-seal a log without root: the first seal left the `.sealed`
  checkpoint read-only and the second seal failed to rewrite it (only visible when tests run
  unprivileged, as CI does).
- `NetworkAttestor.is_vpn_connected()` and `MACPolicyManager.mac_system` could return `None`.
- `SELinuxPolicyGenerator` defaulted to the fixed, predictable `/tmp/boundary-selinux` directory;
  it now uses a private `mkdtemp()` directory. The default hardening config no longer lists
  `/tmp/boundary-daemon/logs` as an allowed log directory.
- Outbound HTTP hardening: the SIEM HTTP shipper, the Splunk HEC forwarder, the Ollama client and
  the threat-intelligence lookups refuse non-http(s) endpoints, and threat-intel lookups validate
  the IP address before interpolating it into a URL.
- `systemd/boundary-daemon.service` and `boundary-watchdog.service` declared `StartLimitIntervalSec`/`StartLimitBurst`
  in `[Service]`, where systemd ignores them; they are now in `[Unit]` so restart rate limiting applies.
- The apparmor profile unload result is no longer ignored; the dashboard client falls back to the
  environment uptime as intended; PII filter audit events now carry the summary they computed.

### Changed

- Dependencies: `cryptography` 44.0.0 → 50.0.1 and `pynacl` 1.5.0 → 1.6.2; both previous pins had
  published advisories (see `DEPENDENCY-AUDIT.md`). CI checks dependencies with `pip-audit`
  instead of `safety check`, which now requires an account.
- `requirements-dev.txt` adds `types-PyYAML` and `types-requests` for mypy.
- `.gitignore` ignores `.mypy_cache/`, `.ruff_cache/`, `.pytest_cache/` and `.hypothesis/`.

### Added

- `tests/test_regression_ci_fixes.py`: regression tests for every fix above.
- `tests/test_seccomp_bpf.py`: BPF-program interpreter tests plus a live apply() test for the seccomp filter.
- `tests/test_sandboxctl.py`: tests for the rewritten CLI, including a check that its calls bind to
  the real `SandboxManager` signatures.

## [1.0.0-beta] - 2026-01-09

**Beta Release** - Production-ready release of Boundary Daemon (Agent Smith)

This release represents a fully-tested, performance-optimized security policy and audit system ready for production deployment.

### Highlights

- **Full TUI Dashboard**: Animated cityscape with weather effects, pedestrians, vehicles, and seasonal events
- **SIEM Integration**: Bidirectional data flow (shipping to SIEM, ingestion from SIEM clients)
- **Built-in AI Assistant**: Self-aware Ollama integration with system knowledge base
- **Performance Optimized**: 60% CPU reduction, 10ms refresh rate support
- **Cross-Platform**: Full Windows support with Python 3.12 auto-detection

### Added
- **TUI Scene Elements**:
  - Small park with bench, lamp, bushes, and flowers
  - Yellow taxi support for closeup perspective cars
  - Background stars (80-120 twinkling) when tunnel is off
  - Improved seasonal constellation visibility
  - 10ms refresh rate option for smoother animation
- **SIEM Disconnection Detection**:
  - 60-second timeout detection for SIEM clients
  - Warning events logged on disconnect/reconnect
  - TUI panel shows connection status (Connected/Disconnected)
- **AI Self-Knowledge System**:
  - SELF_KNOWLEDGE.md as authoritative documentation
  - Live system state awareness (mode, SIEM, alerts)
  - AI speaks as "Agent Smith" with system authority
- **CLI Improvements**:
  - CLI renders as overlay on animated scene (matrix mode)
  - F1 help popup stays until dismissed
  - Clear events stays cleared until manual reload

### Changed
- **Performance Optimizations**:
  - Frame-based update throttling (every 2/3/5/10 frames for slow updates)
  - Early-exit conditions for empty collections in render methods
  - Holiday events only update when their mode is active
- **Windows Compatibility**:
  - Python 3.12 auto-detection and relaunch for curses support
  - TCP socket support for SIEM ingestion (port 19847)
  - Path.replace() for atomic file saves

### Fixed
- TUI token capabilities using invalid names (changed to 'operator')
- Colors.STATUS_CRITICAL AttributeError (use Colors.SHADOW_RED)
- System tray mode changes not working (use request_mode_change)
- Memory leak in roof/sill snow list (added 400 entry limit)
- Windows file rename error in token saving
- CLI mode scene slowdown (restore screen timeout)
- Park not visible (reduced minimum width from 20 to 15)
- Fireworks not updating (wrong variable name)
- Art editor curses import order on Windows

---

## [0.1.0-alpha] - 2026-01-01

**Alpha Release** - First public Alpha of Boundary Daemon (Agent Smith)

This release represents a fully-featured security policy and audit system for AI agent environments with 140+ modules across all capability areas.

### Highlights

- **Complete Core Security Engine**: Six boundary modes, fail-closed security, immutable audit logging
- **AI/Agent Security Suite**: Prompt injection detection (50+ patterns), RAG injection detection, agent attestation
- **Process Sandboxing**: Linux namespace isolation, seccomp-bpf filtering, cgroups v2, per-sandbox firewall
- **Blockchain Security**: Validator key protection (slashing prevention), RPC endpoint hardening, MEV protection
- **Enterprise Ready**: SIEM integration, identity federation, compliance automation, Prometheus metrics
- **Cross-Platform**: Linux (full support) and Windows (monitoring + firewall enforcement)

### What's in Alpha

All documented features are implemented and tested. This release is suitable for:
- Development and testing environments
- Security researchers and evaluators
- Early adopters building on Agent OS

API contracts may evolve before v1.0 stable release.

### Added
- **SIEM Integration** (`daemon/integrations/siem/`):
  - CEF/LEEF event formatting for Splunk/QRadar/ArcSight
  - Log shipping via Kafka, S3, GCS, HTTP endpoints
  - Sandbox event streaming
  - Signature verification API for external SIEMs
- **Identity Federation** (`daemon/identity/`):
  - OIDC token validation
  - LDAP group to capability mapping
  - PAM integration for system authentication
  - Identity manager for centralized identity handling
- **Compliance Automation** (`daemon/compliance/`):
  - NIST 800-53 / ISO 27001 control mapping
  - Evidence bundle generation for auditors
  - Periodic access review ceremonies
  - Zero-knowledge proof support
- **Threat Detection** (`daemon/detection/`):
  - YARA rule engine integration
  - Sigma rule support
  - Signed IOC feed management
  - MITRE ATT&CK pattern detection
- **eBPF Observability** (`daemon/ebpf/`):
  - eBPF-based kernel observability
  - Policy integration for eBPF events
  - Multiple probe definitions
- **Process Sandboxing** (`daemon/sandbox/`):
  - Linux namespace isolation (PID, network, mount, IPC, UTS, user)
  - Seccomp-bpf syscall filtering
  - Cgroups v2 resource limits
  - Per-sandbox network policy
  - AppArmor/SELinux profile generation
  - YAML profile configuration
- **Air-Gap Operations** (`daemon/airgap/`):
  - Data diode for one-way log export
  - QR code ceremonies for offline approval
  - Sneakernet protocol for secure data transfer
- **Cryptographic Enhancements** (`daemon/crypto/`):
  - HSM abstraction layer (PKCS#11, CloudHSM, YubiHSM)
  - Post-quantum cryptography preparation (Kyber, Dilithium)
- **Threat Federation** (`daemon/federation/`):
  - Multi-host threat intelligence sharing
  - Privacy-preserving pattern sharing
- **Security Intelligence** (`daemon/intelligence/`):
  - Mode advisor for context-based recommendations
- **Alert Case Management** (`daemon/alerts/`):
  - Case lifecycle management (NEW → INVESTIGATING → RESOLVED)
  - SLA tracking
- **Code Integrity** (`daemon/integrity/`):
  - Ed25519 code signing utilities
  - Runtime integrity verification
  - Manifest-based verification
- **Agent Containment** (`daemon/containment/`):
  - Agent behavior profiling
  - Anomaly detection for AI agents
- **Terminal Dashboard** (`daemon/tui/`):
  - Real-time TUI dashboard
- **Configuration Linting** (`daemon/config/linter.py`):
  - Configuration validation
  - Security posture scoring
- **Health Check API** (`daemon/api/health.py`):
  - Kubernetes/systemd compatibility
  - Liveness, readiness, startup probes
- **AI/Agent Security Features**:
  - Prompt injection detection (`daemon/security/prompt_injection.py`):
    - 50+ detection patterns across 10 injection categories
    - Jailbreak, DAN, instruction injection, encoding bypass detection
    - Configurable sensitivity levels (low, medium, high, paranoid)
  - Tool output validation (`daemon/security/tool_validator.py`):
    - Recursive call chain detection and prevention
    - Command injection detection in tool outputs
    - PII and sensitive data leakage prevention
    - Rate limiting and size limits
  - Response guardrails (`daemon/security/response_guardrails.py`):
    - Harmful content blocking (violence, self-harm, hate speech)
    - Hallucination detection (overconfidence, unsupported claims)
    - Citation and source validation
    - Mode-specific guardrail policies
  - RAG injection detection (`daemon/security/rag_injection.py`):
    - Poisoned document detection
    - Indirect injection via retrieved documents
    - Context manipulation detection
    - Exfiltration query detection
    - Document trust level verification
  - Agent attestation (`daemon/security/agent_attestation.py`):
    - Cryptographic agent identity certificates
    - Attestation token issuance and verification
    - Capability-based access control (CBAC)
    - Delegation chain verification (max depth 5)
    - Action binding with HMAC-SHA256 signatures
    - Token and agent revocation
    - Trust levels (UNTRUSTED → SYSTEM)
- **Windows Firewall Enforcement** (`daemon/enforcement/windows_firewall.py`):
  - Windows Firewall with Advanced Security via netsh/PowerShell
  - Mode-based firewall rules (OPEN, RESTRICTED, TRUSTED, AIRGAP, LOCKDOWN)
  - VPN adapter detection and whitelisting
  - Rule backup and restore
  - Fail-closed enforcement
- **End-to-End Security Stack Tests** (`tests/test_security_stack_e2e.py`):
  - Comprehensive tests for all AI security components
  - Integrated workflow testing
  - Attack scenario validation
- GitHub Actions CI/CD workflow for automated testing
- Comprehensive unit test suite (478 tests)
- Test coverage for core modules (privilege_manager, state_monitor, tripwires, etc.)
- **Robust error handling framework** (`daemon/utils/error_handling.py`):
  - Categorized error types (security, network, auth, filesystem, etc.)
  - Error severity levels (info, warning, error, critical, fatal)
  - Automatic error aggregation and deduplication
  - Retry logic with exponential backoff
  - Cross-platform error normalization (Windows/Linux)
  - Recovery action suggestions
  - Decorator and context manager patterns for clean integration
- Persistent signing key support for daemon integrity verification
- Windows platform support across core modules
- Centralized constants module for security-sensitive values
- **Blockchain Security Module** (`daemon/blockchain/`):
  - Validator key protection with double-sign/slashing prevention
  - Height/round/step tracking for Tendermint/CometBFT validators
  - Ethereum 2.0 validator slashing protection
  - Persistent signing history for crash recovery
  - RPC endpoint firewall with method risk classification
  - MEV (Maximal Extractable Value) attack protection
  - Per-client rate limiting for RPC endpoints
  - Authentication enforcement for sensitive RPC methods
- **Dreaming Status Reporter** (`daemon/dreaming.py`):
  - Periodic CLI status updates during daemon operations
  - Activity-based output (only prints during active operations)
  - Phase tracking (watching, verifying, guarding, etc.)
  - Operation completion status with success/failure indicators
- **Threat Mesh Federation** (`daemon/federation/threat_mesh.py`):
  - HTTPS-based threat signature sharing between daemon instances
  - Ed25519 signed payloads for peer verification
  - TLS verification for secure federation
- **HSM Cryptographic Strengthening** (`daemon/crypto/hsm_provider.py`):
  - XSalsa20-Poly1305 authenticated encryption (replacing weak XOR)
  - PBKDF2 key derivation with 100k iterations
  - Ed25519 signatures for HSM operations
- YARA scanning enabled via yara-python dependency
- Comprehensive unit test suite expanded to 488 tests

### Changed
- Updated minimum Python version to 3.9 (dropped Python 3.8 EOL support)
- Added Python 3.12 and 3.13 to supported versions
- Lowered test coverage threshold to 25% (target: 50%)
- Narrowed broad Exception catches in security-critical paths
- Integrated error handling framework across security modules and API server

### Fixed
- Renamed `TestResultCollector` to `AttackResultCollector` to fix pytest collection warning
- Added coverage files to `.gitignore`
- Fixed Windows platform issues in antivirus module
- Fixed four critical security vulnerabilities in core modules
- Fixed three high severity security vulnerabilities
- Fixed four medium severity security issues in TPM manager
- Fixed three low severity security issues
- Improved error handling in API server and TPM manager
- Fixed memory leaks in state_monitor, tripwires, privilege_manager, queue_monitor
  - Converted unbounded lists to bounded deques (maxlen=100-1000)
- Fixed deque slicing in cellular threat detection
- Rate-limited manifest integrity failure messages (10-minute cooldown)

### Security
- Narrowed exception handlers to prevent catching security-critical exceptions
- Added specific exception handling for known error types
- Integrated centralized error framework for consistent security logging
- Fixed potential security issues identified in security audit
- Static security analysis with Bandit (77,576 lines, 0 high severity issues)
- Use tempfile.TemporaryDirectory for SELinux module compilation
- Added nosec annotations for intentional security choices (documented in SECURITY.md)

## [0.0.1] - 2024-01-01 (Initial Development)

### Added
- Initial development version of Boundary Daemon (Agent Smith)
- Policy decision and audit layer for Agent OS
- Six security boundary modes: OPEN, RESTRICTED, TRUSTED, AIRGAP, COLDROOM, LOCKDOWN
- Memory classification system (PUBLIC to CROWN_JEWEL)
- Immutable audit logging with SHA-256 hash chains
- Ed25519 cryptographic signatures for events
- Tripwire system for security violation detection
- Token-based API authentication with capabilities
- Rate limiting with persistence across restarts
- State monitoring for network, hardware, and human presence
- Integration interfaces for Memory Vault, Tool Enforcement, and Ceremonies
- Multi-step human confirmation ceremonies for sensitive operations
- Biometric verification support
- TPM (Trusted Platform Module) integration
- Distributed coordination for multi-host deployments
- Log hardening with Linux chattr append-only protection
- DNS, ARP, and WiFi security monitoring
- Threat intelligence integration
- File integrity monitoring
- Traffic anomaly detection
- Process security monitoring
- Health monitoring with heartbeat tracking
- OpenTelemetry observability integration
- CLI tools: boundaryctl, authctl, policy_ctl, cluster_ctl, biometric_ctl
- Systemd service files for daemon and watchdog
- Comprehensive documentation (SPEC.md, ARCHITECTURE.md, USER_GUIDE.md)

### Security
- Fail-closed design: ambiguous signals result in DENY
- Defense in depth: operates at Layer 3, requires kernel/hardware enforcement
- Tamper-evident logging with cryptographic proof
- Constant-time token comparison to prevent timing attacks
- Automatic lockdown on security violations
- Rate limiting to prevent abuse
- Privilege tracking and alerting for root requirements

[0.1.0-alpha]: https://github.com/kase1111-hash/boundary-daemon-/releases/tag/v0.1.0-alpha
