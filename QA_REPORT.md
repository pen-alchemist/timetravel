# timetravel QA and defensive security report

## 1. Outcome

**Hold a general release pending platform and capture verification.** The checkout now builds and the isolated tests exercise the SPA, Django API and capture logic together. Real capture privileges, physical devices, Windows execution and Docker runtime behavior remain unverified. No deployment, host security change, real traffic capture or network-backed vulnerability audit was performed.

Work started on clean `main` at `e3fa657`. The checkout had no AGENTS.md, CI workflows, supplied vulnerability reports or screenshots. The README, installer scripts, application, dependency manifests, pytest configuration and tests supplied the contracts. This report covers local defensive checks only.

## 2. Findings

Test names below omit the common `test_` prefix. The test map links to the main regression files.

- [Session and control contracts](tests/security/test_paranoia_contract.py), [existing HTTP defenses](tests/security/test_dynamic_security.py), [deployment checks](tests/security/test_static_security.py) and [installation](tests/security/test_installation.py)
- [Packet contracts](tests/unit/test_packet_contract.py), [capture adapters](tests/unit/test_capture_policy.py), [engine edges](tests/unit/test_capture_edge_cases.py) and [filters](tests/unit/test_filters_edge_cases.py)
- [API contracts](tests/api/test_api_endpoints.py), [live HTTP](tests/api/test_api_requests.py), [end-to-end journey](tests/e2e/test_e2e_workflow.py), [browser workflows](tests/ui/test_ui_workflows.py), [settings UI](tests/ui/test_ui_selenium.py) and [Appium](tests/mobile/test_mobile_appium.py)

| ID | Severity and impact | Expected and observed before correction | Cause and changed file or symbol | Regression | Result |
|---|---|---|---|---|---|
| Q01 | Blocker, SPA unavailable | Vite should bundle the client. Module resolution failed and four browser tests timed out. | `.gitignore` matched source libraries. Restored `frontend/src/lib/api.js` with Django routes and CSRF cookie/header pairing. | Production build, `setup_capture_and_paranoia_settings_ui` | Fixed |
| Q02 | High, stale packet exposure | Filtering and eviction should clear all panes together. The old details and bytes remained, and clear could reuse a frame number. | Independent UI states and unguarded responses. `PacketCapture.jsx` selection, refresh and validation versions, `api/capture.py` packet IDs | `selection_filter_refresh_and_eviction`, `reused_number_has_new_identity` | Fixed |
| Q03 | Medium, live updates hidden | After the page filled, polling returned the oldest matches. | Fixed offset in `PacketCapture.jsx`. Added optional latest page in `api/views.py CapturePacketsView` and `CaptureEngine.query_packets`. | `latest_filtered_page_keeps_pagination_contract` | Fixed |
| Q04 | High, core mobile path inaccessible | The capture link disappeared below the desktop breakpoint. | Only a hidden sidebar existed. Added narrow navigation in `Layout.jsx` and session return handling in `App.jsx`. | `small_viewport_navigation_expiry_and_return` | Passed in Chrome at 390 × 844 |
| Q05 | High, stale authenticated state | At 900 seconds the session remained active. Status also reported expired or rebound sessions as valid. Polling extended inactivity. | Strict greater-than comparison, unchecked status flag and automatic refresh. `api/authentication.py valid_session`, `AuthStatusView`, SPA passive poll header and expiry checks | `exact_idle_boundary_purges_session`, `status_enforces_binding`, `idle_toggle_and_active_refresh` | Fixed on request |
| Q06 | High, protections could be changed by guests | Opening telemetry also opened settings writes and factor setup. | Global early return in `ParanoiaAuthPermission`. Settings and account views now require administrative authorization. SPA settings route can sign in. | `optional_telemetry_preserves_account_controls` | Fixed |
| Q07 | High, active second factor lost | A second setup request disabled an enabled factor. | `api/views.py TotpSetupView` replaced the secret unconditionally. It now requires explicit disable first. | `repeated_totp_setup_preserves_factor` | Fixed |
| Q08 | High, incorrect login lock or recovery | Five incorrect factor submissions did not lock. The first password failure after expiry inherited the old count. | Divergent counters and stale expiry. `AuthLoginView` and `_record_failure` reset expired windows and share database increments. | `five_failures_and_new_window`, `lockout_and_second_factor_opt_out` | Fixed |
| Q09 | Medium, invalid requests caused errors or unintended changes | Some non-string inputs returned 500, string pause values became true and invalid limits or allowlists were coerced. | `api/views.py _string`, `CapturePauseView`, `ParanoiaSettingsView` now validate types before saving changed fields. | `bad_input_is_a_client_error`, `rejected_settings_do_not_change_any_flag` | Fixed |
| Q10 | High, policy unavailable | When the policy lookup failed the firewall continued without its allowlist. | Permissive exception handling in `backend/security.py ParanoiaFirewallMiddleware` now returns 503. | `firewall_policy_failure_denies_request` | Fixed |
| Q11 | Medium, defensive headers absent | An early firewall denial lacked CSP and no-store headers. | Moved `SecurityHeadersMiddleware` outside short-circuiting middleware in `backend/settings.py`. | `rejected_request_has_protective_headers` | Fixed |
| Q12 | Medium, audit loss invisible | Failed event writes emitted no operational signal. | `api/models.py log_audit` now emits a generic error. `api_exception_handler` also avoids exception contents. | `audit_sink_failure_is_visible_without_details`, `api_exception_handler_hides_unexpected_exception_details` | Detection fixed, durability limited |
| Q13 | High, console traffic retained | AF_PACKET retained both directions on the console port. IPv6 extensions hid ports and fresh settings ignored the configured port. | Backend-specific filtering, fixed offsets and constant singleton port. `api/capture.py _excluded`, `api/dissector.py dissect_raw_packet`, `ParanoiaSettings.get_solo` | `raw_socket_policy`, `ipv6_console_and_extensions`, `console_port_on_first_use` | Fixed for tested types |
| Q14 | High, capture scope broader than requested | Without tcpdump a TCP filter still admitted UDP. | The fallback ignored BPF. `CaptureEngine._start`, `_capture` and `_append_packet` apply supported protocol filters and refuse unsupported fallback. | `fallback_never_broadens_capture` | Fixed |
| Q15 | High, credentials visible | Nonstandard authorization schemes, standalone bearer and escaped JSON values survived masking. Binary replacements changed lengths. | Narrow expressions and variable-width byte replacement. `api/dissector.py redact_sensitive_bytes` and `dissect_raw_packet` mask wire bytes at fixed width and decode sanitized content. | `all_packet_surfaces` including cookie, password and export | Fixed for tested representations |
| Q16 | High, split credential exposed | An in-order TCP continuation remained in the second frame. | Per-frame matching lacked context. `CaptureEngine._mask_continuation` carries a bounded sanitized prefix. `follow_stream` masks again on contiguous data. | `split_tcp_credential` | Passed for contiguous case |
| Q17 | High, live policy stale | Enabling masking left prior data readable and resizing had no immediate effect. | Worker kept start-time settings. `CaptureEngine.save_settings` reprocesses buffered frames, updates policy and stops incompatible adapters. `ParanoiaSettings.jsx` reports restart needs. | `live_privacy_and_resize` | Fixed |
| Q18 | High, inconsistent capture state | Duplicate starts replaced workers. Startup and worker exceptions left running state behind. Bind failure leaked a socket. | `CaptureEngine.start`, `stop`, `_finish`, `_run_loop`, `_run_af_packet` serialize transitions, wait for the prior worker and clean resources. | `duplicate_actions_restart_and_readers`, `start_failure_rolls_back`, `failed_worker_leaves_stopped_state`, `bind_failure_closes_socket` | Fixed |
| Q19 | High, incorrect frame interpretation | Linux cooked captures were parsed as raw IPv4. Nanosecond timestamps used the microsecond divisor. | `CaptureEngine._run_tcpdump` and `dissect_raw_packet` handle PCAP byte order, link type and timestamp precision. `build_pcap_bytes` preserves homogeneous link types. | `piped_capture_contract`, `pcap_link_type_preserved_and_mixing_refused` | Fixed |
| Q20 | High, incorrect stream contents | TCP previews truncated, duplicated and misordered bytes. Initial repair also merged alternating turns. | `CaptureEngine.follow_stream` reads stored sanitized payloads, orders per direction, trims overlap and keeps peer turns. | `tcp_direction_sequence_retransmit_and_long_data`, `tcp_interleaved_turns` | Fixed for tested streams |
| Q21 | Medium, UDP boundaries wrong | Empty datagrams disappeared, padding became data and long datagrams were shortened. | Unbounded frame slices and 512-byte previews. `dissect_raw_packet` respects IP and UDP lengths. `follow_stream` emits one entry per datagram. | `udp_boundaries_directions_empty_and_padding` | Fixed |
| Q22 | Medium, wrong protocol matches | Raw IPv6 was treated as IPv4, noninitial fragments produced ports and protocol-specific filters matched other layers. | `dissect_raw_packet` checks version and fragment offset. `api/filters.py _extract_field` and `_compare` scope fields and compare all endpoints for inequality. | `raw_ipv6_and_mixed_filters`, `noninitial_fragment_is_not_a_transport_header` | Fixed |
| Q23 | Medium, invalid filters accepted | Broken operators, quotes and unknown bare protocols could validate. Compact comparisons failed. | Greedy word tokens and permissive primaries in `api/filters.py _TOKEN_SPEC` and `_DisplayParser` | `reject_bad_expression`, `display_filter_payloads_do_not_execute_or_crash` | Fixed for tested grammar |
| Q24 | Medium, inflated DNS observations | A query and reply were counted as two queries. | `CaptureEngine.analytics` counted every qname. Now checks message kind and question count. | `dns_query_totals_exclude_replies` | Fixed |
| Q25 | Medium, SNI missing | The TLS test passed on a Client Hello without checking its server name. The fixture name was missing. | Wrong extension offsets in `api/dissector.py _parse_tls`. Reads length fields and validates candidate bytes. | `tls_sni_is_decoded` | Fixed for fixture |
| Q26 | Medium, telemetry lost or misleading | Absent counters raised errors, unknown link state was shown as up and IPv6 addresses were truncated or omitted. | `list_interfaces`, `DashboardView`, `Dashboard.jsx` and `InterfacesSockets.jsx` handle missing values and render IPv6. | `partial_interface_data_and_refresh`, `unavailable_network_counters`, `interfaces_contract` | API passed |
| Q27 | High, inconsistent deployment | Two processes would own separate rings. Docker build also initialized runtime secrets during collection. | `Dockerfile` and `install.sh` now use one threaded worker. Docker collects with ephemeral /data. Added `.dockerignore`. | `container_has_single_ring_and_runtime_secrets`, `bash_install_configuration` | Static and dry run only |
| Q28 | High, incorrect origins and credential replacement | CLI HTTPS yes produced HTTP origins. Reinstallation could reset an existing password. Input passwords were echoed. | `install.sh` normalizes configuration, sends bootstrap input via stdin and initializes before serving. `init_admin.Command` adds an installer-only preserve option. | `bash_install_configuration`, `repeat_bootstrap_preserves_existing_account` | Dry run and management command passed |
| Q29 | Medium, incomplete Windows bootstrap | The Docker branch omitted environment and account preparation. Host mode lacked static collection. | `install.ps1` prepares both modes and checks native exits. `docker-compose.yml` propagates host and port. | `windows_install_uses_port_and_prepares_both_modes` | Static only |
| Q30 | Medium, iOS test misconfiguration | iOS capabilities requested Android automation. | `tests/conftest.py mobile_browser` chooses XCUITest for iOS. | `mobile_driver_configuration` | Offline capabilities passed |
| Q31 | Medium, misleading audit on failure | A socket read exception was logged as a normal stop during cleanup. | `CaptureEngine._run_loop` now owns worker termination and error classification. | `socket_read_failure_closes_and_audits_once` | Fixed |

The findings use failing pre-fix checks or the static evidence noted in the table. Some assertions in grouped cases were reached only after the first failure was repaired. Q27 and Q29 use configuration evidence because container, service and Windows execution were unavailable. Q01 used the failing production build and existing browser tests. Q20 and Q31 include failures found while reviewing the changes. PCAP mixing, quiet-read timeout cleanup and exception-log minimization were additional safeguards. There was no live reproduction of a silent interface or real subprocess deadline.

## 3. Security matrix

`test_fresh_install_and_independent_switches` starts with no settings row, performs setup, checks each default explicitly, changes each switch both ways via PUT, rereads the database and GET, verifies the other eleven and checks the audit actor and changed field. Results below refer to the isolated checks.

| Control | Fresh | Enforcement | Additional test reference | Result |
|---|---|---|---|---|
| enforce_auth | On | `ParanoiaAuthPermission`, administrative view requirement | `protected_read_endpoints_require_authentication`, `protected_write_endpoints_require_authentication`, `optional_telemetry_preserves_account_controls` | Passed |
| require_totp_if_configured | On | `AuthLoginView`, `verify_totp`, `TotpSetupView` | `complete_admin_security_and_capture_journey`, `repeated_totp_setup_preserves_factor`, `lockout_and_second_factor_opt_out` | Passed |
| idle_auto_lock | On, 15 min | `valid_session`, status, passive polling | `exact_idle_boundary_purges_session`, `idle_toggle_and_active_refresh` | Passed at 899 and 900 seconds |
| session_ip_ua_binding | On | `valid_session`, `ip_prefix`, `ua_fingerprint` | `status_enforces_binding`, `lockout_recovery_and_session_binding_journey` | Passed |
| bruteforce_lockout | On, 5 failures, 15 min | `AuthLoginView`, `_record_failure` | `five_failures_and_new_window`, `lockout_and_second_factor_opt_out` | Passed for password and TOTP |
| exclude_management_traffic | On | effective BPF, `_excluded`, fallback | `raw_socket_policy`, `ipv6_console_and_extensions`, `piped_capture_contract`, `fallback_telemetry_skips_management_and_ipv6` | Passed with doubles |
| redact_payloads | On | `redact_sensitive_bytes`, `_mask_continuation`, `follow_stream` | `all_packet_surfaces`, `split_tcp_credential`, `selection_filter_refresh_and_eviction`, `live_privacy_and_resize` | Passed for fixtures |
| memory_only_buffer | On | bounded deque, tcpdump stdout, byte serializer | `ring_and_export_are_in_memory`, `piped_capture_contract` | Passed for application writes. Off persists and remains RAM-only. |
| disable_pcap_export | On | `CaptureExportPcapView` | `blocked_export_audited_and_read_only_log`, `pcap_export_policy_and_headers`, end-to-end export | Passed, including permitted download |
| strict_bpf_validation | On | `validate_bpf_filter`, argv and shell=False | `bpf_validation_cases`, `capture_command_injection_is_rejected`, `subprocess_never_enables_a_shell`, `start_without_management_exclusion` | Passed |
| disable_promiscuous_mode | On | tcpdump -p, raw socket without membership request | `piped_capture_contract`, `raw_socket_policy` | Passed with doubles |
| mask_process_names | On | `SocketsView` | `sockets_masking_and_unmasking`, `sockets_reports_os_restrictions` | Passed |

The existing CSRF, CORS, cookie, proxy, allowlist, host, CSP, cache, rate-limit and local static checks ran. HTTPS deployment checks used explicit production flags and the Host test used an explicit allowlist. Framework throttling is disabled globally by the repository in pytest. The scoped rate test re-enables it on the login view using the actual client, middleware and session authentication.

## 4. Verification

| Check | Baseline | Final |
|---|---|---|
| Configured pytest paths | 276 collected, 269 passed, 4 failed, 3 skipped | 352 collected, 349 passed, 0 failed, 3 skipped in 64.28 s |
| Backend statement coverage | 1,453 / 1,502, **96.74%** | 1,701 / 1,758, **96.76%**, above unchanged 80% gate |
| Frontend | npm ci and lint passed. Vite failed on the missing client. | npm ci, lint and production build passed. Vite transformed 1,818 modules. |
| Selenium | Four timeouts without a working SPA | Six passed, including real session storage and a mobile-sized Chrome viewport |
| Legacy `api/tests.py` | Outside pytest.ini testpaths | Eight passed separately, excluded from the above counts |
| Allure | Baseline used explicit coverage options without attachments | 352 result files, 349 passed and 3 skipped, zero attachments. Checked for representative dummy secret and packet markers. |
| Static and deployment | No separate supplied reports | AST checks, Bandit at the project's medium severity and confidence selection, Django HTTPS check, migration drift, Bash syntax, pip check and diff whitespace check passed |

The badge rounds to 97%. The measured figures above use pytest-cov with the repository's exclusions, covering `api` and `backend`. No frontend coverage metric or JS test runner is configured. The final distribution by directory was 203 unit, 44 API, 2 end-to-end, 6 UI, 92 security and 2 mobile configuration passes. Two Appium browser checks and the optional dependency audit were skipped. Directory counts avoid double counting multiple markers.

The local toolchain was Python 3.14.10, Django 6.0.11, DRF 3.18.3, pytest 9.2.0, pytest-cov 7.1.0, Allure pytest 2.16.2, Selenium 4.55.0, Chrome for Testing and ChromeDriver 159.0.8154.112, Appium client 6.7.12, Node 24.24.0, npm 11.6.2, Vite 7.3.6, React 19.2.8 and Tailwind 4.3.3. Requirements allow Django 5.2 through 6.0. Docker specifies Python 3.13 and Node 22. Those other versions were not exercised.

### Reproductions and test quality

- The baseline ran in a temporary venv with synthetic OS data and a raw socket double loaded via `PYTHONPATH="$Q:." pytest -p isolated -o addopts="" --cov=api --cov=backend --cov-report=term-missing --cov-fail-under=80 --tb=line -q -rs`. The unmodified tests mocked only executable discovery on several paths. Without isolation they could have opened AF_PACKET. The shared fixture now provides those boundaries in the repository.
- The initial control group had 14 failures out of 18, then 85 focused session, security and API checks passed. Both new UI workflows failed on the old UI after the client was restored. The telemetry and identity checks failed 3 of 3 before correction. The packet and selected display-validation run had 19 failures out of 22. The initial adapter run had 12 failures out of 15, with a further failing fallback test. All six initial installer checks failed. Later paired regressions caught live-page selection and IPv6 extensions, then stream turn order and read-error audit classification. These are overlapping development runs.
- Replaced broad success checks with exact filter rejection, frozen TOTP windows, a valid-format wrong factor outside the active window, scoped throttling through the real request path, exact NIC counters, actual fallback output, and a persisted switch round trip. Corrected an IPv4 fixture whose declared length excluded the asserted body. Replaced protocol alias assertions that expected cross-layer matches with positives and negatives against decoded packets.
- Removed the signed-cookie override and screenshot capture from the browser workflow. The new inspector test samples the selected row, frame number, hex and ASCII together, compares them with the retained packet, checks the dummy value and neighboring host, filters to the second packet, refreshes and forces eviction. Browser waits are explicit. The test fixture omits binary and password parameters from Allure.
- The sandbox launcher lacked bubblewrap. Approved commands used disposable data, secrets, home and temporary directories. The execution environment reset during an early full run and an automatic review reported a temporary usage limit. Subsequent approvals succeeded. Dependencies were restored and final results come from a completed rerun. No result from the interrupted run was counted.
- The baseline reported 97 warnings about missing static output. The checkout mount rejected Django file locking during ordinary collectstatic with errno 38. Collection succeeded for 159 files using a temporary settings module with only STATIC_ROOT redirected, followed by copying generated assets into the previously empty local static output. This was an environment limitation.

### Commands and reruns

The following reproduces the final checks from the repository root with Git, a supported Node/npm and a local Chrome/driver available. The final run used the isolated Chrome executable via `TIMETRAVEL_CHROME` and matching driver via `SE_CHROMEDRIVER`. Networked vulnerability auditing was left off. The baseline and focused runs used temporary output and explicit pytest options. Use an empty results directory to keep runs separate.

```bash
export Q="$(mktemp -d)"
mkdir "$Q/data" "$Q/tmp" "$Q/home"
export TIMETRAVEL_DATA_DIR="$Q/data" TIMETRAVEL_SECRETS_DIR="$Q/data/.secrets"
export TMPDIR="$Q/tmp" HOME="$Q/home" SE_OFFLINE=true SE_AVOID_STATS=true
export NO_PROXY=localhost,127.0.0.1 npm_config_audit=false npm_config_fund=false
unset RUN_DEPENDENCY_AUDIT TIMETRAVEL_MOBILE_URL APPIUM_SERVER_URL
python3 -m venv "$Q/venv"
. "$Q/venv/bin/activate"
pip install -r requirements-dev.txt
python -m pip check
(cd frontend && npm ci && npm run lint && npm run build)
bash -n install.sh
DJANGO_HTTPS=1 DJANGO_SSL_REDIRECT=1 DJANGO_ALLOWED_HOSTS=localhost python manage.py check --deploy --fail-level WARNING
python manage.py makemigrations --dry-run --check --noinput
printf '%s\n' 'from backend.settings import *' "STATIC_ROOT = DATA_DIR / 'staticfiles'" > "$Q/qa_settings.py"
PYTHONPATH="$Q:." python manage.py collectstatic --settings=qa_settings --noinput
mkdir -p staticfiles
cp -R "$Q/data/staticfiles/." staticfiles/
python -m pytest -o addopts="" --tb=no -q tests/unit/test_capture_policy.py tests/unit/test_packet_contract.py
python -m pytest --tb=no -rs --allure-no-capture
cat > "$Q/isolated.py" <<'PY'
import pytest
@pytest.fixture(autouse=True)
def synthetic_host(monkeypatch):
    from tests.conftest import synthetic_host as host
    host.__wrapped__(monkeypatch)
PY
PYTHONPATH="$Q:." python -m pytest -p isolated -o addopts="" --tb=no -q api/tests.py
git diff --check
```

An independent repeat with `COVERAGE_FILE="$Q/.coverage" python -m pytest --tb=no -rs --allure-no-capture --alluredir="$Q/recheck"` returned the same counts and coverage in 64.06 s. I copied that database back and ran `coverage xml -o coverage.xml`. The [Allure results](allure-results/), [coverage XML](coverage.xml) and `.coverage` are ignored local artifacts. A local Allure CLI can display them with `allure serve allure-results`.

### Blocked or optional checks

- The two Appium tests require a local server, matching driver and disposable emulator with connectivity to the test server. In a separate shell start `appium --address 127.0.0.1 --port 4723`. Use the Android emulator host alias below, or the iOS simulator loopback on a Mac. Set APPIUM_DEVICE to the actual local simulator name. The target must be the isolated pytest server.
- PowerShell and Docker were absent. Commands below check PowerShell parsing and Compose configuration and build without deploying. A real Windows installation, Linux service execution, host networking, actual TLS termination and privileged capture remain outside this run. Keep system service and privileged adapter exercises in a separately authorized lab.
- The dependency audit contacts an external database. Its command is shown for an explicit opt-in only. No dependency vulnerability verdict was inferred from Bandit or pip check.

```bash
APPIUM_PLATFORM=Android APPIUM_BROWSER=Chrome APPIUM_DEVICE="Android Emulator" TIMETRAVEL_MOBILE_URL=http://10.0.2.2:8765 python -m pytest --liveserver=127.0.0.1:8765 tests/mobile -m mobile --no-cov --allure-no-capture
APPIUM_PLATFORM=iOS APPIUM_BROWSER=Safari APPIUM_DEVICE="iPhone Simulator" TIMETRAVEL_MOBILE_URL=http://127.0.0.1:8765 python -m pytest --liveserver=127.0.0.1:8765 tests/mobile -m mobile --no-cov --allure-no-capture
python -m pytest tests/security/test_installation.py --no-cov --allure-no-capture
pwsh -NoProfile -Command '[void][scriptblock]::Create((Get-Content -Raw ./install.ps1))'
mkdir -p "$Q/compose"
cp docker-compose.yml "$Q/compose/"
touch "$Q/compose/.env"
docker compose -f "$Q/compose/docker-compose.yml" config --quiet
docker build --tag timetravel-qa:local .
# Only with explicit network-audit approval
RUN_DEPENDENCY_AUDIT=1 python -m pytest -m security_tools --no-cov --allure-no-capture
```

## 5. Remaining risks and product decisions

- The application uses one process and four threads for one shared RAM ring. Multiple independent workers or replicas require a coordinated capture service. An identical active start is idempotent. Explicit adapter policy changes stop an active capture, with a restart notice. The browser requests the latest 250 matches. Default API pagination is unchanged.
- Enabling redaction masks retained data again. Disabling masking cannot restore previously masked bytes. Enabling management exclusion removes matching buffered frames. Memory-only off persists, but there is no disk backend. Confirm whether an off-state storage feature is desired. Download permission remains separate. Classic PCAP cannot describe mixed link types in one file, so a mixed export returns 409. Redaction preserves byte count but does not recompute transport checksums.
- Redaction covers tested cleartext patterns. The per-direction TCP context is bounded to 512 sanitized bytes and requires continuity. Missing, reordered or very long split credentials, unusual encodings, encrypted content, tunneling, packet loss and five-tuple reuse need further validation. Streams are best-effort within the ring. The degraded OS socket fallback synthesizes IPv4 frames. It does not provide complete IPv6 traffic or full BPF semantics.
- Locking is validated on requests, including passive polling. The database row is flushed on detection. No background session sweeper was added. The existing five-second activity-write coalescing remains. The optional CLI token remains opt-in. Administrative settings require authorization even with open telemetry. Confirm this interpretation of the auth toggle before release.
- The audit API is read-only. Failed inserts raise a sanitized operational log message. There is no proof of tamper resistance against database administrators or of durable event delivery through storage failure.
- Review installer-generated environment values in an isolated deployment. The Bash installer writes a new .env. Existing account credentials survive reinstall. The CLI still displays a newly generated password once when none is provided, so avoid recording installer output. HTTPS flags assume a TLS endpoint. The standalone Django host default is permissive unless explicitly configured.
