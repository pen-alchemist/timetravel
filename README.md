<p align="center">
  <img src="logo.png" alt="timetravel" width="380">
</p>

<h1 align="center">timetravel</h1>

<p align="center">
  <strong>Paranoia-hardened Wireshark clone in your browser for external server administration.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Django-6.0-092E20?style=flat-square&logo=django&logoColor=white" alt="Django">
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React">
  <img src="https://img.shields.io/badge/Coverage-97%25-10B981?style=flat-square" alt="Coverage">
  <img src="https://img.shields.io/badge/Paranoia_Mode-12%2F12_ON-059669?style=flat-square" alt="Paranoia Mode">
  <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="License">
</p>

---

**timetravel** lets you deploy a protected web-based packet inspector onto any Linux or Windows server (via Docker or native Host installation), open your server's domain or IP in a browser, authenticate through a paranoia-hardened gate, and inspect live server network traffic in a 3-pane Wireshark interface.

## Architecture

```mermaid
flowchart LR
    Browser["External Admin Browser"] -->|HTTPS / Session + CSRF + 2FA| Gate["Protected Web Face"]
    Gate --> FW["Paranoia Firewall & IP/UA Binding"]
    FW --> API["Django REST API"]
    API --> Engine["Capture Engine (tcpdump / AF_PACKET / Fallback)"]
    Engine --> NIC["Server NICs (eth0, lo, any)"]
    Engine --> Ring["Memory-Only Ring Buffer + Redactor"]
```

## Features

- **3-Pane Wireshark Inspector (`/capture`)**
  - **Packet List**: Color-coded live frames (`No.`, `Time`, `Source`, `Destination`, `Protocol`, `Length`, `Info`).
  - **Packet Details**: Collapsible protocol tree (`Frame`, `Ethernet II`, `ARP`, `IPv4`, `IPv6`, `TCP`, `UDP`, `ICMP`, `DNS`, `TLS` with SNI, `HTTP`).
  - **Packet Bytes**: 16-byte Hex + ASCII dump with inline redaction indicators.
  - **Display Filters**: Wireshark-style expression evaluator (`tcp and ip.src == 10.0.0.1`, `http`, `dns`, `tls`, `frame.len > 100`, `tcp.flags.rst == 1`) with live syntax validation.
  - **Follow Stream**: Bidirectional TCP/UDP stream payload reconstruction.
- **Interfaces & Sockets (`/interfaces`)**: Real-time NIC RX/TX counters, IPv4/IPv6/MAC/MTU details, and active OS socket table.
- **Traffic Analytics (`/analytics`)**: Protocol hierarchy breakdown, top IP conversations, observed DNS queries, and packet length distribution.
- **Security Audit Log (`/audit`)**: Immutable trail of authentication events, capture sessions, PCAP export blocks, and paranoia setting changes.

## Paranoia Security Model (All 12 Controls ON by Default)

Every security control in **Paranoia Settings (`/settings`)** is **enabled by default** and can be toggled individually if your environment requires it:

| Control | Default | Protection |
| --- | :---: | --- |
| `enforce_auth` | **ON** | Blocks all telemetry and capture endpoints without an authenticated session |
| `require_totp_if_configured` | **ON** | Enforces RFC 6238 6-digit TOTP 2FA on login when enabled |
| `idle_auto_lock` | **ON** | Locks and purges inactive sessions after 15 minutes |
| `session_ip_ua_binding` | **ON** | Terminates session immediately on client IP prefix or User-Agent mismatch |
| `bruteforce_lockout` | **ON** | Locks client IP after 5 failed login attempts |
| `exclude_management_traffic` | **ON** | Automatically excludes the web console port from packet captures |
| `redact_payloads` | **ON** | Masks `Authorization`, `Cookie`, `Set-Cookie`, `Bearer`, and `password=` in layers & hex |
| `memory_only_buffer` | **ON** | Keeps captured packets strictly in RAM; never writes PCAPs to disk |
| `disable_pcap_export` | **ON** | Blocks `.pcap` downloads from the web UI |
| `strict_bpf_validation` | **ON** | Enforces allowlist validation on BPF filters; zero shell invocation |
| `disable_promiscuous_mode` | **ON** | Captures host-addressed traffic without putting NICs in promiscuous mode |
| `mask_process_names` | **ON** | Hides local PIDs and process names in the Sockets view |

### Capture and session behavior

- Keep one application worker per inspector. Threads share the RAM ring. Separate worker processes have separate rings. Starting the same active capture twice leaves the worker running.
- The web inspector shows the latest 250 matches. API clients can request this behavior with `latest=1`. Existing offset pagination still starts at the oldest match. Use `packet_id` for identity because Clear resets frame numbering.
- Enabling redaction also masks retained frames. Switching it off cannot recover masked bytes. Enabling console exclusion removes matching frames. Changes to console port, exclusion, promiscuity, strict BPF policy or maximum duration stop an active capture. Start it again to apply the new adapter options.
- Without tcpdump, capture supports an empty filter or one of `tcp`, `udp`, `ip`, `ip6`, `icmp`, `icmp6` and `arp`. More complex filters require tcpdump. The degraded fallback synthesizes IPv4 telemetry. Classic PCAP export requires a single link type in the ring.
- The memory-only preference is persisted. This version always keeps the ring in RAM. Download permission is a separate control. Treat exports as sensitive because pattern matching cannot guarantee removal of every credential, particularly with incomplete or out-of-order captures.
- Automatic browser refreshes do not count as activity. The server checks inactivity and binding on protected requests and session status. Disabling authentication for telemetry still requires administrative authorization to edit settings or manage credentials.

## Quick Start (Server Deployment)

Run the customized installer on your server and select **Docker** or **Host** mode:

```bash
chmod +x install.sh
./install.sh
```

Non-interactive example:

```bash
# Docker mode (uses network_mode: host + CAP_NET_RAW / CAP_NET_ADMIN)
./install.sh --mode docker --domain net.example.com --port 8000 --https yes

# Native Host mode (creates .venv, builds SPA, configures systemd service)
./install.sh --mode host --domain 203.0.113.10 --port 8000 --https no
```

Windows (development / host):

```powershell
.\install.ps1 -Mode host -BindHost 127.0.0.1 -Port 8000
```

Open `http(s)://<your-domain-or-ip>:8000` in your browser and sign in with the generated credentials (or complete the first-run web setup).

Run the installer from a private terminal. A generated password is shown once on account creation. Reinstalling with the same username preserves that account's credentials. The Bash installer writes .env from its options. HTTPS mode expects a TLS endpoint. Docker builds use BuildKit for temporary build-time storage.

## Testing Pyramid & Coverage

The test suite uses **pytest** with function-based tests, shared fixtures ([tests/conftest.py](tests/conftest.py)), and **Allure** reporting. Backend statement coverage is enforced at **80%** in `pytest.ini`.

| Layer | Marker | Location | Tooling |
| --- | --- | --- | --- |
| **Unit Tests** | `unit` | `tests/unit/` | `pytest`, `unittest.mock`, protocol/parser/capture/security edge cases |
| **API Tests** | `api` | `tests/api/` | DRF `APIClient` contracts plus `requests.Session` + `live_server` real HTTP |
| **UI Tests** | `ui` | `tests/ui/` | Selenium headless Chrome/Edge, full navigation and packet inspector workflows |
| **Mobile Web Tests** | `mobile` | `tests/mobile/` | Appium Android Chrome / iOS Safari and responsive layout checks |
| **End-to-End Tests** | `e2e` | `tests/e2e/` | Auth + TOTP + capture + export + audit, lockout recovery, session hijacking |
| **Static Security** | `security_static` | `tests/security/` | AST policy checks, Django deployment checks, Bandit, optional pip-audit |
| **Dynamic Security** | `security_dynamic` | `tests/security/` | CSRF, CORS, cookies, headers, injection, proxy/Host checks, throttling |

Install the complete local test toolchain and run the full suite with coverage and Allure results:

```bash
pip install -r requirements-dev.txt
pytest
# Optional: view interactive Allure report (requires Allure CLI)
allure serve allure-results
```

Run individual pyramid layers while developing:

```bash
pytest -m unit --no-cov
pytest -m api --no-cov
pytest -m security_dynamic --no-cov
pytest -m security_static --no-cov
pytest -m ui --no-cov
pytest -m e2e --no-cov
pytest -m mobile --no-cov
```

UI tests skip cleanly when Chrome/Edge is unavailable; set `SKIP_SELENIUM=1` to skip them explicitly. Mobile tests require a local Appium server and device/emulator. Bandit runs locally without network access. The dependency vulnerability audit is opt-in because it contacts the vulnerability database:

```bash
# bash
RUN_DEPENDENCY_AUDIT=1 pytest -m security_tools --no-cov
# PowerShell
$env:RUN_DEPENDENCY_AUDIT='1'; pytest -m security_tools --no-cov
```

For Selenium, build the SPA before starting pytest. Set `TIMETRAVEL_CHROME` to an alternate local Chrome executable if needed. The isolated test fixtures supply synthetic network counters, sockets and capture inputs. See [QA and verification report](QA_REPORT.md) for results, reruns and platform limits.

Frontend lint & production build:

```bash
cd frontend
npm ci
npm run lint
npm run build
```

## Project Layout

```text
backend/                 Django settings, ParanoiaFirewallMiddleware, SecurityHeadersMiddleware
api/                     REST views, CaptureEngine, dissector, display/BPF filters, TOTP, models
frontend/src/            React 19 + Tailwind v4 dark glassmorphism UI
tests/
  unit/                  Dissector, filters, security/TOTP, and capture engine unit tests
  api/                   Live HTTP API tests using requests
  ui/                    Headless browser UI tests using Selenium
  mobile/                Mobile web tests using Appium
  e2e/                   Full end-to-end security & capture workflow tests
  security/              Static and dynamic local security regression tests
install.sh / install.ps1 Docker and Host server installers
Dockerfile               Multi-stage production build (Node + Python + tcpdump/tshark)
docker-compose.yml       Host-networked container with NET_RAW & NET_ADMIN capabilities
```
