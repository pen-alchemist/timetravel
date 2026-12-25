"""Shared pytest fixtures and Allure reporting hooks for the timetravel testing pyramid."""
import os
import socket
import struct
from types import SimpleNamespace

import allure
import psutil
import pytest
import requests
from selenium import webdriver
from selenium.common.exceptions import WebDriverException

from api.capture import CaptureEngine, capture_engine
from api.models import ParanoiaSettings


# ---------------------------------------------------------------------------
# Packet frame builder helpers & fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def synthetic_host(monkeypatch):
    """Use deterministic OS telemetry and deny raw sockets without touching live_server."""
    from api import capture

    io = SimpleNamespace(bytes_recv=2048, bytes_sent=1024, packets_recv=5, packets_sent=3, errin=0, dropin=0)
    monkeypatch.setattr(psutil, 'net_if_addrs', lambda: {'test0': []})
    monkeypatch.setattr(psutil, 'net_if_stats', lambda: {})
    monkeypatch.setattr(psutil, 'net_io_counters', lambda pernic=False: {'test0': io} if pernic else io)
    monkeypatch.setattr(psutil, 'net_connections', lambda kind: [])
    monkeypatch.setattr(psutil, 'virtual_memory', lambda: SimpleNamespace(used=10, total=100, percent=10))
    monkeypatch.setattr(psutil, 'cpu_percent', lambda interval: 5)
    monkeypatch.setattr(psutil, 'cpu_count', lambda logical: 4)

    def unavailable(*args):
        raise OSError('synthetic host')

    adapter = SimpleNamespace(**vars(capture.socket))
    adapter.socket = unavailable
    monkeypatch.setattr(capture, 'socket', adapter)
    monkeypatch.setattr(capture, 'shutil', SimpleNamespace(which=lambda name: None))


def pytest_make_parametrize_id(config, val, argname):
    if isinstance(val, bytes):
        return f'{argname}-{len(val)}-bytes'


@pytest.fixture(autouse=True)
def protect_allure_parameters(request):
    for name, value in getattr(getattr(request.node, 'callspec', None), 'params', {}).items():
        if isinstance(value, bytes) or (isinstance(value, dict) and 'password' in value):
            allure.dynamic.parameter(name, '[omitted]')


def build_eth(ethertype: int = 0x0800) -> bytes:
    return b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb' + struct.pack('!H', ethertype)


def build_ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, total, 1, 0, 64, proto, 0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return hdr + payload


def build_tcp(sport: int, dport: int, flags: int, payload: bytes) -> bytes:
    hdr = struct.pack('!HHIIHHHH', sport, dport, 1000, 2000, (5 << 12) | flags, 65535, 0, 0)
    return hdr + payload


def build_udp(sport: int, dport: int, payload: bytes) -> bytes:
    hdr = struct.pack('!HHHH', sport, dport, 8 + len(payload), 0)
    return hdr + payload


@pytest.fixture
def sample_http_frame() -> bytes:
    payload = b'GET /status HTTP/1.1\r\nHost: srv.local\r\nAuthorization: Bearer secretval\r\n\r\n'
    return build_eth(0x0800) + build_ipv4('192.168.1.10', '10.0.0.20', 6, build_tcp(50001, 80, 0x18, payload))


@pytest.fixture
def sample_dns_frame() -> bytes:
    dns_payload = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x07example\x03com\x00\x00\x01\x00\x01'
    return build_eth(0x0800) + build_ipv4('10.0.0.5', '8.8.8.8', 17, build_udp(53000, 53, dns_payload))


@pytest.fixture
def sample_tls_frame() -> bytes:
    sni_blob = b'\x00\x00\x00\x0e\x00\x0c\x00\x00\x09srv.local'
    tls_payload = b'\x16\x03\x03\x00\x20\x01\x00\x00\x1c' + sni_blob
    return build_eth(0x0800) + build_ipv4('10.0.0.5', '10.0.0.9', 6, build_tcp(44444, 443, 0x18, tls_payload))


@pytest.fixture
def sample_icmp_frame() -> bytes:
    return build_eth(0x0800) + build_ipv4('10.0.0.1', '10.0.0.2', 1, b'\x08\x00\x00\x00\x00\x01\x00\x01')


@pytest.fixture
def sample_arp_frame() -> bytes:
    arp_payload = (
        struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1)
        + b'\x11' * 6
        + socket.inet_aton('10.0.0.1')
        + b'\x00' * 6
        + socket.inet_aton('10.0.0.2')
    )
    return build_eth(0x0806) + arp_payload


@pytest.fixture
def sample_ipv6_frame() -> bytes:
    ipv6_hdr = (
        struct.pack('!IHBB', 0x60000000, 20, 6, 64)
        + socket.inet_pton(socket.AF_INET6, '::1')
        + socket.inet_pton(socket.AF_INET6, '::1')
    )
    return build_eth(0x86DD) + ipv6_hdr + build_tcp(1234, 443, 0x02, b'')


# ---------------------------------------------------------------------------
# Backend / Auth / Capture fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def paranoia_defaults(db):
    """Ensure ParanoiaSettings singleton exists with all defaults active."""
    return ParanoiaSettings.get_solo()


@pytest.fixture
def admin_credentials() -> dict:
    return {'username': 'netadmin', 'password': 'ParanoiaPassword123!'}


@pytest.fixture
def fresh_capture_engine():
    """Provide an isolated CaptureEngine and clean up the global engine on exit."""
    eng = CaptureEngine()
    yield eng
    eng.stop()
    eng.clear()
    capture_engine.stop()
    capture_engine.clear()


@pytest.fixture
def authenticated_api_client(db, admin_credentials):
    """DRF client with a real first-run session and isolated database."""
    from rest_framework.test import APIClient

    client = APIClient()
    client.get('/api/health/')
    response = client.post('/api/auth/setup/', data=admin_credentials, format='json')
    assert response.status_code == 200
    yield client
    capture_engine.stop()
    capture_engine.clear()
    client.cookies.clear()


@pytest.fixture
def api_session(live_server):
    """Provide a requests.Session bound to live_server with a CSRF header helper."""
    session = requests.Session()
    session.base_url = live_server.url
    session.csrf_headers = lambda: (
        {'X-CSRFToken': session.cookies.get('tt_csrf', '')}
        if session.cookies.get('tt_csrf') else {}
    )
    yield session
    capture_engine.stop()
    capture_engine.clear()
    session.close()


# ---------------------------------------------------------------------------
# Browser and mobile fixtures. Do not attach packet views or credentials.
def _create_headless_driver():
    chrome_opts = webdriver.ChromeOptions()
    if os.environ.get('TIMETRAVEL_CHROME'):
        chrome_opts.binary_location = os.environ['TIMETRAVEL_CHROME']
    chrome_opts.add_argument('--disable-background-networking')
    chrome_opts.add_argument('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost')
    chrome_opts.add_argument('--headless=new')
    chrome_opts.add_argument('--no-sandbox')
    chrome_opts.add_argument('--disable-dev-shm-usage')
    chrome_opts.add_argument('--window-size=1440,900')

    edge_opts = webdriver.EdgeOptions()
    edge_opts.add_argument('--headless=new')
    edge_opts.add_argument('--no-sandbox')
    edge_opts.add_argument('--window-size=1440,900')

    for factory in (
        lambda: webdriver.Chrome(options=chrome_opts),
        lambda: webdriver.Edge(options=edge_opts),
    ):
        try:
            return factory()
        except WebDriverException:
            continue
    return None


@pytest.fixture
def headless_browser():
    """Headless Chrome/Edge WebDriver fixture."""
    if os.environ.get('SKIP_SELENIUM') == '1':
        pytest.skip('SKIP_SELENIUM=1')
    driver = _create_headless_driver()
    if not driver:
        pytest.skip('No headless Chrome or Edge WebDriver available in this environment.')
    yield driver
    capture_engine.stop()
    capture_engine.clear()
    driver.quit()


@pytest.fixture
def mobile_browser():
    """Appium Mobile Web driver fixture; skips cleanly when no Appium server is running."""
    from appium import webdriver as appium_webdriver
    from appium.options.android import UiAutomator2Options
    from appium.options.ios import XCUITestOptions

    appium_url = os.environ.get('APPIUM_SERVER_URL', 'http://127.0.0.1:4723')
    try:
        r = requests.get(f'{appium_url}/status', timeout=2)
        if r.status_code != 200:
            pytest.skip(f'Appium server unhealthy at {appium_url}')
    except Exception:
        pytest.skip(f'Appium server not running at {appium_url}; skipping mobile web tests.')

    ios = os.environ.get('APPIUM_PLATFORM', 'Android').lower() == 'ios'
    options = XCUITestOptions() if ios else UiAutomator2Options()
    options.browser_name = os.environ.get('APPIUM_BROWSER', 'Safari' if ios else 'Chrome')
    options.device_name = os.environ.get('APPIUM_DEVICE', 'iPhone Simulator' if ios else 'Android Emulator')
    driver = appium_webdriver.Remote(appium_url, options=options)
    try:
        yield driver
    finally:
        driver.quit()
