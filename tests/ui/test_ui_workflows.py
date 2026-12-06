import time
from unittest.mock import patch

import pytest
from django.contrib.auth.hashers import make_password
from django.test import override_settings
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from api.capture import capture_engine
from api.models import AdminAccount


pytestmark = [pytest.mark.ui, pytest.mark.django_db(transaction=True)]


def _submit_login(driver, wait, username, password):
    username_input = wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, 'input[autocomplete="username"]')))
    username_input.clear()
    username_input.send_keys(username)
    password_input = driver.find_element(By.CSS_SELECTOR, 'input[type="password"]')
    password_input.clear()
    password_input.send_keys(password)
    driver.find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()


def _create_account(credentials):
    AdminAccount.objects.create(
        username=credentials['username'],
        password_hash=make_password(credentials['password']),
    )


def test_invalid_login_then_successful_login(live_server, headless_browser, admin_credentials):
    _create_account(admin_credentials)
    wait = WebDriverWait(headless_browser, 15)
    headless_browser.get(live_server.url)

    _submit_login(headless_browser, wait, admin_credentials['username'], 'wrong-password')
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'body'), 'Access denied'))
    assert 'Invalid credentials.' in headless_browser.page_source
    assert headless_browser.find_elements(By.CSS_SELECTOR, 'input[type="password"]')

    _submit_login(headless_browser, wait, admin_credentials['username'], admin_credentials['password'])
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))
    assert headless_browser.find_element(By.LINK_TEXT, 'Dashboard')


def test_all_navigation_routes_and_not_found(live_server, headless_browser, admin_credentials):
    _create_account(admin_credentials)
    wait = WebDriverWait(headless_browser, 15)
    headless_browser.get(live_server.url)
    _submit_login(headless_browser, wait, admin_credentials['username'], admin_credentials['password'])
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))

    for link, heading in (
        ('Interfaces & Sockets', 'Interfaces & Sockets'),
        ('Traffic Analytics', 'Traffic Analytics'),
        ('Audit Log', 'Security Audit Log'),
        ('Paranoia Settings', 'Paranoia Settings'),
    ):
        headless_browser.find_element(By.LINK_TEXT, link).click()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), heading))

    headless_browser.get(f'{live_server.url}/route-that-does-not-exist')
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), '404'))
    headless_browser.find_element(By.LINK_TEXT, 'Back to dashboard').click()
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))


@override_settings(SESSION_ENGINE='django.contrib.sessions.backends.signed_cookies')
def test_packet_details_filters_stream_and_export_feedback(
        live_server, headless_browser, admin_credentials, sample_http_frame):
    _create_account(admin_credentials)
    wait = WebDriverWait(headless_browser, 15)
    headless_browser.get(live_server.url)
    _submit_login(headless_browser, wait, admin_credentials['username'], admin_credentials['password'])
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))

    with patch('api.capture.shutil.which', return_value=None):
        headless_browser.find_element(By.LINK_TEXT, 'Packet Capture').click()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Packet Capture'))
        headless_browser.find_element(By.XPATH, "//button[contains(., 'Start')]").click()
        wait.until(EC.presence_of_element_located((By.XPATH, "//button[contains(., 'Stop')]")))
        capture_engine._append_packet(sample_http_frame, time.time(), redact=True)

        row = wait.until(EC.element_to_be_clickable((By.XPATH, "//tbody/tr[contains(., 'HTTP')]")))
        row.click()
        follow = wait.until(EC.element_to_be_clickable((By.XPATH, "//button[contains(., 'Follow Stream')]")))
        assert 'Payloads Redacted' in headless_browser.page_source
        follow.click()
        WebDriverWait(headless_browser, 30).until(EC.visibility_of_element_located(
            (By.XPATH, "//div[contains(@class, 'fixed')]//h3[normalize-space()='Follow Stream']"),
        ))
        assert 'secretval' not in headless_browser.page_source
        headless_browser.find_element(By.CSS_SELECTOR, '.fixed button').click()
        wait.until(EC.invisibility_of_element_located((By.CSS_SELECTOR, '.fixed')))

        headless_browser.find_element(By.XPATH, "//button[normalize-space()='DNS']").click()
        filter_input = headless_browser.find_element(By.CSS_SELECTOR, 'input[placeholder^="Apply display filter"]')
        assert filter_input.get_attribute('value') == 'dns'

        headless_browser.find_element(By.XPATH, "//button[contains(., '.pcap')]").click()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'body'), 'PCAP export is disabled'))
        headless_browser.find_element(By.XPATH, "//button[contains(., 'Stop')]").click()
