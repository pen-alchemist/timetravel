"""Browser UI tests using Selenium WebDriver against the built SPA."""
from unittest.mock import patch

import allure
import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


@allure.epic('Web UI')
@allure.feature('Wireshark Inspector & Paranoia Settings')
@allure.severity(allure.severity_level.CRITICAL)
@pytest.mark.ui
@pytest.mark.django_db(transaction=True)
def test_setup_capture_and_paranoia_settings_ui(live_server, headless_browser, admin_credentials):
    wait = WebDriverWait(headless_browser, 15)

    with allure.step('Open application and complete first-run admin setup'):
        headless_browser.get(live_server.url)
        user_input = wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, 'input[autocomplete="username"]')))
        pass_input = headless_browser.find_element(By.CSS_SELECTOR, 'input[type="password"]')
        user_input.clear()
        user_input.send_keys(admin_credentials['username'])
        pass_input.send_keys(admin_credentials['password'])
        headless_browser.find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()

    with allure.step('Verify dashboard loads with Paranoia 12/12 badge'):
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'body'), 'Paranoia 12/12'))

    with allure.step('Navigate to Packet Capture and run Start/Stop'):
        with patch('api.capture.shutil.which', return_value=None):
            headless_browser.find_element(By.LINK_TEXT, 'Packet Capture').click()
            wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Packet Capture'))
            headless_browser.find_element(By.XPATH, "//button[contains(., 'Start')]").click()
            wait.until(EC.presence_of_element_located((By.XPATH, "//button[contains(., 'Stop')]")))
            headless_browser.find_element(By.XPATH, "//button[contains(., 'Stop')]").click()

    with allure.step('Navigate to Paranoia Settings and verify 12+ switches'):
        headless_browser.find_element(By.LINK_TEXT, 'Paranoia Settings').click()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Paranoia Settings'))
        switches = wait.until(EC.presence_of_all_elements_located((By.CSS_SELECTOR, 'button[role="switch"]')))
        assert len(switches) == 13
        assert [s.get_attribute('aria-checked') for s in switches] == ['true'] * 12 + ['false']
        switches[11].click()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'body'), '11 / 12'))
        headless_browser.refresh()
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'body'), '11 / 12'))
        saved = headless_browser.find_elements(By.CSS_SELECTOR, 'button[role="switch"]')
        assert [s.get_attribute('aria-checked') for s in saved] == ['true'] * 11 + ['false', 'false']

    with allure.step('Lock session and verify login gate returns'):
        headless_browser.find_element(By.XPATH, "//button[contains(., 'Lock')]").click()
        wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, 'input[type="password"]')))
