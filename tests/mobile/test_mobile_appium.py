"""Mobile Web UI tests using Appium (Android Chrome / Mobile Safari)."""
import os

import allure
import pytest
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


@allure.epic('Mobile Web')
@allure.feature('Responsive Login & Dashboard')
@pytest.mark.mobile
@pytest.mark.django_db(transaction=True)
def test_mobile_web_login_and_responsive_dashboard(live_server, mobile_browser, admin_credentials):
    target_url = os.environ.get('TIMETRAVEL_MOBILE_URL', live_server.url)
    wait = WebDriverWait(mobile_browser, 15)

    with allure.step('Open mobile web face and sign in'):
        mobile_browser.get(target_url)
        user_el = wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, 'input[autocomplete="username"]')))
        pw_el = mobile_browser.find_element(By.CSS_SELECTOR, 'input[type="password"]')
        user_el.clear()
        user_el.send_keys(admin_credentials['username'])
        pw_el.send_keys(admin_credentials['password'])
        mobile_browser.find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()

    with allure.step('Verify dashboard renders on mobile viewport'):
        wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))
        assert 'Paranoia' in mobile_browser.page_source


@allure.feature('Mobile driver configuration')
@pytest.mark.unit
@pytest.mark.parametrize('platform,browser,driver', [
    ('Android', 'Chrome', 'uiautomator2'), ('iOS', 'Safari', 'xcuitest'),
])
def test_mobile_driver_configuration(monkeypatch, platform, browser, driver):
    from unittest.mock import patch
    from tests.conftest import mobile_browser

    monkeypatch.setenv('APPIUM_PLATFORM', platform)
    monkeypatch.setenv('APPIUM_BROWSER', browser)
    with patch('requests.get') as status, patch('appium.webdriver.Remote') as remote:
        status.return_value.status_code = 200
        fixture = mobile_browser.__wrapped__()
        next(fixture)
        with pytest.raises(StopIteration):
            next(fixture)
        remote.return_value.quit.assert_called_once()
        caps = remote.call_args.kwargs['options'].to_capabilities()
        assert caps['platformName'] == platform
        assert caps['browserName'] == browser
        assert caps['automationName'].lower() == driver
