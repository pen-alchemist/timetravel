import os

import pytest
from django.contrib.auth.hashers import make_password
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from api.models import AdminAccount


pytestmark = [pytest.mark.mobile, pytest.mark.django_db(transaction=True)]


def test_mobile_capture_controls_and_no_horizontal_page_overflow(live_server, mobile_browser, admin_credentials):
    AdminAccount.objects.create(
        username=admin_credentials['username'],
        password_hash=make_password(admin_credentials['password']),
    )
    target_url = os.environ.get('TIMETRAVEL_MOBILE_URL', live_server.url)
    wait = WebDriverWait(mobile_browser, 15)

    mobile_browser.get(target_url)
    username = wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, 'input[autocomplete="username"]')))
    username.clear()
    username.send_keys(admin_credentials['username'])
    mobile_browser.find_element(By.CSS_SELECTOR, 'input[type="password"]').send_keys(admin_credentials['password'])
    mobile_browser.find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Network'))

    mobile_browser.get(f'{target_url}/capture')
    wait.until(EC.text_to_be_present_in_element((By.TAG_NAME, 'h1'), 'Packet Capture'))
    assert mobile_browser.find_element(By.XPATH, "//button[contains(., 'Start')]").is_displayed()
    assert mobile_browser.find_element(By.CSS_SELECTOR, 'input[placeholder^="BPF Capture Filter"]').is_displayed()
    widths = mobile_browser.execute_script(
        'return {page: document.documentElement.scrollWidth, viewport: window.innerWidth};'
    )
    assert widths['page'] <= widths['viewport'] + 1
