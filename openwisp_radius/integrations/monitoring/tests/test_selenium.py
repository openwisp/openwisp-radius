"""Browser tests for the RADIUS monitoring integration."""

from datetime import timedelta

from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import tag
from django.urls import reverse
from django.utils import timezone
from selenium.webdriver.common.by import By

from openwisp_radius.tests import CreateRadiusObjectsMixin
from openwisp_utils.tests.selenium import SeleniumTestMixin

from .mixins import CreateDeviceMonitoringMixin


@tag("radius_monitoring", "selenium_tests", "no_parallel")
class TestDeviceAdmin(
    SeleniumTestMixin,
    CreateRadiusObjectsMixin,
    CreateDeviceMonitoringMixin,
    StaticLiveServerTestCase,
):
    def test_radius_session_tab_formats_octets(self):
        device = self._create_device()
        start_time = timezone.now()
        self._create_radius_accounting(
            session_id="adaptive-units",
            unique_id="adaptive-units",
            username="alice",
            nas_ip_address="192.0.2.1",
            called_station_id=device.mac_address,
            start_time=start_time,
            input_octets=1005,
            output_octets=1_513_075_509,
        )
        self._create_radius_accounting(
            session_id="zero-and-missing",
            unique_id="zero-and-missing",
            username="bob",
            nas_ip_address="192.0.2.1",
            called_station_id=device.mac_address,
            start_time=start_time - timedelta(minutes=1),
            input_octets=0,
            output_octets=None,
        )
        self.login()
        device_url = reverse("admin:config_device_change", args=[device.pk])
        self.open(f"{device_url}#radius-sessions")
        input_octets = self.wait_for_visibility(
            By.CSS_SELECTOR, "#radiussession_set-0 .field-input_octets"
        )
        self.assertEqual(input_octets.text, "1.01 kB")
        self.assertEqual(
            self.find_element(
                By.CSS_SELECTOR, "#radiussession_set-0 .field-output_octets"
            ).text,
            "1.51 GB",
        )
        self.assertEqual(
            self.find_element(
                By.CSS_SELECTOR, "#radiussession_set-1 .field-input_octets"
            ).text,
            "0 B",
        )
        self.assertEqual(
            self.find_element(
                By.CSS_SELECTOR, "#radiussession_set-1 .field-output_octets"
            ).text,
            "-",
        )
