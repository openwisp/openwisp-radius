"""Browser tests for the RADIUS monitoring integration."""

from datetime import timedelta

from django.apps import apps
from django.contrib.auth.models import Permission
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.db.migrations.state import ProjectState
from django.test import tag
from django.urls import reverse
from django.utils import timezone
from selenium.webdriver.common.by import By

from openwisp_radius.tests import CreateRadiusObjectsMixin, RadiusAccounting
from openwisp_users.migrations import create_default_groups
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

    def test_radius_session_tab_readonly_device(self):
        create_default_groups(ProjectState.from_apps(apps).apps, None)
        device = self._create_device()
        self._create_radius_accounting(
            session_id="readonly-session",
            unique_id="readonly-session",
            username="alice",
            nas_ip_address="192.0.2.1",
            called_station_id=device.mac_address,
            start_time=timezone.now(),
        )
        user = self._create_operator(organizations=[device.organization])
        group = user.groups.get(name="Operator")
        # Default groups cannot represent a read-only device and accounting user.
        for model in (device, RadiusAccounting):
            opts = model._meta
            permissions = Permission.objects.filter(
                content_type__app_label=opts.app_label,
                codename__in=[f"view_{opts.model_name}", f"change_{opts.model_name}"],
            )
            group.permissions.remove(
                *permissions.filter(codename=f"change_{opts.model_name}")
            )
            group.permissions.add(
                *permissions.filter(codename=f"view_{opts.model_name}")
            )
        self.login(username=user.username, password="tester")
        device_url = reverse("admin:config_device_change", args=[device.pk])
        self.open(f"{device_url}#radius-sessions")
        self.assertEqual(
            self.find_element(
                By.CSS_SELECTOR, ".field-mac_address .readonly", wait_for="presence"
            ).get_attribute("textContent"),
            device.mac_address,
        )
        session = self.wait_for_visibility(By.CSS_SELECTOR, "#radiussession_set-0")
        self.assertIn("readonly-session", session.text)
