from io import StringIO
from unittest.mock import patch

from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.test import tag
from django.utils import timezone
from openwisp_monitoring.db import timeseries_db
from swapper import load_model

from openwisp_radius.integrations.monitoring.tests.mixins import (
    CreateDeviceMonitoringMixin,
)
from openwisp_radius.integrations.monitoring.utils import sha1_hash
from openwisp_radius.tests import _RADACCT
from openwisp_radius.tests.mixins import BaseTransactionTestCase

RegisteredUser = load_model("openwisp_radius", "RegisteredUser")
RadiusAccounting = load_model("openwisp_radius", "RadiusAccounting")


@tag("radius_monitoring", "rebuild_radius_accounting_metrics")
class TestRebuildRadiusAccountingMetrics(
    CreateDeviceMonitoringMixin, BaseTransactionTestCase
):
    def _create_registered_user(self, **kwargs):
        options = {
            "is_verified": False,
            "method": "mobile_phone",
            "organization": self.default_org,
        }
        options.update(**kwargs)
        if "user" not in options:
            options["user"] = self._create_user()
        reg_user = RegisteredUser(**options)
        reg_user.full_clean()
        reg_user.save()
        return reg_user

    def _create_closed_accounting_without_metric(self, **kwargs):
        options = _RADACCT.copy()
        options.update(
            {
                "unique_id": "closed-without-metric",
                "calling_station_id": "00:00:00:00:00:00",
                "input_octets": 8000000000,
                "output_octets": 9000000000,
            }
        )
        options.update(kwargs)
        stop_time = options.pop("stop_time", timezone.now())
        terminate_cause = options.pop("terminate_cause", "NAS-Reboot")
        session = self._create_radius_accounting(**options)
        RadiusAccounting.objects.filter(pk=session.pk).update(
            stop_time=stop_time,
            terminate_cause=terminate_cause,
        )
        session.refresh_from_db()
        return session

    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_legacy_mac_formats(self, *args):
        # fails to import when the monitoring apps are not installed
        from openwisp_radius.integrations.monitoring import settings as app_settings
        from openwisp_radius.integrations.monitoring.tasks import (
            post_save_radiusaccounting,
        )

        session = self._create_closed_accounting_without_metric(
            called_station_id="AA:BB:CC:DD:EE:FF",
            calling_station_id="AA:BB:CC:00:11:22",
        )
        legacy_formats = (
            ("aa-bb-cc-dd-ee-ff", "aa-bb-cc-00-11-22"),
            ("AA-BB-CC-DD-EE-FF", "AA-BB-CC-00-11-22"),
            ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:00:11:22"),
            ("aabb.ccdd.eeff", "aabb.cc00.1122"),
            ("AABB.CCDD.EEFF", "AABB.CC00.1122"),
            ("Aa-bB-cC-dD-eE-fF", "aA:Bb:cC:00:11:22"),
        )
        query = "SELECT * FROM radius_acc"
        # without a related device, shared accounting writes points
        # without the organization_id tag
        for shared_accounting, organization_id in (
            (True, None),
            (False, str(session.organization_id)),
        ):
            with (
                self.subTest(shared_accounting=shared_accounting),
                patch.object(app_settings, "SHARED_ACCOUNTING", shared_accounting),
            ):
                # the metric keeps the tags added by the writes of other subtests
                self.metric_model.objects.filter(configuration="radius_acc").delete()
                timeseries_db.delete_metric_data()
                for called_station_id, calling_station_id in legacy_formats:
                    post_save_radiusaccounting(
                        username=session.username,
                        organization_id=str(session.organization_id),
                        input_octets=session.input_octets,
                        output_octets=session.output_octets,
                        calling_station_id=calling_station_id,
                        called_station_id=called_station_id,
                        time=session.stop_time,
                    )
                points = timeseries_db.get_list_query(query)
                self.assertEqual(len(points), len(legacy_formats))
                self.assertEqual(
                    {point.get("organization_id") for point in points},
                    {organization_id},
                )
                call_command(
                    "rebuild_radius_accounting_metrics", commit=True, stdout=StringIO()
                )
                points = timeseries_db.get_list_query(query)
                self.assertEqual(
                    len(points), 1, "points in legacy formats were not deleted"
                )
                self.assertEqual(
                    points[0]["called_station_id"], session.called_station_id
                )

    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_shared_accounting_orgs(self, *args):
        from openwisp_radius.integrations.monitoring import settings as app_settings
        from openwisp_radius.integrations.monitoring.tasks import (
            post_save_radiusaccounting,
        )

        device = self._create_device()
        called_station_id = device.mac_address.replace("-", ":").upper()
        org2 = self._get_org("org2")
        expected = sorted([str(self.default_org.id), str(org2.id)])

        def rebuild():
            with patch.object(app_settings, "SHARED_ACCOUNTING", True):
                call_command(
                    "rebuild_radius_accounting_metrics", commit=True, stdout=StringIO()
                )
            points = timeseries_db.get_list_query("SELECT * FROM radius_acc")
            return sorted(point["organization_id"] for point in points)

        with self.subTest("points related to a device"):
            stop_time = timezone.now()
            for unique_id, organization in (
                ("default-org-session", self.default_org),
                ("org2-session", org2),
            ):
                self._create_closed_accounting_without_metric(
                    unique_id=unique_id,
                    organization=organization,
                    called_station_id=called_station_id,
                    stop_time=stop_time,
                )
            self.assertEqual(
                rebuild(),
                expected,
                "rebuilding a session deleted the point of another organization",
            )

        with self.subTest("point without a related device"):
            RadiusAccounting.objects.all().delete()
            timeseries_db.delete_metric_data()
            session = self._create_closed_accounting_without_metric(
                called_station_id=called_station_id
            )
            # without shared accounting, the device of the default
            # organization is not related to the point of org2
            with patch.object(app_settings, "SHARED_ACCOUNTING", False):
                post_save_radiusaccounting(
                    username=session.username,
                    organization_id=str(org2.id),
                    input_octets=session.input_octets,
                    output_octets=session.output_octets,
                    calling_station_id=session.calling_station_id,
                    called_station_id=called_station_id,
                    time=session.stop_time,
                )
            self.assertEqual(
                rebuild(),
                expected,
                "rebuilding a session deleted the point of another organization",
            )

    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_same_stop_time(self, *args):
        from openwisp_radius.integrations.monitoring import settings as app_settings
        from openwisp_radius.integrations.monitoring.tasks import (
            post_save_radiusaccounting,
        )

        org2 = self._get_org("org2")
        stop_time = timezone.now()
        self._create_closed_accounting_without_metric(
            unique_id="reboot-session",
            called_station_id="11:22:33:44:55:66",
            stop_time=stop_time,
        )
        session = self._create_closed_accounting_without_metric(
            unique_id="timeout-session",
            organization=org2,
            called_station_id="AA:BB:CC:DD:EE:FF",
            terminate_cause="Session-Timeout",
            stop_time=stop_time,
        )
        with patch.object(app_settings, "SHARED_ACCOUNTING", True):
            post_save_radiusaccounting(
                username=session.username,
                organization_id=str(org2.id),
                input_octets=session.input_octets,
                output_octets=session.output_octets,
                calling_station_id=session.calling_station_id,
                called_station_id=session.called_station_id,
                time=session.stop_time,
            )
            call_command(
                "rebuild_radius_accounting_metrics", commit=True, stdout=StringIO()
            )
        points = timeseries_db.get_list_query("SELECT * FROM radius_acc")
        self.assertEqual(
            len(points), 2, "the point of a session closed at the same time was lost"
        )
        self.assertEqual(
            {point.get("organization_id") for point in points},
            {None},
            "the points are expected to have no related device",
        )

    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_same_reboot(self, *args):
        stop_time = timezone.now()
        for method in ("mobile_phone", "manual"):
            user = self._create_user(
                username=f"{method}-user", email=f"{method}@example.com"
            )
            self._create_registered_user(user=user, method=method)
            self._create_closed_accounting_without_metric(
                unique_id=f"{method}-session",
                username=user.username,
                called_station_id="AA:BB:CC:DD:EE:FF",
                stop_time=stop_time,
            )
        call_command(
            "rebuild_radius_accounting_metrics", commit=True, stdout=StringIO()
        )
        points = timeseries_db.get_list_query("SELECT * FROM radius_acc")
        self.assertEqual(
            sorted(point["method"] for point in points),
            ["manual", "mobile_phone"],
            "rebuilding a session deleted the point of the same NAS reboot",
        )

    def test_rebuild_radius_accounting_metrics_dry_run(self):
        user = self._create_user()
        device = self._create_device()
        self._create_registered_user(user=user)
        self._create_closed_accounting_without_metric(
            username=user.username,
            called_station_id=device.mac_address.replace("-", ":").upper(),
        )
        out = StringIO()
        call_command("rebuild_radius_accounting_metrics", stdout=out)
        self.assertIn("Dry run: 1 closed sessions would be processed.", out.getvalue())
        self.assertEqual(
            self.metric_model.objects.filter(configuration="radius_acc").count(), 0
        )

    @patch(
        "openwisp_radius.integrations.monitoring.management.commands."
        "rebuild_radius_accounting_metrics.timeseries_db.query"
    )
    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_commit(
        self, mocked_warning, mocked_query
    ):
        user = self._create_user()
        reg_user = self._create_registered_user(user=user)
        device = self._create_device()
        device_loc = self._create_device_location(
            content_object=device,
            location=self._create_location(organization=device.organization),
        )
        session = self._create_closed_accounting_without_metric(
            username=user.username,
            called_station_id=device.mac_address.replace("-", ":").upper(),
        )
        out = StringIO()
        call_command("rebuild_radius_accounting_metrics", commit=True, stdout=out)
        output = out.getvalue()
        self.assertIn("Starting to rebuild 1 accounting metrics.", output)
        self.assertIn("Processed 1 of 1 accounting metrics.", output)
        delete_queries = [
            call.args[0]
            for call in mocked_query.call_args_list
            if call.args[0].startswith("DELETE FROM radius_acc")
        ]
        self.assertEqual(len(delete_queries), 1)
        self.assertEqual(
            self.metric_model.objects.filter(
                configuration="radius_acc",
                name="RADIUS Accounting",
                key="radius_acc",
                object_id=str(device.id),
                content_type=ContentType.objects.get_for_model(self.device_model),
                extra_tags={
                    "called_station_id": device.mac_address,
                    "calling_station_id": sha1_hash(session.calling_station_id),
                    "location_id": str(device_loc.location.id),
                    "method": reg_user.method,
                    "organization_id": str(self.default_org.id),
                },
            ).count(),
            1,
        )

    @patch("logging.Logger.warning")
    def test_rebuild_radius_accounting_metrics_nas_reboot_filter(self, *args):
        user = self._create_user()
        device = self._create_device()
        self._create_registered_user(user=user)
        self._create_closed_accounting_without_metric(
            unique_id="matching-session",
            username=user.username,
            called_station_id=device.mac_address.replace("-", ":").upper(),
        )
        self._create_closed_accounting_without_metric(
            unique_id="ignored-session",
            username=user.username,
            called_station_id=device.mac_address.replace("-", ":").upper(),
            terminate_cause="Session-Timeout",
        )
        out = StringIO()
        call_command(
            "rebuild_radius_accounting_metrics",
            commit=True,
            stdout=out,
        )
        output = out.getvalue()
        self.assertIn("Starting to rebuild 1 accounting metrics.", output)
        self.assertIn("Processed 1 of 1 accounting metrics.", output)
        metric = self.metric_model.objects.get(configuration="radius_acc")
        points = metric.chart_set.get(configuration="radius_traffic").read()
        self.assertEqual(points["summary"], {"upload": 9, "download": 8})
