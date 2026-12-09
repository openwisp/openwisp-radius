from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from openwisp_monitoring.db import timeseries_db
from swapper import load_model

from openwisp_radius.integrations.monitoring import settings as app_settings
from openwisp_radius.integrations.monitoring import tasks

RadiusAccounting = load_model("openwisp_radius", "RadiusAccounting")


class Command(BaseCommand):
    """
    Rebuild RADIUS accounting metrics missed by the NAS-Reboot bulk update path.

    See https://github.com/openwisp/openwisp-radius/issues/734.
    TODO: remove in version 1.4.
    """

    help = "Private command to rebuild monitoring metrics for closed RADIUS sessions."

    def add_arguments(self, parser):
        parser.add_argument(
            "--commit",
            action="store_true",
            help="Write metrics. Without this flag the command only reports the count.",
        )
        parser.add_argument(
            "--start",
            help=(
                "Only process sessions with stop_time greater than or equal "
                "to this date."
            ),
        )
        parser.add_argument(
            "--end",
            help=(
                "Only process sessions with stop_time lower than or equal to this date."
            ),
        )
        parser.add_argument(
            "--chunk-size",
            type=int,
            default=1000,
            help="Number of sessions fetched per database batch.",
        )

    def handle(self, *args, **options):
        reboots = RadiusAccounting.objects.filter(
            stop_time__isnull=False,
            terminate_cause="NAS-Reboot",
        )
        if options["start"]:
            reboots = reboots.filter(
                stop_time__gte=self._parse_datetime(options["start"], "start")
            )
        if options["end"]:
            reboots = reboots.filter(
                stop_time__lte=self._parse_datetime(options["end"], "end")
            )
        # points are deleted by stop time, hence sessions closed for other
        # reasons at the same time as a reboot must be written again too
        queryset = (
            RadiusAccounting.objects.filter(stop_time__in=reboots.values("stop_time"))
            .order_by("stop_time", "unique_id")
            .only(
                "unique_id",
                "username",
                "organization_id",
                "input_octets",
                "output_octets",
                "calling_station_id",
                "called_station_id",
                "stop_time",
                "terminate_cause",
            )
        )
        count = queryset.count()
        if not options["commit"]:
            self.stdout.write(f"Dry run: {count} closed sessions would be processed.")
            return
        processed = 0
        chunk_size = options["chunk_size"]
        self.stdout.write(f"Starting to rebuild {count} accounting metrics.")
        # sessions closed by the same NAS reboot share the stop time, so all
        # their points are deleted before any of them is written again
        stop_times = (
            queryset.order_by("stop_time")
            .values_list("stop_time", flat=True)
            .distinct()
        )
        for stop_time in stop_times.iterator(chunk_size=chunk_size):
            sessions = queryset.filter(stop_time=stop_time)
            organization_ids = (
                sessions.order_by().values_list("organization_id", flat=True).distinct()
            )
            for organization_id in organization_ids:
                self._delete_radius_accounting_metrics(stop_time, organization_id)
            for session in sessions.iterator(chunk_size=chunk_size):
                tasks.post_save_radiusaccounting(
                    username=session.username,
                    organization_id=str(session.organization_id),
                    input_octets=session.input_octets,
                    output_octets=session.output_octets,
                    calling_station_id=session.calling_station_id,
                    called_station_id=session.called_station_id,
                    time=session.stop_time,
                )
                processed += 1
                if processed % chunk_size == 0 or processed == count:
                    self.stdout.write(
                        f"Processed {processed} of {count} accounting metrics."
                    )

    def _parse_datetime(self, value, option):
        parsed = parse_datetime(value)
        if parsed is None:
            raise CommandError(f"Invalid --{option} datetime: {value}")
        if timezone.is_naive(parsed):
            parsed = timezone.make_aware(parsed)
        return parsed

    def _delete_radius_accounting_metrics(self, stop_time, organization_id):
        """
        Station IDs are not matched: points can predate the normalization
        of MAC addresses, which leaves no trace of their original format.
        """
        organization_ids = [organization_id]
        if app_settings.SHARED_ACCOUNTING:
            # points without a related device are written without
            # organization_id, which InfluxQL matches with ''
            organization_ids.append("")
        where = " OR ".join(
            f"\"organization_id\" = '{value}'" for value in organization_ids
        )
        timeseries_db.query(
            f"DELETE FROM radius_acc WHERE time = '{stop_time.isoformat()}' "
            f"AND ({where})"
        )
