"""Write RADIUS session metrics and track traffic between collections."""

import logging
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from hashlib import sha256
from itertools import count, islice
from uuid import UUID, uuid4

from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.core.management import CommandError
from django.db import connections, transaction
from django.db.models import Func, Q, Sum, Value
from django.db.models.functions import Coalesce, Lower, NullIf, Replace
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext_lazy as _
from swapper import load_model

from .... import settings as radius_settings
from .. import settings as app_settings
from ..utils import clean_registration_method, sha1_hash

Metric = load_model("monitoring", "Metric")
Chart = load_model("monitoring", "Chart")
RegisteredUser = load_model("openwisp_radius", "RegisteredUser")
Device = load_model("config", "Device")
RadiusAccounting = load_model("openwisp_radius", "RadiusAccounting")
Organization = load_model("openwisp_users", "Organization")

logger = logging.getLogger(__name__)
RECONCILIATION_LOCK_KEY = "openwisp_radius:traffic_reconciliation:lock"
RECONCILIATION_STATE_KEY = "openwisp_radius:traffic_reconciliation:state"
SESSION_GROUPS_KEY = "openwisp_radius:session_reconciliation:groups"
SESSION_LOCK_KEY = "openwisp_radius:session_reconciliation:lock"
# Keep inactive groups discoverable and retain their cached boundaries for a day.
SESSION_RECOVERY_WINDOW = timedelta(days=1)


# Public entry points


def reconcile(seed=False):
    """Collect traffic from open and closed sessions by organization and device.

    Seed baselines on the first run without reporting earlier traffic.
    """
    with _reconciliation_lock() as acquired:
        if not acquired:
            return False
        state = _load_traffic_state()
        # If the SQL query fails, leave pending writes queued for the next run.
        totals = {
            (str(row["organization_id"]), row["clean_called_station_id"]): (
                row["input_total"],
                row["output_total"],
            )
            for row in _accounting_totals(RadiusAccounting.objects.all())
        }
        _flush_traffic(state)
        initializing = not state["active"]
        if seed and not initializing:
            raise CommandError(_("Traffic baselines are already initialized."))
        if not totals:
            # Refresh the checkpoint even with no sessions. If the cache is
            # lost and the old checkpoint expires, the next run would seed
            # rather than count the first session's traffic.
            _submit_traffic(state, [_activation_point(timezone.now())])
        pending_final_checkpoints = state.get("pending_final_checkpoints", {})
        _drop_inactive_baselines(pending_final_checkpoints, state["groups"], totals)
        # Current SQL groups report growth. Cached groups may still need a
        # final update after cleanup deletes their last row.
        groups_to_reconcile = set(totals)
        groups_to_reconcile.update(state["groups"])
        # Configuration also identifies empty gateways after cache loss.
        gateways = _gateway_groups()
        groups_to_reconcile.update(gateways)
        groups_to_reconcile.difference_update(pending_final_checkpoints)
        groups_to_reconcile.discard(("__all__", ""))
        remaining_groups = iter(groups_to_reconcile)
        # Batch submissions to limit payload size and avoid a separate task
        # and full baseline cache write for every group.
        while True:
            batch = list(islice(remaining_groups, 1000))
            if not batch:
                break
            points, updated_baselines, final_checkpoints = _prepare_traffic_batch(
                batch, totals, state["groups"], gateways, initializing
            )
            if not points:
                continue
            state["groups"].update(updated_baselines)
            pending_final_checkpoints.update(final_checkpoints)
            if pending_final_checkpoints:
                state["pending_final_checkpoints"] = pending_final_checkpoints
            _submit_traffic(state, points)
        if not pending_final_checkpoints:
            state.pop("pending_final_checkpoints", None)
        state["active"] = True
        _save_traffic_state(state)
        return True


def reconcile_users():
    """Collect users active since each group's last successful collection.

    New groups start at the earlier of the last successful collection
    and the rolling-hour fallback when the index survived, so sessions
    that ended during a collector outage are not skipped. Otherwise
    recover missing boundaries from InfluxDB within the past hour.
    A failed group does not delay other groups.
    """
    with _reconciliation_lock(SESSION_LOCK_KEY) as acquired:
        if not acquired:
            return False

        upper = timezone.now().replace(microsecond=0)
        fallback = upper - timedelta(hours=1)
        active_groups = _session_groups(
            _sessions_in_window(upper - SESSION_RECOVERY_WINDOW, upper)
        )
        index = cache.get(SESSION_GROUPS_KEY)
        if index is None:
            # Discover groups with cached boundaries even after a long outage.
            groups = _session_groups(_sessions_in_window(None, upper))
            index = {"groups": groups}
            _save_reconciliation_state(SESSION_GROUPS_KEY, index)
        else:
            groups = index["groups"]
        last_collection = index.get("collected_at")
        if active_groups - groups:
            # Keep failed groups discoverable even if their sessions disappear.
            groups.update(active_groups)
            _save_reconciliation_state(SESSION_GROUPS_KEY, index)

        retired = set()
        failed = False
        for group in groups:
            try:
                key = _session_group_key(group)
                completed = _collect_session_group(
                    group, key, fallback, upper, last_collection
                )
                if completed and group not in active_groups:
                    # Retain the boundary briefly for late accounting updates.
                    cache.touch(
                        key, timeout=int(SESSION_RECOVERY_WINDOW.total_seconds())
                    )
                    retired.add(group)
            except Exception:
                failed = True
                logger.exception("Could not collect RADIUS users for group %s", group)

        if retired:
            groups.difference_update(retired)
        if not failed:
            index["collected_at"] = upper
            _save_reconciliation_state(SESSION_GROUPS_KEY, index)
        elif retired:
            _save_reconciliation_state(SESSION_GROUPS_KEY, index)
        return True


def write_session(
    username,
    organization_id,
    input_octets,
    output_octets,
    calling_station_id,
    called_station_id,
    time=None,
):
    """Write a legacy session point at its original timestamp.

    Queued legacy closure jobs pass zero bytes. Historical rebuilds pass
    the original session totals. Hourly user collection uses batches instead.
    """
    registration_method = _get_registration_method(username, organization_id)
    calling_station = sha1_hash(calling_station_id)
    chart_metric, tags = _session_source(
        organization_id,
        called_station_id,
        method=registration_method,
        calling_station_id=calling_station,
    )
    metric, options = _session_point(
        chart_metric,
        tags,
        username,
        time,
        input_octets,
        output_octets,
    )
    metric.write(options.pop("value"), **options)
    _ensure_device_charts(chart_metric)


def initialize_traffic(queryset):
    """Report open-session traffic when upgrading to scheduled collection.

    Seed baselines for all sessions in that snapshot. The old collector
    was responsible for reporting traffic from closed sessions. A None
    queryset marks an empty cutover before the organization field exists.
    """
    snapshot_time = timezone.now()
    groups = {}
    submitted_input = submitted_output = 0
    try:
        with _reconciliation_lock() as acquired:
            if not acquired:
                raise RuntimeError(
                    _("RADIUS traffic reconciliation or cleanup is running.")
                )
            snapshot_time = timezone.now()
            logger.info("Taking RADIUS traffic cutover snapshot at %s", snapshot_time)
            # Sessions that close between the legacy queue drain and this
            # snapshot can be missed. Already reported sessions that reopen
            # before the snapshot can count twice.
            rows = (
                _accounting_totals(queryset, include_open=True)
                if queryset is not None
                else iter(())
            )
            while batch := list(islice(rows, 100)):
                points = []
                for row in batch:
                    group = (
                        str(row["organization_id"]),
                        row["clean_called_station_id"],
                    )
                    total = (row["input_total"], row["output_total"])
                    opening_traffic = (row["open_input"], row["open_output"])
                    groups[group] = total
                    points.append(
                        _traffic_point(
                            group, total, opening_traffic, snapshot_time, check=False
                        )
                    )
                # Monitoring can submit part of a batch before raising. Keep
                # cutover writes out of the scheduled collector's retry queue.
                Metric.batch_write(points)
                submitted_input += sum(row["open_input"] for row in batch)
                submitted_output += sum(row["open_output"] for row in batch)
            if groups:
                _save_traffic_state({"active": True, "groups": groups, "queued": None})
            else:
                # Persist activation even without sessions so the first hourly
                # run counts traffic that arrived after this cutover.
                Metric.batch_write([_activation_point(snapshot_time)])
                _save_traffic_state({"active": True, "groups": {}, "queued": None})
    except Exception:
        logger.exception(
            "RADIUS traffic cutover at %s failed after submitting %s input and %s "
            "output octets in successful batches. Other points may have been "
            "submitted. Do not retry with a fresh snapshot without checking.",
            snapshot_time,
            submitted_input,
            submitted_output,
        )
        raise
    logger.info(
        "RADIUS traffic cutover at %s submitted %s input and %s output octets "
        "across %s groups. Submission does not confirm persistence.",
        snapshot_time,
        submitted_input,
        submitted_output,
        len(groups),
    )


def validate_legacy_rebuild_end(end):
    """Reject rebuilds that overlap readable hourly reconciliation history.

    The operator must still supply a pre-cutover end if no checkpoint is readable.
    """
    # Session-closure points lack this field and are not cutover markers.
    checkpoints = Metric(key="radius_acc", configuration="radius_acc").read(
        fields=["baseline_input"], tags={}, order="time", limit=1, precision=None
    )
    if not checkpoints:
        return
    checkpoint = checkpoints[0]["time"]
    checkpoint_time = parse_datetime(checkpoint)
    if checkpoint_time is None:
        raise CommandError(f"Invalid --checkpoint datetime: {checkpoint}")
    if timezone.is_naive(checkpoint_time):
        checkpoint_time = timezone.make_aware(checkpoint_time)
    if end >= checkpoint_time:
        raise CommandError(_("--end must be before hourly baseline initialization."))


def coordinate_accounting_cleanup(sender, queryset, **kwargs):
    return _prepare_accounting_cleanup(queryset)


def accounting_metric(
    organization_id, called_station_id, extra_tags, create_charts=True
):
    """Get or create an accounting metric and its device charts.

    Unmatched devices still contribute to general charts. Add the device's
    location to ``extra_tags`` in place when available.
    """
    device_lookup = Q(mac_address__iexact=called_station_id.replace("-", ":"))
    devices = Device.objects.select_related("devicelocation").only(
        "id", "organization_id", "devicelocation__location_id"
    )
    try:
        try:
            device = devices.get(device_lookup, organization_id=organization_id)
        except Device.DoesNotExist:
            if not app_settings.SHARED_ACCOUNTING:
                raise
            # MAC addresses are unique per organization, not across tenants.
            # Only use a shared device when the match is unambiguous.
            device = devices.get(device_lookup)
    except (Device.DoesNotExist, Device.MultipleObjectsReturned):
        logger.warning(
            f'Device object not found with MAC "{called_station_id}"'
            f' and organization "{organization_id}".'
            " The metric will be written without a related object!"
        )
        object_id = None
        content_type = None
        if app_settings.SHARED_ACCOUNTING:
            extra_tags.pop("organization_id")
    else:
        object_id = str(device.id)
        content_type = ContentType.objects.get_for_model(Device)
        if hasattr(device, "devicelocation"):
            extra_tags["location_id"] = str(device.devicelocation.location_id)

    metric, _ = Metric._get_or_create(
        configuration="radius_acc",
        name="RADIUS Accounting",
        key="radius_acc",
        object_id=object_id,
        content_type=content_type,
        extra_tags=extra_tags,
    )
    if create_charts:
        _ensure_device_charts(metric)
    return metric


# Unique RADIUS user collection


def _collect_session_group(group, key, fallback, upper, last_collection=None):
    """Submit one group's points and advance its boundary on success.

    A failed submission is recollected at the next collection time rather
    than replayed. Users already submitted may appear in a later bar,
    and sessions deleted before the retry cannot be recovered.
    """
    state = cache.get(key)
    if state:
        lower = state["boundary"]
    else:
        # A user point can come from a partial collection, not a completed run.
        recovered = _recover_user_boundary(group)
        if recovered and fallback <= recovered <= upper:
            lower = recovered
        elif last_collection and last_collection <= upper:
            # A station first seen after an outage has no boundary of its
            # own. Start at the previous successful collection so sessions
            # that ended during the outage are still counted, but never
            # later than the rolling-hour fallback, so rows that arrive
            # late (committed after that collection, stopped before it)
            # are still covered when collections run more often than hourly.
            lower = min(last_collection, fallback)
        else:
            lower = fallback
    if lower >= upper:
        return True
    if state and state.get("attempted_at") == upper:
        # A retry in the same second could overwrite a different user's point.
        return False

    # Keep the original boundary if submission fails, including on the first run.
    _save_reconciliation_state(key, {"boundary": lower, "attempted_at": upper})
    for points in _session_batches(group, lower, upper, count()):
        Metric.batch_write(points)

    _save_reconciliation_state(key, {"boundary": upper})
    return True


def _recover_user_boundary(group):
    """Read the latest attributable username point, with second precision."""
    organization, station = group
    station = station.replace("\\", "\\\\").replace("'", "\\'")
    metric = Metric(key="radius_acc", configuration="radius_acc")
    # Unmatched shared points have no organization tag and cannot establish
    # which organization's sessions have already been collected.
    points = metric.read(
        fields=["username"],
        tags={"organization_id": str(organization), "called_station_id": station},
        where=[("username", "!=", "''")],
        order="-time",
        limit=1,
        # Drop microsecond offsets; sessions can close during that second.
        precision="s",
    )
    if points:
        # LIMIT applies per series, so compare timestamps across methods and clients.
        return datetime.fromtimestamp(max(point["time"] for point in points), UTC)


def _session_groups(sessions):
    return set(
        sessions.annotate(
            station=Coalesce(NullIf("called_station_id", Value("")), Value("unknown"))
        )
        .order_by()
        .values_list("organization_id", "station")
        .distinct()
        .iterator()
    )


def _sessions_in_window(lower, upper):
    """Find sessions whose users should be counted in this collection.

    Include sessions that started before the upper boundary and either:

    - Are still open, regardless of when they started.
    - Closed during the collection window, even if they started earlier.

    Exclude sessions that closed before the lower boundary or started at
    or after the upper boundary. Include sessions that stopped exactly at
    the lower boundary so zero-duration sessions starting at the previous
    upper boundary are not missed.

    Sessions without a username cannot contribute to the unique user count.
    """
    sessions = RadiusAccounting.objects.filter(
        start_time__lt=upper, username__isnull=False
    ).exclude(username="")
    if lower is not None:
        sessions = sessions.filter(Q(stop_time__isnull=True) | Q(stop_time__gte=lower))
    return sessions


def _session_batches(group, lower, upper, offsets, batch_size=500):
    """Yield points for distinct user and calling-station pairs in one group.

    Keep the calling station for client-level charts, but avoid writing
    multiple points for repeated sessions from the same user and client.
    """
    organization, station = group
    organization = str(organization)
    timestamp = upper.replace(microsecond=0)
    # Filter on called_station_id rather than the computed station annotation
    # so the database can use the index on the original column.
    station_filter = Q(called_station_id=station)
    if station == "unknown":
        # The accounting API and database both allow empty and null identifiers.
        station_filter |= Q(called_station_id="") | Q(called_station_id__isnull=True)
    sessions = (
        _sessions_in_window(lower, upper)
        .filter(station_filter, organization_id=organization)
        # A missing client MAC and an empty MAC produce the same point tag.
        .annotate(calling_station=Coalesce("calling_station_id", Value("")))
        .values_list("username", "calling_station")
        .distinct()
    )
    ordering = ("username", "calling_station")
    if connections[sessions.db].vendor == "mysql":
        # MySQL may treat "Alice" and "alice" as equal, but their hashes
        # differ in InfluxDB. Include binary expressions in DISTINCT via
        # ORDER BY to preserve both users (and distinct client identifiers).
        ordering = tuple(
            Func(field, template="CAST(%(expressions)s AS BINARY)")
            for field in ordering
        )
    rows = sessions.order_by(*ordering).iterator(chunk_size=batch_size)
    batch = list(islice(rows, batch_size))
    if not batch:
        return
    chart_metric, tags = _session_source(organization, station)
    _ensure_device_charts(chart_metric)
    # Usernames are fields, so use a different timestamp for each point in the group.
    while batch:
        methods = dict(
            RegisteredUser.objects.filter(
                organization_id=organization,
                user__username__in={username for username, _ in batch},
            ).values_list("user__username", "method")
        )
        points = []
        for username, calling_station in batch:
            offset = next(offsets)
            points.append(
                _session_point(
                    chart_metric=chart_metric,
                    tags={
                        **tags,
                        # Shared unmatched devices have no public organization
                        # tag, but each accounting group needs a separate series.
                        "accounting_organization_id": organization,
                        "method": clean_registration_method(methods.get(username, ""))
                        or "unspecified",
                        "calling_station_id": sha1_hash(calling_station),
                    },
                    username=username,
                    time=timestamp + timedelta(microseconds=offset),
                )
            )
        yield points
        batch = list(islice(rows, batch_size))


def _session_group_key(group):
    # Called-Station-Id is supplied by the NAS and can contain characters
    # that cache backends reject in keys.
    organization, station = group
    return f"{SESSION_GROUPS_KEY}:{organization}:{sha256(station.encode()).hexdigest()}"


def _get_registration_method(username, organization_id):
    registration_method = (
        RegisteredUser.objects.only("method")
        .filter(user__username=username, organization_id=organization_id)
        .first()
    )
    if registration_method is None:
        logger.info(
            f'RegisteredUser object not found for "{username}".'
            ' The metric will be written with "unspecified" registration method!'
        )
        registration_method = "unspecified"
    else:
        registration_method = registration_method.method
    registration_method = clean_registration_method(registration_method)
    if registration_method is None:
        registration_method = "unspecified"
    return registration_method


def _session_source(organization_id, called_station_id, **tags):
    """Resolve the chart metric and tags shared by legacy and hourly points."""
    tags.update(organization_id=organization_id, called_station_id=called_station_id)
    chart_metric = accounting_metric(
        organization_id, called_station_id, tags, create_charts=False
    )
    return chart_metric, tags


def _session_point(chart_metric, tags, username, time, input_octets=0, output_octets=0):
    """Build a user point without affecting device health checks.

    Hourly collection leaves traffic fields at zero because traffic is
    reported separately. Historical rebuilds can supply the original totals.
    """
    metric = _detached_metric(chart_metric, tags)
    return metric, {
        "value": input_octets,
        "extra_values": {
            "output_octets": output_octets,
            "username": sha1_hash(username),
        },
        "time": time,
        "check": False,
    }


# Traffic reconciliation


def _prepare_traffic_batch(batch, totals, baselines, gateways, initializing):
    """Build traffic points from the change since each group's last checkpoint.

    Validate every point before updating the cache so a failed validation
    cannot mark traffic as reported when the batch was never submitted.
    """
    points = []
    updated_baselines = {}
    final_checkpoints = {}
    for group in batch:
        current = totals.get(group, (0, 0))
        previous = baselines.get(group)
        if previous is None:
            try:
                previous = _recover_baseline(*group)
            except Exception:
                # A skipped seed would later count retained history as new.
                if initializing:
                    raise
                logger.warning(
                    "Could not read RADIUS traffic checkpoint for group %s; "
                    "deferring collection.",
                    group,
                    exc_info=True,
                )
                continue
        is_gateway = group in gateways
        is_absent = group not in totals
        # Configuration can identify an empty gateway that has no baseline
        # left to reconcile. Do not write a checkpoint just for that.
        if is_gateway and is_absent and group not in baselines:
            if previous in (None, (0, 0)):
                continue
        if previous is None:
            previous = current if initializing else (0, 0)
        baseline = current
        if is_gateway:
            # Keep bytes already counted before conversion in the baseline.
            # Only new traffic on this gateway can offset the overcount,
            # and it cannot correct earlier daily bars. Counter resets
            # look like conversion and can suppress legitimate traffic.
            previous_input, previous_output = previous
            current_input, current_output = current
            baseline = (
                max(previous_input, current_input),
                max(previous_output, current_output),
            )
        delta = _traffic_delta(group, previous, baseline)
        metric, write_options = _traffic_point(
            group, baseline, delta, timezone.now(), check=not initializing
        )
        metric.write(**write_options, write=False)
        updated_baselines[group] = baseline
        points.append((metric, write_options))
        if is_absent and (not is_gateway or baseline == (0, 0)):
            final_checkpoints[group] = write_options["time"]
    return points, updated_baselines, final_checkpoints


def _accounting_totals(queryset, include_open=False):
    """Sum session traffic by accounting organization and normalized device MAC.

    With ``include_open``, get open subtotals in the same query.
    """
    clean_called_station_id = Lower(
        Replace(Coalesce("called_station_id", Value("")), Value("-"), Value(":"))
    )
    totals = (
        queryset.order_by()
        .annotate(clean_called_station_id=clean_called_station_id)
        .values("organization_id", "clean_called_station_id")
        .annotate(
            input_total=Coalesce(Sum("input_octets"), 0),
            output_total=Coalesce(Sum("output_octets"), 0),
        )
    )
    if include_open:
        open_sessions = Q(stop_time__isnull=True)
        totals = totals.annotate(
            open_input=Coalesce(Sum("input_octets", filter=open_sessions), 0),
            open_output=Coalesce(Sum("output_octets", filter=open_sessions), 0),
        )
    return totals.iterator()


def _traffic_delta(group, previous, current):
    """Clamp decreases to zero so charts never show negative traffic."""
    previous_input, previous_output = previous
    current_input, current_output = current
    input_delta = current_input - previous_input
    output_delta = current_output - previous_output
    if input_delta < 0:
        logger.error(
            "RADIUS accounting input total decreased for group %s: %s to %s",
            group,
            previous_input,
            current_input,
        )
    if output_delta < 0:
        logger.error(
            "RADIUS accounting output total decreased for group %s: %s to %s",
            group,
            previous_output,
            current_output,
        )
    return max(input_delta, 0), max(output_delta, 0)


def _traffic_point(group, total, delta, timestamp, check=True):
    organization_id, called_station_id = group
    input_total, output_total = total
    input_delta, output_delta = delta
    extra_tags = {
        "organization_id": organization_id,
        "accounting_organization_id": organization_id,
        "called_station_id": called_station_id,
    }
    chart_metric = accounting_metric(organization_id, called_station_id, extra_tags)
    metric = _detached_metric(chart_metric, extra_tags)
    return metric, {
        "value": input_delta,
        "extra_values": {
            "output_octets": output_delta,
            "baseline_input": input_total,
            "baseline_output": output_total,
        },
        "time": timestamp,
        "check": check,
    }


def _gateway_groups():
    """Resolve configured gateway IDs to the same group keys used by SQL.

    When the last session moves to an AP and the cache is lost, SQL no longer
    lists the gateway. Configuration lets us find its checkpoint anyway so
    later traffic can still offset the bytes counted twice.
    """
    groups = set()
    by_slug = {}
    for organization, config in radius_settings.CALLED_STATION_IDS.items():
        station_ids = config.get("unconverted_ids", ())
        if not station_ids:
            continue
        try:
            organization_id = str(UUID(organization))
        except ValueError:
            by_slug[organization] = station_ids
        else:
            groups.update(
                (organization_id, station_id.lower().replace("-", ":"))
                for station_id in station_ids
            )
    if by_slug:
        organizations = Organization.objects.filter(slug__in=by_slug).values_list(
            "slug", "pk"
        )
        for slug, organization_id in organizations.iterator():
            groups.update(
                (str(organization_id), station_id.lower().replace("-", ":"))
                for station_id in by_slug[slug]
            )
    return groups


def _drop_inactive_baselines(
    pending_final_checkpoints, cached_baselines, current_totals
):
    """Drop an inactive group's cached baseline only after its reset is stored."""
    for group, submitted_at in list(pending_final_checkpoints.items()):
        if group in current_totals:
            del pending_final_checkpoints[group]
            continue
        try:
            persisted = _recover_baseline(*group, since=submitted_at)
        except Exception:
            logger.warning(
                "Could not read RADIUS traffic checkpoint for group %s; "
                "deferring collection.",
                group,
                exc_info=True,
            )
            continue
        if persisted == (0, 0):
            # Queue acceptance is not persistence. Keep the cached zero
            # until recovery can no longer return the old negative baseline.
            cached_baselines.pop(group, None)
            del pending_final_checkpoints[group]


def _load_traffic_state():
    """Load traffic state and resolve any interrupted cleanup."""
    state = cache.get(RECONCILIATION_STATE_KEY)
    if state is not None:
        cleanup = state.get("cleanup")
        if cleanup is not None:
            # A missing row confirms cleanup committed only if no other path
            # can delete the saved row.
            if RadiusAccounting.objects.filter(pk=cleanup["session"]).exists():
                del state["cleanup"]
                _save_traffic_state(state)
            else:
                _submit_cleanup_checkpoint(state, cleanup["groups"], cleanup["points"])
        return state
    # One checkpoint is enough to tell that collection has started. Recover
    # group baselines as needed. Let read errors propagate rather than reseeding.
    metric = Metric(key="radius_acc", configuration="radius_acc")
    checkpoints = metric.read(
        fields=["baseline_input", "baseline_output"],
        tags={},
        order="-time",
        limit=1,
        where=[("baseline_input", ">=", -(2**63))],
    )
    return {"active": bool(checkpoints), "groups": {}, "queued": None}


def _recover_baseline(organization_id, called_station_id, since=None):
    """Recover the group's latest checkpoint from InfluxDB.

    Session points share this measurement but have no baseline fields.
    """
    metric = Metric(key="radius_acc", configuration="radius_acc")
    points = metric.read(
        fields=["baseline_input", "baseline_output"],
        tags={
            "accounting_organization_id": str(organization_id),
            "called_station_id": called_station_id.replace("\\", "\\\\").replace(
                "'", "\\'"
            ),
        },
        order="-time",
        limit=1,
        where=[("baseline_input", ">=", -(2**63))],
        since=since,
    )
    if not points:
        return None
    # InfluxDB applies LIMIT 1 per series. A device that moved can have
    # checkpoints in more than one series.
    latest = max(points, key=lambda point: point["time"])
    return latest["baseline_input"], latest["baseline_output"]


def _save_traffic_state(state):
    _save_reconciliation_state(
        RECONCILIATION_STATE_KEY, state, _("Could not save RADIUS traffic state.")
    )


def _submit_traffic(state, points):
    # If queue submission fails, retry the same points at the same timestamps.
    state["queued"] = points
    _save_traffic_state(state)
    _flush_traffic(state)


def _flush_traffic(state):
    if state["queued"] is not None:
        Metric.batch_write(state["queued"])
        state["queued"] = None
        _save_traffic_state(state)


def _activation_point(timestamp):
    metric = Metric(
        key="radius_acc",
        configuration="radius_acc",
        field_name="input_octets",
        extra_tags={
            "accounting_organization_id": "__all__",
            "called_station_id": "",
        },
    )
    metric.full_clean()
    options = {
        "value": 0,
        "check": False,
        "time": timestamp,
        "extra_values": {
            "output_octets": 0,
            "baseline_input": 0,
            "baseline_output": 0,
        },
    }
    metric.write(**options, write=False)
    return metric, options


@contextmanager
def _prepare_accounting_cleanup(queryset):
    """Hold both collection locks through cleanup and its commit callback.

    Deleting sessions lowers the current totals. Subtract the same traffic
    from the baselines so cleanup doesn't hide traffic since the last run.
    """
    with (
        _reconciliation_lock() as acquired,
        _reconciliation_lock(SESSION_LOCK_KEY) as users_acquired,
    ):
        if not acquired:
            raise CommandError(
                _("RADIUS traffic reconciliation is running; retry cleanup.")
            )
        # Keep cleanup from deleting accounting rows during user collection.
        if not users_acquired:
            raise CommandError(
                _("RADIUS user reconciliation is running; retry cleanup.")
            )
        state = _load_traffic_state()
        _flush_traffic(state)
        if not state["active"] and state["groups"]:
            raise CommandError(
                _(
                    "RADIUS traffic initialization is incomplete; "
                    "retry collection first."
                )
            )

        def prepare_cleanup(batch):
            if not state["active"]:
                return lambda: None
            # Cleanup deletes the whole batch in one transaction, so one session
            # ID is enough to check whether it committed.
            session = batch.order_by("pk").values_list("pk", flat=True).first()
            if session is None:
                return lambda: None
            adjusted_totals = {}
            points = []
            for row in _accounting_totals(batch):
                group = (str(row["organization_id"]), row["clean_called_station_id"])
                baseline = state["groups"].get(group)
                if baseline is None:
                    baseline = _recover_baseline(*group) or (0, 0)
                baseline_input, baseline_output = baseline
                # A negative baseline preserves unreported traffic even if
                # cleanup deletes the last session in the group.
                adjusted = (
                    baseline_input - row["input_total"],
                    baseline_output - row["output_total"],
                )
                adjusted_totals[group] = adjusted
                metric, write_options = _traffic_point(
                    group, adjusted, (0, 0), timezone.now(), check=False
                )
                metric.write(**write_options, write=False)
                points.append((metric, write_options))
            # Cache the adjustment before the deleted totals are lost. Keep it
            # out of the write queue until commit so a rollback can't apply it.
            state["cleanup"] = {
                "session": session,
                "groups": adjusted_totals,
                "points": points,
            }
            _save_traffic_state(state)
            return partial(
                _submit_cleanup_checkpoint,
                state=state,
                adjusted_totals=adjusted_totals,
                points=points,
            )

        yield prepare_cleanup


def _submit_cleanup_checkpoint(state, adjusted_totals, points):
    state["groups"].update(adjusted_totals)
    # Rows can return and expire between observations. Their cleanup adjustment
    # must be collected even if the previous zero checkpoint is already stored.
    pending_final_checkpoints = state.get("pending_final_checkpoints", {})
    for group in adjusted_totals:
        pending_final_checkpoints.pop(group, None)
    state.pop("cleanup", None)
    _submit_traffic(state, points)


# Shared metric and reconciliation utilities


def _detached_metric(chart_metric, extra_tags):
    """
    Prevent server-generated accounting points from making offline devices
    appear active in Monitoring.

    Store the device identity in source tags instead of linking the metric
    directly to the device, so its charts can still retrieve the data.
    """
    extra_tags = extra_tags.copy()
    if chart_metric.object_id:
        extra_tags["source_object_id"] = str(chart_metric.object_id)
        extra_tags["source_content_type"] = chart_metric.content_type_key
    return Metric(
        key=chart_metric.key,
        configuration=chart_metric.configuration,
        field_name=chart_metric.field_name,
        extra_tags=extra_tags,
    )


def _ensure_device_charts(metric):
    if not metric.object_id:
        return
    with transaction.atomic(using=metric._state.db):
        # Monitoring does not enforce uniqueness for metric and configuration.
        # Serialize chart creation across collectors and historical rebuilds.
        metric = (
            Metric.objects.select_for_update().using(metric._state.db).get(pk=metric.pk)
        )
        existing = set(metric.chart_set.values_list("configuration", flat=True))
        # Retry charts missing after earlier partial provisioning.
        for configuration in metric.config_dict["charts"]:
            if configuration not in existing:
                chart = Chart(metric=metric, configuration=configuration)
                chart.full_clean()
                chart.save()


@contextmanager
def _reconciliation_lock(key=RECONCILIATION_LOCK_KEY):
    token = str(uuid4())
    acquired = cache.add(key, token, timeout=6 * 3600)
    try:
        yield acquired
    finally:
        if acquired and cache.get(key) == token:
            cache.delete(key)


def _save_reconciliation_state(key, state, error=None):
    state["revision"] = str(uuid4())
    saved = cache.set(key, state, timeout=None)
    # Some cache backends silently discard oversized values. Confirm the
    # state is retrievable before deleting accounting rows or submitting points.
    # Compare a revision because queued, unsaved metrics do not compare equal
    # after the cache serializes and reconstructs them.
    stored = cache.get(key)
    if saved is False or stored is None or stored.get("revision") != state["revision"]:
        raise RuntimeError(error or _("Could not save RADIUS session state."))
