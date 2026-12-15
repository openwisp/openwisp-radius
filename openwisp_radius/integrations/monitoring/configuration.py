from copy import deepcopy

from django.utils.text import format_lazy
from django.utils.translation import gettext_lazy as _
from openwisp_monitoring.monitoring.configuration import DEFAULT_COLORS

from openwisp_radius.registration import REGISTRATION_METHOD_CHOICES

user_signups_chart_traces = {"total": "lines"}
user_signups_chart_order = ["total"]
user_signups_chart_trace_labels = {
    "total": _("Total"),
}
user_signups_chart_summary_labels = [_("Total new users")]
session_chart_summary_labels = [_("Unique RADIUS users summed by method")]

for method, label in REGISTRATION_METHOD_CHOICES:
    if method == "":
        method = "unspecified"
    user_signups_chart_traces[method] = "stackedbar"
    user_signups_chart_summary_labels.append(
        _("New %(label)s users" % {"label": label})
    )
    session_chart_summary_labels.append(
        format_lazy(_("Unique RADIUS users: {method}"), method=label)
    )
    user_signups_chart_trace_labels[method] = label
    user_signups_chart_order.append(method)


user_singups_chart_config = {
    "type": "stackedbar+lines",
    "trace_type": user_signups_chart_traces,
    "trace_order": user_signups_chart_order,
    "title": _("User Registrations"),
    "label": _("User Registrations"),
    "description": _("Daily user registrations grouped by registration method"),
    "summary_labels": user_signups_chart_summary_labels,
    "trace_labels": user_signups_chart_trace_labels,
    "order": 240,
    "__all__": True,
    "unit": "",
    "calculate_total": True,
    "query": {
        "influxdb": (
            "SELECT SUM(count) FROM "
            " {key} WHERE time >= '{time}' {end_date} {organization_id}"
            " GROUP BY time(1d), method"
        )
    },
    "query_default_param": {
        "organization_id": "",
    },
    "colors": [
        DEFAULT_COLORS[7],
        "#8C564B",
        "#17BECF",
        "#9467BD",
        "#D62728",
        "#E377C2",
        "#1F77B4",
        "#2CA02C",
        "#BCBD22",
    ],
}

total_user_singups_chart_config = deepcopy(user_singups_chart_config)
total_user_singups_chart_config["query"]["influxdb"] = (
    "SELECT LAST(count) FROM "
    " {key} WHERE time >= '{time}' {end_date} {organization_id}"
    " GROUP BY time(1d), method FILL(linear)"
)
total_user_singups_chart_config["title"] = _("Total Registered Users")
total_user_singups_chart_config["label"] = _("Total Registered Users")
total_user_singups_chart_config["filter__all__"] = True
total_user_singups_chart_config["order"] = 241

DEVICE_ACCOUNTING_FILTER = (
    "AND ((content_type = '{content_type}' AND object_id = '{object_id}') "
    "OR (source_content_type = '{content_type}' "
    "AND source_object_id = '{object_id}')) "
)


RADIUS_METRICS = {
    "user_signups": {
        "label": _("User Registrations"),
        "name": "User Registrations",
        "key": "user_signups",
        "field_name": "count",
        "charts": {
            "user_signups": user_singups_chart_config,
        },
    },
    "tot_user_signups": {
        "label": _("Total User Registrations"),
        "name": "Total User Registrations",
        "key": "tot_user_signups",
        "field_name": "count",
        "charts": {
            "tot_user_signups": total_user_singups_chart_config,
        },
    },
    "radius_acc": {
        "label": _("RADIUS Accounting"),
        "name": "{name}",
        "key": "radius_acc",
        "field_name": "input_octets",
        "related_fields": [
            "output_octets",
            "username",
            "baseline_input",
            "baseline_output",
        ],
        "charts": {
            "radius_traffic": {
                "type": "stackedbar+lines",
                "calculate_total": True,
                "trace_type": {
                    "download": "stackedbar",
                    "upload": "stackedbar",
                    "total": "lines",
                },
                "trace_order": ["total", "download", "upload"],
                "title": _("RADIUS Sessions Traffic"),
                "label": _("RADIUS Traffic"),
                "description": _(
                    "RADIUS Network traffic (total, download and upload)."
                ),
                "summary_labels": [
                    _("Total traffic"),
                    _("Total download traffic"),
                    _("Total upload traffic"),
                ],
                "unit": "adaptive_prefix+B",
                "order": 221,
                # Include old device-tagged points and detached accounting points.
                "query": {
                    "influxdb": (
                        "SELECT SUM(output_octets) / 1000000000 AS upload, "
                        "SUM(input_octets) / 1000000000 AS download FROM {key} "
                        "WHERE time >= '{time}' {end_date} "
                        + DEVICE_ACCOUNTING_FILTER
                        + "GROUP BY time(1d)"
                    )
                },
                "colors": [
                    DEFAULT_COLORS[7],
                    DEFAULT_COLORS[0],
                    DEFAULT_COLORS[1],
                ],
            },
            "rad_session": {
                "type": "stackedbar+lines",
                "calculate_total": True,
                "fill": "none",
                "trace_type": user_signups_chart_traces,
                "trace_order": user_signups_chart_order,
                "title": _("Unique RADIUS Users"),
                "label": _("Unique RADIUS Users"),
                "description": _(
                    "Unique RADIUS users from accounting sessions collected hourly."
                ),
                "summary_labels": session_chart_summary_labels,
                "trace_labels": user_signups_chart_trace_labels,
                "unit": "",
                "order": 222,
                "query": {
                    "influxdb": (
                        "SELECT COUNT(DISTINCT(username)) FROM {key} "
                        "WHERE time >= '{time}' {end_date} "
                        + DEVICE_ACCOUNTING_FILTER
                        + "GROUP by time(1d), method"
                    )
                },
                "query_default_param": {
                    "organization_id": "",
                    "location_id": "",
                },
                "colors": user_singups_chart_config["colors"],
            },
        },
    },
    "gen_radius_acc": {
        "label": _("General RADIUS Accounting"),
        "name": "General RADIUS Accounting",
        "key": "radius_acc",
        "field_name": "input_octets",
        "related_fields": ["output_octets"],
        "charts": {
            "gen_rad_traffic": {
                "type": "stackedbar+lines",
                "calculate_total": True,
                "fill": "none",
                "trace_type": {
                    "download": "stackedbar",
                    "upload": "stackedbar",
                    "total": "lines",
                },
                "trace_order": ["total", "download", "upload"],
                "title": _("Traffic of RADIUS Sessions"),
                "label": _("General RADIUS Traffic"),
                "description": _(
                    "RADIUS Network traffic (total, download and upload)."
                ),
                "summary_labels": [
                    _("Total traffic"),
                    _("Total download traffic"),
                    _("Total upload traffic"),
                ],
                "unit": "adaptive_prefix+B",
                "order": 242,
                "query": {
                    "influxdb": (
                        "SELECT SUM(output_octets) / 1000000000 AS upload, "
                        "SUM(input_octets) / 1000000000 AS download FROM {key} "
                        "WHERE time >= '{time}' {end_date} {organization_id} "
                        "{location_id} GROUP BY time(1d)"
                    )
                },
                "query_default_param": {
                    "organization_id": "",
                    "location_id": "",
                },
                "colors": [
                    DEFAULT_COLORS[7],
                    DEFAULT_COLORS[0],
                    DEFAULT_COLORS[1],
                ],
            },
            "gen_rad_session": {
                "type": "stackedbar+lines",
                "calculate_total": True,
                "fill": "none",
                "trace_type": user_signups_chart_traces,
                "trace_order": user_signups_chart_order,
                "title": _("Unique RADIUS Users"),
                "label": _("General Unique RADIUS Users"),
                "description": _(
                    "Unique RADIUS users from accounting sessions collected hourly."
                ),
                "summary_labels": session_chart_summary_labels,
                "trace_labels": user_signups_chart_trace_labels,
                "unit": "",
                "order": 243,
                "query": {
                    "influxdb": (
                        "SELECT COUNT(DISTINCT(username)) FROM {key} "
                        "WHERE time >= '{time}' {end_date} {organization_id} "
                        "{location_id} GROUP by time(1d), method"
                    )
                },
                "query_default_param": {
                    "organization_id": "",
                    "location_id": "",
                },
                "colors": user_singups_chart_config["colors"],
            },
        },
    },
}
