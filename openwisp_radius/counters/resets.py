from calendar import monthrange
from datetime import date, datetime, timedelta

from dateutil.relativedelta import relativedelta


def _today():
    return date.today()


def _timestamp(start, end):
    return int(start.timestamp()), int(end.timestamp())


def _daily(user=None, **kwargs):
    dt = _today()
    start = datetime(dt.year, dt.month, dt.day)
    end = datetime(dt.year, dt.month, dt.day) + timedelta(days=1)
    return _timestamp(start, end)


def _weekly(user=None, **kwargs):
    dt = _today()
    start = dt - timedelta(days=dt.weekday())
    start = datetime(start.year, start.month, start.day)
    end = start + timedelta(days=7)
    return _timestamp(start, end)


def _monthly(user=None, **kwargs):
    dt = _today()
    start = datetime(dt.year, dt.month, 1)
    end = datetime(dt.year, dt.month, 1) + relativedelta(months=1)
    return _timestamp(start, end)


def _monthly_subscription(user, **kwargs):
    dt = _today()
    day_joined = user.date_joined.day

    def _get_boundary(year, month):
        day = min(day_joined, monthrange(year, month)[1])
        return datetime(year, month, day)

    # subscription cycle starts on the day of month the user joined
    # or on the last day of shorter months
    start = _get_boundary(dt.year, dt.month)
    # if the start date is in the future, shift to previous month
    if start > datetime(dt.year, dt.month, dt.day):
        if dt.month == 1:
            start = _get_boundary(dt.year - 1, 12)
        else:
            start = _get_boundary(dt.year, dt.month - 1)
    if start.month == 12:
        end = _get_boundary(start.year + 1, 1)
    else:
        end = _get_boundary(start.year, start.month + 1)
    return _timestamp(start, end)


def _never(user=None, **kwargs):
    return 0, None


resets = {
    "daily": _daily,
    "weekly": _weekly,
    "monthly": _monthly,
    "monthly_subscription": _monthly_subscription,
    "never": _never,
}
