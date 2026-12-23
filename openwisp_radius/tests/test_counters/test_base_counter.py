from datetime import datetime
from unittest.mock import patch

from freezegun import freeze_time

from openwisp_utils.tests import capture_any_output

from ... import settings as app_settings
from ...counters.base import BaseCounter, BaseDailyCounter, BaseMontlhyTrafficCounter
from ...counters.exceptions import SkipCheck
from ...counters.resets import resets
from ...utils import load_model
from ..mixins import BaseTransactionTestCase
from .utils import TestCounterMixin

RadiusAccounting = load_model("RadiusAccounting")


class TestBaseCounter(TestCounterMixin, BaseTransactionTestCase):
    @capture_any_output()
    def test_wrong_reset_time(self):
        class BrokenCounter(BaseCounter):
            counter_name = "Broken"
            check_name = "Broken"
            reply_name = "Broken"
            reset = "broken"
            sql = "broken"

            def get_sql_params(self, start_time, end_time):
                return []

        opts = self._get_kwargs("Max-Daily-Session")
        counter = BrokenCounter(**opts)
        with self.assertRaises(SkipCheck) as ctx:
            counter.get_reset_timestamps()
        self.assertEqual(ctx.exception.level, "error")

    def test_abstract_instantiation(self):
        opts = self._get_kwargs("Max-Daily-Session")

        with self.assertRaises(TypeError) as ctx:
            BaseCounter(**opts)
        self.assertIn("abstract class BaseCounter", str(ctx.exception))

    def test_reply_name_backward_compatibility(self):
        options = self._get_kwargs("Session-Timeout")

        class BackwardCompatibleCounter(BaseCounter):
            check_name = "Max-Daily-Session"
            counter_name = "BackwardCompatibleCounter"
            reset = "daily"
            sql = "SELECT 1"

            def get_sql_params(self, start_time, end_time):
                return []

        with self.subTest("Counter does not implement reply_names or reply_name"):
            counter = BackwardCompatibleCounter(**options)
            with self.assertRaises(NotImplementedError) as ctx:
                counter.reply_names
            self.assertIn(
                "Counter classes must define 'reply_names' property.",
                str(ctx.exception),
            )

        BackwardCompatibleCounter.reply_name = "Session-Timeout"
        with self.subTest("Counter does not implement reply_names, uses reply_name"):
            counter = BackwardCompatibleCounter(**options)
            self.assertEqual(counter.reply_names, ("Session-Timeout",))

        BackwardCompatibleCounter.reply_name = ("Session-Timeout",)
        with self.subTest("Counter implements reply_names as tuple"):
            counter = BackwardCompatibleCounter(**options)
            self.assertEqual(counter.reply_names, ("Session-Timeout",))

    @freeze_time("2021-11-03T08:21:44-04:00")
    def test_resets(self):
        with self.subTest("daily"):
            start, end = resets["daily"]()
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(str(datetime.fromtimestamp(start)), "2021-11-03 00:00:00")
            self.assertEqual(str(datetime.fromtimestamp(end)), "2021-11-04 00:00:00")

        with self.subTest("weekly"):
            start, end = resets["weekly"]()
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(str(datetime.fromtimestamp(start)), "2021-11-01 00:00:00")
            self.assertEqual(str(datetime.fromtimestamp(end)), "2021-11-08 00:00:00")

        with self.subTest("monthly"):
            start, end = resets["monthly"]()
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(str(datetime.fromtimestamp(start)), "2021-11-01 00:00:00")
            self.assertEqual(str(datetime.fromtimestamp(end)), "2021-12-01 00:00:00")

        user = self._get_user()

        with self.subTest("monthly_subscription same month"):
            user.date_joined = datetime.fromisoformat("2021-07-02 12:34:58")
            user.save(update_fields=["date_joined"])
            start, end = resets["monthly_subscription"](user)
            self.assertIsInstance(start, int)
            self.assertIsInstance(end, int)
            self.assertEqual(str(datetime.fromtimestamp(start)), "2021-11-02 00:00:00")
            self.assertEqual(str(datetime.fromtimestamp(end)), "2021-12-02 00:00:00")

        with self.subTest("monthly_subscription prev month"):
            user.date_joined = datetime.fromisoformat("2021-07-22 12:34:58")
            user.save(update_fields=["date_joined"])
            start, end = resets["monthly_subscription"](user)
            self.assertEqual(str(datetime.fromtimestamp(start)), "2021-10-22 00:00:00")
            self.assertEqual(str(datetime.fromtimestamp(end)), "2021-11-22 00:00:00")

        with self.subTest("monthly_subscription last day of shorter month"):
            user.date_joined = datetime.fromisoformat("2022-01-31 12:34:58")
            user.save(update_fields=["date_joined"])
            for today, expected_start, expected_end in (
                ("2023-02-28", "2023-02-28", "2023-03-31"),
                ("2023-03-01", "2023-02-28", "2023-03-31"),
                ("2023-03-31", "2023-03-31", "2023-04-30"),
                ("2024-02-28", "2024-01-31", "2024-02-29"),
                ("2024-02-29", "2024-02-29", "2024-03-31"),
            ):
                with self.subTest(today=today), freeze_time(today):
                    start, end = resets["monthly_subscription"](user)
                    self.assertEqual(
                        str(datetime.fromtimestamp(start)), f"{expected_start} 00:00:00"
                    )
                    self.assertEqual(
                        str(datetime.fromtimestamp(end)), f"{expected_end} 00:00:00"
                    )

        with self.subTest("monthly_subscription day 30 in february"):
            user.date_joined = datetime.fromisoformat("2023-01-30 12:34:58")
            user.save(update_fields=["date_joined"])
            for today, expected_start, expected_end in (
                ("2023-02-28", "2023-02-28", "2023-03-30"),
                ("2023-03-01", "2023-02-28", "2023-03-30"),
            ):
                with self.subTest(today=today), freeze_time(today):
                    start, end = resets["monthly_subscription"](user)
                    self.assertEqual(
                        str(datetime.fromtimestamp(start)), f"{expected_start} 00:00:00"
                    )
                    self.assertEqual(
                        str(datetime.fromtimestamp(end)), f"{expected_end} 00:00:00"
                    )

        with self.subTest("monthly_subscription year boundary"):
            user.date_joined = datetime.fromisoformat("2023-12-31 12:34:58")
            user.save(update_fields=["date_joined"])
            with freeze_time("2024-01-01"):
                start, end = resets["monthly_subscription"](user)
                self.assertEqual(
                    str(datetime.fromtimestamp(start)), "2023-12-31 00:00:00"
                )
                self.assertEqual(
                    str(datetime.fromtimestamp(end)), "2024-01-31 00:00:00"
                )

        with self.subTest("never"):
            start, end = resets["never"]()
            self.assertEqual(start, 0)
            self.assertEqual(str(datetime.fromtimestamp(start)), "1970-01-01 00:00:00")
            self.assertIsNone(end)

    @patch.object(
        app_settings, "RADIUS_ATTRIBUTES_TYPE_MAP", {"Max-Input-Octets": "bytes"}
    )
    def test_get_attribute_type(self):
        class MaxInputOctetsCounter(BaseDailyCounter):
            check_name = "Max-Input-Octets"

        self.assertEqual(BaseDailyCounter.get_attribute_type(), "seconds")
        self.assertEqual(BaseMontlhyTrafficCounter.get_attribute_type(), "bytes")
        self.assertEqual(MaxInputOctetsCounter.get_attribute_type(), "bytes")

    def test_consumption_and_reset_share_period(self):
        class Counter(BaseDailyCounter):
            counter_name = "SnapshotCounter"
            sql = "SELECT 0"

            def get_counter(self):
                self.counter_calls += 1
                return super().get_counter()

            def consumed(self):
                self.consumed_calls += 1
                return self.get_counter() + 1

        options = self._get_kwargs("Max-Daily-Session")
        counter = Counter(**options)
        counter.counter_calls = 0
        counter.consumed_calls = 0

        with self.subTest("boundary crossing and overridden methods"):
            with (
                patch.object(
                    counter,
                    "get_reset_timestamps",
                    side_effect=[(100, 200), (200, 300)],
                ) as get_reset,
                patch.object(
                    counter, "_get_counter", side_effect=lambda start, end: start
                ) as query,
            ):
                self.assertEqual(
                    counter.get_consumption_and_reset(),
                    (101, 200),
                    "Consumption and reset must refer to the same period.",
                )
                query.assert_called_once_with(100, 200)
                self.assertEqual(get_reset.call_count, 1)
                self.assertEqual(counter.consumed_calls, 1)
                self.assertEqual(counter.counter_calls, 1)
                self.assertEqual(counter.get_counter(), 200)
                self.assertEqual(get_reset.call_count, 2)

        with self.subTest("period is cleared when consumption raises"):
            counter = Counter(**options)
            counter.counter_calls = 0
            with (
                patch.object(
                    counter,
                    "get_reset_timestamps",
                    side_effect=[(100, 200), (200, 300)],
                ),
                patch.object(counter, "consumed", side_effect=ValueError("invalid")),
                patch.object(
                    counter, "_get_counter", side_effect=lambda start, end: start
                ),
            ):
                with self.assertRaises(ValueError):
                    counter.get_consumption_and_reset()
                self.assertEqual(counter.get_counter(), 200)


del BaseTransactionTestCase
