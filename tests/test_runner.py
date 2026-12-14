"""Check RADIUS full-suite configuration and retry selection."""

import os
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch


class TestFullSuite(unittest.TestCase):
    def test_full_suite_selects_each_configuration_and_retries(self):
        runner = runpy.run_path("runtests")

        def execute(command, **kwargs):
            status = 1 if "--parallel" in command else 0
            if status and kwargs.get("check"):
                raise subprocess.CalledProcessError(status, command)
            return subprocess.CompletedProcess(command, status)

        with patch.dict(os.environ, {"SAMPLE_APP": "1", "MONITORING_INTEGRATION": "1"}):
            with patch("subprocess.run") as run:
                run.side_effect = execute
                runner["run_full_suite"]()
            calls = run.call_args_list
            self.assertEqual(len(calls), 9)
            self.assertEqual(
                [call.args[0] for call in calls],
                [
                    ["coverage", "erase"],
                    [
                        "coverage",
                        "run",
                        "./runtests",
                        "--suite",
                        "--parallel",
                        "--exclude-tag=no_parallel",
                    ],
                    ["./runtests", "--suite", "--exclude-tag=no_parallel"],
                    [
                        "coverage",
                        "run",
                        "./runtests",
                        "--suite",
                        "--parallel",
                        "--exclude-tag=no_parallel",
                        "--exclude-tag=selenium_tests",
                    ],
                    [
                        "./runtests",
                        "--suite",
                        "--exclude-tag=no_parallel",
                        "--exclude-tag=selenium_tests",
                    ],
                    ["coverage", "run", "./runtests", "--suite"],
                    ["coverage", "run", "./runtests", "--suite", "--tag=no_parallel"],
                    ["coverage", "combine"],
                    ["coverage", "xml"],
                ],
            )
            for index in (1, 2, 5):
                self.assertNotIn("SAMPLE_APP", calls[index].kwargs["env"])
            for index in (3, 4):
                self.assertEqual(calls[index].kwargs["env"]["SAMPLE_APP"], "1")
            for index in (1, 2, 3, 4, 6):
                self.assertNotIn("MONITORING_INTEGRATION", calls[index].kwargs["env"])
            self.assertEqual(calls[5].kwargs["env"]["MONITORING_INTEGRATION"], "1")

    def test_successful_parallel_runs_do_not_retry(self):
        runner = runpy.run_path("runtests")
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            runner["run_full_suite"]()
        calls = run.call_args_list
        self.assertEqual(len(calls), 7)
        self.assertTrue(all(call.args[0][0] != "./runtests" for call in calls))

    def test_terminal_failure_stops_the_suite(self):
        runner = runpy.run_path("runtests")

        def execute(command, **kwargs):
            status = 1 if "--tag=no_parallel" in command else 0
            if status and kwargs.get("check"):
                raise subprocess.CalledProcessError(status, command)
            return subprocess.CompletedProcess(command, status)

        with patch("subprocess.run", side_effect=execute) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                runner["run_full_suite"]()
        self.assertEqual(run.call_count, 5)

    def test_focused_monitoring_labels_select_monitoring_settings(self):
        labels = (
            "openwisp_radius.integrations.monitoring.tests",
            "openwisp_radius.integrations.monitoring.management.commands."
            "test_rebuild_radius_accounting_metrics",
            "openwisp_radius.integrations.monitoring.tests.test_admin."
            "TestDeviceAdmin.test_radius_session_tab",
        )
        for label in labels:
            with self.subTest(label=label), patch.dict(os.environ), patch.object(
                sys, "path", sys.path[:]
            ), patch.object(sys, "argv", ["runtests", label]):
                os.environ.pop("MONITORING_INTEGRATION", None)

                def setup():
                    self.assertEqual(os.environ["MONITORING_INTEGRATION"], "1")

                with patch("django.setup", side_effect=setup), patch(
                    "openwisp_utils.test.runner.validate_test_labels"
                ) as validate, patch(
                    "django.core.management.execute_from_command_line"
                ) as execute:
                    with self.assertRaises(SystemExit) as result:
                        runpy.run_path("runtests", run_name="__main__")
                self.assertEqual(result.exception.code, 0)
                validate.assert_called_once()
                execute.assert_called_once_with(["runtests", "test", label])

    def test_full_entrypoint_runs_runner_tests(self):
        with patch.object(sys, "argv", ["runtests"]):
            with patch("subprocess.run") as run:
                run.return_value.returncode = 0
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path("runtests", run_name="__main__")
        self.assertEqual(result.exception.code, 0)
        self.assertEqual(
            run.call_args_list[0].args[0],
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                "tests",
                "-p",
                "test_runner.py",
            ],
        )

    def test_focused_runner_tests_do_not_run_full_suite(self):
        with patch.object(sys, "argv", ["runtests", "tests/test_runner.py"]):
            with patch("subprocess.run") as run:
                run.return_value.returncode = 0
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path("runtests", run_name="__main__")
        self.assertEqual(result.exception.code, 0)
        run.assert_called_once()

    def test_failing_runner_tests_stop_full_suite(self):
        failure = subprocess.CalledProcessError(1, "unittest")
        with patch.object(sys, "argv", ["runtests"]):
            with patch("subprocess.run", side_effect=failure) as run:
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path("runtests", run_name="__main__")
        self.assertEqual(result.exception.code, 1)
        run.assert_called_once()

    def test_monitoring_only_entrypoint_excludes_selenium(self):
        with patch.dict(os.environ, {"MONITORING_INTEGRATION": "1"}):
            with patch.object(sys, "argv", ["runtests"]):
                with patch("subprocess.run") as run:
                    run.return_value.returncode = 0
                    with self.assertRaises(SystemExit) as result:
                        runpy.run_path("runtests", run_name="__main__")
        self.assertEqual(result.exception.code, 0)
        self.assertEqual(
            [call.args[0] for call in run.call_args_list[1:]],
            [
                ["coverage", "erase"],
                [
                    "coverage",
                    "run",
                    "./runtests",
                    "--suite",
                    "--exclude-tag=no_parallel",
                    "--exclude-tag=selenium_tests",
                ],
                ["coverage", "combine"],
                ["coverage", "xml"],
            ],
        )
