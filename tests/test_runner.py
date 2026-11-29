"""Check RADIUS full-suite configuration and retry selection."""

import os
import runpy
import unittest
from unittest.mock import patch


class TestFullSuite(unittest.TestCase):
    def test_full_suite_selects_each_configuration_and_retries(self):
        runner = runpy.run_path("runtests")
        with patch.dict(os.environ, {"SAMPLE_APP": "1", "MONITORING_INTEGRATION": "1"}):
            with patch("subprocess.run") as run:
                run.return_value.returncode = 1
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
                    [
                        "coverage",
                        "run",
                        "./runtests",
                        "--suite",
                        "--exclude-tag=no_parallel",
                        "--exclude-tag=selenium_tests",
                    ],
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
