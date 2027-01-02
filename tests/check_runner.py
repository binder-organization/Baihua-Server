"""Run separately from the service suite without starting servers or Docker."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from run_tests import TestRun
from suite_contract import (
    LOCAL_ONLY, RELAY, allowed_skip, complete, validate_selection, verify_results, write_results,
)


class CollectionChecks(unittest.TestCase):
    def test_same_size_replacement_is_detected(self):
        with self.assertRaisesRegex(ValueError, "second"):
            validate_selection(["first", "replacement"], ["first", "second"])

    def test_duplicate_selection_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_selection(["first", "first"], ["first"])

    def test_missing_parameter_is_detected(self):
        with self.assertRaises(ValueError):
            validate_selection(["case 1"], ["case 1", "case 2"])

    def test_skips_require_exact_case_phase_reason_and_environment(self):
        for case, (phase, reason) in LOCAL_ONLY.items():
            self.assertTrue(allowed_skip("container", case, phase, reason))
            self.assertFalse(allowed_skip("local", case, phase, reason))
            self.assertFalse(allowed_skip("container", case, "teardown", reason))
            self.assertFalse(allowed_skip("container", case, phase, "unexpected"))
        self.assertFalse(allowed_skip("container", "other", "setup", RELAY))

    def test_partial_and_failed_execution_never_pass(self):
        for phases in ({}, {"setup": "passed", "teardown": "passed"},
                       {"setup": "passed", "call": "passed", "teardown": "failed"}):
            self.assertFalse(complete(phases))

    def test_empty_report_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            write_results(Path(directory), {}, 0)
            with self.assertRaises(RuntimeError):
                verify_results(Path(directory), "local")

    def test_reports_omit_parameter_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = {"name": "Group::method", "suffix": "[1]", "seconds": {},
                      "outcomes": dict.fromkeys(("setup", "call", "teardown"), "passed")}
            write_results(root, {"Group::method private-value": record}, 0)
            verify_results(root, "local")
            for file in root.iterdir():
                self.assertNotIn("private-value", file.read_text())
            self.assertEqual(json.loads((root / "results.json").read_text())["counts"], {"passed": 1})


class IsolationChecks(unittest.TestCase):
    def test_external_settings_are_not_inherited(self):
        with patch.dict(os.environ, {"BAIHUA_TEST_RELAY_URL": "external", "POSTGRES_HOST": "external",
                                     "PGSSLMODE": "verify-full", "PGSSLROOTCERT": "external",
                                     "PYTEST_ADDOPTS": "--collect-only", "BAIHUA_VAULT_TRANSIT_SOCKET": "external"}):
            run = TestRun()
            self.addCleanup(run.cleanup)
            for name in ("BAIHUA_TEST_RELAY_URL", "POSTGRES_HOST", "PYTEST_ADDOPTS", "BAIHUA_VAULT_TRANSIT_SOCKET",
                         "PGSSLMODE", "PGSSLROOTCERT"):
                self.assertNotIn(name, run.environment)

    def test_local_relay_database_is_distinct_and_operator_owned(self):
        settings = {
            "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "5432",
            "POSTGRES_USER": "test", "POSTGRES_PASSWORD": "test",
            "POSTGRES_DB": "baihua_test_account", "BAIHUA_TEST_RELAY_DB": "baihua_test_relay",
        }
        with patch.dict(os.environ, settings):
            run = TestRun()
            run.drop_relay_database = Mock()
            self.addCleanup(run.drop_relay_database.assert_not_called)
            self.addCleanup(run.cleanup)
            run.use_explicit_local_database()
            run.create_relay_database()
            self.assertEqual(run.relay_database, settings["BAIHUA_TEST_RELAY_DB"])
            for invalid in ("production", settings["POSTGRES_DB"]):
                os.environ["BAIHUA_TEST_RELAY_DB"] = invalid
                with self.assertRaisesRegex(RuntimeError, "separate"):
                    run.use_explicit_local_database()

    def test_unrelated_project_is_never_removed(self):
        run = TestRun()
        run.project_name = "unrelated"
        run.compose_started = True
        run.compose = Mock()
        with self.assertRaises(RuntimeError):
            run.cleanup()
        run.compose.assert_not_called()
        self.assertFalse(run.temporary_directory.exists())

    def test_cleanup_continues_after_process_failure(self):
        run = TestRun()
        run.compose_started = True
        run.compose = Mock()
        run.relay_process = Mock()
        run.relay_process.poll.side_effect = RuntimeError("stop failed")
        with self.assertRaisesRegex(RuntimeError, "stop failed"):
            run.cleanup()
        run.compose.assert_called_once_with("--profile", "container", "down", "-v", "--remove-orphans")
        self.assertFalse(run.temporary_directory.exists())

    def test_cleanup_failure_is_visible(self):
        run = TestRun()
        run.compose_started = True
        run.compose = Mock(side_effect=RuntimeError("cleanup failed"))
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            run.cleanup()
        self.assertFalse(run.temporary_directory.exists())

    def test_stalled_child_is_killed_and_reaped(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("child", 5), 0]
        TestRun.stop_process(process)
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
