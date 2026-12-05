"""Проверки источников ключей без сетевых запросов."""

import io
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import monitor


def simulated_vt_payload():
    return {
        "data": {
            "type": "ip_address",
            "id": "1.1.1.1",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 20,
                    "undetected": 5,
                },
            },
        },
    }


class LocalKeyTests(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.env_file = Path(temp_dir.name) / ".env"
        isolated_env = patch.dict(os.environ, {}, clear=True)
        isolated_env.start()
        self.addCleanup(isolated_env.stop)

    def resolve(self, name="VT_API_KEY", label="VirusTotal", force=False):
        return monitor.get_api_key(
            label, name, None, force, env_file=self.env_file
        )

    def test_environment_has_priority_over_local_file(self):
        self.env_file.write_text("VT_API_KEY=file-value\n", encoding="utf-8")
        os.environ["VT_API_KEY"] = "environment-value"
        with patch.object(monitor, "read_secret") as prompt:
            self.assertEqual(self.resolve(), "environment-value")
        prompt.assert_not_called()

    def test_local_file_supports_both_keys_and_comments(self):
        self.env_file.write_text(
            "# API keys for tests\n\n"
            "VT_API_KEY=file-vt-value\n"
            "VULNERS_API_KEY=file-vulners-value\n",
            encoding="utf-8",
        )
        os.environ["VT_API_KEY"] = "  "
        with patch.object(monitor, "read_secret") as prompt:
            with patch.object(
                monitor, "terminal_available", return_value=False
            ):
                self.assertEqual(self.resolve(), "file-vt-value")
                self.assertEqual(
                    self.resolve("VULNERS_API_KEY", "Vulners"),
                    "file-vulners-value",
                )
        prompt.assert_not_called()

    def test_default_file_is_relative_to_project_root(self):
        self.env_file.write_text("VT_API_KEY=file-value\n", encoding="utf-8")
        with patch.object(monitor, "ROOT", self.env_file.parent):
            key = monitor.get_api_key("VirusTotal", "VT_API_KEY", None, False)
        self.assertEqual(key, "file-value")

    def test_prompt_key_bypasses_environment_and_local_file(self):
        os.environ["VT_API_KEY"] = "environment-value"
        self.env_file.write_text("malformed line\n", encoding="utf-8")
        with patch.object(monitor, "terminal_available", return_value=True):
            with patch.object(
                monitor, "read_secret", return_value="prompt-value"
            ) as prompt:
                self.assertEqual(self.resolve(force=True), "prompt-value")
        prompt.assert_called_once()
        self.assertIn("VirusTotal", prompt.call_args.args[0])

    def test_missing_file_prompts_in_interactive_terminal(self):
        console = io.StringIO()
        with redirect_stdout(console), redirect_stderr(console):
            with patch.object(
                monitor, "terminal_available", return_value=True
            ):
                with patch.object(
                    monitor, "read_secret", return_value="prompt-value"
                ) as prompt:
                    self.assertEqual(self.resolve(), "prompt-value")
        prompt.assert_called_once()
        self.assertIn(".env", prompt.call_args.args[0])
        self.assertNotIn("prompt-value", console.getvalue())

    def test_missing_key_in_noninteractive_terminal_does_not_prompt(self):
        with patch.object(monitor, "terminal_available", return_value=False):
            with patch.object(monitor, "read_secret") as prompt:
                with self.assertRaises(ValueError) as error:
                    self.resolve()
        prompt.assert_not_called()
        self.assertIn("VT_API_KEY", str(error.exception))
        self.assertIn(".env", str(error.exception))

    def test_malformed_file_does_not_disclose_line_content(self):
        marker = "should-not-be-disclosed"
        self.env_file.write_text(f"VT_API_KEY {marker}\n", encoding="utf-8")
        console = io.StringIO()
        with redirect_stdout(console), redirect_stderr(console):
            with patch.object(
                monitor, "terminal_available", return_value=False
            ):
                with self.assertRaises(ValueError) as error:
                    self.resolve()
        diagnostic = str(error.exception) + console.getvalue()
        self.assertIn(".env", diagnostic)
        self.assertNotIn(marker, diagnostic)

    def test_live_uses_each_local_key_for_its_service(self):
        vt_key = "test-file-vt-key"
        vulners_key = "test-file-vulners-key"
        cve = "CVE-2021-44228"
        self.env_file.write_text(
            f"VT_API_KEY={vt_key}\nVULNERS_API_KEY={vulners_key}\n",
            encoding="utf-8",
        )
        fake_cve = {"cve": cve, "cvss_version": "3.1", "cvss_score": 10.0}
        console = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(console))
            stack.enter_context(redirect_stderr(console))
            stack.enter_context(
                patch.object(monitor, "ROOT", self.env_file.parent)
            )
            stack.enter_context(patch.object(monitor.requests, "Session"))
            prompt = stack.enter_context(patch.object(monitor, "read_secret"))
            vt = stack.enter_context(
                patch.object(
                    monitor, "fetch_vt", return_value=simulated_vt_payload()
                )
            )
            vulners = stack.enter_context(
                patch.object(monitor, "fetch_vulners", return_value=fake_cve)
            )
            code = monitor.main(
                [
                    "--mode",
                    "live",
                    "--ip",
                    "1.1.1.1",
                    "--cve",
                    cve,
                    "--notify",
                    "none",
                ]
            )
        self.assertEqual(code, 0)
        prompt.assert_not_called()
        self.assertEqual(vt.call_args.args[:2], ("1.1.1.1", vt_key))
        self.assertEqual(vulners.call_args.args[:2], (cve, vulners_key))
        (report_file,) = self.env_file.parent.glob("output/live/*/report.json")
        report = report_file.read_text(encoding="utf-8")
        self.assertTrue(json.loads(report)["real_vulners_verified"])
        self.assertNotIn(vt_key, report + console.getvalue())
        self.assertNotIn(vulners_key, report + console.getvalue())
        self.assertNotIn("VT_API_KEY", os.environ)
        self.assertNotIn("VULNERS_API_KEY", os.environ)

    def test_demo_does_not_read_local_key_file(self):
        console = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(console))
            stack.enter_context(redirect_stderr(console))
            stack.enter_context(
                patch.object(monitor, "ROOT", self.env_file.parent)
            )
            read_keys = stack.enter_context(
                patch.object(monitor, "read_local_api_keys")
            )
            network = stack.enter_context(
                patch.object(monitor.requests, "Session")
            )
            self.assertEqual(monitor.main(["--mode", "demo"]), 0)
        read_keys.assert_not_called()
        network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
