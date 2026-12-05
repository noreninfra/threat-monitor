"""Проверки совместной работы источников и каналов уведомления."""

import csv
import io
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import monitor
import notifications
import vulners_source

CVE_HIGH = "CVE-2021-44228"
CVE_LOW = "CVE-2023-38546"
VT_KEY = "test-only-vt-key"
VULNERS_KEY = "test-only-vulners-key"
TG_TOKEN = "123456:Test_Telegram_Token"
TG_CHAT = "654321"


def vt_report(score=0):
    return {
        "data": {
            "type": "ip_address",
            "id": "1.1.1.1",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": score,
                    "suspicious": 0,
                    "harmless": 20,
                    "undetected": 5,
                }
            },
        },
    }


def cve_report(cve=CVE_HIGH, score=9.8):
    return {"cve": cve, "cvss_score": score, "cvss_version": "3.1"}


def json_response(body, status=200):
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(body).encode("utf-8")
    response._content_consumed = True
    return response


class ThreeSourceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "reports"
        self.live_args = (
            "--mode",
            "live",
            "--ip",
            "1.1.1.1",
            "--cve",
            CVE_HIGH,
        )

    def run_monitor(self, *args, **kwargs):
        console = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(console))
            stack.enter_context(redirect_stderr(console))
            stack.enter_context(
                patch.object(monitor, "terminal_available", return_value=False)
            )
            code = monitor.main(
                ["--output", str(self.output), *args], **kwargs
            )
        return code, console.getvalue()

    def read_report(self):
        (folder,) = self.output.glob("run-*")
        report = json.loads(
            (folder / "report.json").read_text(encoding="utf-8")
        )
        png = (folder / "threats.png").read_bytes()
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        with (folder / "report.csv").open(
            encoding="utf-8-sig", newline=""
        ) as f:
            self.assertEqual(
                len(list(csv.DictReader(f))), report["summary"]["findings"]
            )
        self.assertEqual(
            len(report["findings"]), report["summary"]["findings"]
        )
        return report

    def test_default_demo_is_offline_and_exercises_all_reactions(self):
        with patch.object(requests, "Session") as network:
            code, _ = self.run_monitor()
        network.assert_not_called()
        result = self.read_report()
        self.assertEqual(code, 0)
        self.assertEqual(result["mode"], "demo")
        self.assertEqual(result["run_status"], "complete")
        self.assertEqual(
            set(result["sources"]), {"suricata", "virustotal", "vulners"}
        )
        self.assertEqual(result["sources"]["vulners"]["status"], "demo")
        self.assertFalse(result["real_api_verified"])
        self.assertFalse(result["real_vulners_verified"])
        reactions = {item["reaction"]["action"] for item in result["findings"]}
        self.assertIn("notify", reactions)
        self.assertIn("simulate_block", reactions)
        self.assertIn("recommend_update", reactions)
        blocks = [
            item["reaction"]
            for item in result["findings"]
            if item["reaction"]["action"] == "simulate_block"
        ]
        self.assertTrue(blocks)
        for reaction in blocks:
            self.assertIs(reaction["executed_block"], False)
            self.assertTrue(reaction["playbook"])

    def test_demo_cvss_threshold_keeps_observation_below_threshold(self):
        code, _ = self.run_monitor("--mode", "demo", "--cve", CVE_LOW)
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertEqual(
            [item["cve"] for item in report["vulners_observations"]], [CVE_LOW]
        )
        self.assertFalse(
            any(item["rule"] == "vulners_cvss" for item in report["findings"])
        )

    def test_live_checks_both_services_and_does_not_write_api_keys(self):
        with patch.object(monitor, "fetch_vt", return_value=vt_report()) as vt:
            with patch.object(
                monitor, "fetch_vulners", return_value=cve_report()
            ) as vulners:
                code, console = self.run_monitor(
                    *self.live_args,
                    "--notify",
                    "none",
                    "--cvss-threshold",
                    "9.8",
                    api_key=VT_KEY,
                    vulners_api_key=VULNERS_KEY,
                )
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertTrue(report["real_api_verified"])
        self.assertTrue(report["real_vulners_verified"])
        self.assertEqual(report["sources"]["vulners"]["status"], "ok")
        vt.assert_called_once()
        self.assertEqual(vt.call_args.args[:2], ("1.1.1.1", VT_KEY))
        vulners.assert_called_once()
        self.assertEqual(vulners.call_args.args[:2], (CVE_HIGH, VULNERS_KEY))
        (cve_finding,) = [
            item
            for item in report["findings"]
            if item["rule"] == "vulners_cvss"
        ]
        self.assertEqual(cve_finding["evidence"]["cve"], CVE_HIGH)
        self.assertEqual(cve_finding["reaction"]["action"], "recommend_update")
        for secret in (VT_KEY, VULNERS_KEY):
            self.assertNotIn(secret, console + json.dumps(report))

    def test_vulners_timeout_keeps_other_sources_and_creates_report(self):
        with patch.object(monitor, "fetch_vt", return_value=vt_report()):
            with patch.object(
                monitor,
                "fetch_vulners",
                side_effect=RuntimeError("тайм-аут соединения"),
            ):
                code, _ = self.run_monitor(
                    *self.live_args,
                    "--notify",
                    "none",
                    api_key=VT_KEY,
                    vulners_api_key=VULNERS_KEY,
                )
        report = self.read_report()
        self.assertEqual(code, 2)
        self.assertEqual(report["run_status"], "incomplete")
        self.assertTrue(report["real_api_verified"])
        self.assertFalse(report["real_vulners_verified"])
        self.assertEqual(report["sources"]["vulners"]["status"], "error")
        self.assertTrue(report["errors"])
        self.assertTrue(
            any(item["source"] == "suricata" for item in report["findings"])
        )

    def test_live_prompt_requests_separate_credentials(self):
        with patch.object(
            monitor,
            "read_secret",
            side_effect=[
                VT_KEY,
                VULNERS_KEY,
            ],
        ) as secret:
            with patch.object(
                monitor, "fetch_vt", return_value=vt_report()
            ) as vt:
                with patch.object(
                    monitor, "fetch_vulners", return_value=cve_report()
                ) as vulners:
                    code, console = self.run_monitor(
                        *self.live_args, "--prompt-key", "--notify", "none"
                    )
        self.assertEqual(code, 0)
        self.assertEqual(secret.call_count, 2)
        self.assertIn("VirusTotal", secret.call_args_list[0].args[0])
        self.assertIn("Vulners", secret.call_args_list[1].args[0])
        self.assertEqual(vt.call_args.args[1], VT_KEY)
        self.assertEqual(vulners.call_args.args[1], VULNERS_KEY)
        for value in (VT_KEY, VULNERS_KEY):
            self.assertNotIn(value, console)

    def test_unscored_live_cve_is_recorded_without_recommendation(self):
        unscored = {"cve": CVE_HIGH, "cvss_score": None, "cvss_version": None}
        with patch.object(monitor, "fetch_vt", return_value=vt_report()):
            with patch.object(monitor, "fetch_vulners", return_value=unscored):
                code, _ = self.run_monitor(
                    *self.live_args,
                    "--notify",
                    "none",
                    api_key=VT_KEY,
                    vulners_api_key=VULNERS_KEY,
                )
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertTrue(report["real_vulners_verified"])
        self.assertEqual(report["sources"]["vulners"]["without_cvss"], 1)
        self.assertIsNone(report["vulners_observations"][0]["cvss_score"])
        self.assertFalse(
            any(item["rule"] == "vulners_cvss" for item in report["findings"])
        )

    def test_email_simulation_makes_no_network_requests(self):
        address = "student@example.com"
        with patch.object(requests, "Session") as network:
            code, console = self.run_monitor(
                "--notify", "email", "--email-to", address
            )
        network.assert_not_called()
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertEqual(
            report["notifications"]["email"]["status"], "simulated"
        )
        self.assertIn("имитац", console.lower())
        self.assertNotIn(address, json.dumps(report))

    def test_demo_rejects_live_telegram(self):
        with patch.object(requests, "Session") as network:
            with self.assertRaises(SystemExit) as error:
                self.run_monitor("--mode", "demo", "--notify", "telegram")
        self.assertEqual(error.exception.code, 2)
        network.assert_not_called()

    def test_interactive_telegram_error_offers_email_simulation(self):
        address = "student@example.com"
        credentials = {
            "THREAT_TELEGRAM_BOT_TOKEN": "",
            "THREAT_TELEGRAM_CHAT_ID": "",
        }
        console = io.StringIO()
        guidance = (f"{CVE_HIGH}: проверьте версию пакета.",)

        def sender(total, by_rule, token, chat_id, recommendation):
            self.assertEqual(token, TG_TOKEN)
            self.assertEqual(chat_id, TG_CHAT)
            self.assertEqual(recommendation, guidance)
            raise RuntimeError(f"Необработанная ошибка {token}")

        with patch.dict(os.environ, credentials):
            with patch(
                "builtins.input", side_effect=["1", TG_CHAT, "1", address]
            ):
                with redirect_stdout(console):
                    result = notifications.notification_result(
                        "ask",
                        {"findings": 1, "by_rule": {}},
                        guidance,
                        read_secret=lambda _: TG_TOKEN,
                        send_telegram=sender,
                    )
        self.assertEqual(result["telegram"]["status"], "error")
        self.assertEqual(result["email"]["status"], "simulated")
        self.assertIn(CVE_HIGH, console.getvalue())
        self.assertNotIn(TG_TOKEN, console.getvalue() + json.dumps(result))

    def run_telegram(self, body):
        env = {
            "THREAT_TELEGRAM_BOT_TOKEN": TG_TOKEN,
            "THREAT_TELEGRAM_CHAT_ID": TG_CHAT,
        }
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, env))
            factory = stack.enter_context(patch.object(requests, "Session"))
            session = factory.return_value.__enter__.return_value
            session.post.return_value = json_response(body)
            with patch.object(monitor, "fetch_vt", return_value=vt_report()):
                with patch.object(
                    monitor, "fetch_vulners", return_value=cve_report()
                ):
                    code, console = self.run_monitor(
                        *self.live_args,
                        "--notify",
                        "telegram",
                        api_key=VT_KEY,
                        vulners_api_key=VULNERS_KEY,
                    )
        session.post.assert_called_once()
        request = session.post.call_args.kwargs["json"]
        return code, console, request

    def test_telegram_records_confirmation_and_includes_cve_reminder(self):
        code, console, request = self.run_telegram({"ok": True})
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertEqual(report["notifications"]["telegram"]["status"], "sent")
        self.assertIn(CVE_HIGH, request["text"])
        for secret in (TG_TOKEN, VT_KEY, VULNERS_KEY):
            self.assertNotIn(
                secret, request["text"] + console + json.dumps(report)
            )

    def test_telegram_missing_confirmation_does_not_invalidate_analysis(self):
        code, console, _ = self.run_telegram({"ok": False})
        report = self.read_report()
        self.assertEqual(code, 0)
        self.assertEqual(report["run_status"], "complete")
        self.assertEqual(
            report["notifications"]["telegram"]["status"], "error"
        )
        self.assertNotIn(TG_TOKEN, console + json.dumps(report))


class VulnersTransportTests(unittest.TestCase):
    def test_lookup_uses_fixed_endpoint_and_only_requests_scoring_fields(self):
        session = Mock()
        session.post.return_value = json_response(
            {
                "result": "OK",
                "data": {
                    "documents": {
                        CVE_HIGH: {
                            "id": CVE_HIGH,
                            "cvss3": {
                                "cvssV3": {"baseScore": 9.8, "version": "3.1"}
                            },
                            "description": "test content not needed in report",
                        }
                    }
                },
            }
        )
        result = vulners_source.fetch_vulners(CVE_HIGH, VULNERS_KEY, session)
        self.assertEqual(result, cve_report())
        session.post.assert_called_once()
        args, kwargs = session.post.call_args
        self.assertTrue(args[0].startswith("https://vulners.com/api/"))
        self.assertEqual(kwargs["json"]["id"], CVE_HIGH)
        self.assertNotIn("description", kwargs["json"]["fields"])
        self.assertEqual(kwargs["headers"]["X-Api-Key"], VULNERS_KEY)
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["verify"])

    def test_free_tier_alias_with_missing_score_is_distinguished_from_zero(
        self,
    ):
        alias = "CVELIST:" + CVE_HIGH
        payload = {
            "result": "OK",
            "data": {
                "documents": {
                    alias: {
                        "id": alias,
                        "cvss": {"score": 0, "vector": "NONE"},
                    }
                }
            },
        }
        self.assertEqual(
            vulners_source.parse_vulners_response(payload, CVE_HIGH),
            {"cve": CVE_HIGH, "cvss_score": None, "cvss_version": None},
        )
        with self.assertRaises(ValueError):
            vulners_source.parse_vulners_response(payload, CVE_LOW)

    def test_vulners_error_does_not_expose_key_or_raw_body(self):
        session = Mock()
        session.post.return_value = json_response({"detail": VULNERS_KEY}, 403)
        with self.assertRaises(RuntimeError) as result:
            vulners_source.fetch_vulners(CVE_HIGH, VULNERS_KEY, session)
        self.assertIn("403", str(result.exception))
        self.assertNotIn(VULNERS_KEY, str(result.exception))


if __name__ == "__main__":
    unittest.main()
