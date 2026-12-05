"""Проверки правил анализа и запуска без внешних запросов."""

import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
import warnings
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import monitor


def event(kind="alert", **changes):
    result = {
        "event_type": kind,
        "timestamp": "2026-11-30T10:00:00Z",
        "src_ip": "203.0.113.10",
        "dest_ip": "10.0.0.1",
    }
    if kind == "dns":
        result["dns"] = {"type": "query"}
    else:
        result["alert"] = {"severity": 1, "signature": "Учебная сигнатура"}
    result.update(changes)
    return result


def payload(ip="1.1.1.1", malicious=3):
    stats = {
        "malicious": malicious,
        "suspicious": 0,
        "harmless": 20,
        "undetected": 5,
    }
    return {
        "data": {
            "type": "ip_address",
            "id": ip,
            "attributes": {"last_analysis_stats": stats},
        }
    }


def response(status, body):
    result = requests.Response()
    result.status_code = status
    result._content = (
        body if isinstance(body, bytes) else json.dumps(body).encode()
    )
    result._content_consumed = True
    return result


def unscored_cve(cve, _key, _session):
    return {"cve": cve, "cvss_score": None, "cvss_version": None}


class MonitorTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / "results"

    def write_log(self, rows):
        path = self.root / "eve.json"
        with path.open("wb") as stream:
            for row in rows:
                if not isinstance(row, bytes):
                    row = json.dumps(row).encode()
                stream.write(row + b"\n")
        return path

    def run_main(self, args=(), **kwargs):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with patch.object(
                monitor, "terminal_available", return_value=False
            ):
                code = monitor.main(
                    ["--output", str(self.output), *args], **kwargs
                )
        return code, stdout.getvalue() + stderr.getvalue()

    def read_outputs(self):
        (folder,) = self.output.glob("run-*")
        report = json.loads(
            (folder / "report.json").read_text(encoding="utf-8")
        )
        with (folder / "report.csv").open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            rows = list(csv.DictReader(stream))
        magic = (folder / "threats.png").read_bytes()[:8]
        self.assertEqual(magic, b"\x89PNG\r\n\x1a\n")
        self.assertEqual(report["summary"]["findings"], len(rows))
        self.assertEqual(len(rows), len(report["findings"]))
        return report, rows

    def test_demo_end_to_end_and_offline(self):
        with patch.object(requests, "Session") as session:
            code, _ = self.run_main()
        session.assert_not_called()
        report, rows = self.read_outputs()
        self.assertEqual(code, 0)
        self.assertEqual(report["run_status"], "complete")
        self.assertEqual(len(rows), 9)
        self.assertEqual(sum(r["action"] == "simulate_block" for r in rows), 2)
        self.assertFalse(report["real_api_verified"])
        self.assertTrue(all(r["executed_block"] == "false" for r in rows))
        self.assertEqual(report["sources"]["virustotal"]["api_requests"], 0)

    def test_damaged_rows_and_oversized_line_preserve_log(self):
        log = self.write_log(
            [event(), b"\xff", b"x" * 1500, b"{", b"[" * 3000, event()]
        )
        original = log.read_bytes()
        with patch.object(monitor, "MAX_LOG_LINE_BYTES", 512):
            code, _ = self.run_main(("--log", str(log)))
        report, _ = self.read_outputs()
        source = report["sources"]["suricata"]
        self.assertEqual(code, 2)
        self.assertEqual(source["events"], 2)
        self.assertEqual(source["invalid_lines"], 4)
        self.assertEqual(source["status"], "partial")
        self.assertEqual(
            source["sha256"], hashlib.sha256(original).hexdigest()
        )
        self.assertEqual(log.read_bytes(), original)

    def test_rejects_bool_numeric_ip_surrogate_and_deep_json(self):
        log = self.write_log(
            [
                event(src_ip=True),
                event(alert={"severity": True}),
                event(alert={"severity": 1, "signature": "\ud800"}),
                b"[" * 3000 + b"]" * 3000,
                b'{"event_type":"flow","value":' + b"9" * 10000 + b"}",
                event(),
            ]
        )
        code, _ = self.run_main(("--log", str(log)))
        report, _ = self.read_outputs()
        self.assertEqual(code, 2)
        self.assertEqual(report["sources"]["suricata"]["invalid_lines"], 5)
        self.assertEqual(report["summary"]["by_rule"]["suricata_alert"], 1)

    def test_diagnostics_limit(self):
        log = self.write_log([b"invalid"] * 64 + [event()])
        code, _ = self.run_main(("--log", str(log)))
        report, _ = self.read_outputs()
        self.assertEqual(code, 2)
        self.assertEqual(report["sources"]["suricata"]["invalid_lines"], 64)
        self.assertEqual(len(report["warnings"]), 20)

    def test_formula_neutralization_in_csv(self):
        description = "  =2+2"
        log = self.write_log(
            [event(alert={"severity": 1, "signature": description})]
        )
        code, _ = self.run_main(("--log", str(log)))
        report, rows = self.read_outputs()
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"][0]["description"], description)
        self.assertEqual(rows[0]["description"], "'" + description)

    def test_reports_are_published_together_and_previous_run_is_intact(self):
        code, _ = self.run_main()
        self.assertEqual(code, 0)
        (folder,) = self.output.glob("run-*")
        initial = {f.name: f.read_bytes() for f in folder.iterdir()}
        with patch.object(
            Path, "rename", side_effect=PermissionError("locked")
        ):
            code, _ = self.run_main()
        self.assertEqual(code, 2)
        self.assertEqual(list(self.output.iterdir()), [folder])
        self.assertEqual(
            {f.name: f.read_bytes() for f in folder.iterdir()}, initial
        )
        code, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(len(list(self.output.glob("run-*"))), 2)

    def test_dns_sliding_window_unsorted_rows_duplicate_time_and_cutoff(self):
        addresses = ("10.0.0.2", "10.0.0.3")
        with closing(monitor.open_database(self.root / "dns.sqlite3")) as db:
            for ip, timestamp in (
                (addresses[0], 60),
                (addresses[1], 10),
                (addresses[0], 0),
                (addresses[0], 60),
                (addresses[0], 59),
            ):
                db.execute(
                    "INSERT INTO dns VALUES (?, ?)", (ip, timestamp * 1000000)
                )
            monitor.detect_dns(db, 3, 60)
            (finding,) = monitor.findings_from(db)
        self.assertEqual(finding["ip"], addresses[0])
        self.assertEqual(finding["evidence"]["count"], 3)

    def test_time_validates_fraction_and_time_zone(self):
        self.assertEqual(
            monitor.parse_time("2026-03-07T00:00:00.1+0000"),
            monitor.parse_time("2026-03-07T00:00:00.100000Z"),
        )
        for value in ("2026-03-07T00:00:00", "2026-03-07T00:00:00+00:90"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                monitor.parse_time(value)

    def test_live_success_uses_fixed_api_and_deduplicates_ip(self):
        args = ("--mode", "live", "--ip", "1.1.1.1", "--ip", "1.1.1.1")
        secret = "test-not-a-real-api-key"
        with patch.object(requests, "Session") as constructor, patch.object(
            monitor, "fetch_vulners", side_effect=unscored_cve
        ):
            session = constructor.return_value.__enter__.return_value
            session.get.return_value = response(200, payload())
            code, console = self.run_main(
                args, api_key=secret, vulners_api_key="test-vulners-key"
            )
        report, _ = self.read_outputs()
        self.assertEqual(code, 0)
        self.assertTrue(report["real_api_verified"])
        self.assertEqual(report["sources"]["virustotal"]["api_requests"], 1)
        self.assertNotIn(secret, console + json.dumps(report))
        session.get.assert_called_once()
        self.assertEqual(
            session.get.call_args.args[0], monitor.VT_URL + "1.1.1.1"
        )
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
        self.assertTrue(session.get.call_args.kwargs["verify"])

    def test_api_failure_saves_partial_report_without_secret(self):
        secret = "test-not-a-real-api-key"
        with patch.object(requests, "Session") as constructor:
            session = constructor.return_value.__enter__.return_value
            session.get.return_value = response(429, {"error": secret})
            code, console = self.run_main(
                ("--mode", "live", "--ip", "1.1.1.1"),
                api_key=secret,
                vulners_api_key="",
            )
        report, rows = self.read_outputs()
        self.assertEqual(code, 2)
        self.assertEqual(len(rows), 5)
        self.assertIn("429", report["errors"][0])
        self.assertFalse(report["real_api_verified"])
        self.assertNotIn(secret, console + json.dumps(report))

    def test_bad_or_oversized_api_responses_are_rejected(self):
        session = Mock()
        for status, body in (
            (302, b"not read"),
            (200, payload(ip="8.8.8.8")),
            (200, payload(malicious=True)),
            (200, b"not json"),
        ):
            with self.subTest(status=status, body=body):
                session.get.return_value = response(status, body)
                with self.assertRaises((ValueError, RuntimeError)):
                    monitor.fetch_vt("1.1.1.1", "test-key", session)
        session.get.return_value = response(200, b"x" * 129)
        with patch.object(monitor, "VT_MAX_RESPONSE_BYTES", 128):
            with self.assertRaisesRegex(ValueError, "размер"):
                monitor.fetch_vt("1.1.1.1", "test-key", session)

    def test_getpass_fails_closed_if_terminal_would_echo(self):
        with patch.object(monitor.sys.stdin, "isatty", return_value=False):
            with self.assertRaises(ValueError):
                monitor.read_secret("key: ")

        def fallback(_):
            warnings.warn("Echo fallback", monitor.getpass.GetPassWarning)

        with patch.object(monitor.sys.stdin, "isatty", return_value=True):
            with patch.object(
                monitor.getpass, "getpass", side_effect=fallback
            ):
                with self.assertRaises(ValueError):
                    monitor.read_secret("key: ")

    def test_telegram_only_sends_counts_and_records_delivery(self):
        variables = {
            "THREAT_TELEGRAM_BOT_TOKEN": "123456:Mock_token",
            "THREAT_TELEGRAM_CHAT_ID": "654321",
        }
        with patch.dict(os.environ, variables), patch.object(
            monitor, "fetch_vulners", side_effect=unscored_cve
        ):
            with patch.object(requests, "Session") as factory:
                session = factory.return_value.__enter__.return_value
                session.get.return_value = response(200, payload(malicious=0))
                session.post.return_value = response(200, {"ok": True})
                code, _ = self.run_main(
                    ("--mode", "live", "--ip", "1.1.1.1", "--telegram"),
                    api_key="test-key",
                    vulners_api_key="test-vulners-key",
                )
        report, _ = self.read_outputs()
        self.assertEqual(code, 0)
        self.assertEqual(report["notifications"]["telegram"]["status"], "sent")
        body = session.post.call_args.kwargs["json"]
        self.assertEqual(body["chat_id"], 654321)
        self.assertIn("5", body["text"])
        for sensitive in ("1.1.1.1", "203.0.113.10", "Mock_token", "test-key"):
            self.assertNotIn(sensitive, body["text"])


if __name__ == "__main__":
    unittest.main()
