"""Runs the finished program against the local test site and checks what a user would see."""
import json
import os
import signal
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))
import server  # noqa: E402

PROGRAM = ""
# Real bugs this scanner cannot see yet, because it does not read JavaScript (see the README).
KNOWN_MISSES = {"/js-string", "/onclick"}


def run(*arguments):
    return subprocess.run([PROGRAM, "--rate", "0", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=60)


def scan(url, *options):
    return run("--url", url, *options)


class CommandLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.site = server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_every_labelled_page(self):
        for path, page in server.PAGES.items():
            with self.subTest(page=path, why=page.why):
                result = run(*server.scan_arguments(self.site, path))
                expected = 1 if page.vulnerable and path not in KNOWN_MISSES else 0
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_dead_site_is_not_reported_as_safe(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
        result = scan(f"http://127.0.0.1:{port}/?q=test")
        self.assertEqual(result.returncode, 2)
        self.assertIn("[ERROR]", result.stdout)
        self.assertNotIn("NO FINDING", result.stdout)
        self.assertIn("does not mean the page is safe", result.stdout)

    def test_only_the_bad_parameter_is_reported(self):
        result = scan(f"{self.site}/text?page=1&q=test&sort=up")
        self.assertEqual(result.returncode, 1)
        found = [line for line in result.stdout.splitlines() if line.startswith("[VULNERABLE]")]
        self.assertTrue(found)
        self.assertTrue(all(line.startswith("[VULNERABLE] q (query) / ") for line in found), found)

    def test_brief_failures_are_retried(self):
        result = scan(f"{self.site}/flaky?q=test", "--threads", "1")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("7 answered, 0 failed", result.stdout)
        self.assertIn("7 retries", result.stdout)

    def test_oversized_and_hanging_pages_are_errors(self):
        huge = scan(f"{self.site}/huge?q=test")
        self.assertEqual(huge.returncode, 2)
        self.assertIn("larger than the size limit", huge.stdout)
        hang = scan(f"{self.site}/hang?q=test", "--timeout", "1")
        self.assertEqual(hang.returncode, 2)

    def test_redirects_are_not_followed(self):
        result = scan(f"{self.site}/redirect?q=test")
        self.assertEqual(result.returncode, 0)
        self.assertIn("7 replies were redirects or error pages", result.stdout)

    def test_report_file(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.jsonl"
            scan(f"{self.site}/text?q=test", "--output", str(report))
            lines = [json.loads(line) for line in report.read_text().splitlines()]
            self.assertEqual([line["type"] for line in lines], ["request"] * 7 + ["summary"])
            self.assertEqual(len({line["scan_id"] for line in lines}), 1)
            summary = lines[-1]
            self.assertEqual(summary["planned"], summary["succeeded"] + summary["errors"] + summary["skipped"])

            before = report.read_text()
            scan(f"{self.site}/text", "--output", str(report))  # refused: no parameters
            self.assertEqual(report.read_text(), before, "a refused scan must not erase the last report")

    def test_windows_line_endings_in_the_probe_file(self):
        with tempfile.TemporaryDirectory() as folder:
            probes = Path(folder) / "windows.txt"
            probes.write_bytes((ROOT / "payloads" / "xss.txt").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
            result = scan(f"{self.site}/text?q=test", "--probes", str(probes))
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("7 answered, 0 failed", result.stdout)

    def test_mistakes_are_refused(self):
        for arguments in (
            [], ["--url"], ["--url", "nonsense"], ["--url", f"{self.site}/text"],
            ["--url", f"{self.site}/text?q=1", "--threads", "abc"],
            ["--url", f"{self.site}/text?q=1", "--threads", "0"],
            ["--url", f"{self.site}/text?q=1", "--threads", "8x"],
            ["--url", f"{self.site}/text?q=1", "--rate", "nan"],
            ["--url", f"{self.site}/text?q=1", "--probes", "missing.txt"],
            ["--url", f"{self.site}/text?q=1", "--colour", "red"],
            ["--url", f"{self.site}/text", "--data", "="],
            ["--url", f"{self.site}/text", "--header", "no colon"],
            ["--url", f"{self.site}/text", "--header", "A: b\r\nInjected: yes"],
            ["--url", f"{self.site}/text", "--forms"],  # there are none, so nothing to test
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run([PROGRAM, *arguments], cwd=ROOT, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr.startswith("Error: "), result.stderr)

    def test_pages_that_cut_off_the_end_of_the_input(self):
        for path in ("/cuts-the-end", "/cuts-the-end-of-a-link"):
            self.assertEqual(scan(f"{self.site}{path}?q=test").returncode, 1, path)

    def test_forms_on_a_page(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.jsonl"
            result = scan(f"{self.site}/contact", "--forms", "--cookie", "login=secret123", "--output", str(report))
            everything = result.stdout + result.stderr + report.read_text()
        self.assertEqual(result.returncode, 1, everything)
        self.assertIn(f"Form: GET {self.site}/safe-text", result.stdout)
        self.assertIn(f"Form: POST {self.site}/send", result.stdout)
        self.assertIn("elsewhere.invalid: you have not allowed that host", result.stdout)
        self.assertIn("multipart/form-data is not supported", result.stdout)
        # Found only if the hidden token and the login cookie were sent along unchanged.
        found = [line for line in result.stdout.splitlines() if line.startswith("[VULNERABLE]")]
        self.assertTrue(found and all(line.startswith("[VULNERABLE] message (form) / ") for line in found), found)
        # 7 test strings for: the cookie, the first form's field, and the second form's two fields.
        self.assertIn("28 planned, 28 answered", result.stdout)
        self.assertNotIn("secret123", everything, "a login cookie must not end up in a report")

    def test_forms_are_looked_for_with_a_plain_visit(self):
        result = scan(f"{self.site}/get-only", "--forms", "--data", "q=test")
        self.assertIn(f"Form: GET {self.site}/safe-text", result.stdout)

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a certificate")
    def test_self_made_certificates_need_the_insecure_option(self):
        with tempfile.TemporaryDirectory() as folder:
            key, certificate = Path(folder) / "key.pem", Path(folder) / "certificate.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                            "-keyout", str(key), "-out", str(certificate)], check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
        secure, site = server.start(tls=context)
        try:
            refused = scan(f"{site}/text?q=test")
            self.assertEqual(refused.returncode, 2, refused.stdout)
            self.assertIn("certificate", refused.stdout)
            self.assertEqual(scan(f"{site}/text?q=test", "--insecure").returncode, 1)
        finally:
            secure.shutdown()
            secure.server_close()

    def test_other_hosts_need_permission(self):
        # .invalid never exists and 127.0.0.2 is this computer, so nothing is sent to anyone.
        refused = scan("http://shop.invalid/?q=1")
        self.assertEqual(refused.returncode, 2)
        self.assertIn("--allow-host shop.invalid", refused.stderr)
        self.assertIn("--allow-host", scan("http://127.0.0.1@shop.invalid/?q=1").stderr)
        other = f"{self.site}/text?q=1".replace("127.0.0.1", "127.0.0.2")
        self.assertIn("--allow-host 127.0.0.2", scan(other).stderr)
        self.assertIn("[ERROR]", scan(other, "--allow-host", "127.0.0.2").stdout)  # allowed, but nobody answers there

    def test_ctrl_c_stops_cleanly(self):
        running = subprocess.Popen([PROGRAM, "--url", f"{self.site}/slow?q=1", "--rate", "1"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
        time.sleep(0.8)
        started = time.monotonic()
        os.kill(running.pid, signal.SIGINT)
        output, _ = running.communicate(timeout=10)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(running.returncode, 2)
        self.assertRegex(output, r"[1-9] skipped")


if __name__ == "__main__":
    PROGRAM = str(Path(sys.argv.pop(1)).resolve())
    unittest.main(verbosity=2)
