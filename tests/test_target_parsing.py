"""Tests for --host/--port target parsing and URL building (stdlib unittest only)."""

import contextlib
import io
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# api_whisperer exits at import time when requests is missing; stub it so the
# parsing tests run in a stdlib-only environment.
try:
    import requests  # noqa: F401
except ImportError:
    _stub = types.ModuleType("requests")
    _stub.Session = object
    _stub.exceptions = types.SimpleNamespace(
        RequestException=Exception,
        ConnectionError=Exception,
        Timeout=Exception,
    )
    sys.modules["requests"] = _stub

import api_whisperer as aw  # noqa: E402


class NormalizeTargetTests(unittest.TestCase):
    def test_single_url_forms(self):
        cases = [
            (["--host", "192.0.2.10"],
             "http", "192.0.2.10", 80, "http://192.0.2.10:80/status"),
            (["--host", "192.0.2.10:8080"],
             "http", "192.0.2.10", 8080, "http://192.0.2.10:8080/status"),
            (["--host", "https://192.0.2.10"],
             "https", "192.0.2.10", 443, "https://192.0.2.10:443/status"),
            (["--host", "http://192.0.2.10:9000"],
             "http", "192.0.2.10", 9000, "http://192.0.2.10:9000/status"),
            (["--host", "[::1]:8000"],
             "http", "::1", 8000, "http://[::1]:8000/status"),
            (["--host", "http://[::1]:8000"],
             "http", "::1", 8000, "http://[::1]:8000/status"),
            (["--host", "https://[::1]"],
             "https", "::1", 443, "https://[::1]:443/status"),
            (["--host", "::1"],
             "http", "::1", 80, "http://[::1]:80/status"),
            (["--host", "example.com"],
             "http", "example.com", 80, "http://example.com:80/status"),
            (["--host", "example.com:8080"],
             "http", "example.com", 8080, "http://example.com:8080/status"),
        ]
        for argv, scheme, host, port, url in cases:
            with self.subTest(argv=argv):
                args = aw.parse_args(argv)
                aw.normalize_target(args)
                self.assertEqual(args.scheme, scheme)
                self.assertEqual(args.host, host)
                self.assertEqual(args.port, port)
                self.assertEqual(aw.build_url(args, "/status"), url)

    def test_explicit_port_wins_over_defaults_and_host_port(self):
        for argv, expected in [
            (["--host", "https://192.0.2.10", "--port", "8443"], 8443),
            (["--host", "192.0.2.10", "--scheme", "https", "--port", "8080"], 8080),
            (["--host", "https://192.0.2.10:9443", "--port", "8443"], 8443),
            (["--host", "192.0.2.10:9443", "--port", "8443"], 8443),
        ]:
            with self.subTest(argv=argv):
                args = aw.parse_args(argv)
                aw.normalize_target(args)
                self.assertEqual(args.port, expected)

    def test_interactive_host_reaches_built_url(self):
        # re-normalizing after args.host is replaced: a port defaulted before
        # the host was known must be discarded.
        args = aw.parse_args([])
        aw.normalize_target(args)
        self.assertIsNone(args.host)
        self.assertEqual(args.port, 80)

        args.host = "https://192.0.2.10"  # value typed at the prompt
        aw.normalize_target(args)
        self.assertEqual(args.scheme, "https")
        self.assertEqual(args.port, 443)
        self.assertEqual(aw.build_url(args, "/status"),
                         "https://192.0.2.10:443/status")

    def test_interactive_host_keeps_explicit_port(self):
        args = aw.parse_args(["--port", "8080"])
        aw.normalize_target(args)
        args.host = "https://192.0.2.10"
        aw.normalize_target(args)
        self.assertEqual(args.scheme, "https")
        self.assertEqual(args.port, 8080)
        self.assertEqual(aw.build_url(args, "/status"),
                         "https://192.0.2.10:8080/status")

    def test_interactive_ipv6_host_reaches_built_url(self):
        args = aw.parse_args([])
        aw.normalize_target(args)
        args.host = "[::1]:8000"
        aw.normalize_target(args)
        self.assertEqual(args.host, "::1")
        self.assertEqual(args.port, 8000)
        self.assertEqual(aw.build_url(args, "/status"),
                         "http://[::1]:8000/status")

    def test_malformed_port_reports_friendly_error(self):
        for host in ("https://host:abc", "[::1]:abc"):
            with self.subTest(host=host):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = aw.main(["--no-log", "--host", host])
                self.assertEqual(rc, 1)
                self.assertIn("invalid port", out.getvalue())
                self.assertNotIn("Traceback", out.getvalue())

    def test_main_prompt_sets_scheme_and_port_offline(self):
        class _Session:
            headers = {}

        captured = {}

        def fake_repl(args, *rest):
            captured["args"] = args

        with mock.patch("builtins.input", return_value="https://192.0.2.10"), \
             mock.patch.object(aw, "repl", fake_repl), \
             mock.patch.object(aw.requests, "Session", _Session), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            rc = aw.main(["--no-log", "--shell"])
        self.assertEqual(rc, 0)
        args = captured["args"]
        self.assertEqual(args.scheme, "https")
        self.assertEqual(args.port, 443)
        self.assertEqual(aw.build_url(args, "/status"),
                         "https://192.0.2.10:443/status")
        self.assertIn("https://192.0.2.10:443", out.getvalue())


if __name__ == "__main__":
    unittest.main()
