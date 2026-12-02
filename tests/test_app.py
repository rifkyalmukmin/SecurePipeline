#!/usr/bin/env python3
"""GET /healthz menjawab ok, path lain 404. Tidak butuh dependency."""

from __future__ import annotations

import pathlib
import sys
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "app"))

import app as demo


class AppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = demo.ThreadingHTTPServer(("127.0.0.1", 0), demo.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def fetch(self, path: str) -> tuple[int, bytes]:
        url = f"http://127.0.0.1:{self.port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def test_healthz(self) -> None:
        status, body = self.fetch("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok\n")

    def test_root(self) -> None:
        status, body = self.fetch("/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok\n")

    def test_unknown_path(self) -> None:
        status, body = self.fetch("/nope")
        self.assertEqual(status, 404)
        self.assertEqual(body, b"not found\n")


if __name__ == "__main__":
    unittest.main()
