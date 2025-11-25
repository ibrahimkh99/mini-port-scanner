import os
import json
import tempfile
import socket
import builtins
import types
import unittest

from pathlib import Path

# Import functions from scanner module
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner import parse_ports, service_guess, write_json, write_html


class TestScanner(unittest.TestCase):

    def test_parse_ports_single_and_list(self):
        self.assertEqual(parse_ports("22"), [22])
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_parse_ports_ranges_and_invalid(self):
        self.assertEqual(parse_ports("20-22,80"), [20, 21, 22, 80])
        self.assertEqual(parse_ports("65536,0, -1, abc"), [])

    def test_parse_ports_mixed_order(self):
        self.assertEqual(parse_ports("80,20-22,21"), [20, 21, 22, 80])

    def test_service_guess_known(self):
        # Known port from KNOWN_SERVICES in module should return a value
        self.assertEqual(service_guess(22), "SSH")

    def test_service_guess_fallback(self):
        # For an uncommon port, try socket.getservbyport behavior
        # We can't reliably assert system values, but calling should not raise
        try:
            _ = service_guess(9999)
        except Exception as e:
            self.fail(f"service_guess raised unexpectedly: {e}")

    def test_write_json_and_html(self):
        # Create a sample results list
        class R:
            def __init__(self, port, open, service, error):
                self.port = port
                self.is_open = open
                self.service = service
                self.error = error

        results = [R(22, True, "SSH", None), R(81, False, None, "Refused")]

        with tempfile.TemporaryDirectory() as td:
            json_path = os.path.join(td, "out.json")
            html_path = os.path.join(td, "out.html")
            # write_json expects objects with attributes: port, open, service, error
            # create a small adapter list
            class JR:
                def __init__(self, port, open, service, error):
                    self.port = port
                    self.open = open
                    self.service = service
                    self.error = error

            jr = [JR(22, True, "SSH", None), JR(81, False, None, "Refused")]
            write_json(json_path, "example.com", "127.0.0.1", jr)
            self.assertTrue(os.path.exists(json_path))
            with open(json_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
                self.assertIn("host", data)
                self.assertIn("results", data)

            write_html(html_path, "example.com", "127.0.0.1", jr)
            self.assertTrue(os.path.exists(html_path))
            with open(html_path, "r", encoding="utf-8") as fh:
                txt = fh.read()
                self.assertIn("Mini Port Scanner Report", txt)


if __name__ == "__main__":
    unittest.main()
