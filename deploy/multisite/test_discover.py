from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from discover import discover


class Directory(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        if self.headers.get("Authorization") != "Bearer test-value":
            self.send_error(401)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/leak")
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            rows = self.server.directories.get(self.path, [
                dict(id="lab", enabled=True, online=True, hostname="hidden")])
            self.wfile.write(json.dumps({"sites": rows}).encode())

    def log_message(self, *args):
        pass


class Discovery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.token = Path(folder.name) / "key"
        self.token.write_text("test-value")
        self.token.chmod(0o600)
        self.server = HTTPServer(("127.0.0.1", 0), Directory)
        self.server.paths = []
        self.server.directories = {}
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def view(self, *paths):
        url = f"http://127.0.0.1:{self.server.server_port}"
        return discover([(url + path, self.token) for path in paths])

    def test_isolate_errors_and_never_follow_redirects(self):
        self.assertEqual(self.view("", "/redirect", ""),
                         {"unavailable": [2], "sites": [{"id": "lab", "onlineVia": [1, 3]}]})
        self.assertNotIn("/leak", self.server.paths)
        self.token.write_text("wrong")
        self.assertEqual(self.view(""), {"unavailable": [1], "sites": []})

    def test_match_relay_identity_and_ignore_disabled_paths(self):
        self.server.directories["/a"] = [dict(id="Lab", enabled=True, online=True),
                                         dict(id="other", enabled=False, online=True)]
        self.server.directories["/b"] = [dict(id="LAB", enabled=True, online=False)]
        self.assertEqual(self.view("/a", "/b", ""), {"unavailable": [], "sites": [
            {"id": "Lab", "onlineVia": [1, 3]}, {"id": "other", "onlineVia": []}]})

    def test_reject_whole_ambiguous_or_malformed_directory_only(self):
        row = dict(id="test", enabled=True, online=True)
        self.server.directories["/duplicate"] = [row, dict(row, id="TEST")]
        self.server.directories["/bad"] = [row, dict(row, id="bad", online="false")]
        self.server.directories["/incomplete"] = [dict(id="off", enabled=False)]
        self.assertEqual(self.view("/duplicate", "", "/bad", "/incomplete"),
                         {"unavailable": [1, 3, 4], "sites": [{"id": "lab", "onlineVia": [2]}]})

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions")
    def test_untrusted_token_file_never_reaches_relay(self):
        self.token.chmod(0o644)
        self.assertEqual(self.view(""), {"unavailable": [1], "sites": []})
        self.token.chmod(0o600)
        link = self.token.with_name("link")
        link.symlink_to(self.token)
        self.token = link
        self.assertEqual(self.view(""), {"unavailable": [1], "sites": []})
        self.assertFalse(self.server.paths)


if __name__ == "__main__":
    unittest.main()
