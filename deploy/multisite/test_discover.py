from http.server import BaseHTTPRequestHandler, HTTPServer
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
            self.wfile.write(b'{"sites":[{"id":"lab","enabled":true,"online":true,"hostname":"hidden"}]}')

    def log_message(self, *args):
        pass


class Discovery(unittest.TestCase):
    def test_isolate_errors_and_never_follow_redirects(self):
        with tempfile.TemporaryDirectory() as d, HTTPServer(("127.0.0.1", 0), Directory) as srv:
            srv.paths = []
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{srv.server_port}"
                token = Path(d) / "key"
                token.write_text("test-value")
                token.chmod(0o600)
                self.assertEqual(discover([(url, token), (url + "/redirect", token), (url, token)]),
                                 {"unavailable": [2], "sites": [{"id": "lab", "onlineVia": [1, 3]}]})
                self.assertNotIn("/leak", srv.paths)
                token.write_text("wrong")
                self.assertEqual(discover([(url, token)]), {"unavailable": [1], "sites": []})
            finally:
                srv.shutdown()


if __name__ == "__main__":
    unittest.main()
