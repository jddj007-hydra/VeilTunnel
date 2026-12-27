"""Offline checks for per-site configuration. No system installation."""
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest


class Deployment(unittest.TestCase):
    def test_private_matching_configs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "bundle"
            command = [sys.executable, str(Path(__file__).with_name("init.py")), str(root),
                       "--primary", "tls://one.example:8445", "--secondary", "tls://two.example:8445",
                       "--stun", "192.0.2.10"]
            bad = ["--lans", "192.168.1.0/24", "192.168.1.0/25", "192.168.3.0/24"]
            self.assertEqual(sp.run(command[:-1] + ["10.88.1.1"], capture_output=True).returncode, 2)
            self.assertFalse(root.exists())
            self.assertNotEqual(sp.run(command + bad, capture_output=True).returncode, 0)
            self.assertFalse(root.exists())
            sp.run(command + ["--lans", "192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"], check=True)
            files = list(root.rglob("*.json"))
            self.assertEqual(len(files), 5)
            for f in files:
                self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            acl = (root / "relay-acl.json").read_text()
            keys = set()
            for client in root.glob("*/client.json"):
                for name, node in json.loads(client.read_text())["nodes"].items():
                    site = node["site"]
                    agent = json.loads((root / site / "agent.json").read_text())["VeilAgent"]
                    peer, = [p for p in agent["NetworkPeers"] if p["Target"] == node["remote"]]
                    self.assertEqual(peer["E2eToken"], node["e2eToken"])
                    self.assertNotIn(node["e2eToken"], acl)
                    self.assertEqual(node["remote"], "net://" + name)
                    self.assertIn(node["token"], acl)
                    self.assertIn(agent["Token"], acl)
                    self.assertEqual(node["additionalRelays"], agent["AdditionalRelays"])
                    keys.add(peer["E2eToken"])
                    for left, right in [("LocalSubnets", "RemoteSubnets"), ("Address", "Peer")]:
                        self.assertEqual(node["veilNet"][left], peer["VeilNet"][right])
                        self.assertEqual(node["veilNet"][right], peer["VeilNet"][left])
            self.assertEqual(len(keys), 3)
            self.assertNotEqual(sp.run(command, capture_output=True).returncode, 0)
            self.assertEqual((root / "relay-acl.json").read_text(), acl)


if __name__ == "__main__":
    unittest.main()
