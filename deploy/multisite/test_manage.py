import json
import os
import subprocess as sp
import sys
import tempfile
from pathlib import Path
import unittest
from manage import render


class Controller(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads(Path(__file__).with_name("topology.example.json").read_text())
        self.first = render(self.spec, {}, [], [])
        self.state = self.first["controller.json"]

    def test_rotate_only_selected_objects(self):
        self.assertEqual(self.first, render(self.spec, self.state, [], []))
        changed = render(self.spec, self.state, [2], ["office"])
        after = changed["controller.json"]
        self.assertEqual(after["links"]["1"], self.state["links"]["1"])
        self.assertEqual(after["sites"]["lab"], self.state["sites"]["lab"])
        self.assertNotEqual(after["sites"]["office"], self.state["sites"]["office"])
        for name in ("e2e", "user"):
            self.assertNotEqual(after["links"]["2"][name], self.state["links"]["2"][name])
        for link in after["links"].values():
            self.assertNotIn(link["e2e"], json.dumps(changed["relay-acl.json"]))
        peer = changed["lab/agent.json"]["VeilAgent"]["NetworkPeers"][0]
        self.assertEqual(peer["E2eToken"], changed["home/client.json"]["nodes"]["edge-2"]["e2eToken"])

    def test_retire_and_readd_does_not_reanimate_credentials(self):
        link = self.spec["links"].pop(0)
        revoked = render(self.spec, self.state, [], [])
        self.assertEqual(revoked["retired.json"], ["office/agent.json"])
        self.assertNotIn("net://edge-1", json.dumps(revoked))
        self.spec["links"].append(link)
        fresh = render(self.spec, revoked["controller.json"], [], [])
        self.assertNotEqual(fresh["controller.json"]["links"]["1"], self.state["links"]["1"])

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_revision_is_private_and_refuses_overwrite_or_exposed_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first, second = root / "v1", root / "v2"
            spec = root / "spec.json"
            spec.write_text(json.dumps(self.spec))
            command = [sys.executable, "-B", str(Path(__file__).with_name("manage.py")), str(spec)]
            sp.run(command + [first], check=True)
            state = first / "controller.json"
            saved = state.read_bytes()
            for path in [first, *first.rglob("*")]:
                self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
            self.assertNotEqual(sp.run(command + [first], capture_output=True).returncode, 0)
            self.assertEqual(saved, state.read_bytes())
            update = command + [second, "--previous", first]
            state.chmod(0o644)
            self.assertNotEqual(sp.run(update, capture_output=True).returncode, 0)
            self.assertFalse(second.exists())
            state.chmod(0o600)
            state.write_bytes(b'{}')
            self.assertNotEqual(sp.run(update, capture_output=True).returncode, 0)
            state.write_bytes(saved)
            sp.run(update, check=True)
            self.assertEqual(saved, (second / "controller.json").read_bytes())

    def test_reject_unsafe_input(self):
        for name in ("../private", "/tmp", "HOME", "nul"):
            with self.assertRaises(ValueError):
                render(dict(self.spec, sites={name: []}), {}, [], [])
        with self.assertRaises(ValueError):
            render(self.spec, self.state, [100], [])
        self.spec["links"].append(self.spec["links"][0])
        with self.assertRaises(ValueError):
            render(self.spec, self.state, [], [])


if __name__ == "__main__":
    unittest.main()
