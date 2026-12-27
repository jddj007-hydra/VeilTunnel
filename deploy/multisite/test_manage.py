import json
import os
import subprocess as sp
import sys
import tempfile
from pathlib import Path
import unittest
from manage import read_revision, render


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

    def test_inconsistent_previous_revision_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "v1"
            source.mkdir(mode=0o700)
            controller = source / "controller.json"
            spec = root / "spec.json"
            spec.write_text(json.dumps(self.spec))
            command = [sys.executable, "-B", str(Path(__file__).with_name("manage.py")), spec]
            invalid = [
                ("missing agent", lambda v: v["sites"].pop("office")),
                ("missing endpoints", lambda v: v["links"]["1"].pop("ends")),
                ("duplicate pair", lambda v: v["links"]["2"].update(ends=["office", "home"])),
                ("noncanonical link", lambda v: v["links"].update({"01": v["links"].pop("1")})),
                ("unexpected path", lambda v: v["files"].append("../unrelated")),
                ("missing file", lambda v: v["files"].pop()),
                ("reused key", lambda v: v["links"]["1"].update(user=v["sites"]["lab"])),
            ]
            for index, (label, change) in enumerate(invalid):
                with self.subTest(label=label):
                    destination = root / f"candidate-{index}"
                    state = json.loads(json.dumps(self.state))
                    change(state)
                    controller.write_text(json.dumps(state))
                    controller.chmod(0o600)
                    result = sp.run(command + [destination, "--previous", source],
                                    capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(destination.exists())
                    self.assertNotIn(self.state["sites"]["lab"], result.stdout + result.stderr)

    def test_complete_revocation_can_be_used_as_next_revision(self):
        revoked = render(dict(self.spec, links=[]), self.state, [], [])
        self.assertEqual(revoked["retired.json"], [path for path in self.state["files"] if "/" in path])
        empty = revoked["controller.json"]
        self.assertEqual(empty, {"sites": {}, "links": {}, "files": ["relay-acl.json"]})
        self.assertEqual(revoked["relay-acl.json"]["VeilRelay"], {"Users": [], "Sites": []})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "controller.json"
            path.write_text(json.dumps(empty))
            path.chmod(0o600)
            restored = render(self.spec, read_revision(path), [], [])["controller.json"]
        for site in self.state["sites"]:
            self.assertNotEqual(self.state["sites"][site], restored["sites"][site])
        for link in self.state["links"]:
            self.assertNotEqual(self.state["links"][link]["e2e"], restored["links"][link]["e2e"])

    def test_ambiguous_revision_fields_are_not_silently_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "controller.json"
            path.write_text('{"sites":{},"links":{},"links":{},"files":["relay-acl.json"]}')
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
                read_revision(path)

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

    def test_stun_requires_a_unicast_address_outside_the_virtual_network(self):
        for address in ("0.1.2.3", "127.0.0.1", "10.88.1.1", "224.1.2.3", "255.255.255.255", 5):
            with self.subTest(address=address), self.assertRaises(ValueError):
                render(dict(self.spec, stun=address), {}, [], [])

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
