import json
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
