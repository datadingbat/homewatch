import pathlib
import shutil
import tempfile
import unittest

from homewatch import config
from homewatch.sentry import scan


def load_example():
    d = pathlib.Path(tempfile.mkdtemp())
    shutil.copy(pathlib.Path(__file__).parent.parent / "config.example.toml", d / "config.toml")
    config.load.cache_clear()
    return config.load(d)


class TestScanHelpers(unittest.TestCase):
    def setUp(self):
        scan.CFG = load_example()
        scan.findings.clear(); scan.notes.clear()

    def test_vkey_orders_versions(self):
        self.assertGreater(scan.vkey("10.11.4"), scan.vkey("10.9.12"))
        self.assertGreater(scan.vkey("v2.11.9"), scan.vkey("v2.11.7"))

    def test_int_keys(self):
        self.assertEqual(scan.int_keys({"22": "SSH"}), {22: "SSH"})

    def test_finding_shape(self):
        scan.F("x:1", "nas", "low", "t", "d", "m")
        f = scan.findings[0]
        self.assertEqual(set(f), {"id", "host", "severity", "title", "detail", "manual", "fix"})

    def test_all_configured_checks_exist(self):
        for name in config.DEFAULTS["sentry"]["checks"]:
            self.assertIn(name, scan.CHECKS)


class TestKumaBodies(unittest.TestCase):
    def test_monitor_types(self):
        try:
            from homewatch import kuma_sync
        except SystemExit:
            self.skipTest("python-socketio not installed")
        cfg = load_example()
        for m in cfg["monitor"] + kuma_sync.builtin_monitors(cfg):
            b = kuma_sync.monitor_body(m)
            self.assertEqual(b["name"], m["name"])
        with self.assertRaises(ValueError):
            kuma_sync.monitor_body({"name": "x", "type": "smoke-signal"})
        relay = [m for m in kuma_sync.builtin_monitors(cfg) if m["name"] == "Alert relay"][0]
        self.assertTrue(relay["direct"], "the relay's own monitor must not alert through the relay")


if __name__ == "__main__":
    unittest.main()
