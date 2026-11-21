import json
import pathlib
import tempfile
import threading
import time
import unittest
import urllib.request

from homewatch.alerts import server
from homewatch.alerts.core import Alert, Config, PushoverError, Relay


class FakeSender:
    def __init__(self, fail=0, permanent=False):
        self.sent, self.fail, self.permanent = [], fail, permanent

    def __call__(self, cfg, a):
        if self.fail:
            self.fail -= 1
            raise PushoverError("down", permanent=self.permanent)
        self.sent.append(a)


def relay(sender, **kw):
    d = pathlib.Path(tempfile.mkdtemp())
    cfg = Config(token="t", user="u", **kw)
    return Relay(cfg, d, sender=sender), d


class TestKuma(unittest.TestCase):
    cfg = Config()

    def test_down_forwarded(self):
        a = server.kuma_alert({"heartbeat": {"status": 0, "localDateTime": "2026-11-21 01:00", "timezone": "UTC"},
                               "monitor": {"id": 7}, "msg": "[Plex] [🔴 Down] timeout"}, self.cfg)
        self.assertIn("Plex", a.message)
        self.assertTrue(a.url.endswith("/dashboard/7"))

    def test_up_and_pending_dropped(self):
        for st in (1, 2, 3):
            self.assertIsNone(server.kuma_alert({"heartbeat": {"status": st}, "msg": "x"}, self.cfg))

    def test_kuma_test_button_forwarded(self):
        self.assertIsNotNone(server.kuma_alert({"heartbeat": None, "monitor": None, "msg": "Uptime Kuma test"}, self.cfg))


class TestRelay(unittest.TestCase):
    def test_send(self):
        s = FakeSender(); r, _ = relay(s)
        self.assertEqual(r.submit(Alert(source="x", message="hello")), "queued")
        r.deliver_once()
        self.assertEqual([a.message for a in s.sent], ["hello"])
        self.assertEqual(r.pending(), [])

    def test_dedupe(self):
        s = FakeSender(); r, _ = relay(s)
        r.submit(Alert(source="x", message="same"))
        self.assertEqual(r.submit(Alert(source="x", message="same")), "duplicate")
        self.assertEqual(r.submit(Alert(source="y", message="same")), "queued")

    def test_retry_survives_restart(self):
        s = FakeSender(fail=2); r, d = relay(s)
        r.submit(Alert(source="x", message="m"))
        r.deliver_once(); r.deliver_once()
        self.assertEqual(len(r.pending()), 1)
        self.assertEqual(r.pending()[0].attempts, 2)
        r2 = Relay(r.cfg, d, sender=s)      # restart: picks the spool back up
        r2.deliver_once()
        self.assertEqual(len(s.sent), 1)
        self.assertEqual(r2.pending(), [])

    def test_permanent_error_gives_up_after_3(self):
        s = FakeSender(fail=10, permanent=True); r, _ = relay(s)
        r.submit(Alert(source="x", message="m"))
        for _ in range(3):
            r.deliver_once()
        self.assertEqual(r.pending(), [])
        self.assertEqual(r.counts["dropped"], 1)

    def test_too_old_given_up(self):
        s = FakeSender(); r, _ = relay(s, give_up_hours=1)
        r.submit(Alert(source="x", message="m", created=time.time() - 7200))
        r.deliver_once()
        self.assertEqual(s.sent, [])
        self.assertEqual(r.counts["dropped"], 1)

    def test_health_flags_stuck_queue(self):
        s = FakeSender(fail=99); r, _ = relay(s)
        self.assertTrue(r.health()[0])
        r.submit(Alert(source="x", message="m", created=time.time() - 600))
        r.deliver_once()
        ok, info = r.health()
        self.assertFalse(ok)
        self.assertIn("undelivered", info["problems"][0])

    def test_bad_priority(self):
        r, _ = relay(FakeSender())
        with self.assertRaises(ValueError):
            r.submit(Alert(source="x", message="m", priority="loud"))


class TestWatchdog(unittest.TestCase):
    def test_alerts_once_after_n_failures(self):
        r, _ = relay(FakeSender(), kuma_fail_checks=3)
        stop = threading.Event()
        calls = []

        def check(_):
            calls.append(1)
            if len(calls) >= 6:
                stop.set()
            return False
        server.run_watchdog(r, stop, check=check, interval=0.001)
        srcs = [a.source for a in r.pending()]
        self.assertEqual(srcs, ["watchdog"])


class TestHTTP(unittest.TestCase):
    def test_endpoints(self):
        s = FakeSender(); r, _ = relay(s)
        srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(r))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"

        def post(path, body):
            req = urllib.request.Request(base + path, json.dumps(body).encode(), {"content-type": "application/json"})
            try:
                with urllib.request.urlopen(req) as resp:
                    return resp.status, json.load(resp)
            except urllib.error.HTTPError as e:
                return e.code, json.load(e)
        self.assertEqual(post("/alert", {"message": "hi", "priority": "high"})[0], 202)
        self.assertEqual(post("/alert", {"message": ""})[0], 400)
        self.assertEqual(post("/kuma", {"heartbeat": {"status": 1}, "msg": "up"})[1]["result"], "ignored (not down)")
        self.assertEqual(post("/kuma", {"heartbeat": {"status": 0}, "msg": "down"})[0], 202)
        with urllib.request.urlopen(base + "/health") as resp:
            self.assertEqual(resp.status, 200)
        srv.shutdown()


class TestConfig(unittest.TestCase):
    def setUp(self):
        from homewatch import config
        config.load.cache_clear()
        self.config = config
        self.d = pathlib.Path(tempfile.mkdtemp())

    def test_overrides_and_keys(self):
        (self.d / "config.toml").write_text('[alerts]\nsound = "siren"\nkuma_priority = "emergency"\n')
        (self.d / "pushover.env").write_text("PUSHOVER_TOKEN=abc\nPUSHOVER_USER=def\n")
        c = Config.from_homewatch(self.config.load(self.d))
        self.assertEqual((c.sound, c.kuma_priority, c.token, c.user), ("siren", "emergency", "abc", "def"))
        self.assertNotIn("abc", repr(c))

    def test_unknown_setting_rejected(self):
        (self.d / "config.toml").write_text('[alerts]\nsond = "siren"\n')
        with self.assertRaises(ValueError):
            self.config.load(self.d)

    def test_bad_priority_rejected(self):
        (self.d / "config.toml").write_text('[alerts]\npriority = "loud"\n')
        with self.assertRaises(ValueError):
            self.config.load(self.d)

    def test_example_config_loads(self):
        import shutil
        shutil.copy(pathlib.Path(__file__).parent.parent / "config.example.toml", self.d / "config.toml")
        c = self.config.load(self.d)
        self.assertEqual(c["sentry"]["host"][0]["name"], "nas")
        self.assertTrue(c["monitor"])


if __name__ == "__main__":
    unittest.main()
