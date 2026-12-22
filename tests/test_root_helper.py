import importlib.machinery
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).parent.parent
_l = importlib.machinery.SourceFileLoader("homewatch_root", str(ROOT / "deploy/homewatch-root"))
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader(_l.name, _l))
_l.exec_module(helper)


class TestArguments(unittest.TestCase):
    def test_package_names(self):
        ok = ["openssl", "libssl3t64", "g++", "libstdc++6", "libc6:amd64", "python3.12"]
        self.assertEqual(helper.check_packages(ok), ok)
        for bad in ([], ["-o"], ["-oDPkg::Pre-Invoke::=id"], ["a b"], ["../x.deb"], ["/tmp/x.deb"], ["openssl-"],
                    ["openssl+"], ["openssl=1.0"], ["openssl/noble"], ["x;id"], ["x\n"], ["lib*"], [""]):
            with self.assertRaises(SystemExit, msg=bad):
                helper.check_packages(bad)

    def test_versions(self):
        self.assertEqual(helper.check_version(["2.11.9"]), "2.11.9")
        for bad in ([], ["2.11"], ["2.11.9&p=x"], ["2.11.9\n"], ["v2.11.9"], ["2.11.9", "x"]):
            with self.assertRaises(SystemExit, msg=bad):
                helper.check_version(bad)

    def test_unknown_verbs_run_nothing(self):
        with mock.patch.object(helper.subprocess, "run") as run:
            for argv in ([], ["sh"], ["caddy-rollback", "x"], ["apt-upgrade", "-o"], ["caddy-update", "x"]):
                with self.assertRaises(SystemExit):
                    helper.main(argv)
            run.assert_not_called()

    def test_apt_command(self):
        with mock.patch.object(helper.subprocess, "run") as run:
            helper.main(["apt-upgrade", "openssl"])
        self.assertEqual(run.call_args[0][0], ["apt-get", "install", "-y", "-q", "--only-upgrade", "--", "openssl"])


class TestCaddyConf(unittest.TestCase):
    def test_user_owned_conf_is_refused(self):
        import os
        if os.getuid() == 0:
            self.skipTest("needs a normal user")
        f = pathlib.Path(tempfile.mkdtemp()) / "caddy.json"
        f.write_text(json.dumps({"binary": "/tmp/x"}))
        with mock.patch.object(helper, "CONF", str(f)), self.assertRaises(SystemExit):
            helper.conf()


class TestSudoers(unittest.TestCase):
    def test_no_wildcards(self):
        for line in (ROOT / "deploy/sudoers.example").read_text().splitlines():
            if line and not line.startswith("#"):
                self.assertNotIn("*", line)


if __name__ == "__main__":
    unittest.main()
