import pathlib
import shutil
import tempfile
import unittest

from homewatch import agent_broker, agent_sandbox, config
from homewatch.sentry import scan


def cfg_with(extra: str = ""):
    d = pathlib.Path(tempfile.mkdtemp())
    text = (pathlib.Path(__file__).parent.parent / "config.example.toml").read_text()
    if extra:   # the example's own [agent] table would be declared twice
        a = text.index("\n[agent]\n")
        text = text[:a] + text[text.index("\n# ---", a):]
    (d / "config.toml").write_text(text + extra)
    config.load.cache_clear()
    return config.load(d)


class TestBashRules(unittest.TestCase):
    def setUp(self):
        scan.CFG = cfg_with()
        scan.findings.clear()

    def ids(self, rules):
        scan.findings.clear()
        scan.bash_rules("p", "a", "f", rules, pathlib.Path("/nonexistent"))
        return sorted(f["id"].split(":")[0] + ":" + f["id"].split(":")[-1] for f in scan.findings)

    def test_find_without_exec_deny_is_flagged(self):
        self.assertIn("permx:find", self.ids({"*": "deny", "find *": "allow"}))

    def test_find_with_all_denies_is_ok(self):
        rules = {"*": "deny", "find *": "allow"}
        rules.update({f"find *{fl}*": "deny" for fl in scan.RUNS_OTHERS["find"]})
        self.assertNotIn("permx:find", self.ids(rules))

    def test_awk_any_wildcard_is_flagged(self):
        self.assertIn("permx:awk", self.ids({"awk -F, *": "allow"}))

    def test_bash_fixed_script_is_not_flagged(self):
        self.assertNotIn("permx:bash", self.ids({"bash scripts/sec.sh report*": "allow"}))
        self.assertIn("permx:bash", self.ids({"bash *": "allow"}))

    def test_wildcard_rule_flags_redirects_when_unsandboxed(self):
        self.assertIn("permredir:a", self.ids({"scripts/sec.sh report*": "allow"}))
        self.assertEqual([], self.ids({"scripts/sec.sh report": "allow"}))

    def test_homewatch_agent_rules_only_have_the_redirect_finding(self):
        import yaml
        md = (pathlib.Path(__file__).parent.parent / "agent/.opencode/agent/sentry.md").read_text()
        rules = yaml.safe_load(md.split("---")[1])["permission"]["bash"]
        self.assertEqual(["permredir:a"], self.ids(rules))


class TestBroker(unittest.TestCase):
    V = set(config.DEFAULTS["agent"]["broker_verbs"])

    def test_allowed(self):
        self.assertIsNone(agent_broker.check({"script": "sec.sh", "args": ["report"]}, self.V))
        self.assertIsNone(agent_broker.check({"script": "sec.sh", "args": ["finding", "3; rm -rf ~"]}, self.V))

    def test_rejected(self):
        for req in ({"script": "../bin/sh", "args": ["report"]}, {"script": "sec.sh", "args": []},
                    {"script": "sec.sh", "args": ["shell"]}, {"script": "sec.sh", "args": ["report", "a\0b"]},
                    {"script": "sec.sh", "args": "report"}):
            self.assertIsNotNone(agent_broker.check(req, self.V), req)
        self.assertIsNotNone(agent_broker.check({"script": "sec.sh", "args": ["apply", "1"]}, {"report"}))


class TestDefaultsCantHideFindings(unittest.TestCase):
    V = set(config.DEFAULTS["agent"]["broker_verbs"])

    def test_changing_verbs_are_refused_by_default(self):
        for verb in ("apply", "accept", "unaccept"):
            why = agent_broker.check({"script": "sec.sh", "args": [verb, "1", "x"]}, self.V)
            self.assertIn("owner only", why or "")

    def test_example_config_does_not_add_them(self):
        self.assertEqual(self.V, set(cfg_with()["agent"]["broker_verbs"]))

    def test_owner_can_still_opt_in(self):
        self.assertIsNone(agent_broker.check({"script": "sec.sh", "args": ["accept", "1", "x"]}, self.V | {"accept"}))


class TestUnits(unittest.TestCase):
    def setUp(self):
        self.oc = shutil.which("opencode") or "/bin/true"

    def unit(self, extra):
        return agent_sandbox.agent_unit(cfg_with(f'\n[agent]\nopencode = "{self.oc}"\n' + extra))

    def test_unknown_agent_key_is_an_error(self):
        with self.assertRaises(ValueError):
            cfg_with("\n[agent]\nmodle = 'local'\n")

    def test_local(self):
        u = self.unit("")
        self.assertIn("IPAddressDeny=any", u)
        self.assertIn("\nReadOnlyPaths=-/home /run\n", u)     # strict doesn't cover these
        self.assertIn("IPAddressAllow=localhost\n", u)
        self.assertIn("--clear-groups --no-new-privs", u)
        self.assertIn(f"InaccessiblePaths=-{agent_sandbox.REPO}/kuma/data", u)
        self.assertIn(f"Slice={agent_sandbox.SLICE}", u)

    def test_lan_needs_host(self):
        with self.assertRaises(SystemExit):
            self.unit('model = "lan"\n')
        self.assertIn("IPAddressAllow=localhost 192.168.1.50", self.unit('model = "lan"\nmodel_host = "192.168.1.50"\n'))

    def test_cloud_blocks_lan(self):
        u = self.unit('model = "cloud"\n')
        self.assertIn("IPAddressDeny=10.0.0.0/8", u)
        self.assertNotIn("IPAddressDeny=any", u)

    def test_nft_model_port(self):
        c = cfg_with('\n[agent]\nmodel_port = 11434\n')
        self.assertIn("tcp dport 11434 accept", agent_sandbox.nft_rules(c))
        c = cfg_with('\n[agent]\nmodel = "cloud"\n')
        self.assertNotIn("tcp dport", agent_sandbox.nft_rules(c).split("chain agent")[1].split("53")[0])


if __name__ == "__main__":
    unittest.main()
