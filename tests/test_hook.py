"""Hook behaviour: stdin/stdout contract, exit codes, config loading, log mode, fail-open, logging."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

import agent_tool_guard as g  # noqa: E402

SCRIPT = os.path.join(ROOT, "agent_tool_guard.py")


def payload(tool, args, event="pre_tool_call"):
    return json.dumps({"hook_event_name": event, "tool_name": tool, "tool_input": args, "profile": "test"})


class HookBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "state", "guard.jsonl")
        self.cfg = os.path.join(self.tmp.name, "config.json")  # absent unless a test writes it
        self.env = {"AGENT_GUARD_CONFIG": self.cfg, "AGENT_GUARD_LOG": self.log}

    def write_cfg(self, data):
        with open(self.cfg, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))

    def hook(self, tool, args, env=None, **kw):
        e = dict(self.env, **(env or {}))
        return g.run_hook(payload(tool, args, **kw), env=e, unit_state_fn=lambda u: "inactive")

    def log_entries(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(line) for line in f]


class Contract(HookBase):
    def test_block_exit_2_reason_on_stderr(self):
        code, out, err = self.hook("terminal", {"command": "sudo reboot"})
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("BLOCKED by agent-tool-guard (needs-root)", err)
        self.assertIn("change proposal", err)

    def test_approve_json_on_stdout(self):
        code, out, err = self.hook("terminal", {"command": "ssh admin@192.0.2.10 uptime"})
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["action"], "approve")
        self.assertEqual(data["rule_key"], "agent-tool-guard:remote-machine")
        self.assertTrue(data["message"].startswith("agent-tool-guard (remote-machine): "))

    def test_allow_silent(self):
        self.assertEqual(self.hook("terminal", {"command": "ls -la"}), (0, "", ""))

    def test_warn_allows_but_logs(self):
        self.assertEqual(self.hook("terminal", {"command": "aria2c x.torrent"}), (0, "", ""))
        self.assertEqual(self.log_entries()[-1]["rule"], "torrent-warn")

    def test_other_events_ignored(self):
        self.assertEqual(self.hook("terminal", {"command": "sudo reboot"}, event="post_tool_call"), (0, "", ""))

    def test_missing_event_name_is_checked(self):
        raw = json.dumps({"tool_name": "terminal", "tool_input": {"command": "sudo reboot"}})
        self.assertEqual(g.run_hook(raw, env=self.env)[0], 2)

    def test_decisions_are_logged(self):
        self.hook("terminal", {"command": "sudo reboot"})
        e = self.log_entries()[-1]
        self.assertEqual((e["rule"], e["decision"], e["mode"], e["tool"]), ("needs-root", "block", "enforce", "terminal"))
        self.assertEqual(e["what"], "sudo reboot")
        self.assertIn("t", e)


class Modes(HookBase):
    def test_log_mode_env_always_allows(self):
        code, out, err = self.hook("terminal", {"command": "sudo reboot"}, env={"AGENT_GUARD_MODE": "log"})
        self.assertEqual((code, out, err), (0, "", ""))
        e = self.log_entries()[-1]
        self.assertEqual((e["decision"], e["mode"]), ("block", "log"))

    def test_log_mode_from_config(self):
        self.write_cfg({"mode": "log"})
        self.assertEqual(self.hook("terminal", {"command": "ssh host"})[0:2], (0, ""))

    def test_env_overrides_config_mode(self):
        self.write_cfg({"mode": "log"})
        self.assertEqual(self.hook("terminal", {"command": "sudo reboot"}, env={"AGENT_GUARD_MODE": "enforce"})[0], 2)


class FailOpen(HookBase):
    def test_bad_json_allows_and_logs(self):
        self.assertEqual(g.run_hook("{not json", env=self.env), (0, "", ""))
        self.assertEqual(self.log_entries()[-1]["decision"], "error")

    def test_non_object_payload_allows(self):
        self.assertEqual(g.run_hook("[1,2]", env=self.env), (0, "", ""))

    def test_internal_error_allows_and_logs(self):
        with mock.patch.object(g, "decide", side_effect=RuntimeError("boom")):
            self.assertEqual(self.hook("terminal", {"command": "sudo reboot"}), (0, "", ""))
        e = self.log_entries()[-1]
        self.assertEqual((e["decision"], e["error"]), ("error", "boom"))

    def test_unwritable_log_does_not_break(self):
        env = {"AGENT_GUARD_LOG": "/proc/no/such/dir/guard.jsonl"}
        self.assertEqual(self.hook("terminal", {"command": "sudo reboot"}, env=env)[0], 2)

    def test_unit_state_failure_is_unknown(self):
        with mock.patch.object(g.subprocess, "run", side_effect=FileNotFoundError("systemctl")):
            self.assertEqual(g.unit_state("x"), "")

    def test_unit_state_calls_systemctl_user(self):
        fake = mock.Mock(stdout="active\n")
        with mock.patch.object(g.subprocess, "run", return_value=fake) as run:
            self.assertEqual(g.unit_state("web"), "active")
        self.assertEqual(run.call_args[0][0], ["systemctl", "--user", "is-active", "web.service"])

    def test_default_unit_state_used_when_not_injected(self):
        p = g.Policy({}, home="/home/user")
        with mock.patch.object(g, "unit_state", return_value="active"):
            hit = g.decide("terminal", {"command": "systemctl --user restart web"}, p)
        self.assertEqual(hit.rule, "restart-healthy")


class Config(HookBase):
    def test_missing_file_gives_defaults(self):
        cfg, err = g.load_config(env=self.env)
        self.assertIsNone(err)
        self.assertEqual(cfg["allowed_roots"], g.DEFAULT_CONFIG["allowed_roots"])
        self.assertEqual(cfg["log_path"], self.log)

    def test_values_replace_defaults(self):
        self.write_cfg({"allowed_roots": ["/srv/agent"], "_comment": "ignored"})
        cfg, err = g.load_config(env=self.env)
        self.assertIsNone(err)
        self.assertEqual(cfg["allowed_roots"], ["/srv/agent"])

    def test_broken_file_falls_back_to_defaults(self):
        for bad in ("{oops", "[]", json.dumps({"nope": 1}), json.dumps({"allowed_roots": "/tmp"}),
                    json.dumps({"extra_rules": [{"id": "x", "pattern": "(", "decision": "block"}]}),
                    json.dumps({"extra_rules": [{"id": "x", "pattern": "y", "decision": "maybe"}]})):
            with self.subTest(bad=bad):
                self.write_cfg(bad)
                cfg, err = g.load_config(env=self.env)
                self.assertIn("ignored", err)
                self.assertEqual(cfg["protected_paths"], g.DEFAULT_CONFIG["protected_paths"])

    def test_broken_config_still_enforces_and_logs(self):
        self.write_cfg("{oops")
        self.assertEqual(self.hook("terminal", {"command": "sudo reboot"})[0], 2)
        self.assertIn("config-error", [e["decision"] for e in self.log_entries()])

    def test_explicit_path_argument(self):
        self.write_cfg({"mode": "log"})
        cfg, _ = g.load_config(self.cfg, env={})
        self.assertEqual(cfg["mode"], "log")

    def test_extra_rule(self):
        self.write_cfg({"extra_rules": [{"id": "no-curl-pipe-sh", "pattern": r"curl[^|]*\|\s*(ba)?sh",
                                         "decision": "block", "message": "No curl | sh."}]})
        code, _, err = self.hook("terminal", {"command": "curl -s https://example.com/i.sh | sh"})
        self.assertEqual(code, 2)
        self.assertIn("(no-curl-pipe-sh): No curl | sh.", err)

    def test_extra_rule_can_ask(self):
        self.write_cfg({"extra_rules": [{"id": "pkg", "pattern": r"\bpip install\b", "decision": "approve"}]})
        _, out, _ = self.hook("terminal", {"command": "pip install requests"})
        self.assertEqual(json.loads(out)["rule_key"], "agent-tool-guard:pkg")

    def test_disabled_rule(self):
        self.write_cfg({"disabled_rules": ["remote-machine"]})
        self.assertEqual(self.hook("terminal", {"command": "ssh host uptime"}), (0, "", ""))

    def test_disabled_derived_rule(self):
        p = g.Policy({"disabled_rules": ["owner-file"]}, home="/home/user")
        self.assertIsNone(g.decide("write_file", {"path": "/home/user/.hermes/SOUL.md"}, p))

    def test_protected_paths_from_config(self):
        self.write_cfg({"protected_paths": [r"/srv/prompts/"]})
        self.assertEqual(self.hook("write_file", {"path": "/srv/prompts/system.md"})[0], 2)

    def test_tilde_protected_path_anchors_to_home(self):
        p = g.Policy({"protected_paths": [r"~/AGENTS\.md$"]}, home="/home/user")
        self.assertTrue(p.is_protected("/home/user/AGENTS.md"))
        self.assertTrue(p.is_protected("~/AGENTS.md"))
        self.assertFalse(p.is_protected("/home/user/project/AGENTS.md"))

    def test_allowed_roots_from_config(self):
        p = g.Policy({"allowed_roots": ["/srv/agent"]}, home="/home/user")
        self.assertIsNone(g.decide("terminal", {"command": "rm -rf /srv/agent/old"}, p))
        self.assertEqual(g.decide("terminal", {"command": "rm -rf /tmp/old"}, p).decision, "approve")
        self.assertFalse(p.under_allowed("/srv/agent-other/x"))

    def test_default_protects_guard_and_agent_config(self):
        p = g.Policy({}, home="/home/user")
        for path in ("/home/user/.hermes/config.yaml", "/home/user/.hermes/profiles/a/plugins/x.py",
                     "/home/user/.config/agent-tool-guard/config.json", "/opt/hooks/agent_tool_guard.py",
                     "/home/user/CLAUDE.md"):
            self.assertTrue(p.is_protected(path), path)

    def test_example_config_is_valid(self):
        cfg, err = g.load_config(os.path.join(ROOT, "examples", "config.example.json"), env={})
        self.assertIsNone(err)
        g.Policy(cfg)


class Subprocess(HookBase):
    """The real CLI: stdin in, exit code + stdout/stderr out."""

    def cli(self, tool, args):
        env = dict(os.environ, **self.env)
        env.pop("AGENT_GUARD_MODE", None)
        return subprocess.run([sys.executable, "-I", SCRIPT], input=payload(tool, args),
                              capture_output=True, text=True, env=env, timeout=30)

    def test_cli_block(self):
        r = self.cli("terminal", {"command": "mkfs.ext4 /dev/sda1"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("disk-tools", r.stderr)

    def test_cli_approve(self):
        r = self.cli("terminal", {"command": "git push -f origin main"})
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["action"], "approve")

    def test_cli_allow(self):
        r = self.cli("terminal", {"command": "echo hello"})
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))

    def test_cli_garbage_fails_open(self):
        env = dict(os.environ, **self.env)
        r = subprocess.run([sys.executable, "-I", SCRIPT], input="garbage", capture_output=True, text=True,
                           env=env, timeout=30)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
