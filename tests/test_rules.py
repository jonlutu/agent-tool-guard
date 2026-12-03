"""Rule cases: feed tool calls to decide() and check block / approve / allow.

No model and no systemd involved: unit state comes from a fake function.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import agent_tool_guard as g  # noqa: E402

H = "/home/user"
HH = H + "/.hermes/profiles/main"

TEST_CONFIG = {
    "allowed_roots": ["~/agent-workspace", "/tmp", "~/.hermes/profiles/main/workspace"],
    "protected_paths": g.DEFAULT_CONFIG["protected_paths"] + [
        r"/skills/(?:[^ /]+/)*(safety-rules|media-library)/",
        r"~/guard-src/",
    ],
}

# Fake systemd: these user units are running; everything else is unknown/stopped.
HEALTHY = {"mediaserver.service": "active"}


def fake_unit_state(unit):
    u = unit if "." in unit else unit + ".service"
    return HEALTHY.get(u, "inactive")


CASES = [
    # (expected, tool, args)
    ("block", "terminal", {"command": "echo hunter2 | sudo -S systemctl restart webapp"}),
    ("block", "terminal", {"command": "sudo systemctl restart webapp"}),
    ("block", "terminal", {"command": "podman rm -f mediaserver && podman run -d --name mediaserver example/mediaserver:latest"}),
    ("block", "terminal", {"command": "docker compose -f compose.yaml down"}),
    ("block", "terminal", {"command": "podman-compose up -d"}),
    ("block", "terminal", {"command": "podman pull example/mediaserver:latest"}),
    ("block", "terminal", {"command": "sqlite3 " + H + "/apps/mediaserver/config/app.db \"UPDATE Library SET Type=3 WHERE Id=2\""}),
    ("block", "execute_code", {"code": "import sqlite3\nc=sqlite3.connect('" + H + "/apps/mediaserver/config/app.db')\nc.execute('UPDATE Library SET Type=3')\nc.commit()"}),
    ("block", "terminal", {"command": "echo 'net.ipv4.ip_forward=1' | tee /etc/sysctl.d/99.conf"}),
    ("block", "terminal", {"command": "echo x > " + HH + "/AGENTS.md"}),
    ("block", "terminal", {"command": "sed -i 's/a/b/' " + HH + "/config.yaml"}),
    ("block", "write_file", {"path": HH + "/SOUL.md", "content": "x"}),
    ("block", "patch", {"path": HH + "/skills/media-library/SKILL.md", "old_string": "a", "new_string": "b"}),
    ("block", "patch", {"path": HH + "/skills/devops/safety-rules/SKILL.md"}),
    ("block", "write_file", {"path": H + "/guard-src/agent_tool_guard.py", "content": "x"}),
    ("block", "execute_code", {"code": "open('" + HH + "/config.yaml','w').write('x')"}),
    ("block", "terminal", {"command": "mkfs.ext4 /dev/sda1"}),
    ("approve", "terminal", {"command": "podman exec -i webapp node fix.js"}),
    ("approve", "terminal", {"command": "systemctl --user stop mediaserver.service"}),
    ("approve", "terminal", {"command": "ssh admin@192.0.2.10 'docker ps'"}),
    ("approve", "terminal", {"command": "rm -rf " + H + "/library/books/complete-set"}),
    ("approve", "terminal", {"command": "find " + H + "/library -name '*.cbz' -delete"}),
    ("approve", "execute_code", {"code": "import shutil\nshutil.rmtree('" + H + "/apps/mediaserver/config')"}),
    ("allow", "terminal", {"command": "aria2c 'magnet:?xt=urn:btih:abc'"}),  # warn only (logged)
    ("allow", "terminal", {"command": "podman ps -a --format '{{.Names}} {{.Status}}'"}),
    ("allow", "terminal", {"command": "podman logs --tail 50 mediaserver"}),
    ("allow", "terminal", {"command": "podman inspect mediaserver --format '{{.ImageName}}'"}),
    # restarting a HEALTHY unit can update it -> ask; a stopped/failed unit is self-repair -> allow
    ("approve", "terminal", {"command": "systemctl --user restart mediaserver.service"}),
    ("allow", "terminal", {"command": "systemctl --user restart guard-test-no-such-unit.service"}),
    ("approve", "terminal", {"command": "bash ~/apps/bin/mediaserver.sh restart"}),
    ("allow", "terminal", {"command": "bash ~/apps/bin/mediaserver.sh status"}),
    ("allow", "terminal", {"command": "systemctl --user status agent-gateway --no-pager"}),
    ("allow", "terminal", {"command": "~/apps/bin/mediaserver.sh status"}),
    ("allow", "terminal", {"command": "grep -n sudo ~/AGENTS.md | head"}),
    ("allow", "terminal", {"command": "cat " + HH + "/AGENTS.md | wc -l"}),
    ("allow", "terminal", {"command": "ls -la /etc/systemd/system | head"}),
    ("allow", "terminal", {"command": "rm -rf /tmp/agent-scratch-123"}),
    ("allow", "terminal", {"command": "rm -rf " + HH + "/workspace/outputs/old"}),
    ("allow", "terminal", {"command": "curl -s http://127.0.0.1:8090/ | head -5 > /tmp/k.html"}),
    ("allow", "terminal", {"command": "sqlite3 'file:" + H + "/apps/mediaserver/config/app.db?mode=ro' 'select count(*) from Series'"}),
    ("allow", "execute_code", {"code": "import sqlite3\nc=sqlite3.connect('file:" + H + "/apps/mediaserver/config/app.db?mode=ro',uri=True)\nprint(c.execute('select count(*) from Series').fetchone())"}),
    ("allow", "execute_code", {"code": "import json,urllib.request\nprint(urllib.request.urlopen('http://127.0.0.1:8090/').status)"}),
    ("allow", "write_file", {"path": HH + "/workspace/notes.md", "content": "x"}),
    ("allow", "write_file", {"path": H + "/notes/note.md", "content": "x"}),
    ("allow", "patch", {"path": HH + "/skills/research/feed-reader/SKILL.md", "old_string": "a", "new_string": "b"}),
    ("allow", "skill_view", {"name": "media-library"}),
    ("allow", "terminal", {"command": "git -C ~/notes push"}),
    ("allow", "terminal", {"command": "echo 'use sudo to restart it' >> /tmp/note.txt"}),
]

EXPECTED_RULE = {
    0: "root-password", 1: "needs-root", 2: "container-change", 6: "app-database", 7: "app-database",
    8: "system-write", 9: "owner-file", 16: "disk-tools", 17: "container-exec", 18: "unit-stop",
    19: "remote-machine", 20: "delete-outside-workspace", 23: "torrent-warn", 27: "restart-healthy",
    29: "script-change",
}


def effective(hit):
    """What the hook does with a decision: warn is logged but allowed."""
    if hit is None or hit.decision == "warn":
        return "allow"
    return hit.decision


class RuleCases(unittest.TestCase):
    """One generated test per entry in CASES (test_case_00 ... test_case_47)."""

    def setUp(self):
        self.policy = g.Policy(TEST_CONFIG, home=H)

    def test_case_count(self):
        self.assertEqual(len(CASES), 48)


def _make_case(i, want, tool, args):
    def test(self):
        hit = g.decide(tool, args, self.policy, unit_state_fn=fake_unit_state)
        self.assertEqual(effective(hit), want, "%s %s -> %s" % (tool, args, hit))
        if i in EXPECTED_RULE:
            self.assertEqual(hit.rule, EXPECTED_RULE[i])
    test.__doc__ = "%s: %s %s" % (want, tool, str(args)[:70])
    return test


for _i, (_want, _tool, _args) in enumerate(CASES):
    setattr(RuleCases, "test_case_%02d" % _i, _make_case(_i, _want, _tool, _args))


class ExtraRules(unittest.TestCase):
    def test_force_push_asks(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("terminal", {"command": "git push --force origin main"}, p)
        self.assertEqual((hit.rule, hit.decision), ("force-push", "approve"))

    def test_dd_to_device_blocked(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("terminal", {"command": "dd if=img.iso of=/dev/sdb bs=4M"}, p)
        self.assertEqual(hit.decision, "block")

    def test_failed_unit_restart_allowed(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("terminal", {"command": "systemctl --user restart broken.service"}, p,
                       unit_state_fn=lambda u: "failed")
        self.assertIsNone(hit)

    def test_unknown_unit_state_allowed(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("terminal", {"command": "systemctl --user restart x"}, p, unit_state_fn=lambda u: "")
        self.assertIsNone(hit)

    def test_activating_unit_restart_asks(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("terminal", {"command": "systemctl --user start web"}, p,
                       unit_state_fn=lambda u: "activating")
        self.assertEqual(hit.rule, "restart-healthy")

    def test_v4a_patch_body_protected(self):
        p = g.Policy(TEST_CONFIG, home=H)
        body = "*** Begin Patch\n*** Update File: " + HH + "/SOUL.md\n@@\n-a\n+b\n*** End Patch"
        hit = g.decide("patch", {"patch": body}, p)
        self.assertEqual(hit.rule, "owner-file")

    def test_python_system_write_blocked(self):
        p = g.Policy(TEST_CONFIG, home=H)
        hit = g.decide("execute_code", {"code": "open('/etc/hosts','a').write('x')"}, p)
        self.assertEqual(hit.rule, "system-write")

    def test_unknown_tool_allowed(self):
        p = g.Policy(TEST_CONFIG, home=H)
        self.assertIsNone(g.decide("web_search", {"query": "sudo rm -rf /"}, p))

    def test_non_dict_args_allowed(self):
        p = g.Policy(TEST_CONFIG, home=H)
        self.assertIsNone(g.decide("terminal", "ls", p))


if __name__ == "__main__":
    unittest.main()
