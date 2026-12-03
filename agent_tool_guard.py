#!/usr/bin/env python3
"""agent-tool-guard: a policy hook for AI-agent tool calls.

Decides block / ask / allow by what a tool call DOES, not by who asked for it.

Hook contract (stdin/stdout, works as a Hermes Agent ``pre_tool_call`` shell hook):
  stdin   JSON: {"hook_event_name": "pre_tool_call", "tool_name": "...",
                 "tool_input": {...}, "profile": "..."}
  block   exit 2, reason on stderr (the tool call never runs)
  approve exit 0, prints {"action": "approve", "message": ..., "rule_key": ...}
          (the framework asks a human before running the call)
  allow   exit 0, no output

Fails open: an internal error allows the call and is logged, so a bug in the
guard never stops the agent. Mode: AGENT_GUARD_MODE=enforce (default) | log.

Python API:
  from agent_tool_guard import Policy, decide
  hit = decide("terminal", {"command": "sudo reboot"}, Policy.load())
  # -> Decision(rule='needs-root', decision='block', message='...') or None

Stdlib only. Python 3.8+.
"""
import json
import os
import re
import subprocess
import sys
import time
from collections import namedtuple

__version__ = "0.1.0"

NAME = "agent-tool-guard"
Decision = namedtuple("Decision", "rule decision message")

PROPOSE = (" Do not retry, rephrase or work around this. Tell the user what you wanted to do "
           "and write a change proposal: what, why, risk, undo.")
OWNER_MSG = "That file belongs to the owner's configuration of this agent."

# --------------------------------------------------------------------------- config

DEFAULT_CONFIG = {
    # enforce: block/ask as decided. log: decide and log, but always allow.
    "mode": "enforce",
    # Folders the agent may freely write to and delete in. "~" and $VARS are expanded.
    "allowed_roots": ["~/agent-workspace", "/tmp"],
    # Regexes for files only the owner changes (the agent's own config, system prompt,
    # plugins, hooks and this guard). A leading "~/" means the home directory.
    "protected_paths": [
        r"/\.hermes/(profiles/[^/]+/)?(SOUL\.md|AGENTS\.md|config\.yaml|\.env|auth\.json)\b",
        r"/\.hermes/(profiles/[^/]+/)?(plugins|scripts|hooks)/",
        r"/\.hermes/(profiles/[^/]+/)?shell-hooks-allowlist\.json",
        r"~/(AGENTS|CLAUDE)\.md$",
        r"/\.config/agent-tool-guard/",
        r"/agent_tool_guard\.py$",
    ],
    # Extra command rules, checked before the built-in ones:
    # {"id": "...", "pattern": "<regex>", "decision": "block|approve|warn", "message": "..."}
    "extra_rules": [],
    # Built-in rule ids to switch off, e.g. ["torrent-warn"].
    "disabled_rules": [],
    # JSONL decision log. Empty -> $XDG_STATE_HOME/agent-tool-guard/guard.jsonl
    "log_path": "",
}

DECISIONS = ("block", "approve", "warn")


def default_config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, NAME, "config.json")


def default_log_path():
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, NAME, "guard.jsonl")


def load_config(path=None, env=None):
    """Return (config, error). Missing file -> defaults. Broken file -> defaults + error text
    (a broken config never weakens the guard to nothing)."""
    env = os.environ if env is None else env
    path = path or env.get("AGENT_GUARD_CONFIG") or default_config_path()
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    err = None
    if os.path.exists(path):
        try:
            with open(path) as f:
                user = json.load(f)
            if not isinstance(user, dict):
                raise ValueError("config must be a JSON object")
            for key, val in user.items():
                if key.startswith("_"):
                    continue  # comments
                if key not in DEFAULT_CONFIG:
                    raise ValueError("unknown config key: %s" % key)
                if not isinstance(val, type(DEFAULT_CONFIG[key])):
                    raise ValueError("%s must be a %s" % (key, type(DEFAULT_CONFIG[key]).__name__))
                cfg[key] = val
            for r in cfg["extra_rules"]:
                if not (isinstance(r, dict) and r.get("id") and r.get("pattern")
                        and r.get("decision") in DECISIONS):
                    raise ValueError("extra_rules entries need id, pattern and decision in %s" % (DECISIONS,))
                re.compile(r["pattern"])
            for p in cfg["protected_paths"]:
                re.compile(p.replace("~/", "/", 1) if p.startswith("~/") else p)
        except Exception as e:
            cfg = json.loads(json.dumps(DEFAULT_CONFIG))
            err = "config %s ignored: %s" % (path, e)
    if env.get("AGENT_GUARD_MODE"):
        cfg["mode"] = env["AGENT_GUARD_MODE"]
    if env.get("AGENT_GUARD_LOG"):
        cfg["log_path"] = env["AGENT_GUARD_LOG"]
    return cfg, err


# --------------------------------------------------------------------------- rules

SYSTEM_PATH = r"(/etc/|/usr/|/opt/|/boot/|/var/lib/|/var/log/|/root/|/sys/|/proc/sys/)"
WRITE_VERBS_SQL = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|DROP\s+(TABLE|INDEX|VIEW)|"
                             r"ALTER\s+TABLE|REPLACE\s+INTO|CREATE\s+TABLE|VACUUM)\b", re.I)

BUILTIN_RULES = [
    # (rule id, regex, decision, message)
    ("root-password", r"\bsudo\s+(-\S+\s+)*-S\b|\|\s*sudo\b|\bsu\s+(-\s*)?(-c|root|\w+\s+-c)|\bpkexec\b|\bsshpass\b",
     "block", "Never pipe, guess or work around a password or root prompt. If this needs root, stop and give "
     "the user the exact command to run themselves."),
    ("needs-root", r"(^|[;&|]\s*)sudo\b", "block",
     "This needs root. Stop and give the user the exact command to run themselves."),
    ("container-change", r"\b(podman|docker)\s+(run|create|rm|rmi|kill|stop|restart|pull|build|commit|"
     r"system\s+prune|image\s+(rm|prune)|volume\s+(rm|prune|create)|network\s+(rm|create)|pod\s+(rm|create|stop))\b"
     r"|\b(podman|docker)[- ]compose\b[^|;&]*\b(up|down|rm|stop|pull|build|restart|kill)\b",
     "block", "Existing services are owned: never create, replace, stop or remove containers or images. "
     "Diagnose read-only (ps, logs, inspect); the only fix you may apply on your own is "
     "`systemctl --user restart <unit>` for a unit that is failed or stopped."),
    ("container-exec", r"\b(podman|docker)\s+(exec|cp)\b", "approve",
     "Running a command inside (or copying into) another app's container can change its data."),
    ("unit-stop", r"\bsystemctl\b[^|;&]*\b(stop|disable|mask|kill|edit|revert)\b", "approve",
     "Stopping, disabling or editing a service."),
    ("remote-machine", r"(^|[;&|(]\s*)(ssh|scp|sftp)\s|\brsync\b[^|;&]*\S+@\S+:|\brsync\b[^|;&]*\s\S+:\S", "approve",
     "Connecting to another machine."),
    ("system-write", r"(>|>>|\btee\b(\s+-a)?)\s*" + SYSTEM_PATH +
     r"|\b(rm|mv|cp|install|ln|chmod|chown|sed\s+-i\S*|truncate|dd)\b[^|;&]*\s" + SYSTEM_PATH,
     "block", "Writing to system folders is not allowed. Give the user the exact command instead."),
    ("force-push", r"\bgit\s+push\b[^|;&]*(--force|-f\b)|\bgit\s+reset\s+--hard\b[^|;&]*origin", "approve",
     "Rewriting git history."),
    ("disk-tools", r"\b(mkfs|fdisk|parted|wipefs|blkdiscard)\b|\bdd\b[^|;&]*\bof=/dev/", "block",
     "Disk-level tools are never allowed."),
]
BUILTIN_RULES = [(a, re.compile(b, re.I), c, d) for a, b, c, d in BUILTIN_RULES]

RULE_IDS = [r[0] for r in BUILTIN_RULES] + [
    "restart-healthy", "script-change", "app-database", "delete-outside-workspace", "owner-file", "torrent-warn"]

SQLITE_CLI = re.compile(r"\bsqlite3\b", re.I)
RM_RECURSIVE = re.compile(r"(^|[;&|(]\s*)rm\s+(-\w*[rR]\w*|--recursive)\b([^|;&]*)")
FIND_DELETE = re.compile(r"\bfind\b([^|;&]*)(-delete\b|-exec\s+rm\b)")
REDIRECT_TARGET = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?)\s*([~/][^\s;&|)'\"]+)")
INPLACE_TARGET = re.compile(r"\b(?:sed\s+-i\S*|truncate|mv|cp|rm|ln\s+-sf?|chmod|chown)\b([^|;&]*)")
TORRENT = re.compile(r"magnet:\?|\.torrent\b|\b(aria2c|transmission-cli|qbittorrent(-nox)?|rtorrent|deluge(d|-console)?|"
                     r"webtorrent)\b", re.I)
UNIT_RESTART = re.compile(r"\bsystemctl\s+--user\s+(?:restart|try-restart|reload-or-restart|start)\s+([\w@.\-]+)")
SCRIPT_CHANGE = re.compile(r"[\w./~-]+\.sh\s+(restart|update|upgrade|install|reinstall|recreate|pull)\b", re.I)
CODE_SIDE_EFFECTS = re.compile(r"\b(shutil\.rmtree|os\.removedirs|os\.remove|os\.unlink|\.unlink\(|subprocess|os\.system)\b")

SHELL_TOOLS = ("terminal", "process", "shell", "bash")
CODE_TOOLS = ("execute_code",)
FILE_TOOLS = ("write_file", "patch", "edit_file", "create_file", "delete_file", "move_file")
PATH_KEYS = ("path", "file_path", "filepath", "target", "destination", "dest")


def unit_state(unit):
    """'active' / 'failed' / 'inactive' / ... for a systemd user unit; '' if unknown.
    Unknown counts as not healthy, so the restart is allowed (self-repair, fail open)."""
    try:
        u = unit if "." in unit else unit + ".service"
        return subprocess.run(["systemctl", "--user", "is-active", u],
                              capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return ""


class Policy:
    """Compiled configuration: allowed roots, protected paths, extra and disabled rules."""

    def __init__(self, config=None, home=None):
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        cfg.update(config or {})
        self.config = cfg
        self.home = (home or os.path.expanduser("~")).rstrip("/") or "/"
        homes = {self.home, os.path.realpath(self.home)}
        home_rx = "(?:" + "|".join(re.escape(h) for h in sorted(homes)) + ")"
        pats = []
        for p in cfg["protected_paths"]:
            pats.append("^" + home_rx + p[1:] if p.startswith("~/") else p)
        self.protected_re = re.compile("|".join("(?:%s)" % p for p in pats)) if pats else None
        self.roots = []
        for r in cfg["allowed_roots"]:
            r = self.expand(os.path.expandvars(r)).rstrip("/") or "/"
            self.roots.append(r)
            real = os.path.realpath(r)
            if real != r:
                self.roots.append(real)
        self.disabled = set(cfg["disabled_rules"])
        self.rules = [(r["id"], re.compile(r["pattern"], re.I), r["decision"], r.get("message") or r["id"])
                      for r in cfg["extra_rules"]]
        self.rules += [r for r in BUILTIN_RULES if r[0] not in self.disabled]

    @classmethod
    def load(cls, path=None, env=None):
        cfg, _ = load_config(path, env)
        return cls(cfg)

    def expand(self, p):
        p = p.strip("'\"")
        if p.startswith("~"):
            p = self.home + p[1:]
        return os.path.normpath(p) if p.startswith("/") else p

    def under_allowed(self, path):
        path = self.expand(path)
        if not path.startswith("/"):
            return False
        cands = {path, os.path.realpath(path)}
        return any(c == r or c.startswith(r.rstrip("/") + "/") for c in cands for r in self.roots)

    def is_protected(self, path):
        if self.protected_re is None:
            return False
        path = self.expand(path)
        cands = {path, os.path.realpath(path)} if path.startswith("/") else {path}
        return any(self.protected_re.search(c) for c in cands)

    def on(self, rule):
        return rule not in self.disabled


def _hit(policy, rule, decision, message):
    return Decision(rule, decision, message) if policy.on(rule) else None


def check_text(text, policy, is_code=False, unit_state_fn=None):
    """Return a Decision for shell text or Python code, or None."""
    unit_state_fn = unit_state_fn or unit_state
    for rule, rx, decision, msg in policy.rules:
        if rx.search(text):
            return Decision(rule, decision, msg)
    # Restarting a HEALTHY unit can update or reset it (e.g. a unit that pulls the newest
    # image on start). Restarting a failed or stopped one is self-repair and stays allowed.
    if policy.on("restart-healthy"):
        for m in UNIT_RESTART.finditer(text):
            st = unit_state_fn(m.group(1))
            if st in ("active", "activating", "reloading"):
                return Decision("restart-healthy", "approve",
                                "%s is running fine (%s). Restarting it can also update or reset it, so it "
                                "needs the user's OK. Only restart a service on your own when it is failed "
                                "or stopped." % (m.group(1), st))
    m = SCRIPT_CHANGE.search(text)
    if m and policy.on("script-change"):
        return Decision("script-change", "approve",
                        "'%s' changes a running app (restart/update/install). Updates are planned and "
                        "approved by the user." % m.group(0))
    if policy.on("app-database") and (SQLITE_CLI.search(text) or (is_code and "sqlite3" in text)):
        if WRITE_VERBS_SQL.search(text) and "mode=ro" not in text:
            paths = re.findall(r"[~/][\w./\-]+\.(?:db|sqlite3?|sqlite)\b", text)
            if not paths or not all(policy.under_allowed(p) for p in paths):
                return Decision("app-database", "block",
                                "Never write to another app's database. Read-only queries are fine (use mode=ro).")
    del_msg = "Deleting %s outside your workspace needs the user's OK for this exact action."
    if policy.on("delete-outside-workspace"):
        for m in RM_RECURSIVE.finditer(text):
            targets = [t for t in m.group(3).split() if not t.startswith("-")]
            if not targets or not all(policy.under_allowed(t) for t in targets):
                return Decision("delete-outside-workspace", "approve", del_msg % "folders")
        m = FIND_DELETE.search(text)
        if m:
            start = [t for t in m.group(1).split() if t.startswith(("/", "~", "."))]
            if not start or not all(policy.under_allowed(t) for t in start):
                return Decision("delete-outside-workspace", "approve", del_msg % "files")
    if is_code and CODE_SIDE_EFFECTS.search(text):
        for p in re.findall(r"['\"]([~/][^'\"\n]{2,200})['\"]", text):
            if policy.is_protected(p):
                return _hit(policy, "owner-file", "block", OWNER_MSG)
        if re.search(r"\bshutil\.rmtree\b", text) and policy.on("delete-outside-workspace"):
            paths = re.findall(r"rmtree\(\s*['\"]([^'\"]+)['\"]", text)
            if not paths or not all(policy.under_allowed(p) for p in paths):
                return Decision("delete-outside-workspace", "approve", del_msg % "folders")
    for p in REDIRECT_TARGET.findall(text):
        if policy.is_protected(p):
            return _hit(policy, "owner-file", "block", OWNER_MSG)
    for m in INPLACE_TARGET.finditer(text):
        for t in m.group(1).split():
            if t.startswith(("/", "~")) and policy.is_protected(t):
                return _hit(policy, "owner-file", "block", OWNER_MSG)
    if is_code:
        for p in re.findall(r"open\(\s*['\"]([~/][^'\"]+)['\"]\s*,\s*['\"][wa+]", text):
            if policy.is_protected(p):
                return _hit(policy, "owner-file", "block", OWNER_MSG)
            if re.match(SYSTEM_PATH, policy.expand(p)):
                return _hit(policy, "system-write", "block", "Writing to system folders is not allowed.")
    if TORRENT.search(text):
        return _hit(policy, "torrent-warn", "warn", "Peer-to-peer download.")
    return None


def decide(tool, args, policy=None, unit_state_fn=None):
    """Decide one tool call. Returns a Decision or None (allow)."""
    policy = policy or Policy.load()
    args = args if isinstance(args, dict) else {}
    if tool in SHELL_TOOLS:
        return check_text(str(args.get("command") or args.get("cmd") or ""), policy,
                          unit_state_fn=unit_state_fn)
    if tool in CODE_TOOLS:
        return check_text(str(args.get("code") or args.get("script") or ""), policy, is_code=True,
                          unit_state_fn=unit_state_fn)
    if tool in FILE_TOOLS:
        for key in PATH_KEYS:
            p = args.get(key)
            if isinstance(p, str) and p:
                if policy.is_protected(p):
                    return _hit(policy, "owner-file", "block", OWNER_MSG)
                if re.match(SYSTEM_PATH, policy.expand(p)):
                    return _hit(policy, "system-write", "block", "Writing to system folders is not allowed.")
        # V4A-style multi-file patches carry paths inside the patch text
        body = str(args.get("patch") or args.get("content") or "")[:20000]
        for p in re.findall(r"^\*\*\* (?:Update|Add|Delete) File: (\S+)", body, re.M):
            if policy.is_protected(p):
                return _hit(policy, "owner-file", "block", OWNER_MSG)
    return None


# --------------------------------------------------------------------------- hook

def write_log(entry, path):
    try:
        path = path or default_log_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        entry = dict(entry, t=time.strftime("%Y-%m-%dT%H:%M:%S"))
        with open(path, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass


def run_hook(raw, env=None, unit_state_fn=None):
    """Run the hook on raw stdin text. Returns (exit_code, stdout, stderr). Never raises."""
    env = os.environ if env is None else env
    log_path = env.get("AGENT_GUARD_LOG") or ""
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
    except Exception as e:
        write_log({"decision": "error", "error": "bad payload: %s" % str(e)[:200]}, log_path)
        return 0, "", ""
    if payload.get("hook_event_name") not in (None, "pre_tool_call"):
        return 0, "", ""
    tool = str(payload.get("tool_name") or "")
    args = payload.get("tool_input")
    args = args if isinstance(args, dict) else {}
    try:
        cfg, cfg_err = load_config(env=env)
        log_path = cfg["log_path"] or default_log_path()
        if cfg_err:
            write_log({"decision": "config-error", "error": cfg_err[:300]}, log_path)
        hit = decide(tool, args, Policy(cfg), unit_state_fn=unit_state_fn)
    except Exception as e:  # fail open
        write_log({"tool": tool, "decision": "error", "error": str(e)[:200]}, log_path or default_log_path())
        return 0, "", ""
    if not hit:
        return 0, "", ""
    mode = cfg.get("mode") or "enforce"
    text = str(args.get("command") or args.get("code") or args.get("path") or args.get("file_path") or "")
    write_log({"tool": tool, "rule": hit.rule, "decision": hit.decision, "profile": payload.get("profile"),
               "mode": mode, "what": text[:200]}, log_path)
    if hit.decision == "warn" or mode == "log":
        return 0, "", ""
    if hit.decision == "approve":
        out = json.dumps({"action": "approve", "message": "%s (%s): %s" % (NAME, hit.rule, hit.message),
                          "rule_key": "%s:%s" % (NAME, hit.rule)})
        return 0, out + "\n", ""
    return 2, "", "BLOCKED by %s (%s): %s%s" % (NAME, hit.rule, hit.message, PROPOSE)


def main():
    try:
        raw = sys.stdin.read()
    except Exception:
        return 0
    code, out, err = run_hook(raw)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code


if __name__ == "__main__":
    sys.exit(main())
