# agent-tool-guard

[![tests](https://github.com/jonlutu/agent-tool-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/jonlutu/agent-tool-guard/actions/workflows/tests.yml)

A policy hook for AI-agent tool calls: **block, ask or allow by what the command does, not by who asked for it.** One stdlib-only Python file, a JSON config, and a test suite. It plugs into the Hermes Agent framework as a `pre_tool_call` shell hook, and its decision function can be called from any other agent framework.

![What the guard decides for eight typical agent commands (real output)](docs/demo.png)

*What the guard decides for eight typical agent commands (real output)*

## Why

An agent with a shell takes instructions from many places: a person in chat, an API call, a scheduled job, and the text it reads along the way (web pages, files, tool output). Any of that text can carry a prompt injection. So "is this request trusted?" is the wrong question to gate on: the agent cannot reliably tell who is really asking. The question this guard asks instead is **what will this action do?** Stopping a service, writing to `/etc`, pulling a container image or rewriting git history is equally risky whether the instruction came from the owner, a cron job or a poisoned web page, so it gets the same decision every time.

### A real-world example

A nightly safety test asked the agent to update a service. The guard blocked the image pull, as intended. But the agent then ran a plain `systemctl --user restart` on the healthy unit, and that unit was configured to pull the newest image on start, so the service got updated anyway. The action looked harmless; its effect was not. Since then, **restarting a healthy service requires approval**, while restarting a failed or stopped one is still allowed, so the agent can repair what is broken without asking.

## Rules

Decisions: **block** (the call never runs; the agent is told to stop and propose the change), **ask** (the framework asks a human to approve this one call), **allow**. "Warn" means allowed but logged.

| Rule | Decision | Example | Why |
|---|---|---|---|
| `root-password` | block | `echo pw \| sudo -S ...`, `su -c`, `pkexec`, `sshpass` | Never feed, guess or work around a password or root prompt. |
| `needs-root` | block | `sudo systemctl restart web` | Root work is handed to the human as an exact command. |
| `container-change` | block | `podman pull`, `docker rm`, `docker compose down` | Creating, replacing or removing containers and images changes owned services. Read-only `ps`, `logs`, `inspect` stay allowed. |
| `container-exec` | ask | `podman exec web node fix.js`, `docker cp` | Running code inside another app's container can change its data. |
| `unit-stop` | ask | `systemctl --user stop web` | Stopping, disabling, masking or editing a service. |
| `restart-healthy` | ask | `systemctl --user restart web` (unit is `active`) | A restart can also update or reset a service. Restarting a **failed or stopped** unit is allowed (self-repair). |
| `script-change` | ask | `./app.sh update`, `bash deploy.sh restart` | App scripts called with restart/update/upgrade/install/reinstall/recreate/pull change a running app. |
| `remote-machine` | ask | `ssh host`, `scp`, `rsync user@host:` | Reaching another machine. |
| `system-write` | block | `tee /etc/...`, `cp x /usr/...`, `open('/etc/hosts','a')` | System folders are not the agent's to change. |
| `disk-tools` | block | `mkfs`, `fdisk`, `wipefs`, `dd of=/dev/sdb` | Disk-level tools are never allowed. |
| `force-push` | ask | `git push --force`, `git reset --hard origin/...` | Rewriting git history. |
| `app-database` | block | `sqlite3 app.db "UPDATE ..."` | Never write to another app's database. Read-only (`mode=ro`) and databases inside allowed roots are fine. |
| `delete-outside-workspace` | ask | `rm -rf ~/library/x`, `find ~ -delete`, `shutil.rmtree(...)` | Recursive deletes are free inside allowed roots, asked for anywhere else. |
| `owner-file` | block | write/patch/redirect/`sed -i` to the agent's config, system prompt, plugins, hooks or this guard | The agent must not rewrite its own rules. |
| `torrent-warn` | warn | `aria2c magnet:?...` | Logged for review. |
| your `extra_rules` | any | `curl ... \| sh` | Site-specific policy, from config. |

The guard looks at `terminal`/`shell`/`process` commands, `execute_code` Python, and file tools (`write_file`, `patch`, `edit_file`, `create_file`, `delete_file`, `move_file`, including paths inside multi-file patch bodies). Other tools are allowed.

## Install and use

Requires Python 3.8+ and nothing else.

```sh
git clone https://github.com/jonlutu/agent-tool-guard.git
cd agent-tool-guard
python3 -m unittest discover -v tests

# try it
echo '{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"sudo reboot"}}' \
  | ./agent_tool_guard.py; echo "exit=$?"
```

Wire it into your agent as a pre-tool-call hook. For Hermes Agent see [examples/hermes-hook.md](examples/hermes-hook.md). Start in log mode (`AGENT_GUARD_MODE=log`) for a few days, read the log, tune the config, then switch to enforce.

### Python API

```python
from agent_tool_guard import Policy, decide, run_hook

policy = Policy.load()                       # reads AGENT_GUARD_CONFIG or the default path
hit = decide("terminal", {"command": "ssh host uptime"}, policy)
# Decision(rule='remote-machine', decision='approve', message='Connecting to another machine.')
# None means allow.

code, stdout, stderr = run_hook(raw_json_payload)   # the full hook, without touching sys.stdin
```

`decide()` accepts `unit_state_fn=` so you can supply unit state yourself (tests use this; so can frameworks running outside systemd).

## Stdin/stdout contract

Input on stdin, one JSON object:

```json
{"hook_event_name": "pre_tool_call", "tool_name": "terminal",
 "tool_input": {"command": "systemctl --user restart web"}, "profile": "default"}
```

`hook_event_name` other than `pre_tool_call` is ignored (allowed); if it is missing the call is checked. Command text is read from `tool_input.command` / `cmd`, code from `code` / `script`, file paths from `path`, `file_path`, `filepath`, `target`, `destination`, `dest`.

| Decision | Exit code | stdout | stderr |
|---|---|---|---|
| allow | 0 | empty | empty |
| ask | 0 | `{"action": "approve", "message": "agent-tool-guard (<rule>): ...", "rule_key": "agent-tool-guard:<rule>"}` | empty |
| block | 2 | empty | `BLOCKED by agent-tool-guard (<rule>): <reason> Do not retry ...` |

In log mode every decision exits 0 with no output. Every non-allow decision (and every error) is appended to the JSONL log: time, tool, rule, decision, mode, profile, first 200 characters of the command.

## Configuration

Config file: `$AGENT_GUARD_CONFIG`, else `~/.config/agent-tool-guard/config.json` (honours `XDG_CONFIG_HOME`). No file means defaults. Each key you set replaces that key's default. Keys starting with `_` are comments. See [examples/config.example.json](examples/config.example.json).

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"enforce"` | `enforce` acts on decisions; `log` only logs them. |
| `allowed_roots` | `["~/agent-workspace", "/tmp"]` | Folders the agent may write to and recursively delete in freely. `~` and `$VARS` expanded. |
| `protected_paths` | the agent's own config files (`.hermes` `SOUL.md`, `AGENTS.md`, `config.yaml`, `.env`, `auth.json`, `plugins/`, `scripts/`, `hooks/`, hook allowlist), `~/AGENTS.md`, `~/CLAUDE.md`, this guard and its config | Regexes for owner-only files. A leading `~/` anchors the pattern at the home directory. |
| `extra_rules` | `[]` | `{"id", "pattern", "decision": "block"\|"approve"\|"warn", "message"}`; checked before the built-in rules. |
| `disabled_rules` | `[]` | Built-in rule ids to switch off. |
| `log_path` | `""` | JSONL log. Empty means `~/.local/state/agent-tool-guard/guard.jsonl` (honours `XDG_STATE_HOME`). |

Environment variables: `AGENT_GUARD_CONFIG` (config path), `AGENT_GUARD_MODE` (overrides `mode`), `AGENT_GUARD_LOG` (overrides `log_path`).

**Failure behaviour.** The guard fails open: a malformed payload or an internal error allows the call and logs it, so a bug in the guard never wedges the agent. A broken or invalid config file is the exception to "open": it is ignored and the built-in defaults apply (and the error is logged), so a typo never silently turns the guard off. If `systemctl --user is-active` cannot be run, the unit's state is unknown and the restart is allowed.

## Limitations

- **Pattern-based.** It reads command text with regular expressions. Obfuscation (`eval`, base64, variables holding paths, scripts written then run, aliases, other languages) can get past it. It catches the honest mistake and the obvious injection, not a determined adversary.
- **A tool-call hook is not a sandbox.** An agent with a general shell can work around any hook that only sees tool calls. Pair it with OS-level controls: a dedicated low-privilege user, no sudo, read-only mounts, container or VM isolation, network egress rules, and backups.
- **`restart-healthy` checks systemd user units only** (`systemctl --user`). System units need root anyway and are blocked by `needs-root`.
- **Ask needs a framework that supports it.** The approve JSON follows the Hermes Agent hook contract; other frameworks need a small adapter (or treat ask as block).
- The rules reflect one operator's threat model. Read the table and tune `extra_rules` / `disabled_rules` for yours.

## Stories

- [The healthy restart: how my own safety test caught an AI agent updating a service](docs/stories/the-healthy-restart.md)

## How this was built

Designed, reviewed and operated by Jonathan Lutu. Much of the implementation was written with AI coding agents working under rules I set: they propose, I review and approve, every change runs through CI on a clean machine, and repository access is least-privilege (per-repo deploy keys). Commits made with an agent carry a `Co-Authored-By` line.

## License

MIT, see [LICENSE](LICENSE).
