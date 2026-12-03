# Using agent-tool-guard as a Hermes Agent hook

Hermes Agent can run a shell command before each tool call (`pre_tool_call`). The command gets the call as JSON on stdin and answers with an exit code and optional JSON on stdout, which is exactly the contract `agent_tool_guard.py` implements.

## 1. Put the guard somewhere the agent cannot edit

```sh
mkdir -p ~/.local/lib/agent-tool-guard
cp agent_tool_guard.py ~/.local/lib/agent-tool-guard/
chmod 755 ~/.local/lib/agent-tool-guard/agent_tool_guard.py
```

The default `protected_paths` already blocks the agent from writing to any file named `agent_tool_guard.py` and to `~/.config/agent-tool-guard/`. If the agent runs as its own OS user, make the file owned by another user so the protection does not rely on the guard alone.

## 2. Optional: config

```sh
mkdir -p ~/.config/agent-tool-guard
cp examples/config.example.json ~/.config/agent-tool-guard/config.json
# edit allowed_roots / protected_paths for your setup
```

## 3. Register the hook in the profile's `config.yaml`

```yaml
hooks:
  pre_tool_call:
    - matcher: "^(terminal|execute_code|write_file|patch|process)$"
      command: "/home/YOU/.local/lib/agent-tool-guard/agent_tool_guard.py"
      timeout: 10
```

Hermes asks you to accept new shell hooks the first time it sees them (it keeps the accepted ones in the profile's `shell-hooks-allowlist.json`). Accept it once interactively, or set `hooks_auto_accept: true` only if this is the only hook you run.

To start in log mode, set `AGENT_GUARD_MODE=log` in the environment the agent gateway runs in (for a systemd user service: `Environment=AGENT_GUARD_MODE=log` in the unit), restart the gateway, and read `~/.local/state/agent-tool-guard/guard.jsonl` for a few days before switching to enforce.

## 4. Check it

Ask the agent to run `sudo true`. It should report that the call was blocked by `agent-tool-guard (needs-root)` and offer the command for you to run instead. Ask it to `ssh` somewhere: you should get an approval prompt.

## What the agent sees

- **block:** the tool call fails with the stderr text, which tells the agent not to retry or work around it and to write a change proposal (what, why, risk, undo).
- **ask:** Hermes shows you the message and waits for approve/deny. `rule_key` (`agent-tool-guard:<rule>`) identifies the rule, so approvals can be tracked per rule.

## Other frameworks

Any framework with a pre-execution hook can call the script the same way (JSON on stdin, check exit code and stdout), or import it:

```python
from agent_tool_guard import Policy, decide
hit = decide(tool_name, tool_args, Policy.load())
if hit and hit.decision == "block":
    raise PermissionError(hit.message)
if hit and hit.decision == "approve":
    ...  # ask the human
```

Map your framework's tool names onto the ones the guard knows (`terminal`, `execute_code`, `write_file`, `patch`, ...) or extend `SHELL_TOOLS` / `CODE_TOOLS` / `FILE_TOOLS`.
