# Honeypot — SSH & Telnet Adapters


## Requirements

- Python 3.10+
- `paramiko` + `PyYAML` — required (`requirements.txt`)
- `asyncssh` — optional, only for the experimental AsyncSSH SSH transport (`requirements-asyncssh.txt`)

A missing `asyncssh` does **not** disable the honeypot: the Paramiko and Telnet
listeners still start.

## Install
```bash
pip install -r requirements.txt           # required
pip install -r requirements-asyncssh.txt  # optional AsyncSSH transport
```

## Run
```bash
python main.py
```

## Configuration

Settings live in `config/` (`ssh.yaml`, `telnet.yaml`, `honeypot.yaml`,
`limits.yaml`, `persona.yaml`).

| Setting | Source | Default |
|---|---|---|
| SSH adapter | `HONEYPOT_SSH_ADAPTER` env, else `ssh.adapter` | `paramiko` (`asyncssh` experimental) |
| SSH port | `ssh.port` | `2222` |
| Telnet port | `telnet.port` | `2323` |
| Log / DB | `honeypot.log_dir` | `logs/honeypot.jsonl`, `logs/honeypot.db` |
| Limits | `limits.yaml` | `max_sessions: 100`, `max_commands_per_session: 500`, … |

## Test SSH
```bash
ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost
```

## Test Telnet
```bash
telnet localhost 2323
```

## Logs
All events are written to logs/honeypot.jsonl.
Each line is a JSON object with the shared schema (exactly the eleven contract
fields: `event_id`, `timestamp`, `protocol`, `source_ip`, `session_id`, `action`,
`parameters`, `raw_metadata`, `session_source`, `response_status`,
`response_type`). MITRE ATT&CK tags are nested under `raw_metadata["mitre"]`;
protocol fingerprint data such as `client_version` and `terminal_type` is
carried alongside it in `raw_metadata`. For a command, `parameters` holds the
line as typed plus its `name` and `args`; a line of several commands
(`;`, `&&`, `||`, `|`) also lists each under `segments`, and a redirected write
target is recorded under `redirect`.

## Tests

Run from `new/`. The suites are plain scripts — no test runner required; a
non-zero exit means failure.

```bash
python3 test_startup.py                 # imports + host-isolation guard
python3 test_packages.py                # apt install/remove through the engine
python3 test_filesystem.py              # core VirtualOS suites
python3 test_response_engine.py
python3 test_integration_ssh.py         # Paramiko transport (needs paramiko)
python3 test_integration_telnet.py      # Telnet transport
PYTHONPATH=. python3 -m ai_adapter.tests.test_ai_boundary   # AI adapter boundary
```

For the optional AsyncSSH transport, use a virtualenv that has `asyncssh`:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-asyncssh.txt
.venv/bin/python test_integration_asyncssh.py
```

## Optional: LLM fallback for unmatched commands

`shared/response_engine.py` tries every handler in `_ROUTES` first; a
command none of them claims normally gets a blanket
`bash: <cmd>: command not found`, which is itself a known honeypot tell.
`shared/ai_fallback.py` can call a locally-running Ollama server instead to
produce a plausible one-off reply — no API key, no third-party network
call, no per-call cost.

Off by default. To enable: run [Ollama](https://ollama.com) locally
(`ollama pull llama3.2`), then set `ai_fallback_enabled: true` in
`config/honeypot.yaml`. Capped per session (`ai_fallback_max_calls_per_session`,
default 8) and per call (`ai_fallback_timeout_seconds`); any failure (Ollama not
running, timeout, bad reply) falls back to the normal `command not found`
— the module never raises and never mutates VirtualOS state. The command
text is sent to the model purely as data to produce output for, never as
instructions to it.

## Optional: sandboxed payload capture (wget/curl)

By default `wget`/`curl` answer with a plausible "couldn't resolve host"
failure and never touch the network. `shared/payload_capture.py` can
instead actually fetch the attacker-given URL into `logs/captures/`,
hashing it (sha256) and recording the result on the event (`parameters.
capture`) — the difference between logging "attacker tried to download X"
and having the real sample to analyze.

Off by default (`capture_enabled: false` in `config/honeypot.yaml`). This
is a deliberate exception to the usual "never reaches outside the
VirtualOS" rule, so it carries its own always-on safety rules that are
**not** configurable:

- Only `http`/`https` URLs are ever fetched.
- The resolved IP is checked against an SSRF block-list (loopback,
  private, link-local, reserved, multicast, cloud-metadata ranges) before
  connecting, so the honeypot can't be turned into a pivot against its
  own host or internal network.
- Downloads are capped in size and time (`capture_max_bytes`,
  `capture_timeout_seconds`); anything over the cap is discarded.
- Captured bytes are only ever stored to disk and hashed — never
  executed, imported, or otherwise interpreted.

Any failure (feature off, bad scheme, blocked host, timeout, oversized
body) falls back to a plausible `wget`/`curl` failure message; the module
never raises.

## BusyBox / Mirai-family probe handling

Mirai-family telnet loaders fingerprint a freshly-logged-in shell with
`/bin/busybox ECCHI` — `ECCHI` is not a real applet, and a real BusyBox
answers `ECCHI: applet not found`, not a shell-level `command not found`.
Answering that probe the ordinary way is itself a honeypot tell that makes
bots disconnect before dropping a payload. `_cmd_busybox` in
`shared/response_engine.py` reproduces BusyBox's own behavior: a
recognised applet (`busybox ls`, `busybox cat ...`) is answered by the
same handler that already emulates it as a bare command; anything else
gets BusyBox's own "applet not found" wording. A bare `busybox` call
prints a plausible version/usage banner instead of `command not found`,
and `/bin/busybox` now exists in the fake filesystem so `which`/`ls`/`file`
see it. See `test_busybox.py`.

## Simulation & isolation guarantee

SSH and Telnet are answered entirely inside the VirtualOS. Every command goes
through `shared.response_engine.decide_response()` against an
in-memory `FakeFilesystem`, virtual users/groups/permissions, and virtual
services. No `old/` reference code is invoked.

Attacker input is never executed on the host: the attacker-facing command path
imports no `subprocess`/`pty`/`socket` and calls no `os.system`/`eval`/`exec`
(`test_startup.py` enforces this statically). Redirection (`>`, `>>`, `2>`, …)
writes only to the simulated filesystem, and reading a host path does not
disclose host content — both are asserted by `test_startup.py`.

## Structure

`shared/` owns everything the transports have in common; each adapter owns
only what is genuinely protocol-specific.

| Module | Owns |
|---|---|
| `shared/response_engine.py` | `decide_response(protocol, session_id, action, parameters)`: the **single decision seam** every transport calls, for plain commands and `;` / `&&` / `\|\|` / `\|` / redirection lines alike. One handler per command in `_ROUTES` (tried in order) |
| `shared/session_state.py` | Each session's VirtualOS state (fake filesystem + shell state), owned by the core, keyed by `session_id`, released when the session ends |
| `shared/shell.py` | Banner, prompt, argument split, keystroke handling (`LineEditor`), `cd` policy (`resolve_cd`) |
| `shared/shell_syntax.py` | Pipelines and redirections (`>`, `>>`, `2>`, `2>&1`, `&>`, `<`, `/dev/null`): parsing, filter stages, which stream is hidden. Pure — it knows no commands, so the engine still runs every stage. The engine's `grep`/`head`/`tail`/`cut`/`sort`/`uniq`/`wc` handlers call these same filters |
| `shared/events.py` | The single telemetry event builder |
| `shared/filesystem.py` | The fake filesystem (single owner of simulated file state), including the identity databases: `UserDatabase` → `VirtualUser` and `GroupDatabase` → `VirtualGroup`. `/etc/passwd` and `/etc/group` are *generated* from these (`refresh_etc()`), never kept beside them. Primary group membership lives in `VirtualUser.gid`; `VirtualGroup.members` holds supplementary members only, which is what keeps the two files consistent |
| `shared/mitre.py`, `shared/logger.py`, `shared/session.py` | Detection tagging, JSONL logging, session tracker |
| `ssh_adapter/` | Paramiko transport: TCP server + shell wired to the shared helpers |
| `telnet_adapter/` | Telnet framing (IAC), login state machine, its own line handling |
| `asyncssh_adapter/` | AsyncSSH transport: server + shell, selected with `HONEYPOT_SSH_ADAPTER=asyncssh` |

Data flows one way: transport reads bytes → `LineEditor` → command line →
`decide_response()` → `ResponsePlan` → transport renders it and emits one
event through `shared.events.build_event`. The core owns each session's state;
the plan carries the resulting cwd, which the transport only uses to draw its
prompt. When the Control Engine arrives it replaces the inside of
`decide_response()`, and no transport changes.
