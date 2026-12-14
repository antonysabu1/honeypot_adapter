# SSH Adapter

Protocol: SSH-2 (`SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1` banner), served by
[AsyncSSH](https://asyncssh.readthedocs.io/) on the same asyncio loop as the
Telnet listener.
Default port: `2222` (`ssh.port` in `config/ssh.yaml`).

## Run

```bash
python -m asyncssh_adapter.server
# or start SSH + Telnet (+ HTTP) together:
python main.py
```

## Test

```bash
ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@localhost
python3 test_integration_asyncssh.py
```

The adapter accepts any password/public key (fake authentication) and runs a
fake shell over the VirtualOS filesystem. Every command is answered by
`shared.response_engine.decide_response()` and logged through
`shared.logger.log_event()` with the shared eleven-field event schema.

Interactive shells and `ssh host "cmd"` exec requests are both served. The
connection behaves like sshd's: it stays up until the client hangs up (also
with no session open, so OpenSSH connection sharing works), allows up to 10
simultaneous sessions (`MaxSessions`; the 11th is "administratively
prohibited"), and every session on it shares one directory and environment.
As a honeypot safeguard a connection is closed after `limits.session_timeout`
(1 hour by default).

Host keys: an ed25519 key (`host_key_asyncssh`) and an RSA key (`host_key_rsa`)
are generated on first start and then persisted, so the fingerprint is stable
across restarts. If the old Paramiko RSA key (`ssh_adapter/host_key`) is still
on disk it is imported as the RSA key, so existing fingerprints do not change.
