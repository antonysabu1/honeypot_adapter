import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared import config
from shared.filesystem import FakeFilesystem
from shared.response_engine import decide_response

config.load()

# Disabled by default: wget/curl answer with a plausible failure, never
# touching the network, and nc/ncat/nmap stay out of scope.
fs = FakeFilesystem()
r = decide_response("ssh", "uuid-pc-1", "wget http://example.com/x.sh",
                     {"args": ["http://example.com/x.sh"]}, fs)
assert r.response_type == "command_output"
assert "unable to resolve host" in r.content
assert r.capture is None
print("✓ capture disabled by default -> no network, plausible wget failure")

r = decide_response("ssh", "uuid-pc-2", "curl http://example.com/x.sh",
                     {"args": ["http://example.com/x.sh"]}, fs)
assert "Could not resolve host" in r.content
print("✓ capture disabled by default -> plausible curl failure")

r = decide_response("ssh", "uuid-pc-3", "nc -lvp 4444", {"args": ["-lvp", "4444"]}, fs)
assert r.response_type == "command_not_found"
print("✓ nc stays command_not_found")

# A non-http(s) scheme is rejected before any capture call, regardless of
# the capture flag.
config._namespace["capture_enabled"] = True
config._namespace["capture_max_bytes"] = 1_000_000
config._namespace["capture_timeout_seconds"] = 2
r = decide_response("ssh", "uuid-pc-4", "wget ftp://example.com/x",
                     {"args": ["ftp://example.com/x"]}, fs)
assert "Unsupported scheme" in r.content
print("✓ non-http(s) scheme rejected without reaching payload_capture")

# SSRF guard: enabled, but the target is the honeypot's own loopback --
# must fail closed, not fetch.
r = decide_response("ssh", "uuid-pc-5", "wget http://127.0.0.1:9/secret",
                     {"args": ["http://127.0.0.1:9/secret"]}, fs)
assert r.response_type == "command_output"
assert r.capture is not None and r.capture["ok"] is False
print("✓ loopback target blocked even with capture enabled")

# shared.payload_capture unit-level checks (no real network calls).
from shared.payload_capture import _is_blocked_host, fetch_payload

assert _is_blocked_host("127.0.0.1") is True
assert _is_blocked_host("169.254.169.254") is True  # cloud metadata
assert _is_blocked_host("10.0.0.5") is True
for host in ("8.8.8.8",):
    assert _is_blocked_host(host) is False
print("✓ SSRF block-list covers loopback/private/link-local, allows public IPs")

result = fetch_payload("gopher://example.com/x")
assert result.ok is False and "scheme" in result.error
print("✓ fetch_payload rejects non-http(s) schemes directly")

config._namespace["capture_enabled"] = False
result = fetch_payload("http://example.com/x")
assert result.ok is False and result.error == "capture disabled"
print("✓ fetch_payload itself fails closed when the feature is off")

print("All payload_capture tests passed.")
