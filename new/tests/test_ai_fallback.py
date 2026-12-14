import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared import config
from shared.ai_fallback import generate_fallback_output, forget_ai_fallback_calls
from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem

config.load()

# Disabled by default: an unmatched command still gets a plain
# "command not found", never a network call.
fs = FakeFilesystem()
r = decide_response("ssh", "uuid-ai-1", "definitely-not-a-real-binary", {}, fs)
assert r.response_type == "command_not_found"
assert "127" == r.status
print("✓ disabled by default -> plain command_not_found")

# With the feature flagged on but no Ollama server reachable at the
# configured URL, the module must fail closed (return None) rather than
# raise or hang.
config._namespace["ai_fallback_enabled"] = True
config._namespace["ai_fallback_max_calls_per_session"] = 8
config._namespace["ai_fallback_ollama_url"] = "http://127.0.0.1:1/api/generate"  # nothing listens here
config._namespace["ai_fallback_timeout_seconds"] = 1
out = generate_fallback_output("uuid-ai-2", "weirdcmd", "/root", "root")
assert out is None
print("✓ enabled but Ollama unreachable -> None, never raises")

# The per-session cap is enforced without ever attempting the call.
config._namespace["ai_fallback_enabled"] = True
config._namespace["ai_fallback_max_calls_per_session"] = 0
out = generate_fallback_output("uuid-ai-3", "weirdcmd", "/root", "root")
assert out is None
print("✓ per-session cap of 0 blocks before any call")

# Ending a session clears its call count (no unbounded growth).
from shared.ai_fallback import _call_counts
_call_counts["uuid-ai-4"] = 5
forget_ai_fallback_calls("uuid-ai-4")
assert "uuid-ai-4" not in _call_counts
print("✓ forget_ai_fallback_calls releases per-session state")

print("All ai_fallback tests passed.")
