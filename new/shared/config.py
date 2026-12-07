"""Runtime configuration loader for the honeypot.

Reads all YAML files from ``new/config/`` and merges them into a
single namespace.  Values override in this order (last wins):

  honeypot.yaml  →  ssh.yaml  →  telnet.yaml  →  persona.yaml  →  limits.yaml

The result is a simple attribute‑access namespace so that
``config.ssh.port``, ``config.limits.max_sessions`` etc. work
through ``object.getattr`` without any metaclass magic.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml  # imported lazily; pip install pyyaml if missing

_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
_LOADED: bool = False
_namespace: dict = {}


def _load_yaml(name: str) -> dict:
    path = _CONFIG_DIR / name
    if not path.exists():
        return {}
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _namespace_merge(base: dict, override: dict) -> dict:
    """Deep merge *override* into *base* (mutates *base*)."""
    for k, v in override.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _namespace_merge(base[k], v)
        else:
            base[k] = v
    return base


_SECTIONS = {
    "ssh": "ssh.yaml",
    "telnet": "telnet.yaml",
    "persona": "persona.yaml",
    "limits": "limits.yaml",
}


def load() -> dict:
    """Load all config YAML files. Call once at startup (``get()`` also
    calls this itself, so an explicit call is only needed to force a
    reload).

    ``ssh.yaml``, ``telnet.yaml``, ``persona.yaml`` and ``limits.yaml``
    each nest under their own section (``_namespace["ssh"]``, etc.)
    instead of flat-merging into one shared dict: several of them define
    the same key name (``port``, ``enabled``, ``max_sessions``,
    ``session_timeout``), and flat-merging silently let whichever file
    loaded last win for ALL of them -- e.g. ``get("ssh.port")`` and
    ``get("telnet.port")`` both resolving to telnet.yaml's port once this
    module actually got exercised at runtime (see ``get()``'s docstring).
    ``honeypot.yaml``'s own keys (``log_dir``, ``db_path``, the
    ``ai_fallback_*``/``capture_*`` settings, ...) are unique across every
    file, so they still merge flat at the top level.
    """
    global _LOADED, _namespace
    if _LOADED:
        return _namespace

    _namespace = {}
    _namespace_merge(_namespace, _load_yaml("honeypot.yaml"))
    for section, filename in _SECTIONS.items():
        _namespace[section] = _load_yaml(filename)

    _LOADED = True
    return _namespace


def get(key: str, default: object = None) -> object:
    """Retrieve a config value by dot‑free key (e.g. ``ssh.port``).

    The shared config namespace is flat (all YAML keys merged at top level).
    This function supports accessing values by their last-component key name,
    e.g. ``get("ssh.port")`` will find the flat key ``"port"``.

    Loads the YAML files on first use: nothing in the running honeypot
    (main.py, any adapter) ever called ``load()`` explicitly, so every
    ``get()`` call was silently returning its Python-side default and
    config/*.yaml was never actually read at runtime. ``load()`` itself is
    idempotent (it no-ops once ``_LOADED`` is set), so calling it here on
    every ``get()`` is cheap and safe to call from any entry point.
    """
    load()

    # 1. Try exact flat-key lookup first (e.g. "ai_fallback_enabled").
    if key in _namespace:
        return _namespace[key]

    parts = key.split(".", 1)
    if len(parts) == 2:
        prefix, sub_key = parts

        # 2. The prefix names one of the real nested sections (ssh/telnet/
        #    persona/limits) -> look inside that section only. This is
        #    what keeps "ssh.port" and "telnet.port" from ever resolving
        #    to each other's value just because they share a key name.
        section = _namespace.get(prefix)
        if isinstance(section, dict) and sub_key in section:
            return section[sub_key]

        # 3. The prefix is NOT a real section (e.g. "honeypot.log_dir", or
        #    "http.port" when there is no http.yaml) -> match the last
        #    segment against a top-level flat key, but only if that key
        #    isn't itself one of the nested sections above.
        if prefix not in _namespace and sub_key in _namespace and not isinstance(_namespace[sub_key], dict):
            return _namespace[sub_key]

    # 4. Fall back to plain dotted traversal (covers any genuinely nested
    #    value not handled above).
    parts = key.split(".")
    obj = _namespace
    for p in parts:
        if not isinstance(obj, dict) or p not in obj:
            return default
        obj = obj[p]
    return obj


def get_attr(name: str, default: object = None) -> object:
    """Attribute‑style access: ``config.get_attr('ssh.port')``."""
    return get(name, default)


# Back‑ward compatible aliases so existing ``from shared.config import ...``
# imports still work without changes to other modules.
ssh = property(lambda s: type("SSHConfig", (), {"port": get("ssh.port")})())
telnet = property(lambda s: type("TelnetConfig", (), {"port": get("telnet.port")})())
limits = property(lambda s: type("LimitsConfig", (), {
    "max_sessions": get("limits.max_sessions"),
    "session_timeout": get("limits.session_timeout"),
})())
persona = property(lambda s: type("PersonaConfig", (), {
    "hostname": get("persona.hostname"),
})())