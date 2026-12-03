"""Provider settings and secrets for the built-in clients."""
import json
import os
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .. import redact
from ..common import OpError, kit_root, load_config

PRESETS = yaml.safe_load(Path(__file__).with_name("presets.yaml").read_text(encoding="utf-8"))
_config_lock = threading.RLock()
CHAT_KEYS = {"provider", "base_url", "model", "max_usd", "max_tokens_per_session", "max_usd_per_run",
             "max_tokens_per_run", "workers", "max_steps_per_turn", "reviewer_model", "fallback_models", "mode", "toolset"}


def update_section(section, values):
    """Preserve unrelated workstation settings and replace config atomically."""
    with _config_lock:
        cfg = load_config()
        cfg[section] = {**cfg.get(section, {}), **values}
        if "chat" in cfg:
            cfg["chat"] = {k: v for k, v in cfg["chat"].items()
                           if k in CHAT_KEYS}
        path = kit_root() / "config.yaml"
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
        try:
            tmp.write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def settings(provider, base_url="", model=""):
    if not isinstance(provider, str) or provider not in PRESETS:
        raise OpError("Choose a listed provider.", "bad_provider")
    preset = PRESETS[provider]
    if not isinstance(base_url, str) or not isinstance(model, str):
        raise OpError("Expected text for the model and base URL.", "bad_config")
    base = (base_url or preset["base_url"]).rstrip("/")
    if provider != "other" and base != preset["base_url"]:
        raise OpError("Custom endpoints require the Other provider.", "bad_config")
    try:
        url = urlsplit(base)
        valid = (url.hostname and (url.port is None or url.port > 0) and url.username is None
                 and not url.query and not url.fragment and (url.scheme == "https" or
                 (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"})))
    except ValueError:
        valid = False
    if not valid or any(c.isspace() or ord(c) < 32 or c == "\\" for c in base):
        raise OpError("Use an HTTPS base URL, or HTTP on loopback, without credentials or query.", "bad_config")
    if redact.contains(base) or redact.contains(model):
        raise OpError("A provider setting contains a registered secret.", "bad_config")
    return {"provider": provider, "base_url": base, "model": model.strip()}


def _backend():
    """Select only OS credential stores. Third-party plaintext backends are unsuitable."""
    try:
        import keyring
        backend = keyring.get_keyring()
        candidates = getattr(backend, "backends", [backend])
        for candidate in candidates:
            if type(candidate).__module__ in {"keyring.backends.Windows", "keyring.backends.macOS",
                                              "keyring.backends.SecretService", "keyring.backends.libsecret",
                                              "keyring.backends.kwallet"}:
                return candidate
    except Exception:
        pass
    return None


def api_key(config, supplied=""):
    provider = config["provider"]
    env = PRESETS[provider].get("env")
    if not env:
        return ""
    if supplied:
        redact.register(supplied)
        return supplied
    # A custom endpoint never inherits another endpoint's credential.
    if provider == "other" and load_config().get("chat", {}).get("base_url") != config["base_url"]:
        return ""
    backend = _backend()
    try:
        stored = backend.get_password("airt", provider) if backend else ""
        if provider == "other" and stored:
            entry = json.loads(stored)
            stored = entry["key"] if entry["base_url"] == config["base_url"] else ""
    except Exception:
        stored = ""
    key = stored or os.environ.get(env, "")
    redact.register(key)
    return key


def save_settings(provider, base_url, model, key=""):
    redact.register(key)
    with _config_lock:
        config = settings(provider, base_url, model)
        api_key(config)
        if not config["model"] or any(redact.contains(v) for v in config.values()):
            raise OpError("Enter a model ID without credentials.", "bad_config")
        backend = _backend()
        env = PRESETS[provider].get("env")
        if key and env:
            try:
                if backend is None:
                    raise ValueError
                secret = json.dumps({"key": key, "base_url": config["base_url"]}) if provider == "other" else key
                backend.set_password("airt", provider, secret)
            except Exception:
                raise OpError(f"No writable OS keychain. Set {env} and save with the key field empty.",
                              "keyring_unavailable") from None
        update_section("chat", config)
        return {"chat": config, "key_source": "OS keychain" if backend else env}


def remove_key(provider):
    if provider not in PRESETS:
        raise OpError("Unknown provider.", "bad_provider")
    backend = _backend()
    if backend:
        try:
            if backend.get_password("airt", provider) is not None:
                backend.delete_password("airt", provider)
        except Exception:
            raise OpError("Could not remove the key from the OS keychain.", "keyring_unavailable") from None
    return {"message": f"Environment fallback: {PRESETS[provider].get('env') or 'none'}"
            if not backend else "Keychain entry cleared."}
