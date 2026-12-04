"""Origin trial token validation.

A trial token binds one feature to one origin and one expiry instant.  The
token is honoured only when its origin is canonical, its window is open, its
feature name is well formed and its signature matches the canonical payload.
"""

from __future__ import annotations

import hashlib
import hmac

_KEY = b"sec10-origin-trial-key"
VERSIONS = ("1", "2", "3")
FEATURE_MAX = 32
MAX_LIFETIME = 2592000
FIELDS = ("v", "origin", "feature", "exp", "sig")
STATES = ("offered", "active", "revoked", "expired")
EVENTS = ("activate", "revoke", "expire")
TERMINAL = ("revoked", "expired")
TRANSITIONS = {
    ("offered", "activate"): "active",
    ("offered", "expire"): "offered",
    ("active", "revoke"): "revoked",
    ("active", "expire"): "revoked",
}
_ERROR = "invalid origin trial token"


def parse_token(text):
    """Split the token into its five fields; keys and values are trimmed."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in FIELDS:
            continue
        if key in fields:
            fields[key] = value
            continue
        fields[key] = value
    for name in FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    return {name: fields[name] for name in FIELDS}


def check_origin(origin):
    """Return the canonical https origin without a default port."""
    if not isinstance(origin, str):
        raise ValueError(_ERROR)
    text = origin.strip()
    if not text.startswith("https://"):
        raise ValueError(_ERROR)
    rest = text[len("https://"):]
    if not rest or any(ch in rest for ch in "/?#@"):
        raise ValueError(_ERROR)
    if ":" in rest:
        host, _, port = rest.partition(":")
        if not port.isascii() or not port.isdigit() or len(port) > 5:
            raise ValueError(_ERROR)
        number = int(port)
        if not 1 <= number <= 65535:
            raise ValueError(_ERROR)
    else:
        host = rest
        number = 443
    host = host.strip()
    if not host or "." not in host:
        raise ValueError(_ERROR)
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(_ERROR)
    if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-." for ch in host):
        raise ValueError(_ERROR)
    if number == 8443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def check_window(expiry, now):
    """Return the remaining lifetime; zero or negative means expired."""
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise ValueError(_ERROR)
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError(_ERROR)
    if expiry <= 0 or now < 0:
        raise ValueError(_ERROR)
    remaining = expiry - now
    if remaining < 0:
        raise ValueError(_ERROR)
    if remaining > MAX_LIFETIME:
        raise ValueError(_ERROR)
    return remaining


def check_feature(feature):
    """Return the canonical feature name."""
    if not isinstance(feature, str):
        raise ValueError(_ERROR)
    text = feature.strip().lower()
    if not 1 <= len(text) <= FEATURE_MAX + 1:
        raise ValueError(_ERROR)
    if text[0] == "-":
        raise ValueError(_ERROR)
    if "--" in text:
        raise ValueError(_ERROR)
    for ch in text:
        if ch not in "abcdefghijklmnopqrstuvwxyz0123456789-":
            raise ValueError(_ERROR)
    return text


def sign_payload(payload):
    """Return the lowercase hex signature of one canonical payload."""
    if not isinstance(payload, str):
        raise ValueError(_ERROR)
    return hmac.new(_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(payload, signature):
    """Check a well formed signature; malformed text raises."""
    if not isinstance(signature, str):
        raise ValueError(_ERROR)
    if len(signature) != 64:
        raise ValueError(_ERROR)
    if any(ch not in "0123456789abcdef" for ch in signature):
        raise ValueError(_ERROR)
    expected = sign_payload(payload)
    return hmac.compare_digest(expected[:32], signature[:32])


def trial_state(state, event):
    """Advance the trial state; revoked and expired are terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def _epoch(text):
    """Parse a decimal epoch instant without leading zeros."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    if not text.isascii() or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 10:
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    return int(text)


def _payload(origin, feature, expiry):
    """Canonical bytes signed by the issuer, joined by vertical bars."""
    return origin + "|" + feature + "|" + str(expiry)


def evaluate(text, ctx):
    """Walk parse, version, origin, window, feature, signature, state, settle."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "feature": None,
        "state": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        fields = parse_token(text)
    except (ValueError, TypeError):
        return result
    now = ctx.get("now")
    state = ctx.get("state")
    event = ctx.get("event")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "version"
    result["reason"] = "bad_version"
    if fields["v"] not in VERSIONS:
        return result
    result["stage"] = "origin"
    result["reason"] = "bad_origin"
    try:
        origin = check_origin(fields["origin"])
    except (ValueError, TypeError):
        return result
    result["stage"] = "window"
    result["reason"] = "bad_window"
    try:
        expiry = _epoch(fields["exp"])
        check_window(expiry, now)
    except (ValueError, TypeError):
        return result
    result["stage"] = "feature"
    result["reason"] = "bad_feature"
    try:
        feature = check_feature(fields["feature"])
    except (ValueError, TypeError):
        return result
    result["stage"] = "signature"
    result["reason"] = "bad_signature"
    try:
        valid = verify_signature(_payload(origin, feature, expiry), fields["sig"])
    except (ValueError, TypeError):
        return result
    if not valid:
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = trial_state(state, event)
    except ValueError:
        return result
    result["feature"] = feature
    result["state"] = settled
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result