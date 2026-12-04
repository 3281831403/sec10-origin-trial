"""Public smoke tests for origin trial tokens."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from origin_trial import (
    check_feature,
    check_origin,
    check_window,
    evaluate,
    parse_token,
    trial_state,
    verify_signature,
)

KEY = b"sec10-origin-trial-key"
ORIGIN = "https://example.com"
FEATURE = "dark-mode"
EXPIRE = 1767225600
NOW = EXPIRE - 86400


def sign(origin, feature, expiry):
    payload = origin + "|" + feature + "|" + str(expiry)
    return hmac.new(KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def token(**over):
    parts = {
        "v": "2",
        "origin": "https://Example.COM:443",
        "feature": "Dark-Mode",
        "exp": str(EXPIRE),
        "sig": sign(ORIGIN, FEATURE, EXPIRE),
    }
    parts.update(over)
    return "; ".join(name + "=" + str(value) for name, value in parts.items())


TOKEN = token()


def held(stage, reason, state=None):
    return {"verdict": "none", "stage": stage, "reason": reason, "feature": None, "state": state}


def test_token_record_is_strict() -> None:
    assert parse_token(TOKEN) == {
        "v": "2",
        "origin": "https://Example.COM:443",
        "feature": "Dark-Mode",
        "exp": str(EXPIRE),
        "sig": sign(ORIGIN, FEATURE, EXPIRE),
    }
    for extra in ("; v=2", "; origin=https://other.example", "; feature=x"):
        with pytest.raises(ValueError):
            parse_token(TOKEN + extra)
    with pytest.raises(ValueError):
        parse_token(TOKEN + "; nonce=1")
    with pytest.raises(ValueError):
        parse_token("v=2; origin=https://example.com; feature=dark-mode; exp=1767225600")


def test_origin_is_canonical() -> None:
    assert check_origin("https://Example.COM:443") == "https://example.com"
    assert check_origin("https://Sub.Example.com") == "https://sub.example.com"
    assert check_origin("https://Example.com:8443") == "https://example.com:8443"
    for bad in (
        "http://example.com",
        "https://example.com/path",
        "https://example.com?x=1",
        "https://example.com#f",
        "https://user@example.com",
        "https://.example.com",
        "https://example",
        "https://example.com:",
        "https://example.com:0",
    ):
        with pytest.raises(ValueError):
            check_origin(bad)


def test_window_and_feature_rules() -> None:
    assert check_window(EXPIRE, NOW) == 86400
    assert check_window(EXPIRE, EXPIRE - 2592000) == 2592000
    with pytest.raises(ValueError):
        check_window(EXPIRE, EXPIRE)
    with pytest.raises(ValueError):
        check_window(EXPIRE, EXPIRE + 1)
    with pytest.raises(ValueError):
        check_window(EXPIRE, EXPIRE - 2592001)
    assert check_feature("Dark-Mode") == "dark-mode"
    assert check_feature("a" * 32) == "a" * 32
    for bad in ("a" * 33, "dark-", "-dark", "dark--mode", "dark mode", "dark_mode", ""):
        with pytest.raises(ValueError):
            check_feature(bad)


def test_signature_checks_the_whole_digest() -> None:
    payload = ORIGIN + "|" + FEATURE + "|" + str(EXPIRE)
    good = sign(ORIGIN, FEATURE, EXPIRE)
    assert verify_signature(payload, good) is True
    altered = good[:-1] + ("0" if good[-1] != "0" else "1")
    assert verify_signature(payload, altered) is False
    assert verify_signature(payload, "0" * 32 + good[32:]) is False
    for bad in (good[:-1], "A" + good[1:], "z" * 64, ""):
        with pytest.raises(ValueError):
            verify_signature(payload, bad)


def test_state_machine_and_pipeline() -> None:
    assert trial_state("offered", "activate") == "active"
    assert trial_state("active", "revoke") == "revoked"
    assert trial_state("active", "expire") == "expired"
    for event in ("activate", "revoke", "expire"):
        with pytest.raises(ValueError):
            trial_state("revoked", event)
        with pytest.raises(ValueError):
            trial_state("expired", event)
    with pytest.raises(ValueError):
        trial_state("offered", "revoke")
    assert evaluate(TOKEN, {"now": NOW, "state": "offered", "event": "activate"}) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "feature": "dark-mode",
        "state": "active",
    }
    assert evaluate(TOKEN, {"now": EXPIRE, "state": "offered", "event": "activate"}) == held(
        "window", "bad_window", state="offered")
    wrong = token(sig="0" * 64)
    assert evaluate(wrong, {"now": NOW, "state": "offered", "event": "activate"}) == held(
        "signature", "bad_signature", state="offered")
    assert evaluate(TOKEN, {"now": NOW, "state": "offered", "event": "revoke"}) == held(
        "state", "bad_transition", state="offered")