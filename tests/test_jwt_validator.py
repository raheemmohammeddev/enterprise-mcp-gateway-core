"""
Enterprise MCP Gateway - JWT Validator Unit Tests.

Tests IdP-agnostic JWT validation, claim extraction, and consumer type checks.
"""

from datetime import UTC, datetime, timedelta

import pytest
from jose import jwt as jose_jwt

import gateway.security.jwt_validator as jwt_module
from gateway.security.jwt_validator import (
    JWTClaims,
    _extract_claim,
    _extract_groups,
    is_jwt_required_for_consumer,
    validate_jwt_token,
)

# ======================================================================
# JWTClaims Dataclass
# ======================================================================

class TestJWTClaims:
    def test_valid_claims(self):
        claims = JWTClaims(user_id="jdoe", username="John Doe", email="jdoe@example.com")
        assert claims.is_valid is True

    def test_empty_user_id_invalid(self):
        claims = JWTClaims(user_id="", username="John")
        assert claims.is_valid is False

    def test_default_values(self):
        claims = JWTClaims()
        assert claims.user_id == ""
        assert claims.groups == []
        assert claims.raw_payload == {}
        assert claims.is_valid is False


# ======================================================================
# Claim Extraction (IdP-Agnostic)
# ======================================================================

class TestExtractClaim:
    def test_first_candidate_found(self):
        payload = {"sAMAccountName": "jdoe", "sub": "alternate"}
        result = _extract_claim(payload, "sAMAccountName,sub")
        assert result == "jdoe"

    def test_fallback_to_second_candidate(self):
        payload = {"sub": "jdoe"}
        result = _extract_claim(payload, "sAMAccountName,sub")
        assert result == "jdoe"

    def test_no_match_returns_empty(self):
        payload = {"other_field": "value"}
        result = _extract_claim(payload, "sAMAccountName,sub")
        assert result == ""

    def test_empty_value_skipped(self):
        payload = {"sAMAccountName": "", "sub": "fallback"}
        result = _extract_claim(payload, "sAMAccountName,sub")
        assert result == "fallback"

    def test_whitespace_in_candidates(self):
        payload = {"sub": "jdoe"}
        result = _extract_claim(payload, " sub , name ")
        assert result == "jdoe"


# ======================================================================
# Group Extraction
# ======================================================================

class TestExtractGroups:
    def test_list_groups(self):
        payload = {"groups": ["Admin", "Developer"]}
        result = _extract_groups(payload, "groups,roles")
        assert result == ["Admin", "Developer"]

    def test_comma_separated_groups(self):
        payload = {"roles": "Admin, Developer, Reader"}
        result = _extract_groups(payload, "groups,roles")
        assert result == ["Admin", "Developer", "Reader"]

    def test_fallback_key(self):
        payload = {"roles": ["Admin"]}
        result = _extract_groups(payload, "groups,roles")
        assert result == ["Admin"]

    def test_no_groups(self):
        payload = {}
        result = _extract_groups(payload, "groups,roles")
        assert result == []

    def test_empty_list(self):
        payload = {"groups": []}
        result = _extract_groups(payload, "groups,roles")
        assert result == []


# ======================================================================
# Token Validation
# ======================================================================

class TestValidateJwtToken:
    def test_empty_token_returns_none(self):
        assert validate_jwt_token("") is None

    def test_invalid_token_returns_none(self):
        """Malformed tokens return None without raising."""
        assert validate_jwt_token("not.a.valid.jwt.token") is None


# ======================================================================
# Consumer Type Check
# ======================================================================

class TestIsJwtRequired:
    def test_disabled_returns_false(self, monkeypatch):
        """When JWT validation is disabled, JWT is never required."""
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", False)
        assert is_jwt_required_for_consumer("ai-agent") is False
        assert is_jwt_required_for_consumer("developer") is False

    def test_required_by_default_for_mode_one_consumers(self, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", True)
        monkeypatch.setattr(jwt_module, "JWT_REQUIRED", True)
        assert is_jwt_required_for_consumer("ai-agent") is True
        assert is_jwt_required_for_consumer("rest-api") is True

    def test_explicit_local_opt_out(self, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", True)
        monkeypatch.setattr(jwt_module, "JWT_REQUIRED", False)
        monkeypatch.setattr(jwt_module, "JWT_REQUIRED_CONSUMER_TYPES", [])
        assert is_jwt_required_for_consumer("rest-api") is False

    def test_consumer_type_override_still_requires_jwt(self, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", True)
        monkeypatch.setattr(jwt_module, "JWT_REQUIRED", False)
        monkeypatch.setattr(jwt_module, "JWT_REQUIRED_CONSUMER_TYPES", ["ai-agent"])
        assert is_jwt_required_for_consumer("ai-agent") is True

    def test_kiro_ide_never_required(self):
        """kiro-ide consumers use gateway-signed tokens, not IdP JWTs."""
        assert is_jwt_required_for_consumer("kiro-ide") is False


# ======================================================================
# Fail-Closed Configuration Gate
# ======================================================================

_TEST_SECRET = "unit-test-jwt-secret-value"
_TEST_ISSUER = "https://idp.example.com"
_TEST_AUDIENCE = "mcp-gateway"


def _mint_token(algorithm="HS512", secret=_TEST_SECRET):
    """Mint a well-formed token matching the safe_config fixture values."""
    now = datetime.now(UTC)
    payload = {
        "sub": "jdoe",
        "iss": _TEST_ISSUER,
        "aud": _TEST_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(hours=1),
    }
    return jose_jwt.encode(payload, secret, algorithm=algorithm)


class TestUnsafeJwtConfiguration:
    """Validation refuses to run on an unsafe algorithm/issuer/audience setup."""

    @pytest.fixture
    def safe_config(self, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", True)
        monkeypatch.setattr(jwt_module, "JWT_SECRET", _TEST_SECRET)
        monkeypatch.setattr(jwt_module, "JWT_ISSUER", _TEST_ISSUER)
        monkeypatch.setattr(jwt_module, "JWT_VERIFY_AUD", True)
        monkeypatch.setattr(jwt_module, "JWT_AUDIENCE", _TEST_AUDIENCE)
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["HS512"])

    def test_safe_config_passes(self, safe_config):
        assert jwt_module._unsafe_jwt_configuration() == ""

    def test_unsigned_algorithm_rejected(self, safe_config, monkeypatch):
        """A single-entry 'none' list is not a safe single key family."""
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["none"])
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_unrecognized_algorithm_rejected(self, safe_config, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["HS999"])
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_empty_algorithm_list_rejected(self, safe_config, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", [])
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_mixed_key_families_rejected(self, safe_config, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["HS256", "RS256"])
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_missing_issuer_rejected(self, safe_config, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_ISSUER", "")
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_audience_verification_without_audience_rejected(self, safe_config, monkeypatch):
        monkeypatch.setattr(jwt_module, "JWT_AUDIENCE", "")
        assert jwt_module._unsafe_jwt_configuration() != ""

    def test_unsafe_config_makes_validation_return_none(self, safe_config, monkeypatch):
        """Positive control first, so the rejection cannot pass for another reason."""
        token = _mint_token()
        claims = validate_jwt_token(token)
        assert claims is not None
        assert claims.user_id == "jdoe"

        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["none"])
        assert validate_jwt_token(token) is None

    def test_mixed_key_families_make_validation_return_none(self, safe_config, monkeypatch):
        """Only the configuration gate rejects this: the token itself verifies."""
        monkeypatch.setattr(jwt_module, "JWT_ALGORITHMS", ["HS256", "RS256"])
        assert validate_jwt_token(_mint_token(algorithm="HS256")) is None

    def test_gate_runs_when_jwt_auth_disabled(self, safe_config, monkeypatch):
        """Regression: the gate used to return '' whenever JWT_AUTH_ENABLED was false,
        leaving the default-on Mode 2 path unguarded."""
        monkeypatch.setattr(jwt_module, "JWT_AUTH_ENABLED", False)
        monkeypatch.setattr(jwt_module, "JWT_ISSUER", "")
        assert jwt_module._unsafe_jwt_configuration() != ""
        assert validate_jwt_token(_mint_token()) is None
