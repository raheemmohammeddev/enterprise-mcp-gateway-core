import pytest

import gateway.guardrails.pipeline as pipeline_module
import gateway.security.jwt_validator as jwt_module


@pytest.fixture(autouse=True)
def use_fail_open_registry_when_unconfigured(monkeypatch):
    """Keep unrelated unit tests independent of the local tool registry."""
    monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", False)


@pytest.fixture(autouse=True)
def opt_out_of_required_jwt_in_unit_tests(monkeypatch):
    """Make API-key-only unit tests explicitly opt out of the production default."""
    monkeypatch.setattr(jwt_module, "JWT_REQUIRED", False)
    monkeypatch.setattr(jwt_module, "JWT_REQUIRED_CONSUMER_TYPES", [])
