import pytest

import gateway.guardrails.pipeline as pipeline_module


@pytest.fixture(autouse=True)
def use_fail_open_registry_when_unconfigured(monkeypatch):
    """Keep unrelated unit tests independent of the local tool registry."""
    monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", False)
