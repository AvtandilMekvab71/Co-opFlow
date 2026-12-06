"""Tests select offline planning unless a case explicitly supplies a fake transport."""
import pytest


@pytest.fixture(autouse=True)
def offline_planner_environment(monkeypatch):
    monkeypatch.delenv('OPENAI_API_KEY', raising=False)
    monkeypatch.setenv('COOPFLOW_PLANNER_MODE', 'mock')
