"""YAML policy loader and Pydantic v2 validation."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class GradeThresholds(BaseModel):
    safe_max: int = 24
    low_max: int = 49
    high_max: int = 74
    critical_min: int = 75


class RuleConfig(BaseModel):
    severity: Severity
    weight: int = Field(ge=0, le=100)
    description_ko: str


class TrifectaKeywords(BaseModel):
    private_data: list[str] = Field(default_factory=list)
    untrusted_input: list[str] = Field(default_factory=list)
    egress_or_write: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    schema_version: str = "1.0"
    max_input_bytes: int = 512_000
    grade_thresholds: GradeThresholds = Field(default_factory=GradeThresholds)
    floor_lock_rules: list[str] = Field(default_factory=list)
    rules: dict[str, RuleConfig] = Field(default_factory=dict)
    trifecta_keywords: TrifectaKeywords = Field(default_factory=TrifectaKeywords)


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate a policy YAML file."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(raw)


def load_default_policy() -> PolicyConfig:
    """Load the bundled default_policy.yaml."""
    policy_file = resources.files("tg_policy").joinpath("default_policy.yaml")
    raw = yaml.safe_load(policy_file.read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(raw)
