"""
CI/CD Pipeline Manager — simulates Azure DevOps multi-stage YAML pipelines,
GitHub Actions workflows, variable groups, environment protection rules, and
OIDC service connection management for the Whitebridge Reading Azure DevOps POC.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Pipeline stage models
# ---------------------------------------------------------------------------

VALID_TRIGGER_TYPES = {"push", "pull_request", "schedule", "manual"}
VALID_ENVIRONMENTS = {"dev", "staging", "production", "dr"}
VALID_APPROVAL_MODES = {"auto", "manual", "gate"}


@dataclass
class PipelineStage:
    name: str
    depends_on: list[str] = field(default_factory=list)
    environment: str = ""
    approval_mode: str = "auto"
    timeout_minutes: int = 60
    jobs: list[str] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("Stage name is required.")
        if self.approval_mode not in VALID_APPROVAL_MODES:
            errors.append(f"approval_mode must be one of {VALID_APPROVAL_MODES}.")
        if self.timeout_minutes < 1:
            errors.append("timeout_minutes must be >= 1.")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.name,
            "dependsOn": self.depends_on,
            "environment": self.environment,
            "approvalMode": self.approval_mode,
            "timeoutMinutes": self.timeout_minutes,
            "jobs": self.jobs,
        }


@dataclass
class AzureDevOpsPipeline:
    name: str
    trigger: str
    stages: list[PipelineStage] = field(default_factory=list)
    variable_groups: list[str] = field(default_factory=list)
    service_connections: list[str] = field(default_factory=list)

    def add_stage(self, stage: PipelineStage) -> None:
        self.stages.append(stage)

    def stage_names(self) -> list[str]:
        return [s.name for s in self.stages]

    def production_stages(self) -> list[PipelineStage]:
        return [s for s in self.stages if s.environment == "production"]

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("Pipeline name is required.")
        if self.trigger not in VALID_TRIGGER_TYPES:
            errors.append(f"trigger must be one of {VALID_TRIGGER_TYPES}.")
        if not self.stages:
            errors.append("Pipeline must have at least one stage.")
        stage_names = [s.name for s in self.stages]
        for stage in self.stages:
            for dep in stage.depends_on:
                if dep not in stage_names:
                    errors.append(
                        f"Stage '{stage.name}' depends on unknown stage '{dep}'."
                    )
            errors.extend(stage.validate())
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0


# ---------------------------------------------------------------------------
# Variable group management
# ---------------------------------------------------------------------------

class VariableGroup:
    def __init__(self, name: str, linked_keyvault: str | None = None) -> None:
        self.name = name
        self.linked_keyvault = linked_keyvault
        self._variables: dict[str, dict[str, Any]] = {}

    def add_variable(self, key: str, value: str, is_secret: bool = False) -> None:
        self._variables[key] = {"value": value, "is_secret": is_secret}

    def get_variable(self, key: str) -> str | None:
        entry = self._variables.get(key)
        if entry:
            return "***" if entry["is_secret"] else entry["value"]
        return None

    def secret_count(self) -> int:
        return sum(1 for v in self._variables.values() if v["is_secret"])

    def variable_count(self) -> int:
        return len(self._variables)

    def list_keys(self) -> list[str]:
        return list(self._variables.keys())


# ---------------------------------------------------------------------------
# GitHub Actions OIDC service connection
# ---------------------------------------------------------------------------

@dataclass
class OIDCServiceConnection:
    name: str
    tenant_id: str
    client_id: str
    subscription_id: str
    federated_credential_subject: str
    audience: str = "api://AzureADTokenExchange"

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.tenant_id:
            errors.append("tenant_id is required.")
        if not self.client_id:
            errors.append("client_id is required.")
        if not self.subscription_id:
            errors.append("subscription_id is required.")
        if not self.federated_credential_subject:
            errors.append("federated_credential_subject is required.")
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    def to_workflow_env(self) -> dict[str, str]:
        return {
            "AZURE_CLIENT_ID": self.client_id,
            "AZURE_TENANT_ID": self.tenant_id,
            "AZURE_SUBSCRIPTION_ID": self.subscription_id,
        }


# ---------------------------------------------------------------------------
# Environment protection rules
# ---------------------------------------------------------------------------

@dataclass
class EnvironmentProtection:
    environment: str
    required_reviewers: list[str] = field(default_factory=list)
    branch_filter: str = "main"
    timeout_minutes: int = 1440  # 24 h

    def requires_review(self) -> bool:
        return len(self.required_reviewers) > 0

    def reviewer_count(self) -> int:
        return len(self.required_reviewers)

    def to_dict(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "required_reviewers": self.required_reviewers,
            "branch_filter": self.branch_filter,
            "timeout_minutes": self.timeout_minutes,
        }
