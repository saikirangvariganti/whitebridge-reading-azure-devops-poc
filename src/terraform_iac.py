"""
Terraform IaC Manager — simulates Terraform module design, remote state
management, and policy-as-code (OPA/Sentinel) evaluation for the
Whitebridge Reading Azure DevOps POC.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Terraform module models
# ---------------------------------------------------------------------------

VALID_BACKENDS = {"azurerm", "s3", "gcs", "local"}


@dataclass
class TerraformVariable:
    name: str
    var_type: str
    description: str
    default: Any = None
    sensitive: bool = False
    required: bool = True

    def to_hcl_stub(self) -> str:
        lines = [f'variable "{self.name}" {{']
        lines.append(f'  type        = {self.var_type}')
        lines.append(f'  description = "{self.description}"')
        if self.default is not None:
            lines.append(f'  default     = {json.dumps(self.default)}')
        if self.sensitive:
            lines.append('  sensitive   = true')
        lines.append("}")
        return "\n".join(lines)


@dataclass
class TerraformModule:
    name: str
    source: str
    version: str
    variables: list[TerraformVariable] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)

    def required_variables(self) -> list[TerraformVariable]:
        return [v for v in self.variables if v.required and v.default is None]

    def sensitive_variables(self) -> list[TerraformVariable]:
        return [v for v in self.variables if v.sensitive]

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("Module name is required.")
        if not self.source:
            errors.append("Module source is required.")
        if not self.version:
            errors.append("Module version is required.")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source": self.source,
            "version": self.version,
            "variable_count": len(self.variables),
            "output_count": len(self.outputs),
        }


# ---------------------------------------------------------------------------
# Remote state management
# ---------------------------------------------------------------------------

@dataclass
class RemoteStateConfig:
    backend: str
    storage_account: str
    container: str
    key: str
    subscription_id: str = ""
    resource_group: str = ""

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.backend not in VALID_BACKENDS:
            errors.append(f"backend must be one of {VALID_BACKENDS}.")
        if not self.storage_account:
            errors.append("storage_account is required.")
        if not self.container:
            errors.append("container is required.")
        if not self.key:
            errors.append("key is required.")
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    def state_lock_id(self) -> str:
        raw = f"{self.storage_account}/{self.container}/{self.key}"
        return hashlib.md5(raw.encode("utf-8")).hexdigest()


class StateRegistry:
    """Simulates a remote state registry tracking multiple workspaces."""

    def __init__(self) -> None:
        self._states: dict[str, RemoteStateConfig] = {}
        self._locks: set[str] = set()

    def register(self, workspace: str, config: RemoteStateConfig) -> None:
        self._states[workspace] = config

    def get(self, workspace: str) -> RemoteStateConfig | None:
        return self._states.get(workspace)

    def lock(self, workspace: str) -> bool:
        if workspace in self._locks:
            return False
        self._locks.add(workspace)
        return True

    def unlock(self, workspace: str) -> bool:
        if workspace not in self._locks:
            return False
        self._locks.remove(workspace)
        return True

    def is_locked(self, workspace: str) -> bool:
        return workspace in self._locks

    def list_workspaces(self) -> list[str]:
        return list(self._states.keys())


# ---------------------------------------------------------------------------
# OPA policy evaluation (simulated)
# ---------------------------------------------------------------------------

@dataclass
class OPAPolicy:
    name: str
    rules: list[str]
    enforcement: str = "deny"  # deny | warn

    def evaluate(self, resource: dict[str, Any]) -> dict[str, Any]:
        """Simulate OPA policy evaluation against a resource dict."""
        violations: list[str] = []
        for rule in self.rules:
            if rule == "require_tags" and not resource.get("tags"):
                violations.append("Resource must have tags.")
            if rule == "deny_public_ip" and resource.get("public_ip_enabled"):
                violations.append("Public IP must not be enabled.")
            if rule == "require_encryption" and not resource.get("encryption_enabled"):
                violations.append("Encryption must be enabled.")
            if rule == "require_private_endpoint" and not resource.get(
                "private_endpoint"
            ):
                violations.append("Private endpoint is required.")
        return {
            "policy": self.name,
            "enforcement": self.enforcement,
            "violations": violations,
            "compliant": len(violations) == 0,
        }


def build_standard_policies() -> list[OPAPolicy]:
    return [
        OPAPolicy(
            "baseline-governance",
            ["require_tags", "deny_public_ip"],
            enforcement="deny",
        ),
        OPAPolicy(
            "security-hardening",
            ["require_encryption", "require_private_endpoint"],
            enforcement="deny",
        ),
    ]
