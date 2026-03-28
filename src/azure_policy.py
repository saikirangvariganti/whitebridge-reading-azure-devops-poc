"""
Azure Policy & Microsoft Defender for Cloud — simulates policy initiative
management, compliance reporting, and CSPM posture evaluation for the
Whitebridge Reading Azure DevOps POC.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Azure Policy models
# ---------------------------------------------------------------------------

VALID_EFFECTS = {"Audit", "Deny", "DeployIfNotExists", "Modify", "Disabled"}
VALID_SCOPES = {"subscription", "management_group", "resource_group"}


@dataclass
class PolicyDefinition:
    name: str
    display_name: str
    effect: str
    condition_field: str
    condition_value: Any
    description: str = ""

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("Policy name is required.")
        if self.effect not in VALID_EFFECTS:
            errors.append(f"Effect must be one of {VALID_EFFECTS}.")
        if not self.condition_field:
            errors.append("condition_field is required.")
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "effect": self.effect,
            "condition": {
                "field": self.condition_field,
                "value": self.condition_value,
            },
        }


@dataclass
class PolicyInitiative:
    name: str
    display_name: str
    scope: str
    policies: list[PolicyDefinition] = field(default_factory=list)

    def add_policy(self, policy: PolicyDefinition) -> None:
        self.policies.append(policy)

    def policy_count(self) -> int:
        return len(self.policies)

    def policies_by_effect(self, effect: str) -> list[PolicyDefinition]:
        return [p for p in self.policies if p.effect == effect]

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name:
            errors.append("Initiative name is required.")
        if self.scope not in VALID_SCOPES:
            errors.append(f"scope must be one of {VALID_SCOPES}.")
        if not self.policies:
            errors.append("Initiative must contain at least one policy.")
        for p in self.policies:
            errors.extend(p.validate())
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0


# ---------------------------------------------------------------------------
# Compliance report
# ---------------------------------------------------------------------------

@dataclass
class ComplianceReport:
    initiative_name: str
    total_resources: int
    compliant_resources: int
    non_compliant_resources: int
    exempt_resources: int = 0

    @property
    def compliance_percentage(self) -> float:
        if self.total_resources == 0:
            return 0.0
        return round(
            (self.compliant_resources / self.total_resources) * 100, 2
        )

    def is_compliant(self, threshold: float = 80.0) -> bool:
        return self.compliance_percentage >= threshold

    def summary(self) -> str:
        return (
            f"{self.initiative_name}: {self.compliance_percentage}% compliant "
            f"({self.compliant_resources}/{self.total_resources})"
        )


# ---------------------------------------------------------------------------
# Defender for Cloud CSPM posture
# ---------------------------------------------------------------------------

SEVERITY_SCORES = {"High": 9, "Medium": 5, "Low": 2, "Informational": 0}


@dataclass
class SecurityRecommendation:
    id: str
    title: str
    severity: str
    resource_id: str
    remediation_steps: list[str] = field(default_factory=list)
    status: str = "Unhealthy"  # Unhealthy | Healthy | NotApplicable

    def severity_score(self) -> int:
        return SEVERITY_SCORES.get(self.severity, 0)

    def is_actionable(self) -> bool:
        return self.status == "Unhealthy"


class DefenderPostureManager:
    """Simulates Defender for Cloud CSPM posture management."""

    def __init__(self) -> None:
        self._recommendations: list[SecurityRecommendation] = []

    def add_recommendation(self, rec: SecurityRecommendation) -> None:
        self._recommendations.append(rec)

    def get_by_severity(self, severity: str) -> list[SecurityRecommendation]:
        return [r for r in self._recommendations if r.severity == severity]

    def actionable_count(self) -> int:
        return sum(1 for r in self._recommendations if r.is_actionable())

    def secure_score(self) -> float:
        """Calculate a simplified secure score (0-100)."""
        if not self._recommendations:
            return 100.0
        total_weight = sum(SEVERITY_SCORES[r.severity] for r in self._recommendations
                           if r.severity in SEVERITY_SCORES)
        unhealthy_weight = sum(
            SEVERITY_SCORES[r.severity]
            for r in self._recommendations
            if r.is_actionable() and r.severity in SEVERITY_SCORES
        )
        if total_weight == 0:
            return 100.0
        healthy_weight = total_weight - unhealthy_weight
        return round((healthy_weight / total_weight) * 100, 2)

    def remediation_plan(self) -> list[SecurityRecommendation]:
        """Return actionable recommendations sorted by severity score descending."""
        return sorted(
            [r for r in self._recommendations if r.is_actionable()],
            key=lambda r: r.severity_score(),
            reverse=True,
        )

    def mark_resolved(self, rec_id: str) -> bool:
        for r in self._recommendations:
            if r.id == rec_id:
                r.status = "Healthy"
                return True
        return False
