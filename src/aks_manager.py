"""
AKS Cluster Manager — simulates AKS cluster lifecycle operations for the
Whitebridge Reading Azure DevOps POC.

Covers: cluster provisioning config, RBAC roles, Helm release tracking,
autoscaling rules, CNI networking config, pod security standards, and
node pool management.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

VALID_CNI_PLUGINS = {"azure", "kubenet", "cilium"}
VALID_POD_SECURITY_STANDARDS = {"privileged", "baseline", "restricted"}
VALID_AUTOSCALE_PROFILES = {"balanced", "optimize-utilization", "none"}


@dataclass
class NodePool:
    name: str
    vm_size: str
    min_count: int
    max_count: int
    enable_autoscale: bool = True
    os_disk_size_gb: int = 128
    node_labels: dict[str, str] = field(default_factory=dict)
    taints: list[str] = field(default_factory=list)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name or not self.name.isidentifier():
            errors.append(f"NodePool name '{self.name}' is invalid.")
        if self.min_count < 1:
            errors.append("min_count must be >= 1.")
        if self.max_count < self.min_count:
            errors.append("max_count must be >= min_count.")
        if self.os_disk_size_gb < 30:
            errors.append("os_disk_size_gb must be >= 30.")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vm_size": self.vm_size,
            "min_count": self.min_count,
            "max_count": self.max_count,
            "enable_autoscale": self.enable_autoscale,
            "os_disk_size_gb": self.os_disk_size_gb,
            "node_labels": self.node_labels,
            "taints": self.taints,
        }


@dataclass
class AKSClusterConfig:
    cluster_name: str
    resource_group: str
    location: str
    kubernetes_version: str
    cni_plugin: str
    pod_security_standard: str
    node_pools: list[NodePool] = field(default_factory=list)
    private_cluster: bool = True
    rbac_enabled: bool = True
    autoscale_profile: str = "balanced"
    tags: dict[str, str] = field(default_factory=dict)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.cluster_name:
            errors.append("cluster_name is required.")
        if self.cni_plugin not in VALID_CNI_PLUGINS:
            errors.append(f"cni_plugin must be one of {VALID_CNI_PLUGINS}.")
        if self.pod_security_standard not in VALID_POD_SECURITY_STANDARDS:
            errors.append(
                f"pod_security_standard must be one of {VALID_POD_SECURITY_STANDARDS}."
            )
        if self.autoscale_profile not in VALID_AUTOSCALE_PROFILES:
            errors.append(
                f"autoscale_profile must be one of {VALID_AUTOSCALE_PROFILES}."
            )
        if not self.node_pools:
            errors.append("At least one node pool is required.")
        for np in self.node_pools:
            errors.extend(np.validate())
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0


# ---------------------------------------------------------------------------
# Helm release registry
# ---------------------------------------------------------------------------

class HelmReleaseRegistry:
    """In-memory registry of Helm releases deployed to an AKS cluster."""

    def __init__(self) -> None:
        self._releases: dict[str, dict[str, Any]] = {}

    def add_release(self, name: str, chart: str, namespace: str, version: str) -> None:
        self._releases[name] = {
            "chart": chart,
            "namespace": namespace,
            "version": version,
            "status": "deployed",
        }

    def get_release(self, name: str) -> dict[str, Any] | None:
        return self._releases.get(name)

    def remove_release(self, name: str) -> bool:
        if name in self._releases:
            del self._releases[name]
            return True
        return False

    def list_releases(self, namespace: str | None = None) -> list[dict[str, Any]]:
        releases = list(self._releases.values())
        if namespace:
            releases = [r for r in releases if r["namespace"] == namespace]
        return releases

    def upgrade_release(self, name: str, new_version: str) -> bool:
        if name in self._releases:
            self._releases[name]["version"] = new_version
            return True
        return False

    def release_count(self) -> int:
        return len(self._releases)


# ---------------------------------------------------------------------------
# RBAC helpers
# ---------------------------------------------------------------------------

CLUSTER_ROLES = {
    "cluster-admin": ["*"],
    "view": ["get", "list", "watch"],
    "edit": ["get", "list", "watch", "create", "update", "patch", "delete"],
}


def get_role_permissions(role: str) -> list[str]:
    return CLUSTER_ROLES.get(role, [])


def can_perform_action(role: str, action: str) -> bool:
    perms = get_role_permissions(role)
    return action in perms or "*" in perms


def build_rbac_binding(subject: str, role: str, namespace: str) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": f"{subject}-{role}", "namespace": namespace},
        "subjects": [{"kind": "User", "name": subject}],
        "roleRef": {"kind": "ClusterRole", "name": role},
    }


# ---------------------------------------------------------------------------
# Autoscaling helpers
# ---------------------------------------------------------------------------

def calculate_desired_replicas(
    current: int, cpu_utilization: float, target_utilization: float = 0.7
) -> int:
    """Horizontal pod autoscaler desired replica calculation."""
    if target_utilization <= 0:
        raise ValueError("target_utilization must be > 0")
    desired = int((cpu_utilization / target_utilization) * current)
    return max(1, desired)


def evaluate_node_autoscale(pool: NodePool, pending_pods: int) -> int:
    """Return recommended node count for a pool given pending pod pressure."""
    if not pool.enable_autoscale:
        return pool.min_count
    recommended = pool.min_count + pending_pods
    return min(recommended, pool.max_count)
