"""
90+ pytest tests for the Whitebridge Reading Azure DevOps POC.

Covers: AKS cluster management, Terraform IaC, Azure Policy & Defender for Cloud,
CI/CD pipelines, variable groups, OIDC, and environment protection rules.

All tests are standalone functions — no class hierarchy.
No live API calls; all data is local / in-memory.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure src/ is importable regardless of pytest invocation directory
REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from aks_manager import (
    AKSClusterConfig,
    HelmReleaseRegistry,
    NodePool,
    build_rbac_binding,
    calculate_desired_replicas,
    can_perform_action,
    evaluate_node_autoscale,
    get_role_permissions,
)
from azure_policy import (
    ComplianceReport,
    DefenderPostureManager,
    PolicyDefinition,
    PolicyInitiative,
    SecurityRecommendation,
)
from cicd_pipelines import (
    AzureDevOpsPipeline,
    EnvironmentProtection,
    OIDCServiceConnection,
    PipelineStage,
    VariableGroup,
)
from terraform_iac import (
    OPAPolicy,
    RemoteStateConfig,
    StateRegistry,
    TerraformModule,
    TerraformVariable,
    build_standard_policies,
)


# ============================================================
# AKS — NodePool tests
# ============================================================

def test_node_pool_valid():
    np = NodePool("system", "Standard_D4s_v3", 2, 10)
    assert np.validate() == []


def test_node_pool_invalid_name():
    np = NodePool("my-pool!", "Standard_D4s_v3", 2, 10)
    errors = np.validate()
    assert any("invalid" in e.lower() for e in errors)


def test_node_pool_min_count_zero():
    np = NodePool("system", "Standard_D4s_v3", 0, 10)
    errors = np.validate()
    assert any("min_count" in e for e in errors)


def test_node_pool_max_less_than_min():
    np = NodePool("system", "Standard_D4s_v3", 5, 3)
    errors = np.validate()
    assert any("max_count" in e for e in errors)


def test_node_pool_small_disk():
    np = NodePool("system", "Standard_D4s_v3", 1, 5, os_disk_size_gb=10)
    errors = np.validate()
    assert any("os_disk" in e for e in errors)


def test_node_pool_to_dict_keys():
    np = NodePool("workers", "Standard_D8s_v3", 1, 20)
    d = np.to_dict()
    for key in ("name", "vm_size", "min_count", "max_count", "enable_autoscale"):
        assert key in d


def test_node_pool_labels_preserved():
    np = NodePool("workers", "Standard_D8s_v3", 1, 5, node_labels={"env": "prod"})
    assert np.to_dict()["node_labels"] == {"env": "prod"}


def test_node_pool_taints_preserved():
    np = NodePool("workers", "Standard_D8s_v3", 1, 5, taints=["NoSchedule:dedicated=gpu"])
    assert len(np.to_dict()["taints"]) == 1


# ============================================================
# AKS — AKSClusterConfig tests
# ============================================================

def _make_cluster() -> AKSClusterConfig:
    np = NodePool("system", "Standard_D4s_v3", 2, 10)
    return AKSClusterConfig(
        cluster_name="prod-aks",
        resource_group="rg-platform",
        location="uksouth",
        kubernetes_version="1.28",
        cni_plugin="azure",
        pod_security_standard="restricted",
        node_pools=[np],
    )


def test_cluster_valid():
    assert _make_cluster().is_valid()


def test_cluster_invalid_cni():
    c = _make_cluster()
    c.cni_plugin = "flannel"
    assert not c.is_valid()


def test_cluster_invalid_pss():
    c = _make_cluster()
    c.pod_security_standard = "none"
    assert not c.is_valid()


def test_cluster_no_name():
    c = _make_cluster()
    c.cluster_name = ""
    assert not c.is_valid()


def test_cluster_invalid_autoscale_profile():
    c = _make_cluster()
    c.autoscale_profile = "aggressive"
    errors = c.validate()
    assert any("autoscale_profile" in e for e in errors)


def test_cluster_no_node_pools():
    c = _make_cluster()
    c.node_pools = []
    assert not c.is_valid()


def test_cluster_private_cluster_default_true():
    assert _make_cluster().private_cluster is True


def test_cluster_rbac_default_true():
    assert _make_cluster().rbac_enabled is True


def test_cluster_validate_returns_list():
    assert isinstance(_make_cluster().validate(), list)


# ============================================================
# AKS — HelmReleaseRegistry tests
# ============================================================

def test_helm_add_and_get():
    reg = HelmReleaseRegistry()
    reg.add_release("nginx", "ingress-nginx/ingress-nginx", "ingress", "4.9.0")
    r = reg.get_release("nginx")
    assert r is not None
    assert r["chart"] == "ingress-nginx/ingress-nginx"


def test_helm_remove_release():
    reg = HelmReleaseRegistry()
    reg.add_release("cert-manager", "jetstack/cert-manager", "cert-manager", "1.14.0")
    assert reg.remove_release("cert-manager") is True
    assert reg.get_release("cert-manager") is None


def test_helm_remove_nonexistent():
    reg = HelmReleaseRegistry()
    assert reg.remove_release("ghost") is False


def test_helm_list_all():
    reg = HelmReleaseRegistry()
    reg.add_release("a", "chart-a", "ns1", "1.0")
    reg.add_release("b", "chart-b", "ns2", "2.0")
    assert len(reg.list_releases()) == 2


def test_helm_list_by_namespace():
    reg = HelmReleaseRegistry()
    reg.add_release("a", "chart-a", "monitoring", "1.0")
    reg.add_release("b", "chart-b", "ingress", "2.0")
    assert len(reg.list_releases(namespace="monitoring")) == 1


def test_helm_upgrade():
    reg = HelmReleaseRegistry()
    reg.add_release("prometheus", "kube-prometheus/kube-prometheus", "monitoring", "45.0")
    assert reg.upgrade_release("prometheus", "46.0") is True
    assert reg.get_release("prometheus")["version"] == "46.0"


def test_helm_upgrade_nonexistent():
    reg = HelmReleaseRegistry()
    assert reg.upgrade_release("ghost", "1.0") is False


def test_helm_release_count():
    reg = HelmReleaseRegistry()
    for i in range(5):
        reg.add_release(f"app{i}", "chart", "default", "1.0")
    assert reg.release_count() == 5


# ============================================================
# AKS — RBAC helpers tests
# ============================================================

def test_cluster_admin_wildcard():
    assert can_perform_action("cluster-admin", "delete") is True


def test_view_cannot_create():
    assert can_perform_action("view", "create") is False


def test_view_can_get():
    assert can_perform_action("view", "get") is True


def test_edit_can_delete():
    assert can_perform_action("edit", "delete") is True


def test_unknown_role_returns_empty():
    assert get_role_permissions("nonexistent") == []


def test_build_rbac_binding_structure():
    binding = build_rbac_binding("alice", "edit", "staging")
    assert binding["kind"] == "RoleBinding"
    assert binding["metadata"]["namespace"] == "staging"
    assert binding["subjects"][0]["name"] == "alice"
    assert binding["roleRef"]["name"] == "edit"


# ============================================================
# AKS — Autoscaling tests
# ============================================================

def test_desired_replicas_scale_up():
    assert calculate_desired_replicas(10, 0.9, 0.7) > 10


def test_desired_replicas_scale_down():
    assert calculate_desired_replicas(10, 0.3, 0.7) < 10


def test_desired_replicas_minimum_one():
    assert calculate_desired_replicas(1, 0.01, 0.7) == 1


def test_desired_replicas_invalid_target():
    import pytest
    with pytest.raises(ValueError):
        calculate_desired_replicas(5, 0.5, 0.0)


def test_node_autoscale_within_bounds():
    np = NodePool("workers", "Standard_D4s_v3", 2, 10)
    result = evaluate_node_autoscale(np, 100)
    assert result <= 10


def test_node_autoscale_disabled():
    np = NodePool("workers", "Standard_D4s_v3", 2, 10, enable_autoscale=False)
    assert evaluate_node_autoscale(np, 100) == 2


def test_node_autoscale_no_pressure():
    np = NodePool("workers", "Standard_D4s_v3", 2, 10)
    assert evaluate_node_autoscale(np, 0) == 2


# ============================================================
# Terraform IaC — TerraformVariable tests
# ============================================================

def test_tf_variable_hcl_stub_contains_name():
    v = TerraformVariable("cluster_name", "string", "Name of the AKS cluster")
    assert "cluster_name" in v.to_hcl_stub()


def test_tf_variable_sensitive_flag():
    v = TerraformVariable("sp_secret", "string", "SP secret", sensitive=True)
    assert "sensitive" in v.to_hcl_stub()


def test_tf_variable_default_serialised():
    v = TerraformVariable("node_count", "number", "Node count", default=3)
    assert "3" in v.to_hcl_stub()


# ============================================================
# Terraform IaC — TerraformModule tests
# ============================================================

def _make_module() -> TerraformModule:
    return TerraformModule(
        name="aks",
        source="Azure/aks/azurerm",
        version="7.0.0",
        variables=[
            TerraformVariable("cluster_name", "string", "Cluster name"),
            TerraformVariable(
                "admin_password", "string", "Admin password", sensitive=True
            ),
            TerraformVariable("node_count", "number", "Count", default=2),
        ],
        outputs=["cluster_id", "kube_config"],
    )


def test_module_validate_valid():
    assert _make_module().validate() == []


def test_module_required_variables():
    m = _make_module()
    req = m.required_variables()
    names = [v.name for v in req]
    assert "cluster_name" in names
    assert "node_count" not in names  # has default


def test_module_sensitive_variables():
    m = _make_module()
    sens = m.sensitive_variables()
    assert any(v.name == "admin_password" for v in sens)


def test_module_to_dict_keys():
    d = _make_module().to_dict()
    for k in ("name", "source", "version", "variable_count", "output_count"):
        assert k in d


def test_module_no_name_invalid():
    m = _make_module()
    m.name = ""
    assert len(m.validate()) > 0


# ============================================================
# Terraform IaC — RemoteStateConfig tests
# ============================================================

def _make_state() -> RemoteStateConfig:
    return RemoteStateConfig(
        backend="azurerm",
        storage_account="tfstateacct",
        container="tfstate",
        key="prod/terraform.tfstate",
        subscription_id="sub-001",
        resource_group="rg-tfstate",
    )


def test_state_valid():
    assert _make_state().is_valid()


def test_state_invalid_backend():
    s = _make_state()
    s.backend = "vault"
    assert not s.is_valid()


def test_state_missing_key():
    s = _make_state()
    s.key = ""
    assert not s.is_valid()


def test_state_lock_id_deterministic():
    s = _make_state()
    assert s.state_lock_id() == s.state_lock_id()


def test_state_lock_id_differs_for_different_keys():
    s1 = _make_state()
    s2 = _make_state()
    s2.key = "staging/terraform.tfstate"
    assert s1.state_lock_id() != s2.state_lock_id()


# ============================================================
# Terraform IaC — StateRegistry tests
# ============================================================

def test_registry_register_and_get():
    reg = StateRegistry()
    s = _make_state()
    reg.register("prod", s)
    assert reg.get("prod") is s


def test_registry_lock_unlock():
    reg = StateRegistry()
    reg.register("prod", _make_state())
    assert reg.lock("prod") is True
    assert reg.is_locked("prod") is True
    assert reg.unlock("prod") is True
    assert reg.is_locked("prod") is False


def test_registry_double_lock_fails():
    reg = StateRegistry()
    reg.register("prod", _make_state())
    reg.lock("prod")
    assert reg.lock("prod") is False


def test_registry_list_workspaces():
    reg = StateRegistry()
    reg.register("prod", _make_state())
    reg.register("staging", _make_state())
    assert set(reg.list_workspaces()) == {"prod", "staging"}


# ============================================================
# Terraform IaC — OPA Policy tests
# ============================================================

def test_opa_policy_compliant_resource():
    policy = OPAPolicy("baseline", ["require_tags", "deny_public_ip"])
    result = policy.evaluate({
        "tags": {"env": "prod"},
        "public_ip_enabled": False,
    })
    assert result["compliant"] is True


def test_opa_policy_missing_tags():
    policy = OPAPolicy("baseline", ["require_tags"])
    result = policy.evaluate({"tags": {}})
    assert result["compliant"] is False
    assert len(result["violations"]) > 0


def test_opa_policy_public_ip_denied():
    policy = OPAPolicy("security", ["deny_public_ip"])
    result = policy.evaluate({"public_ip_enabled": True})
    assert result["compliant"] is False


def test_opa_policy_encryption_required():
    policy = OPAPolicy("security", ["require_encryption"])
    result = policy.evaluate({"encryption_enabled": False})
    assert result["compliant"] is False


def test_opa_policy_private_endpoint_required():
    policy = OPAPolicy("security", ["require_private_endpoint"])
    result = policy.evaluate({"private_endpoint": False})
    assert not result["compliant"]


def test_build_standard_policies_count():
    policies = build_standard_policies()
    assert len(policies) == 2


def test_build_standard_policies_names():
    policies = build_standard_policies()
    names = [p.name for p in policies]
    assert "baseline-governance" in names
    assert "security-hardening" in names


# ============================================================
# Azure Policy — PolicyDefinition tests
# ============================================================

def _make_policy_def() -> PolicyDefinition:
    return PolicyDefinition(
        name="deny-public-storage",
        display_name="Deny Public Storage Accounts",
        effect="Deny",
        condition_field="Microsoft.Storage/storageAccounts/allowBlobPublicAccess",
        condition_value=True,
    )


def test_policy_def_valid():
    assert _make_policy_def().is_valid()


def test_policy_def_invalid_effect():
    p = _make_policy_def()
    p.effect = "Block"
    assert not p.is_valid()


def test_policy_def_no_name():
    p = _make_policy_def()
    p.name = ""
    assert not p.is_valid()


def test_policy_def_to_dict():
    d = _make_policy_def().to_dict()
    assert d["effect"] == "Deny"
    assert "condition" in d


# ============================================================
# Azure Policy — PolicyInitiative tests
# ============================================================

def _make_initiative() -> PolicyInitiative:
    initiative = PolicyInitiative(
        "security-baseline", "Security Baseline", "subscription"
    )
    initiative.add_policy(_make_policy_def())
    return initiative


def test_initiative_valid():
    assert _make_initiative().is_valid()


def test_initiative_policy_count():
    assert _make_initiative().policy_count() == 1


def test_initiative_policies_by_effect():
    i = _make_initiative()
    assert len(i.policies_by_effect("Deny")) == 1
    assert len(i.policies_by_effect("Audit")) == 0


def test_initiative_invalid_scope():
    i = _make_initiative()
    i.scope = "tenant"
    assert not i.is_valid()


def test_initiative_no_policies():
    i = PolicyInitiative("empty", "Empty", "subscription")
    assert not i.is_valid()


# ============================================================
# Azure Policy — ComplianceReport tests
# ============================================================

def test_compliance_100_percent():
    r = ComplianceReport("test", 10, 10, 0)
    assert r.compliance_percentage == 100.0


def test_compliance_0_percent():
    r = ComplianceReport("test", 10, 0, 10)
    assert r.compliance_percentage == 0.0


def test_compliance_threshold_pass():
    r = ComplianceReport("test", 100, 85, 15)
    assert r.is_compliant(threshold=80.0)


def test_compliance_threshold_fail():
    r = ComplianceReport("test", 100, 70, 30)
    assert not r.is_compliant(threshold=80.0)


def test_compliance_summary_contains_name():
    r = ComplianceReport("my-initiative", 10, 8, 2)
    assert "my-initiative" in r.summary()


def test_compliance_zero_total():
    r = ComplianceReport("empty", 0, 0, 0)
    assert r.compliance_percentage == 0.0


# ============================================================
# Defender for Cloud — tests
# ============================================================

def _make_rec(severity: str = "High", status: str = "Unhealthy") -> SecurityRecommendation:
    return SecurityRecommendation(
        id="rec-001",
        title="Enable MFA",
        severity=severity,
        resource_id="/subscriptions/sub-001/resourceGroups/rg",
        status=status,
    )


def test_rec_severity_score_high():
    assert _make_rec("High").severity_score() == 9


def test_rec_severity_score_medium():
    assert _make_rec("Medium").severity_score() == 5


def test_rec_is_actionable_unhealthy():
    assert _make_rec("High", "Unhealthy").is_actionable()


def test_rec_not_actionable_healthy():
    assert not _make_rec("High", "Healthy").is_actionable()


def test_defender_secure_score_no_recs():
    mgr = DefenderPostureManager()
    assert mgr.secure_score() == 100.0


def test_defender_secure_score_all_unhealthy():
    mgr = DefenderPostureManager()
    mgr.add_recommendation(_make_rec("High", "Unhealthy"))
    assert mgr.secure_score() < 100.0


def test_defender_secure_score_all_healthy():
    mgr = DefenderPostureManager()
    mgr.add_recommendation(_make_rec("High", "Healthy"))
    assert mgr.secure_score() == 100.0


def test_defender_actionable_count():
    mgr = DefenderPostureManager()
    mgr.add_recommendation(_make_rec("High", "Unhealthy"))
    mgr.add_recommendation(_make_rec("Medium", "Healthy"))
    assert mgr.actionable_count() == 1


def test_defender_get_by_severity():
    mgr = DefenderPostureManager()
    mgr.add_recommendation(_make_rec("High"))
    mgr.add_recommendation(_make_rec("Medium"))
    assert len(mgr.get_by_severity("High")) == 1


def test_defender_remediation_plan_sorted():
    mgr = DefenderPostureManager()
    mgr.add_recommendation(SecurityRecommendation("r1", "Low issue", "Low", "/res"))
    mgr.add_recommendation(SecurityRecommendation("r2", "High issue", "High", "/res"))
    plan = mgr.remediation_plan()
    assert plan[0].severity == "High"


def test_defender_mark_resolved():
    mgr = DefenderPostureManager()
    rec = _make_rec()
    mgr.add_recommendation(rec)
    assert mgr.mark_resolved("rec-001") is True
    assert not rec.is_actionable()


def test_defender_mark_resolved_nonexistent():
    mgr = DefenderPostureManager()
    assert mgr.mark_resolved("unknown") is False


# ============================================================
# CI/CD — PipelineStage tests
# ============================================================

def _make_stage(name: str = "Deploy", env: str = "production") -> PipelineStage:
    return PipelineStage(name=name, environment=env, approval_mode="manual")


def test_stage_valid():
    assert _make_stage().validate() == []


def test_stage_no_name():
    s = _make_stage("")
    errors = s.validate()
    assert any("name" in e.lower() for e in errors)


def test_stage_invalid_approval_mode():
    s = _make_stage()
    s.approval_mode = "instant"
    assert len(s.validate()) > 0


def test_stage_to_dict_keys():
    d = _make_stage().to_dict()
    for k in ("stage", "environment", "approvalMode", "timeoutMinutes"):
        assert k in d


# ============================================================
# CI/CD — AzureDevOpsPipeline tests
# ============================================================

def _make_pipeline() -> AzureDevOpsPipeline:
    p = AzureDevOpsPipeline(name="platform-ci", trigger="push")
    p.add_stage(PipelineStage("Build", jobs=["build-job"]))
    p.add_stage(PipelineStage("Deploy", depends_on=["Build"], environment="production"))
    return p


def test_pipeline_valid():
    assert _make_pipeline().is_valid()


def test_pipeline_stage_names():
    p = _make_pipeline()
    assert "Build" in p.stage_names()
    assert "Deploy" in p.stage_names()


def test_pipeline_production_stages():
    p = _make_pipeline()
    assert len(p.production_stages()) == 1


def test_pipeline_invalid_trigger():
    p = _make_pipeline()
    p.trigger = "webhook"
    assert not p.is_valid()


def test_pipeline_no_stages():
    p = AzureDevOpsPipeline(name="empty", trigger="push")
    assert not p.is_valid()


def test_pipeline_unknown_dependency():
    p = AzureDevOpsPipeline(name="bad-dep", trigger="push")
    p.add_stage(PipelineStage("Deploy", depends_on=["NonExistentBuild"]))
    assert not p.is_valid()


# ============================================================
# CI/CD — VariableGroup tests
# ============================================================

def test_variable_group_add_and_get():
    vg = VariableGroup("platform-vars")
    vg.add_variable("env", "production")
    assert vg.get_variable("env") == "production"


def test_variable_group_secret_masked():
    vg = VariableGroup("secrets")
    vg.add_variable("DB_PASSWORD", "s3cr3t", is_secret=True)
    assert vg.get_variable("DB_PASSWORD") == "***"


def test_variable_group_secret_count():
    vg = VariableGroup("mixed")
    vg.add_variable("a", "1")
    vg.add_variable("b", "2", is_secret=True)
    assert vg.secret_count() == 1


def test_variable_group_variable_count():
    vg = VariableGroup("mixed")
    vg.add_variable("x", "1")
    vg.add_variable("y", "2")
    assert vg.variable_count() == 2


def test_variable_group_list_keys():
    vg = VariableGroup("vars")
    vg.add_variable("KEY1", "v1")
    vg.add_variable("KEY2", "v2")
    assert set(vg.list_keys()) == {"KEY1", "KEY2"}


def test_variable_group_missing_key():
    vg = VariableGroup("vars")
    assert vg.get_variable("MISSING") is None


def test_variable_group_keyvault_link():
    vg = VariableGroup("kv-linked", linked_keyvault="kv-platform-prod")
    assert vg.linked_keyvault == "kv-platform-prod"


# ============================================================
# CI/CD — OIDCServiceConnection tests
# ============================================================

def _make_oidc() -> OIDCServiceConnection:
    return OIDCServiceConnection(
        name="azure-oidc",
        tenant_id="tenant-001",
        client_id="client-abc",
        subscription_id="sub-001",
        federated_credential_subject="repo:saikirangvariganti/poc:ref:refs/heads/main",
    )


def test_oidc_valid():
    assert _make_oidc().is_valid()


def test_oidc_missing_tenant():
    o = _make_oidc()
    o.tenant_id = ""
    assert not o.is_valid()


def test_oidc_missing_client():
    o = _make_oidc()
    o.client_id = ""
    assert not o.is_valid()


def test_oidc_workflow_env_keys():
    env = _make_oidc().to_workflow_env()
    assert "AZURE_CLIENT_ID" in env
    assert "AZURE_TENANT_ID" in env
    assert "AZURE_SUBSCRIPTION_ID" in env


def test_oidc_default_audience():
    assert "AzureADTokenExchange" in _make_oidc().audience


# ============================================================
# CI/CD — EnvironmentProtection tests
# ============================================================

def test_env_protection_requires_review():
    ep = EnvironmentProtection("production", required_reviewers=["alice", "bob"])
    assert ep.requires_review() is True


def test_env_protection_no_review():
    ep = EnvironmentProtection("dev", required_reviewers=[])
    assert ep.requires_review() is False


def test_env_protection_reviewer_count():
    ep = EnvironmentProtection("staging", required_reviewers=["alice"])
    assert ep.reviewer_count() == 1


def test_env_protection_to_dict():
    ep = EnvironmentProtection("production", required_reviewers=["alice"])
    d = ep.to_dict()
    assert d["environment"] == "production"
    assert "required_reviewers" in d
