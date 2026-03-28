# whitebridge-reading-azure-devops-poc

Proof-of-concept Python project demonstrating Senior Azure DevOps engineering
skills relevant to the Whitebridge Group (Reading) contract role.

## Project Description

This POC simulates core platform-engineering capabilities required for the
Whitebridge Reading engagement: AKS cluster lifecycle management, Terraform IaC
module design and remote state governance, Azure Policy initiative authoring, and
Microsoft Defender for Cloud CSPM posture management. It also models multi-stage
Azure DevOps pipelines and GitHub Actions OIDC service connections.

All logic is pure Python with zero external API calls, making it fully testable
offline.

## Tech Stack (from JD)

- **AKS** — cluster config, node pools, RBAC, Helm release registry, autoscaling
- **Terraform** — module design, remote state (azurerm backend), OPA policy-as-code
- **Azure Policy** — custom policy definitions, initiatives, compliance reporting
- **Microsoft Defender for Cloud** — CSPM posture, secure score, remediation planning
- **Azure DevOps Pipelines** — multi-stage YAML, variable groups, environment protection
- **GitHub Actions** — OIDC service connections, federated credentials
- **Python** — scripting and automation (the primary implementation language here)

## Repository Structure

```
whitebridge-reading-azure-devops-poc/
├── README.md
├── requirements.txt          # pytest only
├── src/
│   ├── __init__.py
│   ├── aks_manager.py        # AKS cluster config, Helm, RBAC, autoscaling
│   ├── terraform_iac.py      # Terraform modules, remote state, OPA policies
│   ├── azure_policy.py       # Azure Policy & Defender for Cloud CSPM
│   └── cicd_pipelines.py     # CI/CD pipelines, variable groups, OIDC
└── tests/
    ├── __init__.py
    └── test_poc.py           # 90+ standalone pytest test functions
```

## Setup

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

## Running Tests

```bash
pytest tests/ -v
```

Expected output: **90+ tests passing, 0 failures**.

## GitHub

https://github.com/saikirangvariganti/whitebridge-reading-azure-devops-poc
