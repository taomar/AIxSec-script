# AIxSec

## Start here

For exact working directories, launch commands, scan scope, outputs, partial-permission behavior, and troubleshooting, start with **[`aixsec/README.md`](aixsec/README.md)**.

AIxSec is a **read-only, evidence-based Azure AI security posture scanner** designed to run in Azure Cloud Shell with no Python package installation. It loops through every accessible **enabled** subscription in the active Azure CLI tenant, inventories Azure AI and adjacent resources, evaluates security controls, and writes a self-contained HTML report plus JSON, CSV, and an optional ZIP bundle.

AIxSec never changes Azure configuration, grants permissions, retrieves secret or key values, calls a model, deploys resources, or collects prompts, documents, responses, or other data-plane content.

> Reports contain tenant, subscription, resource, identity, network, and security-control identifiers. Treat every live report as sensitive. Git ignores the default `aixsec-output*/` and `reports/` directories; a custom `--output` path is not automatically ignored.

## Prerequisites

AIxSec has no pip dependencies.

| Workflow | Required |
|---|---|
| Help or synthetic offline demo | Python 3.9 or newer |
| Live read-only Azure scan | Python 3.9+ and Azure CLI, signed in to the intended tenant |
| Clone with the commands below | Git |

Azure Cloud Shell Bash and PowerShell normally already include Python, Git, and Azure CLI.

### Windows PowerShell setup

WinGet is provided by Windows App Installer. Install only what is missing:

```powershell
winget install --id Python.Python.3.13 --exact
winget install --id Git.Git --exact
winget install --id Microsoft.AzureCLI --exact
```

Reopen PowerShell, then verify the tools. Azure sign-in is needed only for a live scan:

```powershell
python --version
git --version
az version
az login
az account show
```

No Azure CLI extension, PowerShell module, pip package, administrator role, automatic login, or execution-policy change is required by AIxSec.

## Quick start

### Azure Cloud Shell Bash

```bash
cd "$HOME"
git clone https://github.com/taomar/AIxSec-script.git
cd AIxSec-script
./run.sh --help
./run.sh
```

### Azure Cloud Shell PowerShell

```powershell
Set-Location $HOME
git clone https://github.com/taomar/AIxSec-script.git
Set-Location "$HOME/AIxSec-script"
./run.ps1 --help
./run.ps1
```

Cloud Shell PowerShell runs on Linux; use `$HOME`, not a Windows drive or the Azure provider drive.

### Windows desktop PowerShell 5.1 or newer

```powershell
git clone https://github.com/taomar/AIxSec-script.git
Set-Location .\AIxSec-script
.\run.ps1 --help
.\run.ps1
```

An interactive Windows desktop PowerShell run opens the completed local `index.html` in the default browser. Use `.\run.ps1 --no-open` to opt out. AIxSec never starts a server or uploads the report, and Cloud Shell, CI, redirected/noninteractive runs, help, and failures do not auto-open it. If the OS opener fails, the generated report remains successful and its path is printed.

The launchers find and validate a working Python 3.9+ (`python3`, `py -3`, or `python` as applicable), resolve the repository relative to the launcher, preserve caller-relative output paths, forward arguments unchanged, and return the scanner exit code. They never install software, sign in, change profiles, switch subscriptions, or broaden scope.

The shared Python entry point remains available:

```bash
python3 -m aixsec --help
python3 -m aixsec
```

The default command:

- uses the current `az login` credentials and active tenant;
- preserves the active Azure CLI subscription and never runs `az account set`;
- scans every accessible subscription whose state is `Enabled`;
- uses official Azure Resource Manager, Microsoft Graph, Azure Monitor Logs, and Microsoft Sentinel read APIs;
- prints visible progress throughout collection;
- follows every `nextLink` or Resource Graph skip token;
- honors `Retry-After` on throttling and records partial results explicitly;
- writes `index.html`, `report.json`, decision-focused CSV exports, and `aixsec-report-bundle.zip`;
- opens with a resource-centric overview: distinct normalized ARM resources, actionable service-family breakdown, exact resource/group/type/subscription filters, grouping, direct finding drill-down, and complete matched local export.

**No `--subscription` flag means all accessible enabled subscriptions in the active tenant.** If the flag is present but a shell variable expands to only whitespace/commas, AIxSec stops before any Azure call instead of silently turning that malformed explicit selection into the all-subscriptions default.

Useful options:

```bash
# Select subscriptions explicitly without changing the Azure CLI default
./run.sh --subscription SUBSCRIPTION_ID --subscription "Display Name"

# Assert the already-active tenant and choose an output directory/lookback
./run.sh --tenant-id TENANT_ID --lookback-days 45 --output ./aixsec-output

# Skip Graph when Graph consent/licensing is intentionally unavailable
./run.sh --skip-graph

# Show all options
./run.sh --help
```

AIxSec does not switch tenants. If `--tenant-id` differs from the active Azure CLI tenant, the run stops with guidance to sign in to the intended tenant explicitly.

Explicit subscription selection is fail-closed:

- tenant-wide management-group enumeration is skipped;
- inherited role/policy evidence remains visible through `atScope()` at selected scopes;
- external workspaces are reported but not queried;
- inaccessible selections do not discard accessible selections or trigger a fallback to all subscriptions.

Without selectors, AIxSec compares Azure CLI visibility with authoritative ARM subscription visibility and scans every accessible enabled subscription. Limited permissions are a normal run: successful sources and earlier pages are retained while denied or partial controls remain `UNKNOWN`.

## Safe offline demonstration

The committed demonstration is explicitly synthetic:

```bash
./run.sh --demo --output "./demo output"
```

PowerShell:

```powershell
.\run.ps1 --demo --output ".\demo output"
```

Open [the synthetic HTML report](samples/synthetic-report/index.html). Every tenant, identity, subscription, resource, event, and finding in that committed report is fabricated.

The repository contains no live report data. Live validation artifacts are written only to private session output outside Git.

## What AIxSec evaluates

| Area | Automated evidence | Important boundary |
|---|---|---|
| AI inventory | AI Services/OpenAI/Foundry accounts and projects, AI Search, ML workspaces/endpoints/compute, API Management gateways in the AI line of sight, GPU-capable VM/VMSS metadata, AKS discovery boundary, linked storage/vault/registry, private endpoints | No general VM or OS inventory; GPU/AKS metadata and unresolved APIM routing do not prove AI usage |
| RBAC | Owner, Contributor, access-admin, wildcard/custom equivalents, AI data actions, assignment inheritance and deduplication across management group/subscription/resource group/resource scopes | Group membership and names require Graph visibility; a permission does not prove use |
| PIM | Eligible, active time-bound, permanent/standing schedules and role-management policy metadata | Missing schedule/licensing/permission evidence is `UNKNOWN`, never permanent/pass by default |
| Identity | Conditional Access configuration, privileged sign-ins, risky users, MFA registration metadata | MFA registration is not enforcement; policy presence is not universal effective coverage |
| Azure Policy | Effective AI/Foundry/OpenAI/Search/ML create-time guardrail decisions using exact supported built-ins or conservative custom equivalence; initiative member mappings, versions, effects, overrides, scope, selectors, exclusions, exemptions, and PolicyResources evidence stay separate | Configured policy is not a deployment test; incomplete exemptions or definitions prevent false assurance; missing Deny does not prove creation is allowed |
| Cost | Per-budget amount/currency/current spend/utilization/time/filter, actual/forecast thresholds, action groups/receivers, Cost Management fired-alert evidence, and `InsightAlert` anomaly actions | Missing spend is not zero; configured/crossed/fired/delivered are separate; budgets are not hard spending caps |
| Network/authentication | AI service public access, firewall defaults and private endpoints; APIM publicNetworkAccess, tier, Internal/External mode, approved Gateway private-link evidence and sanitized direct AI endpoint relationships | Gateway ingress is separate from backend privacy; outbound VNet integration/private backends do not disable public ingress; public configuration is not proof of unauthenticated reachability |
| Keys and vaults | Resource setting allows keys, roles may permit list/regenerate/read, observed management operations, Key Vault RBAC/access-policy mode, purge/soft-delete/network/diagnostics | AIxSec never calls `listKeys` or reads any secret/key value |
| Diagnostics | Supported diagnostic categories/category groups versus enabled categories and destinations | Sensitive request/response payload logging is not recommended by default |
| Microsoft Sentinel | Workspace/onboarding, centralized/cross-subscription routes, connectors, scheduled/NRT/other rules, frequency/lookback gaps, five-minute ingestion buffer, suppression, incident creation, table plan/retention, aggregate source-specific ingestion, `SentinelHealth` failures/last evidence | Saved rule KQL and telemetry payloads are excluded; absent health data is unverified, not healthy or broken |
| Defender for Cloud | Defender CSPM and AI plan tiers/extensions/overrides, AI-linked assessments and recommendations | Plan registration does not prove resource coverage, alert health, or incident handling |
| Access decisions | Principal-centric roles/scopes/inheritance/PIM/conditions, high-impact role potential, readable names when already permitted, redundant/broad assignment signals | Unknown names are not labeled deleted; role potential is not actual use |
| Blocked/unreadable evidence | Scanner read failures, partial pages, structured Activity Log denials, policy blocks, and Entra error 53003 with source-specific investigation guidance | Generic failures, ambiguous 403s, Policy evaluation failures, report-only CA, and configured future Deny are not counted as observed user blocks |
| Azure Landing Zone | Evidence mapped to Microsoft CAF's eight design areas with platform/workload and assessed/partial/unassessed states | Evidence alignment only; no topology-by-name judgment or compliance certification |
| Manual AI security | Prompt injection, agent/tool permissions, RAG authorization/provenance/leakage, supply chain, external/shadow AI | These require functional, content-path, code, image, workflow, and organizational testing |

Findings use only:

- `PASS`: the narrowly stated configuration/evidence condition was observed.
- `FAIL`: observed evidence contradicts the stated control.
- `REVIEW`: configuration exists or evidence is ambiguous and requires human verification.
- `UNKNOWN`: permissions, licensing, retention, unsupported APIs, inaccessible workspaces, missing health data, or partial pagination prevented a conclusion.
- `NOT_APPLICABLE`: the readable resource state makes the specific check inapplicable.

Every evidence statement is labeled:

- `OBSERVED`: AIxSec directly read or executed the cited source.
- `INFERRED`: AIxSec interpreted observed metadata. Inferences are not facts or certifications.

AIxSec deliberately does **not** create an opaque compliance or security score.

## Microsoft Sentinel intelligence

For each readable Log Analytics workspace, AIxSec:

1. discovers Sentinel onboarding, connectors, analytics rules, table plans, and retention;
2. correlates AI/subscription diagnostic settings to destination workspaces, including centralized and cross-subscription routes;
3. runs only built-in aggregate queries returning table/source/category counts and last event/arrival timestamps;
4. gives ingestion credit only when `_ResourceId` or the Activity Log subscription route matches the configured source;
5. treats enabled-but-no-data as `REVIEW`, other-source data in a shared workspace as no proof, and inaccessible workspaces as `UNKNOWN`;
6. evaluates scheduled rule frequency versus query period, plus a five-minute ingestion-delay buffer;
7. separates scheduled, NRT, and other rule kinds;
8. correlates rule/connector configuration with aggregate `SentinelHealth`;
9. reports health failures, missing health telemetry, table-plan/retention gaps, disabled rules, incident settings, and suppression without collecting saved KQL.

Azure OpenAI `Audit` and `AzureOpenAIRequestUsage` are evaluated as supported `AzureDiagnostics` categories where the resource exposes them. AIxSec does not recommend blanket request/response logging because it can contain sensitive workload data.

## Permissions and licensing

AIxSec works with partial permissions and records each failure. For complete coverage, use a dedicated read-only assessment identity and grant only what your organization approves.

| Plane | Read capability | Typical need |
|---|---|---|
| Azure Resource Manager | Resources, management groups, RBAC definitions/assignments, PIM schedule/policy metadata, Policy, budgets, Monitor, Defender, AI deployment/RAI metadata, Sentinel, workspaces/tables | Reader plus specific Authorization/Policy/Security/Sentinel reads when Reader does not include them |
| Log Analytics query | Aggregate queries in approved workspaces | Log Analytics Reader at each queried workspace |
| Microsoft Graph | Conditional Access | `Policy.Read.All` |
| Microsoft Graph | Sign-ins and applied CA results | `AuditLog.Read.All`; applied policies additionally need CA read permission |
| Microsoft Graph | Risky users | `IdentityRiskyUser.Read.All` and supported Entra role/license |
| Microsoft Graph | Authentication registration | `AuditLog.Read.All` plus a supported delegated Entra role |
| Microsoft Graph | Optional object/group resolution | `Directory.Read.All` |

Licensing and retention affect visibility:

- Conditional Access generally requires Microsoft Entra ID P1.
- Identity Protection/risky-user evidence generally requires Entra ID P2.
- Sign-in retention and fields vary by license and role.
- Defender CSPM, Defender for AI Services, plan extensions, and AI agent discovery have separate plan/license requirements.
- Microsoft Sentinel health/audit data must be enabled and retained; a missing `SentinelHealth` table is unverified coverage.
- Log Analytics table plans and retention can make the requested lookback unavailable.

AIxSec never grants these permissions.

The dashboard makes coverage visible per subscription/control and includes the unreadable scope, reason, and least-privilege read required where known. See [the full permission matrix](docs/permissions.md).

## Architecture and safety

AIxSec uses only the Python standard library and Azure CLI credentials:

- `az account show`, `az account list`, `az cloud show`, and `az account get-access-token` are the only allowed Azure CLI command families.
- HTTP is restricted to `GET`/`HEAD`, plus two allowlisted read-only POST APIs: Azure Resource Graph query and Log Analytics query.
- `PUT`, `PATCH`, and `DELETE` are rejected in code.
- Pagination links must stay on the original trusted cloud host.
- AzureCloud, AzureUSGovernment, and AzureChinaCloud endpoints are explicit; other clouds fail closed.
- Tokens are held only in memory, never logged or written to reports.
- Sentinel connector secrets and saved analytics-rule queries are redacted/excluded.

See [architecture](docs/architecture.md), [control semantics](docs/controls.md), and [official references](docs/references.md).

## Validate locally

```bash
python -m unittest discover -v
python -m aixsec --help
python -m aixsec --demo --output ./aixsec-output-demo
```

The test suite covers explicit and default subscription discovery, duplicate names, mixed access, pagination and string truncation flags, read-only guards, HTML/script/CSV escaping, bundle integrity, canonical subscription names, per-budget edge cases, principal aggregation, Landing Zone alignment, RBAC/PIM semantics, private-endpoint isolation, Sentinel enabled-but-no-data, wrong-source shared workspaces, inaccessible workspaces, failed/disabled/NRT rules, schedule/lookback gaps, missing health telemetry, retention, Defender plans, key access, and linked-vault posture.
