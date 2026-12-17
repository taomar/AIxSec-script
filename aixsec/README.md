# AIxSec runbook

This is the practical guide for launching AIxSec from a fresh checkout or from inside the `aixsec/` package folder.

## Know your working directory

| Current directory | Recommended command |
|---|---|
| Repository root containing `run.sh`, `run.ps1`, `pyproject.toml`, and `aixsec/` | `./run.sh` or `.\run.ps1` |
| Repository root using Python directly | `python3 -m aixsec` |
| The `aixsec/` package folder itself | `python3 __main__.py` |

The launchers resolve the package relative to their own location while preserving your current directory. Relative `--output` paths are therefore created relative to the directory from which you launched AIxSec.

## Prerequisites

AIxSec uses only the Python standard library. No `pip install` is required.

| Workflow | Required access |
|---|---|
| `--help`, `--demo`, or `--fixture` | Python 3.9+; no Azure sign-in or Azure role |
| Clone commands | Git |
| Live startup | Python 3.9+, Azure CLI signed in to the intended tenant, and readable intended scope |
| Source and linked-subscription baseline | Azure `Reader` at each assessed source or automatically included destination subscription, or equivalent narrower reads |
| Workspace evidence | `Log Analytics Data Reader` for query/data plus approved workspace/table metadata reads; broader `Log Analytics Reader` also reads monitoring settings |
| Optional Azure evidence | `Microsoft Sentinel Reader`, `Security Reader`, `Cost Management Reader`, or narrower equivalent reads only where those checks are wanted |
| Optional Microsoft Graph evidence | Relevant delegated Graph permissions plus supported Entra role/license and consent |

Azure Cloud Shell Bash and PowerShell normally include Python, Git, and Azure CLI.

### Live privilege guidance

`Owner`, `Contributor`, and Microsoft Entra `Global Administrator` are **not prerequisites**. AIxSec does not elevate, assign roles, request consent, or grant access.

Azure `Reader` is the usual starting baseline for a live scan, but it is not a universal mandatory role and does not guarantee every optional check. An organization can instead grant narrower read operations at the intended scope. Depending on the evidence requested, these can include:

- resource and Azure Resource Graph reads;
- `Microsoft.Authorization/roleAssignments/read`, `roleDefinitions/read`, and approved PIM schedule/policy reads;
- Azure Policy assignment, definition, initiative, exemption, and policy-state reads;
- `Microsoft.Security/assessments/read` and `Microsoft.Security/pricings/read`;
- approved Monitor, Cost Management, `Microsoft.SecurityInsights/*/read`, and `Microsoft.ApiManagement/service/apis/read` operations;
- `Microsoft.OperationalInsights/workspaces/read`, `workspaces/tables/read`, `workspaces/dataExports/read`, and `Microsoft.Insights/metrics/read` for retention/export metadata.

Aggregate workspace queries need `Microsoft.OperationalInsights/workspaces/query/read` plus permitted table data access on every approved workspace, including centralized, shared, or cross-subscription destinations. Table access can come from the legacy `Microsoft.OperationalInsights/workspaces/query/<table>/read` action or granular `Microsoft.OperationalInsights/workspaces/tables/data/read` data action, as applicable. `Log Analytics Data Reader` is the minimum built-in query/data starting point; broader `Log Analytics Reader` includes `*/read` and monitoring settings. Separate `workspaces/read`, `workspaces/tables/read`, `workspaces/dataExports/read`, and `Microsoft.Insights/metrics/read` metadata operations are still needed for the scanner's corresponding checks. A configured workspace reference without query access is reported but not credited as working. AIxSec does not issue billed Basic/Auxiliary `/search` queries.

Microsoft Graph checks are optional and separate from Azure RBAC:

| Check | Typical delegated permission |
|---|---|
| Conditional Access policies | `Policy.Read.All` |
| Sign-ins and authentication registration | `AuditLog.Read.All` |
| Applied Conditional Access details | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Optional object/group resolution | `Directory.Read.All` |

Graph also requires supported Microsoft Entra roles, licensing, and tenant consent where applicable. The scanner identity does not need to be Global Administrator. Use `--skip-graph` when Graph collection is intentionally excluded.

Denied, missing, unlicensed, unsupported, or partial evidence remains explicit as `UNKNOWN`/`PARTIAL`; no single role is presented as proof of full coverage. See the [complete permission matrix](../docs/permissions.md).

### Windows PowerShell setup

WinGet is provided by Windows App Installer. Install only missing tools:

```powershell
winget install --id Python.Python.3.13 --exact
winget install --id Git.Git --exact
winget install --id Microsoft.AzureCLI --exact
```

Reopen PowerShell and verify:

```powershell
python --version
git --version
az version
```

Run `az login` only when you are ready for a live scan.

## Start with the offline demo

Offline mode does not contact Azure and does not need Azure CLI or a signed-in account.

### Azure Cloud Shell Bash

```bash
cd "$HOME"
git clone https://github.com/taomar/AIxSec-script.git
cd AIxSec-script
./run.sh --demo --output "$HOME/aixsec-demo"
```

Open or download `$HOME/aixsec-demo/index.html`.

### Azure Cloud Shell PowerShell

Cloud Shell PowerShell runs on Linux. Use `$HOME`, not a Windows drive or the Azure provider drive.

```powershell
Set-Location $HOME
git clone https://github.com/taomar/AIxSec-script.git
Set-Location "$HOME/AIxSec-script"
./run.ps1 --demo --output "$HOME/aixsec-demo"
```

### Windows desktop PowerShell 5.1 or newer

```powershell
git clone https://github.com/taomar/AIxSec-script.git
Set-Location .\AIxSec-script
.\run.ps1 --demo --output ".\demo-output"
```

Interactive Windows PowerShell opens the completed local HTML in the default browser. Use `--no-open` to opt out. Cloud Shell, CI, `-NonInteractive`, redirected runs, help, and failed scans do not auto-open. An opener failure is only a warning after a successful report.

### Already inside the `aixsec/` folder

```bash
python3 __main__.py --demo --output ../demo-output
```

The committed [synthetic report](../samples/synthetic-report/index.html) is fully fabricated.

## Live scan — contacts Azure

Live mode requires Python 3.9+, Azure CLI installed and signed in to the intended tenant, and baseline read access on every starting or automatically linked subscription. Workspace queries and optional Sentinel, Defender, Cost, management-group, and Graph evidence need their separate approved access from the prerequisite table; they are not implied by the baseline.

Confirm the intended account and tenant before starting:

```bash
az account show
```

Then launch from the repository root:

```bash
./run.sh
```

Windows PowerShell:

```powershell
.\run.ps1
```

AIxSec never starts login, changes the active subscription, switches tenants, installs software, grants permissions, or changes Azure configuration.

## Choose live scan scope

### Default: all accessible enabled subscriptions

With no `--subscription` flag, AIxSec compares Azure CLI visibility with Azure Resource Manager visibility and assesses every accessible subscription whose state is `Enabled`.

```bash
./run.sh
```

### Start from the current active subscription

Cloud Shell Bash:

```bash
./run.sh --subscription "$(az account show --query id -o tsv)"
```

PowerShell:

```powershell
.\run.ps1 --subscription (az account show --query id -o tsv)
```

This selects the current subscription as the **starting scope**. AIxSec can still add and fully assess accessible, enabled, same-active-tenant subscriptions reached through enabled diagnostic-log workspace routes.

### Several selected subscriptions

Repeat `--subscription` or use comma-separated IDs/names:

```bash
./run.sh \
  --subscription SUBSCRIPTION_ID_1 \
  --subscription "Subscription display name"
```

Duplicate display names remain distinct by subscription ID. An explicitly empty selector is rejected before any Azure call.

Explicit selection is fail-closed:

- tenant-wide management-group enumeration is skipped;
- inherited role and policy evidence remains visible through selected-scope results;
- each enabled diagnostic-log route is checked for an exact Log Analytics workspace ARM ID;
- an accessible, enabled, same-active-tenant destination subscription is automatically added and scanned through the normal pipeline;
- expansion continues to a fixed point with normalized deduplication and cycle handling;
- unreadable, disabled, foreign-tenant, malformed, or unverified destinations remain recorded as `UNKNOWN` and are not added;
- unrelated subscriptions are not scanned;
- inaccessible selections do not discard accessible selections;
- AIxSec never falls back from an explicit selection to all subscriptions.

Use `--tenant-id TENANT_ID` only to assert the already-active tenant. AIxSec stops rather than switching tenants.

## Useful commands

```bash
# Help
./run.sh --help

# Local approved fixture; no Azure access
./run.sh --fixture ./path/to/snapshot.json --output ./fixture-report

# Selected scope with a longer telemetry lookback
./run.sh --subscription SUBSCRIPTION_ID --lookback-days 45

# Serial live collection instead of the default 8 workers
./run.sh --subscription SUBSCRIPTION_ID --workers 1

# Skip Microsoft Graph intentionally
./run.sh --subscription SUBSCRIPTION_ID --skip-graph

# HTML/JSON/CSV only
./run.sh --no-zip
```

PowerShell accepts the same options through `.\run.ps1`.

Key options:

```text
--subscription ID_OR_NAME   Repeat or use comma-separated values
--tenant-id TENANT_ID       Assert the active tenant; never switches it
--lookback-days DAYS        Activity/sign-in/log lookback
--request-timeout SECONDS   Per-request timeout
--max-retries COUNT         Retry 429/5xx/network failures; honors Retry-After
--workers COUNT             Concurrent independent live reads; 8 by default, 1 is serial
--skip-graph                Leave Graph controls UNKNOWN
--output PATH               Output directory
--fixture PATH              Run an approved local fixture
--demo                      Run the committed synthetic fixture
--no-zip                    Skip ZIP creation
--no-open                   Do not auto-open successful Windows PowerShell HTML
--quiet                     Suppress progress bars and stderr checkpoints
```

Run `python3 -m aixsec --help` for the authoritative current help.

Interactive terminals show terminal-width-aware progress bars for known batches. Redirected and CI runs print bounded completed/total checkpoints. Counts include denied, failed, and partial attempts separately from successes. Open-ended subscription/link discovery reports activity and counts instead of inventing an overall percentage.

## Output and opening the report

If `--output` is omitted, AIxSec creates:

```text
./aixsec-output-<UTC timestamp>/
```

The path is relative to the directory where you launched the command.

| Output | Purpose |
|---|---|
| `index.html` | Standalone offline investigation workspace |
| `report.json` | Complete machine-readable evaluated report |
| `findings.csv`, `inventory.csv`, and other CSV files | Decision-focused local exports |
| `aixsec-report-bundle.zip` | Portable bundle of the report outputs |

The report includes a resource summary, grouped/filterable Resources view, Findings, Policies/guardrails, Blocked/unreadable paths, logging, access, budgets, and coverage evidence. Logging shows all direct enabled-log destinations, requested versus linked subscription decisions, source-specific aggregate evidence, Analytics versus Basic/Auxiliary query coverage, effective query/total retention, downstream data export rules, and rule-specific export metrics where readable. Filters, review selection, and exports operate across all matched results, not only the visible page.

AIxSec does not serve or upload the HTML. Open `index.html` directly in a modern browser.

## Evidence, permissions, and partial results

AIxSec does not require Owner and never grants access. Limited visibility is expected:

- successful sources and earlier pages are retained;
- later denied, throttled, unsupported, or unreadable sources remain explicit;
- missing or partial evidence becomes `UNKNOWN`/`PARTIAL`, never an empty tenant or passing control;
- Graph, Log Analytics, PIM, Policy, Defender, Cost Management, Sentinel, and APIM API reads can require permissions beyond ordinary resource visibility.

`PASS`, `FAIL`, `REVIEW`, `UNKNOWN`, and `NOT_APPLICABLE` are narrow evidence states. `OBSERVED` means AIxSec read the cited source; `INFERRED` means it interpreted retained metadata.

See:

- [Least-privilege permission matrix](../docs/permissions.md)
- [Control and evidence semantics](../docs/controls.md)
- [Architecture and read-only safety](../docs/architecture.md)

## Scope and privacy

- AI Services/OpenAI/Foundry, AI Search, Machine Learning, and evidence-bounded API Management are in scope.
- API Management is not called a confirmed AI gateway without a sanitized unique relationship to an inventoried AI endpoint.
- GPU-capable VM/VMSS metadata is a discovery boundary only; AIxSec does not collect general VM or OS inventory.
- AKS, app-hosted, external, and shadow AI require additional discovery.
- No model inference, secret/key retrieval, backend credential collection, APIM policy-body collection, endpoint probing, or data-plane content collection occurs.

Live output contains sensitive identifiers and security metadata. Git ignores the default `aixsec-output*/` and `reports/` directories, but a custom `--output` path is not automatically ignored. Do not commit or share live reports without approval.

## Troubleshooting

### Azure CLI not found

Help, demo, and fixture modes do not need Azure CLI. For a live Windows scan:

```powershell
winget install --id Microsoft.AzureCLI --exact
```

Reopen the terminal, then run `az version`, `az login`, and `az account show`.

### Login expired or tenant mismatch

AIxSec does not choose another identity or tenant. Refresh the intended Azure CLI session, confirm `az account show`, and rerun. `--tenant-id` must match the active tenant.

### Some controls are UNKNOWN

Open Governance & evidence or `coverage.csv`. The report names the source, scope, reason, and least-privilege read where known. Unknown visibility is not safe evidence.

### External Log Analytics workspace

For an explicit scan, AIxSec automatically adds an accessible, enabled, same-active-tenant subscription reached by an enabled diagnostic-log workspace route, then scans it normally. If the subscription cannot be verified or read, the route remains `UNKNOWN` and is not broadened. A workspace reference is never proof of enabled logs, source-specific ingestion, freshness, export delivery, or Sentinel health.

### Does AIxSec use an AI model?

No. Collection, evaluation, correlation, and report generation are deterministic local Python. Tenant evidence is not sent to a model or external reporting service.

## More documentation

- [Project landing page](../README.md)
- [Official Microsoft references](../docs/references.md)
- [Security policy](../SECURITY.md)
