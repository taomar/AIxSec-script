# AIxSec runnable package

This folder contains the code executed by all supported launch methods:

```bash
python3 -m aixsec
./run.sh
```

```powershell
.\run.ps1
```

AIxSec uses only the Python standard library. No `pip install` is required.

## Prerequisites

| Workflow | Required |
|---|---|
| `--help`, `--demo`, or `--fixture` | Python 3.9 or newer |
| Live read-only Azure scan | Python 3.9+ and Azure CLI signed in to the intended tenant |
| Clone with Git | Git |

Azure Cloud Shell Bash and PowerShell normally already include Python, Git, and Azure CLI.

On Windows, WinGet is supplied by App Installer. Install only missing prerequisites:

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
az login
az account show
```

`az login` is required only for live reads. AIxSec does not require Azure CLI extensions, Azure PowerShell modules, pip packages, automatic installation, administrator rights, profile changes, or an execution-policy change.

## Start from a fresh checkout

Your working directory must be the repository root, the folder that contains both `aixsec/` and `pyproject.toml`.

Azure Cloud Shell Bash:

```bash
cd "$HOME"
git clone https://github.com/taomar/AIxSec-script.git
cd AIxSec-script
./run.sh --help
./run.sh
```

Azure Cloud Shell PowerShell (Linux):

```powershell
Set-Location $HOME
git clone https://github.com/taomar/AIxSec-script.git
Set-Location "$HOME/AIxSec-script"
./run.ps1 --help
./run.ps1
```

Windows desktop PowerShell 5.1 or newer:

```powershell
git clone https://github.com/taomar/AIxSec-script.git
Set-Location .\AIxSec-script
.\run.ps1 --help
.\run.ps1
```

On an interactive Windows desktop PowerShell console, `run.ps1` opens the completed local HTML in the default browser. Add `--no-open` to opt out. It never serves or uploads the report; Cloud Shell, CI, `-NonInteractive`, redirected runs, help, and failed scans do not auto-open it. Browser-opener failure is only a warning after a successful report.

If your terminal is currently inside this `aixsec/` package folder:

```bash
python3 __main__.py --help
python3 __main__.py --demo --output ../demo-output
```

`run.sh`, `run.ps1`, `python3 -m aixsec`, `python3 __main__.py`, and the optional installed `aixsec` console command share the same `aixsec.cli:main` entry point. The launchers validate a real Python 3.9+ instead of trusting the first PATH alias, preserve the caller's working directory for relative output, safely forward arguments, and return the scanner exit code.

## Choose the scan scope

### Default: all accessible enabled subscriptions

```bash
./run.sh
```

AIxSec compares Azure CLI visibility with Azure Resource Manager visibility and assesses every accessible subscription whose state is `Enabled`. It never changes the Azure CLI default subscription.

No `--subscription` flag is the intentional all-accessible-enabled default. A supplied flag that expands to only whitespace or commas is rejected before any Azure call; it never broadens into the default scan.

### Only the current active subscription

Azure Cloud Shell Bash:

```bash
./run.sh \
  --subscription "$(az account show --query id -o tsv)"
```

PowerShell:

```powershell
.\run.ps1 `
  --subscription (az account show --query id -o tsv)
```

Explicit subscription selection is fail-closed:

- tenant-wide management-group enumeration is skipped;
- parent role/policy inheritance remains visible through selected-scope `atScope()` results and subscription ancestry metadata;
- external workspaces are recorded but not queried;
- inaccessible selections do not discard accessible selections;
- AIxSec never falls back from an explicit selection to scanning everything.

Repeat `--subscription` or use comma-separated IDs/names to select several:

```bash
./run.sh \
  --subscription SUBSCRIPTION_ID_1 \
  --subscription "Subscription display name"
```

Duplicate display names are kept distinct by subscription ID in reports.

## Safe offline demo

```bash
./run.sh --demo --output "./demo output"
```

```powershell
.\run.ps1 --demo --output ".\demo output"
```

The demo uses only `samples/synthetic-input.json`. Every identity, resource, subscription, event, and finding is fabricated.

## Output

Choose a destination:

```bash
./run.sh --output ./aixsec-output
```

The directory contains:

| File | Purpose |
|---|---|
| `index.html` | Standalone offline investigation workspace with navigation, complete-result filters/sort, paging, details, cross-view review selection, and local CSV/JSON export |
| `report.json` | Complete machine-readable report and original evidence |
| `findings.csv` | Findings |
| `inventory.csv` | AI and linked-resource inventory |
| `subscriptions.csv` | Canonical subscription names, IDs, state, visibility source, and readable ancestry |
| `budgets.csv` | Budget, spend, threshold, recipient, action-group, and fired-alert evidence |
| `access-reviews.csv` | Principal-centric role, scope, inheritance, PIM, condition, and high-impact permission evidence |
| `policy-decisions.csv` | Effective AI/Foundry/Search/ML guardrail scenarios, exact traces, exceptions, current posture, limits, and verification paths |
| `blocked-access.csv` | Structured denial evidence and scanner read/partial-access records with cause-specific safe guidance |
| `coverage.csv` | Per-subscription/control assessed, partial, unreadable, excluded, or unassessed evidence |
| `landing-zone.csv` | CAF Landing Zone design-area evidence alignment |
| `aixsec-report-bundle.zip` | All outputs above |

Open `index.html` directly in a modern browser or download/open the ZIP. Live outputs contain sensitive tenant, identity, network, resource, and security metadata. Git ignores the default `aixsec-output*/` and `reports/` directories, but a custom `--output` path is not automatically ignored; do not commit live reports.

The HTML renders large result sets in bounded pages, but search, filters, sorting, review selection, and exports operate on the complete matched data.

The Overview summarizes distinct normalized ARM resources by actionable family. The Resources view can filter and group by resource family, exact ARM type, subscription/resource-group path, subscription, and direct-finding state. A resource shows only findings whose `resource_id` or `scope` exactly matches that resource ID; tenant/subscription and unlinked findings remain in Findings, and zero direct findings is never presented as a pass.

## Permissions and partial evidence

AIxSec does not require Owner and does not request or grant permissions.

With limited access it continues every independent readable check and keeps earlier successful pages if a later page is denied or throttled. Unreadable or partial evidence is reported as `UNKNOWN`/`PARTIAL`; it is never converted to an empty tenant, zero budget, missing alert, or passing control.

Azure Owner does not automatically grant:

- Microsoft Graph consent;
- Log Analytics query access;
- every Defender, Cost Management, PIM, Policy, or Sentinel read operation.

Use `--skip-graph` when tenant-wide identity/sign-in collection is not requested:

```bash
./run.sh \
  --subscription SUBSCRIPTION_ID \
  --skip-graph
```

See [`../docs/permissions.md`](../docs/permissions.md) for the read matrix.

## Useful options

```text
--subscription ID_OR_NAME   Repeat or use comma-separated values
--tenant-id TENANT_ID       Assert the already-active tenant; never switches it
--lookback-days DAYS        Activity/sign-in/log lookback
--request-timeout SECONDS   Per-request timeout
--max-retries COUNT         Retry 429/5xx/network failures; honors Retry-After
--skip-graph                Leave Graph controls UNKNOWN
--output PATH               Output directory
--no-zip                    Skip ZIP creation
--no-open                   Do not auto-open successful Windows PowerShell HTML
--fixture PATH              Run offline from a JSON fixture
--demo                      Run the committed synthetic fixture
```

## Package layout

```text
aixsec/
  __main__.py            python -m aixsec
  cli.py                 arguments and user-facing execution
  scanner.py             live/fixture orchestration
  collection/
    azure.py             Azure collectors and scope handling
    transport.py         tokens, retries, pagination, ARM/Graph/Logs HTTP
    safety.py            read-only command, URL, host, and KQL guards
  assessment/
    models.py            evidence and report contracts
    evaluate.py          deterministic control evaluation and correlations
    policy.py            exact supported policy scenario decisions
    access.py            denial and unreadable-evidence classification
    guidance.py          shared least-privilege investigation guidance
  reporting/
    bundle.py            JSON/CSV/ZIP writing
    html.py              safe template/data inlining
    template.html        accessible offline application shell
    app.js               navigation, filtering, paging, review list, exports
```

Compatibility modules (`aixsec.collectors`, `aixsec.transport`, `aixsec.safety`, `aixsec.evaluate`, and `aixsec.models`) continue to resolve to these implementations.

## Troubleshooting

### `Azure CLI was not found`

Help and demo mode do not need Azure CLI. For a live scan, use Azure Cloud Shell or install Azure CLI on Windows:

```powershell
winget install --id Microsoft.AzureCLI --exact
```

Reopen the terminal, then:

```powershell
az version
az login
az account show
```

AIxSec resolves both `az` and Windows `az.cmd`.

### Login expired

AIxSec does not start a login or choose another identity. Refresh the intended Azure CLI session yourself, verify `az account show`, then rerun.

### Tenant mismatch

`--tenant-id` must equal the active Azure CLI tenant. AIxSec never switches tenants silently.

### Some subscriptions or controls are UNKNOWN

Review `coverage.csv` or the Coverage view in `index.html`. The report names the unreadable scope, reason, and least-privilege read operation where known. Do not treat unknown visibility as safe.

### Report shows an external Log Analytics workspace

Explicit-scope runs report the configured relationship but do not query another subscription. A workspace reference is not proof of enabled logs, source-specific ingestion, freshness, or Sentinel health.

### Does AIxSec use an AI model?

No. Collection, evaluation, correlation, and report generation are deterministic local Python. No tenant evidence is sent to a model or external service.
