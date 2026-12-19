# AIxSec runbook

Use the section that matches where you are now:

- [Already inside the aixsec folder](#already-inside-the-aixsec-folder)
- [Azure Cloud Shell Bash](#azure-cloud-shell-bash)
- [Azure Cloud Shell PowerShell](#azure-cloud-shell-powershell)
- [Windows PowerShell](#windows-powershell)
- [Offline demo](#offline-demo)
- [Advanced options](#advanced-options)

**If any command fails, stop and fix that step before continuing.**

Live setup requires Python 3.9+, Git, and Azure CLI. No `pip install` is required. Cloud Shell already provides these tools.

This is the `taomar-aixsec-report-mockup` branch. Each run's `index.html` opens the desktop security review workspace, and `classic.html` keeps the classic report.

## Already inside the aixsec folder

If the current directory contains `__main__.py`, you are inside the package folder.

1. Display the active account and **pause to confirm the intended tenant and subscription**:

   Bash:

   ```bash
   az account show -o table
   ```

   PowerShell:

   ```powershell
   az account show -o table
   ```

   This context check does not limit the normal scan to the displayed default subscription.

2. Run:

   Bash or Cloud Shell Bash:

   ```bash
   python3 __main__.py
   ```

   Cloud Shell PowerShell:

   ```powershell
   python3 ./__main__.py
   ```

   Windows PowerShell:

   ```powershell
   python .\__main__.py
   ```

3. Open or download the absolute path printed after `html:`. The output directory is created under the current `aixsec/` folder unless you provide `--output`.

## Azure Cloud Shell Bash

**Easiest path; no local installation.**

1. Open [Azure Cloud Shell](https://shell.azure.com), choose **Bash**, and confirm the account:

   ```bash
   az account show -o table
   ```

   Pause and confirm the tenant before continuing. This check does not limit the normal scan to the displayed default subscription.

2. Clone this branch once:

   ```bash
   cd "$HOME"
   git clone --branch taomar-aixsec-report-mockup https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME/AIxSec-script` already exists, switch that clone to this branch instead:

   ```bash
   cd "$HOME/AIxSec-script"
   git fetch origin
   git switch taomar-aixsec-report-mockup
   git pull --ff-only
   ```

3. Run now and on later scans:

   ```bash
   cd "$HOME/AIxSec-script"
   ./run.sh
   ```

4. After success, copy only the full path after `html:`. Select **Manage files** > **Download**, paste the path, and open the downloaded HTML before Cloud Shell files are lost. Download the `zip:` path instead if you want the full bundle; the workspace's **Classic report** link opens `classic.html` from the same folder.

## Azure Cloud Shell PowerShell

Cloud Shell PowerShell runs on Linux. Use `$HOME`, not a Windows drive or the Azure provider drive.

1. Open [Azure Cloud Shell](https://shell.azure.com), choose **PowerShell**, and confirm the account:

   ```powershell
   az account show -o table
   ```

   Pause and confirm the tenant before continuing. This check does not limit the normal scan to the displayed default subscription.

2. Clone this branch once:

   ```powershell
   Set-Location $HOME
   git clone --branch taomar-aixsec-report-mockup https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME/AIxSec-script` already exists, switch that clone to this branch instead:

   ```powershell
   Set-Location "$HOME/AIxSec-script"
   git fetch origin
   git switch taomar-aixsec-report-mockup
   git pull --ff-only
   ```

3. Run now and on later scans:

   ```powershell
   Set-Location "$HOME/AIxSec-script"
   ./run.ps1
   ```

4. After success, copy only the full path after `html:`. Select **Manage files** > **Download**, paste the path, and open the downloaded HTML locally. The printed ZIP is optional; extract it when you also want the **Classic report** link to open `classic.html`.

## Windows PowerShell

1. Check the tools:

   ```powershell
   python --version
   git --version
   az version
   ```

2. Install only missing tools:

   ```powershell
   winget install --id Python.Python.3.13 --exact
   winget install --id Git.Git --exact
   winget install --id Microsoft.AzureCLI --exact
   ```

   Close PowerShell completely and reopen it after an installation.

3. Sign in and finish browser authentication or tenant selection before continuing:

   ```powershell
   az login
   ```

4. Display the account and **pause to confirm the intended tenant and default subscription**:

   ```powershell
   az account show -o table
   ```

   This check does not limit the normal scan to that default subscription.

5. Clone this branch once:

   ```powershell
   Set-Location $HOME
   git clone --branch taomar-aixsec-report-mockup https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME\AIxSec-script` already exists, switch that clone to this branch instead:

   ```powershell
   Set-Location "$HOME\AIxSec-script"
   git fetch origin
   git switch taomar-aixsec-report-mockup
   git pull --ff-only
   ```

6. Run now and on later scans:

   ```powershell
   Set-Location "$HOME\AIxSec-script"
   .\run.ps1
   ```

   Interactive Windows PowerShell normally opens the successful report automatically. If it does not, copy the full path after `html:`, paste it into the File Explorer address bar, and press Enter.

### If PowerShell blocks the script

Do not change execution policy. From `$HOME\AIxSec-script`, run:

```powershell
python -m aixsec
```

Or, when Python is invoked as `py`:

```powershell
py -3 -m aixsec
```

The Python path prints the same absolute report paths but does not auto-open the HTML.

## Offline demo

The demo is fabricated and does not contact Azure.

Repository root:

```bash
./run.sh --demo
```

Windows PowerShell:

```powershell
.\run.ps1 --demo
```

Inside this `aixsec/` folder:

```bash
python3 __main__.py --demo
```

Open the path printed after `html:`, or use the [direct synthetic ZIP download](https://github.com/taomar/AIxSec-script/raw/refs/heads/taomar-aixsec-report-mockup/samples/synthetic-report/aixsec-report-bundle.zip).

## Live scope and access

With no `--subscription`, AIxSec scans all accessible subscriptions whose state is `Enabled` in the active Azure CLI tenant. Accessible, enabled, same-tenant subscriptions linked through enabled diagnostic-log workspace routes can also be assessed. AIxSec never changes the active subscription or tenant.

| Evidence scope | Usual starting access |
|---|---|
| Starting and automatically linked subscriptions | Azure `Reader`, or equivalent narrower reads |
| Optional tenant Microsoft Entra diagnostic configuration | Tenant-scoped `microsoft.aadiam/diagnosticsettings/read`; the published category contract is evaluated separately from Microsoft Graph |
| Log Analytics query/data | `Log Analytics Data Reader`, plus approved workspace/table/export/metric metadata reads; broader `Log Analytics Reader` is optional |
| Optional Sentinel configuration | `Microsoft Sentinel Reader`, or equivalent `Microsoft.SecurityInsights/*/read` |
| Optional Defender evidence | `Security Reader`, or equivalent `Microsoft.Security/*/read` |
| Optional Responsible AI/content-filter policy metadata | `Microsoft.CognitiveServices/accounts/raiPolicies/read` at the named AI account; an absent, partial, or denied read remains `UNKNOWN` and never means filters are disabled |
| Optional budgets and cost alerts | `Cost Management Reader`, or equivalent approved reads |
| Optional management-group evidence | Reader-equivalent access at the intended management-group scope |
| Default APIM route metadata | `Microsoft.ApiManagement/service/apis/read`, product/workspace list reads, and Azure Resource Graph access for a server-side projection of backend route fields |
| Optional APIM static policy routing | `Microsoft.ApiManagement/service/policies/read`, `service/apis/policies/read`, and `service/apis/operations/read` plus `service/apis/operations/policies/read` on the named service |

Microsoft Graph checks are optional and separate from Azure RBAC:

| Graph evidence | Typical delegated permission |
|---|---|
| Conditional Access | `Policy.Read.All` |
| Sign-ins and authentication registration | `AuditLog.Read.All` |
| Applied Conditional Access details | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Targeted user display names | `User.ReadBasic.All` for other users; `User.Read` covers only the signed-in user's own profile |
| Targeted service-principal / managed-identity display names | `Application.Read.All` |
| Enterprise app and same-tenant app registration owners | `Application.Read.All`; user names can require `User.ReadBasic.All` |
| Group owners | `GroupMember.Read.All`; user names can require `User.ReadBasic.All` |
| Targeted group / foreign-group display names | `Group.ReadBasic.All` or another endpoint-supported group read permission |
| Targeted device display names | `Device.Read.All` |
| Privileged group typed transitive members | `GroupMember.ReadBasic.All` or `GroupMember.Read.All`; user display fields additionally need `User.ReadBasic.All` |
| Conditional Access policy groups for a targeted privileged user | `User.Read.All` or `GroupMember.Read.All`; hidden memberships can additionally require `Member.Read.Hidden` |

Graph also depends on supported Entra roles, commonly `Reports Reader` and/or `Security Reader`, plus licensing and tenant consent. Use `--skip-graph` when Graph evidence is intentionally excluded.

The riskyUsers API separately requires Microsoft Entra ID P2 and a supported
role such as Global Reader, Security Operator, Security Reader, or Security
Administrator in addition to `IdentityRiskyUser.Read.All`. A supported role
does not add a missing delegated token scope.

`Owner`, `Contributor`, and Microsoft Entra `Global Administrator` are not prerequisites. AIxSec does not elevate or grant access. Missing evidence remains `UNKNOWN` or `PARTIAL`.

Principal naming is a targeted convenience read, not a prerequisite for RBAC
assessment. AIxSec deduplicates object IDs already present in readable
assignment/PIM evidence or returned owner lists and uses typed endpoints in
the active tenant with minimum selected fields. It does not enumerate the
directory, cross tenants, or treat an application/client ID as a
service-principal object ID. `Directory.Read.All` is a broader fallback rather
than the default when the type-specific scopes above are available. If Graph
returns only an ID or the lookup is skipped/denied, Access keeps the actual ARM
principal type and full object ID without changing the assignment finding.

When permitted, AIxSec lists owners separately for the tenant's enterprise
app, a verified local app registration, and targeted groups. It never follows
a registration into a different tenant. Graph can return only IDs and types,
omit some owners, or return an incomplete list. **No owners returned** does not
mean unowned. If Graph was intentionally skipped, an authorized operator can
rerun without `--skip-graph`. Azure resource links establish managed identity
attachments, not a human owner. Successful management operations are shown
only when attributable to that exact role assignment. Neither use nor silence
establishes whether the workload needs Azure Owner.

AIxSec uses the current Azure CLI cloud and tenant for Graph on Cloud Shell
Bash, Cloud Shell PowerShell, and Windows PowerShell. When privileged user
targets exist, it reads the paged tenant
`/reports/authenticationMethods/userRegistrationDetails` collection once and
retains only targeted IDs and minimum MFA registration evidence. It does not
use an undocumented per-user `$filter=id`, start another sign-in, request
consent, or expand scan scope. A tenant-wide administrator is a common operator
context, not a requirement or proof that this report succeeded. Failed,
partial, malformed, invalid, or unreturned registration evidence is explicitly
`UNKNOWN`; Conditional Access enforcement and sign-in findings remain separate.

See the [full permission matrix](../docs/permissions.md).

## Output

AIxSec creates a new timestamped `aixsec-output-...` directory for each run and prints absolute paths after successful generation:

```text
AIxSec report generated:
  html: .../aixsec-output-.../index.html
  classic_html: .../aixsec-output-.../classic.html
  json: .../aixsec-output-.../report.json
  ...
  zip:  .../aixsec-output-.../aixsec-report-bundle.zip
```

| File | Purpose |
|---|---|
| `index.html` | Standalone offline security review workspace for desktop and laptop screens |
| `classic.html` | Standalone offline classic investigation report |
| `aixsec-report-bundle.zip` | Portable report bundle |
| `report.json` | Complete machine-readable evaluated report |
| CSV files | Local analysis exports |

Always use the paths printed by the current successful run. AIxSec does not upload or serve the files.

The CSV contract preserves scoped cost-assessment identity, underlying budget
or scheduled-action IDs, richer active/eligible PIM evidence, and
landing-zone area/mapping/exclusion/finding-ID roll-ups. These are evidence
exports, not compliance certification. Budget notification existence,
enabled state and recipient path remain separate fields. A public-Azure daily
InsightAlert establishes notification-rule configuration only; Cost Management
alerts are not treated as an anomaly-event feed, and delivery is not inferred.

`index.html` is the security review workspace. Its persistent navigation
lists the scanner's customer action bands with exact counts from
`report.json`, plus direct routes to **Overview**, **Priorities**,
**Findings**, **Evidence**, **Log paths**, **Scope and coverage**, and the
**Classic report**. Overview maps affected resources, subscriptions,
identities, and tenant subjects against checks. In Overview and Priorities,
toggle any **Priority N** with Enter, Space or a click. Open multiple groups
to compare grants. **Finding N** opens that record; **Open N findings** lists
the group's records. Filtering does not renumber them. The report separates
**Existing**, **Missing** and **Next action** for each named subject and check.
Counts and map cells open exactly the matching findings; search covers
subjects, scopes, and checks; browser Back/Forward returns to the previous
scope; and **Reset** returns to the default view. **Log paths** shows one row
per logging route, each with its own setting, exported logs, destination,
delivery decision for the lookback, and matching findings, and keeps a required
log type that no setting sends, "No matching records", "Not checked", and
"Settings not read" distinct. Per route it leads with any required log type the
source does not send (linked to its Security logging finding and fix), then
whether required logs reached the workspace, which enabled log types had logs
found, and which had no matching records, a measured 0, or no check, with the
scanner's reason, exact Azure category name, and any required, recommended,
operational, or optional role from the matching Security logging evidence.
The delivery stop accounts for every enabled log type (for example, "5 enabled
log types: 3 with records, 2 with no records (may be unused)"), each log type is
listed on its own line, and an **Impact** line states whether required logging
is confirmed. No records for an enabled log type after a completed check is not
a configuration gap: the feature might not have been used. The next step names
each such log type: no setting change is needed, and that log type is checked
for the source, destination, and period only if the activity was expected.
Matching log record counts per log type are in **Evidence**; they support the
delivery check and are not API requests or usage totals. Tenant **Identity
logging** findings follow the routes with exact links. Findings, Priorities, Log paths,
and each Scope and coverage list have a filter bar: filters narrow the current
section, search, or selection, count each option against the other active
filters, show matched of total, and stay in the address for Back, Forward,
links, and Evidence previous/next; **Clear filters** restores the list. Keep
`classic.html` in the same folder; the ZIP does.

For a confirmed required gap, edit the intended existing setting or add one
if none exists. Select the named log types, confirm the destination, save
and reopen the setting. Check receipt separately for that source, destination
and window. Search uses **Logs > Operation logs** (`OperationLogs`) and, for
Log Analytics, `AzureDiagnostics`. A completed readable query with no matches
is **Information only** (`INFO`): the feature may have been unused. Recheck
only if activity was expected. A measured zero, ambiguous attribution and a
blocked query are distinct outcomes, not proof of a missing setting.

The classic report (`classic.html`) preserves scoped budget/anomaly assessment IDs through
Details, Review and export, including repeated absence labels in different
subscriptions. Review counters use one selection set. Browser exports say
**Download requested** rather than claiming persistence, clipboard failure
offers manual copy, and print output is labeled as the current rendered
view/page only. Finding and monitoring surfaces lead with the affected
resource/scope, checked source, concrete result, evidence limit, owner, first
useful action, inspection destination, and closure evidence. Logging context
shows only fields actually retained—such as configured category, destination
workspace, table/window, query state, and matching count—and keeps configured
routes, observed delivery, successful zero rows, partial/failed reads, skipped
queries, and detection coverage distinct. JSON and `findings.csv` carry the
same presentation contract; raw technical fields stay secondary. Monitoring's
destination inventory merges only exact source/setting/destination
configuration and route-check records, labels configuration separately from
measured arrival, and never treats a checked destination as verified delivery.

Classic Findings uses one paged resource-first table with explicit **Subject
and check**, **Existing**, **Missing**, and **Next action** columns. Resource counts reuse the
authoritative Resources relation; grants, identities, policies, budgets,
subscriptions, and tenant findings remain typed non-inventory subjects rather
than being counted as assets. The compact fact and next action reuse the same
evaluated decision as the full guidance, including incomplete-read and
configured-but-not-enforced states. Full IDs, evidence, long action lists,
owner, portal path, and verification remain available in Details.

For each accessible Log Analytics route, AIxSec reads
`logAnalyticsDestinationType`, resolves enabled category groups to concrete
log categories, selects the documented resource-specific or
`AzureDiagnostics` candidate for that mode, and performs source/category
restricted aggregate checks. The modes are alternatives, not duplicate
requirements. A denied or wrong-tenant query reports the exact blocked read;
an explicit zero remains a measured count; an older report without the
mode/per-category fields asks for a corrected rerun rather than a customer
guess.

## Advanced options

From the repository root, you can invoke the package directly:

```bash
python3 -m aixsec
```

Windows PowerShell:

```powershell
python -m aixsec
```

```text
--subscription ID_OR_NAME   Starting subscription; repeat or comma-separate values
--tenant-id TENANT_ID       Assert the already-active tenant; never switch it
--lookback-days DAYS        Activity, sign-in, aggregate log, and metric lookback
--request-timeout SECONDS   Per-request timeout
--max-retries COUNT         Retry 429/5xx/network errors and honor Retry-After
--workers COUNT             Concurrent independent reads; default 16, serial 1
--skip-graph                Skip optional Graph checks; leave them UNKNOWN
--include-apim-policy-routing
                            Receive APIM service/API/operation policy XML for
                            in-memory static set-backend-service extraction
--output PATH               Output directory
--fixture PATH              Evaluate an approved local fixture without Azure
--demo                      Generate the fabricated demo without Azure
--no-zip                    Write HTML/JSON/CSV without a ZIP
--no-open                   Do not auto-open successful Windows HTML
--quiet                     Suppress progress output
```

Live progress is written only to stderr. It reports the current phase,
completed/total reads when the total is known, successful versus partial or
failed reads, elapsed time, and the worker budget. Long reads and retry waits
emit periodic liveness checkpoints across discovery, management-group,
Resource Graph, workspace/Sentinel, Graph, evaluation, and writing phases;
AIxSec does not invent an ETA or percentage when the remaining work is unknown.
`--workers 1` preserves serial behavior, and `--quiet` suppresses progress
without changing stdout report paths.

Start from the current active subscription:

```bash
./run.sh --subscription "$(az account show --query id -o tsv)"
```

PowerShell:

```powershell
.\run.ps1 --subscription (az account show --query id -o tsv)
```

When policy XML access is explicitly approved:

```bash
./run.sh --include-apim-policy-routing
```

```powershell
.\run.ps1 --include-apim-policy-routing
```

This is a starting scope. Linked log-destination subscriptions can still be included.

Explicit scope is fail-closed: it never falls back to all subscriptions, and an empty selector is rejected before live collection.

## Evidence and privacy

- Successful pages remain usable when a later page is denied or throttled.
- Missing permissions, licenses, tables, providers, or partial results remain visible.
- Shared-workspace data is credited only to exact source/category evidence.
- Foundry account and project diagnostics are checked independently; tenant Entra routing and safe Application Insights aggregates are separate evidence.
- Basic/Auxiliary billed `/search` queries are not issued.
- Default APIM routing checks read API defaults plus a best-effort Resource Graph projection limited to backend type, URL, exact resource ID, and pool member IDs. Microsoft documents the APIM service resource, but not the backend child type, in the Resource Graph supported-type list; an empty projection is not proof that no backend exists. AIxSec does not call the APIM backend list REST operation because the documented response can contain credential and proxy-secret fields.
- APIM policy bodies are not requested by default. With `--include-apim-policy-routing`, AIxSec reads each service/API/operation policy collection so a successful empty collection is distinct from a failed or malformed provider response. Inline XML is parsed in memory with DTD/entity declarations rejected and then discarded. Linked content is never followed; expressions, raw bodies, backend names, URLs, paths, credentials, named-value contents, and provider messages are not retained.
- Product/workspace policy chains, fragment contents, dynamic policy expressions, effective routing, and runtime traffic remain manual boundaries even after the opt-in.
- No prompts, responses, documents, secret values, model inference, endpoint probing, or telemetry payloads are collected.

Live reports are sensitive. Git ignores default `aixsec-output*/` and `reports/` directories, but a custom `--output` path is not automatically ignored.

`PASS`, `FAIL`, `REVIEW`, `INFO`, `UNKNOWN`, and `NOT_APPLICABLE` are evidence states, not a compliance score. Technical claims are labeled `OBSERVED` or `INFERRED`.

Every finding includes a task/no-change disposition, responsible role, ordered
next steps, where to work, closure evidence, and what to do if the outcome is
unmet. Manual AI items are standard owner checklists—not detected incidents or
proof that an application exists.

## Troubleshooting

### Azure CLI is missing

Offline demo/fixture mode still works. For Windows live mode, install Azure CLI with WinGet, reopen PowerShell, then run `az version`, `az login`, and `az account show`.

### Login expired or wrong tenant

Refresh the intended login and run `az account show`. `--tenant-id` only asserts the already-active tenant; AIxSec stops rather than switching tenants.

### Some controls are UNKNOWN

Open **Governance & evidence** in the HTML report or inspect `coverage.csv`. The exact source, scope, error, and least-privilege read are recorded where known.

### Authentication registration shows UnknownError

Keep the current intended Azure CLI tenant and rerun. AIxSec uses one tenant
registration report, retains successful targeted rows if a later page fails,
and records one tenant-scoped coverage gap. `UnknownError` does not prove that
the operator lacks privilege; check report availability, licensing, access
policy, and whether the user is disabled. Do not grant roles or start another
interactive consent flow solely to clear the finding.

Optional independent verification is separate from AIxSec. If an approved
administrative workstation already has `Microsoft.Graph.Reports`, an authorized
operator can connect explicitly to the intended tenant with delegated
`AuditLog.Read.All` and run:

```powershell
Connect-MgGraph -TenantId (az account show --query tenantId -o tsv) `
  -Scopes AuditLog.Read.All -NoWelcome
Get-MgReportAuthenticationMethodUserRegistrationDetail -All
Disconnect-MgGraph
```

Cloud Shell does not include `Microsoft.Graph.Reports` in its default module
set. AIxSec does not install it, depend on it, or invoke `Connect-MgGraph`.

### PowerShell script is blocked

Do not change policy. Use `python -m aixsec` from the repository root.

## Reference

- [Project quick start](../README.md)
- [Permissions](../docs/permissions.md)
- [Control semantics](../docs/controls.md)
- [Architecture and safety](../docs/architecture.md)
- [Synthetic sample HTML](../samples/synthetic-report/index.html)
- [Synthetic sample classic report](../samples/synthetic-report/classic.html)
- [Implementation references](../docs/references.md)
- [Security policy](../SECURITY.md)
