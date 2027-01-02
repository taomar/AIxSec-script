# AIxSec runbook

Use the section that matches where you are now:

- [Already inside the aixsec folder](#already-inside-the-aixsec-folder)
- [Azure Cloud Shell Bash](#azure-cloud-shell-bash)
- [Azure Cloud Shell PowerShell](#azure-cloud-shell-powershell)
- [Windows PowerShell](#windows-powershell)
- [Offline demo](#offline-demo)
- [Advanced options](#advanced-options)

**If any command fails, stop and fix that step before continuing.**

Live scans require Python 3.9+ and Azure CLI. Git is only for cloning and updating. No `pip install` is required. Cloud Shell already provides these tools. Without Git, use the [downloaded scanner ZIP](../README.md#run-from-a-downloaded-scanner-zip) and run the same commands from its extracted `AIxSec-script-main` folder. The synthetic sample ZIP is a finished report, not the scanner.

These commands use the `main` branch. Each run's `index.html` opens the desktop security review workspace, and `classic.html` keeps the classic report.

From the scanner root, check the installed build before comparing reports: `./run.sh --version` in Bash, `./run.ps1 --version` in Cloud Shell PowerShell or `.\run.ps1 --version` in Windows PowerShell. This release prints `aixsec 0.4.6`. A saved report keeps its original collector version.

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

2. Clone the `main` branch once:

   ```bash
   cd "$HOME"
   git clone --branch main https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME/AIxSec-script` already exists, switch that clone to `main` and update it instead:

   ```bash
   cd "$HOME/AIxSec-script"
   git fetch origin
   git switch main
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

2. Clone the `main` branch once:

   ```powershell
   Set-Location $HOME
   git clone --branch main https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME/AIxSec-script` already exists, switch that clone to `main` and update it instead:

   ```powershell
   Set-Location "$HOME/AIxSec-script"
   git fetch origin
   git switch main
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

2. Install only missing tools with [WinGet](https://learn.microsoft.com/windows/package-manager/winget/). Skip Git for a scanner ZIP. If `python` is unavailable, check `py -3 --version` before installing Python.

   ```powershell
   winget install --id Python.Python.3.13 --exact
   winget install --id Git.Git --exact
   winget install --id Microsoft.AzureCLI --exact
   ```

   Close PowerShell completely and reopen it after an installation. Repeat the version checks before signing in.

3. Sign in and finish browser authentication or tenant selection before continuing:

   ```powershell
   az login
   ```

4. Display the account and **pause to confirm the intended tenant and default subscription**:

   ```powershell
   az account show -o table
   ```

   This check does not limit the normal scan to that default subscription.

5. Clone the `main` branch once:

   ```powershell
   Set-Location $HOME
   git clone --branch main https://github.com/taomar/AIxSec-script.git
   ```

   If `$HOME\AIxSec-script` already exists, switch that clone to `main` and update it instead:

   ```powershell
   Set-Location "$HOME\AIxSec-script"
   git fetch origin
   git switch main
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

The demo is fabricated and does not contact Azure. It needs Python 3.9+ but no Azure CLI login or Azure role.

Run it from the repository folder (the clone, or the extracted scanner ZIP folder instead of `AIxSec-script`).

Cloud Shell Bash:

```bash
cd "$HOME/AIxSec-script"
./run.sh --demo
```

Cloud Shell PowerShell:

```powershell
Set-Location "$HOME/AIxSec-script"
./run.ps1 --demo
```

Windows PowerShell:

```powershell
Set-Location "$HOME\AIxSec-script"
.\run.ps1 --demo
```

Inside this `aixsec/` folder, use `python3 __main__.py --demo` (Bash), `python3 ./__main__.py --demo` (Cloud Shell PowerShell), or `python .\__main__.py --demo` (Windows PowerShell).

Open or download the path printed after `html:`. The [synthetic report ZIP](https://github.com/taomar/AIxSec-script/raw/refs/heads/main/samples/synthetic-report/aixsec-report-bundle.zip) is report-only: extract it and open `index.html`, keeping `classic.html` beside it. It contains no scanner.

### Review hosted applications in the demo

In **Landscape**, search for a name and press Enter. These are fictional examples:

| Subject | What to verify |
|---|---|
| `private-gateway` | The API default points to `research-chat`, not directly to AI. Open **Evidence** from its gateway relationship finding to compare inbound caller validation with outbound response safety. |
| `research-chat` | Service Connector names `aoai-public`. Check which identity the application actually uses. |
| `document-parser/preview` | The slot has HTTPS Only disabled. The private endpoint affects the default ingress setting, not transport enforcement. |
| `summarizer` | An attached identity has an AI data role. Neither the role nor external app ingress in an internal environment establishes traffic. |

On a live scan, check **Scope and coverage** for incomplete application reads. A missing Resource Graph row does not rule out another client. The demo includes optional policy evidence; a normal live run does not request XML.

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
| Hosted apps | [Exact Service Connector and managed identity evidence](../docs/controls.md#hosted-ai-application) plus projected app, slot and environment ingress and HTTP settings. No app settings, secret values or full connection responses. |
| Optional APIM static policy routing | `Microsoft.ApiManagement/service/policies/read`, `service/apis/policies/read`, and `service/apis/operations/read` plus `service/apis/operations/policies/read` on the named service |

Microsoft Graph checks are optional and separate from Azure RBAC:

| Graph evidence | Typical delegated permission |
|---|---|
| Conditional Access | `Policy.Read.All` |
| Sign-ins and authentication registration | `AuditLog.Read.All` |
| Applied Conditional Access details | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Active tenant display name (optional) | Azure CLI account metadata, then `User.Read` for the basic Graph organization profile unless skipped, then ARM tenant metadata |
| Targeted user display names | `User.ReadBasic.All` for other users; `User.Read` covers only the signed-in user's own profile |
| Targeted service-principal / managed-identity display names | `Application.Read.All` |
| Enterprise app and same-tenant app registration owners | `Application.Read.All`; user names can require `User.ReadBasic.All` |
| Group owners | `GroupMember.Read.All`; user names can require `User.ReadBasic.All` |
| Targeted group / foreign-group display names | `Group.ReadBasic.All` or another endpoint-supported group read permission |
| Targeted device display names | `Device.Read.All` |
| Privileged group typed transitive members | `GroupMember.ReadBasic.All` or `GroupMember.Read.All`; user display fields additionally need `User.ReadBasic.All` |
| Conditional Access policy groups for a targeted privileged user | `User.Read.All` or `GroupMember.Read.All`; hidden memberships can additionally require `Member.Read.Hidden` |

Graph also depends on supported Entra roles, commonly `Reports Reader` and/or `Security Reader`, plus licensing and tenant consent. Use `--skip-graph` when Graph evidence is intentionally excluded.

For a Graph 401, sign in again with the approved account in the intended tenant,
complete any interactive challenge and repeat the scan with the same options.
Check the individual policy, registration and sign-in reads in the source
manifest. A failed read does not establish a missing policy or missing MFA.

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

The legend above the Action map explains its symbols. Where no verified
name was recorded, the report shows the object type, full ID and a note.
The tenant name never comes from a subscription or the root management
group. A saved report can reuse evidence but cannot fetch a missing name;
collect again while signed in to the intended tenant for fresh evidence.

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

`index.html` is the security review workspace. On desktop, use the button
beside **Security review** or press `[` to collapse or expand the menu.
The browser remembers this choice when local storage is available. Press `/`
or select the search icon on the collapsed menu to open and focus search.
Its left navigation lists
**Overview**, **Landscape**, **Priorities**, **Findings** with the customer action bands
(**Fix now**, **Gain access or evidence**, **Verify or decide**, **Information
only**, **Already configured**, **Not applicable**) and, when present, **Scan
coverage summary** (an `UNKNOWN` roll-up of read and access records, not
another failure), **Log paths**, **Cost**, **Policies**,
**Evidence**, **Review areas**, **Scope and coverage**, and **Classic report**,
with **Missing permissions** pinned last and, below it, the AIxSec version that
collected the data (or **Collector version not recorded**). **Evidence** is unavailable until you
open a finding, then returns to the last finding you viewed. Counts and map
cells open exactly the matching items. Filters stay in the address for Back
and Forward. **Clear filters** removes only that list's filters, and **Reset
to Fix now** reopens Findings at **Fix now** with no search, selection, or
filters. **Evidence** separates **Existing**, **Missing**, and **Next action**
for each named subject and check.

- **Overview** counts subjects with a fix or evidence request out of all
  subjects with findings. **Review only** lists subjects with only **Verify
  or decide** findings. Policy gap kinds can overlap; impact counts policies
  separately from distinct resources.
- **Landscape** groups each identity by its strongest assignment state and
  counts all its assignments, including unknown durations. Principals with
  assignments need not have identity findings. Select an identity for the
  state breakdown and a Direct finding for the full title.
- **Landscape** is built into the same offline `index.html` as **Overview**
  (still the default). Choose a map lens or the keyboard-friendly **List**,
  enter an exact name or ID, and expand a counted group to search its members.
  **Direct** findings belong to the selected subject; **Related** findings
  are context, not extra failures. **Evidence** opens the selected record.
  **Explain** changes chapters only on request. Pause or replay the current
  graphic; reduced motion shows a static result.
- No additional permissions or network requests are required. Keep
  `reporting/landscape/` with the scanner; its style, scripts and Microsoft
  architecture icons are embedded during rendering. See [icon sources and
  terms](../docs/references.md#landscape-architecture-icons).
  Project and deployment list rows must identify a direct child of the
  requested account. Invalid rows leave coverage gaps; valid rows remain.
  Endpoint links include in-scope API Management and carry per-target
  `connection_state`. Missing or conflicting approval remains unconfirmed,
  including in older reports. Neither approval nor a configured backend
  establishes network reachability, isolation or traffic. Logging separates
  enabled categories from checked categories and matching records.
- **Findings** shows connected evidence stages inline, including in filtered
  and mixed lists. Each check counts once, even with multiple destinations.
  Logging distinguishes automatic recording, export configuration, matching
  records and evidence that could not be checked. A quiet window isn't
  evidence of a missing setting. Rule execution, connector health, cost
  notifications, gateway and access checks use their own recorded stages;
  these are not percentages or proof of end-to-end operation. Other checks
  keep the three decision columns. Open **Evidence** for the full procedure.
- **Overview** maps affected subjects against checks, with **Filter findings
  by resource** and **Filter findings by identity**. The **Resource** picker
  (Findings, Priorities, Log paths, Scope and coverage) lists resources by
  name with type, resource group, and subscription; the **Identity** picker
  (all of those except Log paths) lists identities by name and type. Check one
  or more. A full resource or object ID finds exactly that entry, and two
  entries that read the same also show their ID. A resource shows only its
  own findings. Findings on its model
  deployments and access findings scoped to it are separate related links,
  never added to its count. Every inventory resource is listed, including one
  with 0 direct findings.
- **Log paths** has one row per route. Each enabled log type has its own
  outcome: logs found, **No matching records** (configured and checked; the
  feature might be unused, so no setting change is needed), **0 records
  measured**, **Not attributed** (a shared table), or **Not checked** with the
  reason. A required type that no setting sends is under **Missing** with its
  Security logging finding, and **Impact** says whether required logging is
  confirmed. Record counts per type are in **Evidence**.
- **Cost** groups budgets and anomaly notification rules by subscription:
  what exists, what is missing, what could not be verified and why, and the
  next action.
- **Policies**, and the **Policies** tab before **Tenant** in Overview, list
  only the assigned AI policies with a confirmed gap, from one shared
  classification, in bands by control family (network access and private
  connectivity, authentication and identity, encryption and customer-managed
  keys, diagnostic logging and monitoring, threat protection and security
  monitoring, model deployment and capacity governance, other), each by its
  exact name with **Gap**, **Impact** and **Fix**. A gap is **Enforcement** (Disabled, restricts
  nothing, Audit where a preventive control offers Deny, or DoNotEnforce or
  not enrolled where the effect would act), **Coverage** (a subscription, or
  a notScope, waiver or resource-selector area of one, that no assignment
  reaches after overlapping assignments are combined) or **Compliance**
  (NonCompliant records). Unsettled reads, conditions a rule may leave out,
  Audit-only definitions and unassigned alternatives aren't gaps. Impact is
  separate and never assumed zero: **No impacted resources or subscriptions**,
  **Named impacted resources or subscriptions**, or **Impact not fully known**. Both views filter the same way:
  gap kind, **Policy** (name, or a full definition ID for exactly that
  policy), **Policy type** (the bands) and **Impact**, combined, with matching
  counts and one **Clear filters**; filters that match nothing say so, which
  is different from no gap. Each band's header opens and closes it (mouse or
  keyboard), keeping its name and counts; **Expand all** and **Collapse all**
  act on the bands on screen. Filters and closed bands stay in the address
  for Back, Forward and links, and Overview's **Open Policies** carries them.
  A **Not listed** line counts the
  rest; with no gap, both views say why. **Not assigned** needs a completed
  unfiltered assignment list for every assessed subscription; otherwise the
  policy reads **Not verified** and the effect is not known. A subscription
  inventory, account deployment list or compliance read that stopped
  partway, was refused or wasn't recorded is named, never shown as "none in
  scope". `policy-checks.csv` keeps the full evidence for every policy
  checked, listed or not: definition, assignments and configured effects, the
  effective result per subscription and per resource or model deployment
  (Deny, Audit, Disabled, DoNotEnforce and Enroll kept separate), compliance,
  and its family, gap, impact and fix, plus `actual_state` for the Defender
  plan and Sentinel policies.
- **Threat protection and security monitoring** judges the policies that turn
  on Defender for AI Services (pricing `AI`), Defender CSPM (pricing
  `CloudPosture`) and Microsoft Sentinel on each subscription or workspace
  itself. Checks include the six dedicated Security Center built-ins and the
  [batch definition](https://github.com/Azure/azure-policy/blob/f00a11fea9d0ed9db48f9eed7d1fa04ff7a9810e/built-in-policies/policyDefinitions/Security%20Center/MDC_All_Plans_Batch_DINE.json)
  (v1.0.0, `enableAi` and `enableCloudPosture` must be true for the respective
  plan; false leaves it unchanged). A custom rule must evaluate the subscription
  and require the exact Standard plan resolved from its rule, direct assignment
  or initiative member, or evaluate the workspace and require its
  `Microsoft.SecurityInsights/onboardingStates`
  or an `OMSGallery/SecurityInsights` solution for that same workspace
  (`workspaceResourceId` = `[field('id')]`). Deployment parameters must
  bind to that same plan or workspace. Targets are the assessed subscriptions
  holding AI resources and configured workspace destinations for AI logs,
  linked gateways/dependencies and Application Insights, not subscription-only
  or Entra-only destinations. Configuration does not prove delivery.
  Incomplete inventory or diagnostic reads limit what can be confirmed.
  Disabled or DoNotEnforce on DeployIfNotExists can create an enforcement
  gap; AuditIfNotExists alone does not. Resource-group assignments,
  exclusions and waivers don't reach a subscription itself. Compliance has its own read for
  subscriptions and workspaces with separate counts. A prior NonCompliant
  result does not establish what failed or which batch plan was affected.
  Check the timestamp and current state; incomplete evidence cannot establish
  zero impact. DeployIfNotExists is not proof of success. Review costs,
  extension and data-sharing settings and the managed identity's roles before
  remediating approved existing targets. Impacted
  subscriptions are counted apart from resources. Unassigned policies,
  subscriptions without AI resources and another SIEM aren't gaps; the
  operational Defender and Sentinel findings stay separate; a report saved
  before these checks reads **Not verified**.
- Network findings name each resource's service hostname from its own
  management properties. A hostname names the service; it does not show the
  endpoint is reachable. A report saved before hostnames were recorded says
  "Not recorded in this saved report" until a rescan.
- **Missing permissions** lists the reads this scan could not complete, for
  the person running AIxSec. Its count is only **Permissions to request**, so
  0 doesn't mean every read completed. The other groups don't justify a new
  role or token grant (a deny assignment's owner or another tenant's operator
  can still receive a request), and historical Activity Log or sign-in
  denials are not listed. See
  [Missing permissions in the report](../docs/permissions.md#missing-permissions-in-the-report).
- **Directory lookup misses** are typed Graph lookups without a match, not
  proof of deletion. At Azure root (`/`, not a management group), PIM
  schedule refusals and invalid policy scope responses have separate next
  steps. Neither HTTP 400 identifies a grant to request.
- **Scope and coverage** and `coverage.csv` retain an external subscription
  visibility failure and link the log route findings. The destination is
  not assessed; configured export does not prove delivery.

Only `OpenAI` and `AIServices` accounts receive model deployment and
responsible AI policy checks. Other kinds retain applicable diagnostics
and protections. After retries on a Defender pricing list HTTP 5xx, the
scanner reads only `CloudPosture` and `AI` individually at the same
subscription. No extra permission is needed. See
`metadata.defender_pricing_recovery` for the original attempt. Unverified
plans remain unknown. Open Defender assessment evidence to check related
failures by exact resource before creating new work.

The [project README](../README.md#output-files) describes each view in more
detail. Keep `classic.html` in the same folder as `index.html`; the ZIP does.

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
                            static route and scoped AI control extraction
--output PATH               Output directory
--fixture PATH              Evaluate an approved local fixture without Azure
--demo                      Generate the fabricated demo without Azure
--no-zip                    Write HTML/JSON/CSV without a ZIP
--no-open                   Do not auto-open successful Windows HTML
--quiet                     Suppress progress output
--version                   Print the AIxSec version and exit
```

After `NETWORK_ERROR` or `TIMEOUT` exhausts the normal retries on a Resource
Graph inventory listing, the scanner finishes the independent inventory reads,
then retries only the affected listing before deriving child scopes. It splits
a multi-subscription batch in two, keeping a single subscription intact.
This deferred pass follows all pages without a fresh transport retry budget.
`--max-retries 0` disables it. A complete result replaces earlier pages; if both
attempts are partial, distinct IDs from this scan are retained, not counted as
a complete list. `metadata.inventory_recovery` records the interruption and
outcome. A recovered read does not leave an active gap.

If discovery remains incomplete, `metadata.incomplete_inventory` names the
affected reads by subscription. Unknown totals are `null` in `report.json`;
`retained_inventory_count` and `retained_resource_group_count` describe
saved rows and group paths, not the total estate. A completed empty listing
still reports zero. Use **Scope and coverage** or `coverage.csv` to see
which checks could not run. Inventory exports contain only observed records.

Live progress is written only to stderr. It reports the current phase,
completed/total reads when the total is known, successful versus partial or
failed reads, elapsed time, and the worker budget. Long reads and retry waits
emit periodic liveness checkpoints across discovery, management-group,
Resource Graph, workspace/Sentinel, Graph, evaluation, and writing phases;
AIxSec does not invent an ETA or percentage when the remaining work is unknown.
`--workers 1` preserves serial behavior, and `--quiet` suppresses progress
without changing stdout report paths.

In the terminal and redirected logs, slow reads show the endpoint, subscription
name or ID where applicable, pages and records received, last-page age and
the current request attempt or retry wait. An empty page advances the page
counter, not the completed-job counter.

**Classic Windows console:** Clicking inside the window can enter Select mode and pause the program. Press **Esc** to resume.

Activity Log history is filtered at Azure to `Microsoft.Authorization`,
`Microsoft.CognitiveServices`, `Microsoft.MachineLearningServices`, `Microsoft.Search`
and exact in-scope VMs attached to inventoried Azure ML computes. GPU and
scale-set inventory alone do not qualify. Denials and grant use are observations
in this scope, not a complete history or proof of non-use. Resource Graph
returns only visible AI service assessments; an empty result does not establish
health. Pricing reads request only `CloudPosture` and `AI`. Subscription cost
alerts and anomaly schedules are independent of budget visibility. Only valid
action groups referenced by budgets are queried. Azure Monitor consumption
rules describe configuration, not actual use, incidents or notification delivery.

RBAC and PIM cover known AI resource and parent group scopes even if the group
listing fails. Current eligible privileged users and group members are included
in targeted Graph checks without treating eligibility as an active assignment.
Exact in-scope linked vault and workspace references can supply metadata when
inventory is incomplete. Unreadable Sentinel onboarding does not block connector,
rule or Log Analytics checks; a confirmed absence of onboarding is distinct.

Start from the current active subscription:

```bash
./run.sh --subscription "$(az account show --query id -o tsv)"
```

PowerShell:

```powershell
.\run.ps1 --subscription (az account show --query id -o tsv)
```

This is a starting scope. Linked log-destination subscriptions can still be included. Explicit scope is fail-closed: an empty selector is rejected before live collection.

When policy XML access is explicitly approved, use the following commands for static routes and control declarations. Append the same `--subscription` selector to keep a selected starting scope:

```bash
./run.sh --include-apim-policy-routing
```

```powershell
.\run.ps1 --include-apim-policy-routing
```

## Evidence and privacy

- Successful pages remain usable when a later page is denied or throttled.
- Missing permissions, licenses, tables, providers, or partial results remain visible.
- Shared-workspace data is credited only to exact source/category evidence.
- Foundry account and project diagnostics are checked independently; tenant Entra routing and safe Application Insights aggregates are separate evidence.
- Basic/Auxiliary billed `/search` queries are not issued.
- Default APIM routing checks read API defaults plus a best-effort Resource Graph projection limited to backend type, URL, exact resource ID, and pool member IDs. Microsoft documents the APIM service resource, but not the backend child type, in the Resource Graph supported-type list; an empty projection is not proof that no backend exists. AIxSec does not call the APIM backend list REST operation because the documented response can contain credential and proxy-secret fields.
- APIM policy bodies are not requested by default. With `--include-apim-policy-routing`, AIxSec reads each service/API/operation policy collection so a successful empty collection is distinct from a failed or malformed provider response. Inline XML is parsed in memory with DTD/entity declarations rejected and then discarded. Linked content is never followed; expressions, raw bodies, backend names, URLs, paths, credentials, named-value contents, and provider messages are not retained.
- Hosted app backend references do not count as direct AI matches. The opt-in also identifies scoped caller validation, outbound managed identity, token limit, content safety and metric declarations. These are configuration evidence, not enforcement or traffic.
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

`UNKNOWN` means the evidence wasn't available, not that a control is missing. In `index.html`:

- **Findings** > **Gain access or evidence** lists the affected findings, each with what wasn't checked and why.
- **Missing permissions** (last in the navigation) lists this scan's reads that didn't complete and says which ones need access requested; the rest don't.
- **Scope and coverage** > **Coverage gaps** lists every recorded gap with its component, scope, and HTTP status.

**Governance & evidence** is in the classic report: open **Classic report** (`classic.html`), then **Governance & evidence** > **Source manifest** > **Show all source records** for every read and its state. For offline filtering, `coverage.csv` gives each subscription and control's coverage state with gap counts, reasons, and least-privilege reads, and `blocked-access.csv` lists blocked scanner reads separately from historical Activity Log and sign-in events (`origin` column).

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
