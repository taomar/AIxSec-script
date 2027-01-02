# AIxSec

AIxSec is a read-only Azure AI security posture scanner that creates a standalone local HTML report plus JSON, CSV, and ZIP outputs.

Each run's `index.html` opens the desktop security review workspace, and the classic report stays available as `classic.html`. The clone, switch, and download commands below use the `main` branch.

- [Azure Cloud Shell Bash](#azure-cloud-shell-bash)
- [Azure Cloud Shell PowerShell](#azure-cloud-shell-powershell)
- [Windows PowerShell](#windows-powershell)
- [Run from a downloaded scanner ZIP](#run-from-a-downloaded-scanner-zip)
- [Offline demo](#offline-demo)

Run AIxSec from a Git clone or an extracted scanner ZIP: both contain `run.sh` and `run.ps1`. The synthetic sample ZIP linked under [Offline demo](#offline-demo) is a finished report, not the scanner.

## What's new in 0.4.6

**Landscape** now shows [AI-related web apps, Functions, deployment slots and Container Apps](docs/controls.md#hosted-ai-application). An exact Service Connector target is a configured connection. A managed identity role is permission context only. Review the reported endpoint, ingress and HTTP settings separately from the AI service.

[API Management](docs/controls.md#ai-gateway-relationship) now distinguishes hosted backends from direct AI matches. If policy XML inspection is approved, the existing opt-in also shows caller validation, outbound managed identity, token limits, content safety and token metrics by scope. These are declarations, not proof of enforcement or traffic.

## Read this before a live scan

- Live scans require Python 3.9+ and Azure CLI. Git is only for cloning and updating; the [scanner ZIP](#run-from-a-downloaded-scanner-zip) needs no Git. No `pip install` is required. Cloud Shell already provides these tools.
- With no `--subscription` option, AIxSec scans every accessible subscription whose state is `Enabled` in the active Azure CLI tenant.
- Accessible, enabled, same-tenant subscriptions linked through enabled diagnostic-log workspace routes can also be added and assessed.
- Azure `Reader`, or equivalent narrower reads, is the usual baseline on starting and linked subscriptions. Extra evidence needs the named optional access listed under [Roles and permissions](#roles-and-permissions).
- AIxSec does not change configuration, switch tenant/subscription, grant access, retrieve secrets, call models, or upload reports.
- A live report contains sensitive tenant, resource, identity, network, and security metadata. Keep it private.

**If any command fails, stop and fix that step before continuing.**

## Azure Cloud Shell Bash

**Easiest path; no local installation.**

1. Open [Azure Cloud Shell](https://shell.azure.com) and choose **Bash**. Cloud Shell runs on Linux and is normally already signed in.

2. Display the current account and **pause to confirm the intended tenant and subscription**:

   ```bash
   az account show -o table
   ```

   This confirms the current context; it does not limit the normal scan to the displayed default subscription.

3. Clone the `main` branch once:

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

4. Run the live scan. Use these same two commands for later scans; do not clone again:

   ```bash
   cd "$HOME/AIxSec-script"
   ./run.sh
   ```

5. After success, AIxSec prints absolute paths like:

   ```text
   AIxSec report generated:
     html: /home/.../AIxSec-script/aixsec-output-.../index.html
     classic_html: /home/.../AIxSec-script/aixsec-output-.../classic.html
     ...
     zip:  /home/.../AIxSec-script/aixsec-output-.../aixsec-report-bundle.zip
   ```

6. Before the Cloud Shell session files are lost:

   - copy only the full path after `html:`;
   - select **Manage files** > **Download** in the Cloud Shell toolbar;
   - paste the path;
   - open the downloaded HTML on your computer.

   Download the path after `zip:` instead if you want the complete bundle. The workspace's **Classic report** link opens `classic.html` from the same folder, so extract the ZIP when you also want the classic report.

## Azure Cloud Shell PowerShell

1. Open [Azure Cloud Shell](https://shell.azure.com) and choose **PowerShell**. Cloud Shell PowerShell runs on Linux, so use `$HOME`, not a Windows drive or the Azure provider drive.

2. Display the current account and **pause to confirm the intended tenant and subscription**:

   ```powershell
   az account show -o table
   ```

   This confirms the current context; it does not limit the normal scan to the displayed default subscription.

3. Clone the `main` branch once:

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

4. Run the live scan. Use these same two commands for later scans:

   ```powershell
   Set-Location "$HOME/AIxSec-script"
   ./run.ps1
   ```

5. After success, copy the full path after `html:`. Select **Manage files** > **Download**, paste that path, and open the downloaded HTML locally. The printed `zip:` path is optional; download and extract it when you also want the **Classic report** link to open `classic.html`.

## Windows PowerShell

1. Open Windows PowerShell and check the tools:

   ```powershell
   python --version
   git --version
   az version
   ```

   Install only missing tools with [WinGet](https://learn.microsoft.com/windows/package-manager/winget/). Skip Git if using the scanner ZIP. If `python` is unavailable, check `py -3 --version` before installing Python.

   ```powershell
   winget install --id Python.Python.3.13 --exact
   winget install --id Git.Git --exact
   winget install --id Microsoft.AzureCLI --exact
   ```

   Close PowerShell completely and reopen it after an installation. Repeat the version checks before signing in.

2. Sign in and finish any browser authentication or tenant selection before continuing:

   ```powershell
   az login
   ```

3. Display the current account and **pause to confirm the intended tenant and default subscription**:

   ```powershell
   az account show -o table
   ```

   This confirms the current context; it does not limit the normal scan to that default subscription.

4. Clone the `main` branch once:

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

5. Run the live scan. Use these same two commands for later scans:

   ```powershell
   Set-Location "$HOME\AIxSec-script"
   .\run.ps1
   ```

   Interactive Windows PowerShell normally opens the completed HTML automatically.

6. If it does not open, copy the full path after `html:` from the successful output, paste it into the File Explorer address bar, and press Enter.

### If PowerShell blocks the script

Do not change execution policy just for AIxSec. From `$HOME\AIxSec-script`, use:

```powershell
python -m aixsec
```

If your Python command is `py`, use:

```powershell
py -3 -m aixsec
```

The Python path prints the same `html:` and `zip:` locations but does not auto-open the report.

## Run from a downloaded scanner ZIP

Use this instead of `git clone` when Git isn't available; Git is only for cloning and updating. The scanner ZIP is the `main` branch download (**Code** > **Download ZIP**), and it contains a folder named `AIxSec-script-main`. Run every command from that folder, the one that contains `run.sh` and `run.ps1`. Extract into a folder that doesn't exist yet. A ZIP does not update with `git pull`: for a newer version, download again and extract into a new folder name instead of over the old copy. Live scans still need Python, Azure CLI, and the account check shown above.

Cloud Shell Bash:

```bash
cd "$HOME"
curl -fsSL -o aixsec-scanner.zip https://github.com/taomar/AIxSec-script/archive/refs/heads/main.zip
unzip -q aixsec-scanner.zip -d "$HOME/aixsec-scanner"
cd "$HOME/aixsec-scanner/AIxSec-script-main"
bash ./run.sh
```

Cloud Shell PowerShell:

```powershell
Set-Location $HOME
Invoke-WebRequest -UseBasicParsing -Uri https://github.com/taomar/AIxSec-script/archive/refs/heads/main.zip -OutFile aixsec-scanner.zip
Expand-Archive -Path aixsec-scanner.zip -DestinationPath "$HOME/aixsec-scanner"
Set-Location "$HOME/aixsec-scanner/AIxSec-script-main"
./run.ps1
```

Windows PowerShell:

```powershell
Set-Location $HOME
Invoke-WebRequest -UseBasicParsing -Uri https://github.com/taomar/AIxSec-script/archive/refs/heads/main.zip -OutFile aixsec-scanner.zip
Expand-Archive -Path aixsec-scanner.zip -DestinationPath "$HOME\aixsec-scanner"
Set-Location "$HOME\aixsec-scanner\AIxSec-script-main"
.\run.ps1
```

Add `--demo` to any of these runs for the offline demo. If PowerShell blocks `run.ps1`, use `python -m aixsec` from the same folder, as in [If PowerShell blocks the script](#if-powershell-blocks-the-script). Output, download, and open steps are the same as for a clone.

## Offline demo

The demo is fabricated and does not contact Azure. It needs Python 3.9+ but no Azure CLI login or Azure role. Run it from the clone, or from the extracted scanner ZIP folder instead of `AIxSec-script`.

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

Open or download the path printed after `html:`, exactly as for a live scan.

To look at a report without running anything, [download the synthetic report ZIP](https://github.com/taomar/AIxSec-script/raw/refs/heads/main/samples/synthetic-report/aixsec-report-bundle.zip). It is report-only: the demo's `index.html`, `classic.html`, `report.json`, and CSV files, without the scanner. Extract it and open `index.html`, keeping `classic.html` in the same folder.

## Roles and permissions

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
| Optional Conditional Access | Delegated `Policy.Read.All` |
| Optional sign-ins and authentication registration | Delegated `AuditLog.Read.All` |
| Optional applied Conditional Access details in sign-ins | Delegated `Policy.Read.All` or `Policy.Read.ConditionalAccess`, in addition to sign-in access |
| Optional risky users | Delegated `IdentityRiskyUser.Read.All` |
| Active tenant display name (optional) | Azure CLI account metadata first; delegated `User.Read` for the basic Graph organization profile when Graph is enabled; ARM tenant metadata as fallback |
| Targeted user display names | Delegated `User.ReadBasic.All` for other users; `User.Read` covers only the signed-in user's own profile |
| Targeted service-principal / managed-identity display names | Delegated `Application.Read.All` |
| Enterprise app and same-tenant app registration owners | Delegated `Application.Read.All`; user names can require `User.ReadBasic.All` |
| Group owners | Delegated `GroupMember.Read.All`; user names can require `User.ReadBasic.All` |
| Targeted group / foreign-group display names | Delegated `Group.ReadBasic.All` or another endpoint-supported group read permission |
| Targeted device display names | Delegated `Device.Read.All` |
| Privileged group typed transitive members | Delegated `GroupMember.ReadBasic.All` or `GroupMember.Read.All`; user display fields additionally need `User.ReadBasic.All` |
| Conditional Access policy groups for a targeted privileged user | Delegated `User.Read.All` or `GroupMember.Read.All`; hidden memberships can additionally require `Member.Read.Hidden` |
| Optional APIM static policy routing | APIM service/API/operation policy reads on the named service; use only with approved access to potentially sensitive policy XML |
| [Hosted AI applications](docs/controls.md#hosted-ai-application) | Azure Resource Graph projections for identified apps, slots and Container Apps environments; existing managed identity and AI-scoped RBAC evidence |

Microsoft Graph checks also depend on supported Entra roles, commonly `Reports Reader` and/or `Security Reader`, plus licensing and tenant consent. Use `--skip-graph` when Graph evidence is intentionally excluded.

The riskyUsers API specifically requires Microsoft Entra ID P2 and a supported
role such as Global Reader, Security Operator, Security Reader, or Security
Administrator in addition to `IdentityRiskyUser.Read.All`. A supported role
does not add a missing delegated token scope.

`Owner`, `Contributor`, and Microsoft Entra `Global Administrator` are not prerequisites. Missing or denied evidence remains `UNKNOWN` or `PARTIAL`.

AIxSec resolves deduplicated object IDs from readable RBAC/PIM evidence
and the owners returned for those objects. It uses exact typed `/users/{id}`, `/groups/{id}`,
`/servicePrincipals/{id}`, or `/devices/{id}` reads with minimum selected
fields in the active tenant; it never scans the whole directory or substitutes
an application/client ID for the service-principal object ID.
`Directory.Read.All` is a broader fallback, not the default requirement when
the type-specific scopes above are available. If an optional display name is
unreadable, Access still shows the actual ARM principal type and full object ID;
that naming limitation does not change the assignment's security decision.

**Azure Owner** is a role at a specific scope, not the owner of an application.
The report separates enterprise app, app registration and group owners, and
shows managed identity resources and attachments only from matching Azure
evidence. Beside a service principal's own name and object ID it can show one
verified context: the resource or Azure Policy assignment that holds its
system-assigned identity, or the user-assigned identity resource itself
(ARM-confirmed by exact tenant and principal ID, including an inherited
management-group assignment), a resource ID that Microsoft Graph reports for a
managed identity (labelled as not ARM-confirmed), or an application's Graph
`appDisplayName`. Names alone never link an identity to a resource or policy,
contradictory links show nothing, and this context never changes a decision.
An empty owner list does not prove that nobody owns the workload.
An Activity Log operation attributed to one grant does not prove a need for
the full role. If Graph was skipped, rerun without `--skip-graph` only when
authorized. No other tenant is queried for an app registration.

For privileged identities, AIxSec reads the tenant
`userRegistrationDetails` report once per scan, follows validated pages, and
retains only targeted user IDs plus MFA registration/capability fields. It uses
the current Azure CLI cloud and tenant on Cloud Shell Bash, Cloud Shell
PowerShell, and Windows PowerShell; it does not start another sign-in or request
consent. A tenant-wide administrator is a common operator, but the role is
neither required nor proof that Graph returned evidence. `UnknownError`, an
unreturned user, or a partial report remains `UNKNOWN` and does not imply
missing privilege or missing MFA registration.

If authentication registration is `UNKNOWN`, keep the same intended
Cloud Shell or Windows Azure CLI context and rerun. Do not install a module,
start another consent prompt, or grant roles solely to clear the finding. See
the [detailed troubleshooting steps](aixsec/README.md#authentication-registration-shows-unknownerror).

See the [full permission matrix](docs/permissions.md).

## Scope and common options

- **Normal run:** omit `--subscription` to scan all accessible enabled subscriptions in the active tenant.
- **Selected starting scope:** repeat `--subscription ID_OR_NAME`; accessible linked workspace subscriptions can still be added.
- **Skip Graph:** add `--skip-graph`.
- **APIM route evidence:** the default scan checks API `serviceUrl` values and attempts a server-side Resource Graph projection of backend URL/resource ID/pool-member fields. Microsoft documents the APIM service resource, but not the backend child type, in the Resource Graph supported-type list, so an empty backend projection is a disclosed inventory boundary—not proof of absence. AIxSec never calls the APIM backend list REST operation because that contract can return credentials and proxy secrets.
- **Hosted AI applications:** Landscape distinguishes a [Service Connector](https://learn.microsoft.com/azure/service-connector/how-to-integrate-openai) target from an attached identity's AI-scoped data role. The default scan checks ingress and HTTP settings only for related App Service and Function Apps, slots and Container Apps. It never reads application settings or connection values. Linker indexing is best effort: no matches cannot exclude other clients.
- **Optional APIM policy routing:** add `--include-apim-policy-routing` only when receiving policy XML is approved. AIxSec lists the policy collection at service/API/operation scope so a successful empty collection is distinct from a failed parent/provider read, extracts static `set-backend-service` candidates and scoped [AI gateway](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities) declarations in memory, rejects entities and linked policy content, and discards bodies, expressions, backend names, URLs, and paths. Hosted backend references are separate from direct AI matches. Product/workspace policies, fragments, dynamic expressions, effective policy execution, and runtime traffic remain unresolved.
- **Concurrent collection:** the default is 16 workers for independent reads; use `--workers 1` for serial troubleshooting or choose another positive value for the current environment.
- **Targeted reads:** Activity Log history covers `Microsoft.Authorization`, `Microsoft.CognitiveServices`, `Microsoft.MachineLearningServices`, `Microsoft.Search` and the exact VMs attached to inventoried Azure ML computes in scope. No matching operation does not prove a role was unused or that other providers had no failures. AIxSec queries visible AI service assessments through Resource Graph and filters Defender pricing to `CloudPosture` and `AI`. It reads Cost Management alerts independently of budgets, but reads only the action groups referenced by budgets. AI consumption metric rules show configuration, not usage or notification delivery.
- **Privileged identities:** Current privileged PIM eligibility can trigger the same targeted user and group evidence checks as active assignments. Eligibility is not an active grant. Unavailable workspace onboarding does not block independent Sentinel rule and connector reads.
- **Progress output:** stderr shows the current phase, completed/total reads, successful versus partial/failed reads, elapsed time, and active worker budget. Discovery, management-group, Resource Graph, workspace/Sentinel, Graph, retry-wait, evaluation, and writing phases emit periodic liveness checkpoints without inventing an ETA. Use `--quiet` to suppress all progress output; report paths on stdout are unchanged.
- **Slow reads:** Check the endpoint and subscription, pages and records received, time since the last page, and open request or retry wait. A rising page count means responses are arriving, even if a page is empty. The batch counter counts finished jobs, not pages.
- **Interrupted inventory:** After a network error or timeout exhausts retries, the same scan makes a fresh read of the affected inventory before collecting projects and diagnostic routes. It splits a multi-subscription batch in two without renewing the retry budget. `--max-retries 0` disables recovery. A failed listing is not a zero count. Open **Scope and coverage** or `coverage.csv` for the affected subscriptions and skipped checks. Reopening a report cannot fetch missing evidence.
- **Classic Windows console:** Clicking inside the window can enter Select mode and pause the program. Press **Esc** to resume.
- **No Windows auto-open:** add `--no-open`.
- **No ZIP:** add `--no-zip`.

Start from the current active subscription:

```bash
./run.sh --subscription "$(az account show --query id -o tsv)"
```

PowerShell:

```powershell
.\run.ps1 --subscription (az account show --query id -o tsv)
```

An explicit subscription is a starting scope. Linked log-destination subscriptions can still be included.

Approved opt-in policy route and control inspection (add the same `--subscription` selector if needed):

```bash
./run.sh --include-apim-policy-routing
```

```powershell
.\run.ps1 --include-apim-policy-routing
```

## Output files

The Action map legend sits above the table, outside its horizontal scroll area.
If a display name cannot be verified, use the object type, full ID and note
shown in the report. A tenant and its root management group can share an ID
but have different names. An offline rebuild cannot fetch missing names.
Run the updated scanner while signed in to the intended tenant to collect
fresh name evidence. A missing name by itself is not a security finding.

AIxSec creates a new timestamped `aixsec-output-...` directory for each run and prints its absolute paths only after successful report generation.

| File | Purpose |
|---|---|
| `index.html` | Standalone offline security review workspace for desktop and laptop screens |
| `classic.html` | Standalone offline classic investigation report |
| `aixsec-report-bundle.zip` | Portable bundle of all report outputs |
| `report.json` | Complete machine-readable evaluated report |
| `findings.csv`, `inventory.csv`, `policy-checks.csv`, and other CSV files | Local analysis exports |

AIxSec does not upload or serve these files.

`index.html` opens the security review workspace. On desktop, use the button
beside **Security review** or press `[` to collapse or expand the menu.
The browser remembers this choice when local storage is available. Press `/`
or select the search icon on the collapsed menu to open and focus search.
Its left navigation has a
search box (`/`), then **Overview**, **Landscape**, **Priorities**, **Findings** with each
decision band that has findings (**Fix now**, **Gain access or evidence**,
**Verify or decide**, **Information only**, **Already configured**, **Not
applicable**) and, when present, **Scan coverage summary**: an `UNKNOWN`
roll-up of the scan's read and access records, not another failure or a
seventh status. Then **Log paths**, **Cost**, **Policies**, **Evidence**, the **Review
areas** list, **Scope and coverage**, and **Classic report**, with exact counts
from `report.json`. **Missing permissions** is pinned last, above the scan time
and scan facts (scan state, coverage gaps, subscriptions). **Evidence** is
unavailable until you open a finding, then returns to the last finding you
viewed. The very bottom of the navigation shows the AIxSec version that
collected the data, such as **Collected by AIxSec v0.4.6**, or **Collector
version not recorded** when the saved report has none; `classic.html` shows the
same line at the end of its left rail.

**Overview** shows how many subjects in each group have a **Fix now** or
**Gain access or evidence** finding, out of all subjects with findings.
**Review only** opens subjects whose findings are all **Verify or decide**.
Policy gap kinds can overlap. The impact breakdown counts policies; the
distinct resource count counts each affected resource once.

**Landscape** opens an offline map without changing the default **Overview**.
It includes principals with assignments even if they have no findings.
Each identity appears in its strongest assignment tier. Its total includes
all assignments, not just standing ones. Open the identity to see individual
states; an unknown duration stays unknown.
Choose Risk, Workloads, Identities, Logging or Network, or switch to **List**
for a keyboard-friendly view including Azure scope. Enter an exact name or ID
to jump to a subject. Select a group count to search its distinct members
without leaving the current finding. **Direct** means the finding is about
the selected subject; **Related** shows other findings for context.
**Explain**, **Pause** and **Replay** operate on the current evidence.
Motion never selects the next finding and respects reduced motion.

Lines describe recorded relationships, not traffic. A dashed link is
unconfirmed. An approved private endpoint does not prove reachability or
isolation; a role does not prove use. Enabled log types, required types and
matching records are separate: an unused service can have no matching records.
Landscape adds no Azure calls or permissions. Existing reads now retain
private endpoint connections to in-scope API Management gateways and flag
invalid project or deployment rows as coverage gaps. Older reports without
connection state do not receive approval credit.

**Overview** maps affected resources, subscriptions, identities, and tenant
subjects against checks. Its **Policies** tab, just before **Tenant**, lists
the same assigned policies with a confirmed gap as **Policies**, from the
policy's side rather than mapped to resources, with the same filters and
collapsible bands; with none, it says why. Expand or collapse any **Priority N** in Overview or
**Priorities**; leave several open to compare them. A priority groups work.
**Finding N** opens one specific record, including its role and assignment
scope when applicable. **Open N findings** opens the group's list.
**Findings** shows the evidence path directly on checks with distinct stages.
For logging, follow the diagnostic setting, enabled types, destination and
matching records. Missing settings and incomplete reads remain visible even
without a route. A quiet log type may simply have been unused. **Evidence**
keeps the full **Existing**, **Missing**, and **Next action** details.
Checks without stages keep those columns in the list. Counts and map cells
open exactly the matching findings, search covers
subjects, scopes, and checks, browser Back/Forward returns to the previous
scope, and **Reset to Fix now** (shown on a narrowed Findings or Evidence
view) reopens Findings at **Fix now** with no search, selection, or filters. **Log paths** shows one row
per logging route (diagnostic setting, exported logs, destination, and the
delivery decision for the lookback) and keeps a required log type that no
setting sends, "No matching records", and "Not checked" distinct. Settings that
could not be read fully show "Settings not read", never a missing setting.
Each finding and route links to its raw evidence in **Evidence**.

**Findings**, **Priorities**, **Log paths**, and each **Scope and coverage**
list have a filter bar under the title. Findings narrow by severity, check,
type, resource, identity, and scope (subscription, management group, or
tenant); log paths by result, destination, type, resource, and scope. The
**Resource** picker lists resources by name, with each one's type, resource
group and subscription (and, for a model deployment or other child resource,
the account it belongs to); the **Identity** picker lists identities by name
and type. Check one or more. Type part of a name, a type, a group or a
subscription to narrow the list, or paste a full resource or object ID to find
exactly that entry. Resources are grouped as **Scan
inventory**, model deployments and child resources, budgets and cost alerts,
and other resources outside the inventory. Every inventory resource is listed,
including one no finding names directly, which shows 0 and "No direct
findings" and can still be selected to see its exact ID; nothing is attributed
to it. Two subjects that would read the same also show their full ID.
Selecting a resource shows only that
resource's own findings, never people, subscriptions or the tenant. Under the
bar, its name, type and ID are shown with its own finding count; findings on
its model deployments, and access findings for identities scoped to it, are
offered as separate related links and never added to its count. **Overview**
has **Filter findings by resource** and **Filter findings by identity** above
the action map. **Scope and coverage** reports how many inventory resources
have direct findings and counts resources with findings outside the inventory
by kind. Filters narrow the current section, search, or selection
rather than replacing it; each option shows how many items match with the
other active filters, the bar shows matched of total, and **Clear filters**
removes only that list's filters, not a search, selection, or decision band. Filters are part of the address, so Back, Forward, links,
and Evidence previous/next keep them, while a new section or drill-down starts
without them.

**Cost** lists each subscription's budgets and cost-anomaly notification rules
with their findings: what exists (amount, period, scope and filters, spend
when Azure returned it, actual and forecast thresholds, recipients and fired
alerts), what is missing, and what could not be verified and why. An
unreadable or incomplete list is never shown as "none configured", and a rule,
a fired alert, spend and delivery stay separate. Cost filters apply to each
budget or rule, so a **Decision** and an **Item** chosen together must hold for
the same one, and the counts, details and empty state agree. A budget or rule
the filters hide reads "Hidden by the current filters", never "Not in this
report", and a rule whose state Azure did not report is never shown as
disabled. **Review areas** in the left
navigation open each family of checks with its Fix now count.

**Policies** lists only the assigned AI policies that have a confirmed gap,
from Azure Policy's point of view, in bands by control family: **Network
access & private connectivity**, **Authentication & identity**, **Encryption &
customer-managed keys**, **Diagnostic logging & monitoring**, **Threat
protection & security monitoring**, **Model deployment & capacity governance**
and **Other AI policy rules**. AIxSec checks the built-in policies it knows for
Azure AI Services, Azure AI Search and Azure Machine Learning, plus any other
assigned policy whose rule selects those resource types, and the policies that
turn on Microsoft Defender for Cloud and Microsoft Sentinel where the AI
workloads are (described below). Each row shows **Policy** (its exact display name, definition
and configured effect), **Gap**, **Impact** and **Fix** (ordered
steps, each saying when it's closed). A gap is shown by evidence, never inferred
from silence, and is one or more of:

- **Enforcement**: where the policy applies, its assignment is Disabled,
  restricts nothing, or only reports (Audit) although the definition offers
  Deny for a preventive control (network access, private link, local
  authentication, managed identity, model and capacity governance); or it is in
  DoNotEnforce mode or not enrolled where its effect would act (Deny, Modify,
  DeployIfNotExists) or the control is preventive. Customer-managed keys and
  diagnostic logging aren't treated as preventive, so Audit or
  AuditIfNotExists there isn't a gap; Disabled always is.
- **Coverage**: an assessed subscription, or part of one left out by a
  notScope, a waiver exemption or resource selectors, that no assignment
  reaches once every overlapping assignment is combined. Resource selectors are
  compared for each kind of eligible resource (type and location), so
  complementary selectors on two assignments leave no hole, a selector that
  leaves nothing eligible out isn't one, and a selector the scan can't evaluate
  leaves the policy unconfirmed rather than uncovered. A Mitigated exemption
  isn't a gap.
- **Compliance**: resources or subscriptions Azure Policy reports NonCompliant for it.

A definition that can only audit, a rule condition that may leave resources
out, a read that didn't complete, and an unassigned alternative aren't gaps on
their own. Where a subscription as a whole isn't settled, a resource whose own
result is settled can still show a gap, named for that resource only.
**Impact** is separate from the gap: **No impacted resources**
when every resource the policy selects is compliant, isn't selected by its
rule, or there are none; named resources when they're reported NonCompliant or
the policy doesn't cover them; otherwise **Impact not fully known**, with what
couldn't be checked. Zero is never assumed. For an initiative member, **Fix**
names the initiative parameter an assignment sets, not the member's own
parameter, or, when the member doesn't take its effect from one, a
`policyEffect` override for that member. Both views share the same filters,
which work together: the gap kind (**All gaps**, **Enforcement**, **Coverage**,
**Compliance**), **Policy** (search by name or paste a full definition ID to
find exactly that policy), **Policy type** (the control family bands) and
**Impact** (**Named impacted resources or subscriptions**, **No impacted
resources or subscriptions**, **Impact not fully known**). Each choice shows how many policies match with the other
filters, a choice that would match none can't be picked, the bar shows matched
of total, and a band head reads, for example, **Policies 2 of 3** when filters
hide some of its policies. **Clear filters** removes every filter; a link whose
filters match nothing says so and offers **Clear filters**, which is different
from a report with no gap. Each band's header opens and closes it, from the
mouse or keyboard: a closed band keeps its name and counts and hides its
policies and any detail open in them, which come back as they were. **Expand
all** and **Collapse all** act on the bands on screen only, so a family hidden
by a filter keeps its state. Filters and closed bands are part of the address,
so Back, Forward and links keep them, Overview's **Open Policies** carries
them to the Policies page, and leaving Overview's Policies tab drops them. A
link to one policy always shows it, dropping a filter or closed band that
would hide it. A **Not listed** line counts the
assigned policies with no confirmed gap, those whose gap couldn't be settled,
and those not assigned or not verified; a link from an earlier report to a
policy that isn't listed says why. Expand a row for its assignments (scope,
initiative member, enforcement mode, exclusions, exemptions, resource
selectors, overrides and, for Enroll mode, enrollments), where it applies and
why, and its compliance records. The effective result combines every assignment that reaches a target: an enforced
assignment at a management group covers every assessed subscription and
resource below it unless an exclusion, exemption, resource selector or the rule
itself leaves one out, and a narrower Audit, Disabled or exempted assignment
doesn't cancel a different applicable Deny. An assignment on a resource group
or resource whose own exclusion or exemption takes in its whole scope applies
nothing there: it's listed with that exemption, but it isn't partial coverage
and doesn't fill another assignment's gap. Deny, Audit, Disabled,
DoNotEnforce and Enroll stay separate: a policy that can only audit never reads
as enforced, and an Enroll-mode assignment enforces only on resources in a
current enrollment for it. **Not assigned** needs a completed, unfiltered
assignment list for every assessed subscription; otherwise the policy is **Not
verified**, with the missing read named and the effect shown as not known. Rule
keywords are read without case (`allOf`, `AllOf` and `allof` are the same), and,
as in Azure Policy, only type, name and kind conditions decide which resources a
non-IfNotExists rule applies to; a condition on tags, properties or the resource
group never takes a resource out of scope, even inside `not`. A
resource whose rule conditions the scan couldn't evaluate reads "where its
conditions match", unless Azure Policy already returned a Compliant or
NonCompliant record for it from the assignment that decides its effect, which
shows the rule applies there; one the policy may not cover at all reads "Not applied,
if the policy covers it". A policy that reaches all of scope but whose rule
depends on such conditions says it "applies only where its conditions match",
not that it's in effect everywhere. The strongest effect shown is the one the
definition actually names (a fixed `then.effect`, or the allowed values of the
parameter it uses); tied effects such as Modify and DeployIfNotExists are never
substituted for each other, and an effect the scan couldn't read is shown as not
known. A compliance record is attached to a policy only when
its assignment, definition, initiative member, resource type, assignment scope
and the scan's inventory agree; any other record is listed with the reason.
When the compliance read, a subscription's AI resource inventory or an
account's model deployment list stopped partway, was refused or wasn't
recorded, the policy names that subscription or account and says which, and
nothing there is shown as compliant, absent, or "none in scope".

**Threat protection & security monitoring** holds the policies that turn on
Defender for Cloud plans and Microsoft Sentinel. They're judged on each
subscription or workspace itself, never on the AI resources inside it:

- **Defender for AI Services** (pricing `AI`) and **Defender CSPM** (pricing
  `CloudPosture`): the six Security Center built-ins (for each plan, its
  AuditIfNotExists check, its DeployIfNotExists and its full-feature
  DeployIfNotExists), and any custom definition whose rule is the same check:
  it evaluates `Microsoft.Resources/subscriptions` (mode All), its
  `then.details` specifies `AI` or `CloudPosture` at subscription scope,
  and its existence condition requires pricing tier Standard. A deployment
  must target the same plan at Standard. Direct and initiative parameters
  are resolved per assignment. The [Microsoft batch policy](https://github.com/Azure/azure-policy/blob/f00a11fea9d0ed9db48f9eed7d1fa04ff7a9810e/built-in-policies/policyDefinitions/Security%20Center/MDC_All_Plans_Batch_DINE.json)
  (v1.0.0) selects these plans with `enableAi` and `enableCloudPosture`.
  False leaves a plan unchanged. One batch result does not identify which
  plan or managed extension failed. Targets are subscriptions holding AI resources;
  one with none isn't a target, and one whose AI inventory read didn't
  complete is named as not confirmed.
- **Microsoft Sentinel onboarding**: AIxSec knows no built-in for this, so it
  recognizes a custom definition whose rule evaluates
  `Microsoft.OperationalInsights/workspaces` and checks the workspace's
  `Microsoft.SecurityInsights/onboardingStates` (named `default`), or a
  `Microsoft.OperationsManagement/solutions` resource with product
  `OMSGallery/SecurityInsights` whose `workspaceResourceId` is `[field('id')]`,
  so a solution for some other workspace doesn't count. DeployIfNotExists
  must bind the template to that workspace, not merely deploy a matching
  resource type. Targets are configured destinations for AI diagnostic logs,
  linked gateways or dependencies, or Application Insights. Configuration
  does not prove delivery. Subscription Activity Log and Entra-only routes
  do not establish relevance. An unresolved gateway link does not remove
  a workspace independently confirmed by another AI route.

Names, categories and keywords never decide this; only the rule does. A
Disabled assignment, or a DeployIfNotExists one in DoNotEnforce mode, is an
enforcement gap; AuditIfNotExists is the strongest effect the check-only
definitions offer, so it isn't one. A target no assignment reaches is a
coverage gap: assignments on a subscription's resource groups, and their
notScopes and exemptions, can't reach or remove the subscription itself,
while a subscription-scope exclusion or waiver does, and a
`resourceWithoutLocation` selector decides it. A rule's `id` field matches
the full ARM ID, not the subscription or workspace display name. Compliance comes from its own
Azure Policy read of these definitions for subscriptions and workspaces, never
from the AI resources' read. Each read has separate counts for records
returned, retained, counted and set aside. Missing records do not prove
compliance. A **NonCompliant** result is the last evaluation, not proof
that the plan is off or a particular extension failed. Compare its timestamp
with current configuration. For an enforcement or coverage gap, verified
onboarding or Standard pricing can show zero impact for the basic check;
an incomplete read or an unchecked extra requirement cannot. DeployIfNotExists
is not proof of deployment: review costs, extensions and data sharing, check
the managed identity's permissions and remediate approved existing targets.
Impacted subscriptions are counted apart
from impacted resources. An unassigned policy, a subscription without AI
resources and another SIEM in use are never gaps, and the operational
**Defender for Cloud** and **Microsoft Sentinel** findings stay separate. A
report saved before these checks shows them as **Not verified**.

`policy-checks.csv` exports every policy checked, listed or not, with its
`family`, `gap`, `gap_details`, `impact`, `fix` and, for the Defender plan and
Sentinel policies, `actual_state` (each subscription's plan or workspace's
onboarding as read).

**Missing permissions**, always the last item, is for the person running
AIxSec: the reads this scan could not complete, grouped as **Permissions to
request**, **Sign-in and tenant**, **Blocked by a deny assignment**,
**Blocked, cause not confirmed**, **Incomplete reads to retry**, **Directory
lookup misses**, and **Not attempted**. Its count is only **Permissions to
request**: reads where Azure named the missing read action, or Microsoft Graph
reported a missing token scope for a check whose permission is documented (the
check supplies the permission name). A count of 0 does not mean every read
completed: the synthetic sample shows 0 alongside 4 **Blocked, cause not
confirmed** and 1 **Not attempted**. The other groups don't justify a new role
or token grant, although a deny assignment's owner or another tenant's
operator can still receive a request; a 401, 403, or `UNKNOWN` alone is not a
missing grant. Historical Activity Log or sign-in
denials are customer activity, not this scan's reads, and are only counted in
a note. Only when no group has an item does the view show **Nothing to
request**, with how many recorded reads completed. After access changes, rerun with the same options in the same
tenant, then confirm in **Classic report** > **Governance & evidence** >
**Source manifest** > **Show all source records** that the same component and
scope shows **Assessed**. See
[Missing permissions in the report](docs/permissions.md#missing-permissions-in-the-report).

A Graph lookup miss means no match for that type and ID in this tenant, not
proof of deletion. At Azure root (`/`, not the tenant root management group),
a PIM schedule refusal and an invalid policy scope are separate outcomes.
Neither HTTP 400 identifies a specific grant. **Scope and coverage** and
`coverage.csv` include a failed linked-subscription visibility check without
counting the destination as assessed. Follow the route links to distinguish
configured export from unverified delivery.

The scanner reads model deployments and responsible AI policies only on
`OpenAI` and `AIServices` accounts. Other account kinds keep applicable
diagnostics and protection checks. If the filtered Defender pricing list
still returns HTTP 5xx after retries, AIxSec reads `CloudPosture` and `AI`
individually in that subscription with the same read permission. The report
retains the failed attempt and verified tiers; an unreadable plan is not a
disabled plan. Open an unhealthy Defender finding for related failed checks
on its exact resources before scheduling duplicate work.

For each route, **Log paths** leads with the decision: required log types that
no diagnostic setting on the source sends (named, with the Security logging
finding and its fix), whether the route's required logs reached the workspace,
how many of its enabled log types had logs found and which, and the types with
no matching records, a measured 0, a shared table that does not identify the
log type, or no check, each with the scanner's reason and the route's next
step. Exact Azure category names stay beside readable names, and required,
recommended, operational, and optional roles appear only when the matching
Security logging evidence classifies them. Record counts are not shown there:
each route links to **Evidence**, which lists the matching log records per log
type for the lookback. These counts support the delivery check; they are not
API requests or usage totals. Tenant **Identity logging** findings are listed
below the routes with exact links, except while the paths are narrowed to a
resource, or to a type or scope those findings don't match.

For example, if a Search service has no settings, **Missing** names
**Operation logs** (`OperationLogs`). Under **Monitoring > Diagnostic settings**,
add a setting, select that log under **Logs**, choose the approved destination
and save. Reopen the setting to confirm the route. For Log Analytics, check
`AzureDiagnostics` for that service after relevant activity, separately from
the configuration check. A completed query without matching records is
**Information only** (`INFO`), not a failed export. The feature may not have
been used. Recheck delivery only if activity was expected. This does not
resolve a separate missing export, blocked read or retention issue.

`classic.html` keeps the classic report. Its top is a customer action plan:
**Fix now**, **Gain access or evidence**, **Verify or decide**, **Information
only**, **Already configured** and **Not applicable**, with any scan coverage
summary noted separately rather than as another group. Repeated work is grouped by owner/action, while every count and
affected scope opens the exact underlying finding. The same action, reason,
owner, portal destination, verification evidence, and limitation are exported
in `report.json` and `findings.csv`; raw identifiers and technical traces
remain in Details. Open it from **Classic report** in the workspace navigation;
keep it in the same folder as `index.html`, as the ZIP does.

In `classic.html`, the **Findings** view is a paged, resource-first table with dedicated
**Subject and check**, **Existing**, **Missing**, and **Next action** columns. It groups
filtered findings through the same authoritative resource relationships used
by **Resources**, while identity, policy, budget, tenant, and other
non-inventory findings remain separate typed subjects. Compact facts and next
actions come from the evaluated decision—not a second interpretation of raw
evidence—and are exported in JSON/CSV. Full ARM IDs, raw action lists, evidence,
owner, portal path, and verification steps remain in Details.

`budgets.csv` preserves scoped `assessment_id`, underlying `budget_id` /
`action_id`, status-safe actions and verification. `access-reviews.csv`
exports active/eligible counts plus assignment/PIM evidence distinctions.
`landing-zone.csv` exports the authoritative area ID, classification,
mapping/exclusions, exact finding IDs, status counts and interpretation.

A custom `--output` path is not automatically ignored by Git.

Inside `classic.html`, budget/anomaly cards, Details, Review, JSON and CSV keep
the same scoped assessment identity even when labels repeat across
subscriptions. Review counts update together. Browser exports say
**Download requested** because an offline page cannot prove the browser saved
the file; failed clipboard automation opens a manual-copy surface. Printing is
explicitly limited to the current rendered view/page and labels that scope.

## Evidence boundaries

| Area | Automated evidence | What it does not prove |
|---|---|---|
| Identity | RBAC, PIM, risk, sign-in, and Conditional Access metadata where readable | MFA registration does not prove enforcement. |
| Foundry logging | Automatic Activity Log recording, account/project diagnostics, Entra routing, and Application Insights metadata/aggregates | A shared connection or component traffic does not prove project or agent trace delivery. |
| Shared logs | Exact routes, linked scope, retention, aggregate source evidence, and export metrics | Other workspace traffic or an export rule does not prove delivery for this source. |
| Network | Public settings, firewall metadata, private endpoints, APIM ingress, and each resource's service hostname from its own management properties | A private endpoint does not prove isolation, and a hostname names the service; it does not show the endpoint is reachable. |
| Cost | Budgets, notification state, recipients, daily InsightAlert configuration, and budget-alert metadata | A budget is not a spending cap; a threshold object does not mean its notification is enabled, and scheduled anomaly notification configuration does not prove anomaly occurrence or receipt. |
| Application AI security | Prompt, agent/tool, RAG, provenance, and supply-chain checklists | Metadata scanning is not a penetration test. |

`PASS`, `FAIL`, `REVIEW`, `INFO`, `UNKNOWN`, and `NOT_APPLICABLE` are evidence states, not a compliance score. Technical claims are labeled `OBSERVED` or `INFERRED`.

Network findings name each resource's service hostname as Azure supplied it
for that exact resource (Foundry/AI Services accounts and AI Search services),
with private endpoint resources listed separately. Nothing is built from a
resource name, resolved, or probed. A report saved before hostnames were
recorded says "Not recorded in this saved report" until a rescan with the
current version. See [`AI network exposure`](docs/controls.md#ai-network-exposure).

Every finding also includes an operator disposition, responsible role, ordered
next steps, where to work, closure evidence, and an unmet-outcome path. Lists
and Details lead with the affected resource/scope, what was checked, the
concrete result, what was not checked and why, the first useful action, owner,
inspection destination, and evidence that closes the item. Logging findings
add available source/category, destination, table/time-window, query state, and
matching counts without treating a configured route, zero matches, skipped
query, partial read, or evidence gap as an incident. The same fields are kept
in JSON and `findings.csv`; raw technical fields remain secondary. Monitoring's
destination inventory merges only exact source/setting/destination
configuration and route-check records, labels configuration separately from
measured arrival, and never treats a checked destination as verified delivery.
Manual AI
items are explicitly standard checklists—not detected incidents or proof that
an application exists.

For accessible Log Analytics routes, AIxSec reads the setting's destination
mode, resolves enabled log categories/category groups, and queries the
documented resource-specific or `AzureDiagnostics` table candidates that
apply to each category. Those table modes are alternatives, not two mandatory
copies. Denied, wrong-tenant, skipped, unsupported, partial, successful-zero,
and matched queries remain separate results with their exact source, setting,
destination, lookback, and blocker. Older reports that did not retain the mode
or per-category result request a corrected rerun instead of asking the customer
to guess the table.

## More help

- [Detailed runbook](aixsec/README.md)
- [Permissions](docs/permissions.md)
- [Control semantics](docs/controls.md)
- [Architecture and read-only safety](docs/architecture.md)
- [Synthetic sample HTML](samples/synthetic-report/index.html)
- [Synthetic sample classic report](samples/synthetic-report/classic.html)
- [Implementation references](docs/references.md)
- [Security policy](SECURITY.md)
