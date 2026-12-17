# AIxSec

AIxSec is a **read-only Azure AI security posture scanner** for Azure Cloud Shell, Bash, and Windows PowerShell. It inventories in-scope Azure AI resources across accessible enabled subscriptions, evaluates management-plane security evidence, and creates a self-contained offline investigation report.

- **Start safely:** inspect the [fabricated sample report](samples/synthetic-report/index.html) or [download its ZIP bundle directly](https://github.com/taomar/AIxSec-script/raw/refs/heads/main/samples/synthetic-report/aixsec-report-bundle.zip).
- **Run it:** follow the maintained [`aixsec/README.md`](aixsec/README.md) runbook.
- **Understand the evidence:** read [control semantics](docs/controls.md) and [permissions](docs/permissions.md).

AIxSec does not change Azure configuration, grant permissions, retrieve key or secret values, call a model, deploy resources, or collect prompts, responses, documents, APIM policy bodies, request data, or other data-plane content.

> **Report privacy:** live reports contain tenant, subscription, resource, identity, network, and security metadata. Treat them as sensitive. Git ignores the default `aixsec-output*/` and `reports/` directories; a custom `--output` path is not automatically ignored.

## Get a first report without Azure access

The synthetic demo needs only Python 3.9+. It does **not** require Azure CLI, `az login`, permissions, or network access to Azure.

From a fresh checkout:

```bash
git clone https://github.com/taomar/AIxSec-script.git
cd AIxSec-script
./run.sh --demo --output "./demo-output"
```

Windows PowerShell:

```powershell
git clone https://github.com/taomar/AIxSec-script.git
Set-Location .\AIxSec-script
.\run.ps1 --demo --output ".\demo-output"
```

Open `demo-output/index.html`. Interactive Windows PowerShell normally opens it automatically; add `--no-open` to opt out. AIxSec never starts a local server or uploads the report.

## Requirements and privileges

| Scope | Usual least-privilege starting point | Needed? |
|---|---|---|
| Offline help, demo, fixture | Python 3.9+; no Azure sign-in or Azure role | Only for offline use |
| Assessed source and automatically linked subscriptions | Azure `Reader` at each intended scope, or equivalent narrower reads | Live baseline |
| Each queried Log Analytics workspace | `Log Analytics Data Reader` for query/data plus approved metadata reads; broader `Log Analytics Reader` also reads monitoring settings | For ingestion evidence |
| Sentinel configuration | `Microsoft Sentinel Reader` or equivalent `Microsoft.SecurityInsights/*/read` | Optional |
| Defender evidence | `Security Reader` or equivalent `Microsoft.Security/*/read` | Optional |
| Budgets and cost alerts | `Cost Management Reader` or equivalent approved reads | Optional |
| Microsoft Graph identity evidence | Delegated Graph scopes plus supported Entra role/license/consent, often `Reports Reader` and/or `Security Reader` | Optional; use `--skip-graph` |

`Owner`, `Contributor`, and Microsoft Entra `Global Administrator` are **not prerequisites**. No single role guarantees full coverage, and AIxSec never elevates or grants access. Missing, denied, unlicensed, or partial evidence remains `PARTIAL`/`UNKNOWN`.

Windows setup, if tools are missing:

```powershell
winget install --id Python.Python.3.13 --exact
winget install --id Git.Git --exact
winget install --id Microsoft.AzureCLI --exact
```

See the [runbook privilege guidance](aixsec/README.md#live-privilege-guidance) and [full permission matrix](docs/permissions.md).

## Choose offline or live

| Mode | Azure access | Use it for |
|---|---|---|
| `--demo` | None | Fabricated walkthrough and UI evaluation |
| `--fixture PATH` | None | Re-evaluating an approved local snapshot |
| Live default | Read-only calls to enabled evidence sources | All accessible enabled subscriptions in the active Azure CLI tenant |
| Live selected scope | Read-only calls to enabled evidence sources | One or more starting subscriptions; accessible linked log-destination subscriptions can be added automatically |

### Live scan — contacts Azure

Use live mode only with Python 3.9+, Azure CLI installed, and Azure CLI signed in to the intended tenant. Azure `Reader` (or narrower equivalent reads) is the usual baseline on every starting or automatically linked subscription; workspace queries and optional evidence need the separate roles shown above.

```bash
az account show
./run.sh
```

Windows PowerShell:

```powershell
az account show
.\run.ps1
```

With no `--subscription` flag, AIxSec scans **all accessible enabled subscriptions** in the active tenant. It preserves the active Azure CLI subscription and never runs `az account set`.

For an explicit scan, the values below are **starting subscriptions**. An enabled diagnostic-log route can automatically add its accessible, enabled, same-active-tenant destination subscription. AIxSec repeats this to a fixed point, scans each added subscription normally, records requested versus linked scope, and never adds unrelated, disabled, foreign-tenant, or unverified subscriptions.

To select subscriptions explicitly:

```bash
./run.sh \
  --subscription SUBSCRIPTION_ID \
  --subscription "Subscription display name"
```

An explicitly empty selector is rejected before any Azure call; it never broadens into the default all-subscriptions scan. See the [runbook](aixsec/README.md#choose-live-scan-scope) for Bash and PowerShell examples.

Live collection uses 8 concurrent workers by default for independent reads while keeping each pagination chain serial. Use `--workers 1` for serial collection or another positive count for your environment. Interactive terminals show batch progress bars; redirected runs keep plain checkpoints, and `--quiet` suppresses progress output.

## What the report helps investigate

| Area | Automated evidence | Boundary |
|---|---|---|
| AI inventory | Foundry/AI Services, Azure OpenAI, Search, ML, APIM, linked resources, GPU metadata | Metadata does not prove every workload is AI. |
| Network exposure | Public settings, firewall metadata, private endpoints, APIM ingress posture | A private endpoint does not prove isolation. |
| Access and identity | RBAC, PIM, risky identities, sign-ins, Conditional Access metadata | MFA registration does not prove enforcement. |
| Policy | Assignment, effect, scope, versions, exclusions, exemptions, policy state | Configured policy is not a deployment test. |
| Cost | Budgets, thresholds, anomaly schedules, recipients, fired alerts | A budget is not a spending cap. |
| Shared logs | Exact enabled routes, linked subscriptions, source-filtered aggregates, gaps | Other workspace traffic does not prove this source works. |
| Retention and export | Query/total days, table plan, direct destinations, export rules and metrics | An export rule does not prove delivery. |
| API Management | Public ingress and sanitized unique AI endpoint relationships | Unresolved routing is not a confirmed AI gateway. |
| Application AI security | Prompt, agent/tool, RAG, provenance, and supply-chain checklists | Metadata scanning is not a penetration test. |

See [control semantics](docs/controls.md) for the detailed rules. `PASS`, `FAIL`, `REVIEW`, `UNKNOWN`, and `NOT_APPLICABLE` are narrow evidence states, not a compliance score. Every technical claim is labeled `OBSERVED` or `INFERRED`.

## Documentation

- [Practical runbook](aixsec/README.md)
- [Architecture and read-only safety](docs/architecture.md)
- [Control and evidence semantics](docs/controls.md)
- [Least-privilege permission matrix](docs/permissions.md)
- [Official Microsoft references](docs/references.md)
- [Security policy](SECURITY.md)

## Validate locally

```bash
python -m unittest discover -s tests -v
python -m aixsec --help
python -m aixsec --demo --no-open --output ./aixsec-output-demo
```
