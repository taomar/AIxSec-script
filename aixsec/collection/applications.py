"""Safe metadata for hosted workloads with an exact AI relationship or permission."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any

from ..identity import arm_resource_reference, directory_id
from ..inventory import AI_PRIMARY_TYPES
from ..permissions import declares_resource_data_access
from ..scope import outside_tenant


# Linkers are not guaranteed to be indexed. Never fall back to a full linker response.
CONNECTOR_QUERY = """
Resources
| where type =~ 'microsoft.servicelinker/linkers'
| where properties.targetService.type =~ 'AzureResource'
| where id contains '/Microsoft.Web/sites/' or id contains '/Microsoft.App/containerApps/'
| where properties.targetService.id contains '/Microsoft.CognitiveServices/'
    or properties.targetService.id contains '/Microsoft.Search/'
    or properties.targetService.id contains '/Microsoft.MachineLearningServices/'
| project id, tenantId, targetId=tostring(properties.targetService.id),
          authType=tostring(properties.authInfo.authType)
| order by id asc
""".strip()

APP_PROJECTION = """
| where type in~ ('microsoft.web/sites', 'microsoft.web/sites/slots', 'microsoft.app/containerapps')
| project id, tenantId, type, kind, location,
          defaultHost=tostring(properties.defaultHostName),
          accessPresent=bag_has_key(properties, 'publicNetworkAccess'),
          accessNull=isnull(properties.publicNetworkAccess), access=tostring(properties.publicNetworkAccess),
          privateEndpoints=array_length(properties.privateEndpointConnections),
          ase=isnotnull(properties.hostingEnvironmentProfile),
          siteRules=array_length(properties.siteConfig.ipSecurityRestrictions),
          httpsOnly=properties.httpsOnly,
          environmentId=tostring(properties.environmentId),
          managedEnvironmentId=tostring(properties.managedEnvironmentId),
          ingressPresent=bag_has_key(properties.configuration, 'ingress'),
          ingressNull=isnull(properties.configuration.ingress),
          external=properties.configuration.ingress.external,
          transport=tostring(properties.configuration.ingress.transport),
          allowInsecure=properties.configuration.ingress.allowInsecure,
          fqdn=tostring(properties.configuration.ingress.fqdn)
| order by id asc
""".strip()

ENVIRONMENT_PROJECTION = """
| where type =~ 'microsoft.app/managedenvironments'
| project id, tenantId, type, internal=properties.vnetConfiguration.internal,
          access=tostring(properties.publicNetworkAccess)
| order by id asc
""".strip()

APP_TYPES = {
    "microsoft.web/sites": "App Service",
    "microsoft.web/sites/slots": "App Service slot",
    "microsoft.app/containerapps": "Container App",
}
ENVIRONMENT = "microsoft.app/managedenvironments"


def scoped_id(value: Any, subscriptions: set[str]) -> str:
    rid = arm_resource_reference(value) or ""
    parts = rid.lower().split("/")
    if len(parts) < 9 or parts[1] != "subscriptions" or parts[2] not in subscriptions:
        return ""
    return rid


def resource_type(rid: str) -> str:
    parts = rid.lower().split("/")
    return "/".join([*parts[6:8], *parts[9::2]])


def primary_targets(snapshot: dict, tenant: str, subscriptions: set[str]) -> dict[str, str]:
    primary = {}
    for item in snapshot.get("resources") or []:
        rid = scoped_id(item.get("id"), subscriptions)
        if (rid and resource_type(rid) in AI_PRIMARY_TYPES
                and resource_type(rid) == str(item.get("type")).lower()
                and (not item.get("tenantId") or directory_id(item["tenantId"]) == tenant)):
            primary[rid.lower()] = rid
    return primary


def application_targets(
    snapshot: dict, connectors: list[dict], tenant: str, subscriptions: set[str],
) -> dict[str, dict]:
    """No transitive grants, inferred names, PIM eligibility or shared-group matches."""
    primary = primary_targets(snapshot, tenant, subscriptions)
    targets: dict[str, dict] = {}

    def add(value: str, target: str, relationship: str, **evidence: str) -> None:
        rid = scoped_id(value, subscriptions)
        if not rid or resource_type(rid) not in APP_TYPES:
            return
        app = targets.setdefault(rid.lower(), {"id": rid, "links": []})
        link = {"resource_id": target, "relationship": relationship, **evidence}
        if link not in app["links"]:
            app["links"].append(link)

    for row in connectors:
        if not isinstance(row, dict) or (row.get("tenantId") and directory_id(row["tenantId"]) != tenant):
            continue
        target = primary.get(str(row.get("targetId") or "").rstrip("/").lower())
        match = re.fullmatch(r"(.+)/providers/microsoft\.servicelinker/linkers/[^/?#\\]+",
                             str(row.get("id") or ""), re.I)
        if target and match:
            auth = str(row.get("authType") or "").lower()
            add(match[1], target, "Service Connector target", authentication={
                "systemassignedidentity": "System-assigned managed identity",
                "userassignedidentity": "User-assigned managed identity",
                "serviceprincipalsecret": "Service principal (secret)",
                "serviceprincipalcertificate": "Service principal (certificate)",
                "accesskey": "Access key", "secret": "Secret-based",
                "easyauthmicrosoftentraid": "Easy Auth (Microsoft Entra ID)",
                "useraccount": "User account",
            }.get(auth, "Not established"))

    identities = snapshot.get("managed_identity_evidence") or {}
    if directory_id(identities.get("tenant_id")) != tenant:
        return targets
    definitions = snapshot.get("role_definitions") or {}
    roles = {}
    for assignment in snapshot.get("role_assignments") or []:
        props = assignment.get("properties") or {}
        target = primary.get(str(props.get("scope") or "").lower().rstrip("/"))
        pid = directory_id(props.get("principalId"))
        attachments = (identities.get("links") or {}).get(pid) or []
        if (not target or not pid or len(attachments) != 1 or outside_tenant(assignment, tenant)
                or outside_tenant(props, tenant)):
            continue
        role_id = str(props.get("roleDefinitionId") or "").lower()
        role = definitions.get(role_id) or {}
        key = (role_id, resource_type(target))
        if key not in roles:
            roles[key] = declares_resource_data_access(role, key[1])
        if not roles[key]:
            continue
        identity = attachments[0]
        system = identity["kind"] == "SystemAssigned"
        for app_id in [identity["resource_id"]] if system else identity["attachments"]:
            add(app_id, target, "Managed identity RBAC context", principal_id=pid,
                identity_kind=identity["kind"], identity_resource_id=identity["resource_id"],
                role=(role.get("properties") or {}).get("roleName") or role_id)
    return targets


def scoped_queries(ids: set[str], projection: str):
    """Batch exact IDs into queries, not a site list per subscription or a GET per app."""
    groups: dict[str, list[str]] = defaultdict(list)
    for rid in sorted(ids):
        groups[rid.split("/")[2]].append(rid)
    for subscription, values in groups.items():
        for offset in range(0, len(values), 100):
            batch = values[offset:offset + 100]
            literals = ", ".join(json.dumps(value) for value in batch)
            yield subscription, set(batch), f"Resources\n| where tolower(id) in ({literals})\n{projection}"


def environment_id(row: dict, subscriptions: set[str]) -> str:
    references = {str(row[key]).lower().rstrip("/") for key in ("environmentId", "managedEnvironmentId")
                  if row.get(key)}
    if len(references) != 1:
        return ""
    rid = scoped_id(references.pop(), subscriptions)
    return rid if rid and resource_type(rid) == ENVIRONMENT else ""


def _access(row: dict) -> str:
    value = str(row.get("access") or "").lower()
    return value.title() if value in {"enabled", "disabled"} else "Unknown"


def _ingress(row: dict, container: bool, environment: dict) -> tuple[str, bool]:
    if not row:
        return "Application configuration was not returned.", False
    if container:
        if row.get("ingressPresent") is True and row.get("ingressNull") is True:
            return "App ingress is explicitly null. Other paths were not assessed.", True
        if row.get("external") is False:
            return "Internal app ingress. Environment HTTP routes can still target this app.", True
        if row.get("external") is not True:
            return "App ingress was not established.", False
        access = _access(environment)
        internal = environment.get("internal")
        if internal is True and access == "Enabled":
            return "External app ingress; environment network settings conflict.", False
        if internal is True or access == "Disabled":
            reason = "internal environment" if internal is True else "environment public access disabled"
            return f"External app ingress; {reason}.", True
        if internal is False and access == "Enabled":
            return "External app ingress; external environment with public access enabled.", True
        return "External app ingress; public access through the environment is unverified.", False

    access = _access(row)
    count = row.get("privateEndpoints")
    if row.get("accessPresent") is True and row.get("accessNull") is True and not row.get("access"):
        if type(count) is not int or count < 0:
            return "App access is null; private endpoint presence is unknown.", False
        access = "Disabled by default (null, private endpoint present)" if count else (
            "Enabled by default (null, no private endpoint reported)")
    if access == "Unknown":
        return "Default endpoint access setting was not reported.", False
    text = f"Default endpoint: {access}."
    if row.get("ase") is True:
        text += " App Service Environment: the default endpoint can be internal."
    if type(row.get("siteRules")) is int and row["siteRules"] >= 0:
        text += f" Main-site access rules reported: {row['siteRules']}."
    return text, True


def _transport(row: dict, container: bool) -> tuple[str, bool | None]:
    if container:
        protocol = str(row.get("transport") or "").lower()
        if row.get("ingressPresent") is True and row.get("ingressNull") is True:
            return "No app HTTP ingress setting to assess.", None
        if protocol == "tcp":
            return "TCP ingress: HTTP redirection does not apply.", None
        if protocol not in {"auto", "http", "http2"}:
            return "HTTP transport not established.", None
        if type(row.get("allowInsecure")) is bool:
            return ("Insecure HTTP allowed.", False) if row["allowInsecure"] else ("HTTP redirect enabled.", True)
        return "HTTP redirect setting not reported.", None
    if type(row.get("httpsOnly")) is bool:
        return ("HTTPS Only enabled.", True) if row["httpsOnly"] else ("HTTPS Only disabled.", False)
    return "HTTPS Only not reported.", None


def default_host(value: Any, container: bool) -> str | None:
    host = str(value or "").lower().removesuffix(".")
    suffixes = ((".azurecontainerapps.io", ".azurecontainerapps.us", ".azurecontainerapps.cn")
                if container else (".azurewebsites.net", ".azurewebsites.us", ".chinacloudsites.cn",
                                   ".appserviceenvironment.net"))
    if (host.endswith(suffixes) and len(host) <= 253
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split("."))):
        return host
    return None


def project_applications(targets: dict, rows: dict, environments: dict, subscriptions: set[str]) -> list[dict]:
    result = []
    for key, target in sorted(targets.items()):
        row = rows.get(key, {})
        rid = target["id"]
        parts = rid.split("/")
        kind = resource_type(rid)
        container = kind == "microsoft.app/containerapps"
        name = f"{parts[8]}/{parts[10]}" if len(parts) == 11 else parts[8]
        family = APP_TYPES[kind]
        if not container and "functionapp" in str(row.get("kind")).lower().split(","):
            family = family.replace("App Service", "Function App")
        env = environment_id(row, subscriptions) if container else ""
        environment = environments.get(env, {})
        ingress, known = _ingress(row, container, environment)
        transport, enforced = _transport(row, container)
        fields = ("ingressPresent", "ingressNull", "external") if container else (
            "accessPresent", "accessNull", "privateEndpoints", "ase", "siteRules")
        result.append({
            "id": rid, "name": name, "type": kind, "resource_family": family,
            "subscription_id": parts[2], "resource_group": parts[4],
            "location": row.get("location"), "linked_resources": target["links"],
            "hosted_application": {
                "configuration_returned": bool(row), "ingress": ingress, "ingress_established": known,
                "environment_id": env or None, "runtime_traffic_observed": False,
                "transport": transport, "https_enforced": enforced,
                "default_host": default_host(row.get("fqdn" if container else "defaultHost"), container),
                "observed": {
                    **{key: row[key] for key in fields if type(row.get(key)) in {bool, int}},
                    **({"environment_access": _access(environment),
                        "environment_internal": environment.get("internal") if type(environment.get("internal")) is bool else None}
                       if container else {"default_access": _access(row)}),
                },
            },
        })
    return result
