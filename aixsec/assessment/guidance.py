from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from ..identity import canonical_principal_type, directory_id, principal_type_label
from ..inventory import apply_inventory_limits, incomplete_inventory, is_model_account
from ..scope import (
    describe_reference, describe_scope, display_name, graph_object_family, name_note, outside_tenant, principal_family,
    reference_note, report_principals, report_scope_names, subscription_label,
)
from ..scope import principal_name as _report_principal_name
from .defender import DEFENDER_ASSESSMENTS_ARG

QUIET_EXPLANATION = (
    "The feature may not have been used, or no relevant activity occurred in this period. "
    "This is not evidence of failed delivery."
)
QUIET_ACTION = (
    "No setting change is indicated by the absence of records. "
    "Recheck delivery only if relevant activity was expected."
)


CUSTOMER_ACTION_FAMILY_BY_CONTROL = {
    "Coverage": "Coverage and inventory",
    "RBAC and PIM": "Identity and access",
    "AI data-plane access": "Identity and access",
    "Compromised identities": "Identity and access",
    "MFA and Conditional Access": "Identity and access",
    "Keyless authentication": "Identity and access",
    "AI key access": "Identity and access",
    "AI network exposure": "Network and gateways",
    "AI gateway ingress": "Network and gateways",
    "AI gateway relationship": "Network and gateways",
    "Hosted AI application": "Network and gateways",
    "Linked Key Vault": "Data protection and models",
    "Encryption": "Data protection and models",
    "AI model lifecycle": "Data protection and models",
    "Responsible AI configuration": "Data protection and models",
    "Azure Activity Log": "Logging and telemetry",
    "Security logging": "Logging and telemetry",
    "Identity logging": "Logging and telemetry",
    "Foundry application observability": "Logging and telemetry",
    "Sentinel ingestion": "Logging and telemetry",
    "Sentinel retention": "Logging and telemetry",
    "Log Analytics data export": "Logging and telemetry",
    "Security monitoring": "Detection and response",
    "Microsoft Sentinel": "Detection and response",
    "Sentinel analytics": "Detection and response",
    "Defender for Cloud": "Detection and response",
    "AI policy guardrails": "Governance and cost",
    "Cost Management": "Governance and cost",
    "Manual AI security assessment": "Manual application review",
}


def customer_action_band(status: object) -> str:
    value = getattr(status, "value", status)
    return {
        "FAIL": "FIX_NOW",
        "UNKNOWN": "GET_EVIDENCE",
        "REVIEW": "VERIFY_DECIDE",
        "INFO": "INFORMATION",
        "PASS": "CONFIGURED",
        "NOT_APPLICABLE": "NOT_APPLICABLE",
    }.get(str(value), "VERIFY_DECIDE")


def customer_action_family(control: object) -> str:
    return CUSTOMER_ACTION_FAMILY_BY_CONTROL.get(
        str(control or ""),
        "Other security decisions",
    )


def _customer_status(finding: dict) -> tuple[str, str]:
    status = str(finding.get("status") or "REVIEW")
    control = str(finding.get("control") or "")
    data = _first_observed_data(finding)
    guidance = finding.get("guidance", {}) or {}
    if status == "INFO":
        return "Information only", QUIET_EXPLANATION
    if status == "FAIL":
        return (
            "Confirmed gap",
            str(
                guidance.get("concrete_result")
                or "Readable evidence confirms a required correction."
            ),
        )
    if status == "REVIEW":
        return (
            "Verify or decide",
            str(
                guidance.get("concrete_result")
                or "An owner must verify effectiveness or applicability."
            ),
        )
    if status == "PASS":
        return (
            "Configured",
            str(
                guidance.get("concrete_result")
                or "The narrow configured condition was observed."
            ),
        )
    if status == "NOT_APPLICABLE":
        return (
            "Not applicable",
            str(
                guidance.get("concrete_result")
                or "Readable evidence explains why this check does not apply."
            ),
        )
    if control == "Coverage":
        gap_count = data.get("gap_count")
        if gap_count == 0:
            return (
                "Scan coverage complete",
                "The scan recorded no incomplete evidence/access records.",
            )
        return (
            "Scan coverage summary",
            (
                f"{data.get('gap_count') or 0} underlying read/access "
                "record(s) are summarized here; use the linked evidence items "
                "rather than treating this roll-up as another missing control."
            ),
        )
    if control == "Compromised identities":
        if guidance.get("customer_read_outcome"):
            return (
                str(guidance.get("customer_read_status_label") or "Risky users: evidence unavailable"),
                str(guidance.get("concrete_result") or "Current risky identities were not assessed."),
            )
        codes = {
            str(value).upper()
            for value in data.get("error_codes", []) or []
        }
        if any("403" in code or "FORBIDDEN" in code for code in codes):
            return (
                "Risky users: access denied",
                "The risky-user API could not be read with the current token/"
                "role/license, so current risky identities were not assessed.",
            )
        return (
            "Risky users: evidence unavailable",
            "The risky-user source did not return a complete readable result.",
        )
    if control == "Sentinel ingestion":
        route_label = str(
            guidance.get(
                "customer_route_missing_label"
            )
            or ""
        )
        if route_label:
            return (
                route_label,
                str(
                    guidance.get(
                        "customer_route_compact_result"
                    )
                    or guidance.get(
                        "concrete_result"
                    )
                    or "Open Details for the retained route result."
                ),
            )
        outcome = data.get("route_outcome") or {}
        decision = str(outcome.get("decision") or "")
        if decision == "DESTINATION_UNREADABLE":
            concrete_result = str(
                guidance.get("concrete_result") or ""
            )
            if (
                "Activity Log export is enabled"
                in concrete_result
                and "different Azure tenant"
                in concrete_result
            ):
                return (
                    "Activity Log export enabled · tenant check blocked",
                    concrete_result,
                )
            return (
                "Destination not checked",
                str(
                    data.get("destination_reason")
                    or "The configured destination could not be read."
                ),
            )
        if decision in {
            "ROUTE_TABLES_NOT_QUERIED",
            "INVALID_TABLE_PROVENANCE",
        }:
            if guidance.get(
                "customer_route_legacy_apim_match"
            ) is True:
                return (
                    "APIM category attribution not retained",
                    "The saved scan queried APIM-specific tables and observed "
                    "source activity, but it did not retain the destination "
                    "mode/per-category result needed to map that activity to "
                    "each configured category.",
                )
            return (
                "Log table not queried",
                "The route exists, but its configured/possible table mode was "
                "not queried with valid provenance.",
            )
    return (
        "Evidence incomplete",
        str(
            guidance.get("what_was_not_checked")
            or guidance.get("concrete_result")
            or "A required value or read was unavailable."
        ),
    )


def _first_observed_data(
    finding: dict,
) -> dict:
    for evidence in finding.get("evidence", []) or []:
        if (
            evidence.get("kind") == "OBSERVED"
            and isinstance(evidence.get("data"), dict)
        ):
            return evidence["data"]
    return {}


def _merged_evidence_data(finding: dict) -> dict:
    merged: dict = {}
    for evidence in finding.get("evidence", []) or []:
        data = evidence.get("data")
        if not isinstance(data, dict):
            continue
        for key, value in data.items():
            if key not in merged or merged[key] in (
                None,
                "",
                [],
                {},
            ):
                merged[key] = value
    return merged


def _resource_tail(value: object) -> str:
    parts = [
        part
        for part in str(value or "").strip("/").split("/")
        if part
    ]
    return parts[-1] if parts else "not reported"


def _subscription_scope(value: object) -> str:
    parts = [
        part
        for part in str(value or "").strip("/").split("/")
        if part
    ]
    if (
        len(parts) >= 2
        and parts[0].lower() == "subscriptions"
    ):
        return f"/subscriptions/{parts[1]}".lower()
    return ""


def _friendly_scope(value: object) -> str:
    text = str(value or "")
    lower = text.lower().rstrip("/")
    if lower.startswith("/subscriptions/"):
        parts = [part for part in text.split("/") if part]
        if len(parts) == 2:
            return "the subscription"
        if "resourcegroups" in [
            part.lower() for part in parts
        ]:
            return _resource_tail(text)
    if lower.startswith("/providers/microsoft.management/managementgroups/"):
        return f"management group {_resource_tail(text)}"
    if lower.startswith("/tenants/"):
        return "the tenant"
    return _resource_tail(text)


def _scope_key(value: object) -> str:
    text = str(value or "").strip()
    return "/" if text == "/" else text.rstrip("/").lower()


def _is_nonnegative_int(value: object) -> bool:
    return type(value) is int and value >= 0


def _concrete_arm_resource_id(
    value: object,
) -> str:
    normalized = _scope_key(value)
    if (
        not normalized.startswith("/")
        or any(
            character in normalized
            for character in (
                " ",
                "\t",
                "\r",
                "\n",
                ",",
                "?",
                "#",
            )
        )
    ):
        return ""
    parts = [
        part
        for part in normalized.split("/")
        if part
    ]
    if len(parts) < 4:
        return ""
    if parts[0] == "subscriptions":
        try:
            provider_index = parts.index(
                "providers",
                2,
            )
        except ValueError:
            return ""
        if len(parts) < provider_index + 4:
            return ""
        return normalized
    if parts[0] != "providers":
        return ""
    if (
        parts[1:3]
        == [
            "microsoft.management",
            "managementgroups",
        ]
        and len(parts) == 4
    ):
        return ""
    return (
        normalized
        if len(parts) >= 4
        else ""
    )


def _unique_relationship_key(
    key: str,
) -> bool:
    normalized = str(key or "").lower()
    if normalized in {
        "action_id",
        "alert_id",
        "assignment_id",
        "budget_id",
        "connector_id",
        "policy_assignment_id",
        "role_assignment_id",
        "rule_id",
    }:
        return True
    return normalized.endswith(
        (
            "_assignment_id",
            "_budget_id",
            "_alert_id",
            "_connector_id",
            "_rule_id",
            "_action_id",
        )
    ) and not normalized.endswith(
        "_action_group_id"
    )


def _finding_relationship_facts(
    finding: dict,
) -> dict[str, set]:
    facts: dict[str, set] = {
        "primary": set(),
        "references": set(),
        "routes": set(),
        "unique": set(),
    }
    primary_resource = (
        _concrete_arm_resource_id(
            finding.get("resource_id")
        )
    )
    if not primary_resource:
        primary_resource = (
            _concrete_arm_resource_id(
                finding.get("scope")
            )
        )
    if primary_resource:
        facts["primary"].add(
            primary_resource
        )

    def visit(
        value: object,
        key: str = "",
    ) -> None:
        if isinstance(value, dict):
            setting_id = (
                _concrete_arm_resource_id(
                    value.get(
                        "diagnostic_setting_id"
                    )
                    or value.get("setting_id")
                )
            )
            destination_id = (
                _concrete_arm_resource_id(
                    value.get("workspace_id")
                    or value.get(
                        "destination_id"
                    )
                    or value.get("destination")
                )
            )
            if (
                setting_id
                and destination_id
            ):
                facts["routes"].add(
                    (
                        setting_id,
                        destination_id,
                    )
                )
            for child_key, child_value in value.items():
                if child_key == "assessment_resource_ids":
                    # The subscription roll-up links only to relevant checks, not every finding at a target.
                    continue
                visit(
                    child_value,
                    str(child_key),
                )
            return
        if isinstance(
            value,
            (list, tuple, set),
        ):
            for item in value:
                visit(item, key)
            return
        resource_id = (
            _concrete_arm_resource_id(
                value
            )
        )
        if not resource_id:
            return
        normalized_key = str(
            key or ""
        ).lower()
        is_route_destination = bool(
            normalized_key
            in {
                "destination",
                "destination_id",
                "workspace_id",
            }
            or normalized_key.endswith(
                "_destination_id"
            )
            or normalized_key.endswith(
                "_workspace_id"
            )
        )
        if not is_route_destination:
            facts["references"].add(
                resource_id
            )
        if _unique_relationship_key(key):
            facts["unique"].add(
                resource_id
            )

    for evidence in (
        finding.get("evidence", [])
        or []
    ):
        if isinstance(evidence, dict):
            visit(evidence.get("data"))
    return facts


def _attach_related_finding_ids(
    findings: list[dict],
) -> None:
    contexts = [
        _finding_relationship_facts(
            finding
        )
        for finding in findings
    ]
    relations = [
        set()
        for _ in findings
    ]

    def index(
        fact_name: str,
    ) -> dict[object, set[int]]:
        result: dict[
            object,
            set[int],
        ] = {}
        for position, context in enumerate(
            contexts
        ):
            for value in context[
                fact_name
            ]:
                result.setdefault(
                    value,
                    set(),
                ).add(position)
        return result

    primary = index("primary")
    references = index("references")
    by_id = {f["finding_id"]: i for i, f in enumerate(findings) if f.get("finding_id")}
    for i, finding in enumerate(findings):
        for target in (finding.get("guidance") or {}).get("customer_assessment_targets", []):
            for fid in target["finding_ids"]:
                j = by_id[fid]
                relations[i].add(j)
                relations[j].add(i)
    for resource_id, positions in primary.items():
        for position in positions:
            relations[position].update(
                positions - {position}
            )
        for primary_position in positions:
            for reference_position in references.get(
                resource_id,
                set(),
            ):
                if (
                    primary_position
                    == reference_position
                ):
                    continue
                relations[
                    primary_position
                ].add(reference_position)
                relations[
                    reference_position
                ].add(primary_position)
    for fact_name in (
        "routes",
        "unique",
    ):
        for positions in index(
            fact_name
        ).values():
            if len(positions) < 2:
                continue
            for position in positions:
                relations[position].update(
                    positions - {position}
                )
    for position, finding in enumerate(
        findings
    ):
        finding_id = str(
            finding.get("finding_id")
            or ""
        )
        seen = set()
        related_ids = []
        for related_position in sorted(
            relations[position]
        ):
            related_id = str(
                findings[
                    related_position
                ].get("finding_id")
                or ""
            )
            if (
                not related_id
                or related_id == finding_id
                or related_id in seen
            ):
                continue
            seen.add(related_id)
            related_ids.append(
                related_id
            )
        finding[
            "related_finding_ids"
        ] = related_ids


def _finding_subscription_id(finding: dict) -> str:
    direct = str(
        finding.get("subscription_id") or ""
    ).strip()
    if direct:
        return direct.lower()
    match = re.search(
        r"/subscriptions/([^/?]+)",
        str(
            finding.get("scope")
            or finding.get("resource_id")
            or ""
        ),
        flags=re.IGNORECASE,
    )
    return match.group(1).lower() if match else ""


def _policy_states_gap_scope_kind(
    gap_scope: object,
    subscription_id: str,
) -> str | None:
    normalized = _scope_key(gap_scope)
    if not normalized or not subscription_id:
        return None
    subscription_scope = (
        f"/subscriptions/{subscription_id}".lower()
    )
    if normalized == subscription_scope:
        return "subscription-path"
    if "/" in normalized:
        return None
    raw_tokens = normalized.split(",")
    if any(not token.strip() for token in raw_tokens):
        return None
    tokens = [
        token.strip().lower()
        for token in raw_tokens
    ]
    subscription_pattern = re.compile(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        flags=re.IGNORECASE,
    )
    if (
        len(set(tokens)) != len(tokens)
        or not all(
            subscription_pattern.fullmatch(token)
            for token in tokens
        )
        or subscription_id not in tokens
    ):
        return None
    return "bare-subscription" if len(tokens) == 1 else "batch"


def _exact_coverage_gap(
    finding: dict,
    context: dict,
    component: str,
) -> dict | None:
    scopes = {
        _scope_key(finding.get("scope")),
        _scope_key(finding.get("resource_id")),
    }
    if component.casefold() == "azure policy states":
        subscription_id = _finding_subscription_id(
            finding
        )
        matches = [
            gap
            for gap in context.get("coverage_gaps", []) or []
            if str(gap.get("component") or "").casefold()
            == component.casefold()
            and _policy_states_gap_scope_kind(
                gap.get("scope"),
                subscription_id,
            )
            is not None
        ]
    else:
        matches = [
            gap
            for gap in context.get("coverage_gaps", []) or []
            if str(gap.get("component") or "").casefold()
            == component.casefold()
            and _scope_key(gap.get("scope")) in scopes
        ]
    return matches[0] if len(matches) == 1 else None


def _normalize_category(value: object) -> str:
    return "".join(
        character
        for character in str(value or "").lower()
        if character.isalnum()
    )


def _human_list(values: list[str]) -> str:
    clean = [
        str(value)
        for value in values
        if value is not None and str(value)
    ]
    if not clean:
        return "none"
    if len(clean) == 1:
        return clean[0]
    if len(clean) == 2:
        return f"{clean[0]} and {clean[1]}"
    return ", ".join(clean[:-1]) + f", and {clean[-1]}"


def _strip_guidance_fragment(
    value: object,
    fragment: object,
) -> str:
    text = " ".join(str(value or "").split())
    target = " ".join(str(fragment or "").split())
    if not text or not target:
        return text
    while target in text:
        text = " ".join(text.replace(target, " ").split())
    return text


def _unique_guidance_texts(values: list[object]) -> list[str]:
    result = []
    seen = set()
    for value in values:
        text = " ".join(str(value or "").split())
        key = text.casefold()
        if not text or key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result


def _duration_display(seconds: object) -> str:
    try:
        numeric = float(seconds)
    except (TypeError, ValueError):
        return "reported"
    if numeric % 3600 == 0:
        return f"{int(numeric / 3600)} hour(s)"
    if numeric % 60 == 0:
        return f"{int(numeric / 60)} minute(s)"
    return f"{numeric:g} second(s)"


_LOG_CATEGORY_LABELS = {
    "DeveloperPortalAuditLogs": "Developer portal audit logs (DeveloperPortalAuditLogs)",
    "GatewayLogs": "Gateway logs (GatewayLogs)",
    "GatewayLlmLogs": "Gateway language model logs (GatewayLlmLogs)",
    "GatewayMCPLogs": "Gateway MCP logs (GatewayMCPLogs)",
    "AmlOnlineEndpointTrafficLog": "Endpoint traffic logs (AmlOnlineEndpointTrafficLog)",
    "AmlOnlineEndpointEventLog": "Endpoint event logs (AmlOnlineEndpointEventLog)",
    "OperationLogs": "Operation logs (OperationLogs)",
    "Audit": "Audit logs (Audit)",
    "AuditLogs": "Directory audit logs (AuditLogs)",
    "SignInLogs": "Interactive user sign-ins (SignInLogs)",
    "NonInteractiveUserSignInLogs": (
        "Non-interactive user sign-ins "
        "(NonInteractiveUserSignInLogs)"
    ),
    "ServicePrincipalSignInLogs": (
        "Service-principal sign-ins "
        "(ServicePrincipalSignInLogs)"
    ),
    "ManagedIdentitySignInLogs": (
        "Managed-identity sign-ins "
        "(ManagedIdentitySignInLogs)"
    ),
    "Administrative": (
        "Administrative Activity Log events "
        "(Administrative)"
    ),
    "Security": "Security Activity Log events (Security)",
    "Policy": "Policy Activity Log events (Policy)",
    "RequestResponse": (
        "request/response metadata (RequestResponse)"
    ),
    "AzureOpenAIRequestUsage": (
        "Azure OpenAI request usage "
        "(AzureOpenAIRequestUsage)"
    ),
    # AIxSec descriptive labels, not official Azure display names; the exact
    # Azure category name stays in parentheses for lookup.
    "ManagedNetworkEvent": (
        "Managed network events (ManagedNetworkEvent)"
    ),
    "Trace": "Diagnostic traces (Trace)",
}


def _category_label(value: object) -> str:
    text = str(value or "")
    label = _category_friendly(text)
    return f"{label} ({text})" if label else text


def _category_list(values: list) -> str:
    return _human_list(
        [_category_label(value) for value in values]
    )


def _category_friendly(value: object) -> str | None:
    """Customer-facing name of an Azure log category, when one is defined."""
    text = str(value or "")
    key = next((name for name in _LOG_CATEGORY_LABELS if name.casefold() == text.casefold()), text)
    label = _LOG_CATEGORY_LABELS.get(key)
    suffix = f" ({key})"
    if label and label.endswith(suffix):
        return label[: -len(suffix)]
    return None


def _event_count_text(value: object) -> str:
    return f"{value:,}" if type(value) is int else str(value)


def _plain_category(value: object) -> str:
    """Category name for running text: the readable label alone, in sentence case
    when it is an ordinary phrase, or the Azure name when no label exists."""
    text = _category_friendly(value) or str(value or "")
    words = text.split(" ")
    if (
        len(words) > 1
        and words[0][:1].isupper()
        and words[0][1:].islower()
        and words[1][:1].islower()
    ):
        return text[0].lower() + text[1:]
    return text


def _plain_alternatives(values: list) -> str:
    names = list(dict.fromkeys(_plain_category(value) for value in values))
    if len(names) < 3:
        return " or ".join(names)
    return ", ".join(names[:-1]) + f", or {names[-1]}"


# Category roles exactly as the source's Security logging evidence classifies them.
_CATEGORY_ROLE_FIELDS = (
    ("required_security_categories", "required"),
    ("recommended_security_categories", "recommended"),
    ("operational_categories", "operational"),
    ("optional_categories", "optional"),
)


def _route_key(
    source: object,
    setting: object,
    destination: object,
) -> tuple[str, str, str]:
    """Join key for a route: its source (as the existing route-by-source join
    uses), diagnostic setting and destination; short setting ids stay per source."""
    def norm(value: object) -> str:
        return str(value or "").strip().rstrip("/").casefold()

    return _scope_key(source), norm(setting), norm(destination)


def _finding_source(finding: dict) -> object:
    return finding.get("resource_id") or finding.get("scope")


def _route_category_roles(
    findings: list[dict],
) -> dict[tuple[str, str, str], dict[str, str]]:
    """Category roles per (source, diagnostic setting, destination), taken only
    from the Security logging finding of that source that reports that destination."""
    roles_by_route: dict[tuple[str, str, str], dict[str, str]] = {}
    for finding in findings:
        if finding.get("control") != "Security logging":
            continue
        data = _first_observed_data(finding)
        roles: dict[str, str] = {}
        for key, role in _CATEGORY_ROLE_FIELDS:
            values = data.get(key)
            for value in values if isinstance(values, list) else []:
                name = str(value or "").strip()
                if name and _category_key(name) not in roles:
                    roles[_category_key(name)] = role
        if not roles:
            continue
        for destination in data.get("enabled_log_destinations", []) or []:
            if not isinstance(destination, dict):
                continue
            key = _route_key(
                _finding_source(finding),
                destination.get("setting_id"),
                destination.get("destination"),
            )
            if all(key):
                roles_by_route.setdefault(key, roles)
    return roles_by_route


def _route_source_missing(
    findings: list[dict],
) -> dict[tuple[str, str, str], list[str]]:
    """Required log types that no setting on the route's source sends, per
    (source, diagnostic setting, destination). The scanner confirms these only
    from complete settings evidence."""
    missing_by_route: dict[tuple[str, str, str], list[str]] = {}
    for finding in findings:
        if finding.get("control") != "Security logging":
            continue
        data = _first_observed_data(finding)
        values = data.get("missing_security_categories")
        missing = [
            str(value).strip()
            for value in (values if isinstance(values, list) else [])
            if str(value or "").strip()
        ]
        if not missing:
            continue
        for destination in data.get("enabled_log_destinations", []) or []:
            if not isinstance(destination, dict):
                continue
            key = _route_key(
                _finding_source(finding),
                destination.get("setting_id"),
                destination.get("destination"),
            )
            if all(key):
                missing_by_route.setdefault(key, missing)
    return missing_by_route


def _role_label(entry: dict) -> str:
    """Category name for running text with its classified role, e.g.
    'diagnostic traces (Trace; optional)'; the exact Azure name stays in parentheses."""
    category = str(entry.get("category") or "")
    role = entry.get("role")
    if _category_friendly(category):
        return f"{_plain_category(category)} ({category}{'; ' + role if role else ''})"
    return f"{category} ({role})" if role else category


def _role_list(entries: list[dict]) -> str:
    return _human_list([_role_label(entry) for entry in entries])


def _log_records_text(value: object) -> str:
    noun = "matching log record" if value == 1 else "matching log records"
    return f"{_event_count_text(value)} {noun}"


def _destination_summary(destination: dict) -> str:
    destination_type = str(
        destination.get("destination_type")
        or destination.get("type")
        or "destination"
    )
    destination_value = (
        destination.get("destination")
        or destination.get("resource_id")
        or destination.get("workspace_id")
    )
    name = _resource_tail(destination_value)
    return (
        f"{destination_type} {name}"
        if name != "not reported"
        else destination_type
    )


def _settings_summary(destinations: list[dict]) -> str:
    summaries = []
    seen = set()
    for destination in destinations:
        setting_name = _resource_tail(
            destination.get("setting_id")
        )
        categories = destination.get("categories") or []
        category_text = (
            _category_list(categories)
            if categories
            else "configured logs"
        )
        summary = (
            f"setting {setting_name}: {category_text} to "
            f"{_destination_summary(destination)}"
        )
        if summary in seen:
            continue
        seen.add(summary)
        summaries.append(summary)
    return _human_list(summaries)


def _customer_missing_label(finding: dict) -> str:
    route_label = str(
        (
            finding.get("guidance", {})
            or {}
        ).get(
            "customer_route_missing_label"
        )
        or ""
    )
    if route_label:
        return route_label
    return {
        "FAIL": "Gap",
        "UNKNOWN": "Could not check",
        "REVIEW": "Needs verification",
        "INFO": "No matching records",
        "PASS": "Found",
        "NOT_APPLICABLE": "Not applicable",
    }.get(
        str(finding.get("status") or ""),
        "Observed",
    )


def _policy_customer_decision(
    finding: dict,
    data: dict,
    *,
    include_policy_state_limit: bool = True,
) -> tuple[str, str]:
    decision = str(
        data.get("decision_state") or ""
    ).upper()
    complete = data.get("policy_state_complete") is True
    would_deny = data.get("would_deny")

    def with_state_limit(
        result: str,
        action: str,
    ) -> tuple[str, str]:
        if complete or not include_policy_state_limit:
            return result, action
        return (
            result
            + " Current compliance could not be checked because Azure Policy "
            "States evidence is incomplete.",
            action
            + " Repeat only the scoped Policy States query if "
            "current compliance must be verified.",
        )

    if would_deny is True or decision in {
        "CONFIGURED_UNIVERSAL_DENY",
        "CONFIGURED_RESTRICTIVE_DENY",
    }:
        return with_state_limit(
            "An effective create-time deny is configured for this scenario.",
            "Keep the effective constraint and verify its exact assignment "
            "scope, parameters, exclusions, exemptions, and enforcement mode.",
        )
    if decision == "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE":
        return with_state_limit(
            "A Deny assignment is configured, but applicable exemptions "
            "could not be read; effective blocking is not confirmed.",
            "Complete only the exemption evidence at the exact assignment "
            "scope before changing the Deny assignment.",
        )
    if decision == "CONFIGURED_NOT_ENFORCED":
        traces = [
            item
            for item in data.get("traces", []) or []
            if isinstance(item, dict)
        ]
        effects = {
            str(
                item.get("effect")
                or item.get("base_effect")
                or ""
            ).lower()
            for item in traces
        }
        if "audit" in effects:
            return (
                "An Audit policy is assigned with DoNotEnforce. Audit records "
                "or marks non-compliance but never blocks creation; "
                "DoNotEnforce also prevents the Audit effect during create or "
                "update.",
                "Decide whether the baseline needs audit visibility or a "
                "blocking control. To audit, use enforcement mode Default; to "
                "block, use an approved Deny effect with enforcement enabled. "
                "Enabling enforcement alone leaves Audit non-blocking.",
            )
        if "disabled" in effects:
            return (
                "The matching policy effect is Disabled, so the assignment "
                "does not evaluate or block this scenario.",
                "Confirm the approved baseline; choose the required effect and "
                "enforcement mode through policy change control.",
            )
        return (
            "A matching policy is configured with enforcement disabled "
            "(DoNotEnforce), so it does not block creation.",
            "Confirm whether the approved baseline requires enforcement; if "
            "so, enable it through policy change control after reviewing "
            "exemptions and impact.",
        )
    if decision == "DENY_EFFECT_WITH_NO_RESTRICTION":
        return (
            "A Deny effect is configured, but its retained conditions or "
            "parameters do not restrict this scenario.",
            "Review the policy conditions and parameter values; correct them "
            "through policy change control only if the approved baseline "
            "requires this restriction.",
        )
    if decision == "CONFIGURED_TARGETED_DENY":
        return with_state_limit(
            "A targeted Deny is configured for the retained target; coverage "
            "outside that target is not implied.",
            "Review the target selectors, parameters, exclusions, exemptions, "
            "and enforcement mode.",
        )
    if decision in {
        "NON_BLOCKING_CONTROL_ONLY",
        "CONFIGURED_NON_BLOCKING",
    }:
        return (
            "An Audit or other supporting policy is configured; it records or "
            "assists the scenario but does not block creation.",
            "Keep the supporting control unless the approved baseline requires "
            "a blocking policy; document that decision.",
        )
    if decision == "NO_EVIDENCE_OPTIONAL_CONTROL":
        return with_state_limit(
            (
                "No matching policy was found for this optional control."
                if complete
                else "No matching optional policy assignment was found."
            ),
            "Confirm whether the approved baseline requires this optional "
            "assignment; add it only when required.",
        )
    if decision == "NO_DENY_EVIDENCE":
        return with_state_limit(
            (
                "No effective Deny was found in the complete readable policy "
                "evidence."
                if complete
                else "No matching Deny assignment was found."
            ),
            "Confirm whether the approved baseline requires a Deny; add one "
            "only when required.",
        )
    if decision == "NO_RESTRICTIVE_DENY_EVIDENCE":
        return with_state_limit(
            (
                "No effective restrictive Deny was found in the complete "
                "readable policy evidence."
                if complete
                else "No matching restrictive Deny assignment was found."
            ),
            "Confirm whether the approved baseline requires a restrictive "
            "Deny; add one only when required.",
        )
    if would_deny is False:
        return with_state_limit(
            "Readable policy evidence shows this scenario is not blocked at "
            "creation time.",
            "Compare the non-blocking result with the approved baseline; "
            "change policy only if a create-time block is required.",
        )
    return (
        "The effective policy outcome could not be established from the "
        "retained evidence.",
        "Complete the unresolved policy-assignment evidence before changing "
        "policy.",
    )


def _record_count(
    count: object,
    subject: object,
) -> str:
    value = count if type(count) is int else "unreported"
    noun = "record" if value == 1 else "records"
    return f"{value} {subject} {noun}"


def _route_plan_reason(
    item: dict,
) -> tuple[str, str]:
    category = _category_label(
        item.get("category")
        or "unreported category"
    )
    state = str(
        item.get("state") or ""
    ).upper()
    candidates = [
        str(value)
        for value in item.get(
            "candidates",
            [],
        )
        or []
        if str(value).strip()
    ]
    missing = [
        str(value)
        for value in item.get(
            "missing_tables",
            [],
        )
        or []
        if str(value).strip()
    ]
    skipped = [
        value
        for value in item.get(
            "skipped_tables",
            [],
        )
        or []
        if isinstance(value, dict)
    ]
    tables = _human_list(
        candidates
        or missing
        or [
            str(value.get("name"))
            for value in skipped
            if value.get("name")
        ]
    )
    if state == "SOURCE_ID_NOT_DOCUMENTED":
        return (
            (
                f"{category}: {tables or 'the mapped table'} does not expose "
                "a source ML workspace identifier"
            ),
            (
                f"Use approved source-specific evidence for {category}; do "
                "not retry this aggregate or change logging until the table "
                "documents a source identifier."
            ),
        )
    if state == "SOURCE_TYPE_CATEGORY_MISMATCH":
        return (
            (
                f"{category}: the saved source-type/category mapping did not "
                "match this route's resource type"
            ),
            (
                f"Verify the current source type and advertised category for "
                f"{category} before changing the setting."
            ),
        )
    if state == "REPORTED_TABLE_MODE_MISMATCH":
        return (
            (
                f"{category}: the saved destination mode did not match "
                f"{tables or 'the mapped table'}"
            ),
            (
                f"Verify the current diagnostic-setting mode and mapping for "
                f"{category}; do not select a different table from this saved "
                "mismatch alone."
            ),
        )
    if state == "NO_DOCUMENTED_RESOURCE_SPECIFIC_TABLE":
        return (
            (
                f"{category}: the saved check retained no resource-specific "
                "table mapping"
            ),
            (
                f"Confirm the current published mapping for {category} before "
                "changing logging; do not ask the customer to choose a table "
                "from this older snapshot."
            ),
        )
    if state == "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY":
        return (
            f"{category}: not in the published category contract",
            (
                f"Confirm {category} against the resource's advertised "
                "categories and Microsoft documentation before changing the "
                "setting."
            ),
        )
    if state == "TABLE_NOT_FOUND":
        return (
            f"{category}: mapped table {tables} was absent from the workspace inventory",
            (
                f"After normal approved {category} activity, refresh the "
                f"workspace table inventory once; repair the existing route "
                f"only if {tables} should exist and remains absent."
            ),
        )
    if state == "TABLE_PLAN_UNSUPPORTED":
        table_plans = _human_list(
            [
                (
                    f"{value.get('name')} "
                    f"({value.get('plan') or 'unreported'} plan)"
                )
                for value in skipped
                if value.get("name")
            ]
            or candidates
        )
        return (
            f"{category}: mapped table {table_plans} was not queried because of its plan",
            (
                f"Use approved non-billed or manual evidence for {category}; "
                "do not change the table plan solely to satisfy AIxSec."
            ),
        )
    if state == "UNMAPPED_CATEGORY":
        return (
            f"{category}: no documented table mapping was retained",
            (
                f"Confirm the supported mapping for {category} before "
                "changing logging; do not ask the customer to choose a table."
            ),
        )
    return (
        (
            f"{category}: eligible table {tables} was not queried"
            if tables
            else f"{category}: no eligible table query was recorded"
        ),
        (
            f"Run the exact eligible table check for {category} once; do not "
            "duplicate the setting or infer a permission denial."
        ),
    )


# Route outcomes without a per-category result: the destination, the settings
# read or the aggregate query failed as a whole, so the route result is the answer.
_ROUTE_LEVEL_OUTCOMES = {
    "DESTINATION_UNREADABLE",
    "DIAGNOSTIC_SETTINGS_PARTIAL",
    "QUERY_INCOMPLETE",
    "INVALID_TABLE_PROVENANCE",
    "MALFORMED_COUNTS",
    "ROWS_UNAVAILABLE",
}


def _category_key(value: object) -> str:
    """The scanner's category equivalence (whitespace removed, then casefolded)."""
    return re.sub(r"\s+", "", str(value or "")).casefold()


def _route_category_breakdown(
    data: dict,
    roles: dict | None = None,
) -> list[dict]:
    """One entry per configured log category with what this route check established.

    States use only the scanner's recorded per-category facts: positive counts
    (SEEN), valid zero rows (ZERO), shared-table results without a category field
    (SHARED_TABLE, with shared_result ROWS or a table-level ZERO), unqueried
    category plans or unrecorded queries (NOT_CHECKED), and categories that a
    completed query covered without a matching row (NONE_SEEN). Route-level
    failures have no per-category result. Categories match by the scanner's
    equivalence and keep their saved spelling. A role is attached only when the
    matched Security logging evidence classifies the category.
    """
    roles = {
        _category_key(name): role
        for name, role in (roles if isinstance(roles, dict) else {}).items()
    }
    outcome = data.get("route_outcome")
    outcome = outcome if isinstance(outcome, dict) else {}
    decision = str(outcome.get("decision") or "")
    plans = {
        _category_key(item.get("category")): item
        for item in data.get("unqueried_category_plans", []) or []
        if isinstance(item, dict)
        and str(item.get("category") or "").strip()
    }
    if (
        not decision
        or decision in _ROUTE_LEVEL_OUTCOMES
        or (decision == "QUERY_NOT_ATTEMPTED" and not plans)
    ):
        return []

    def names(key: str) -> list[str]:
        return [
            str(value).strip()
            for value in data.get(key, []) or []
            if str(value).strip()
        ]

    # Saved spelling per equivalent category, in configured order.
    configured: dict[str, str] = {}
    for name in names("effective_attribution_categories") or [
        *names("enabled_categories"),
        *names("resolved_group_categories"),
    ]:
        configured.setdefault(_category_key(name), name)
    query_plans = data.get("category_query_plans")
    query_plans = {
        _category_key(name): plan
        for name, plan in (query_plans if isinstance(query_plans, dict) else {}).items()
    }
    candidate_map = data.get("category_table_candidates")
    candidate_map = {
        _category_key(name): tables
        for name, tables in (candidate_map if isinstance(candidate_map, dict) else {}).items()
    }
    table_owners: dict[str, set[str]] = {}
    for owner, plan in query_plans.items():
        if not isinstance(plan, dict):
            continue
        for table in [
            *(plan.get("queried_tables", []) or []),
            *(plan.get("candidates", []) or []),
        ]:
            key = str(table).strip().casefold()
            if key:
                table_owners.setdefault(key, set()).add(owner)
    for owner, tables in candidate_map.items():
        for table in tables if isinstance(tables, list) else []:
            key = str(table).strip().casefold()
            if key:
                table_owners.setdefault(key, set()).add(owner)
    counts: dict[str, int] = {}
    count_tables: dict[str, list[str]] = {}
    spelled: dict[str, str] = {}
    table_rows: dict[str, int] = {}
    for row in outcome.get("category_counts", []) or []:
        if not isinstance(row, dict):
            continue
        category = str(row.get("category") or "").strip()
        count = row.get("event_count")
        if not category or type(count) is not int or count < 0:
            continue
        key = _category_key(category)
        table = str(row.get("source_table") or "").strip()
        if (
            table
            and key == _category_key(table)
            and key not in configured
        ):
            # A row without a category field is labelled by its table; credit it
            # only when that table maps to exactly one configured category.
            owners = table_owners.get(table.casefold(), set()) & set(configured)
            if len(owners) != 1:
                table_rows[table] = table_rows.get(table, 0) + count
                continue
            key = next(iter(owners))
        spelled.setdefault(key, category)
        counts[key] = counts.get(key, 0) + count
        tables = count_tables.setdefault(key, [])
        if table and table not in tables:
            tables.append(table)
    for key, name in [
        *spelled.items(),
        *((key, str(item.get("category")).strip()) for key, item in plans.items()),
        *((_category_key(name), name) for name in names("unverified_enabled_categories")),
    ]:
        configured.setdefault(key, name)
    zero = {_category_key(name) for name in names("zero_enabled_categories")}
    shared = {_category_key(name) for name in names("shared_table_unverified_categories")}
    shared_positive = {
        str(row.get("source_table") or "").strip().casefold()
        for row in outcome.get("shared_table_counts", []) or []
        if isinstance(row, dict)
        and type(row.get("event_count")) is int
        and row["event_count"] > 0
    }
    shared_zero = {
        str(row.get("SourceTable") or "").strip().casefold()
        for row in data.get("shared_table_zero_rows", []) or []
        if isinstance(row, dict) and str(row.get("SourceTable") or "").strip()
    }
    completed = (
        data.get("query_completed") is True
        and str(data.get("query_state") or "").upper() == "COMPLETED"
        and data.get("query_partial") is not True
    )
    queried_route_tables = {
        str(value).strip().casefold()
        for value in data.get("queried_route_tables", []) or []
        if str(value).strip()
    }
    ambiguous = data.get("route_attribution_ambiguous") is True
    entries: list[dict] = []
    for key, category in configured.items():
        plan = query_plans.get(key)
        plan = plan if isinstance(plan, dict) else {}
        candidates = candidate_map.get(key)
        candidates = candidates if isinstance(candidates, list) else []
        queried = [
            str(value)
            for value in plan.get("queried_tables", []) or []
            if str(value).strip()
        ] or [
            # Without a per-category plan, a category counts as checked only when
            # one of its own candidate tables is among the tables actually queried.
            str(value)
            for value in candidates
            if str(value).strip().casefold() in queried_route_tables
        ]
        entry: dict = {
            "category": category,
            "label": _category_friendly(category),
        }
        role = roles.get(key)
        if role:
            entry["role"] = role
        if counts.get(key, 0) > 0:
            entry.update(
                state="SEEN",
                event_count=counts[key],
                tables=count_tables.get(key) or queried,
            )
            if ambiguous:
                entry["attribution"] = "AMBIGUOUS"
        elif key in plans or not (
            key in shared or key in zero or completed
        ):
            plan_item = plans.get(key) or {
                "category": category,
                "candidates": plan.get("candidates") or [],
            }
            fact, step = _route_plan_reason(plan_item)
            prefix = f"{_category_label(plan_item.get('category'))}: "
            entry.update(
                state="NOT_CHECKED",
                reason=fact[len(prefix):] if fact.startswith(prefix) else fact,
                step=step,
            )
        elif key in shared:
            tables = {
                str(value).strip().casefold()
                for value in [*queried, *candidates]
                if str(value).strip()
            }
            # A table-level 0 is never a 0 for each category sharing that table.
            zero_only = (
                not tables & shared_positive
                and bool(tables & shared_zero or (shared_zero and not shared_positive))
            )
            entry.update(
                state="SHARED_TABLE",
                shared_result="ZERO" if zero_only else "ROWS",
                tables=queried
                or sorted(
                    {
                        *(str(row.get("source_table")) for row in outcome.get("shared_table_counts", []) or [] if isinstance(row, dict) and row.get("source_table")),
                        *(str(row.get("SourceTable")) for row in data.get("shared_table_zero_rows", []) or [] if isinstance(row, dict) and row.get("SourceTable")),
                    },
                    key=str.casefold,
                ),
            )
        elif key in zero:
            entry.update(state="ZERO", event_count=0, tables=queried)
            if ambiguous:
                entry["attribution"] = "AMBIGUOUS"
        elif queried:
            entry.update(state="NONE_SEEN", tables=queried)
        else:
            entry.update(state="NOT_RECORDED", tables=[])
        entries.append(entry)
    for table, count in table_rows.items():
        entries.append(
            {
                "category": None,
                "label": None,
                "state": "TABLE_ROWS",
                "event_count": count,
                "tables": [table],
            }
        )
    return entries


def _route_found_text(breakdown: list[dict], period: str) -> str:
    """What reached the workspace, decision first and without record counts.

    Required status is stated only from classified categories; ambiguous
    attribution never becomes a delivery claim for this setting.
    """
    typed = [entry for entry in breakdown if entry.get("category")]
    found = [entry for entry in typed if entry["state"] == "SEEN"]
    sentences: list[str] = []
    if any(entry.get("attribution") == "AMBIGUOUS" for entry in typed):
        if found:
            sentences.append(
                f"Records for {_role_list(found)} reached the workspace during "
                f"{period}, but were not attributed to this setting."
            )
    else:
        required = [entry for entry in typed if entry.get("role") == "required"]
        unconfirmed = [entry for entry in required if entry["state"] != "SEEN"]
        if unconfirmed:
            sentences.append(
                "Required logs were not confirmed for "
                f"{_role_list([{'category': entry['category']} for entry in unconfirmed])}."
            )
        if found:
            total = len(typed)
            noun = "type" if total == 1 else "types"
            lead = (
                f"The enabled log {noun} had" if total == 1
                else f"All {total} enabled log types had" if len(found) == total
                else f"Of the {total} enabled log types, {len(found)} had"
            )
            # Every required type was received: say so once, the role labels mark which.
            including = (
                "" if not required or unconfirmed
                else ", including the required type" if len(required) == 1
                else f", including all {len(required)} required types"
            )
            sentences.append(
                f"{lead} matching records during {period}{including}: {_role_list(found)}."
            )
    tables = [
        entry["tables"][0]
        for entry in breakdown
        if entry["state"] == "TABLE_ROWS" and entry.get("tables")
    ]
    if tables:
        sentences.append(
            f"{_human_list(tables)} also received rows without a category "
            f"field during {period}; they were not attributed to a log type."
        )
    return " ".join(sentences)


def _route_counts_text(breakdown: list[dict], counts: list) -> str:
    """Matching log records per Azure category, for the technical reading only."""
    items = [
        f"{entry['category']}: {_event_count_text(entry['event_count'])}"
        for entry in breakdown
        if entry["state"] == "SEEN"
    ] + [
        f"{entry['tables'][0]} rows without a category field: "
        f"{_event_count_text(entry['event_count'])}"
        for entry in breakdown
        if entry["state"] == "TABLE_ROWS" and entry.get("tables")
    ]
    if not items:
        items = [
            f"{row.get('category')}: {_event_count_text(row.get('event_count'))}"
            for row in counts
            if isinstance(row, dict)
        ]
    return "; ".join(items)


def _quiet_route_steps(
    quiet: list[dict], period: str, destination: str = "", source: str = "this source",
) -> tuple[str, list[str], list[dict]]:
    """Follow-up for enabled log types whose completed check found no matching records.

    Names every such type with its own step. A complete no-match alone never
    indicates a setting change: the activity may not have occurred, so the type
    is checked for this source, destination and period only if it was expected.
    Returns the summary sentence, one step per type and one decision line per type.
    """
    where = f" in {destination}" if destination else ""
    categories = list(dict.fromkeys(str(entry["category"]) for entry in quiet))
    named = _human_list([
        f"{_plain_category(name)} ({name})" if _category_friendly(name) else name
        for name in categories
    ])
    one = len(categories) == 1
    summary = (
        f"{named[:1].upper() + named[1:]} " + ("is" if one else "are")
        + f" enabled but had no records during {period}. This is not a configuration gap: "
        "the feature might not have been used. No setting change is needed; check "
        + ("that log type" if one else "each of them")
        + f" for {source}{where} only if you expected that activity."
    )
    steps: list[str] = []
    lines: list[dict] = []
    for entry in quiet:
        name = str(entry["category"])
        if name not in categories:
            continue
        categories.remove(name)
        place = f" in {entry['destination']}" if entry.get("destination") else where
        check = (
            f"Enabled, no records during {period}: the feature might not have been used. "
            f"No setting change is needed. If you expected {_plain_category(name)}, "
            f"check this log type for {source}{place}."
        )
        friendly = _category_friendly(name)
        steps.append(f"{_category_label(name)}: {_lead_lower(check)}")
        lines.append(_line(check, friendly or name, name))
    # The summary is the first step; a single type needs no repeated per-type step.
    return summary, [summary, *(steps if len(steps) > 1 else [])], lines


def _route_quiet_steps(finding: dict) -> tuple[str, list[str], list[dict]] | None:
    """Per-type quiet follow-up for a route finding, from its own retained category breakdown."""
    guidance = finding.get("guidance", {}) or {}
    quiet = [
        entry for entry in guidance.get("customer_route_categories") or []
        if isinstance(entry, dict) and entry.get("category") and entry.get("state") == "NONE_SEEN"
    ]
    if not quiet:
        return None
    data = _first_observed_data(finding)
    lookback = data.get("lookback_days") or guidance.get("customer_route_lookback_days")
    period = f"the last {lookback} days" if lookback is not None else "the saved report window"
    workspace = _resource_tail(data.get("workspace_id") or guidance.get("customer_route_workspace"))
    return _quiet_route_steps(quiet, period, f"workspace {workspace}" if workspace else "")


def _route_type_actions(
    breakdown: list[dict], period: str, destination: str = "",
) -> list[dict]:
    """One next-action line per enabled log type a route check did not confirm, each for its own state.

    Quiet types get the quiet follow-up; measured zeros, shared-table results,
    unrecorded and unattempted checks keep their own reason and step, so the
    quiet explanation is never applied to a type that was not checked.
    """
    typed = [entry for entry in breakdown if entry.get("category")]
    if any(entry.get("attribution") == "AMBIGUOUS" for entry in typed):
        return []
    order = ("NONE_SEEN", "ZERO", "SHARED_TABLE", "NOT_RECORDED", "NOT_CHECKED")
    rest = sorted(
        (entry for entry in typed if entry["state"] in order),
        key=lambda entry: order.index(entry["state"]),
    )
    quiet = {
        line["id"]: line
        for line in _quiet_route_steps(
            [entry for entry in rest if entry["state"] == "NONE_SEEN"], period, destination,
        )[2]
    } if any(entry["state"] == "NONE_SEEN" for entry in rest) else {}
    lines: list[dict] = []
    for entry in rest:
        name = str(entry["category"])
        state = entry["state"]
        if state == "NONE_SEEN":
            lines.append(quiet[name])
            continue
        if state == "ZERO":
            text = (
                f"0 records measured during {period}. Confirm that normal approved activity generates "
                f"{_plain_category(name)}, then repeat the measured check; do not change logging from a 0 count alone."
            )
        elif state == "SHARED_TABLE" and entry.get("shared_result") == "ZERO":
            tables = _human_list(list(entry.get("tables") or [])) or "the shared table"
            text = (
                f"A table-level 0 was measured for {tables}; no 0 is inferred for this log type. "
                "Confirm expected activity before treating it as a delivery issue."
            )
        elif state == "SHARED_TABLE":
            text = (
                "Rows reached a shared table that does not identify the log type. Keep the shared-table "
                "evidence; no logging change is indicated."
            )
        elif state == "NOT_RECORDED":
            text = (
                "No per-category check was recorded. Have the AIxSec operator rerun the route check "
                "for this log type; no logging change is indicated."
            )
        else:
            reason = str(entry.get("reason") or "no per-category check was recorded").rstrip(".")
            step = str(entry.get("step") or "Have the AIxSec operator rerun the route check for this log type.")
            text = f"Not checked: {_lead_lower(reason)}. {step}"
        friendly = _category_friendly(name)
        lines.append(_line(text, friendly or name, name))
    return lines


def _route_type_actions_for(finding: dict) -> list[dict]:
    """Per-type next actions for a route finding from its own saved route evidence.

    Uses the same breakdown as customer_route_categories, but keeps each
    unchecked type's own step, which the stored copy omits.
    """
    guidance = finding.get("guidance", {}) or {}
    data = _first_observed_data(finding)
    breakdown = _route_category_breakdown(data, guidance.get("customer_route_category_roles"))
    if not breakdown:
        return []
    lookback = data.get("lookback_days") or guidance.get("customer_route_lookback_days")
    period = f"the last {lookback} days" if lookback is not None else "the saved report window"
    workspace = _resource_tail(data.get("workspace_id") or guidance.get("customer_route_workspace"))
    return _route_type_actions(breakdown, period, f"workspace {workspace}" if workspace else "")


def _identity_quiet_steps(data: dict, period: str) -> tuple[str, list[str], list[dict]] | None:
    """Per-type quiet follow-up for Entra categories whose completed tenant query found no matches."""
    quiet = []
    for category, item in (data.get("category_ingestion") or {}).items():
        places = [
            _destination_summary(dest) for dest in item.get("destinations") or []
            if dest.get("status") == "NO_RECENT_EXACT_ROWS"
        ]
        if places:
            quiet.append({"category": category, "destination": _human_list(places)})
    return _quiet_route_steps(quiet, period, source="the active tenant") if quiet else None


def _route_unconfirmed_text(
    breakdown: list[dict], period: str = "the saved report window", destination: str = "",
) -> tuple[list[str], list[str]]:
    """Sentences and next steps for the categories a route check did not confirm."""
    groups: dict[str, list[dict]] = {}
    for entry in breakdown:
        if entry.get("category"):
            groups.setdefault(entry["state"], []).append(entry)
    facts: list[str] = []
    steps: list[str] = []

    def names(state: str) -> list[str]:
        return [entry["category"] for entry in groups[state]]

    if groups.get("NONE_SEEN"):
        facts.append(
            f"No matching records were found for {_role_list(groups['NONE_SEEN'])}. {QUIET_EXPLANATION}"
        )
        steps.append(_quiet_route_steps(groups["NONE_SEEN"], period, destination)[0])
    if groups.get("ZERO"):
        unattributed = any(
            entry.get("attribution") == "AMBIGUOUS" for entry in groups["ZERO"]
        )
        facts.append(
            "0 matching log records were measured for "
            f"{_role_list(groups['ZERO'])}"
            + (
                "; overlapping settings prevent attributing this result to "
                "this setting."
                if unattributed
                else "."
            )
        )
        steps.append(
            "Confirm that normal approved activity generates "
            f"{_plain_alternatives(names('ZERO'))}, then repeat the measured "
            "check; do not change logging from a 0 count alone."
        )
    if groups.get("NOT_RECORDED"):
        facts.append(
            "No per-category check was recorded for "
            f"{_role_list(groups['NOT_RECORDED'])}."
        )
        steps.append(
            "Have the AIxSec operator rerun the route check for "
            f"{_plain_alternatives(names('NOT_RECORDED'))}; no logging change "
            "is indicated."
        )
    shared_rows = [
        entry
        for entry in groups.get("SHARED_TABLE", [])
        if entry.get("shared_result") != "ZERO"
    ]
    shared_zero = [
        entry
        for entry in groups.get("SHARED_TABLE", [])
        if entry.get("shared_result") == "ZERO"
    ]
    if shared_rows:
        facts.append(
            f"Rows for {_role_list(shared_rows)} reached a shared "
            "table that does not identify the log type, so they were not "
            "counted per log type."
        )
        steps.append(
            "Retain the shared-table evidence; do not change healthy logging "
            "because the shared table has no category field."
        )
    if shared_zero:
        tables = _human_list(
            list(
                dict.fromkeys(
                    table for entry in shared_zero for table in entry.get("tables") or []
                )
            )
        ) or "the shared table"
        facts.append(
            f"A table-level 0 was measured for {tables}, which does not "
            f"identify the log type; no 0 is inferred for {_role_list(shared_zero)}."
        )
        steps.append(
            "Confirm expected activity before treating the table-level zero as "
            "a delivery issue; do not infer a zero for each mapped log type or "
            "change logging from this zero alone."
        )
    for entry in breakdown:
        if entry["state"] != "NOT_CHECKED":
            continue
        facts.append(
            f"AIxSec did not check {_role_label(entry)}: {entry['reason']}."
        )
        if entry.get("step") and entry["step"] not in steps:
            steps.append(entry["step"])
    return facts, steps


def _route_steps_clause(steps: list[str]) -> str:
    """Join route next steps into one clause list, so the lead sentence carries every step."""
    clauses = []
    for step in steps:
        text = str(step).strip().rstrip(".")
        if re.match(r"[A-Z][a-z]", text):
            text = text[0].lower() + text[1:]
        if text and text not in clauses:
            clauses.append(text)
    return "; ".join(clauses)


def _shared_route_customer_decision(
    data: dict,
    *,
    setting: str,
    workspace: str,
    period: str,
) -> tuple[str, str, str, str, str] | None:
    outcome = data.get(
        "route_outcome",
        {},
    ) or {}
    decision = str(
        outcome.get("decision") or ""
    )
    exact_counts = [
        row
        for row in outcome.get(
            "category_counts",
            [],
        )
        or []
        if isinstance(row, dict)
    ]
    shared_counts = [
        row
        for row in outcome.get(
            "shared_table_counts",
            [],
        )
        or []
        if isinstance(row, dict)
    ]
    shared_zero_tables = sorted(
        {
            str(
                row.get("SourceTable")
                or ""
            ).strip()
            for row in data.get(
                "shared_table_zero_rows",
                [],
            )
            or []
            if isinstance(row, dict)
            and str(
                row.get("SourceTable")
                or ""
            ).strip()
        },
        key=str.casefold,
    )
    plans = [
        item
        for item in data.get(
            "unqueried_category_plans",
            [],
        )
        or []
        if isinstance(item, dict)
    ]
    relevant = bool(
        shared_counts
        or shared_zero_tables
        or plans
        or decision
        in {
            "SHARED_TABLE_ONLY",
            "SHARED_TABLE_ZERO",
            "SHARED_TABLE_WITH_UNQUERIED_CATEGORIES",
        }
    )
    if not relevant:
        return None
    intentional_plan_skip = (
        data.get(
            "query_not_attempted_due_to_table_plan"
        )
        is True
    )
    query_state = str(
        data.get("query_state") or ""
    ).upper()
    query_gaps = [
        item
        for item in data.get(
            "query_gap_details",
            [],
        )
        or []
        if isinstance(item, dict)
    ]
    blocking_decisions = {
        "DESTINATION_UNREADABLE",
        "DIAGNOSTIC_SETTINGS_PARTIAL",
        "INVALID_TABLE_PROVENANCE",
        "MALFORMED_COUNTS",
        "POSITIVE_AMBIGUOUS",
        "QUERY_INCOMPLETE",
        "ROWS_UNAVAILABLE",
        "ZERO_AMBIGUOUS",
    }
    def is_blocking_gap(
        item: dict,
    ) -> bool:
        error_code = str(
            item.get("error_code")
            or ""
        ).strip().upper()
        if (
            intentional_plan_skip
            and error_code
            in {
                "NO_ELIGIBLE_ANALYTICS_TABLES",
                "NO_SUPPORTED_TABLE",
            }
        ):
            return False
        return bool(
            item.get("http_status")
            in {
                401,
                403,
            }
            or error_code
        )

    has_blocking_gap = any(
        is_blocking_gap(item)
        for item in query_gaps
    )
    has_malformed_rows = any(
        isinstance(
            data.get(field_name),
            list,
        )
        and bool(data.get(field_name))
        for field_name in (
            "malformed_count_rows",
            "shared_table_malformed_count_rows",
            "invalid_provenance_rows",
        )
    )
    if (
        decision in blocking_decisions
        or data.get(
            "diagnostic_settings_partial"
        )
        is True
        or data.get("query_partial")
        is True
        or query_state
        in {
            "FAILED",
            "PARTIAL",
        }
        or has_blocking_gap
        or has_malformed_rows
        or data.get(
            "route_attribution_ambiguous"
        )
        is True
        or (
            query_state
            == "NOT_ATTEMPTED"
            and not intentional_plan_skip
        )
        or (
            data.get("query_attempted")
            is False
            and not intentional_plan_skip
        )
        or (
            str(
                data.get(
                    "destination_status"
                )
                or ""
            ).upper()
            not in {
                "",
                "INCLUDED",
            }
        )
    ):
        return None

    # The customer text names types, tables and states only; the evidence text
    # carries the same facts with their record counts.
    observations: list[str] = []
    evidence_notes: list[str] = []
    breakdown = _route_category_breakdown(data)
    if breakdown:
        found = [
            (entry["category"], entry.get("tables") or [], entry.get("event_count"))
            for entry in breakdown
            if entry["state"] == "SEEN"
        ]
        loose = [
            (entry["tables"][0], entry.get("event_count"))
            for entry in breakdown
            if entry["state"] == "TABLE_ROWS" and entry.get("tables")
        ]
    else:
        found, loose = [], []
        for row in exact_counts:
            table = str(row.get("source_table") or "").strip()
            category = str(row.get("category") or "").strip()
            if table and category.casefold() == table.casefold():
                loose.append((table, row.get("event_count")))
            elif category:
                found.append((category, [table] if table else [], row.get("event_count")))
    if found:
        observations.append(
            "Exact category evidence: records were found for "
            + _human_list(
                [
                    _role_label({"category": category})
                    + (f" in {_human_list(tables)}" if tables else "")
                    for category, tables, _ in found
                ]
            )
            + "."
        )
        evidence_notes.append(
            "Exact category evidence: "
            + _human_list(
                [
                    _record_count(count, _human_list(tables) or "matching")
                    + f" for {_category_label(category)}"
                    for category, tables, count in found
                ]
            )
            + "."
        )
    if loose:
        observations.append(
            f"{_human_list([table for table, _ in loose])} also received rows "
            "without a category field; they were not attributed to a log type."
        )
        evidence_notes.append(
            "Rows without a category field: "
            + _human_list([_record_count(count, table) for table, count in loose])
            + "."
        )
    if shared_counts:
        tables = _human_list(
            [
                str(row.get("source_table") or "unreported table")
                for row in shared_counts
            ]
        )
        observations.append(f"Rows reached {tables} at {workspace}.")
        evidence_notes.append(
            _human_list(
                [
                    _record_count(
                        row.get("event_count"),
                        row.get("source_table") or "unreported table",
                    )
                    for row in shared_counts
                ]
            )
            + f" reached {workspace}."
        )
    if shared_zero_tables:
        zero_text = (
            _human_list([_record_count(0, table) for table in shared_zero_tables])
            + f" were measured at {workspace}."
        )
        observations.append(zero_text)
        evidence_notes.append(zero_text)
    common: list[str] = []
    shared_categories = (
        [
            _category_label(value)
            for value in (
                data.get(
                    "shared_table_unverified_categories"
                )
                or data.get(
                    "effective_attribution_categories"
                )
                or data.get(
                    "resolved_group_categories"
                )
                or []
            )
            or []
        ]
        if (
            shared_counts
            or shared_zero_tables
        )
        else []
    )
    if shared_categories:
        shared_tables = _human_list(
            [
                str(
                    row.get(
                        "source_table"
                    )
                )
                for row in shared_counts
                if row.get(
                    "source_table"
                )
            ]
            or shared_zero_tables
        )
        common.append(
            f"{shared_tables or 'The shared table'} does not separate "
            f"{_human_list(shared_categories)}."
        )
    latest_event = str(
        data.get(
            "shared_table_latest_event_timestamp"
        )
        or ""
    )
    latest_arrival = str(
        data.get(
            "shared_table_latest_arrival_timestamp"
        )
        or ""
    )
    if latest_event or latest_arrival:
        timestamps = []
        if latest_event:
            timestamps.append(
                f"latest event {latest_event}"
            )
        if latest_arrival:
            timestamps.append(
                f"latest arrival {latest_arrival}"
            )
        common.append(
            "Table-level timestamps: "
            + ", ".join(timestamps)
            + "."
        )
    plan_facts = []
    plan_states: dict[
        str,
        list[str],
    ] = {}
    for item in plans:
        fact, _ = (
            _route_plan_reason(item)
        )
        if fact not in plan_facts:
            plan_facts.append(fact)
        state = str(
            item.get("state") or ""
        ).upper()
        plan_states.setdefault(
            state,
            [],
        ).append(
            _category_label(
                item.get("category")
                or "unreported category"
            )
        )
    if plan_facts:
        common.append(
            "Unresolved category checks: "
            + "; ".join(plan_facts)
            + "."
        )

    def observed(notes: list[str]) -> str:
        return (
            f"Configured: setting {setting} sends logs to workspace {workspace}. "
            f"Observed during {period}: "
            + " ".join(notes + common)
            + (
                " The unresolved table-plan/source-attribution state is not "
                "evidence that logging is missing or access was denied."
                if plan_facts
                else ""
            )
        )

    result = observed(observations)
    evidence_result = observed(evidence_notes)
    actions = []
    if shared_counts:
        actions.append(
            "Retain the observed table-level evidence; do not change healthy "
            "logging or select another table because the shared table lacks "
            "a category discriminator."
        )
    if shared_zero_tables:
        actions.append(
            "Confirm expected activity before treating the table-level zero "
            "as a delivery issue; do not infer a zero for each mapped category "
            "or change logging from this zero alone."
        )
    if plan_states:
        all_plan_categories = list(
            dict.fromkeys(
                category
                for categories in plan_states.values()
                for category in categories
            )
        )
        category_text = _human_list(
            all_plan_categories
        )
        if set(plan_states) == {
            "SOURCE_ID_NOT_DOCUMENTED"
        }:
            actions.append(
                f"Use approved source-specific evidence for {category_text} "
                "until the mapped table documents a source identifier; do "
                "not retry this aggregate or change logging."
            )
        elif set(plan_states).issubset(
            {
                "REPORTED_TABLE_MODE_MISMATCH",
                "SOURCE_TYPE_CATEGORY_MISMATCH",
            }
        ):
            actions.append(
                f"Verify the current source type, advertised category and "
                f"diagnostic table mode for {category_text} before changing "
                "the setting."
            )
        elif set(plan_states).issubset(
            {
                "NO_DOCUMENTED_RESOURCE_SPECIFIC_TABLE",
                "UNMAPPED_CATEGORY",
                "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY",
            }
        ):
            actions.append(
                f"Confirm the current published mapping and advertised "
                f"category for {category_text}; do not ask the customer to "
                "choose a table from this saved result."
            )
        elif set(plan_states) == {
            "TABLE_NOT_FOUND"
        }:
            actions.append(
                f"After normal approved activity, refresh the workspace table "
                f"inventory once for {category_text}; repair the existing "
                "route only if the expected table remains absent."
            )
        elif set(plan_states) == {
            "TABLE_PLAN_UNSUPPORTED"
        }:
            actions.append(
                f"Use approved non-billed or manual evidence for "
                f"{category_text}; do not change the table plan solely for "
                "AIxSec."
            )
        elif set(plan_states).issubset(
            {
                "NOT_QUERIED",
                "QUERY_NOT_ATTEMPTED",
            }
        ):
            actions.append(
                f"Run the exact eligible table check once for {category_text}; "
                "do not duplicate the setting or infer a permission denial."
            )
        else:
            actions.append(
                f"Use the listed reason for {category_text} to verify the "
                "current mapping, mode or source attribution once; do not "
                "change healthy logging or choose a table from this result."
            )
    action = (
        f"Keep setting {setting}. "
        + " ".join(actions)
    )
    limit = (
        "Shared-table counts establish only source/table/destination traffic; "
        "they do not prove individual categories. Mapping, source-identifier, "
        "table-mode, table-inventory and plan limits are not access denials "
        "or proof that logging is missing."
    )
    if shared_zero_tables and not shared_counts:
        label = "Shared-table zero"
    elif shared_counts:
        label = (
            "Observed logs · category detail unavailable"
        )
    elif set(plan_states) == {
        "SOURCE_ID_NOT_DOCUMENTED"
    }:
        label = (
            "Source identification unavailable"
        )
    elif set(plan_states).intersection(
        {
            "REPORTED_TABLE_MODE_MISMATCH",
            "SOURCE_TYPE_CATEGORY_MISMATCH",
        }
    ):
        label = "Route mapping mismatch"
    else:
        label = "Category table unavailable"
    return label, result, action, limit, evidence_result


def _sentinel_route_compact_decision(
    finding: dict,
) -> tuple[str, str]:
    """Compact route decision; when the route's source has required log types that
    no setting sends, that export gap leads and the delivery advice covers only
    the log types this route sends."""
    result, action = _sentinel_route_compact_core(finding)
    texts = _source_missing_texts(finding.get("guidance", {}) or {})
    if texts is None:
        return result, action
    gap, fix, listed = texts
    # Blocked outcomes fall back to the already scoped full text; never repeat the gap or fix.
    summary = result if result.startswith(gap) else f"{gap} {result}"
    if action.startswith(fix):
        return summary, action
    decision = str(
        (_first_observed_data(finding).get("route_outcome") or {}).get("decision")
        or ""
    )
    scoped = _source_missing_action(fix, listed)
    if decision == "POSITIVE_EXACT":
        return summary, scoped
    return summary, f"{scoped} For the log types this route sends: {_lead_lower(action)}"


def _sentinel_route_compact_core(
    finding: dict,
) -> tuple[str, str]:
    data = _first_observed_data(finding)
    guidance = finding.get("guidance", {}) or {}
    full_result = str(
        guidance.get("concrete_result")
        or "Open Details for the retained route result."
    )
    full_action = str(
        guidance.get("first_action")
        or finding.get("recommendation")
        or "Keep the existing route and assign a fresh scoped check."
    )
    outcome = data.get("route_outcome") or {}
    decision = str(outcome.get("decision") or "")
    setting = _resource_tail(
        data.get("diagnostic_setting_id")
        or data.get("setting_id")
    )
    workspace = _resource_tail(
        data.get("workspace_id")
        or guidance.get("customer_route_workspace")
    )
    lookback = (
        data.get("lookback_days")
        or guidance.get("customer_route_lookback_days")
    )
    period = (
        f"the last {lookback} days"
        if lookback is not None
        else "the saved report window"
    )
    counts = outcome.get("category_counts") or []
    breakdown = _route_category_breakdown(
        data,
        guidance.get("customer_route_category_roles"),
    )
    unconfirmed_facts, unconfirmed_steps = _route_unconfirmed_text(
        breakdown, period, f"workspace {workspace}" if workspace else ""
    )
    counted = [
        row.get("category") for row in counts if isinstance(row, dict)
    ]
    found_text = _route_found_text(breakdown, period) or (
        f"Logs were found during {period} for {_category_list(counted)}."
    )
    seen_list = _role_list(
        [entry for entry in breakdown if entry["state"] == "SEEN"]
    ) or _category_list(counted)
    if finding.get("status") == "INFO":
        quiet = [entry for entry in breakdown if entry["state"] == "NONE_SEEN"]
        return (
            _quiet_route_report(setting, f"workspace {workspace}", period, breakdown, decision),
            _quiet_route_steps(quiet, period, f"workspace {workspace}" if workspace else "")[0] if quiet else QUIET_ACTION,
        )
    unverified = [
        str(value)
        for value in data.get(
            "unverified_enabled_categories",
            [],
        )
        or []
    ]
    unqueried = [
        str(item.get("category"))
        for item in data.get(
            "unqueried_category_plans",
            [],
        )
        or []
        if isinstance(item, dict)
        and item.get("category")
    ]
    unverified_all = list(
        dict.fromkeys([*unverified, *unqueried])
    )
    zero_measured = [
        str(value)
        for value in data.get(
            "zero_enabled_categories",
            [],
        )
        or []
    ]
    zero_unmeasured = [
        str(value)
        for value in data.get(
            "zero_unverified_enabled_categories",
            [],
        )
        or []
    ]
    configured_categories = [
        *(data.get("enabled_categories") or []),
        *[
            f"{value} category group"
            for value in data.get(
                "enabled_category_groups",
                [],
            )
            or []
        ],
    ]
    configured_text = _category_list(
        configured_categories
    )
    shared_decision = (
        _shared_route_customer_decision(
            data,
            setting=setting,
            workspace=workspace,
            period=period,
        )
    )
    if shared_decision is not None:
        _, result, action, _, _ = (
            shared_decision
        )
        return result, action
    if guidance.get(
        "customer_route_legacy_apim_match"
    ) is True:
        return (
            f"Setting {setting} sends APIM logs to workspace {workspace}; "
            f"source activity was observed during {period}, but the saved scan "
            "did not retain the destination mode or per-category attribution.",
            "Keep the existing setting; have the AIxSec operator run a fresh "
            "APIM route check that records the destination mode and each "
            "configured category result.",
        )
    if decision == "POSITIVE_EXACT":
        return (
            f"Setting {setting} sends logs to workspace {workspace}. "
            f"{found_text}",
            "Keep the existing setting; logs were found for the listed log "
            "types, so no change to these exports is indicated. Repeat the "
            "source/category check after a material setting or destination "
            "change.",
        )
    if decision in {
        "POSITIVE_PARTIAL",
        "POSITIVE_WITH_UNQUERIED_CATEGORIES",
    }:
        if unconfirmed_facts:
            return (
                f"Setting {setting} sends logs to workspace {workspace}. "
                f"{found_text} "
                + " ".join(unconfirmed_facts),
                "Keep the existing route; "
                + _route_steps_clause(unconfirmed_steps)
                + ".",
            )
        missing_text = _category_list(
            unverified_all
        )
        return (
            f"Setting {setting} sends logs to workspace {workspace}. "
            f"{found_text} "
            f"{missing_text} were not verified.",
            f"Keep the existing route; have the AIxSec operator recheck "
            f"{missing_text} now at workspace {workspace}.",
        )
    if decision == "POSITIVE_AMBIGUOUS":
        extra = (
            " " + " ".join(unconfirmed_facts)
            if unconfirmed_facts
            else f" {_category_list(unverified_all)} were not verified."
            if unverified_all
            else ""
        )
        return (
            f"At workspace {workspace}, records for {seen_list} were found "
            f"during {period}.{extra} Overlapping settings or category groups "
            "prevent identifying which setting delivered those records.",
            "Keep the existing routes; have the AIxSec operator run separate "
            "source/category checks and resolve the overlapping setting/group "
            "attribution.",
        )
    if decision in {
        "ZERO_EXACT",
        "ZERO_PARTIAL",
        "ZERO_AMBIGUOUS",
    }:
        measured_text = _category_list(
            zero_measured
        )
        extra = (
            f" {_category_list(zero_unmeasured)} were not measured."
            if zero_unmeasured
            else ""
        )
        ambiguity = (
            " Overlapping settings or category groups prevent attributing the "
            "measured zero to one setting."
            if decision == "ZERO_AMBIGUOUS"
            else ""
        )
        action = (
            f"Keep the existing route; have the AIxSec operator recheck "
            f"{_category_list(zero_unmeasured)} now at workspace {workspace}."
            if zero_unmeasured
            else (
                "Keep the existing route; confirm expected activity and have "
                "the AIxSec operator repeat the measured category check."
            )
        )
        return (
            f"Setting {setting} sends logs to workspace {workspace}. 0 "
            f"matching log records were measured for {measured_text} during "
            f"{period}."
            f"{extra}{ambiguity}",
            action,
        )
    if decision == "NO_EXACT_ROWS":
        return (
            f"Setting {setting} routes {configured_text} to workspace "
            f"{workspace}; no matching source/category records were visible "
            f"during {period}. Other workspace traffic was not counted.",
            "Keep the existing route; after normal approved activity, have the "
            "AIxSec operator repeat the exact source/category check.",
        )
    if decision == "QUIET_COMPLETE":
        return (
            f"The completed check for setting {setting} at workspace "
            f"{workspace} returned no aggregate rows during {period}; this was "
            "not a measured zero.",
            "Keep the existing route; confirm expected activity and have the "
            "AIxSec operator repeat the scoped check.",
        )
    if decision == "DESTINATION_UNREADABLE":
        if guidance.get(
            "customer_route_tenant_mismatch"
        ) is True:
            return (
                full_result,
                "Keep the existing export; have the destination tenant's "
                f"authorized operator check {configured_text} at workspace "
                f"{workspace} for {period}.",
            )
        return full_result, full_action
    if decision == "QUERY_INCOMPLETE":
        gap = next(
            (
                item
                for item in data.get(
                    "query_gap_details",
                    [],
                )
                or []
                if isinstance(item, dict)
            ),
            {},
        )
        error_code = (
            str(gap.get("error_code") or "")
            .upper()
            .replace("_", "")
            .replace("-", "")
        )
        if (
            "INVALIDAUTHENTICATIONTOKENTENANT"
            in error_code
            or error_code == "FOREIGNTENANT"
        ):
            return (
                full_result,
                "Keep the existing route; have an authorized operator in the "
                "destination tenant repeat the scoped event check.",
            )
        if gap.get("http_status") == 403:
            required_read = str(
                gap.get("least_privilege_read")
                or "the recorded workspace query read"
            )
            return (
                full_result,
                f"Keep the existing route; have the authorized workspace owner "
                f"repeat the scoped check at workspace {workspace} with "
                f"{required_read}.",
            )
        return full_result, full_action
    return full_result, full_action


def _retention_customer_decision(
    finding: dict,
    data: dict,
    concrete: str,
) -> tuple[str, str]:
    guidance = finding.get("guidance", {}) or {}
    fallback_action = str(
        guidance.get("first_action")
        or finding.get("recommendation")
        or "Complete the retained table evidence before changing retention."
    )
    if data.get("readable") is not True:
        return concrete, fallback_action
    tables = data.get("table_retention")
    if not isinstance(tables, list):
        return (
            "Workspace retention was readable, but the per-table list was "
            "not available; table queryability and total retention were not "
            "established.",
            "Complete the per-table retention read before changing settings.",
        )
    if not tables:
        return (
            "No assessed table-retention rows were returned. Scan "
            "queryability, alert-lookback support, and total retention were "
            "not established.",
            "Complete the per-table retention read before changing settings.",
        )

    scan_gaps = [
        str(value)
        for value in data.get(
            "tables_not_queryable_for_scan_lookback",
            [],
        )
        or []
    ]
    alert_gaps = [
        str(value)
        for value in data.get(
            "tables_not_queryable_for_alert_lookback",
            [],
        )
        or []
    ]
    advisory = [
        str(value)
        for value in data.get(
            "tables_below_advisory_total_retention",
            [],
        )
        or []
    ]
    unresolved = []
    for row in tables:
        if not isinstance(row, dict):
            continue
        if (
            row.get("effective_query_retention_days") is None
            or row.get("effective_total_retention_days") is None
            or bool(row.get("retention_conflicts"))
        ):
            unresolved.append(
                str(row.get("name") or "unnamed table")
            )
    unresolved = list(dict.fromkeys(unresolved))
    partial = data.get("table_collection_partial") is True
    uncertain = partial or bool(unresolved)
    scan_days = data.get("requested_query_lookback_days")
    alert_seconds = data.get("maximum_alert_lookback_seconds")
    parts = []
    if partial:
        parts.append(
            "The table-retention read was partial; only returned tables were "
            "assessed"
        )
    if unresolved:
        parts.append(
            "Retention metadata is unresolved or conflicting for "
            f"{_human_list(unresolved)}"
        )
    if scan_gaps:
        parts.append(
            f"Not queryable for the {scan_days}-day scan: "
            f"{_human_list(scan_gaps)}"
        )
    elif uncertain:
        parts.append(
            "No scan-lookback gap was proven in the returned rows; complete "
            "scan queryability was not established"
        )
    else:
        parts.append(
            f"All assessed tables are queryable for the {scan_days}-day scan "
            "lookback"
        )
    if alert_seconds is None:
        parts.append(
            "No assessed rule lookback was available, so alert queryability "
            "was not evaluated"
        )
    elif alert_gaps:
        parts.append(
            "Not queryable for the longest retained alert lookback: "
            f"{_human_list(alert_gaps)}"
        )
    elif uncertain:
        parts.append(
            "No alert-lookback gap was proven in the returned rows; complete "
            "alert queryability was not established"
        )
    else:
        parts.append(
            "All assessed tables support the retained "
            f"{_duration_display(alert_seconds)} alert lookback"
        )
    if advisory:
        parts.append(
            "Below the separate optional 90-day advisory: "
            f"{_human_list(advisory)}"
        )

    if uncertain:
        action = (
            "Complete the partial or unresolved per-table retention evidence "
            "before changing settings; preserve the listed proven gaps and "
            "advisory comparisons separately."
        )
    elif scan_gaps or alert_gaps:
        action = (
            "Correct queryable retention for the listed scan or alert tables "
            "and verify the affected lookback; treat listed 90-day items as "
            "advisory only."
        )
    elif advisory:
        action = (
            "Compare the listed advisory tables with the approved retention "
            "policy; change them only if the optional 90-day advisory is "
            "required."
        )
    elif alert_seconds is None:
        action = (
            "Establish the applicable alert lookback before claiming alert "
            "retention support; retain the confirmed scan-retention evidence "
            "separately."
        )
    else:
        action = (
            "Keep the current retention settings and recheck after material "
            "workspace or alert changes."
        )
    return ". ".join(parts) + ".", action


def _customer_missing_summary(finding: dict) -> str:
    control = str(finding.get("control") or "")
    status = str(finding.get("status") or "")
    data = _merged_evidence_data(finding)
    guidance = finding.get("guidance", {}) or {}
    concrete = str(
        guidance.get("concrete_result")
        or guidance.get("what_was_observed")
        or finding.get("title")
        or "Open details for the retained result."
    )
    if control in {"RBAC and PIM", "AI data-plane access"}:
        subject = str(
            guidance.get("customer_subject_name")
            or ("(name unavailable)" if guidance.get("customer_subject_id") else "")
            or guidance.get("customer_subject_label")
            or data.get("principal_name")
            or data.get("principal_label")
            or data.get("principal_id")
            or "the principal"
        )
        subject_type = str(
            guidance.get("customer_subject_type")
            or data.get("principal_type_label")
            or data.get("principal_type")
            or "Principal"
        )
        role = str(
            guidance.get("customer_subject_role")
            or data.get("role_name")
            or str(finding.get("title") or "").split(":", 1)[0]
            or "Role"
        )
        scope = str(
            guidance.get("customer_subject_scope")
            or _friendly_scope(
                data.get("assignment_scope")
                or data.get("scope")
                or finding.get("scope")
            )
        )
        if control == "AI data-plane access":
            return (
                f"{role} grants AI data-plane access to {subject_type} "
                f"{subject} at {scope}. Full data actions remain in Details."
            )
        if guidance.get("customer_subject_id") and not guidance.get("customer_subject_name"):
            return f"{subject_type} (name unavailable): {role} at {scope}."
        return concrete
    if control == "Security logging":
        if data.get("source_evidence_complete") is False:
            return concrete
        missing = data.get(
            "missing_security_categories"
        ) or []
        if missing:
            missing_text = _category_list(missing)
            summary = (
                f"{missing_text} are not exported."
            )
            if data.get("enabled_unrouted_categories"):
                return concrete
            setting_count = data.get("setting_count")
            destinations = data.get(
                "enabled_log_destinations"
            ) or []
            if setting_count == 0:
                return summary + " No diagnostic setting exists."
            if destinations:
                return (
                    summary
                    + " The category is not enabled on the existing route. "
                    "Already routed: "
                    + _settings_summary(destinations)
                    + "."
                )
            if isinstance(setting_count, int) and setting_count > 0:
                enabled = {
                    _normalize_category(value)
                    for value in [
                        *(data.get("enabled_categories") or []),
                        *(
                            data.get("enabled_category_groups")
                            or []
                        ),
                    ]
                    if _normalize_category(value)
                }
                missing_keys = {
                    _normalize_category(value)
                    for value in missing
                    if _normalize_category(value)
                }
                if missing_keys.intersection(enabled):
                    return (
                        summary
                        + " The category is enabled, but no destination is "
                        "configured."
                    )
                return (
                    summary
                    + " A diagnostic setting exists, but the category is not "
                    "enabled and no destination is configured."
                )
            return (
                summary
                + " No enabled destination was found; the retained evidence "
                "did not establish whether a setting exists."
            )
        unresolved = (
            data.get("unresolved_required_categories")
            or data.get("required_categories_not_advertised")
            or []
        )
        if unresolved:
            destinations = data.get(
                "enabled_log_destinations"
            ) or []
            groups = data.get(
                "unresolved_category_groups"
            ) or []
            group_text = (
                " The retained "
                f"{_category_list([f'{value} category group' for value in groups])} "
                "membership or "
                "destination evidence did not establish that coverage."
                if groups
                else ""
            )
            unresolved_result = (
                f"Coverage for {_category_list(unresolved)} is unresolved."
                + group_text
            )
            route_result = str(
                guidance.get(
                    "customer_security_route_result"
                )
                or ""
            )
            configured = (
                f"Configured route: {_settings_summary(destinations)}."
                if destinations and not route_result
                else ""
            )
            return " ".join(
                _unique_guidance_texts(
                    [
                        route_result,
                        configured,
                        unresolved_result,
                    ]
                )
            )
        route_result = str(
            guidance.get(
                "customer_security_route_result"
            )
            or ""
        )
        if route_result:
            return route_result
        destinations = data.get(
            "enabled_log_destinations"
        ) or []
        if destinations:
            return (
                f"Configured route: {_settings_summary(destinations)}."
            )
        return concrete
    if control == "Identity logging":
        if (
            data.get("routing_evidence_complete") is not True
            or data.get("settings_partial") is True
            or data.get("settings_readable") is False
        ):
            return concrete
        missing = data.get("missing_categories") or []
        if missing:
            missing_text = _category_list(missing)
            routed = []
            for category, destinations in (
                data.get("category_destinations") or {}
            ).items():
                if category in missing:
                    continue
                for destination in destinations or []:
                    routed.append(
                        f"{_category_label(category)} to "
                        f"{_destination_summary(destination)}"
                    )
            summary = (
                f"{missing_text} "
                "are not exported."
            )
            if routed:
                return (
                    summary
                    + " Already routed: "
                    + _human_list(routed)
                    + "."
                )
            if "zero Microsoft Entra diagnostic settings" in concrete:
                return summary + " No Microsoft Entra diagnostic setting exists."
            return summary
        routed = []
        for category, destinations in (
            data.get("category_destinations") or {}
        ).items():
            for destination in destinations or []:
                routed.append(
                    f"{_category_label(category)} to "
                    f"{_destination_summary(destination)}"
                )
        if routed:
            return (
                "Configured tenant routes: "
                + _human_list(list(dict.fromkeys(routed)))
                + "."
            )
        return concrete
    if control == "MFA and Conditional Access":
        if guidance.get("customer_policy_read_state") in {"UNAVAILABLE", "PARTIAL"}:
            return concrete
        principal = str(
            data.get("principal_label")
            or data.get("principal_id")
            or "The privileged user"
        )
        registered = data.get("is_mfa_registered")
        required = data.get(
            "matching_required_mfa_policy_ids"
        ) or []
        unresolved = data.get("unresolved_policy_ids") or []
        exclusions = sum(
            isinstance(item, dict)
            and item.get("excluded") is True
            for item in data.get("policy_targeting", []) or []
        )
        if (
            data.get("registration_evidence_state")
            == "OBSERVED_VALID"
            and registered is False
        ):
            return (
                f"{principal} is not registered for MFA. Conditional Access "
                "targeting and enforcement still require a separate check."
            )
        if registered is True and unresolved:
            return (
                f"{principal} is MFA-registered and has "
                f"{len(required)} required-MFA policy match(es); "
                f"{len(unresolved)} policy targeting result(s) remain "
                "unresolved."
            )
        if registered is True and not required:
            return (
                f"{principal} is MFA-registered, but no required-MFA policy "
                f"match was retained"
                + (
                    f"; {exclusions} explicit exclusion(s) were observed."
                    if exclusions
                    else "."
                )
            )
        return concrete
    if control == "Sentinel ingestion":
        return str(
            guidance.get(
                "customer_route_compact_result"
            )
            or concrete
        )
    if control == "Cost Management":
        kind = str(data.get("kind") or "").lower()
        name = str(
            data.get("name")
            or finding.get("title")
            or "Cost control"
        )
        reasons = [
            str(value).rstrip(".")
            for value in data.get("reasons", []) or []
            if value is not None and str(value).strip()
        ]
        if kind == "budget":
            return concrete
        if (
            "anomaly" in kind
            or "scheduled" in kind
        ):
            return concrete
        if kind == "budget-coverage":
            return concrete
        if reasons:
            return f"Budget {name}: {_human_list(reasons)}."
        return concrete
    if control == "Sentinel analytics":
        rule_name = re.sub(
            r"^(?:NRT|Scheduled) rule:\s*",
            "",
            str(finding.get("title") or "Analytics rule"),
        )
        failures = data.get("health_failure_count")
        successes = data.get(
            "matching_health_success_count"
        )
        if isinstance(failures, int) and failures > 0:
            return (
                f"{rule_name}: {failures} run(s) failed; "
                f"{successes or 0} succeeded."
            )
        if data.get("enabled") is False:
            return f"{rule_name} is disabled."
        reasons = data.get("evaluation_reasons") or []
        if any(
            "period is shorter than query frequency"
            in str(reason).lower()
            for reason in reasons
        ):
            return (
                f"{rule_name} has a query period shorter than its frequency, "
                "creating a detection gap."
            )
        if isinstance(successes, int):
            return (
                f"{rule_name}: {successes} run(s) succeeded"
                + (
                    "; required input tables were not established."
                    if data.get("input_attribution_state")
                    == "UNRESOLVED"
                    else "."
                )
            )
        return concrete
    if control == "Hosted AI application":
        host = f"{data['default_host']}: " if data.get("default_host") else ""
        return f"{host}{data['ingress']} {data['transport']} {data['relationship_basis']}. Reachability and AI use were not tested."
    if control == "AI gateway relationship":
        if data.get("hosted_app_references") or data.get("policy_indicators"):
            return concrete
        matched = data.get("matched_resource_ids") or []
        if matched:
            return (
                f"APIM metadata matched {len(matched)} exact inventoried AI "
                "resource(s); effective policy/runtime routing remains a "
                "separate check."
            )
        if data.get("complete") is True:
            return (
                "No exact AI backend match was found in the complete retained "
                "APIM metadata. Policy and runtime routing remain outside this "
                "check."
            )
        return (
            "APIM relationship evidence is incomplete; no exact AI backend "
            "match or no-match conclusion was established."
        )
    if control == "Correlated AI risk":
        return concrete
    if control == "Compromised identities":
        principal = str(
            data.get("principal_name")
            or data.get("principal_label")
            or data.get("user_id")
            or ""
        )
        risk_level = str(
            data.get("risk_level") or ""
        )
        risk_state = str(
            data.get("risk_state") or ""
        )
        if principal and (risk_level or risk_state):
            observed = (
                f"{principal} was reported"
                + (
                    f" at {risk_level} risk"
                    if risk_level
                    and risk_level.casefold()
                    not in {"none", "unknown"}
                    else ""
                )
                + (
                    f" with state {risk_state}"
                    if risk_state
                    else ""
                )
            )
            if risk_state.casefold() == "confirmedcompromised":
                return (
                    observed
                    + ". Microsoft Entra reports this state as confirmed "
                    "compromised; AIxSec did not independently verify the "
                    "incident or current account state."
                )
            return (
                observed
                + ". This is an identity-risk signal, not proof of confirmed "
                "compromise."
            )
        codes = [
            str(value).upper()
            for value in data.get("error_codes", []) or []
        ]
        if guidance.get("customer_read_outcome"):
            return concrete
        if any(
            "403" in value or "FORBIDDEN" in value
            for value in codes
        ):
            return (
                "The risky-user read was denied (HTTP 403); current risky "
                "identities were not assessed."
            )
        return concrete
    if control == "Defender for Cloud":
        display_names = [
            str(value)
            for value in data.get("display_names", []) or []
            if str(value).strip()
        ]
        if display_names:
            return (
                "Defender reported unhealthy recommendation(s): "
                + _human_list(display_names)
                + "."
            )
        return concrete
    if control == "Azure Activity Log":
        if data.get("automatic_recording") is True:
            return (
                "Azure records this subscription's Activity Log automatically. "
                "Export to a destination and delivery verification are separate "
                "checks."
            )
        return concrete
    if control == "Sentinel retention":
        return _retention_customer_decision(
            finding,
            data,
            concrete,
        )[0]
    if control == "AI policy guardrails":
        return _policy_customer_decision(
            finding,
            data,
        )[0]
    if control == "Manual AI security assessment":
        return (
            f"Manual verification is required: "
            f"{finding.get('title') or 'application security review'}."
        )
    if status == "UNKNOWN":
        return concrete
    return concrete


def _customer_short_action(finding: dict) -> str:
    control = str(finding.get("control") or "")
    status = str(finding.get("status") or "")
    data = _merged_evidence_data(finding)
    guidance = finding.get("guidance", {}) or {}
    if guidance.get("diagnostic_action"):
        return guidance["diagnostic_action"]
    if status == "INFO" and not guidance.get("customer_route_source_missing"):
        if control == "Sentinel ingestion":
            quiet_steps = _route_quiet_steps(finding)
        elif control == "Identity logging" and data.get("category_ingestion"):
            quiet_steps = _identity_quiet_steps(
                data, guidance.get("diagnostic_window") or "the scan window"
            )
        else:
            quiet_steps = None
        return quiet_steps[0] if quiet_steps else QUIET_ACTION
    if control == "Security logging":
        if data.get("source_evidence_complete") is False:
            return str(
                guidance.get("first_action")
                or "Complete the exact settings/category read before changing "
                "logging."
            )
        unresolved = (
            data.get("unresolved_required_categories")
            or data.get("required_categories_not_advertised")
            or []
        )
        if unresolved:
            groups = data.get(
                "unresolved_category_groups"
            ) or []
            group_text = (
                _category_list(
                    [
                        f"{value} category group"
                        for value in groups
                    ]
                )
                if groups
                else "the configured category group"
            )
            route_action = str(
                guidance.get(
                    "customer_security_route_followup"
                )
                or ""
            )
            unresolved_action = (
                "Keep the existing setting; resolve whether "
                f"{group_text} covers {_category_list(unresolved)}"
                + (
                    f", then {route_action[0].lower()}{route_action[1:]}"
                    if route_action
                    else " and recheck the named destination now."
                )
            )
            return " ".join(
                _unique_guidance_texts(
                    [
                        unresolved_action,
                    ]
                )
            )
        route_action = str(
            guidance.get(
                "customer_security_route_action"
            )
            or ""
        )
        if route_action:
            return route_action
        if data.get("enabled_log_destinations"):
            if guidance.get(
                "customer_has_linked_route_outcome"
            ) is True:
                return (
                    "Keep the existing setting, use the linked route outcome, "
                    "and assign a fresh scoped check after material logging "
                    "changes."
                )
            return (
                "Keep the existing setting and have the AIxSec operator run a "
                "fresh scoped check at its configured destination after "
                "material logging changes."
            )
    if control == "Identity logging":
        if (
            data.get("routing_evidence_complete") is not True
            or data.get("settings_partial") is True
            or data.get("settings_readable") is False
        ):
            return str(
                guidance.get("first_action")
                or "Complete the Microsoft Entra diagnostic-settings read "
                "before changing routes."
            )
    if control == "MFA and Conditional Access":
        if guidance.get("customer_policy_read_state") in {"UNAVAILABLE", "PARTIAL"} or (
            "registration_evidence_state" in data and "matching_required_mfa_policy_ids" not in data
        ):
            return str(guidance.get("first_action") or finding.get("recommendation") or "Verify the registration report.")
        principal = str(
            data.get("principal_label")
            or data.get("principal_id")
            or "the privileged user"
        )
        sign_in = str((guidance.get("customer_sign_in_read") or {}).get("short") or "")
        if (
            data.get("registration_evidence_state")
            == "OBSERVED_VALID"
            and data.get("is_mfa_registered") is False
        ):
            return " ".join(filter(None, [
                f"Enroll {principal} in the required MFA method, then verify "
                "Conditional Access enforcement with a permitted sign-in.",
                sign_in,
            ]))
        return " ".join(filter(None, [
            f"Verify Conditional Access targeting, exclusions, device/risk "
            f"conditions, and a permitted sign-in for {principal}.",
            sign_in,
        ]))
    if control == "Sentinel ingestion":
        return str(
            guidance.get(
                "customer_route_compact_action"
            )
            or guidance.get("first_action")
            or "Keep the existing route and assign a fresh scoped check."
        )
    if control == "Azure Activity Log":
        if data.get("automatic_recording") is True:
            return (
                "Keep built-in Activity Log recording; review export, "
                "retention, and destination delivery only when central "
                "monitoring requires them."
            )
    if control == "Sentinel retention":
        return _retention_customer_decision(
            finding,
            data,
            str(
                guidance.get("concrete_result")
                or guidance.get("what_was_observed")
                or finding.get("title")
                or "Open details for the retained result."
            ),
        )[1]
    if control == "AI network exposure":
        kind = _resource_kind(finding)
        hosts = _service_hosts_text(data)
        if (
            kind == "Search service"
            and data.get("search_ip_rule_count") == 0
            and str(
                data.get("public_network_access") or ""
            ).lower()
            == "enabled"
        ):
            return (
                f"Confirm every authorized Search client{' of ' + hosts if hosts else ''}, then add approved IP "
                "rules or disable public access."
            )
        if status in {"UNKNOWN", "REVIEW"}:
            return str(
                guidance.get("first_action")
                or "Resolve the network evidence and approved client path "
                "before changing access."
            )
        if status == "PASS":
            return (
                "Keep the approved network configuration and recheck client "
                "access after material network changes."
            )
        return (
            f"Confirm authorized client paths{' to ' + hosts if hosts else ''}, then apply the approved service "
            "firewall or private-access restriction."
        )
    if control == "Security monitoring":
        if (
            data.get("activity_log_alert_count") == 0
            and data.get("scheduled_query_rule_count") == 0
        ):
            return (
                "Add the required role, policy, and AI creation alert rules, "
                "or document equivalent central coverage."
            )
    if control == "Hosted AI application" or (
        control == "AI gateway relationship" and (data.get("hosted_app_references") or data.get("policy_indicators"))
    ):
        return guidance["first_action"]
    if control == "AI gateway relationship":
        if data.get("matched_resource_ids"):
            return (
                "Confirm the owning application and exact APIM-to-AI "
                "relationship, then verify policy selection and runtime "
                "traffic separately."
            )
        if data.get("complete") is True:
            return (
                "If an owner expects an AI route, use approved policy "
                "inspection or runtime verification; no access change is "
                "implied."
            )
        return str(
            guidance.get("first_action")
            or "Restore only the named incomplete APIM relationship read."
        )
    if control == "Correlated AI risk":
        signals = [
            str(value).lower()
            for value in data.get("signals", []) or []
        ]
        areas = []
        for area, markers in (
            ("network", ("network", "public", "firewall", "ip rule")),
            ("authentication", ("authentication", "local auth", "key")),
            ("access", ("role", "rbac", "permission")),
            ("logging", ("log", "diagnostic", "telemetry")),
            ("Defender", ("defender", "posture")),
        ):
            if any(
                marker in signal
                for signal in signals
                for marker in markers
            ):
                areas.append(area)
        return (
            f"Open the underlying {_human_list(areas)} findings and complete "
            "their specific actions; do not create a duplicate fix."
            if areas
            else "Open the linked underlying findings and complete their "
            "specific actions."
        )
    if control == "AI policy guardrails":
        return _policy_customer_decision(
            finding,
            data,
        )[1]
    if control in {"RBAC and PIM", "AI data-plane access"}:
        if guidance.get("customer_subject_role") and finding.get("decision"):
            return finding["decision"]["action"][0]["text"]
        role = str(
            guidance.get("customer_subject_role")
            or data.get("role_name")
            or str(finding.get("title") or "").split(":", 1)[0]
            or "the role"
        )
        principal = str(
            guidance.get("customer_subject_label")
            or data.get("principal_name")
            or data.get("principal_label")
            or data.get("principal_id")
            or "the principal"
        )
        scope = _friendly_scope(
            guidance.get("customer_subject_scope")
            or data.get("assignment_scope")
            or data.get("scope")
            or finding.get("scope")
        )
        return (
            f"Review {role} for {principal} at {scope}; narrow or time-limit "
            "the grant only after dependency testing."
        )
    if control == "Cost Management":
        return str(
            guidance.get("first_action")
            or finding.get("recommendation")
            or "Review the cost control with the scoped FinOps owner."
        )
    action = (
        guidance.get("first_action")
        or (guidance.get("next_steps") or [""])[0]
        or finding.get("recommendation")
    )
    return (
        " ".join(str(action or "").split())
        or "Open details and assign the next action."
    )


def _resource_kind(finding: dict, context: dict | None = None) -> str:
    resource_id = _scope_key(_finding_source(finding))
    if "microsoft.search/searchservices" in resource_id:
        return "Search service"
    if (
        "microsoft.cognitiveservices/accounts/" in resource_id
        and "/projects/" in resource_id
    ):
        return "Foundry project"
    if "microsoft.cognitiveservices/accounts" in resource_id:
        resource = (context or {}).get("resource_index", {}).get(resource_id)
        if resource is not None and is_model_account(resource):
            return "Foundry account"
        return "Azure AI Services account"
    if "microsoft.apimanagement/service" in resource_id:
        return "API Management service"
    if "microsoft.costmanagement/scheduledactions" in resource_id:
        return "Cost Management alert rule"
    if "microsoft.machinelearningservices/workspaces" in resource_id:
        if "/onlineendpoints/" in resource_id:
            return "Azure Machine Learning online endpoint"
        return "Azure Machine Learning workspace"
    if resource_id.rstrip("/").count("/") == 2 and resource_id.startswith(
        "/subscriptions/"
    ):
        return "subscription"
    return "Azure resource"


def _set_customer_action(
    finding: dict,
    *,
    result: str,
    action: str,
    steps: list[str],
    closure: str,
    owner: str | None = None,
    destination: str | None = None,
    reason: str | None = None,
    limit: str | None = None,
    if_unmet: str | None = None,
) -> None:
    guidance = finding.setdefault("guidance", {})
    guidance["concrete_result"] = result
    guidance["first_action"] = action
    guidance["next_steps"] = steps
    guidance["closure_evidence"] = closure
    guidance["expected_outcome"] = closure
    if owner:
        guidance["suggested_owner"] = owner
        guidance["responsible_role"] = owner
    if destination:
        guidance["inspect_destination"] = destination
        guidance["where_to_go"] = destination
    if reason:
        guidance["consequence"] = reason
        guidance["why_it_matters"] = reason
    if limit:
        guidance["what_was_not_checked"] = limit
    if if_unmet:
        guidance["if_unmet"] = if_unmet
    finding["recommendation"] = action


def _logging_portal(kind: str) -> str:
    if kind == "subscription":
        return "Subscription > Activity log > Export Activity Logs"
    return f"{kind} > Monitoring > Diagnostic settings"


def _logging_verification(finding: dict, categories: list) -> str:
    data = _first_observed_data(finding)
    tables = data.get("verification_tables") or {}
    names = sorted({table for category in categories for table in tables.get(category) or []})
    table_text = _human_list(names) if names else {
        "subscription": "AzureActivity", "Search service": "AzureDiagnostics",
        "Azure AI Services account": "AzureDiagnostics", "Foundry project": "AzureDiagnostics",
    }.get(_resource_kind(finding), "the configured table")
    period = (finding.get("guidance") or {}).get("diagnostic_window") or "the scan window"
    if finding.get("control") == "Identity logging":
        return (
            f"After relevant activity, check receipt at the destination for {period}. "
            f"In Log Analytics, filter {table_text} by the active tenant's AADTenantId. "
            "An empty window alone is not a failure."
        )
    return (
        f"Verify delivery separately after relevant activity. In Log Analytics, check {table_text} "
        f"for this exact source during {period}, using the table for the setting's mode. "
        "For another destination, verify receipt there. An empty window alone is not a failure."
    )


def _diagnostic_fix(
    finding: dict, data: dict, missing: list, portal: str, owner: str, reason: str,
    destinations: list[dict], setting_count: int | None,
) -> None:
    names = sorted({
        value for value in (
            *[setting.get("name") for setting in data.get("setting_details") or []],
            *[_resource_tail(row.get("setting_id")) for row in destinations if row.get("setting_id")],
        ) if isinstance(value, str) and value.strip()
    }, key=str.casefold)
    exists = bool(names or destinations or setting_count)
    identity = finding.get("control") == "Identity logging"
    if exists:
        edit = (
            f"Edit setting {names[0]} if it is the intended route"
            if len(names) == 1 else "Choose the intended existing setting and select Edit setting"
        )
        setting = "Existing settings: " + _human_list(names) if names else "An existing setting was observed"
    elif setting_count == 0:
        edit = "Add diagnostic setting. Enter a name"
        setting = "Complete read: zero " + ("Microsoft Entra " if identity else "") + "diagnostic settings; no destination"
    else:
        edit = "Edit the intended setting if present; otherwise select Add diagnostic setting"
        setting = "The setting count was not reported"
    target_names = sorted({
        _destination_summary(row) for row in destinations if row.get("destination")
    })
    if not target_names:
        target_names = sorted({
            _destination_summary(row) for item in data.get("setting_details") or []
            for row in item.get("destinations") or []
        })
    destination = "Confirm the intended destination" if target_names else "Choose an approved destination"
    workspace = "For Log Analytics, select Send to Log Analytics workspace, then the subscription and workspace."
    unrouted = {_category_key(name) for name in data.get("enabled_unrouted_categories") or []}
    to_enable = [name for name in missing if _category_key(name) not in unrouted]
    selected = [name for name in missing if _category_key(name) in unrouted]
    category_step = " ".join(filter(None, [
        f"Under Logs, select {_category_list(to_enable)}." if to_enable else "",
        f"Keep {_category_list(selected)} enabled and connect a destination." if selected else "",
    ]))
    listed = _category_list(missing)
    delivery_target = f"{destination}. " + ("" if target_names else workspace + " ") + "Keep other exports and save."
    action = f"{portal} > {edit}. {category_step}"
    guide = finding.setdefault("guidance", {})
    guide["diagnostic_action"] = (
        f"Add {listed} to the intended existing setting. Confirm its destination and save."
        if exists and not selected and target_names else f"{edit}. {category_step} {destination} and save."
    )
    verify = "Reopen the setting and rerun AIxSec. Confirm the required types and destination."
    delivery = _logging_verification(finding, missing)
    selection = category_step
    if identity and len(to_enable) > 1 and not selected:
        selection = f"Under Logs, select the {len(to_enable)} missing audit and sign-in types."
    guide["diagnostic_steps"] = [
        f"{portal} > {edit}.",
        selection,
        delivery_target,
        verify,
        delivery,
    ]
    _set_customer_action(
        finding,
        result=f"{setting}. " + (f"Observed destinations: {_human_list(target_names)}. " if target_names else "")
        + f"Missing required export: {listed}."
        + (f" Enabled without a destination: {_category_list(selected)}." if selected else ""),
        action=action, steps=[action, delivery_target, verify, delivery],
        closure=f"Configuration: {listed} routed to the intended destination. {delivery}",
        owner=owner, destination=portal, reason=reason,
        limit="A setting proves configuration only, not delivery, retention or alerting.",
    )


def _quiet_route_report(
    setting: str, destination: str, period: str, breakdown: list[dict], decision: str,
    *, configuration: str = "",
) -> str:
    quiet = [row for row in breakdown if row["state"] == "NONE_SEEN"]
    seen = [row for row in breakdown if row["state"] == "SEEN"]
    typed = [row for row in breakdown if row.get("category")]
    received = _route_found_text(breakdown, period) if seen else ""
    query = "The query returned no aggregate rows. " if decision == "QUIET_COMPLETE" else ""
    if received and quiet and len(seen) + len(quiet) == len(typed):
        remainder = (
            f"The remaining enabled log type had no matching records: {_role_list(quiet)}. " if len(quiet) == 1
            else f"The other {len(quiet)} had no matching records: {_role_list(quiet)}. "
        )
    else:
        remainder = f"No matching records were found for {_role_list(quiet) or 'the checked log types'}. "
    return (
        (configuration or f"Setting {setting} to {destination}.") + " "
        + (received + " " if received else f"During {period}: ")
        + query + remainder
        + f"This is not a measured zero. {QUIET_EXPLANATION}"
    )


def _security_route_outcome_decision(
    route_finding: dict,
    *,
    setting_name: str,
    destination_label: str,
    category_text: str,
    source_missing: list[str] | None = None,
) -> tuple[str, str, str]:
    data = _first_observed_data(route_finding)
    guidance = route_finding.get("guidance", {}) or {}
    outcome = data.get("route_outcome") or {}
    decision = str(outcome.get("decision") or "")
    lookback = (
        data.get("lookback_days")
        or guidance.get("customer_route_lookback_days")
    )
    period = (
        f"the last {lookback} days"
        if lookback is not None
        else "the saved report window"
    )
    configuration = (
        f"Setting {setting_name} exports {category_text} to "
        f"{destination_label}."
    )
    counts = outcome.get("category_counts") or []
    breakdown = _route_category_breakdown(
        data,
        guidance.get("customer_route_category_roles"),
    )
    unconfirmed_facts, unconfirmed_steps = _route_unconfirmed_text(
        breakdown, period, destination_label
    )
    counted = [
        row.get("category") for row in counts if isinstance(row, dict)
    ]
    found_text = _route_found_text(breakdown, period) or (
        f"Logs were found during {period} for {_category_list(counted)}."
    )
    seen_list = _role_list(
        [entry for entry in breakdown if entry["state"] == "SEEN"]
    ) or _category_list(counted)
    unverified = list(
        dict.fromkeys(
            [
                *(
                    data.get(
                        "unverified_enabled_categories",
                        [],
                    )
                    or []
                ),
                *[
                    item.get("category")
                    for item in data.get(
                        "unqueried_category_plans",
                        [],
                    )
                    or []
                    if isinstance(item, dict)
                    and item.get("category")
                ],
            ]
        )
    )
    shared_decision = (
        _shared_route_customer_decision(
            data,
            setting=setting_name,
            workspace=destination_label,
            period=period,
        )
    )
    if shared_decision is not None:
        _, fact, action, limit, _ = (
            shared_decision
        )
        return fact, action, limit
    if route_finding.get("status") == "INFO":
        fact = _quiet_route_report(setting_name, destination_label, period, breakdown, decision,
                                   configuration=configuration if "category group" in category_text else "")
        quiet = [entry for entry in breakdown if entry["state"] == "NONE_SEEN"]
        followup = _quiet_route_steps(quiet, period, destination_label)[0] if quiet else QUIET_ACTION
    elif decision == "POSITIVE_EXACT":
        fact = f"{configuration} {found_text}"
        followup = (
            "No change to these exports is indicated; repeat the exact "
            "source/category check after a material setting or destination "
            "change."
        )
    elif decision in {
        "POSITIVE_PARTIAL",
        "POSITIVE_WITH_UNQUERIED_CATEGORIES",
    }:
        missing_text = _category_list(
            unverified
        )
        fact = (
            f"{configuration} {found_text} "
            + (
                " ".join(unconfirmed_facts)
                if unconfirmed_facts
                else f"{missing_text} were not verified."
            )
        )
        followup = (
            _route_steps_clause(unconfirmed_steps)[:1].upper()
            + _route_steps_clause(unconfirmed_steps)[1:]
            + "."
            if unconfirmed_steps
            else (
                f"Have the AIxSec operator recheck {missing_text} now at "
                f"{destination_label}."
            )
        )
    elif decision == "POSITIVE_AMBIGUOUS":
        extra = (
            " " + " ".join(unconfirmed_facts)
            if unconfirmed_facts
            else f" {_category_list(unverified)} were not verified."
            if unverified
            else ""
        )
        fact = (
            f"{configuration} Records for {seen_list} were found during "
            f"{period}.{extra} Overlapping settings or category groups prevent "
            "attributing those records to this setting."
        )
        followup = (
            "Have the AIxSec operator run separate source/category checks now "
            "to resolve the setting/group attribution."
        )
    elif decision in {
        "ZERO_EXACT",
        "ZERO_PARTIAL",
        "ZERO_AMBIGUOUS",
    }:
        measured = _category_list(
            data.get(
                "zero_enabled_categories",
                [],
            )
            or []
        )
        unmeasured_values = data.get(
            "zero_unverified_enabled_categories",
            [],
        ) or []
        unmeasured = (
            f" {_category_list(unmeasured_values)} were not measured."
            if unmeasured_values
            else ""
        )
        attribution = (
            " Overlapping settings or groups prevent assigning that measured "
            "zero to one setting."
            if decision == "ZERO_AMBIGUOUS"
            else ""
        )
        fact = (
            f"{configuration} 0 matching log records were measured for "
            f"{measured} during {period}.{unmeasured}{attribution}"
        )
        followup = (
            "Confirm expected activity and repeat the exact measured-category "
            "check; do not change logging from zero alone."
        )
    elif decision == "NO_EXACT_ROWS":
        fact = (
            f"{configuration} No matching source/category records were visible "
            f"during {period}; other destination traffic was not counted."
        )
        followup = (
            "After normal approved activity, repeat the exact source/category "
            "check; repair the existing route only if expected records remain "
            "absent."
        )
    elif decision == "QUIET_COMPLETE":
        fact = (
            f"{configuration} The completed check returned no aggregate rows "
            f"during {period}; this was not a measured zero."
        )
        followup = (
            "Confirm expected activity and repeat the scoped check; do not "
            "change logging from an empty aggregate result alone."
        )
    elif decision == "DESTINATION_UNREADABLE":
        tenant_mismatch = guidance.get(
            "customer_route_tenant_mismatch"
        ) is True
        reason = str(
            data.get("destination_reason") or ""
        ).rstrip(".")
        if tenant_mismatch:
            fact = (
                f"{configuration} The destination could not be checked during "
                f"{period} because the scan used a different Azure tenant."
            )
            followup = (
                "Have an authorized operator in the destination tenant repeat "
                "the exact source/category check."
            )
        else:
            fact = (
                f"{configuration} The destination was unreadable during "
                f"{period}"
                + (
                    f": {reason}."
                    if reason
                    else "."
                )
            )
            followup = (
                "Have the destination owner resolve the recorded destination "
                "issue and repeat the exact source/category check."
            )
    elif decision == "QUERY_INCOMPLETE":
        gap = next(
            (
                item
                for item in data.get(
                    "query_gap_details",
                    [],
                )
                or []
                if isinstance(item, dict)
            ),
            {},
        )
        error_code = (
            str(gap.get("error_code") or "")
            .upper()
            .replace("_", "")
            .replace("-", "")
        )
        reason = str(
            gap.get("reason")
            or outcome.get("summary")
            or "The query did not complete."
        ).rstrip(".")
        if (
            "INVALIDAUTHENTICATIONTOKENTENANT"
            in error_code
            or error_code == "FOREIGNTENANT"
        ):
            fact = (
                f"{configuration} During {period}, the check used the wrong "
                "Azure tenant, so matching records were not determined."
            )
            followup = (
                "Have an authorized operator in the destination tenant repeat "
                "the exact source/category check."
            )
        elif gap.get("http_status") == 403:
            fact = (
                f"{configuration} During {period}, Azure denied the exact "
                f"destination query: {reason}."
            )
            required_read = str(
                gap.get("least_privilege_read")
                or "the recorded workspace query read"
            )
            followup = (
                f"Have the authorized destination owner repeat the exact "
                f"source/category check with {required_read}; do not change "
                "logging from the denied read."
            )
        else:
            fact = (
                f"{configuration} During {period}, the destination check did "
                f"not complete: {reason}."
            )
            followup = (
                "Resolve the recorded query or authentication issue and repeat "
                "the exact source/category check; do not infer missing logs or "
                "permissions from this incomplete result."
            )
    elif decision in {
        "ROUTE_TABLES_NOT_QUERIED",
        "INVALID_TABLE_PROVENANCE",
    }:
        fact = (
            f"{configuration} The source/category delivery check did not "
            f"complete during {period}; no arrival conclusion was made."
        )
        followup = (
            "Have the AIxSec operator repeat the exact source/category check "
            "for the retained destination mode; no table selection or logging "
            "change is indicated."
        )
    else:
        fact = (
            f"{configuration} The linked route outcome requires review in "
            "Details; no arrival or missing-log conclusion is made here."
        )
        followup = (
            "Open the linked route evidence and repeat one exact "
            "source/category check before changing logging."
        )
    if source_missing and (decision == "POSITIVE_EXACT" or route_finding.get("status") == "INFO"):
        # The source misses a required log type: keeping these exports is not the whole answer.
        listed = _role_list([{"category": name} for name in source_missing])
        followup = (
            f"After adding required {listed}, verify delivery of {listed} at "
            "the intended destination."
        )
    return (
        fact,
        f"Keep setting {setting_name}; "
        f"{followup[0].lower()}{followup[1:]}",
        followup,
    )


def _security_logging_route_decision(
    finding: dict,
    destinations: list[dict],
    route_findings: list[dict],
) -> tuple[str, str, str, int]:
    finding_data = _first_observed_data(finding)
    enabled_group_keys = {
        _normalize_category(value)
        for value in finding_data.get(
            "enabled_category_groups",
            [],
        )
        or []
    }
    route_index: dict[
        tuple[str, str],
        list[dict],
    ] = {}
    for route_finding in route_findings:
        route_data = _first_observed_data(
            route_finding
        )
        key = (
            _scope_key(
                route_data.get(
                    "diagnostic_setting_id"
                )
                or route_data.get("setting_id")
            ),
            _scope_key(
                route_data.get("workspace_id")
            ),
        )
        if not all(key):
            continue
        route_index.setdefault(key, []).append(
            route_finding
        )

    results = []
    actions = []
    followups = []
    linked_count = 0
    for destination in sorted(
        destinations,
        key=lambda item: (
            _scope_key(item.get("setting_id")),
            _scope_key(
                item.get("workspace_id")
                or item.get("destination")
                or item.get("resource_id")
            ),
        ),
    ):
        setting_id = _scope_key(
            destination.get("setting_id")
        )
        destination_id = _scope_key(
            destination.get("workspace_id")
            or destination.get("destination")
            or destination.get("resource_id")
        )
        matches = (
            route_index.get(
                (setting_id, destination_id),
                [],
            )
            if setting_id and destination_id
            else []
        )
        raw_categories = destination.get(
            "categories"
        ) or []
        categories = [
            (
                f"{category} category group"
                if _normalize_category(category)
                in enabled_group_keys
                else category
            )
            for category in raw_categories
        ]
        configured = _settings_summary(
            [
                {
                    **destination,
                    "categories": categories,
                }
            ]
        )
        setting_name = _resource_tail(
            destination.get("setting_id")
        )
        destination_label = _destination_summary(
            destination
        )
        category_text = _category_list(
            categories or ["configured logs"]
        )
        if len(matches) == 1:
            linked_count += 1
            (
                route_result,
                route_action,
                route_followup,
            ) = _security_route_outcome_decision(
                matches[0],
                setting_name=setting_name,
                destination_label=destination_label,
                category_text=category_text,
                source_missing=[
                    str(value)
                    for value in finding_data.get("missing_security_categories") or []
                    if str(value or "").strip()
                ],
            )
            results.append(route_result)
            actions.append(route_action)
            followups.append(route_followup)
            continue
        if len(matches) > 1:
            results.append(
                f"Configured route: {configured}. Multiple exact route checks "
                "matched this setting and destination, so the delivery result "
                "could not be attributed."
            )
            actions.append(
                f"Keep setting {setting_name}; rerun one exact "
                f"source/setting/destination check for {category_text} at "
                f"{destination_label}. Do not change logging from ambiguous "
                "route attribution."
            )
            followups.append(
                "Rerun one exact source/setting/destination check; do not "
                "change logging from ambiguous route attribution."
            )
            continue
        results.append(
            f"Configured route: {configured}. No source-specific delivery "
            "check was linked to this setting and destination."
        )
        if str(
            destination.get("destination_type")
            or ""
        ).casefold() == "log analytics workspace":
            actions.append(
                f"Keep setting {setting_name}; after normal approved activity, "
                f"have the AIxSec operator check {category_text} for this "
                f"source at {destination_label}. Do not add a duplicate "
                "setting."
            )
            followups.append(
                f"After normal approved activity, have the AIxSec operator "
                f"check {category_text} for this source at "
                f"{destination_label}. Do not add a duplicate setting."
            )
        else:
            actions.append(
                f"Keep setting {setting_name}; have the destination owner "
                f"verify receipt of {category_text} at {destination_label} "
                "using the approved destination-specific method. Do not add a "
                "duplicate setting."
            )
            followups.append(
                f"Have the destination owner verify receipt of "
                f"{category_text} at {destination_label} using the approved "
                "destination-specific method. Do not add a duplicate setting."
            )
    return (
        " ".join(_unique_guidance_texts(results)),
        " ".join(_unique_guidance_texts(actions)),
        " ".join(_unique_guidance_texts(followups)),
        linked_count,
    )


def _enrich_security_logging_action(
    finding: dict,
    context: dict,
) -> None:
    if finding.get("control") != "Security logging":
        return
    data = _first_observed_data(finding)
    required = data.get("required_security_categories") or []
    missing = data.get("missing_security_categories") or []
    unresolved = (
        data.get("unresolved_required_categories")
        or data.get("required_categories_not_advertised")
        or []
    )
    enabled_categories = data.get("enabled_categories") or []
    enabled_groups = data.get("enabled_category_groups") or []
    destinations = data.get("enabled_log_destinations") or []
    configured_summary = _settings_summary(destinations)
    route_findings = context.get(
        "route_findings_by_source",
        {},
    ).get(
        _scope_key(
            finding.get("resource_id")
            or finding.get("scope")
        ),
        [],
    )
    route_findings = [
        item
        for item in route_findings
        if (
            item.get("guidance", {}) or {}
        ).get("concrete_result")
    ]
    destination_keys = [
        (
            _scope_key(destination.get("setting_id")),
            _scope_key(
                destination.get("workspace_id")
                or destination.get("destination")
                or destination.get("resource_id")
            ),
        )
        for destination in destinations
    ]
    if any(setting or workspace for setting, workspace in destination_keys):
        route_findings = [
            item
            for item in route_findings
            if any(
                (
                    not setting
                    or setting
                    == _scope_key(
                        _first_observed_data(item).get(
                            "diagnostic_setting_id"
                        )
                        or _first_observed_data(item).get(
                            "setting_id"
                        )
                    )
                )
                and (
                    not workspace
                    or workspace
                    == _scope_key(
                        _first_observed_data(item).get(
                            "workspace_id"
                        )
                    )
                )
                for setting, workspace in destination_keys
            )
        ]
    route_findings = sorted(
        route_findings,
        key=lambda item: (
            _scope_key(
                _first_observed_data(item).get(
                    "diagnostic_setting_id"
                )
            ),
            _scope_key(
                _first_observed_data(item).get(
                    "workspace_id"
                )
            ),
            str(item.get("finding_id") or ""),
        ),
    )
    (
        compact_route_result,
        compact_route_action,
        compact_route_followup,
        linked_route_count,
    ) = _security_logging_route_decision(
        finding,
        destinations,
        route_findings,
    )
    security_guidance = finding.setdefault(
        "guidance",
        {},
    )
    security_guidance["linked_route_ids"] = [row["finding_id"] for row in route_findings if row.get("finding_id")]
    security_guidance[
        "customer_has_linked_route_outcome"
    ] = linked_route_count > 0
    security_guidance[
        "customer_security_route_result"
    ] = compact_route_result
    security_guidance[
        "customer_security_route_action"
    ] = compact_route_action
    security_guidance[
        "customer_security_route_followup"
    ] = compact_route_followup
    source_complete = (
        data.get("source_evidence_complete") is True
        if "source_evidence_complete" in data
        else bool(
            data.get("readable") is True
            and data.get("settings_partial") is not True
            and data.get("categories_partial") is not True
            and data.get("settings_inventory_well_formed", True)
            and data.get("category_inventory_well_formed", True)
        )
    )
    kind = _resource_kind(finding, context)
    portal = _logging_portal(kind)
    owner = "Service owner and SOC logging owner"
    reason = (
        "Without the required diagnostic categories, the SOC cannot verify "
        "service activity or build reliable detections."
    )
    if not source_complete:
        partial_evidence = bool(
            data.get("settings_partial") is True
            or data.get("categories_partial") is True
        )
        denied_or_unreadable = bool(
            data.get("readable") is False
            or data.get("categories_readable") is False
        )
        malformed_evidence = bool(
            data.get("settings_inventory_well_formed") is False
            or data.get("category_inventory_well_formed") is False
        )
        if partial_evidence:
            incomplete_result = (
                f"{kind} diagnostic-setting or category collection was partial."
            )
        elif denied_or_unreadable:
            incomplete_result = (
                f"{kind} diagnostic settings or supported categories were "
                "not readable."
            )
        elif malformed_evidence:
            incomplete_result = (
                f"{kind} diagnostic-setting or category evidence was malformed."
            )
        else:
            incomplete_result = f"{kind} logging evidence is incomplete."
        if denied_or_unreadable:
            action = (
                f"Restore the exact denied or unreadable configuration read in "
                f"{portal}; do not create or edit a setting until the current "
                "settings are readable."
            )
        elif partial_evidence:
            action = (
                f"Repeat the partial settings/category collection in {portal} "
                "and retain all successful pages; do not infer a permission "
                "grant or edit logging from the partial result."
            )
        elif malformed_evidence:
            action = (
                f"Re-read the malformed settings/category records in {portal} "
                "and retain a well-formed result; no access change is implied "
                "by malformed evidence."
            )
        else:
            action = (
                f"Repeat the exact settings/category read in {portal}; do not "
                "create or edit a setting until the existing configuration is "
                "established."
            )
        _set_customer_action(
            finding,
            result=(
                incomplete_result
                + (
                    f" Readable configuration: {configured_summary}."
                    if destinations
                    else ""
                )
            ),
            action=action,
            steps=[
                action,
                "Rerun the report with the current settings/category reads.",
                (
                    "Only after the read is complete, add or edit the specific "
                    "missing category if one is confirmed."
                ),
            ],
            closure=(
                "The setting/category inventory is complete and the report "
                "identifies configured, missing, and delivery-check items "
                "separately."
            ),
            owner=owner,
            destination=portal,
            reason=reason,
            limit=(
                "Unreadable or partial settings cannot prove that a category "
                "is missing or configured."
            ),
        )
        return
    if missing:
        _diagnostic_fix(finding, data, missing, portal, owner, reason, destinations, data.get("setting_count"))
        return
    unadvertised = data.get("required_categories_not_advertised") or []
    if unadvertised:
        listed = _category_list(unadvertised)
        action = f"In {portal}, check support for {listed} on this resource before changing any setting."
        _set_customer_action(
            finding, result=f"Azure did not advertise the required type: {listed}. The export gap is unconfirmed.",
            action=action, steps=[action], owner=owner, destination=portal,
            closure="The supported categories and intended destination are confirmed for this resource.",
        )
        return
    if unresolved:
        unresolved_text = _category_list(unresolved)
        group_action = (
            f"Keep the existing setting; in {portal}, confirm whether its "
            f"category/group covers {unresolved_text}."
            + (
                f" Then {compact_route_followup[0].lower()}"
                f"{compact_route_followup[1:]}"
                if compact_route_followup
                else ""
            )
            + " Do not create a duplicate setting while group membership or "
            "destination evidence is unresolved."
        )
        action = group_action
        result = " ".join(
            _unique_guidance_texts(
                [
                    compact_route_result,
                    (
                        (
                            f"Configured setting: {configured_summary}. "
                            if not compact_route_result
                            else ""
                        )
                        + f"Coverage for {unresolved_text} could not be "
                        "confirmed."
                    ),
                ]
            )
        )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[
                action,
                _logging_verification(
                    finding,
                    unresolved,
                ),
            ],
            closure=(
                f"The existing setting is documented as covering "
                f"{unresolved_text}, and its separate delivery check is "
                "complete."
            ),
            owner=owner,
            destination=portal,
            reason=reason,
            limit=(
                "A configured category group or unreadable destination cannot "
                "be treated as a missing setting or as proven delivery."
            ),
        )
        return
    if not destinations and not required:
        supported = data.get("supported_log_categories") or []
        action = (
            f"In {portal}, confirm the required types with the logging owner. "
            + ("Select Add diagnostic setting and enter a name. " if data.get("setting_count") == 0
               else "Edit the intended setting, or add one if absent. ")
            + "Select the approved logs and destination, then save."
        )
        _set_customer_action(
            finding,
            result="No enabled log destination was found. No required-category baseline was supplied.",
            action=action, steps=[action, "Reopen the setting to verify its types and destination.",
                                  _logging_verification(finding, supported)],
            closure="The agreed categories are routed and delivery is checked separately.",
            owner=owner, destination=portal,
        )
        return
    if destinations and not required:
        observed = [
            *enabled_categories,
            *(
                f"{group} category group"
                for group in enabled_groups
            ),
        ]
        observed_text = _category_list(
            observed or ["configured logs"]
        )
        action = (
            compact_route_action
            or (
                f"Keep the existing setting. Document the approved "
                f"security-log baseline for this {kind}, then have the AIxSec "
                f"operator run a fresh scoped check for {observed_text}; do "
                "not add a duplicate setting."
            )
        )
        result = " ".join(
            _unique_guidance_texts(
                [
                    compact_route_result
                    or (
                        f"Configured setting: {configured_summary}. Observed "
                        f"logging: {observed_text}."
                    ),
                    (
                        "No required-category baseline was supplied, so this "
                        "report does not call the configuration sufficient or "
                        "missing."
                    ),
                ]
            )
        )
        steps = [action]
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=steps,
            closure=(
                "The approved required-category baseline is documented, the "
                "existing setting is compared with it, and source-specific "
                "delivery is checked separately."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "A configured route can be described, but sufficiency requires "
                "an approved service-specific baseline."
            ),
            limit=(
                "No missing-category or sufficient-coverage claim is made "
                "without a required-category baseline."
            ),
        )
        return
    if destinations:
        covered = [
            *enabled_categories,
            *(
                f"{required_category} via {group} category group"
                for required_category in required
                for group in enabled_groups
                if group.lower() == "alllogs"
            ),
        ]
        if not required:
            covered.extend(
                f"{group} category group"
                for group in enabled_groups
            )
        covered_text = _category_list(covered or required)
        action = (
            compact_route_action
            or (
                f"Keep the existing setting; have the AIxSec operator run a "
                f"fresh scoped delivery check for {covered_text} rather than "
                "adding another setting."
            )
        )
        result = (
            compact_route_result
            or (
                f"Configured setting: {configured_summary}. Required logs are "
                f"configured: {covered_text}. Configuration and delivery are "
                "reported separately."
            )
        )
        steps = [action]
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=steps,
            closure="The required types remain configured. Check delivery separately only when activity is expected.",
            owner=owner,
            destination=portal,
            reason=(
                "The required configuration exists; the remaining task is to "
                "verify delivery without duplicating logs."
            ),
            limit=(
                "Configuration does not prove recent delivery, retention, or "
                "alert effectiveness."
            ),
        )


def _enrich_identity_logging_action(
    finding: dict,
    context: dict,
) -> None:
    if finding.get("control") != "Identity logging":
        return
    data = _first_observed_data(finding)
    if data.get("category_ingestion") and finding.get("status") == "NOT_APPLICABLE":
        action = "Verify delivery after tenant routing is configured and relevant activity occurs."
        _set_customer_action(
            finding, result="No eligible tenant route. No delivery query ran for this configuration.",
            action=action, steps=[action], closure="Check each configured table for the active tenant (AADTenantId).",
            limit="The separate routing check identifies the configuration gap.",
        )
        return
    if data.get("category_ingestion") and finding.get("status") == "INFO":
        received, quiet = [], []
        for category, item in data["category_ingestion"].items():
            for dest in item.get("destinations") or []:
                target = received if dest["status"] == "VERIFIED" else quiet
                target.append(f"{_category_label(category)} at {_destination_summary(dest)}")
        period = finding["guidance"].get("diagnostic_window") or "the scan window"
        quiet_steps = _identity_quiet_steps(data, period)
        summary, steps = quiet_steps[:2] if quiet_steps else (QUIET_ACTION, [QUIET_ACTION])
        _set_customer_action(
            finding, result=f"Active tenant, {period}. "
            + (f"Received: {_human_list(received)}. " if received else "")
            + f"No matching records: {_human_list(quiet)}. {QUIET_EXPLANATION}",
            action=summary, steps=steps, reason=QUIET_EXPLANATION,
            closure="No remediation is required for an empty window alone.",
            limit="Only the queried tenant, categories and destinations were checked.",
        )
        return
    if "missing_categories" not in data:
        return
    portal = (
        "Microsoft Entra admin center > Identity > Monitoring & health > "
        "Diagnostic settings"
    )
    owner = "Microsoft Entra monitoring owner"
    required = data.get("required_categories") or []
    missing = data.get("missing_categories") or []
    destinations = [
        destination
        for values in (
            data.get("category_destinations") or {}
        ).values()
        for destination in values or []
    ]
    complete = bool(
        data.get("routing_evidence_complete") is True
        and data.get("settings_partial") is not True
        and data.get("settings_readable") is not False
    )
    if not complete:
        action = (
            f"Restore the tenant diagnostic-settings read in {portal}; do not "
            "add a setting until the existing settings and destinations are "
            "completely readable."
        )
        _set_customer_action(
            finding,
            result=(
                "Microsoft Entra diagnostic settings were not read completely. "
                "Some settings evidence was unavailable, partial, or malformed."
                + (
                    f" Readable destinations: {_settings_summary(destinations)}."
                    if destinations
                    else ""
                )
            ),
            action=action,
            steps=[
                action,
                "Rerun the report and review the exact missing-category list.",
            ],
            closure=(
                "The tenant settings read is complete before any category is "
                "added or changed."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "Incomplete tenant settings cannot prove which audit/sign-in "
                "logs are already routed."
            ),
            limit=(
                "No missing-category or intentional alternate-destination "
                "conclusion is made from incomplete settings."
            ),
        )
        return
    if missing:
        setting_count = data.get("setting_count", context.get("entra_setting_count"))
        existing = bool(destinations) or (
            isinstance(setting_count, int)
            and setting_count > 0
        )
        identity_guidance = finding.setdefault(
            "guidance",
            {},
        )
        identity_guidance[
            "customer_identity_setting_count"
        ] = setting_count
        identity_guidance[
            "customer_identity_existing_setting"
        ] = existing
        _diagnostic_fix(
            finding, data, missing, portal, owner,
            "These categories cover directory changes and user and workload sign-ins.",
            destinations, setting_count,
        )
        return
    if destinations:
        action = (
            "Keep the existing Microsoft Entra diagnostic setting and verify "
            "tenant-filtered delivery for each configured audit/sign-in table."
        )
        _set_customer_action(
            finding,
            result=(
                f"Configured tenant destinations: {_settings_summary(destinations)}. "
                f"Required categories are present: {_category_list(required)}."
            ),
            action=action,
            steps=[action],
            closure=(
                "Each required category has an owned destination and separate "
                "tenant-filtered delivery evidence."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "The configuration exists; delivery must be checked without "
                "creating a duplicate tenant setting."
            ),
            limit=(
                "Configuration alone does not prove current ingestion or "
                "detection coverage."
            ),
        )


def _source_missing_texts(guidance: dict) -> tuple[str, str, str] | None:
    """Gap sentence, lead action and named types for a route whose source has
    required log types that no setting sends. The fix belongs to the source's
    single Security logging finding, so a route points to it rather than repeating it."""
    names = [
        str(value).strip()
        for value in guidance.get("customer_route_source_missing") or []
        if str(value or "").strip()
    ]
    if not names:
        return None
    listed = _role_list([{"category": name} for name in names])
    return (
        f"No diagnostic setting on this source sends required {listed}; this "
        "route's result covers only the log types it sends.",
        f"Add required {listed} as the source's Security logging finding directs",
        listed,
    )


def _source_missing_action(fix: str, listed: str) -> str:
    return (
        f"{fix}; keep the existing exports for the log types this route sends, "
        f"and after the change verify delivery of {listed} at the intended "
        "destination."
    )


def _lead_lower(text: str) -> str:
    return text[:1].lower() + text[1:] if re.match(r"[A-Z][a-z]", text) else text


def _enrich_sentinel_route_action(
    finding: dict,
    context: dict,
) -> None:
    _enrich_sentinel_route_core(finding, context)
    if finding.get("control") != "Sentinel ingestion":
        return
    guidance = finding.get("guidance") or {}
    texts = _source_missing_texts(guidance)
    action = str(guidance.get("first_action") or "")
    if texts is None or not action:
        return
    gap, fix, listed = texts
    if action.startswith(fix):
        return
    # Every stored route field leads with the source's export gap; the route's
    # own result and advice stay scoped to the log types it sends, and nothing
    # in it can close or negate the missing export.
    data = _first_observed_data(finding)
    exact = (
        str((data.get("route_outcome") or {}).get("decision") or "")
        == "POSITIVE_EXACT"
    )
    scoped = _source_missing_action(fix, listed)
    if not exact:
        guidance["delivery_followup"] = action
        scoped = f"{scoped} For the log types this route sends: {_lead_lower(action)}"
    result = str(guidance.get("concrete_result") or "")
    guidance["concrete_result"] = result if result.startswith(gap) else f"{gap} {result}".strip()
    guidance["first_action"] = scoped
    finding["recommendation"] = scoped
    guidance["next_steps"] = [scoped]
    route_closure = str(guidance.get("closure_evidence") or "").strip()
    closure = (
        f"The source's diagnostic settings send required {listed} to an "
        f"approved destination and delivery of {listed} is verified there"
        + (
            "; the log types this route sends keep their confirmed delivery."
            if exact or not route_closure
            else f"; for the log types this route sends, {_lead_lower(route_closure)}"
        )
    )
    guidance["closure_evidence"] = closure
    guidance["expected_outcome"] = closure
    guidance["if_unmet"] = (
        "Keep the source's export gap open in its Security logging finding until "
        f"delivery of {listed} is verified at the intended destination."
    )
    guidance["disposition"] = "Action required on this source"
    if not data.get("log_analytics_destination_mode") and not isinstance(
        data.get("category_query_plans"), dict
    ):
        limit = str(guidance.get("what_was_not_checked") or "").strip()
        note = "The saved route evidence did not record the route's table mode."
        if note not in limit:
            guidance["what_was_not_checked"] = f"{limit} {note}".strip()
    reason = (
        "This route's setting already exists; its remaining decision is "
        "delivery of the log types it sends. Required log types that no setting "
        "sends are tracked once, in the source's Security logging finding."
    )
    guidance["consequence"] = reason
    guidance["why_it_matters"] = reason


def _enrich_sentinel_route_core(
    finding: dict,
    context: dict,
) -> None:
    if finding.get("control") != "Sentinel ingestion":
        return
    data = _first_observed_data(finding)
    setting = _resource_tail(
        data.get("diagnostic_setting_id")
        or data.get("setting_id")
    )
    categories = data.get("enabled_categories") or []
    groups = data.get("enabled_category_groups") or []
    configured_values = [
        *[_category_label(category) for category in categories],
        *[
            f"{group} category group"
            for group in groups
        ],
    ]
    destination = _resource_tail(data.get("workspace_id"))
    outcome = data.get("route_outcome") or {}
    decision = str(outcome.get("decision") or "")
    configured_text = _human_list(configured_values)
    lookback = (
        data.get("lookback_days")
        or context.get("lookback_days")
    )
    lookback_text = (
        f"the last {lookback} days"
        if lookback is not None
        else "the saved report window"
    )
    route_guidance = finding.setdefault("guidance", {})
    route_guidance[
        "customer_route_lookback_days"
    ] = lookback
    route_guidance[
        "customer_route_workspace"
    ] = destination
    if finding.get("status") == "INFO":
        breakdown = _route_category_breakdown(data, route_guidance.get("customer_route_category_roles"))
        observed = _quiet_route_report(setting, f"workspace {destination}", lookback_text, breakdown, decision)
        counts = _route_counts_text(breakdown, outcome.get("category_counts") or [])
        quiet = [entry for entry in breakdown if entry["state"] == "NONE_SEEN"]
        summary, steps = (
            _quiet_route_steps(quiet, lookback_text, f"workspace {destination}")[:2] if quiet
            else (QUIET_ACTION, [QUIET_ACTION])
        )
        # Keep each other unconfirmed type's own step; the quiet explanation never covers them.
        steps = [*steps, *_route_unconfirmed_text(
            [entry for entry in breakdown if entry["state"] != "NONE_SEEN"],
            lookback_text, f"workspace {destination}",
        )[1]]
        _set_customer_action(
            finding, result=observed + (f" Matching log records during {lookback_text}: {counts}." if counts else ""),
            action=summary, steps=steps,
            closure="No remediation is required for an empty window alone.",
            reason=QUIET_EXPLANATION,
            limit="No matching row is not a measured zero. It does not establish delivery or a delivery failure.",
            if_unmet=summary,
        )
        return
    kind = _resource_kind(finding, context)
    event_description = (
        "subscription Azure Activity Log events"
        if kind == "subscription"
        else f"{kind} diagnostic events"
    )
    query_plans = data.get("category_query_plans")
    legacy_route_mapping = bool(
        not data.get("log_analytics_destination_mode")
        and not isinstance(query_plans, dict)
    )
    queried_tables = sorted(
        {
            str(table)
            for plan in (
                query_plans.values()
                if isinstance(query_plans, dict)
                else []
            )
            if isinstance(plan, dict)
            for table in plan.get("queried_tables", []) or []
        }
    )
    if not queried_tables:
        queried_tables = [
            str(table)
            for table in data.get(
                "queried_route_tables",
                [],
            )
            or []
        ]
    candidate_tables = sorted(
        {
            str(table)
            for values in (
                (
                    data.get(
                        "category_table_candidates"
                    )
                    or {}
                ).values()
                if isinstance(
                    data.get(
                        "category_table_candidates"
                    ),
                    dict,
                )
                else []
            )
            for table in values or []
        }
    )
    unqueried_plan_details = [
        item
        for item in data.get(
            "unqueried_category_plans",
            [],
        )
        or []
        if isinstance(item, dict)
    ]
    unmapped_categories = [
        str(item.get("category") or "unreported category")
        for item in unqueried_plan_details
        if str(item.get("state") or "").upper()
        == "UNMAPPED_CATEGORY"
    ]
    missing_table_categories = [
        str(item.get("category") or "unreported category")
        for item in unqueried_plan_details
        if str(item.get("state") or "").upper()
        == "TABLE_NOT_FOUND"
    ]
    unsupported_plan_categories = [
        str(item.get("category") or "unreported category")
        for item in unqueried_plan_details
        if str(item.get("state") or "").upper()
        == "TABLE_PLAN_UNSUPPORTED"
    ]
    prefix = (
        f"Configured setting {setting}: {configured_text} to Log Analytics "
        f"workspace {destination}."
    )
    portal = f"{kind} > Monitoring > Diagnostic settings"
    owner = "Service owner and SOC logging owner"
    if (
        data.get("destination_status")
        and data.get("destination_status") != "INCLUDED"
    ) or decision == "DESTINATION_UNREADABLE":
        destination_reason = str(
            data.get("destination_reason") or ""
        )
        destination_subscription = _subscription_scope(
            data.get("workspace_id")
        )
        tenant_gap = next(
            (
                gap
                for gap in context.get(
                    "coverage_gaps",
                    [],
                )
                if str(gap.get("scope") or "").lower()
                == destination_subscription
                and (
                    "INVALIDAUTHENTICATIONTOKENTENANT"
                    in str(
                        gap.get("error_code") or ""
                    ).upper()
                    or "FOREIGN_TENANT"
                    in str(
                        gap.get("error_code") or ""
                    ).upper()
                )
            ),
            None,
        )
        destination_reason_code = (
            destination_reason.upper()
            .replace("_", "")
            .replace("-", "")
        )
        tenant_mismatch = bool(
            tenant_gap is not None
            or "INVALIDAUTHENTICATIONTOKENTENANT"
            in destination_reason_code
            or destination_reason_code == "FOREIGNTENANT"
        )
        destination_scopes = {
            value
            for value in (
                _scope_key(data.get("workspace_id")),
                _scope_key(destination_subscription),
            )
            if value
        }
        destination_gaps = [
            gap
            for gap in context.get("coverage_gaps", []) or []
            if _scope_key(gap.get("scope"))
            in destination_scopes
            and str(gap.get("component") or "")
            in {
                "Log Analytics Aggregate Ingestion",
                "Log Analytics Query",
            }
        ]
        destination_gap = (
            destination_gaps[0]
            if len(destination_gaps) == 1
            else None
        )
        destination_error_code = str(
            (destination_gap or {}).get("error_code")
            or data.get("destination_error_code")
            or ""
        ).upper()
        destination_http_status = str(
            (destination_gap or {}).get("http_status")
            or data.get("destination_http_status")
            or ""
        )
        confirmed_denial = bool(
            destination_http_status == "403"
            and (
                "AUTHORIZATION" in destination_error_code
                or "FORBIDDEN" in destination_error_code
                or "403" in destination_error_code
            )
        )
        route_guidance[
            "customer_route_tenant_mismatch"
        ] = tenant_mismatch
        if tenant_mismatch:
            code = str((tenant_gap or {}).get("error_code") or "").strip()
            status_code = str((tenant_gap or {}).get("http_status") or "").strip()
            detail = ", ".join(value for value in (code, f"HTTP {status_code}" if status_code else "") if value)
            shown = describe_scope(destination_subscription, context.get("scope_names", {}))
            route_guidance["customer_route_blocker"] = (
                "Not checked: this scan's Azure sign-in is in a different tenant than workspace "
                f"subscription {shown['name'] + ' (' + shown['id'] + ')' if shown.get('name') else shown['id'] or '(not recorded)'}"
                + (f" ({detail})" if detail else "")
                + ". This is a sign-in tenant mismatch, not a missing role or export."
            )
        if tenant_mismatch:
            action = (
                (
                    "Keep the existing Activity Log export. Ask the destination "
                    f"tenant's authorized workspace owner for {destination} to "
                    f"check this subscription's "
                    f"{_human_list(categories or groups)} events in "
                    f"AzureActivity for {lookback_text} and share the result."
                )
                if kind == "subscription"
                else (
                    "Keep the existing diagnostic setting. Ask an authorized "
                    f"operator in the destination tenant to check "
                    f"{event_description} for {configured_text} at workspace "
                    f"{destination} over {lookback_text}."
                )
            ) + (
                " Do not change logging, grant a role, or create a new route "
                "solely from this tenant-mismatch result."
            )
        elif kind == "subscription":
            action = (
                "Keep the existing Activity Log export. Have the authorized "
                f"workspace owner for {destination} resolve the recorded "
                f"destination read blocker ({destination_reason or 'reason not retained'}) "
                f"and rerun this subscription's {_human_list(categories or groups)} "
                f"source/category check in AzureActivity for {lookback_text}. "
                "Do not change logging, grant a role, or create a new route "
                "from this unreadable-destination result alone."
            )
        elif confirmed_denial:
            required_read = str(
                (destination_gap or {}).get(
                    "least_privilege_read"
                )
                or "the recorded workspace query read"
            )
            action = (
                "Keep the existing diagnostic setting. Have the authorized "
                f"workspace owner repeat the {event_description} check at "
                f"workspace {destination} with {required_read}; do not add "
                "another route."
            )
        else:
            action = (
                "Keep the existing diagnostic setting. Have the destination "
                f"owner resolve the recorded workspace issue"
                + (
                    f" ({destination_reason})"
                    if destination_reason
                    else ""
                )
                + f" and rerun the {event_description} check for "
                f"{configured_text} at workspace {destination} over "
                f"{lookback_text}. Do not grant access or add another route "
                "without a confirmed denial."
            )
        _set_customer_action(
            finding,
            result=(
                (
                    "Activity Log export is enabled. AIxSec could not check "
                    f"whether {_human_list(categories or groups)} events reached "
                    f"workspace {destination} during {lookback_text} because "
                    "the scan used a different Azure tenant."
                    if kind == "subscription"
                    and tenant_mismatch
                    else (
                        prefix
                        + f" AIxSec could not check {event_description} during "
                        f"{lookback_text} because the destination was not "
                        "readable in this scan"
                        + (
                            f": {destination_reason.rstrip('.')}."
                            if destination_reason
                            else "."
                        )
                    )
                )
            ),
            action=action,
            steps=[action],
            closure=(
                "The existing destination is readable and the configured "
                "source/category delivery is verified."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "The logging route exists; the gap is destination visibility, "
                "not a missing diagnostic setting."
            ),
            limit=(
                "The route is configured; this result explains why event "
                "records were not checked and does not say they are missing."
            ),
        )
        return
    shared_decision = (
        _shared_route_customer_decision(
            data,
            setting=setting,
            workspace=destination,
            period=lookback_text,
        )
    )
    if shared_decision is not None:
        # The route's technical reading keeps the record counts; customer
        # summaries use the count-free text from the same decision.
        (
            missing_label,
            _,
            action,
            limit,
            result,
        ) = shared_decision
        route_guidance[
            "customer_route_missing_label"
        ] = missing_label
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[action],
            closure=(
                "The retained exact/shared/table-plan facts remain "
                "documented, and category-specific closure uses a reliable "
                "Azure discriminator or approved manual evidence."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "The setting exists. The unresolved category detail comes "
                "from a shared table schema or table availability/plan, not "
                "from missing logging."
            ),
            limit=limit,
        )
        return
    if decision in {
        "QUERY_INCOMPLETE",
        "QUERY_NOT_ATTEMPTED",
        "ROWS_UNAVAILABLE",
        "DIAGNOSTIC_SETTINGS_PARTIAL",
        "MALFORMED_COUNTS",
    } or str(data.get("query_state") or "").upper() in {
        "FAILED",
        "PARTIAL",
        "NOT_ATTEMPTED",
    }:
        query_gaps = data.get("query_gap_details") or []
        gap = query_gaps[0] if query_gaps else {}
        blocked_reason = str(
            outcome.get("summary")
            if decision == "MALFORMED_COUNTS"
            else (
                gap.get("reason")
                or outcome.get("summary")
                or "the source-specific Log Analytics query did not complete"
            )
        ).rstrip(".")
        least_read = gap.get("least_privilege_read")
        gap_code = (
            str(gap.get("error_code") or "")
            .upper()
            .replace("_", "")
            .replace("-", "")
        )
        if (
            "INVALIDAUTHENTICATIONTOKENTENANT" in gap_code
            or gap_code == "FOREIGNTENANT"
        ):
            action = (
                "Keep the existing route. Have an authorized operator in the "
                f"destination tenant rerun the {event_description} query for "
                f"workspace {destination}; do not change logging or grant a "
                "role from this tenant-token mismatch."
            )
            result = (
                prefix
                + f" AIxSec could not check {event_description} during "
                f"{lookback_text} because Azure rejected the query token for "
                "the destination tenant. Matching records were not determined."
            )
        elif gap.get("http_status") == 403:
            action = (
                f"Keep the existing route. Have the authorized workspace "
                f"owner rerun the {event_description} query with "
                f"{least_read or 'Log Analytics query/read plus table data access'}; "
                "do not change logging from this denied read."
            )
            result = (
                prefix
                + f" AIxSec attempted the {event_description} query during "
                f"{lookback_text}, but Azure denied the exact workspace read: "
                f"{blocked_reason}. Matching records were not determined."
            )
        elif gap.get("http_status") == 401:
            action = (
                "Keep the existing route. Refresh authentication for the "
                f"intended destination workspace and rerun the "
                f"{event_description} query; a generic 401 is not evidence of "
                "a wrong tenant, missing role, or missing logging."
            )
            result = (
                prefix
                + f" AIxSec attempted the {event_description} query during "
                f"{lookback_text}, but Azure returned 401 without an exact "
                f"tenant-mismatch code: {blocked_reason}. Matching records "
                "were not determined."
            )
        else:
            action = (
                f"Keep the existing route. After resolving {blocked_reason}, "
                f"have the AIxSec operator run a fresh scoped check for "
                f"{configured_text} over the last {lookback} days."
            )
            result = (
                prefix
                + f" AIxSec could not complete the {event_description} query "
                f"during {lookback_text}: {blocked_reason}. Matching records "
                "were not determined."
            )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[action],
            closure=(
                f"The source/category query completes for {configured_text} "
                f"at workspace {destination}, and its match/zero result is "
                "recorded."
            ),
            owner=(
                "Destination workspace owner and AIxSec scan operator"
            ),
            destination=portal,
            reason=(
                "A failed, denied, skipped, or partial query cannot establish "
                "that configured records are present or missing."
            ),
            limit=(
                "No recent-match or zero-event conclusion is made from the "
                "incomplete query."
            ),
        )
        return
    if decision in {
        "ROUTE_TABLES_NOT_QUERIED",
        "INVALID_TABLE_PROVENANCE",
    }:
        mode = data.get(
            "log_analytics_destination_mode"
        )
        query_gaps = data.get("query_gap_details") or []
        tenant_denial = next(
            (
                gap
                for gap in query_gaps
                if (
                    "INVALIDAUTHENTICATIONTOKENTENANT"
                    in str(
                        gap.get("error_code") or ""
                    ).upper()
                    .replace("_", "")
                    .replace("-", "")
                    or str(
                        gap.get("error_code") or ""
                    ).upper()
                    .replace("_", "")
                    .replace("-", "")
                    == "FOREIGNTENANT"
                )
            ),
            None,
        )
        read_denial = next(
            (
                gap
                for gap in query_gaps
                if gap.get("http_status") == 403
            ),
            None,
        )
        authentication_failure = next(
            (
                gap
                for gap in query_gaps
                if gap.get("http_status") == 401
            ),
            None,
        )
        if decision == "INVALID_TABLE_PROVENANCE":
            action = (
                "Keep the existing route. Have the AIxSec operator run a fresh "
                "scoped check that retains a compatible submitted table for "
                "each source/category result; do not change logging from this "
                "scanner evidence gap."
            )
            result = (
                prefix
                + " AIxSec received source/category rows with missing, "
                "incompatible, or unsubmitted table provenance. Those rows "
                "were not counted as delivery evidence."
            )
        elif tenant_denial:
            action = (
                "Keep the existing route. Have an authorized operator in the "
                f"destination tenant rerun the {event_description} query for "
                f"workspace {destination}; do not change logging or grant a "
                "role from this tenant-token mismatch."
            )
            result = (
                prefix
                + f" AIxSec could not check {event_description} during "
                f"{lookback_text} because Azure rejected the query token for "
                "the destination tenant. No missing-event conclusion was made."
            )
        elif read_denial:
            least_read = read_denial.get(
                "least_privilege_read"
            ) or (
                "Log Analytics Data Reader or equivalent "
                "workspaces/query/read plus table data access"
            )
            action = (
                f"Keep the existing route. Have the authorized workspace owner "
                f"rerun the {event_description} query with {least_read}; no "
                "logging change is justified by this denied query."
            )
            result = (
                prefix
                + f" AIxSec attempted the {event_description} query for the "
                f"{lookback_text}, but Azure denied the Log Analytics "
                "query. No missing-event conclusion was made."
            )
        elif authentication_failure:
            action = (
                "Keep the existing route. Refresh the intended destination "
                f"workspace authentication and rerun the {event_description} "
                "query; a generic 401 is not evidence of a missing role, "
                "wrong tenant, or missing logging."
            )
            result = (
                prefix
                + f" AIxSec attempted the {event_description} query during "
                f"{lookback_text}, but Azure returned 401. The retained "
                "evidence does not identify a tenant mismatch or missing "
                "permission, and no missing-event conclusion was made."
            )
        elif unqueried_plan_details:
            facts = []
            if unmapped_categories:
                facts.append(
                    "no documented table mapping was retained for "
                    + _category_list(unmapped_categories)
                )
            if missing_table_categories:
                facts.append(
                    "the workspace inventory did not contain the mapped "
                    "candidate for "
                    + _category_list(missing_table_categories)
                )
            if unsupported_plan_categories:
                facts.append(
                    "the mapped table used an unsupported Basic, Auxiliary, "
                    "or unreported query plan for "
                    + _category_list(unsupported_plan_categories)
                )
            action_parts = [
                "Keep the existing route and retain any observed "
                "source/category matches."
            ]
            if unmapped_categories:
                action_parts.append(
                    "Rerun with a scanner version that documents the service "
                    "mapping; no table selection or logging change is indicated "
                    "by this result."
                )
            if missing_table_categories:
                action_parts.append(
                    "After normal approved activity, rerun the corrected "
                    "workspace table inventory and source/category check."
                )
            if unsupported_plan_categories:
                action_parts.append(
                    "Use an approved non-billed verification path for the "
                    "existing table plan; do not change the plan merely to "
                    "satisfy AIxSec."
                )
            action_parts.append(
                "Do not duplicate the setting, configure both table modes, "
                "or grant a role from this result alone."
            )
            action = " ".join(action_parts)
            result = (
                prefix
                + " AIxSec did not measure every enabled category because "
                + _human_list(facts)
                + ". This is a scanner/table-availability limit, not evidence "
                "that logging is missing."
            )
        elif mode:
            mode_text = {
                "DEDICATED": "resource-specific",
                "AZUREDIAGNOSTICS": "AzureDiagnostics",
                "DEFAULT_AZUREDIAGNOSTICS": (
                    "default AzureDiagnostics"
                ),
            }.get(str(mode), str(mode).lower())
            expected = _human_list(
                candidate_tables
                or data.get("route_tables_not_queried")
                or []
            )
            action = (
                "Keep the existing route. Rerun the corrected source/category "
                f"query for its {mode_text} table candidate(s): {expected}. "
                "If Azure reports the table missing or on an unsupported plan, "
                "the workspace/service owner resolves that table state; do not "
                "configure both table modes."
            )
            result = (
                prefix
                + f" The setting reports {mode_text} mode. AIxSec did not "
                f"complete a valid query of {expected} for the last {lookback} "
                "days, so matching records were not assessed."
            )
        else:
            apim_route_tables = sorted(
                {
                    str(table)
                    for table in data.get(
                        "queried_route_tables",
                        [],
                    )
                    or []
                    if str(table).lower().startswith(
                        "apimanagement"
                    )
                    or str(table).lower().startswith(
                        "apimdevportal"
                    )
                }
            )
            legacy_apim_match = bool(
                kind == "API Management service"
                and data.get("query_state") == "COMPLETED"
                and data.get("latest_event_timestamp")
                and apim_route_tables
            )
            route_guidance[
                "customer_route_legacy_apim_match"
            ] = legacy_apim_match
            action = (
                (
                    "Keep the existing diagnostic setting. Have the AIxSec "
                    "operator run a fresh APIM route check that records the "
                    "destination table mode and per-category result"
                )
                if kind == "API Management service"
                else (
                    "Keep the existing diagnostic setting. Have the AIxSec "
                    "operator run a fresh source/category route check for this "
                    f"{kind} that records the destination table mode and each "
                    "configured category result"
                )
            ) + (
                "; no table selection or logging change is indicated by this "
                "saved result."
            )
            result = (
                prefix
                + (
                    f" During {lookback_text}, the saved scan queried the "
                    f"APIM-specific tables {_human_list(apim_route_tables)} and "
                    f"observed APIM source activity at "
                    f"{data.get('latest_event_timestamp')}, but it did not "
                    "retain the destination mode or which configured category "
                    "produced that activity."
                    if legacy_apim_match
                    else (
                        " The saved route evidence did not record the Log "
                        "Analytics destination table mode or complete the corresponding "
                        f"{event_description} query during {lookback_text}."
                    )
                )
            )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[action],
            closure=(
                "The configured table mode is documented and a source/category "
                "query completes against that mode."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "A query or legacy scanner gap is not proof that configured "
                "events are missing."
            ),
            limit=(
                "Supported services can use AzureDiagnostics or a "
                "resource-specific table according to the setting mode; both "
                "are not required."
            ),
        )
        return
    counts = outcome.get("category_counts") or []
    breakdown = _route_category_breakdown(
        data,
        (finding.get("guidance") or {}).get("customer_route_category_roles"),
    )
    unconfirmed_facts, unconfirmed_steps = _route_unconfirmed_text(
        breakdown
    )
    # Exact Azure names with their counts: matching log records per source,
    # table and category from the route query, not requests or usage totals.
    counts_text = _route_counts_text(breakdown, counts)
    if decision == "POSITIVE_EXACT":
        action = (
            "Keep the existing route and retain the observed source/category "
            "counts. Have the AIxSec operator run a fresh scoped route check "
            "after material logging changes; the saved route evidence did not "
            "record the route's table mode, and no table change or change to "
            "these exports is indicated."
            if legacy_route_mapping
            else (
                f"Keep the existing route. After material logging or "
                f"destination changes, requery {event_description} for "
                f"{configured_text} in "
                f"{_human_list(queried_tables or candidate_tables)} over the "
                f"last {lookback} days."
            )
        )
        result = (
            prefix
            + f" Matching log records during {lookback_text}: "
            f"{counts_text}."
        )
    elif decision in {
        "POSITIVE_AMBIGUOUS",
        "POSITIVE_PARTIAL",
        "POSITIVE_WITH_UNQUERIED_CATEGORIES",
    }:
        unverified = data.get(
            "unverified_enabled_categories"
        ) or []
        if legacy_route_mapping:
            action = (
                "Keep the existing settings and retain the observed "
                "source/category counts. Have the AIxSec operator run a fresh "
                "scoped route check to capture the table mode and per-category "
                "result; no table selection or duplicate logging is needed."
            )
        elif decision != "POSITIVE_AMBIGUOUS" and unconfirmed_steps:
            action = (
                "Keep the existing settings and retain the observed "
                "source/category counts. " + " ".join(unconfirmed_steps)
            )
        elif unqueried_plan_details:
            action = (
                "Keep the existing settings and retain the observed "
                "source/category matches. Have the AIxSec operator run a fresh "
                "scoped check for the unmeasured categories; do not select a "
                "table, duplicate the route, configure both modes, or grant a "
                "role from this partial result."
            )
        else:
            action = (
                f"Keep the existing settings. Resolve which setting/category "
                f"produced the observed {event_description} rows in "
                f"{_human_list(queried_tables or candidate_tables)} and verify "
                "each unconfirmed category separately; do not duplicate the "
                "route."
            )
        result = (
            prefix
            + f" Matching log records during {lookback_text}: {counts_text}. "
            + (
                " ".join(unconfirmed_facts) + " "
                if unconfirmed_facts
                else f"Unverified category: {_category_list(unverified)}. "
                if unverified
                else ""
            )
            + (
                "Some configured category table candidates were not queried. "
                if decision
                == "POSITIVE_WITH_UNQUERIED_CATEGORIES"
                and not unconfirmed_facts
                else ""
            )
            + (
                "Overlapping settings or category groups prevent unique route "
                "attribution. "
                if decision == "POSITIVE_AMBIGUOUS"
                else ""
            )
            + (
                "Unique setting/category attribution or full category coverage "
                "was not established."
                if decision == "POSITIVE_AMBIGUOUS" or not unconfirmed_facts
                else ""
            )
        ).rstrip()
    elif decision in {
        "ZERO_EXACT",
        "ZERO_PARTIAL",
        "ZERO_AMBIGUOUS",
    }:
        zero_categories = data.get(
            "zero_enabled_categories"
        ) or []
        unmeasured = data.get(
            "zero_unverified_enabled_categories"
        ) or []
        zero_tables = sorted(
            {
                str(row.get("SourceTable"))
                for row in data.get("zero_count_rows", []) or []
                if isinstance(row, dict)
                and row.get("SourceTable")
            }
        )
        action = (
            "Keep the existing route. Confirm expected activity and have the "
            "AIxSec operator run a fresh scoped route check; no table or "
            "logging change is indicated by this saved zero alone."
            if legacy_route_mapping
            else (
                "Keep the existing route. Confirm expected activity for the "
                f"measured zero category, then query every unmeasured category "
                f"in {_human_list(queried_tables or candidate_tables)} over "
                f"the last {lookback} days before deciding that records are "
                "missing."
            )
        )
        result = (
            prefix
            + f" During {lookback_text}, the completed query returned zero "
            "events for "
            f"{_category_list(zero_categories) or 'the measured category'} "
            f"in {_human_list(zero_tables or queried_tables or candidate_tables)}."
            + (
                f" Not measured by that zero row: {_category_list(unmeasured)}."
                if unmeasured
                else ""
            )
            + (
                " Overlapping settings/category groups prevent unique zero "
                "attribution."
                if decision == "ZERO_AMBIGUOUS"
                else ""
            )
        )
    elif decision == "QUIET_COMPLETE":
        action = (
            "Keep the existing route. After normal approved activity, have the "
            "AIxSec operator run a fresh scoped route check; this saved quiet "
            "result is not missing configuration, and no table selection is "
            "needed."
            if legacy_route_mapping
            else (
                f"Keep the existing route. After normal approved activity, "
                f"query {event_description} for {configured_text} in "
                f"{_human_list(queried_tables or candidate_tables)} at "
                f"workspace {destination} during {lookback_text}; document a "
                "quiet workload or repair the existing route only if records "
                "remain absent."
            )
        )
        result = (
            prefix
            + " The completed source/category query retained no aggregate rows "
            f"during {lookback_text}; no event absence is inferred without "
            "expected activity."
        )
    else:
        action = (
            "Keep the existing route. After normal approved activity, have the "
            "AIxSec operator run a fresh scoped route check. This saved "
            "no-match result is not missing configuration; do not select a "
            "table, duplicate logging, or grant a role."
            if legacy_route_mapping
            else (
                f"Keep the existing route. After normal approved activity, "
                f"query {event_description} for {configured_text} in "
                f"{_human_list(queried_tables or candidate_tables)} at "
                f"workspace {destination} during {lookback_text}; document a "
                "quiet workload or repair the existing route only if records "
                "remain absent."
            )
        )
        result = (
            prefix
            + f" No source/category match was confirmed during {lookback_text}. "
            "The existing diagnostic setting remains configured; this "
            "does not establish missing logging."
        )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=(
            "The existing route has source/category delivery evidence or an "
            "approved quiet-workload explanation."
        ),
        owner=owner,
        destination=portal,
        reason=(
            "The setting already exists; the remaining decision is delivery "
            "of the configured source/category records and attribution, not "
            "adding another diagnostic setting."
        ),
        limit=(
            "Aggregate counts do not prove payload quality, alert delivery, "
            "or a unique setting when routes overlap."
        ),
    )


def _enrich_security_monitoring_action(
    finding: dict,
) -> None:
    if finding.get("control") != "Security monitoring":
        return
    data = _first_observed_data(finding)
    portal = (
        "Azure Monitor > Alerts > Alert rules; Log Analytics or Microsoft "
        "Sentinel > Analytics"
    )
    owner = "SOC detection owner"
    if "consumption_rules" in data:
        action = (
            "Restore the incomplete metric alert read and inspect any retained rules."
            if data.get("partial") else
            "Check request, token and utilization rules against the approved AI monitoring baseline."
        )
        _set_customer_action(
            finding, result=finding["title"], action=action,
            steps=[action, "Verify the target accounts, thresholds, action groups and notification delivery."],
            closure="The owner confirms coverage and tests notification delivery for the intended accounts.",
            owner=owner, destination="Azure Monitor > Alerts > Alert rules",
            reason="Unexpected consumption can go unnoticed without an effective detection path.",
            limit="Matching metric rules are configuration, not measured usage, incidents or proof of delivery.",
        )
        return
    if data.get("known_empty_inventory") is True:
        action = (
            "Check whether a central platform already covers these detections. "
            "If not, create separate enabled rules for role-assignment changes, "
            "policy-assignment changes, and AI resource/deployment creation; "
            "attach the approved action group and test each rule."
        )
        _set_customer_action(
            finding,
            result=(
                "Complete read: zero Activity Log alert rules and zero "
                "scheduled-query rules were configured in this subscription."
            ),
            action=action,
            steps=[
                action,
                (
                    "Verify each test reaches the intended action group and "
                    "record the rule owner."
                ),
            ],
            closure=(
                "Central coverage is documented or the three required "
                "detection areas have enabled, tested, owned rules."
            ),
            owner=owner,
            destination=portal,
            reason=(
                "Logging and detection are separate: an empty rule inventory "
                "means changes may be recorded without alerting anyone."
            ),
            limit=(
                "The empty Azure rule inventories do not prove another SIEM "
                "or central detection platform is absent."
            ),
        )
        return
    if "event_count" in data:
        count = data.get("event_count")
        if data.get("partial"):
            count = f"At least {count}"
        action = (
            "Match these management operations to approved change records and "
            "identity context; investigate only the operations that remain "
            "unexplained."
        )
        _set_customer_action(
            finding,
            result=(
                f"{count} privileged, policy, or AI management operation(s) "
                "were retained for change review. This is not an alert count "
                "or proof of an incident." + (f" {data['activity_scope']}" if data.get("activity_scope") else "")
            ),
            action=action,
            steps=[action],
            closure=(
                "Every retained operation is matched to an approved change "
                "record or has an owned investigation/disposition."
            ),
            owner="Subscription operations owner and SOC",
            destination="Azure Monitor > Activity log",
            reason=(
                "Management operations need change correlation before they "
                "can be treated as suspicious."
            ),
            limit=(
                "Activity records do not prove alert coverage or compromise."
            ),
        )
        return
    if finding.get("status") == "UNKNOWN":
        action = (
            "Restore the complete alert-rule inventory read and inspect any "
            "valid retained rules before creating or changing detections."
        )
        result = (
            "Alert-rule evidence is incomplete. "
            f"Readable entries: {data.get('activity_log_alert_count') if data.get('activity_log_alert_count') is not None else 'unreported'} "
            "Activity Log alert(s) and "
            f"{data.get('scheduled_query_rule_count') if data.get('scheduled_query_rule_count') is not None else 'unreported'} "
            "scheduled-query rule(s). No complete-empty conclusion was made."
        )
    else:
        action = (
            "Inspect the existing alert and scheduled-query rules for enabled "
            "state, conditions/KQL, action-group ownership, and delivery; add "
            "or change a rule only for a confirmed coverage gap."
        )
        result = (
            f"Configured rules: {data.get('activity_log_alert_count') or 0} "
            "Activity Log alert(s) and "
            f"{data.get('scheduled_query_rule_count') or 0} scheduled-query "
            "rule(s)."
        )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=(
            "Existing rules and any confirmed gaps have documented enabled "
            "state, logic, owner, action group, and test evidence."
        ),
        owner=owner,
        destination=portal,
        reason=(
            "Rule names are hints only; enabled logic and delivery determine "
            "whether a detection works."
        ),
        limit=(
            "Configuration metadata does not prove query correctness or alert "
            "delivery."
        ),
    )


def _line(text: str, label: str = "", identifier: str = "", id_label: str = "") -> dict:
    return {key: value for key, value in (
        ("text", text), ("label", label), ("id", identifier), ("id_label", id_label)
    ) if value}


def _scope_label(display: dict) -> str:
    return " ".join(filter(None, [display["type"], display.get("name")]))


_MANAGED_CONTEXT = {"RESOURCE", "USER_ASSIGNED_IDENTITY", "POLICY_ASSIGNMENT"}


def _identity_context_rows(principal: dict, claims: dict[str, set[str]] | None = None) -> list[dict]:
    """Context rows a principal may show: managed-identity context only for a managed-identity candidate,
    application context only for an Application service principal, and no ID another principal also claims."""
    rows = principal.get("identity_context")
    if isinstance(rows, list):
        rows = [row for row in rows if isinstance(row, dict)]
    else:
        # An older report has only its saved ARM-confirmed links: the system-assigned identity's resource, or the
        # user-assigned identity resource itself (not the resources it is attached to).
        rows = [
            {"kind": "RESOURCE", "evidence": "ARM_CONFIRMED", "id": link["resource_id"],
             "name": _resource_tail(link["resource_id"]), "source": "Azure system-assigned managed identity"}
            if link.get("kind") == "SystemAssigned" else
            {"kind": "USER_ASSIGNED_IDENTITY", "evidence": "ARM_CONFIRMED", "id": link["resource_id"],
             "name": _resource_tail(link["resource_id"]), "source": "Azure user-assigned managed identity resource"}
            for link in principal.get("managed_identities") or []
            if isinstance(link, dict) and link.get("kind") in {"SystemAssigned", "UserAssigned"}
            and link.get("resource_id")
        ]
    kind, subtype = principal.get("principal_type"), principal.get("principal_subtype")
    managed = kind in {"ServicePrincipal", "ManagedIdentity"} and subtype in (None, "", "ManagedIdentity")
    application = kind == "ServicePrincipal" and subtype == "Application"
    pid = directory_id(principal.get("principal_id"))
    return [
        row for row in rows
        if (managed and row.get("kind") in _MANAGED_CONTEXT or application and row.get("kind") == "APPLICATION")
        and (claims is None or not row.get("id") or claims.get(_context_key(row["id"]), {pid}) == {pid})
    ]


def _context_key(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _identity_context_claims(reviews: list[dict], tenant: str | None) -> dict[str, set[str]]:
    """Every principal a report attaches to each context ID; an ID claimed by two principals is shown for neither."""
    claims: dict[str, set[str]] = {}
    for review in reviews or []:
        pid = directory_id(review.get("principal_id"))
        if not pid or outside_tenant(review, tenant):
            continue
        for row in _identity_context_rows(review):
            if row.get("id"):
                claims.setdefault(_context_key(row["id"]), set()).add(pid)
    return claims


_CONTEXT_LABELS = {
    "RESOURCE": ("Identity of resource", "Resource ID"),
    "USER_ASSIGNED_IDENTITY": ("User-assigned identity resource", "Resource ID"),
    "POLICY_ASSIGNMENT": ("Identity of policy assignment", "Policy assignment ID"),
    "APPLICATION": ("Application", "Application (client) ID"),
}


def _context_line(row: dict) -> dict:
    label, id_label = _CONTEXT_LABELS.get(row.get("kind"), ("Related to", "ID"))
    evidence = (
        "ARM-confirmed" if row.get("evidence") == "ARM_CONFIRMED"
        else "Microsoft Graph" if row.get("kind") == "APPLICATION"
        else "Microsoft Graph-reported, not ARM-confirmed"
    )
    name = row.get("name") or (_resource_tail(row["id"]) if row.get("id") else "")
    shown = {"label": label, "name": name, "evidence": row.get("evidence"), "evidence_label": evidence,
             "text": f"{label} {name} ({evidence})"}
    if row.get("id"):
        shown.update(id=row["id"], id_label=id_label)
    return shown


def _identity_context_display(principal: dict, claims: dict[str, set[str]] | None = None) -> dict | None:
    """The one verified context to show beside an identity's own name; contradictions show none."""
    rows = _identity_context_rows(principal, claims)
    for tier in (
        [row for row in rows if row.get("evidence") == "ARM_CONFIRMED"],
        [row for row in rows if row.get("evidence") == "GRAPH_REPORTED" and row.get("kind") != "APPLICATION"],
        [row for row in rows if row.get("kind") == "APPLICATION"],
    ):
        if tier:
            return _context_line(tier[0]) if len(tier) == 1 else None
    return None


def _principal_display(principal: dict, principals: dict, tenant: str | None,
                       claims: dict[str, set[str]] | None = None) -> dict:
    pid = str(principal.get("principal_id") or "")
    kind = principal.get("principal_type") or principal.get("principal_type_label")
    label = principal.get("principal_type_label") or (principal_type_label(kind) if kind else "Principal")
    state = principal.get("identity_lookup_state")
    entry = principals.get(directory_id(pid))
    name = ""
    if outside_tenant(principal, tenant):
        state = "INVALID_RESPONSE"
    elif entry is not None:
        if principal_family(kind):
            name = _report_principal_name(principals, pid, kind)
        if not name and (entry["name"] or not entry["family"] or principal.get("principal_name")):
            state = "CONFLICT"
    elif principal.get("name_resolution") in (None, "resolved"):
        name = display_name(principal.get("principal_name") or principal.get("principal_label"), pid)
    context = None if outside_tenant(principal, tenant) else _identity_context_display(principal, claims)
    return {
        "kind": "identity", "type": label, "name": name or label, "id": pid, "id_label": "Object ID",
        **({} if name else {"name_note": name_note(label, code=state, status=principal.get("identity_http_status"))}),
        "source": principal.get("identity_source"),
        **({"context": context} if context else {}),
    }


def _principal_facts(principal: dict, principals: dict | None = None,
                     claims: dict[str, set[str]] | None = None) -> tuple[list[dict], list[dict], list[dict]]:
    facts, unknowns, steps = [], [], []
    state = principal.get("identity_lookup_state")
    kind = principal.get("principal_type")
    subtype = principal.get("principal_subtype")
    relationships = principal.get("owner_lookups") or {}
    permission = {
        "User": "User.ReadBasic.All", "Group": "Group.ReadBasic.All", "ForeignGroup": "Group.ReadBasic.All",
        "ServicePrincipal": "Application.Read.All", "ManagedIdentity": "Application.Read.All",
        "Device": "Device.Read.All",
    }.get(kind)
    if state == "SKIPPED":
        unknowns.append(_line("Not checked: Microsoft Graph was skipped.", "Directory lookup"))
        steps.append(_line("If permitted, rerun without --skip-graph.", "Name and ownership"))
    elif not principal.get("principal_name") or (
        not relationships and kind in {"Group", "ServicePrincipal", "ManagedIdentity"}
    ):
        denied = principal.get("identity_http_status") == 403 or state == "DENIED"
        note = {
            "NOT_FOUND": "Object not found in this tenant.",
            "UNAVAILABLE": "Microsoft Graph authentication unavailable.",
            "TYPE_CONFLICT": "Conflicting object types; no typed lookup.",
            "TYPE_UNAVAILABLE": "No supported object type for a typed lookup.",
            "INVALID_RESPONSE": "Graph did not return the requested object.",
            "ID_ONLY": "Microsoft Graph returned no display name.",
            "UNREADABLE": "Graph could not read this object.",
        }.get(state, "No directory lookup result recorded.")
        if denied:
            note = "Microsoft Graph denied the object read (403)."
        if not principal.get("principal_name") or state not in {"RESOLVED", "ID_ONLY"}:
            unknowns.append(_line(note, "Directory lookup"))
        if permission and (denied or state == "ID_ONLY"):
            steps.append(_line(f"Check delegated {permission} in the active tenant and rerun.", "Display name"))
        if not relationships and kind in {"Group", "ServicePrincipal", "ManagedIdentity"}:
            unknowns.append(_line("No owner read recorded.", "Directory owners"))

    for key, label in (("group", "Group"), ("service_principal", "Enterprise app"),
                       ("application", "App registration")):
        result = relationships.get(key)
        if not result:
            continue
        read = result.get("state")
        for owner in result.get("owners") or []:
            # An owner the owner read returned without a name keeps it from the report's own record of that
            # exact object ID, never from a record of another type.
            known_name = _report_principal_name(principals, owner.get("id"), owner.get("type"))
            if principals is None:
                known_name = display_name(owner.get("display_name"), str(owner.get("id") or ""))
            owner_type = principal_type_label(owner.get("type"))
            owner_label = f"{known_name} ({owner_type})" if known_name else owner_type
            facts.append(_line(owner_label, f"{label} owner", owner.get("id"), "Owner object ID"))
            if not known_name:
                reason = "Name read denied (403)." if owner.get("name_state") == "DENIED" else "Graph returned only limited object information."
                unknowns.append(_line(reason, f"{label} owner name"))
                required = {"User": "User.ReadBasic.All", "ServicePrincipal": "Application.Read.All"}.get(owner.get("type"))
                if required:
                    step = _line(f"Check delegated {required} for owner display names and rerun.", label)
                    if step not in steps:
                        steps.append(step)
        if read == "EMPTY":
            facts.append(_line("No owners returned by Microsoft Graph.", f"{label} owners"))
        elif read == "OTHER_TENANT":
            unknowns.append(_line("Registration is in another tenant; not queried.", "App registration",
                                  principal.get("application_home_tenant_id"), "Home tenant ID"))
        elif read != "COMPLETE":
            note = {
                "DENIED": "Read denied (403).",
                "PARTIAL": "Incomplete owner list; only returned entries are shown.",
                "UNAVAILABLE": "Microsoft Graph unavailable.",
                "NOT_FOUND": "Object not found in the active tenant.",
            }.get(read, "Registration identity or home tenant not established.")
            if result.get("http_status") and read not in {"DENIED", "NOT_FOUND"}:
                note += f" HTTP {result['http_status']}."
            unknowns.append(_line(note, f"{label} owners"))
            if read == "DENIED" or result.get("http_status") == 403:
                required = "GroupMember.Read.All" if key == "group" else "Application.Read.All"
                steps.append(_line(f"Check delegated {required} and retry the owner read.", label))
        if key == "group" and read in {"COMPLETE", "PARTIAL", "EMPTY"}:
            facts.append(_line("Graph v1.0 can omit service principals and some group types.", "Group owner coverage"))

    for link in principal.get("managed_identities") or []:
        rid = link["resource_id"]
        label = "System-assigned resource" if link["kind"] == "SystemAssigned" else "User-assigned identity"
        facts.append(_line(_resource_tail(rid), label, rid, "Resource ID"))
        for attachment in link["attachments"]:
            facts.append(_line(_resource_tail(attachment), "Attached to", attachment, "Resource ID"))
        if link["kind"] == "UserAssigned" and not link["attachments"]:
            facts.append(_line("No attachment returned in readable scope.", "Attachments"))
    context = _identity_context_rows(principal, claims)
    for row in context:
        if row.get("kind") in {"RESOURCE", "USER_ASSIGNED_IDENTITY"} and row.get("evidence") == "ARM_CONFIRMED":
            # The managed-identity link above already lists this exact resource.
            if row.get("graph_reported"):
                facts.append(_line("Microsoft Graph reports the same resource ID.",
                                   "System-assigned resource" if row["kind"] == "RESOURCE" else "User-assigned identity"))
            continue
        shown = _context_line(row)
        facts.append(_line(shown["name"], f"{shown['label']} ({shown['evidence_label']})",
                           shown.get("id", ""), shown.get("id_label", "")))
        if row.get("graph_reported"):
            facts.append(_line("Microsoft Graph reports the same assignment ID.", shown["label"]))
    if len([row for row in context if row.get("evidence") == "ARM_CONFIRMED"]) > 1:
        unknowns.append(_line("ARM recorded more than one backing resource or assignment; none is shown beside the "
                              "name.", "Identity context"))
    policy_confirmed = any(
        row.get("kind") == "POLICY_ASSIGNMENT" and row.get("evidence") == "ARM_CONFIRMED" for row in context
    )
    if (kind == "ManagedIdentity" or subtype == "ManagedIdentity") and not policy_confirmed:
        state = principal.get("managed_identity_lookup_state")
        if state != "COMPLETE" or not principal.get("managed_identities"):
            unknowns.append(_line({
                "DENIED": "Resource Graph read denied. Verify read access to the identity and its consumers.",
                "PARTIAL": "Resource Graph returned partial results.",
                "UNAVAILABLE": "Resource Graph was unavailable.",
                "COMPLETE": "No unique backing resource matched in readable scope.",
            }.get(state, "Only saved resource links are available."), "Resource links"))
    return facts, unknowns, steps


def _enrich_access_action(
    finding: dict,
    context: dict,
) -> None:
    control = finding.get("control")
    if control not in {
        "RBAC and PIM",
        "AI data-plane access",
    }:
        return
    data = _merged_evidence_data(finding)
    if (
        control == "AI data-plane access"
        and not data.get("principal_id")
    ):
        assignment_id = str(
            data.get("assignment_id")
            or finding.get("resource_id")
            or ""
        ).strip().rstrip("/").lower()
        joined = [
            item
            for item in context.get(
                "access_assignment_index",
                {},
            ).get(assignment_id, [])
            if str(item.get("role_name") or "").casefold()
            == str(data.get("role_name") or "").casefold()
            and str(item.get("scope") or "")
            .strip()
            .rstrip("/")
            .casefold()
            == str(
                data.get("scope")
                or finding.get("scope")
                or ""
            )
            .strip()
            .rstrip("/")
            .casefold()
        ]
        if len(joined) == 1:
            data = {
                **data,
                "principal_id": joined[0].get(
                    "principal_id"
                ),
                "principal_name": joined[0].get(
                    "principal_name"
                ),
                "principal_label": joined[0].get(
                    "principal_label"
                ),
                "principal_type": joined[0].get(
                    "principal_type"
                ),
                "principal_type_label": joined[0].get(
                    "principal_type_label"
                ),
                "principal_category": joined[0].get(
                    "principal_category"
                ),
            }
    role = str(
        data.get("role_name")
        or str(finding.get("title") or "").split(":", 1)[0]
        or "role"
    )
    scope = (
        data.get("assignment_scope")
        or data.get("scope")
        or finding.get("scope")
    )
    display = describe_scope(scope, context.get("scope_names", {}))
    scope_label = _scope_label(display)
    principal_id = str(data.get("principal_id") or "")
    review = context.get("principal_index", {}).get(principal_id.lower(), data)
    shown = _principal_display(review, context.get("principals", {}), context.get("tenant_id"),
                               context.get("identity_context_claims"))
    principal_name = "" if shown.get("name_note") else shown["name"]
    principal_label = (
        principal_name
        if principal_name
        and principal_name.lower() != principal_id.lower()
        else principal_id
        or "unnamed principal"
    )
    principal_type = str(
        review.get("principal_type_label")
        or data.get("principal_type_label")
        or data.get("principal_type")
        or "Principal"
    )
    if not principal_id and not principal_name and control == "RBAC and PIM":
        return
    principal_facts, lookup_gaps, lookup_steps = _principal_facts(
        review, context.get("principals"), context.get("identity_context_claims"))
    target = principal_label if principal_label != principal_id else "this principal"
    assignment_id = _scope_key(data.get("assignment_id") or finding.get("resource_id"))
    grant = [
        item for item in context.get("access_assignment_index", {}).get(assignment_id, [])
        if _scope_key(item.get("scope")) == _scope_key(scope)
        and str(item.get("principal_id") or "").lower() == principal_id.lower()
        and (not data.get("role_definition_id")
             or _scope_key(item.get("role_definition_id")) == _scope_key(data["role_definition_id"]))
        and (not data.get("role_name") or item.get("role_name") == data["role_name"])
    ]
    assignment = grant[0] if len(grant) == 1 else {}
    category = str(
        data.get("principal_category") or ""
    ).lower()
    inherited = data.get("inherited_into") or []
    pim_state = str(data.get("pim_state") or "")
    duration_state = str(
        data.get("pim_duration_state") or ""
    )
    end_dates = [
        str(value)
        for value in data.get("end_dates", []) or []
        if value is not None
        and str(value).strip()
        and str(value).strip().lower() != "none"
    ]
    pim_label = pim_state.replace("-", " ") or "duration not established"
    if end_dates:
        duration = (
            f"{pim_label} assignment; observed end "
            f"{_human_list(end_dates)}"
        )
    elif duration_state == "NO_END_REPORTED":
        duration = (
            f"{pim_label} assignment; no end date was reported"
        )
    elif duration_state == "NO_SCHEDULE_INSTANCE":
        duration = (
            f"{pim_label} assignment; no matching readable PIM schedule "
            "instance was observed"
        )
    elif duration_state:
        duration = (
            f"{pim_label} assignment; duration details were "
            f"{duration_state.replace('_', ' ').lower()}"
        )
    else:
        duration = f"{pim_label} assignment"
    result = (
        f"{role} is assigned to {principal_type} {principal_label} at "
        f"{scope_label}; {duration}."
        + (
            f" It is inherited into {len(inherited)} observed child scope(s)."
            if inherited
            else ""
        )
    )
    scope_text = str(scope or "").lower()
    resource_scoped = (
        "/resourcegroups/" in scope_text
        and "/providers/" in scope_text
        and not scope_text.endswith("/resourcegroups")
    )
    portal = (
        f"{scope_label} > Access control (IAM) > Role assignments; "
        + (
            "Microsoft Entra admin center > Privileged Identity Management > "
            "Azure resources for eligible/time-bound access"
            if resource_scoped
            else "Microsoft Entra PIM when eligible access is used"
        )
    )
    if category == "human":
        action = (
            f"Confirm why {target} needs "
            f"{role} at {scope_label}. If standing access is not required, "
            + (
                "use Microsoft Entra PIM directly where resource eligibility "
                "is supported (not the resource IAM page), or choose a "
                "narrower role/scope through access review; "
                if resource_scoped
                else (
                    "move the approved access to PIM/time-bound activation or "
                    "a narrower role/scope through access review; "
                )
            )
            + "do not remove access automatically."
        )
        verification = (
            "The named user retains only approved role/scope, PIM approval/"
            "duration is documented where used, and required access still "
            "works."
        )
    elif category == "workload":
        action = (
            f"Confirm which operations {target} needs with the accountable service team. "
            f"Test a narrower alternative to {role} before any approved change; do not interrupt the workload."
        )
        verification = (
            "The workload succeeds with the approved least-privilege role/"
            "scope and its owner/dependency test is recorded."
        )
    elif category == "group":
        action = (
            f"Review membership and the need for {role} with the group owner. Test the "
            "proposed scope before any approved change."
        )
        verification = (
            "Membership/ownership and business need are current, and the "
            "approved role/scope is documented."
        )
    else:
        action = f"Verify the principal type and need for {role} at this scope before changing access."
        verification = "The exact principal, role, scope and approved purpose are documented."
    if control == "AI data-plane access":
        data_actions = data.get("data_actions") or []
        result = (
            f"{role} grants AI data actions"
            + (
                f" to {principal_type} {principal_label}"
                if principal_id or principal_name
                else ""
            )
            + f" at {scope_label}: "
            f"{_human_list(data_actions)}."
        )
        action = (
            (
                f"Confirm with the accountable team that {target} has "
                f"the need for {role} at {scope_label}. Test the workload, "
                "then keep only the required data actions and scope; do not "
                "interrupt the service automatically."
            )
            if principal_id or principal_name
            else (
                "Confirm which application or person uses these AI data "
                f"actions at {scope_label}; keep only the actions and scope "
                "required for the approved workload, after testing service "
                "behavior."
            )
        )
        verification = (
            "The approved caller can perform required AI operations and no "
            "unneeded data action remains at a wider scope."
        )
    eligible = data.get("active_assignment_observed") is False
    unreadable = "role-definition" in (finding.get("tags") or [])
    if eligible:
        duration = "Eligible only; no matching active assignment observed"
        result = f"{principal_type} {principal_label}: {role} at {scope_label}. {duration}."
        action = "Review PIM activation approval, MFA, justification and duration. Eligibility is not active access."
        verification = "The eligibility and activation controls match the documented business need."
    if unreadable:
        role = "Unreadable role"
        result = f"Active assignment for {principal_label} at {scope_label}; the role definition was unreadable."
        action = "Check Microsoft.Authorization/roleDefinitions/read at the assignment scope and rerun."
        verification = "The exact role definition is readable and its privileges have been assessed."
    if data.get("condition") and not data.get("condition_evaluated"):
        lookup_gaps.append(_line("Assignment condition not evaluated; effective access is unknown."))
    facts = [_line(role, "Azure role" if not eligible else "Eligible role"),
             _line(display.get("name") or "Identified by ID", display["type"],
                   display["id"], f"{display['type']} ID")]
    if control == "RBAC and PIM" and not unreadable:
        facts.append(_line(duration, "PIM"))
    if control == "AI data-plane access":
        facts.extend(_line(operation, "Data action") for operation in data.get("data_actions") or [])
    facts.extend(principal_facts)
    activity = assignment.get("authorization_events") or []
    if assignment.get("authorization_scope"):
        facts.append(_line(assignment["authorization_scope"], "Evidence scope"))
    for event in activity:
        facts.append(_line(f"{event['operation']} on {_resource_tail(event['resource_id'])}",
                           "Activity Log · " + event["timestamp"], event["resource_id"], "Resource ID"))
    if activity:
        facts.append(_line("These operations do not establish a need for the full role.", "Activity limit"))
    elif assignment and not eligible:
        facts.append(_line("No successful operation attributed to this grant in the available Activity Log.",
                           "Use not established"))
    gap = (
        "Privilege could not be classified." if unreadable else
        "Review eligibility; no active grant to remove." if eligible else
        "Need for these data actions at this scope is not established." if control == "AI data-plane access" else
        f"Standing {role} access. Business need and minimum scope not established."
        if pim_state in {"standing-active", "permanent-active"} else
        "Approval, duration or minimum scope still needs review."
    )
    short = (
        action if eligible or unreadable else
        f"Confirm the required data actions for {target}. Test a narrower scope before changing access."
        if control == "AI data-plane access" else
        f"Review the need for {role}. Test narrower access before any approved change; do not interrupt the workload."
        if category == "workload" else
        f"Review the need for {role}. Test narrower or time-limited access before any approved change."
    )
    guidance = finding.setdefault("guidance", {})
    guidance["customer_subject_id"] = principal_id
    guidance["customer_subject_name"] = principal_name if principal_name.lower() != principal_id.lower() else ""
    finding["decision"] = {
        "existing": facts, "missing": [_line(gap), *lookup_gaps],
        "action": [_line(short), *lookup_steps],
    }
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[
            action,
            *(step["text"] for step in lookup_steps),
            "Record the owner, business purpose, approval, and verification result.",
        ],
        closure=verification,
        owner="Identity/RBAC owner and affected application owner",
        destination=portal,
        reason=(
            "Broad or standing access can inherit to multiple resources; "
            "least privilege must be verified without disrupting users or "
            "workloads."
        ),
        limit=(
            "Azure Owner is a role, not a workload owner. Directory ownership or a resource "
            "attachment does not prove business responsibility. A matching Activity Log event "
            "shows one authorized operation, not that the full role is necessary or safe to remove."
        ),
    )
    guidance["customer_subject_label"] = principal_label
    guidance["customer_subject_type"] = principal_type
    guidance["customer_subject_scope"] = scope_label
    guidance["customer_subject_role"] = role


def _service_hosts(data: dict) -> list[str]:
    return [str(host) for host in data.get("service_endpoint_hosts") or [] if str(host).strip()]


def _service_hosts_text(data: dict) -> str:
    hosts = _service_hosts(data)
    return _human_list(hosts) if hosts else ""


def _network_endpoint_lines(data: dict) -> list[dict]:
    """Service hostname(s) for this exact resource, or why none is shown, then private endpoint resources."""
    hosts = _service_hosts(data)
    lines = [_line(host, "Service endpoint") for host in hosts]
    if not hosts:
        state = data.get("service_endpoint_state")
        if state == "NOT_SUPPORTED":
            pass
        elif state:
            lines.append(_line(str(data.get("service_endpoint_reason") or "Not established."), "Service endpoint"))
        elif "posture" in data:
            lines.append(_line(
                "Not recorded in this saved report. A rescan with the current AIxSec version records "
                "the hostname Azure supplies for this resource.", "Service endpoint",
            ))
    for endpoint in data.get("private_endpoint_ids") or []:
        lines.append(_line(_resource_tail(endpoint), "Private endpoint resource", str(endpoint), "Private endpoint ID"))
    return lines


def _enrich_network_action(finding: dict, context: dict) -> None:
    if finding.get("control") != "AI network exposure":
        return
    data = _merged_evidence_data(finding)
    kind = _resource_kind(finding, context)
    posture = str(data.get("posture") or "unresolved")
    public = data.get("public_network_access")
    default_action = data.get("network_acl_default_action")
    private_endpoint = bool(
        data.get("private_endpoint_observed")
    )
    hosts = _service_hosts_text(data)
    portal = f"{kind} > Networking"
    if (
        kind == "Search service"
        and posture == "unrestricted-public"
        and (data.get("search_ip_rule_count") or 0) == 0
    ):
        result = (
            f"Public Search endpoint {hosts + ' ' if hosts else ''}is enabled with zero IP firewall rules "
            f"and {'an observed' if private_endpoint else 'no observed'} "
            "private endpoint."
        )
        action = (
            "Identify and test every authorized Search client first. Then use "
            "approved IP rules, selected networks/private endpoints, or "
            "disable public access according to the design; do not narrow "
            "access before client validation."
        )
        closure = (
            "Authorized clients still connect through the approved path and "
            "the Search service no longer has unintended unrestricted public "
            "access."
        )
    elif posture == "unrestricted-public":
        result = (
            f"{kind} allows public access"
            + (f" to {hosts}" if hosts else "")
            + (
                f" with firewall default {default_action}"
                if default_action
                else " without a confirmed deny/default firewall boundary"
            )
            + "."
        )
        action = (
            "Confirm and test authorized client, DNS, and egress paths; then "
            "restrict the service firewall/public setting through change "
            "control if unrestricted access is not approved."
        )
        closure = (
            "Authorized clients use the approved network path and management "
            "metadata matches the intended public/firewall/private-endpoint "
            "design."
        )
    elif finding.get("status") == "PASS":
        result = (
            f"{kind} reports {posture.replace('-', ' ')} network posture; "
            "public and firewall settings match the narrow configured state."
        )
        action = (
            "Keep the approved network configuration and recheck DNS/routing "
            "and client access after network changes."
        )
        closure = (
            "The approved client path continues to work and configuration/"
            "routing evidence remains current."
        )
    else:
        result = (
            f"{kind} network posture"
            + (f" for {hosts}" if hosts else "")
            + f" is {posture.replace('-', ' ')}; the "
            "effective client path still needs owner verification."
        )
        action = (
            "Verify the public setting, firewall/default action, private "
            "endpoint approval, DNS, and authorized client path before "
            "changing network access."
        )
        closure = (
            "The effective client path and approved network boundary are "
            "documented with current configuration/routing evidence."
        )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=closure,
        owner="Network owner and service/application owner",
        destination=portal,
        reason=(
            "Network restrictions must reduce exposure without blocking "
            "authorized clients."
        ),
        limit=(
            "Management settings and private-endpoint presence do not prove "
            "DNS, routing, reachability, authentication, or isolation."
            + (" A service hostname identifies the service; it is not evidence that it is reachable." if hosts else "")
        ),
    )


def _enrich_gateway_relationship_action(
    finding: dict,
) -> None:
    if finding.get("control") != "AI gateway relationship":
        return
    data = _merged_evidence_data(finding)
    matched = data.get("matched_resource_ids") or []
    backend_state = str(
        data.get("backend_metadata_source_state") or ""
    ).upper()
    blind_spots = [
        str(value).upper()
        for value in data.get("blind_spots", []) or []
    ]
    read_gap_markers = (
        "FAILED",
        "PARTIAL",
        "MALFORMED",
        "DENIED",
        "UNAVAILABLE",
    )
    read_gaps = []
    if data.get("complete") is not True:
        read_gaps.append(
            "one or more requested APIM relationship reads were incomplete"
        )
    if backend_state in read_gap_markers:
        read_gaps.append(
            f"backend metadata source was {backend_state.lower()}"
        )
    read_gaps.extend(
        value.replace("_", " ").lower()
        for value in blind_spots
        if any(marker in value for marker in read_gap_markers)
    )
    limits = []
    limit_labels = {
        "BACKEND_METADATA_INDEX_NOT_DOCUMENTED": (
            "backend metadata used a best-effort projection"
        ),
        "EFFECTIVE_POLICY_EXECUTION_NOT_EVALUATED": (
            "effective policy execution was not evaluated"
        ),
        "PRODUCT_POLICY_SCOPE_UNASSESSED": (
            "product policy scope was not assessed"
        ),
        "RUNTIME_TRAFFIC_NOT_OBSERVED": (
            "runtime traffic was not observed"
        ),
    }
    for value in blind_spots:
        if value in limit_labels:
            limits.append(limit_labels[value])
    api_count = data.get("api_count_examined")
    candidate_count = data.get(
        "configured_route_candidate_count"
    )
    if matched:
        result = (
            f"Retained APIM metadata matched {len(matched)} exact inventoried "
            "AI resource(s)."
        )
        action = (
            "Confirm the owning application and retained API/default/backend "
            "relationship, then verify policy selection and runtime traffic "
            "separately."
        )
    elif read_gaps:
        result = (
            "No exact inventoried AI resource match was established because "
            "the APIM relationship evidence was incomplete: "
            + _human_list(list(dict.fromkeys(read_gaps)))
            + "."
        )
        action = (
            "Restore only the named failed, denied, partial, or malformed APIM "
            "relationship read, then review the retained metadata before "
            "asserting a route."
        )
    else:
        result = (
            "The complete retained APIM relationship evidence"
            + (
                f" examined {api_count} API(s)"
                if isinstance(api_count, int)
                else ""
            )
            + (
                f" and {candidate_count} configured route candidate(s)"
                if isinstance(candidate_count, int)
                else ""
            )
            + "; no exact inventoried AI resource matched."
        )
        action = (
            "Document the no-match result. If an application owner expects an "
            "AI route, use the approved optional policy inspection or an "
            "independent runtime verification path; no access change is implied."
        )
    refs = data.get("hosted_app_references") or []
    indicators = data.get("policy_indicators") or []
    if not matched and not read_gaps and (refs or indicators):
        result = "No exact AI backend match was found in the retained direct route metadata."
    if refs:
        result += " Hosted app references: " + "; ".join(
            f"{_resource_tail(ref['resource_id'])} ({ref['relationship']})" for ref in refs
        ) + ". These are not direct AI routes."
    if indicators:
        labels = sorted({item["control"] for scope in indicators for item in scope["declarations"]})
        result += " Policy declarations: " + ", ".join(labels) + ". Effective enforcement was not verified."
    if (refs or indicators) and not read_gaps:
        action = "Verify the selected backend and caller authorization separately from outbound authentication."
    if limits:
        result += " Inspection limits: " + _human_list(limits) + "."
    if data.get("policy_routing_opt_in") is False:
        result += (
            " Policy XML routing inspection was not requested; this is an "
            "optional boundary, not a failed read."
        )
    steps = [action]
    if indicators:
        steps.append(
            "Check the effective policy chain, conditions, token limits, safety and metrics. "
            "Verify keyless managed identity and least privilege on the selected backend where supported. "
            "Backend credentials can be configured independently of XML."
        )
    if data.get("policy_routing_opt_in") is not True:
        steps.append(
            "If static policy-route evidence is needed and receiving policy "
            "XML is approved, run a separate scan with "
            "--include-apim-policy-routing; this opt-in remains configuration "
            "evidence, not proof of effective runtime routing."
        )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=steps,
        closure=(
            "The expected gateway-to-AI relationship is documented from exact "
            "configuration or approved runtime evidence, or the complete "
            "no-match result is accepted by the owning application team."
        ),
        owner="API Management and AI backend owner",
        destination="Named API Management service > APIs / Backends / Policies",
        reason=(
            "Management metadata can show exact configured matches or a "
            "complete no-match, but not effective policy selection or runtime "
            "traffic."
        ),
        limit=(
            "Best-effort backend projection, optional policy inspection, and "
            "runtime traffic are disclosed boundaries rather than failed reads."
        ),
    )


def _enrich_policy_action(finding: dict) -> None:
    if finding.get("control") != "AI policy guardrails":
        return
    data = _merged_evidence_data(finding)
    result, action = _policy_customer_decision(
        finding,
        data,
    )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=(
            "The scenario has an approved effective deny/constraint or a "
            "documented owned exception, verified against the exact scope."
        ),
        owner="Azure Policy / landing-zone owner",
        destination="Azure portal > Policy > Assignments, Exemptions, and Compliance",
        reason=(
            "Policy presence alone does not prove that the intended deployment "
            "is blocked at the assessed scope."
        ),
        limit=(
            "This is an evidence-based create-time decision, not a deployment "
            "test or a universal organization baseline."
        ),
    )


def _enrich_model_action(finding: dict) -> None:
    if finding.get("control") != "AI model lifecycle":
        return
    if finding.get("status") == "NOT_APPLICABLE":
        return
    data = _merged_evidence_data(finding)
    if (
        finding.get("status") == "UNKNOWN"
        or not data.get("model_name")
        or not data.get("model_version")
    ):
        action = (
            "Restore the complete model-deployment and safety-policy metadata "
            "read before making a lifecycle, upgrade, or policy decision."
        )
        _set_customer_action(
            finding,
            result=(
                "Model deployment evidence was incomplete; no deployed model, "
                "version, lifecycle state, or safety-policy configuration is "
                "asserted."
            ),
            action=action,
            steps=[action],
            closure=(
                "The complete deployment read names the model/version and "
                "safety-policy reference, or confirms no deployment at scope."
            ),
            owner="Model / AI platform owner",
            destination=(
                "Foundry or AI account > Model deployments and RAI/content "
                "filters"
            ),
            reason=(
                "Incomplete deployment evidence cannot support an upgrade or "
                "configuration decision."
            ),
            limit=(
                "No deployment presence, absence, version, or safety-policy "
                "claim is made from the incomplete read."
            ),
        )
        return
    model = str(data.get("model_name") or "model")
    version = str(data.get("model_version") or "version not reported")
    state = str(
        data.get("provisioning_state") or "state not reported"
    )
    policy = str(
        data.get("rai_policy_name") or "RAI policy not reported"
    )
    result = (
        f"Deployment uses {model} version {version}; provisioning state "
        f"{state}; safety policy {policy}."
    )
    action = (
        f"Have the model owner confirm support/retirement for {model} "
        f"{version}, deployment purpose, and the linked content-filter/RAI "
        "policy; record the upgrade or exception decision."
    )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=(
            f"{model} {version} has an owner, supported-version/retirement "
            "decision, and approved safety-policy evidence."
        ),
        owner="Model / AI platform owner",
        destination="Foundry or AI account > Model deployments and RAI/content filters",
        reason=(
            "Every deployed model/version needs an owner, lifecycle decision, "
            "and linked safety configuration."
        ),
        limit=(
            "Management metadata does not prove runtime output quality or "
            "content-filter behavior."
        ),
    )


def _enrich_rai_action(
    finding: dict,
    context: dict,
) -> None:
    if (
        finding.get("control")
        != "Responsible AI configuration"
        or not str(
            finding.get("finding_id") or ""
        ).startswith("rai-unavailable-")
    ):
        return
    account = _resource_tail(
        finding.get("resource_id")
        or finding.get("scope")
    )
    result = (
        f"Content-filter and RAI policy configuration for account {account} "
        "was not verified because the RAI policy collector did not return a "
        "readable result. This does not show that content filters are disabled."
    )
    action = (
        f"Retry the content-filter policy check for account {account}. Do not "
        "change the filters based on this incomplete check."
    )
    gap = _exact_coverage_gap(
        finding,
        context,
        "AI RAI Policies",
    )
    if gap:
        reason = str(
            gap.get("reason")
            or "The exact RAI policy read did not complete."
        ).rstrip(".")
        http_status = gap.get("http_status")
        error_code = str(
            gap.get("error_code") or ""
        ).upper()
        confirmed_denial = bool(
            http_status == 403
            and (
                "AUTHORIZATION" in error_code
                or "FORBIDDEN" in error_code
                or "403" in error_code
            )
        )
        status_text = (
            f"HTTP {http_status}: "
            if http_status
            and f"http {http_status}"
            not in reason.lower()
            else ""
        )
        result += (
            f" Exact read failure: {status_text}{reason}."
        )
        if confirmed_denial:
            action = (
                "Have the scan operator check this scan identity's "
                "Microsoft.CognitiveServices/accounts/raiPolicies/read at "
                f"account {account}, then retry the exact RAI policy read; do "
                "not broaden access beyond that account."
            )
        else:
            action = (
                f"Resolve the recorded RAI policy read failure for account "
                f"{account}, then retry that exact account read; do not change "
                "content-filter configuration from this incomplete result."
            )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action],
        closure=(
            f"The exact RAI policy read for account {account} completes and "
            "the configured content-filter policies are reviewed separately "
            "from runtime behavior."
        ),
        owner="AI safety or model owner",
        destination=(
            f"AI account {account} > RAI policies / content filters"
        ),
        reason=(
            "Unreadable policy metadata prevents a configuration conclusion; "
            "it does not establish that filters are disabled or ineffective."
        ),
        limit=(
            "Management metadata does not prove runtime content-filter "
            "behavior, prompt-shield effectiveness, or application safety."
        ),
    )


def _budget_notification_profile(
    data: dict,
    *threshold_types: str,
) -> dict:
    matching = [
        item
        for item in data.get("notifications", []) or []
        if isinstance(item, dict)
        and str(
            item.get("threshold_type") or ""
        ).lower()
        in threshold_types
    ]
    enabled_count = sum(
        item.get("enabled") is True
        for item in matching
    )
    state = (
        "absent"
        if not matching
        else "enabled"
        if enabled_count == len(matching)
        else "disabled"
        if enabled_count == 0
        else "mixed"
    )
    return {
        "state": state,
        "notifications": matching,
        "names": [
            str(
                item.get("name")
                or "unnamed notification"
            )
            for item in matching
        ],
    }


def _budget_notification_fact(
    label: str,
    profile: dict,
) -> str:
    notifications = profile["notifications"]
    if not notifications:
        return f"No {label} notification is configured."
    facts = []
    for item in notifications:
        name = str(
            item.get("name")
            or f"unnamed {label} notification"
        )
        threshold = item.get("threshold")
        threshold_text = (
            f" at {threshold:g}%"
            if isinstance(threshold, (int, float))
            else ""
        )
        recipient_present = bool(
            item.get("contact_emails")
            or item.get("contact_roles")
            or item.get("contact_groups")
        )
        facts.append(
            f"{name}{threshold_text} is "
            f"{'enabled' if item.get('enabled') is True else 'disabled'}"
            + (
                " with a configured recipient path"
                if recipient_present
                else " with no recipient"
            )
        )
    prefix = (
        f"{label.capitalize()} notification"
        if len(facts) == 1
        else f"{label.capitalize()} notifications"
    )
    return f"{prefix}: {_human_list(facts)}."


def _budget_customer_action(
    data: dict,
    status: str,
) -> str:
    if status == "PASS":
        base_action = (
            "Keep the enabled actual-cost and forecast notifications, retain "
            "the current budget period/scope, and validate a known-safe "
            "notification outside AIxSec."
        )
        _, alert_action = _budget_alert_decision(
            data
        )
        return " ".join(
            _unique_guidance_texts(
                [
                    base_action,
                    alert_action,
                ]
            )
        )
    actual = _budget_notification_profile(
        data,
        "actual",
    )
    forecast = _budget_notification_profile(
        data,
        "forecast",
        "forecasted",
    )
    parts = []
    if data.get("time_state") != "active":
        parts.append("Set a current budget period.")
    if actual["state"] == "absent":
        parts.append(
            "Add an enabled actual-cost notification with an approved "
            "recipient."
        )
    elif actual["state"] in {"disabled", "mixed"}:
        parts.append(
            "Enable the configured actual-cost notification"
            + (
                "s"
                if len(actual["notifications"]) != 1
                else ""
            )
            + " and add an approved recipient where missing."
        )
    elif any(
        not (
            item.get("contact_emails")
            or item.get("contact_roles")
            or item.get("contact_groups")
        )
        for item in actual["notifications"]
    ):
        parts.append(
            "Add an approved recipient to each enabled actual-cost "
            "notification that lacks one."
        )
    if forecast["state"] == "absent":
        parts.append(
            "Add an enabled forecast notification with an approved recipient."
        )
    elif forecast["state"] in {
        "disabled",
        "mixed",
    }:
        parts.append(
            "Enable the configured forecast notification"
            + (
                "s"
                if len(forecast["notifications"]) != 1
                else ""
            )
            + " and add an approved recipient where missing."
        )
    elif any(
        not (
            item.get("contact_emails")
            or item.get("contact_roles")
            or item.get("contact_groups")
        )
        for item in forecast["notifications"]
    ):
        parts.append(
            "Add an approved recipient to each enabled forecast notification "
            "that lacks one."
        )
    reasons = [
        str(value)
        for value in data.get("reasons", []) or []
    ]
    if any(
        value.startswith("Referenced action group")
        for value in reasons
    ):
        parts.append(
            "Repair only the referenced action-group receiver path reported "
            "in the evidence."
        )
    if data.get("filters"):
        parts.append(
            "Confirm that the filtered scope matches the approved cost-control "
            "design."
        )
    if data.get("amount") is None:
        parts.append("Restore the budget amount evidence.")
    if data.get("current_spend") is None:
        parts.append(
            "Restore current-spend evidence; do not treat missing spend as "
            "zero."
        )
    _, alert_action = _budget_alert_decision(
        data
    )
    if alert_action:
        parts.append(alert_action)
    return " ".join(
        _unique_guidance_texts(parts)
    ) or (
        "Review the retained budget reasons with the scoped FinOps owner and "
        "correct only the confirmed gap."
    )


def _budget_alert_decision(
    data: dict,
) -> tuple[str, str]:
    matching = [
        item
        for item in data.get(
            "matching_alerts",
            [],
        )
        or []
        if isinstance(item, dict)
    ]
    ambiguous = [
        item
        for item in data.get(
            "ambiguous_alerts",
            [],
        )
        or []
        if isinstance(item, dict)
    ]
    state = str(
        data.get("fired_evidence_state") or ""
    )
    if matching:
        facts = []
        for item in matching:
            alert_type = str(
                item.get("definition_type")
                or item.get("alert_type")
                or "type not reported"
            )
            status = str(
                item.get("status")
                or "status not reported"
            )
            threshold = item.get(
                "threshold_percent"
            )
            facts.append(
                f"{item.get('name') or 'unnamed alert'}: type "
                f"{alert_type}, status {status}"
                + (
                    f", threshold {threshold:g}%"
                    if isinstance(
                        threshold,
                        (int, float),
                    )
                    else ""
                )
            )
        return (
            "Matched budget alert evidence: "
            + _human_list(facts)
            + ". This is separate from configured notifications, delivery, "
            "and actual cost anomalies.",
            "Review the matched budget alert status"
            + (
                " and retained threshold"
                if any(
                    item.get(
                        "threshold_percent"
                    )
                    is not None
                    for item in matching
                )
                else ""
            )
            + " with the scoped FinOps owner; keep notification delivery and "
            "actual anomaly investigation separate.",
        )
    if state == "unknown":
        if ambiguous:
            return (
                f"{len(ambiguous)} cost alert row(s) were readable but could "
                "not be attributed exactly to this budget; no firing "
                "conclusion is made.",
                "Resolve exact budget/type/scope attribution before acting on "
                "the alert evidence.",
            )
        return (
            "Budget alert evidence was unreadable or incomplete; no firing "
            "conclusion is made.",
            "Complete the exact budget-alert read before acting on firing "
            "evidence.",
        )
    if state == "none-observed":
        return (
            "No exact budget alert row matched this budget in the complete "
            "readable alert inventory; this does not prove notification "
            "delivery or normal spend.",
            "",
        )
    return (
        "Budget alert firing evidence was not established.",
        "",
    )


def _budget_customer_result(
    data: dict,
) -> str:
    name = str(data.get("name") or "unnamed")
    actual = _budget_notification_profile(
        data,
        "actual",
    )
    forecast = _budget_notification_profile(
        data,
        "forecast",
        "forecasted",
    )
    handled_prefixes = (
        "Notification ",
        "No actual-cost threshold",
        "No forecast threshold",
    )
    remaining = [
        str(value).rstrip(".")
        for value in data.get("reasons", []) or []
        if not str(value).startswith(
            handled_prefixes
        )
    ]
    alert_fact, _ = _budget_alert_decision(data)
    return " ".join(
        _unique_guidance_texts(
            [
                f"Budget {name}.",
                alert_fact,
                _budget_notification_fact(
                    "actual-cost",
                    actual,
                ),
                _budget_notification_fact(
                    "forecast",
                    forecast,
                ),
                (
                    f"Other retained conditions: {_human_list(remaining)}."
                    if remaining
                    else ""
                ),
                (
                    "Notification delivery was not verified."
                    if data.get("delivery_verified")
                    is not True
                    else ""
                ),
            ]
        )
    )


def _budget_coverage_customer_decision(
    data: dict,
    status: str,
) -> tuple[str, str, str]:
    reasons = " ".join(
        str(value).lower()
        for value in data.get("reasons", []) or []
    )
    if status == "FAIL":
        return (
            "No budget is configured for this subscription.",
            "Open Cost Management > Budgets and create an approved budget "
            "with enabled actual and forecast notifications and the intended "
            "recipients.",
            "Cost Management > Budgets",
        )
    if status == "UNKNOWN":
        if "unreadable" in reasons:
            result = (
                "Budget configuration could not be determined because the "
                "budget inventory was unreadable."
            )
        elif (
            "partial" in reasons
            or "incomplete" in reasons
            or "pagination" in reasons
        ):
            result = (
                "Budget configuration could not be determined because the "
                "budget inventory was incomplete."
            )
        else:
            result = (
                "Budget configuration could not be determined because exact "
                "subscription budget inventory evidence was not retained."
            )
        return (
            result,
            "Retry the exact budget inventory for this subscription. Make no "
            "budget configuration changes until the inventory is complete.",
            "Cost Management > Budgets (retry budget inventory)",
        )
    return (
        "Budget coverage requires owner review.",
        "Review the exact subscription budget inventory with the scoped "
        "FinOps owner.",
        "Cost Management > Budgets",
    )


def _enrich_budget_assessment_rows(
    assessments: list[dict],
    *,
    legacy_refresh: bool,
    cloud_name: str,
    inventory_evidence: dict[str, dict],
) -> None:
    for assessment in assessments:
        kind = str(
            assessment.get("kind") or ""
        ).lower()
        if kind == "budget":
            actual = _budget_notification_profile(
                assessment,
                "actual",
            )
            forecast = _budget_notification_profile(
                assessment,
                "forecast",
                "forecasted",
            )
            assessment["actual_notification_state"] = (
                actual["state"]
            )
            assessment["forecast_notification_state"] = (
                forecast["state"]
            )
            assessment["actual_notification_names"] = (
                actual["names"]
            )
            assessment["forecast_notification_names"] = (
                forecast["names"]
            )
            assessment["action"] = _budget_customer_action(
                assessment,
                str(assessment.get("status") or ""),
            )
            assessment["presentation_summary"] = (
                _budget_customer_result(
                    assessment
                )
            )
            continue
        if kind == "budget-coverage":
            (
                coverage_result,
                coverage_action,
                coverage_destination,
            ) = _budget_coverage_customer_decision(
                assessment,
                str(
                    assessment.get("status") or ""
                ),
            )
            assessment["presentation_summary"] = (
                coverage_result
            )
            assessment["action"] = coverage_action
            assessment[
                "presentation_destination"
            ] = coverage_destination
            continue
        if (
            "anomaly" in kind
            or "scheduled" in kind
        ):
            (
                current_status,
                current_severity,
            ) = _cost_anomaly_current_interpretation(
                assessment,
                cloud_name,
                inventory_evidence.get(
                    str(
                        assessment.get(
                            "subscription_id"
                        )
                        or ""
                    ).lower()
                ),
            )
            assessment["action"] = (
                _cost_anomaly_customer_action(
                    assessment,
                    current_status,
                    inventory_evidence.get(
                        str(
                            assessment.get(
                                "subscription_id"
                            )
                            or ""
                        ).lower()
                    ),
                )
            )
            assessment["presentation_summary"] = (
                _cost_anomaly_customer_result(
                    assessment,
                    current_status,
                    inventory_evidence.get(
                        str(
                            assessment.get(
                                "subscription_id"
                            )
                            or ""
                        ).lower()
                    ),
                )
            )
            if legacy_refresh:
                assessment[
                    "legacy_interpretation"
                ] = True
                assessment[
                    "legacy_interpretation_note"
                ] = (
                    f"Historic scan status {assessment.get('status')}/"
                    f"{assessment.get('severity')} retained; presentation "
                    "refreshed from saved evidence without a new Azure scan."
                )
                assessment[
                    "presentation_status"
                ] = current_status
                assessment[
                    "presentation_severity"
                ] = current_severity


def _cost_anomaly_customer_action(
    data: dict,
    status: str,
    inventory_evidence: dict | None = None,
) -> str:
    kind = str(data.get("kind") or "").lower()
    if status == "NOT_APPLICABLE":
        return (
            "Document the cloud-specific cost anomaly monitoring and response "
            "process; do not create a public-Azure anomaly notification from "
            "this result."
        )
    if data.get("action_id"):
        if status == "PASS":
            return (
                "Keep this enabled daily InsightAlert and validate a "
                "known-safe notification; this proves rule configuration, "
                "not anomaly occurrence or receipt."
            )
        if status == "UNKNOWN":
            return (
                "Resolve the unreadable or invalid rule evidence before "
                "changing configuration."
            )
        if data.get(
            "other_usable_daily_notification"
        ) is True:
            return (
                "Another usable daily InsightAlert exists; document or remove "
                "this unusable duplicate through the owning process."
            )
        if data.get(
            "scheduled_action_inventory_complete"
        ) is False:
            return (
                "Correct this retained rule, then complete the scheduled-action "
                "inventory before concluding that no other usable daily rule "
                "exists."
            )
        return (
            "In this subscription, open Cost Management > Cost alerts and "
            "correct this anomaly notification rule, or use + Add > Anomaly "
            "to create another enabled daily rule with the intended "
            "recipients."
        )
    reasons = " ".join(
        str(value).lower()
        for value in data.get("reasons", []) or []
    )
    if (
        status == "UNKNOWN"
        or "incomplete" in reasons
        or "unreadable" in reasons
    ):
        if (
            inventory_evidence
            and inventory_evidence.get(
                "access_denied"
            )
            is True
        ):
            return (
                f"For subscription {data.get('subscription_id')}, have the "
                "scan operator verify "
                "Microsoft.CostManagement/scheduledActions/read, then retry "
                "the scheduled-action list. Do not change configuration from "
                "this denied read."
            )
        return (
            "Complete the scheduled-action inventory before changing anomaly "
            "notification configuration."
        )
    return (
        "In this subscription, open Cost Management > Cost alerts > + Add > "
        "Anomaly, create an enabled daily notification, and add the intended "
        "recipients."
    )


def _cost_anomaly_current_interpretation(
    data: dict,
    cloud_name: str,
    inventory_evidence: dict | None = None,
) -> tuple[str, str]:
    if str(cloud_name or "").lower() != "azurecloud":
        return "NOT_APPLICABLE", "INFO"
    if data.get("action_id"):
        recipients = data.get("recipients")
        recipient_values = (
            [
                str(value).strip()
                for value in recipients
                if str(value).strip()
            ]
            if isinstance(recipients, list)
            else []
        )
        recipient_shape_invalid = bool(
            isinstance(recipients, list)
            and any(
                re.fullmatch(
                    r"[^@\s]+@[^@\s]+\.[^@\s]+",
                    value,
                )
                is None
                for value in recipient_values
            )
        )
        if (
            data.get(
                "configuration_evidence_indeterminate"
            )
            is True
            or data.get("enabled") is None
            or str(
                data.get("frequency_state")
                or ""
            )
            == "unknown"
            or (
                "frequency_state" not in data
                and str(
                    data.get("frequency") or ""
                ).lower()
                != "daily"
            )
            or data.get("schedule_state")
            == "unknown"
            or data.get("schedule_state")
            not in {
                "active",
                "future",
                "expired",
            }
            or data.get("recipient_state")
            == "malformed"
            or not isinstance(recipients, list)
            or recipient_shape_invalid
        ):
            return "UNKNOWN", "MEDIUM"
        usable = bool(
            data.get("enabled") is True
            and str(
                data.get("frequency") or ""
            ).lower()
            == "daily"
            and data.get("schedule_state")
            == "active"
            and recipient_values
        )
        if usable:
            return "PASS", "INFO"
        if data.get(
            "other_usable_daily_notification"
        ) is True:
            return "REVIEW", "MEDIUM"
        return "FAIL", "HIGH"
    reasons = " ".join(
        str(value).lower()
        for value in data.get("reasons", []) or []
    )
    if (
        "unreadable" in reasons
        or "incomplete" in reasons
        or str(data.get("status") or "")
        == "UNKNOWN"
    ):
        return "UNKNOWN", "MEDIUM"
    if str(data.get("status") or "") == "NOT_APPLICABLE":
        return "NOT_APPLICABLE", "INFO"
    subscription_id = str(
        data.get("subscription_id") or ""
    ).lower()
    exact_subscription_scope = bool(
        subscription_id
        and _scope_key(data.get("scope"))
        == f"/subscriptions/{subscription_id}"
        and (
            not data.get(
                "scheduled_action_inventory_scope"
            )
            or _scope_key(
                data.get(
                    "scheduled_action_inventory_scope"
                )
            )
            == f"/subscriptions/{subscription_id}"
        )
    )
    excluded_count = data.get(
        "excluded_non_anomaly_action_count"
    )
    unrecognized_count = data.get(
        "unrecognized_action_count"
    )
    retained_item_count = data.get(
        "scheduled_action_item_count"
    )
    def complete_inventory_proves_absence(
        *,
        complete: bool,
        item_count: object,
    ) -> bool:
        if (
            not complete
            or not _is_nonnegative_int(
                item_count
            )
        ):
            return False
        retained_complete = data.get(
            "scheduled_action_inventory_complete"
        )
        if (
            retained_complete is not None
            and retained_complete is not True
        ):
            return False
        if (
            retained_item_count is not None
            and (
                not _is_nonnegative_int(
                    retained_item_count
                )
                or retained_item_count
                != item_count
            )
        ):
            return False
        for retained_count in (
            excluded_count,
            unrecognized_count,
        ):
            if (
                retained_count is not None
                and not _is_nonnegative_int(
                    retained_count
                )
            ):
                return False
        if item_count == 0:
            return bool(
                excluded_count in {None, 0}
                and unrecognized_count
                in {None, 0}
            )
        return bool(
            _is_nonnegative_int(
                excluded_count
            )
            and excluded_count == item_count
            and unrecognized_count == 0
        )
    complete_absence = bool(
        exact_subscription_scope
        and (
            complete_inventory_proves_absence(
                complete=bool(
                    inventory_evidence
                    and inventory_evidence.get(
                        "complete_inventory"
                    )
                    is True
                ),
                item_count=(
                    inventory_evidence.get(
                        "item_count"
                    )
                    if inventory_evidence
                    else None
                ),
            )
            if inventory_evidence is not None
            else complete_inventory_proves_absence(
                complete=(
                    data.get(
                        "scheduled_action_inventory_complete"
                    )
                    is True
                ),
                item_count=retained_item_count,
            )
        )
    )
    return (
        ("FAIL", "HIGH")
        if complete_absence
        else ("UNKNOWN", "MEDIUM")
    )


def _cost_anomaly_customer_result(
    data: dict,
    status: str,
    inventory_evidence: dict | None = None,
) -> str:
    name = str(
        data.get("name") or "unnamed rule"
    )
    reasons = [
        str(value).rstrip(".")
        for value in data.get("reasons", []) or []
        if value is not None and str(value).strip()
    ] or ["no additional configuration reason was retained"]
    retained_inventory_complete = data.get(
        "scheduled_action_inventory_complete"
    )
    retained_item_count = data.get(
        "scheduled_action_item_count"
    )
    retained_excluded_count = data.get(
        "excluded_non_anomaly_action_count"
    )
    retained_unrecognized_count = data.get(
        "unrecognized_action_count"
    )
    if data.get("action_id"):
        if status == "PASS":
            result = (
                f"Anomaly notification rule {name} is enabled, daily, active, "
                "and has a configured recipient. This establishes rule "
                "configuration only, not anomaly occurrence or notification "
                "receipt."
            )
        elif status == "UNKNOWN":
            result = (
                f"Whether anomaly notification rule {name} is usable could "
                f"not be determined: {_human_list(reasons)}."
            )
        else:
            result = (
                f"Anomaly notification rule {name} is not usable: "
                f"{_human_list(reasons)}."
                + (
                    " Another usable daily notification rule was observed."
                    if data.get(
                        "other_usable_daily_notification"
                    )
                    is True
                    else (
                        " The scheduled-action inventory was incomplete, so "
                        "another usable rule may exist."
                        if data.get(
                            "scheduled_action_inventory_complete"
                        )
                        is False
                        else " No other usable daily notification rule was "
                        "observed."
                    )
                )
            )
    elif status == "UNKNOWN":
        if (
            inventory_evidence
            and inventory_evidence.get(
                "access_denied"
            )
            is True
        ):
            result = (
                "The scheduled-action inventory for subscription "
                f"{data.get('subscription_id')} was denied: "
                f"{str(inventory_evidence.get('denial_reason') or 'reason not retained').rstrip('.')}."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "incomplete_reason"
            )
        ):
            result = (
                "The scheduled-action inventory for this subscription was "
                f"incomplete: {str(inventory_evidence['incomplete_reason']).rstrip('.')}."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "complete_inventory"
            )
            is True
            and retained_inventory_complete
            is not None
            and retained_inventory_complete
            is not True
        ):
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                "notification could not be determined because the retained "
                "assessment explicitly marked its scheduled-action inventory "
                "incomplete."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "complete_inventory"
            )
            is True
            and inventory_evidence.get(
                "item_count"
            )
            == 0
            and any(
                value is not None
                and (
                    not _is_nonnegative_int(
                        value
                    )
                    or value != 0
                )
                for value in (
                    retained_excluded_count,
                    retained_unrecognized_count,
                )
            )
        ):
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                "notification could not be determined because the retained "
                "zero-item source contradicted the assessment rule counts."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "complete_inventory"
            )
            is True
            and _scope_key(
                data.get(
                    "scheduled_action_inventory_scope"
                )
            )
            != (
                "/subscriptions/"
                + str(
                    data.get("subscription_id")
                    or ""
                ).lower()
            )
        ):
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                "notification could not be determined because the retained "
                "assessment scope did not match the exact subscription "
                "inventory."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "complete_inventory"
            )
            is True
            and (
                retained_item_count
                is not None
                and (
                    not _is_nonnegative_int(
                        retained_item_count
                    )
                    or retained_item_count
                    != inventory_evidence.get(
                        "item_count"
                    )
                )
            )
        ):
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                "notification could not be determined because the retained "
                "assessment item count did not match the exact source count."
            )
        elif (
            inventory_evidence
            and inventory_evidence.get(
                "complete_inventory"
            )
            is True
            and (
                not _is_nonnegative_int(
                    retained_excluded_count
                )
                or not _is_nonnegative_int(
                    retained_unrecognized_count
                )
            )
        ):
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                "notification could not be determined because retained rule "
                "kinds did not reconcile to the complete source inventory."
            )
        else:
            result = (
                "Whether this subscription has a usable daily cost-anomaly "
                f"notification could not be determined: {_human_list(reasons)}."
            )
    elif status == "NOT_APPLICABLE":
        result = _human_list(reasons) + "."
    else:
        result = (
            "No daily cost-anomaly notification is configured for this "
            "subscription."
        )
    return result


def _enrich_cost_action(
    finding: dict,
    context: dict,
) -> None:
    if finding.get("control") != "Cost Management":
        return
    data = _merged_evidence_data(finding)
    kind = str(data.get("kind") or "cost control")
    name = str(data.get("name") or "unnamed")
    legacy_refresh = context.get(
        "legacy_presentation_refresh"
    ) is True
    effective_status = str(
        finding.get("status") or ""
    )
    effective_severity = str(
        finding.get("severity") or ""
    )
    if legacy_refresh and (
        "anomaly" in kind.lower()
        or "scheduled" in kind.lower()
    ):
        (
            effective_status,
            effective_severity,
        ) = _cost_anomaly_current_interpretation(
            data,
            str(context.get("cloud_name") or ""),
            (
                context.get(
                    "cost_anomaly_inventory_evidence",
                    {},
                )
                or {}
            ).get(
                str(
                    finding.get(
                        "subscription_id"
                    )
                    or ""
                ).lower()
            ),
        )
    reasons = [
        str(value).rstrip(".")
        for value in data.get("reasons", []) or []
        if value is not None and str(value).strip()
    ]
    if not reasons:
        reasons = [
            (
                "readable configuration met the assessed criteria"
                if finding.get("status") == "PASS"
                else "owner review remains"
            )
        ]
    if kind.lower() == "budget":
        result = _budget_customer_result(data)
        destination = "Cost Management > Budgets"
    elif kind.lower() == "budget-coverage":
        (
            result,
            coverage_action,
            destination,
        ) = _budget_coverage_customer_decision(
            data,
            effective_status,
        )
    elif "anomaly" in kind.lower() or "scheduled" in kind.lower():
        result = _cost_anomaly_customer_result(
            data,
            effective_status,
            (
                context.get(
                    "cost_anomaly_inventory_evidence",
                    {},
                )
                or {}
            ).get(
                str(
                    finding.get(
                        "subscription_id"
                    )
                    or ""
                ).lower()
            ),
        )
        destination = (
            "Cloud-specific cost monitoring and anomaly response process"
            if effective_status == "NOT_APPLICABLE"
            else (
                "Cost Management > Cost alerts > Alert rules"
                if data.get("action_id")
                else (
                    "Cost Management > Cost alerts > + Add > Anomaly"
                    if effective_status == "FAIL"
                    else (
                        "Cost Management > Cost alerts "
                        "(retry scheduled-action inventory)"
                    )
                )
            )
        )
    elif finding.get("status") == "UNKNOWN":
        result = (
            f"Cost-control evidence for {name} was incomplete; this report "
            "does not assert that a budget or anomaly notification is "
            "configured or absent."
        )
        destination = (
            "Cost Management > Budgets and Cost alerts"
        )
    else:
        result = (
            f"Cost control {name}: "
            f"{_human_list(reasons)}."
        )
        destination = "Cost Management > Budgets and Cost alerts"
    action = (
        _budget_customer_action(
            data,
            str(finding.get("status") or ""),
        )
        if kind.lower() == "budget"
        else coverage_action
        if kind.lower() == "budget-coverage"
        else _cost_anomaly_customer_action(
            data,
            effective_status,
            (
                context.get(
                    "cost_anomaly_inventory_evidence",
                    {},
                )
                or {}
            ).get(
                str(
                    finding.get(
                        "subscription_id"
                    )
                    or ""
                ).lower()
            ),
        )
        if (
            "anomaly" in kind.lower()
            or "scheduled" in kind.lower()
        )
        else str(
            data.get("action")
            or finding.get("recommendation")
            or "Review the cost control with the FinOps owner."
        )
    )
    closure = str(
        data.get("verify")
        or "The scoped cost control and notification ownership are verified."
    )
    evidence_limit = (
        "Actual cost anomalies were not assessed by this source. Investigate "
        "actual anomalies in Cost Analysis > Smart views > Insights. "
        "Configured recipients and fired budget alerts do not prove "
        "notification delivery; delivery must be validated separately."
        if (
            "anomaly" in kind.lower()
            or "scheduled" in kind.lower()
        )
        else (
            "Configured recipients and fired budget alerts do not prove "
            "notification delivery; delivery must be validated separately."
        )
    )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[action, closure],
        closure=closure,
        owner="FinOps / subscription cost owner",
        destination=destination,
        reason=(
            "Budgets and anomaly notifications provide visibility; they are "
            "not a hard spending cap or proof of notification delivery."
        ),
        limit=evidence_limit,
    )
    if legacy_refresh and (
        "anomaly" in kind.lower()
        or "scheduled" in kind.lower()
    ):
        guidance = finding.setdefault(
            "guidance",
            {},
        )
        legacy_note = (
            f"Historic scan status {finding.get('status')} is retained; "
            "current presentation guidance is derived from saved evidence "
            "without a new Azure scan."
        )
        guidance[
            "customer_legacy_interpretation"
        ] = True
        guidance[
            "customer_legacy_interpretation_note"
        ] = legacy_note
        guidance[
            "customer_derived_status"
        ] = effective_status
        guidance[
            "customer_derived_severity"
        ] = effective_severity
        guidance["disposition"] = {
            "FAIL": "Action required",
            "UNKNOWN": "Evidence required",
            "REVIEW": "Owner review",
            "PASS": "No immediate change",
            "NOT_APPLICABLE": "Document not applicable",
        }.get(
            effective_status,
            "Owner review",
        )
        guidance["status_explanation"] = (
            "Current presentation guidance is derived from retained saved "
            "evidence; the original machine status remains historical."
        )
        guidance["severity_note"] = (
            f"{effective_severity} is the current presentation priority; "
            f"the historic scan severity {finding.get('severity')} remains "
            "unchanged in raw evidence."
        )
        guidance["what_was_observed"] = (
            guidance["concrete_result"]
        )


def _enrich_key_action(finding: dict) -> None:
    control = finding.get("control")
    data = _merged_evidence_data(finding)
    if control == "Keyless authentication":
        disabled = data.get("disable_local_auth")
        if disabled is True:
            result = (
                "Local/key authentication is disabled; Entra-based client "
                "authentication is required."
            )
            action = (
                "Keep local authentication disabled and verify approved clients "
                "continue using managed identity or another Entra identity."
            )
        elif disabled is False:
            result = "Local/key authentication is enabled."
            action = (
                "Inventory and test every client that still uses local keys; "
                "migrate approved clients to Entra identity before disabling "
                "local authentication through change control."
            )
        else:
            result = "The local-authentication setting could not be established."
            action = (
                "Restore the exact local-authentication configuration read "
                "before changing client authentication or keys."
            )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[action],
            closure=(
                "Approved clients authenticate through the intended method and "
                "the resource reports the approved local-auth state."
            ),
            owner="Service/application identity owner",
            destination="Named AI resource > Keys and Endpoint / Identity",
            reason=(
                "Authentication settings and client dependencies must be "
                "changed together to avoid outage."
            ),
            limit=(
                "The setting does not prove every client has migrated or that "
                "unused keys were rotated."
            ),
        )
    elif control == "AI key access":
        local_disabled = data.get("local_auth_disabled")
        permission = data.get(
            "permission_may_permit_key_access"
        )
        assignments = data.get("matching_assignments") or []
        result = (
            f"Local authentication is "
            f"{'disabled' if local_disabled is True else 'enabled' if local_disabled is False else 'unresolved'}; "
            f"{len(assignments)} assignment(s) may allow key list/regeneration."
        )
        evidence_complete = data.get(
            "permission_evidence_complete"
        ) is True
        action = (
            "Confirm the owning clients and whether key list/regeneration is "
            "still required. If not, narrow only the confirmed unnecessary "
            "permission through access change control; do not rotate/remove "
            "keys or roles automatically."
            if permission is True
            else (
                "No key-permission change is needed from this complete "
                "negative read; retain the evidence and recheck after RBAC or "
                "resource-authentication changes."
            )
            if permission is False and evidence_complete
            else (
                "Resolve the local-authentication and applicable RBAC reads "
                "before changing keys, roles, or client authentication."
            )
        )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[action],
            closure=(
                "Client authentication and key permissions match the approved "
                "design without service interruption."
            ),
            owner="AI service owner and RBAC owner",
            destination="Named AI resource > Access control (IAM), Keys and Endpoint, Activity log",
            reason=(
                "Disabled local auth and potential key permission are separate "
                "facts; permissions should be narrowed only after dependency "
                "validation."
            ),
            limit=(
                "Potential permission does not prove key use; AIxSec does not "
                "read key values."
            ),
        )


def _enrich_manual_action(finding: dict) -> None:
    if finding.get("control") != "Manual AI security assessment":
        return
    guidance = finding.get("guidance", {}) or {}
    question = str(finding.get("title") or "Manual AI security review")
    action = str(
        guidance.get("first_action")
        or (guidance.get("next_steps") or ["Ask the named application owner."])[0]
    )
    _set_customer_action(
        finding,
        result=(
            f"Manual review question: {question}. No incident or failed "
            "runtime control was detected by this metadata check."
        ),
        action=action,
        steps=guidance.get("next_steps") or [action],
        closure=str(
            guidance.get("closure_evidence")
            or guidance.get("expected_outcome")
            or "The owner records applicable evidence or documents not applicable."
        ),
        owner=str(
            guidance.get("suggested_owner")
            or guidance.get("responsible_role")
            or "Application owner"
        ),
        destination=str(
            guidance.get("inspect_destination")
            or guidance.get("where_to_go")
            or "Application design and assurance evidence"
        ),
        reason=(
            "Runtime application risks require owner evidence and testing; "
            "Azure management metadata cannot answer them."
        ),
        limit=(
            "This is a standard manual question, not a detected incident or "
            "proof that the application exists."
        ),
    )


def _defender_targets(finding: dict, data: dict, context: dict) -> list[dict]:
    """Use exact resourceDetails targets; older reports retained only the extension resource IDs."""
    inventory = context.get("resource_index", {})
    related = context.get("related_findings_by_resource", {})
    sid = _finding_subscription_id(finding)
    targets = {}
    ids = data.get("assessment_resource_ids")
    if ids is None:
        ids = []
        for value in data.get("assessment_ids") or []:
            match = re.fullmatch(r"(.+)/providers/microsoft\.security/assessments/[^/?#]+", _scope_key(value))
            ids.append(match[1] if match else "")
    names = data.get("display_names") or []
    if not sid or not isinstance(ids, list) or len(ids) != len(names):
        return []
    for rid, name in zip(ids, names):
        key = _concrete_arm_resource_id(rid)
        resource = inventory.get(key)
        if not resource or not key.startswith(f"/subscriptions/{sid}/"):
            continue
        if key not in targets:
            targets[key] = {
                "resource_id": resource["id"],
                "name": resource.get("name") or _resource_tail(key),
                "assessments": [],
                "finding_ids": [
                    f["finding_id"] for f in related.get(key, [])
                    if f.get("finding_id") and f.get("status") == "FAIL"
                    and f.get("control") in {"AI network exposure", "Security logging", "Correlated AI risk"}
                    and _scope_key(f.get("resource_id")) == key
                ],
            }
        targets[key]["assessments"].append(name or "Unhealthy assessment")
    return list(targets.values())


def _enrich_context_action(
    finding: dict,
    context: dict,
) -> None:
    if finding.get("control") == "Correlated AI risk":
        data = _merged_evidence_data(finding)
        signals = [
            str(value)
            for value in data.get("signals", []) or []
        ]
        related = context.get(
            "related_findings_by_resource",
            {},
        ).get(
            _scope_key(
                finding.get("resource_id")
                or finding.get("scope")
            ),
            [],
        )
        network_data = next(
            (
                _merged_evidence_data(item)
                for item in related
                if item.get("control")
                == "AI network exposure"
            ),
            {},
        )
        signals = [
            (
                "public Search access is enabled with zero IP firewall rules"
                if "without a deny default" in signal.lower()
                and network_data.get(
                    "search_ip_rule_count"
                )
                == 0
                and str(
                    network_data.get(
                        "public_network_access"
                    )
                    or ""
                ).lower()
                == "enabled"
                else signal
            )
            for signal in signals
        ]
        areas = []
        for area, markers in (
            (
                "network",
                ("network", "public", "firewall", "ip rule"),
            ),
            (
                "authentication",
                ("authentication", "local auth", "key"),
            ),
            ("access", ("role", "rbac", "permission")),
            (
                "logging",
                ("log", "diagnostic", "telemetry"),
            ),
            ("Defender", ("defender", "posture")),
        ):
            if any(
                marker in signal.lower()
                for signal in signals
                for marker in markers
            ):
                areas.append(area)
        area_text = (
            _human_list(areas)
            if areas
            else "linked underlying"
        )
        action = (
            "Use this combined-risk record as context. Open and complete the "
            f"underlying {area_text} "
            "findings; do not create a second duplicate remediation task."
        )
        _set_customer_action(
            finding,
            result=(
                f"{len(signals)} underlying confirmed signal(s) converge on "
                "the same resource: "
                f"{_human_list(signals)}."
            ),
            action=action,
            steps=[action],
            closure=(
                "Every underlying finding is fixed, accepted, or disproved; "
                "this context record then needs no separate remediation."
            ),
            owner="AI security risk owner and underlying control owners",
            destination="Findings > linked underlying controls",
            reason=(
                "Correlation raises priority but does not add another missing "
                "control or prove exploitation."
            ),
            limit=(
                "This summary must not duplicate fixes or turn unscored "
                "context into a confirmed weakness."
            ),
        )
    elif finding.get("control") == "Coverage":
        data = _merged_evidence_data(finding)
        gap_count = data.get("gap_count")
        if not isinstance(gap_count, int) or isinstance(
            gap_count,
            bool,
        ):
            components = data.get("components") or []
            gap_count = len(components) if components else None
        if gap_count == 0 or (
            str(context.get("scan_state") or "").upper()
            == "COMPLETE"
            and not context.get("coverage_gaps")
        ):
            action = (
                "No coverage restoration is needed. Retain the source manifest "
                "and rerun after scope, permission, or collector changes."
            )
            _set_customer_action(
                finding,
                result=(
                    "Scan coverage is complete; no incomplete evidence/access "
                    "records were retained."
                ),
                action=action,
                steps=[action],
                closure=(
                    "The source manifest remains complete for the intended "
                    "scope."
                ),
                owner="AIxSec scan operator",
                destination=(
                    "Governance & evidence > Coverage gaps and source manifest"
                ),
                reason=(
                    "Complete coverage describes scanner visibility; it does "
                    "not certify every control as healthy."
                ),
                limit=(
                    "Complete evidence collection is not a compliance score or "
                    "proof that every control passes."
                ),
            )
            return
        record_text = (
            f"the {gap_count} linked coverage record(s)"
            if gap_count is not None
            else "the linked coverage records"
        )
        action = (
            f"Review {record_text}. Restore or repeat only the exact read, "
            "query, or access path named by each record; do not assume the "
            "records are distinct missing permissions, and do not count this "
            "summary as another missing security control."
        )
        _set_customer_action(
            finding,
            result=(
                "Scan coverage summary: "
                + (
                    f"{gap_count} underlying evidence/access record(s) were "
                    "incomplete."
                    if gap_count is not None
                    else "the linked evidence/access records were incomplete."
                )
            ),
            action=action,
            steps=[action],
            closure=(
                "Each underlying coverage record is resolved or has an "
                "approved exclusion/owner; the summary then becomes complete."
            ),
            owner="AIxSec scan operator and named source owners",
            destination="Governance & evidence > Coverage gaps and source manifest",
            reason=(
                "This roll-up explains scan visibility; it is not an "
                "independent protection gap."
            ),
            limit=(
                "Coverage gaps can hide both healthy and unhealthy conditions; "
                "the roll-up does not determine control status."
            ),
        )


def _enrich_mfa_action(finding: dict, context: dict) -> None:
    if (
        finding.get("control")
        != "MFA and Conditional Access"
    ):
        return
    data = _merged_evidence_data(finding)
    guidance = finding.setdefault("guidance", {})
    guidance.pop("customer_policy_read_state", None)
    scope = finding.get("scope")
    if "matching_required_mfa_policy_ids" not in data:
        if "registration_evidence_state" not in data or data["registration_evidence_state"] == "OBSERVED_VALID":
            return
        reads = _reads_for(context, "Graph Authentication Registration", scope) if scope else []
        if reads and reads[0]["group"] == "SIGN_IN":
            read = reads[0]
            action = "Retry the authentication registration report: " + access_guidance(
                read["component"], read["category"]
            )["safe_next_step"]
            _set_customer_action(
                finding, result=f"MFA registration is unknown: {_read_cause(read)}. This does not show missing MFA.",
                action=action, steps=[action, "Verify a valid registration row for this user."],
                closure="The registration report returned a valid row for the named user.",
                destination="Microsoft Entra admin center > Protection > Authentication methods > Activity",
            )
        return
    reads = _reads_for(context, "Graph Conditional Access", scope) if scope else []
    read = reads[0] if reads else None
    state = data.get("policy_read_state")
    if not state and read:
        # Older reports serialized an unread policy list as empty arrays.
        retained = read.get("kept") or data.get("policy_targeting") or data.get("matching_required_mfa_policy_ids")
        state = "PARTIAL" if retained else "UNAVAILABLE"
    if state in {"UNAVAILABLE", "PARTIAL"}:
        guidance["customer_policy_read_state"] = state
        cause = f": {_read_cause(read)}" if read else ""
        result = ("Only part of the Conditional Access policy list was read" if state == "PARTIAL"
                  else "The Conditional Access policy list was not read")
        result += f"{cause}. Effective targeting and exclusions are unknown."
        action = "Complete the Conditional Access policy read before changing targeting or exclusions."
        if read and read["group"] == "SIGN_IN":
            action = "Retry the Conditional Access policy read: " + access_guidance(
                read["component"], read["category"]
            )["safe_next_step"]
        elif read and read["group"] == "MISSING_PERMISSION":
            action = "Use the Graph Conditional Access request under Missing permissions, then repeat the policy read."
        elif read and read["group"] == "NOT_ATTEMPTED":
            action = "Review the selected scope for Conditional Access. Do not infer missing access from a skipped read."
        if data.get("is_mfa_registered") is False and data.get("registration_evidence_state") == "OBSERVED_VALID":
            result += " Separately, the user is not registered for MFA."
            action += " Arrange MFA registration for the user separately."
        _set_customer_action(
            finding, result=result, action=action, steps=[action, "Verify targeting and exclusions for this user."],
            closure="The full Conditional Access policy list and the user's targeting were verified.",
            destination="Microsoft Entra admin center > Protection > Conditional Access",
            limit="Incomplete policy evidence cannot establish whether MFA is required for this user.",
        )
        return
    required = data.get(
        "matching_required_mfa_policy_ids"
    ) or []
    optional = data.get(
        "matching_optional_mfa_policy_ids"
    ) or []
    unresolved = data.get("unresolved_policy_ids") or []
    targeting = data.get("policy_targeting") or []
    exclusions = sum(
        isinstance(item, dict)
        and item.get("excluded") is True
        for item in targeting
    )
    registered = data.get("is_mfa_registered")
    capable = data.get("is_mfa_capable")
    registration_valid = bool(
        data.get("registration_evidence_state")
        == "OBSERVED_VALID"
        and isinstance(registered, bool)
    )
    principal = str(
        data.get("principal_label")
        or data.get("principal_id")
        or "privileged user"
    )
    if registration_valid:
        unresolved_text = (
            f", {len(unresolved)} unresolved policy match(es)"
            if unresolved
            else ""
        )
        result = (
            f"{principal} has observed MFA registration "
            f"({'registered' if registered is True else 'not registered'}, "
            f"{'capable' if capable is True else 'capability not confirmed'}). "
            f"{len(required)} required-MFA policy match(es), "
            f"{len(optional)} optional match(es){unresolved_text}, and "
            f"{exclusions} explicit exclusion(s) were "
            "retained."
        )
        if registered is False:
            action = (
                f"The valid registration response says {principal} is not "
                "registered. Have the authentication-methods owner confirm the "
                "required method and complete enrollment before privileged use; "
                "separately verify Conditional Access targeting, exclusions, "
                "device/risk conditions, and a permitted sign-in result. Do not "
                "treat this as missing scanner access."
            )
        elif unresolved:
            action = (
                f"Review the {len(unresolved)} unresolved Conditional Access "
                f"policy match(es), exclusions, target resources, grant "
                f"operator, authentication strength, device/risk conditions, "
                f"and a permitted sign-in result for {principal}. Do not retry "
                "registration; it was already observed."
            )
        else:
            action = (
                f"Registration was observed for {principal}. Verify the retained "
                "Conditional Access targeting, exclusions, target resources, "
                "grant operator, authentication strength, device/risk "
                "conditions, and a permitted sign-in result; there are no "
                "unresolved policy matches to review."
            )
    else:
        result = (
            f"Conditional Access targeting for {principal} retained "
            f"{len(required)} required-MFA match(es) and {len(unresolved)} "
            "unresolved policy match(es); authentication registration evidence "
            "was not complete."
        )
        action = (
            f"Verify Conditional Access targeting and exclusions for {principal}. "
            "Resolve the separate authentication registration check independently."
        )
    _set_customer_action(
        finding,
        result=result,
        action=action,
        steps=[
            action,
            (
                "Record the exact policy targeting decision and permitted "
                "sign-in enforcement result."
            ),
        ],
        closure=(
            "Registration readiness and Conditional Access targeting/"
            "enforcement are both current, scoped to the named user, and "
            "independently verified."
        ),
        owner="Conditional Access and authentication-methods owner",
        destination=(
            "Microsoft Entra admin center > Protection > Conditional Access; "
            "Monitoring & health > Sign-in logs"
        ),
        reason=(
            "MFA registration is readiness evidence; policy targeting and "
            "actual sign-in enforcement are separate decisions."
        ),
        limit=(
            "Policy presence does not prove universal enforcement, and one "
            "user's registration/sign-in cannot be credited to another."
        ),
    )


def _enrich_foundry_project_action(
    finding: dict,
) -> None:
    if (
        finding.get("control")
        != "Foundry application observability"
    ):
        return
    data = _first_observed_data(finding)
    if data.get("configuration_check_only") is True:
        return
    direct_connections = (
        data.get("direct_project_connections") or []
    )
    selected_link = data.get("selected_link_in_scope")
    workspace_id = data.get("workspace_id")
    query_state = str(
        data.get("aggregate_query_state") or ""
    )
    connection_read_incomplete = bool(
        data.get("connection_collection_partial") is True
        or data.get("component_collection_partial") is True
        or data.get("ambiguous_or_conflicting_links") is True
        or data.get("unresolved_connection_records")
    )
    if (
        not direct_connections
        or selected_link is False
        or not workspace_id
    ):
        if connection_read_incomplete:
            action = (
                "Keep the current project configuration unchanged. Restore the "
                "incomplete connection/component/workspace table reads and "
                "rerun AIxSec; only then decide whether tracing is required or "
                "a direct project connection is missing."
            )
            result = (
                "No direct in-scope project connection was retained, but the "
                "observability evidence was incomplete. Project trace use and "
                "the need for a new connection were not established."
            )
        else:
            action = (
                "Confirm whether project tracing is required; if it is, add "
                "one direct in-scope project Application Insights connection "
                "and verify its linked component/workspace."
            )
            result = (
                "The complete readable connection inventory contained no "
                "direct in-scope Foundry project observability connection. "
                "Project trace use was not assessed; account or shared "
                "candidates do not prove project tracing."
            )
        _set_customer_action(
            finding,
            result=result,
            action=action,
            steps=[
                action,
                (
                    "Confirm the project/component/workspace owner and the "
                    "approved trace-content privacy settings."
                ),
                (
                    "After connection, verify an exact project/component trace "
                    "row without exporting prompt or response content."
                ),
            ],
            closure=(
                "A direct in-scope project connection, owned component/"
                "workspace, privacy setting, and exact project trace evidence "
                "are retained, or tracing is documented as not required."
            ),
        )
        return
    if finding.get("status") == "INFO":
        _set_customer_action(
            finding, result="A direct Application Insights connection exists. No matching project trace was found. "
            + QUIET_EXPLANATION, action=QUIET_ACTION, steps=[QUIET_ACTION], reason=QUIET_EXPLANATION,
            closure="No remediation is required for an empty window alone.",
            limit="Connection metadata does not establish that the application emitted traces.",
        )
        return
    if query_state == "MEASURED_ZERO":
        action = "Confirm expected tracing activity and the SDK configuration before any change."
        _set_customer_action(
            finding, result="The completed query returned a count of zero for the linked component.",
            action=action, steps=[action], closure="Trace expectations and the measured result are reconciled.",
        )
        return
    if query_state == "NO_RECENT_EXACT_ROWS":
        action = (
            "Keep the existing project connection; verify SDK tracing and "
            "exact project/component ingestion in the linked workspace before "
            "adding or changing connections."
        )
        _set_customer_action(
            finding,
            result=(
                "A direct project connection"
                + (
                    " to a separate observability workspace"
                    if data.get("split_workspace") is True
                    else ""
                )
                + " was retained, but no recent exact project trace row "
                "matched. Quiet activity and unconfigured project tracing "
                "remain separate possibilities."
            ),
            action=action,
            steps=[
                action,
                (
                    "Inspect the existing component/workspace table and query "
                    "state plus the project's SDK trace configuration."
                ),
                (
                    "Use normal approved activity or existing test evidence "
                    "to verify an exact project/component trace row."
                ),
            ],
            closure=(
                "The existing direct connection remains owned and an exact "
                "project/component trace row or approved quiet-workload "
                "explanation is retained."
            ),
        )


def _apply_exact_coverage_blocker(
    finding: dict,
    context: dict,
) -> None:
    guidance = finding.setdefault("guidance", {})
    previous_result = str(
        guidance.get("customer_exact_blocker_result")
        or ""
    )
    previous_action = str(
        guidance.get("customer_exact_blocker_action")
        or ""
    )
    control = str(finding.get("control") or "")
    data = _merged_evidence_data(finding)
    is_candidate = bool(
        previous_result
        or previous_action
        or (
            control == "AI gateway relationship"
            and data.get("complete") is not True
        )
        or (
            control == "Defender for Cloud"
            and finding.get("status") == "UNKNOWN"
            and str(
                finding.get("finding_id") or ""
            ).startswith("defender-unavailable-")
        )
        or (
            control == "AI policy guardrails"
            and data.get("policy_state_complete") is False
        )
    )
    if not is_candidate:
        return
    base_result = _strip_guidance_fragment(
        guidance.get("concrete_result")
        or guidance.get("what_was_observed"),
        previous_result,
    )
    base_observed = _strip_guidance_fragment(
        guidance.get("what_was_observed")
        or base_result,
        previous_result,
    )
    base_action = _strip_guidance_fragment(
        guidance.get("first_action")
        or finding.get("recommendation"),
        previous_action,
    )
    base_steps = _unique_guidance_texts(
        [
            _strip_guidance_fragment(
                step,
                previous_action,
            )
            for step in guidance.get("next_steps", []) or []
        ]
    )
    guidance["concrete_result"] = base_result
    guidance["what_was_observed"] = base_observed
    guidance["first_action"] = base_action
    guidance["next_steps"] = _unique_guidance_texts(
        [base_action, *base_steps]
    )
    finding["recommendation"] = base_action
    for key in (
        "customer_exact_blocker_result",
        "customer_exact_blocker_action",
        "customer_exact_blocker_operation",
        "customer_exact_blocker_scope",
    ):
        guidance.pop(key, None)

    component = None
    operation = None
    owner = None
    scope_label = None
    if (
        control == "AI gateway relationship"
        and data.get("complete") is not True
    ):
        component = "API Management API Relationships"
        operation = "Microsoft.ApiManagement/service/apis/read"
        owner = "an authorized API Management owner"
        scope_label = (
            "API Management service "
            f"{_resource_tail(finding.get('scope'))}"
        )
    elif (
        control == "Defender for Cloud"
        and finding.get("status") == "UNKNOWN"
        and str(
            finding.get("finding_id") or ""
        ).startswith("defender-unavailable-")
    ):
        if data.get("assessment_scope"):
            component = DEFENDER_ASSESSMENTS_ARG
            operation = "the Azure Resource Graph assessment query"
        else:
            component = "Defender for Cloud Assessments"
            operation = "Microsoft.Security/assessments/read"
        owner = "an authorized security owner"
    elif (
        control == "AI policy guardrails"
        and data.get("policy_state_complete") is False
    ):
        component = "Azure Policy States"
        operation = "Policy States query"
        owner = "the policy owner"
    if not component:
        return
    if scope_label is None:
        subscription_label = str(
            finding.get("subscription_name")
            or finding.get("subscription_label")
            or _resource_tail(
                _subscription_scope(
                    finding.get("scope")
                    or finding.get("resource_id")
                )
            )
        )
        scope_label = f"subscription {subscription_label}"
    gap = _exact_coverage_gap(
        finding,
        context,
        component,
    )
    if not gap:
        if component == "Azure Policy States":
            result, action = _policy_customer_decision(
                finding,
                data,
            )
            guidance["concrete_result"] = result
            guidance["what_was_observed"] = result
            guidance["first_action"] = action
            guidance["next_steps"] = [action]
            finding["recommendation"] = action
        return
    reason = str(
        gap.get("reason")
        or "The exact evidence read did not complete."
    ).rstrip(".")
    http_status = gap.get("http_status")
    status_text = (
        f"HTTP {http_status}: "
        if http_status
        and f"http {http_status}"
        not in reason.lower()
        else ""
    )
    if component == "Azure Policy States":
        base_result, base_action = _policy_customer_decision(
            finding,
            data,
            include_policy_state_limit=False,
        )
        base_observed = base_result
        base_steps = []
        error_code = str(
            gap.get("error_code") or ""
        ).upper()
        confirmed_denial = bool(
            http_status == 403
            and (
                "AUTHORIZATION" in error_code
                or "FORBIDDEN" in error_code
                or "403" in error_code
            )
        )
        scope_kind = _policy_states_gap_scope_kind(
            gap.get("scope"),
            _finding_subscription_id(finding),
        )
        if confirmed_denial and scope_kind == "batch":
            compliance_limit = (
                "Azure denied the Policy States current-compliance query "
                "that included "
                f"{scope_label} (HTTP 403)."
            )
        elif confirmed_denial:
            compliance_limit = (
                "Azure denied the current-compliance read at "
                f"{scope_label} (Policy States, HTTP 403)."
            )
        elif scope_kind == "batch":
            compliance_limit = (
                "The Policy States current-compliance query that included "
                f"{scope_label} did not complete"
                + (
                    f" (HTTP {http_status})."
                    if http_status
                    else (
                        f" ({gap.get('error_code')})."
                        if gap.get("error_code")
                        else "."
                    )
                )
            )
        else:
            compliance_limit = (
                "Current compliance could not be checked at "
                f"{scope_label} (Policy States"
                + (
                    f", HTTP {http_status}"
                    if http_status
                    else (
                        f", {gap.get('error_code')}"
                        if gap.get("error_code")
                        else ""
                    )
                )
                + ")."
            )
        blocker_result = (
            f"{base_result} {compliance_limit}"
        )
        blocker_action = (
            (
                "Have the scan operator check this scan identity's Policy "
                f"States read access at {scope_label}, then retry the scoped "
                "Policy States query"
                if confirmed_denial
                else (
                    f"Have {owner} resolve the recorded Policy States query "
                    f"failure at {scope_label}, then retry the scoped Policy "
                    "States query"
                )
            )
            + "; keep the retained assignment evidence unchanged."
        )
        combined_result = " ".join(
            _unique_guidance_texts(
                [
                    blocker_result,
                    "Exact Azure Policy States diagnostic: "
                    f"{status_text}{reason}.",
                ]
            )
        )
    else:
        blocker_result = (
            f"{component} could not be read at {scope_label}: "
            f"{status_text}{reason}."
        )
        blocker_action = (
            f"Have {owner} repeat {operation} at {scope_label}"
            + (
                "; keep Defender pricing as separate evidence."
                if component.startswith("Defender for Cloud Assessments")
                else "; do not broaden access on another gateway."
            )
        )
        combined_result = " ".join(
            _unique_guidance_texts(
                [base_result, blocker_result]
            )
        )
    combined_action = " ".join(
        _unique_guidance_texts(
            [base_action, blocker_action]
        )
    )
    guidance["concrete_result"] = combined_result
    guidance["what_was_observed"] = (
        combined_result
        if component == "Azure Policy States"
        else " ".join(
            _unique_guidance_texts(
                [base_observed, blocker_result]
            )
        )
    )
    guidance["first_action"] = combined_action
    guidance["next_steps"] = _unique_guidance_texts(
        [
            combined_action,
            blocker_action,
            base_action,
            *base_steps,
        ]
    )
    finding["recommendation"] = combined_action
    guidance["customer_exact_blocker_result"] = (
        blocker_result
    )
    guidance["customer_exact_blocker_action"] = (
        blocker_action
    )
    guidance["customer_exact_blocker_operation"] = (
        operation
    )
    guidance["customer_exact_blocker_scope"] = (
        scope_label
    )


_CHILD_RESOURCE_LABELS = {
    "deployments": "Model deployment",
    "projects": "Foundry project",
    "raipolicies": "Content filter policy",
    "onlineendpoints": "Online endpoint",
    "connections": "Connection",
    "dataexports": "Workspace data export",
}


def _arm_parent(path: object) -> tuple[str, str] | None:
    """(parent resource ID, child type) when an ARM ID names a child of a top-level resource."""
    text = str(path or "").rstrip("/")
    marker = text.lower().rfind("/providers/")
    if marker < 0:
        return None
    segments = text[marker + len("/providers/"):].split("/")
    # namespace / type / name / childType / childName [...]
    if len(segments) < 5 or len(segments) % 2 == 0:
        return None
    return text[: marker + len("/providers/")] + "/".join(segments[:3]), segments[-2].lower()


def _subject_display(finding: dict, data: dict, context: dict) -> dict:
    names = context.get("scope_names", {})
    guidance = finding["guidance"]
    pid = data.get("principal_id") or guidance.get("customer_subject_id")
    if pid and finding.get("control") in {
        "RBAC and PIM", "AI data-plane access", "MFA and Conditional Access", "Compromised identities",
    }:
        principal = context.get("principal_index", {}).get(str(pid).lower(), data)
        if not principal.get("principal_id"):
            principal = {**principal, "principal_id": pid, "principal_type_label": guidance.get("customer_subject_type")}
        return _principal_display(principal, context.get("principals", {}), context.get("tenant_id"),
                                  context.get("identity_context_claims"))
    path = _finding_source(finding)
    tenant = context.get("tenant_id")
    if tenant and _scope_key(path) in {"tenant", _scope_key(tenant), ""}:
        path = f"/tenants/{tenant}"
    display = describe_scope(path, names)
    kind = display["type"]
    if kind == "Tenant" and context.get("tenant_display") and _scope_key(display["id"]) == _scope_key(tenant):
        return dict(context["tenant_display"])
    inventory = context.get("resource_index", {}).get(_scope_key(path), {}) if kind == "Resource" else {}
    name = display.get("name") or display_name(inventory.get("name"), display["id"])
    note = context.get("scope_notes", {}).get(_scope_key(path))
    if kind == "Resource":
        kind = inventory.get("resource_family") or _resource_kind(finding, context)
        if finding.get("control") == "Sentinel analytics" and data.get("kind"):
            kind = "Sentinel rule"
            name = str(finding.get("title") or "").partition(": ")[2] or name
        elif data.get("rule_name"):
            name = data["rule_name"]
        elif data.get("budget_id"):
            kind = "Budget"
    parent = _arm_parent(display["id"]) if display.get("id") and not inventory else None
    if parent and kind not in {"Budget", "Sentinel rule"}:
        parent_id, child_type = parent
        parent_row = context.get("resource_index", {}).get(_scope_key(parent_id), {})
        kind = _CHILD_RESOURCE_LABELS.get(child_type, f"Child resource ({child_type})")
        return {
            "kind": "resource", "type": kind, "id": display["id"], "id_label": "Resource ID",
            "name": name or kind, **({} if name else {"name_note": note or name_note(kind)}),
            "resource_group": parent_row.get("resource_group") or inventory.get("resource_group"),
            "parent_id": parent_id, "parent_name": parent_row.get("name") or _resource_tail(parent_id),
            "parent_type": parent_row.get("resource_family") or _resource_kind({"resource_id": parent_id}, context),
        }
    return {
        "kind": {"Subscription": "subscription", "Tenant": "tenant"}.get(kind, "resource"),
        "type": kind, "id": display["id"], "id_label": display["type"] + " ID",
        "name": name or (kind if display["id"] else "Scope not reported"),
        **({"name_note": note or name_note(kind)} if not name and display["id"] and display["id"] != "/" else {}),
        "resource_group": inventory.get("resource_group"),
    }


def _category_line(name: str, label: str) -> dict:
    friendly = _category_friendly(name)
    return _line(friendly or name, label, name if friendly else "")


def _destination_line(destination: dict, names: dict) -> dict:
    path = destination.get("destination") or destination.get("workspace_id") or destination.get("resource_id")
    display = describe_scope(path, names)
    return _line(
        display.get("name") or _resource_tail(path), destination.get("destination_type") or "Destination",
        path, "Destination ID",
    )


def _route_observations(route: dict) -> tuple[list[dict], list[dict]]:
    """Keep observations on their own route. Missing rows are not missing exports."""
    guidance = route["guidance"]
    data = _first_observed_data(route)
    categories = guidance.get("customer_route_categories") or []
    days = data.get("lookback_days") or guidance.get("customer_route_lookback_days")
    period = f" in {days} days" if days else " in the scan window"
    facts, limits = [], []
    if not categories:
        reason = guidance.get("customer_route_blocker") or guidance.get("customer_exact_blocker_result") or (
            data.get("destination_reason") if data.get("destination_status") == "UNREADABLE" else None
        )
        for name in data.get("effective_attribution_categories") or data.get("enabled_categories") or []:
            facts.append(_category_line(name, "Enabled"))
        limits.append(_line(reason or guidance["customer_missing_summary"], "Delivery not established"))
        return facts, limits
    for item in sorted(categories, key=lambda row: row["state"] != "SEEN"):
        name = item.get("category")
        state = item.get("state")
        tables = ", ".join(item.get("tables") or [])
        role = f" · {item['role']}" if item.get("role") else ""
        if item.get("attribution") == "AMBIGUOUS":
            label = "Observed" if state == "SEEN" else "Measured 0"
            limits.append(_category_line(name, f"{label}, setting not attributable{role}"))
        elif state == "SEEN":
            facts.append(_category_line(name, "Received" + period + role))
        elif state == "NONE_SEEN":
            facts.append(_category_line(name, "Enabled, not observed" + period + role))
        elif state == "ZERO":
            facts.append(_category_line(name, "Measured 0" + period + role))
        elif state == "SHARED_TABLE":
            result = "Table-level 0" if item.get("shared_result") == "ZERO" else "Shared rows"
            limits.append(_category_line(name, f"{result} in {tables}{period}, not attributable{role}"))
        elif state == "TABLE_ROWS":
            limits.append(_line(tables, "Table rows without a log type"))
        else:
            limits.append(_category_line(name, "Not checked" + role))
            if item.get("reason"):
                limits.append(_line(item["reason"]))
    return facts, limits


def _identity_delivery(data: dict, names: dict, period: str) -> tuple[list[dict], list[dict]]:
    routes: dict[tuple, list] = {}
    facts, limits = [], []
    for name, result in data["category_ingestion"].items():
        if not result.get("destinations"):
            if result["status"] == "NOT_CONFIGURED":
                limits.append(_category_line(name, "Not configured · see tenant routing"))
            else:
                limits.append(_category_line(name, "Not checked · " + result["status"].replace("_", " ").lower()))
        for destination in result.get("destinations") or []:
            key = (destination.get("setting_id"), destination.get("workspace_id"), destination.get("destination_type"))
            routes.setdefault(key, []).append((name, destination))
    for (setting, _, _), results in routes.items():
        if setting:
            facts.append(_line(_resource_tail(setting), "Setting", setting, "Setting ID"))
        facts.append(_destination_line(results[0][1], names))
        for name, destination in results:
            status = destination["status"]
            label = {
                "VERIFIED": "Received", "NO_RECENT_EXACT_ROWS": "No matches", "MEASURED_ZERO": "Measured 0",
            }.get(status)
            if label:
                facts.append(_category_line(name, f"{label} · {period}"))
            else:
                reason = {
                    "ALTERNATE_SINK_CONFIGURED": "Alternate destination not queried",
                    "AMBIGUOUS_ROUTE_ATTRIBUTION": "Overlapping settings; not attributable",
                    "QUERY_UNAVAILABLE_OR_PARTIAL": "Query unavailable or incomplete",
                    "TABLE_NOT_AVAILABLE": "Table unavailable",
                    "QUERY_NOT_ATTEMPTED_FOR_TABLE_PLAN": "Not queried on this table plan",
                }.get(status, (status or "Not checked").replace("_", " ").capitalize())
                target = f" · {_resource_tail(setting)}" if len(routes) > 1 and setting else ""
                limits.append(_category_line(name, reason + target))
    return facts, limits


def _logging_decision(finding: dict, data: dict, context: dict) -> dict:
    guidance = finding["guidance"]
    names = context.get("scope_names", {})
    period = guidance.get("diagnostic_window") or "scan window"
    control = finding["control"]
    status = finding["status"]
    facts, gaps = [], []
    actions = [_line(guidance["customer_short_action"])]
    if control == "Identity logging" and "category_ingestion" in data:
        if status == "NOT_APPLICABLE":
            facts.append(_line(guidance["concrete_result"]))
            gaps.append(_line("Not applicable. See Identity logging · Routing for the required exports."))
        else:
            facts, gaps = _identity_delivery(data, names, period)
        if not gaps:
            gaps.append(_line("None identified by this delivery check."))
        if status == "PASS":
            actions = [_line("Keep the tenant routes. Recheck after a routing change.")]
        elif status == "INFO":
            quiet_steps = _identity_quiet_steps(data, period)
            if quiet_steps:
                actions = quiet_steps[2]
    elif control == "Sentinel ingestion":
        setting = data.get("diagnostic_setting_id") or data.get("setting_id")
        if setting:
            facts.append(_line(data.get("diagnostic_setting_name") or _resource_tail(setting),
                               "Setting", setting, "Setting ID"))
        if data.get("workspace_id"):
            facts.append(_destination_line({**data, "destination_type": "Log Analytics workspace"}, names))
        source = context.get("route_sources", {}).get(finding.get("finding_id"))
        config = _first_observed_data(source) if source else {}
        groups = data.get("enabled_category_groups") or []
        enabled = data.get("effective_attribution_categories") or data.get("enabled_categories") or []
        if groups:
            facts.append(_line(", ".join(groups), "Category group"))
        if enabled:
            facts.append(_line(str(len({_category_key(name) for name in enabled})), "Enabled log types"))
        observed, limits = _route_observations(finding)
        facts.extend(observed)
        missing = guidance.get("customer_route_source_missing") or []
        if missing:
            gaps.extend(_category_line(name, "Required export missing at source") for name in missing)
        elif config.get("source_evidence_complete") is False:
            gaps.append(_line("Configuration evidence is incomplete.", "Could not verify"))
        elif config.get("required_security_categories"):
            unclear = config.get("unresolved_required_categories") or config.get("required_categories_not_advertised")
            if unclear:
                gaps.extend(_category_line(name, "Required · coverage unconfirmed") for name in unclear)
            elif config.get("source_evidence_complete") and not config.get("missing_security_categories"):
                gaps.append(_line("None.", "Required configuration missing"))
        for name in config.get("missing_recommended_categories") or []:
            gaps.append(_category_line(name, "Recommended only · not exported"))
        gaps.extend(limits)
        if status == "UNKNOWN" and data.get("destination_status") == "UNREADABLE" and not missing:
            # Keep the route's own scoped action (tenant, workspace, tables, period) from its enrichment.
            actions = [_line(guidance.get("first_action") or
                             "Have the workspace owner resolve the destination read and rerun this route. "
                             "Do not change the export based on an unreadable destination.")]
        if status == "PASS" and not missing:
            actions = [_line("Keep the existing exports. Recheck after a routing change.")]
        type_actions = _route_type_actions_for(finding) if status == "INFO" else []
        if type_actions and not missing:
            actions = type_actions
        if status == "REVIEW" and not limits:
            gaps.append(_line("Delivery not confirmed. A measured zero does not establish a failure."
                              if data.get("zero_count_rows") else guidance["customer_missing_summary"]))
        if missing and source and source["guidance"].get("diagnostic_steps"):
            actions = _diagnostic_actions(source["guidance"])
            if type_actions:
                actions.extend(type_actions)
            elif status == "INFO":
                actions.append(_line(QUIET_ACTION, "Existing exports"))
            elif status != "PASS" and guidance.get("delivery_followup"):
                actions.append(_line(guidance["delivery_followup"], "Existing exports"))
    else:
        identity = control == "Identity logging"
        required = data.get("required_categories" if identity else "required_security_categories") or []
        complete = data.get("routing_evidence_complete" if identity else "source_evidence_complete")
        missing = data.get("missing_categories" if identity else "missing_security_categories") or []
        unclear = data.get("unresolved_required_categories") or data.get("required_categories_not_advertised") or []
        roles = {_category_key(name): role for key, role in _CATEGORY_ROLE_FIELDS for name in data.get(key) or []}
        roles.update({_category_key(name): "required" for name in required})
        settings = data.get("setting_details") or []
        linked = context.get("route_index", {})
        quiet = False
        quiet_lines: list[dict] = []
        if complete and data.get("setting_count") == 0:
            facts.append(_line("0 diagnostic settings"))
            facts.append(_line("No destination"))
        for setting in settings:
            setting_id = setting.get("id")
            label = setting.get("name") or _resource_tail(setting_id)
            facts.append(_line(label, "Setting", setting_id, "Setting ID"))
            destinations = setting.get("destinations") or []
            if not destinations:
                facts.append(_line("No destination"))
            for group in setting.get("groups") or []:
                facts.append(_line(group, "Category group"))
            if setting.get("enabled"):
                facts.append(_line(str(len(setting["enabled"])), "Enabled log types"))
            observed_keys = set()
            if not setting.get("enabled") and not setting.get("groups"):
                facts.append(_line("No enabled logs."))
            for dest in destinations:
                facts.append(_destination_line(dest, names))
                key = _route_key(_finding_source(finding), setting_id, dest.get("destination"))
                route = linked.get(key)
                if route and not identity:
                    observations, limits = _route_observations(route)
                    facts.extend(observations)
                    gaps.extend(limits)
                    quiet |= route.get("status") == "INFO"
                    if route.get("status") == "INFO":
                        quiet_lines.extend(_route_type_actions_for(route))
                    observed_keys.update(_category_key(item["category"]) for item in
                                         route["guidance"]["customer_route_categories"] if item.get("category"))
                    observed_keys.update(_category_key(name) for name in _first_observed_data(route).get("enabled_categories") or [])
            for name in setting.get("enabled") or []:
                key = _category_key(name)
                if key not in observed_keys:
                    role = " · " + roles[key] if key in roles else ""
                    facts.append(_category_line(name, "Enabled" + role))
        if complete is False or status == "UNKNOWN":
            gaps.insert(0, _line(guidance["customer_missing_summary"], "Could not verify"))
        elif missing:
            unrouted = {_category_key(name) for name in data.get("enabled_unrouted_categories") or []}
            gaps[:0] = [_category_line(name, "Required · destination missing" if _category_key(name) in unrouted
                                        else "Required · not exported") for name in missing]
            if guidance.get("diagnostic_steps"):
                actions = _diagnostic_actions(guidance)
        elif unclear:
            gaps[:0] = [_category_line(name, "Required · coverage unconfirmed") for name in unclear]
        elif required and complete:
            gaps.insert(0, _line("None.", "Required configuration missing"))
            if status == "PASS" and not gaps[1:]:
                actions = quiet_lines or [_line(QUIET_ACTION if quiet else "Keep the existing exports. Verify delivery after relevant activity.")]
        elif not required:
            gaps.append(_line("No required category defined for this source." if complete else
                              "No required baseline was confirmed."))
        for name in data.get("missing_recommended_categories") or []:
            gaps.append(_category_line(name, "Recommended only · not exported"))
        if quiet:
            facts.append(_line(QUIET_EXPLANATION, "No matches"))
    if status == "INFO":
        facts.append(_line(QUIET_EXPLANATION, "Information only"))
    if not facts:
        facts.append(_line(guidance["customer_missing_summary"] if status != "UNKNOWN"
                           else "No complete result available."))
    return {
        "existing": facts, "missing": gaps or [_line("No gap established by this check.")],
        "action": actions,
    }


def _diagnostic_actions(guidance: dict) -> list[dict]:
    edit, categories, destination, configuration, delivery = guidance["diagnostic_steps"]
    return [
        _line(edit), _line(categories), _line(destination),
        _line(configuration, "Verify configuration"), _line(delivery, "Delivery check"),
    ]


def _attach_decision(finding: dict, context: dict) -> None:
    data = _merged_evidence_data(finding)
    control = finding.get("control")
    guidance = finding["guidance"]
    guidance.pop("customer_assessment_targets", None)
    subject = _subject_display(finding, data, context)
    finding["subject"] = subject
    guidance["customer_subject_label"] = subject["name"]
    guidance.setdefault("customer_subject_type", subject["type"])
    if control in {"RBAC and PIM", "AI data-plane access"} and finding.get("decision"):
        return
    if control in {"Security logging", "Identity logging", "Sentinel ingestion"}:
        finding["decision"] = _logging_decision(finding, data, context)
        return
    status = guidance.get("customer_derived_status") or finding.get("status")
    summary = guidance["customer_missing_summary"]
    action = guidance["customer_short_action"]
    facts, gaps, steps = [], [], [_line(action)]
    if control == "Manual AI security assessment":
        facts.append(_line("Manual check. Runtime behavior was not inspected."))
        gaps.append(_line(finding["title"], "Owner evidence needed"))
    elif control == "Correlated AI risk":
        facts.append(_line("Roll-up of checks for the same resource, not an additional defect."))
        gaps.extend(_line(signal) for signal in data.get("signals") or [])
    elif control == "Compromised identities" and data.get("risk_level"):
        facts.extend([_line(data["risk_level"], "Risk level"), _line(data.get("risk_state") or "Unknown", "Risk state")])
        gaps.append(_line("The signal needs investigation. It does not prove compromise."))
    elif control == "AI key access":
        disabled = data.get("local_auth_disabled")
        facts.append(_line("Disabled" if disabled is True else "Enabled" if disabled is False else "Not verified",
                           "Local authentication"))
        seen = set()
        for grant in data.get("matching_assignments") or []:
            pid = grant.get("principal_id")
            principal = context.get("principal_index", {}).get(str(pid).lower(), grant)
            display = describe_scope(grant.get("assignment_scope"), context.get("scope_names", {}))
            shown = _principal_display(principal, context.get("principals", {}), context.get("tenant_id"),
                                       context.get("identity_context_claims"))
            name = "" if shown.get("name_note") else shown["name"]
            kind = shown["type"]
            facts.append(_line(f"{name} ({kind})" if name else kind, "May list or regenerate keys",
                               pid if pid not in seen else "", "Object ID"))
            facts.append(_line(f"{grant.get('role_name') or 'Role unknown'} at {_scope_label(display)}",
                               "Grant", display["id"], display["type"] + " ID"))
            if pid and pid not in seen:
                owner_facts, limits, lookups = _principal_facts(
                    principal, context.get("principals"), context.get("identity_context_claims"))
                facts.extend(owner_facts)
                gaps.extend(limits)
                steps.extend(lookups)
                seen.add(pid)
        if data.get("permission_may_permit_key_access"):
            gaps.insert(0, _line("Business need for key access is unverified. Permission is not evidence of use."))
            steps[0] = _line("Confirm which clients need keys. Test before narrowing permissions. Do not rotate keys automatically.")
        if data.get("permission_evidence_complete") is False:
            gaps.append(_line("The applicable permission reads were incomplete."))
        elif data.get("permission_may_permit_key_access") is False:
            facts.append(_line("No matching permission found in the assessed assignments."))
        if disabled is False and status == "FAIL":
            gaps.insert(0, _line("Local key authentication is not disabled."))
    elif control == "Keyless authentication" and status == "FAIL":
        facts.append(_line(summary))
        gaps.append(_line("Entra-only authentication is not enforced."))
    elif control == "AI network exposure":
        if status == "FAIL":
            facts.append(_line(summary))
            hosts = _service_hosts_text(data)
            gaps.append(_line(
                (f"Public endpoint {hosts} is not restricted to approved networks." if hosts
                 else "The public endpoint is not restricted to approved networks.")
                if data.get("posture") == "unrestricted-public" else "Public access remains enabled."))
    elif control == "MFA and Conditional Access":
        registered = data.get("is_mfa_registered")
        facts.append(_line("Registered" if registered is True else "Not registered" if registered is False
                           else "Not established", "MFA registration"))
        if data.get("matching_required_mfa_policy_ids") == [] and status == "FAIL" and not guidance.get("customer_policy_read_state"):
            facts.append(_line("0 required-MFA policy matches in the retained evidence."))
            gaps.append(_line("Effective MFA enforcement not established. Check targeting and exclusions."))
        elif status != "PASS":
            gaps.append(_line(summary))
        sign_in = guidance.get("customer_sign_in_read") or {}
        if sign_in.get("missing"):
            gaps.append(_line(sign_in["missing"], "Sign-in evidence"))
            if sign_in["action"] not in action:
                steps.append(_line(sign_in["action"], "Sign-in read"))
    elif control == "Linked Key Vault" and status == "FAIL":
        facts.append(_line(summary))
        if data.get("network_posture") == "UNRESTRICTED":
            gaps.append(_line("Public network restrictions"))
        if data.get("enable_purge_protection") is False:
            gaps.append(_line("Purge protection"))
        if data.get("enable_soft_delete") is False:
            gaps.append(_line("Soft delete"))
    elif control == "Cost Management" and status == "FAIL" and (
        data.get("kind") == "budget-coverage" or
        (data.get("kind") == "cost-anomaly" and data.get("scheduled_action_item_count") == 0)
    ):
        budget = data["kind"] == "budget-coverage"
        facts.append(_line("0 subscription budgets" if budget else "0 scheduled actions"))
        gaps.append(_line("Subscription budget" if budget else "Daily cost-anomaly notification"))
    elif control == "Cost Management" and data.get("reasons") and status in {"FAIL", "REVIEW"}:
        facts.append(_line(data.get("name") or finding["title"], "Budget" if data.get("budget_id") else "Check"))
        gaps.extend(_line(reason) for reason in data["reasons"])
    elif control == "Log Analytics data export" and data.get("destination_resource_id"):
        facts.append(_destination_line({"destination": data["destination_resource_id"]}, context.get("scope_names", {})))
        facts.extend(_line(table, "Export table") for table in data.get("configured_tables") or [])
        if isinstance(data.get("enabled"), bool):
            facts.append(_line("Enabled" if data["enabled"] else "Disabled", "Rule"))
        if status not in {"PASS", "NOT_APPLICABLE"}:
            gaps.append(_line(summary.replace(data["destination_resource_id"], _resource_tail(data["destination_resource_id"]))))
    elif control == "Defender for Cloud" and data.get("display_names"):
        targets = _defender_targets(finding, data, context)
        guidance["customer_assessment_targets"] = targets
        if targets and sum(len(t["assessments"]) for t in targets) == len(data["display_names"]):
            count = len(data["display_names"])
            qualifier = "At least " if data.get("partial") else ""
            facts.append(_line(
                f"{qualifier}{count} unhealthy assessment{'s' if count != 1 else ''} "
                f"on {len(targets)} distinct resource{'s' if len(targets) != 1 else ''}."
            ))
            for target in targets:
                gaps.append(_line("; ".join(map(str, target["assessments"])), target["name"], target["resource_id"], "Resource ID"))
        else:
            facts.append(_line("Defender returned unhealthy assessments."))
            gaps.extend(_line(name) for name in data["display_names"])
    elif control == "Defender for Cloud" and "pricing_api_readable" in data:
        for key in ("cloud_posture_plan", "ai_threat_protection_plan"):
            plan = data.get(key) or {}
            tier = (plan.get("summary") or {}).get("pricing_tier")
            if plan.get("state") == "READABLE" and tier:
                name = plan.get("expected_name") or key
                facts.append(_line(str(tier).capitalize(), name))
                if str(tier).lower() == "free" and status == "FAIL":
                    gaps.append(_line(f"{name} is on Free, not Standard. Confirm the approved baseline."))
        if not facts:
            facts.append(_line("No verified subscription plan tier."))
    elif control == "Sentinel analytics" and isinstance(data.get("enabled"), bool):
        facts.append(_line("Enabled" if data["enabled"] else "Disabled", "Rule"))
        if data.get("matching_health_success_count") and data.get("health_query_completed"):
            facts.append(_line(str(data["matching_health_success_count"]), "Successful operations"))
        if status not in {"PASS", "NOT_APPLICABLE"}:
            gaps.append(_line(summary))
    elif control == "Microsoft Sentinel" and data.get("connector_health_attribution") and status == "REVIEW":
        facts.append(_line(str(data["connector_count"]), "Connectors"))
        for item in data["connector_health_attribution"]:
            if not item.get("health_rows"):
                gaps.append(_line(item.get("connector_name") or item.get("connector_kind"),
                                  "Health not attributable", item.get("connector_id"), "Connector ID"))
    elif control == "Sentinel retention" and data.get("readable") and not data.get("table_collection_partial"):
        days = data.get("requested_query_lookback_days")
        if days and not data.get("tables_not_queryable_for_scan_lookback"):
            facts.append(_line(f"Assessed tables support the {days}-day scan window."))
        for key, label in (
            ("tables_not_queryable_for_scan_lookback", "Insufficient for scan window"),
            ("tables_not_queryable_for_alert_lookback", "Insufficient for alert lookback"),
            ("tables_below_advisory_total_retention", f"Below optional {data.get('advisory_audit_log_retention_days')}-day advisory"),
        ):
            gaps.extend(_line(table, label) for table in data.get(key) or [])
    elif control == "Security monitoring" and "consumption_rules" in data:
        for rule in data.get("consumption_rules") or []:
            facts.append(_line(
                f"{_resource_tail(rule['id'])}: {', '.join(rule['metrics'])}",
                "Enabled" if rule["enabled"] else "Disabled", rule["id"], "Metric rule",
            ))
        gaps.append(_line("Metric alert read incomplete." if data.get("partial") else
                          "Configuration only. Usage, incidents and notification delivery were not verified."))
    elif control == "Security monitoring" and status == "FAIL" and data.get("activity_log_alert_count") == 0 and data.get("scheduled_query_rule_count") == 0:
        facts.extend([_line("0 Activity Log alerts"), _line("0 scheduled-query rules")])
        gaps.extend(_line(name) for name in ("Role changes", "Policy changes", "AI resource creation"))
    elif control == "Security monitoring" and status == "REVIEW":
        if data.get("activity_scope"):
            facts.append(_line(data["activity_scope"], "Evidence scope"))
        gaps.append(_line("Approval for the observed changes needs review." if "event_count" in data
                          else "Rule coverage, enabled state and alert delivery not verified."))
    elif control == "Hosted AI application":
        if data.get("default_host"):
            facts.append(_line(data["default_host"], "Reported app endpoint"))
        for link in data.get("application_links") or []:
            rid = link["resource_id"]
            facts.append(_line(_resource_tail(rid), link["relationship"], rid, "AI resource ID"))
            if link.get("authentication"):
                facts.append(_line(link["authentication"], "Connector authentication setting"))
            if link.get("identity_resource_id"):
                identity = link["identity_resource_id"]
                facts.append(_line(f"{_resource_tail(identity)}: {link['role']}", link["identity_kind"],
                                   identity, "Identity resource ID"))
        (facts if data.get("ingress_established") else gaps).append(
            _line(data["ingress"], "Inbound configuration", data.get("environment_id"), "Environment ID"))
        (gaps if data.get("https_enforced") is False else facts).append(_line(data["transport"], "Transport setting"))
        gaps.append(_line("Effective client access, identity used and runtime AI calls were not verified."))
    elif control == "AI gateway relationship":
        for rid in data.get("matched_resource_ids") or []:
            facts.append(_line(context.get("scope_names", {}).get(_scope_key(rid)) or _resource_tail(rid),
                               "Referenced AI resource", rid, "Resource ID"))
        for ref in data.get("hosted_app_references") or []:
            rid = ref["resource_id"]
            app = context.get("resource_index", {}).get(_scope_key(rid), {})
            facts.append(_line(app.get("name") or _resource_tail(rid), f"Hosted app: {ref['relationship']}", rid, "App ID"))
        for scope in data.get("policy_indicators") or []:
            name = " / ".join(filter(None, [scope["scope"], scope.get("api"), scope.get("operation")]))
            for item in scope["declarations"]:
                note = " (conditional)" if item["conditional"] else ""
                if scope["read_state"] == "PARTIAL":
                    note += " (partial read)"
                facts.append(_line(f"{item['control']}: {item['policy']}{note}", f"{name} / {item['section']}"))
        if data.get("policy_routing_opt_in"):
            gaps.append(_line("Declarations do not prove enforcement. An unobserved policy does not imply anonymous access or missing backend authentication."))
        if status == "UNKNOWN":
            gaps.append(_line(summary, "Incomplete gateway evidence"))
        if status == "REVIEW":
            gaps.append(_line("Effective policy selection and runtime traffic not verified."))
    elif control == "AI gateway ingress" and status == "REVIEW":
        gaps.append(_line("Approved client path and effective network restrictions not verified."))
    elif control == "Encryption" and status == "REVIEW":
        gaps.append(_line("Whether customer-managed keys are required is a policy decision."))
    elif control == "AI model lifecycle" and status == "REVIEW":
        gaps.append(_line("Model support, retirement date and safety policy need owner review."))
    elif control == "AI policy guardrails":
        facts.append(_line(finding["title"], "Scenario"))
        (facts if status == "PASS" else gaps).append(_line(summary))
    elif control == "Coverage":
        facts.append(_line(summary))
        gaps.extend(_line(name, "Incomplete read") for name in data.get("components") or [])
    if not facts:
        if status == "UNKNOWN":
            facts.append(_line("No complete result available.", finding["title"]))
        elif status == "FAIL":
            facts.append(_line(finding["title"]))
        else:
            facts.append(_line(summary))
    if control == "AI network exposure":
        facts.extend(_network_endpoint_lines(data))
    if not gaps:
        gaps.append(_line({
            "PASS": "None for this check.", "INFO": "No gap established.",
            "NOT_APPLICABLE": "Not applicable.",
            "REVIEW": "Effectiveness or applicability needs confirmation.",
        }.get(status, summary), "Could not verify" if status == "UNKNOWN" else ""))
    finding["decision"] = {"existing": facts, "missing": gaps, "action": steps}


def enrich_customer_action_findings(
    findings: list[dict],
    *,
    context: dict | None = None,
) -> list[dict]:
    context = context or {}
    route_roles = _route_category_roles(findings)
    route_missing = _route_source_missing(findings)
    for finding in findings:
        if finding.get("control") != "Sentinel ingestion":
            continue
        data = _first_observed_data(finding)
        key = _route_key(
            _finding_source(finding),
            data.get("diagnostic_setting_id") or data.get("setting_id"),
            data.get("workspace_id"),
        )
        if not all(key):
            continue
        if key in route_roles:
            finding.setdefault("guidance", {})[
                "customer_route_category_roles"
            ] = dict(route_roles[key])
        if key in route_missing:
            finding.setdefault("guidance", {})[
                "customer_route_source_missing"
            ] = list(route_missing[key])
    for finding in findings:
        _enrich_sentinel_route_action(
            finding,
            context,
        )
        if finding.get("control") == "Sentinel ingestion":
            compact_result, compact_action = (
                _sentinel_route_compact_decision(
                    finding,
                )
            )
            route_guidance = finding.setdefault(
                "guidance",
                {},
            )
            route_guidance[
                "customer_route_compact_result"
            ] = compact_result
            route_guidance[
                "customer_route_compact_action"
            ] = compact_action
            route_guidance["customer_route_categories"] = [
                {key: value for key, value in entry.items() if key != "step"}
                for entry in _route_category_breakdown(
                    _first_observed_data(finding),
                    route_guidance.get("customer_route_category_roles"),
                )
            ]
    for finding in findings:
        if finding.get("control") in {"Security logging", "Identity logging"} and context.get("lookback_days"):
            finding.setdefault("guidance", {})["diagnostic_window"] = f"the last {context['lookback_days']} days"
        _enrich_security_logging_action(
            finding,
            context,
        )
        _enrich_identity_logging_action(
            finding,
            context,
        )
        _enrich_security_monitoring_action(finding)
        _enrich_foundry_project_action(finding)
        _enrich_access_action(
            finding,
            context,
        )
        _enrich_network_action(finding, context)
        _enrich_gateway_relationship_action(finding)
        _enrich_policy_action(finding)
        _enrich_model_action(finding)
        _enrich_rai_action(
            finding,
            context,
        )
        _enrich_cost_action(
            finding,
            context,
        )
        _enrich_key_action(finding)
        _enrich_manual_action(finding)
        _enrich_mfa_action(finding, context)
        _enrich_sign_in_read(finding, context)
        _enrich_risky_user_read(finding, context)
        _enrich_context_action(
            finding,
            context,
        )
        _apply_exact_coverage_blocker(
            finding,
            context,
        )
        guidance = finding.setdefault("guidance", {})
        derived_status = str(
            guidance.get(
                "customer_derived_status"
            )
            or ""
        )
        customer_status = (
            derived_status
            or str(finding.get("status") or "")
        )
        guidance[
            "customer_action_band"
        ] = (
            (
                "CONFIGURED"
                if _merged_evidence_data(finding).get(
                    "gap_count"
                )
                == 0
                else "COVERAGE_SUMMARY"
            )
            if finding.get("control") == "Coverage"
            else "VERIFY_DECIDE"
            if finding.get("control")
            == "Correlated AI risk"
            else customer_action_band(
                customer_status
            )
        )
        guidance[
            "customer_action_family"
        ] = customer_action_family(
            finding.get("control")
        )
        if derived_status:
            status_label = {
                "FAIL": "Confirmed gap",
                "UNKNOWN": "Evidence incomplete",
                "REVIEW": "Verify or decide",
                "PASS": "Configured",
                "NOT_APPLICABLE": "Not applicable",
            }.get(
                derived_status,
                "Verify or decide",
            )
            guidance["customer_status_label"] = (
                status_label
            )
            guidance["customer_status_reason"] = str(
                guidance.get("concrete_result")
                or ""
            )
            guidance["customer_missing_label"] = {
                "FAIL": "Gap",
                "UNKNOWN": "Could not check",
                "REVIEW": "Needs verification",
                "PASS": "Found",
                "NOT_APPLICABLE": "Not applicable",
            }.get(
                derived_status,
                "Needs verification",
            )
        else:
            (
                guidance["customer_status_label"],
                guidance["customer_status_reason"],
            ) = _customer_status(finding)
            guidance[
                "customer_missing_label"
            ] = _customer_missing_label(finding)
        blocker_result = str(
            guidance.get(
                "customer_exact_blocker_result"
            )
            or ""
        )
        blocker_action = str(
            guidance.get(
                "customer_exact_blocker_action"
            )
            or ""
        )
        compact_result = (
            blocker_result
            or _customer_missing_summary(
                finding
            )
        )
        compact_action = (
            blocker_action
            or _customer_short_action(
                finding
            )
        )
        guidance[
            "customer_missing_summary"
        ] = compact_result
        guidance[
            "customer_short_action"
        ] = compact_action
    for finding in findings:
        if finding.get("control") != "Security logging":
            continue
        # Log types confirmed as not sent by any setting, named for renderers; the
        # scanner fills these lists only from complete settings evidence.
        data = _first_observed_data(finding)
        missing: list[dict] = []
        for key, role in (
            ("missing_security_categories", "required"),
            ("missing_recommended_categories", "recommended"),
        ):
            values = data.get(key)
            for value in values if isinstance(values, list) else []:
                name = str(value or "").strip()
                if name and all(entry["category"] != name for entry in missing):
                    missing.append(
                        {
                            "category": name,
                            "label": _category_friendly(name),
                            "role": role,
                        }
                    )
        if missing:
            finding.setdefault("guidance", {})[
                "customer_missing_categories"
            ] = missing
    sources = {}
    routes = {}
    for finding in findings:
        if finding.get("control") == "Security logging":
            for route_id in finding["guidance"].get("linked_route_ids") or []:
                sources[route_id] = finding
        elif finding.get("control") == "Sentinel ingestion":
            data = _first_observed_data(finding)
            key = _route_key(_finding_source(finding), data.get("diagnostic_setting_id") or data.get("setting_id"),
                             data.get("workspace_id"))
            if all(key):
                routes[key] = finding if key not in routes else None
    context = {**context, "route_index": routes, "route_sources": sources}
    for finding in findings:
        _attach_decision(finding, context)
    return findings


def _cost_anomaly_inventory_evidence(
    payload: dict,
) -> dict[str, dict]:
    sources_by_subscription: dict[
        str,
        list[dict],
    ] = {}
    for source in payload.get("sources", []) or []:
        if (
            str(source.get("component") or "")
            != "Cost Anomaly Scheduled Actions"
        ):
            continue
        scope = _scope_key(source.get("scope"))
        match = re.fullmatch(
            r"/subscriptions/([^/]+)",
            scope,
            flags=re.IGNORECASE,
        )
        if not match:
            continue
        sources_by_subscription.setdefault(
            match.group(1).lower(),
            [],
        ).append(source)
    gaps_by_subscription: dict[
        str,
        list[dict],
    ] = {}
    for gap in payload.get(
        "coverage_gaps",
        [],
    ) or []:
        if (
            str(gap.get("component") or "")
            != "Cost Anomaly Scheduled Actions"
        ):
            continue
        scope = _scope_key(gap.get("scope"))
        match = re.fullmatch(
            r"/subscriptions/([^/]+)",
            scope,
            flags=re.IGNORECASE,
        )
        if not match:
            continue
        gaps_by_subscription.setdefault(
            match.group(1).lower(),
            [],
        ).append(gap)
    component_sources_present = any(
        str(source.get("component") or "")
        == "Cost Anomaly Scheduled Actions"
        for source in payload.get("sources", []) or []
    )
    subscription_ids = {
        str(
            item.get("subscriptionId")
            or item.get("subscription_id")
            or ""
        ).lower()
        for item in payload.get(
            "subscriptions",
            [],
        )
        or []
        if (
            item.get("subscriptionId")
            or item.get("subscription_id")
        )
    }
    keys = (
        set(sources_by_subscription)
        | set(gaps_by_subscription)
        | (
            subscription_ids
            if component_sources_present
            else set()
        )
    )
    index = {}
    for subscription_id in keys:
        sources = sources_by_subscription.get(
            subscription_id,
            [],
        )
        source = (
            sources[0]
            if len(sources) == 1
            else None
        )
        url = str(
            (source or {}).get("url") or ""
        )
        parsed_url = urlparse(url)
        expected_path = (
            f"/subscriptions/{subscription_id}/providers/"
            "microsoft.costmanagement/scheduledactions"
        )
        query = parse_qs(
            parsed_url.query,
            keep_blank_values=True,
        )
        source_subscription_id = str(
            (source or {}).get(
                "subscription_id"
            )
            or ""
        ).lower()
        source_subscription_ids = {
            str(value).lower()
            for value in (
                (source or {}).get(
                    "subscription_ids"
                )
                or []
            )
            if value
        }
        url_matches = bool(
            parsed_url.path.rstrip("/").lower()
            == expected_path
            and set(query) == {"api-version"}
            and query.get("api-version")
            == ["2024-08-01"]
            and (
                not source_subscription_id
                or source_subscription_id
                == subscription_id
            )
            and (
                not source_subscription_ids
                or source_subscription_ids
                == {subscription_id}
            )
        )
        gaps = gaps_by_subscription.get(
            subscription_id,
            [],
        )
        source_issue = None
        if not sources:
            source_issue = (
                "No exact subscription scheduled-action source record was "
                "retained."
            )
        elif len(sources) > 1:
            source_issue = (
                "Multiple scheduled-action source records were retained for "
                "the subscription."
            )
        elif str(
            (source or {}).get("method") or ""
        ).upper() != "GET":
            source_issue = (
                "The retained scheduled-action source was not an exact GET."
            )
        elif not url_matches:
            if (
                parsed_url.path.rstrip("/").lower()
                != expected_path
            ):
                source_issue = (
                    "The retained URL was not the exact unfiltered "
                    "subscription scheduled-actions collection."
                )
            elif (
                set(query) != {"api-version"}
                or query.get("api-version")
                != ["2024-08-01"]
            ):
                source_issue = (
                    "The retained scheduled-action request was filtered or "
                    "did not use the required collection API version."
                )
            else:
                source_issue = (
                    "The retained source subscription identity conflicted "
                    "with the assessment subscription."
                )
        elif (source or {}).get("complete") is not True:
            source_issue = (
                "The retained scheduled-action source did not establish "
                "complete pagination."
            )
        elif (
            not _is_nonnegative_int(
                (source or {}).get("item_count"),
            )
        ):
            source_issue = (
                "The retained scheduled-action source item count was "
                "missing or invalid."
            )
        elif (
            not _is_nonnegative_int(
                (source or {}).get("page_count"),
            )
            or (source or {}).get("page_count") == 0
        ):
            source_issue = (
                "The retained scheduled-action page count was missing or "
                "invalid."
            )
        elif (source or {}).get("error"):
            source_issue = (
                "The retained scheduled-action source reported an error."
            )
        complete_inventory = bool(
            source
            and str(
                source.get("method") or ""
            ).upper()
            == "GET"
            and url_matches
            and source.get("complete") is True
            and _is_nonnegative_int(
                source.get("item_count"),
            )
            and _is_nonnegative_int(
                source.get("page_count"),
            )
            and source.get("page_count") > 0
            and not source.get("error")
            and not gaps
        )
        denial_gap = (
            gaps[0]
            if len(gaps) == 1
            else None
        )
        denial_code = str(
            (denial_gap or {}).get(
                "error_code"
            )
            or ""
        ).upper()
        index[subscription_id] = {
            "exact_scope": True,
            "source_count": len(sources),
            "gap_count": len(gaps),
            "complete_inventory": (
                complete_inventory
            ),
            "item_count": (
                source.get("item_count")
                if source
                else None
            ),
            "complete_empty": bool(
                complete_inventory
                and source.get("item_count") == 0
            ),
            "access_denied": bool(
                denial_gap
                and denial_gap.get(
                    "http_status"
                )
                == 403
                and (
                    "AUTHORIZATION" in denial_code
                    or "FORBIDDEN" in denial_code
                    or "403" in denial_code
                )
            ),
            "denial_reason": (
                (denial_gap or {}).get(
                    "reason"
                )
            ),
            "incomplete_reason": (
                (denial_gap or {}).get(
                    "reason"
                )
                if len(gaps) == 1
                else (
                    "Multiple scheduled-action coverage gaps were retained."
                    if gaps
                    else source_issue
                )
            ),
        }
    return index


def _project_inventory_limits(payload: dict) -> None:
    """Apply the same limits when rendering a saved report, without inventing missing findings."""
    failed = incomplete_inventory(payload)
    if not failed:
        return
    payload.setdefault("metadata", {}).update(scan_state="PARTIAL", incomplete_inventory=failed)
    apply_inventory_limits(payload.get("coverage_matrix") or [], failed)
    summary = payload.get("summary")
    if not summary:
        return
    # The group metric counts paths represented in retained inventory, not
    # every group in Azure. Either listing can leave the estate incomplete.
    if summary.get("resource_group_count") is not None:
        summary["retained_resource_group_count"] = summary["resource_group_count"]
        summary["resource_group_count"] = None
    affected = {sid for sid, names in failed.items() if set(names) - {"Resource Group Inventory"}}
    if affected:
        summary["inventory_count"] = None
        summary["retained_inventory_count"] = len(payload.get("inventory") or [])
        for row in payload.get("subscription_summary") or []:
            if str(row.get("subscription_id")).lower() in affected and row.get("inventory_count") is not None:
                row["retained_inventory_count"] = row["inventory_count"]
                row["inventory_count"] = None


def enrich_customer_action_payload(
    payload: dict,
) -> dict:
    _project_inventory_limits(payload)
    metadata = payload.get(
        "metadata",
        {},
    ) or {}
    raw_presentation_refresh = metadata.get(
        "presentation_refresh",
        {},
    )
    presentation_refresh = (
        raw_presentation_refresh
        if isinstance(
            raw_presentation_refresh,
            dict,
        )
        else {}
    )
    refresh_scan_performed = (
        presentation_refresh.get(
            "scan_performed"
        )
    )
    legacy_refresh = bool(
        refresh_scan_performed is False
        or (
            "scan_performed"
            not in presentation_refresh
            and presentation_refresh.get("kind")
            == "customer-first-offline-presentation"
            and presentation_refresh.get(
                "evidence_unchanged"
            )
            is True
        )
    )
    cloud_name = str(
        metadata.get("cloud") or ""
    )
    cost_anomaly_inventory_evidence = (
        _cost_anomaly_inventory_evidence(
            payload
        )
    )
    _enrich_budget_assessment_rows(
        payload.get(
            "budget_assessments",
            [],
        ),
        legacy_refresh=legacy_refresh,
        cloud_name=cloud_name,
        inventory_evidence=(
            cost_anomaly_inventory_evidence
        ),
    )
    entra_setting_count = None
    for source in payload.get("sources", []) or []:
        if (
            source.get("component")
            == "Microsoft Entra Diagnostic Settings"
            and source.get("complete") is True
        ):
            entra_setting_count = source.get("item_count")
            break
    from .operator_access import classify_reads

    conflicts: set[str] = set()
    names = report_scope_names(payload, conflicts=conflicts)
    scope_notes = {path: name_note("Scope", code="CONFLICT") for path in conflicts}
    repaired_labels = {}
    for sub in payload.get("subscriptions") or []:
        sid = str(sub.get("subscriptionId") or "")
        path = f"/subscriptions/{sid}".lower()
        sub.pop("name_note", None)
        if path not in names:
            sub["name_note"] = scope_notes.setdefault(path, name_note("Subscription", code=sub.get("name_state")))
        if sid and not display_name(sub.get("displayName"), sid):
            sub["displayLabel"] = subscription_label(sid, names.get(path))
            repaired_labels[sid.lower()] = sub["displayLabel"]
    if repaired_labels:
        # Older reports copied the redundant ID (ID) presentation into their per-subscription rows.
        for collection in ("subscription_summary", "inventory", "findings", "budget_assessments", "access_reviews",
                           "access_events", "policy_decisions", "coverage_matrix", "coverage_gaps", "sources"):
            for row in payload.get(collection) or []:
                sid = _scope_key(row.get("subscription_id"))
                if sid in repaired_labels:
                    for field in ("subscription_label", "scope_label"):
                        if str(row.get(field) or "").lower() == f"{sid} ({sid})":
                            row[field] = repaired_labels[sid]
    principals = report_principals(payload)
    # Derived, never saved scan evidence: the typed names both HTML views show beside full IDs.
    payload["resolved_scope_names"] = names
    tenant = metadata.get("tenant_id")
    payload.pop("tenant_display", None)
    if tenant:
        tenant_display = describe_reference("Tenant", f"/tenants/{tenant}", names=names)
        tenant_display.update(kind="tenant", resource_group=None)
        if not tenant_display["name"]:
            tenant_display["name_note"] = scope_notes.get(f"/tenants/{tenant}".lower()) or reference_note(tenant_display, metadata)
            tenant_display["name"] = "Microsoft Entra tenant"
        elif metadata.get("tenant_name_source"):
            tenant_display["source"] = metadata["tenant_name_source"]
        payload["tenant_display"] = tenant_display
    _annotate_scope_displays(payload, names, principals, scope_notes)
    access_assignment_index: dict[str, list[dict]] = {}
    principal_index = {}
    conflicting_principals = set()
    claims = _identity_context_claims(payload.get("access_reviews") or [], tenant)
    for review in payload.get("access_reviews", []) or []:
        review.pop("principal_display", None)
        if review.get("principal_id"):
            key = str(review["principal_id"]).lower()
            shown = _principal_display(review, principals, tenant, claims)
            if shown.get("name_note") or shown.get("context") or shown["name"] != review.get("principal_name"):
                review["principal_display"] = shown
            # Two reviews of one object ID that disagree on name or type, or a review naming another directory
            # tenant, are not a safe display source.
            if outside_tenant(review, metadata.get("tenant_id")):
                conflicting_principals.add(key)
            elif key in principal_index and _review_identity(principal_index[key]) != _review_identity(review):
                conflicting_principals.add(key)
            principal_index.setdefault(key, review)
            facts, limits, steps = _principal_facts(review, principals, claims)
            review["identity_evidence"] = {"existing": facts, "missing": limits, "action": steps}
        for assignment in review.get("assignments", []) or []:
            if assignment.get("scope"):
                scope = describe_scope(assignment["scope"], names)
                note = scope_notes.get(_scope_key(assignment["scope"])) or reference_note(scope, metadata)
                if note:
                    scope["name_note"] = note
                assignment["assignment_scope_display"] = scope
            assignment_id = str(
                assignment.get("assignment_id") or ""
            ).strip().rstrip("/").lower()
            if not assignment_id:
                continue
            access_assignment_index.setdefault(
                assignment_id,
                [],
            ).append(
                {
                    **assignment,
                    "principal_id": review.get(
                        "principal_id"
                    ),
                    "principal_name": review.get(
                        "principal_name"
                    ),
                    "principal_label": review.get(
                        "principal_label"
                    ),
                    "principal_type": review.get(
                        "principal_type"
                    ),
                    "principal_type_label": review.get(
                        "principal_type_label"
                    ),
                    "principal_category": review.get(
                        "principal_category"
                    ),
                }
            )
    for key in conflicting_principals:
        principal_index.pop(key, None)
    route_findings_by_source: dict[str, list[dict]] = {}
    related_findings_by_resource: dict[str, list[dict]] = {}
    for finding in payload.get("findings", []) or []:
        related_findings_by_resource.setdefault(
            _scope_key(
                finding.get("resource_id")
                or finding.get("scope")
            ),
            [],
        ).append(finding)
        if finding.get("control") != "Sentinel ingestion":
            continue
        route_findings_by_source.setdefault(
            _scope_key(
                finding.get("resource_id")
                or finding.get("scope")
            ),
            [],
        ).append(finding)
    # Resolve a failed read once, even when thousands of users need the same tenant result.
    reads = classify_reads(payload)
    read_index = {(r["component"].casefold(), _scope_key(r["scope"])): r for r in reads}
    enrich_customer_action_findings(
        payload.get("findings", []),
        context={
            "entra_setting_count": entra_setting_count,
            "principal_index": principal_index,
            "principals": principals,
            "identity_context_claims": claims,
            "access_reads": read_index,
            "tenant_id": metadata.get("tenant_id"),
            "tenant_display": payload.get("tenant_display"),
            "scope_notes": scope_notes,
            "resource_index": {_scope_key(row.get("id")): row for row in payload.get("inventory") or []
                               if row.get("id") and not outside_tenant(row, tenant)},
            "scope_names": names,
            "lookback_days": (
                payload.get("metadata", {}).get(
                    "lookback_days"
                )
            ),
            "coverage_gaps": payload.get(
                "coverage_gaps",
                [],
            ),
            "access_assignment_index": (
                access_assignment_index
            ),
            "scan_state": payload.get(
                "metadata",
                {},
            ).get("scan_state"),
            "legacy_presentation_refresh": (
                legacy_refresh
            ),
            "cloud_name": cloud_name,
            "cost_anomaly_inventory_evidence": (
                cost_anomaly_inventory_evidence
            ),
            "route_findings_by_source": (
                route_findings_by_source
            ),
            "related_findings_by_resource": (
                related_findings_by_resource
            ),
        },
    )
    _attach_related_finding_ids(
        payload.get(
            "findings",
            [],
        )
    )
    payload["priorities"] = build_priority_actions(
        payload.get("findings", [])
    )
    priority_by_id = {
        fid: rank for rank, group in enumerate(payload["priorities"], 1)
        for fid in group["finding_ids"]
    }
    for number, finding in enumerate(payload.get("findings", []), 1):
        finding["finding_number"] = number
        finding["priority_number"] = priority_by_id.get(finding.get("finding_id"))
    from .operator_access import build_operator_access

    payload["operator_access"] = build_operator_access(
        payload, names=names, principals=principals, scope_notes=scope_notes, classified_reads=reads,
    )
    from .policy_register import build_policy_register

    payload["policy_register"] = build_policy_register(payload)
    _apply_coverage_records(payload)
    return payload


def _review_identity(review: dict) -> tuple[str, str]:
    return (
        str(review.get("principal_name") or "").strip().casefold(),
        canonical_principal_type(review.get("principal_type")),
    )


def _annotate_scope_displays(payload: dict, names: dict, principals: dict, scope_notes: dict) -> None:
    """Name each coverage gap, source read and access event's scope beside its raw ID, which never changes.

    A read's own request URLs, joined by exact component and scope, decide a directory object's type.
    """
    urls: dict[tuple[str, str], list[str]] = {}
    metadata = payload.get("metadata") or {}
    log_tenant = directory_id(metadata.get("tenant_id"))
    errors = {
        (str(gap.get("component") or "").lower(), _scope_key(gap.get("scope"))): gap
        for gap in payload.get("coverage_gaps") or [] if isinstance(gap, dict)
    }
    for source in payload.get("sources") or []:
        if isinstance(source, dict) and source.get("url"):
            key = (str(source.get("component") or "").lower(), _scope_key(source.get("scope")))
            urls.setdefault(key, []).append(str(source["url"]))
    for rows, field in (
        (payload.get("coverage_gaps"), "component"),
        (payload.get("sources"), "component"),
        (payload.get("access_events"), "source"),
    ):
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            row.pop("scope_display", None)
            if not str(row.get("scope") or "").strip():
                continue
            component = str(row.get(field) or "")
            key = (component.lower(), _scope_key(row["scope"]))
            scope = row["scope"]
            if (field == "source" and row.get("origin") == "HISTORICAL_SIGN_IN"
                    and key == ("microsoft graph sign-ins", "/tenants/current") and log_tenant):
                # Resolve the legacy scanner marker for display only; keep its raw evidence intact.
                scope = f"/tenants/{log_tenant}"
            shown = describe_reference(component, scope, urls.get(key, ()), names, principals)
            gap = errors.get(key, {})
            note = scope_notes.get(key[1]) or reference_note(
                shown, metadata, code=row.get("error_code") or gap.get("error_code"),
                status=row.get("http_status") or gap.get("http_status"), principals=principals,
            )
            if note:
                shown["name_note"] = note
            row["scope_display"] = shown


_READ_CAUSES = {
    "PIM_SCHEDULE_REFUSED": "PIM reported insufficient permissions without naming a missing grant",
    "PIM_INVALID_RESOURCE": "PIM rejected the resource for the policy assignment read",
    "TOKEN_SCOPE": "Microsoft Graph said the token is missing a required scope",
    "AZURE_ROLE": "Azure's standard authorization error named the missing read",
    "TENANT": "the subscription belongs to another tenant",
    "SESSION": "it wasn't signed in with a valid session",
    "INTERACTION_REQUIRED": "Microsoft Graph required a fresh interactive sign-in",
    "DENY_ASSIGNMENT": "a deny assignment blocks it",
    "PARTIAL_DENIED": "a later page was refused after earlier pages were read",
    "PARTIAL": "paging stopped before the last page",
}
_GROUP_CAUSES = {
    "SIGN_IN": "the sign-in wasn't valid for it",
    "UNCONFIRMED": "it failed, and the record doesn't show a missing permission",
    "NOT_FOUND": "the object wasn't found in the signed-in tenant",
    "NOT_ATTEMPTED": "AIxSec didn't run it",
}


def _read_cause(read: dict) -> str:
    """What stopped a read, from its Missing permissions classification only; never the provider's text."""
    status = f" (HTTP {read['status']})" if read.get("status") else ""
    if read.get("kind") in _READ_CAUSES:
        cause = _READ_CAUSES[read["kind"]]
    elif read.get("group") == "RETRY":
        cause = {
            "THROTTLED": "the service throttled it",
            "TRANSIENT": "a timeout or service error interrupted it",
        }.get(str(read.get("category") or ""), "it didn't complete")
    else:
        cause = _GROUP_CAUSES.get(str(read.get("group") or ""), "it didn't complete")
    return cause + status


def _reads_for(context: dict, component: str, scope: object = None) -> list[dict]:
    target = component.casefold()
    index = context.get("access_reads") or {}
    if scope is not None:
        read = index.get((target, _scope_key(scope)))
        return [read] if read else []
    return [read for (name, _), read in index.items() if name == target]


def _sign_in_read_note(finding: dict, context: dict) -> dict:
    """The privileged user's own sign-in read, when this MFA finding's sign-in evidence is incomplete."""
    if finding.get("control") != "MFA and Conditional Access":
        return {}
    data = _merged_evidence_data(finding)
    if data.get("sign_in_evidence_state") not in {"PARTIAL", "UNAVAILABLE"}:
        return {}
    pid = directory_id(data.get("principal_id"))
    review = context.get("principal_index", {}).get(pid, {}) if pid else {}
    shown = _principal_display(review or data, context.get("principals", {}), context.get("tenant_id"),
                               context.get("identity_context_claims"))
    principal = (pid or "this user") if shown.get("name_note") else shown["name"]
    reads = [
        read for read in (_reads_for(context, "Graph Privileged Sign-ins", pid) if pid else [])
        if not graph_object_family(read["component"], read["scope"], read.get("urls") or ())[1]
    ]
    base = str((finding.get("guidance") or {}).get("first_action") or "")
    registration = (
        " It is separate from the MFA registration result, which was already read."
        if data.get("registration_evidence_state") == "OBSERVED_VALID" and "registration" not in base.lower() else ""
    )
    partial = data.get("sign_in_evidence_state") == "PARTIAL"
    if not reads:
        return {
            "group": "",
            "missing": f"Recent sign-ins for {principal} weren't fully read in this scan, so sign-in enforcement wasn't checked from the logs.",
            "action": "For the sign-in evidence, see Missing permissions for the Microsoft Graph reads that didn't complete; don't request access from this finding alone.",
            "short": "See Missing permissions for the incomplete sign-in read.",
        }
    read = reads[0]
    kept = read.get("kept")
    # The finding's PARTIAL state only says this user's read had a gap; the read's own retained rows say how much.
    if kept:
        missing = (
            f"Recent sign-ins for {principal} were only partly read: {_read_cause(read)}; {kept} sign-in record(s) "
            "were kept before it stopped. Sign-in enforcement for this user wasn't fully checked from the logs."
        )
    elif kept == 0 or not partial:
        missing = (
            f"Recent sign-ins for {principal} weren't read: {_read_cause(read)}"
            + ("; no sign-in records were kept" if kept == 0 else "")
            + ". Sign-in enforcement for this user wasn't checked from the logs."
        )
    else:
        missing = (
            f"Recent sign-ins for {principal} weren't fully read: {_read_cause(read)}. "
            "Sign-in enforcement for this user wasn't fully checked from the logs."
        )
    if read["group"] == "RETRY":
        action = (
            f"Rerun AIxSec later to repeat the sign-in read for {principal}; no permission change is indicated."
            + registration
        )
        short = "Rerun AIxSec later for the sign-in read that didn't complete."
    elif read["group"] == "MISSING_PERMISSION":
        action = (
            f"For the sign-in read, send the Graph Privileged Sign-ins request under Missing permissions"
            + (f" ({read['permission']}, delegated)" if read.get("permission") else "")
            + "; it is separate from MFA registration."
        )
        short = "Send the Missing permissions request for the sign-in read."
    elif read["group"] == "SIGN_IN":
        session_step = access_guidance(read["component"], read["category"])["safe_next_step"]
        short = "Repeat the sign-in history read after signing in again."
        action = "Repeat the sign-in history read in that session." if session_step in base else f"Sign-in history: {session_step}"
    else:
        action = (
            "For the sign-in read, follow its item under Missing permissions; don't request access from this "
            "finding alone." + registration
        )
        short = "See Missing permissions for the sign-in read."
    return {"group": read["group"], "missing": missing, "action": action, "short": short}


def _enrich_sign_in_read(finding: dict, context: dict) -> None:
    guidance = finding.setdefault("guidance", {})
    previous = guidance.pop("customer_sign_in_read", None) or {}
    fragment = previous.get("action") if isinstance(previous, dict) else ""
    if fragment:
        guidance["first_action"] = _strip_guidance_fragment(guidance.get("first_action"), fragment)
        finding["recommendation"] = _strip_guidance_fragment(finding.get("recommendation"), fragment)
        guidance["next_steps"] = _unique_guidance_texts(
            [_strip_guidance_fragment(step, fragment) for step in guidance.get("next_steps") or []]
        )
    note = _sign_in_read_note(finding, context)
    if not note:
        return
    guidance["customer_sign_in_read"] = note
    base = str(guidance.get("first_action") or finding.get("recommendation") or "")
    steps = list(guidance.get("next_steps") or [])
    action = " ".join(filter(None, [base, note["action"]]))
    guidance["first_action"] = action
    finding["recommendation"] = action
    guidance["next_steps"] = _unique_guidance_texts(
        [action, *steps[1:]] if steps and " ".join(steps[0].split()) == " ".join(base.split()) else [action, *steps]
    )


def _enrich_risky_user_read(finding: dict, context: dict) -> None:
    """Risky-user evidence that a read didn't return: say what the read's own record establishes, nothing more."""
    if finding.get("control") != "Compromised identities":
        return
    finding.setdefault("guidance", {}).pop("customer_read_outcome", None)
    finding["guidance"].pop("customer_read_status_label", None)
    data = _merged_evidence_data(finding)
    if "gap_count" not in data or data.get("risk_level"):
        return
    reads = _reads_for(context, "Graph Risky Users")
    if not reads:
        return
    order = ["MISSING_PERMISSION", "SIGN_IN", "DENIED", "UNCONFIRMED", "RETRY", "NOT_FOUND", "NOT_ATTEMPTED"]
    read = min(reads, key=lambda r: order.index(r["group"]) if r["group"] in order else len(order))
    group = read["group"]
    status = f" (HTTP {read['status']})" if read.get("status") else ""
    manual = read.get("manual") or "Microsoft Entra admin center > ID Protection > Risky users"
    review = (
        f"Until the read completes, someone signed in as {read.get('manual_role') or 'at least Security Reader'} "
        f"can review {manual}."
    )
    confirm = (
        "The read is fixed only when a new scan in the same tenant records Graph Risky Users as complete."
    )
    owner = "AIxSec scan operator"
    roles = read.get("roles") or "a supported Microsoft Entra role"
    license_text = str(read.get("license") or "Microsoft Entra ID P2 licensing").rstrip(".")
    label = "Risky users: evidence unavailable"
    if group == "MISSING_PERMISSION":
        permission = read.get("permission") or "the documented permission"
        label = "Risky users: token scope missing"
        result = (
            f"Microsoft Graph refused the risky-user read{status} and said the token is missing a required "
            "scope; current risky identities were not assessed."
        )
        action = (
            "Send the Graph Risky Users request under Missing permissions to a Microsoft Entra administrator. "
            f"It asks whether Azure CLI sign-ins in this tenant can be issued {permission} (delegated). "
            "Don't inspect or share tokens, and don't request an administrator role for this."
        )
        steps = [
            action, review,
            f"Microsoft also documents a supported Microsoft Entra role ({roles}) and {license_text} for this read; "
            "this error doesn't show either missing.",
            "If the scope is made available, sign in again and rerun AIxSec in the same tenant. " + confirm,
        ]
        owner = "AIxSec scan operator and a Microsoft Entra administrator"
    elif group == "SIGN_IN":
        result = f"The risky-user read was incomplete: {_read_cause(read)}. Current risky identities were not assessed."
        action = access_guidance(read["component"], read["category"])["safe_next_step"]
        steps = [action, review, confirm]
    elif group == "RETRY":
        result = f"The risky-user read didn't complete: {_read_cause(read)}. Current risky identities were not assessed."
        action = "Rerun AIxSec later with the same options. No permission change is indicated."
        steps = [action, review, confirm]
    elif group == "NOT_ATTEMPTED":
        result = "AIxSec didn't run the risky-user read; current risky identities were not assessed."
        action = "See the Graph Risky Users item under Missing permissions for why it wasn't run. No permission change is indicated."
        steps = [action, review, confirm]
    else:
        denied = read.get("status") == 403
        label = "Risky users: access denied" if denied else label
        result = (
            ("The risky-user read was denied (HTTP 403)" if denied else f"The risky-user read failed{status}")
            + ", and the record doesn't establish which permission, if any, is missing. Current risky identities "
            "were not assessed."
        )
        action = (
            "Check the Graph Risky Users item under Missing permissions before requesting any access, then rerun "
            "AIxSec with the same options."
        )
        documented = (
            f"If an administrator confirms a missing read, Microsoft documents {read['documented']} (delegated) "
            f"for it, with a supported Microsoft Entra role ({roles}) and {license_text}; this error doesn't show "
            "which, if any, is missing."
        ) if read.get("documented") else ""
        steps = [action, *([documented] if documented else []), review, confirm]
    _set_customer_action(
        finding, result=result, action=action, steps=steps,
        closure="A new scan in the same tenant records the Graph Risky Users read as complete, and any risky users it returns are reviewed.",
        owner=owner, destination="Missing permissions > Graph Risky Users",
    )
    finding["guidance"]["customer_read_outcome"] = group
    finding["guidance"]["customer_read_status_label"] = label


def _link_external_coverage(payload: dict, gaps: list[dict]) -> None:
    """Link a visibility failure to delivery and configuration, without converting either into a grant request."""
    routes = {
        route["finding_id"] for item in payload["operator_access"]["items"]
        if item["kind"] == "TENANT" for route in item["routes"]
    }
    if not routes:
        return
    exports = {}
    deliveries = []
    for finding in payload.get("findings") or []:
        fid = finding.get("finding_id")
        if fid in routes:
            deliveries.append(finding)
        elif finding.get("control") == "Security logging" and fid:
            for dest in _first_observed_data(finding).get("enabled_log_destinations") or []:
                if isinstance(dest, dict):
                    key = _route_key(_finding_source(finding), dest.get("setting_id"), dest.get("destination"))
                    if all(key):
                        exports.setdefault(key, set()).add(fid)
    links = {}
    for delivery in deliveries:
        data = _first_observed_data(delivery)
        key = _route_key(_finding_source(delivery), data.get("diagnostic_setting_id") or data.get("setting_id"),
                         data.get("workspace_id"))
        if not key[0] or not key[2]:
            continue
        for component, scope in (("Linked Subscription Visibility", _subscription_scope(key[2])),
                                 ("Cross-subscription Log Analytics Route", key[0])):
            ids = links.setdefault((component, scope), set())
            ids.add(delivery["finding_id"])
            ids.update(exports.get(key, ()))
    for gap in gaps:
        ids = links.get((gap.get("component"), _scope_key(gap.get("scope"))))
        if ids:
            gap["linked_finding_ids"] = sorted(ids)
    for row in payload.get("coverage_matrix") or []:
        if row.get("external_subscription_scopes"):
            row["linked_finding_ids"] = sorted({
                fid for scope in row["external_subscription_scopes"]
                for fid in links.get(("Linked Subscription Visibility", _scope_key(scope)), ())
            })


def _apply_coverage_records(payload: dict) -> None:
    """One row per coverage gap in the scan coverage summary, classified exactly as Missing permissions shows it.

    A record that only follows from another item (a route into another tenant's subscription) says so and is
    never a second permission.
    """
    from .operator_access import GROUPS

    labels = {key: label for key, label, _ in GROUPS}
    owners: dict[tuple[str, str], tuple[dict, dict | None]] = {}
    for item in (payload.get("operator_access") or {}).get("items") or []:
        owners[(str(item.get("component") or "").lower(), _scope_key(item.get("scope")))] = (item, None)
        for consequence in item.get("consequences") or []:
            key = (str(consequence.get("component") or "").lower(), _scope_key(consequence.get("scope")))
            owners[key] = (item, consequence)
    # Refresh scanner advice only. A skipped route inherits a tenant cause only
    # when the operator view proved that exact source/destination relationship.
    for event in payload.get("access_events") or []:
        if not isinstance(event, dict) or event.get("origin") != "SCANNER_COVERAGE_GAP" or not event.get("category"):
            continue
        component = str(event.get("source") or "")
        item, consequence = owners.get((component.lower(), _scope_key(event.get("scope"))), (None, None))
        if item and item["group"] == "SIGN_IN" and event.get("error_code") == (consequence or item).get("error_code"):
            event.update(
                category="TENANT_ROUTE_UNVERIFIED" if consequence else item["category"],
                reason=(consequence or item)["reason"],
                explicit_denial=False,
            )
        event.update(access_guidance(component, str(event["category"])))
        event["least_privilege_read"] = least_privilege_read(component)
    gaps = [gap for gap in payload.get("coverage_gaps") or [] if isinstance(gap, dict)]
    _link_external_coverage(payload, gaps)
    for finding in payload.get("findings") or []:
        if finding.get("control") != "Coverage" or not gaps or not _merged_evidence_data(finding).get("gap_count"):
            continue
        lines, reads, follow = [], {}, 0
        for gap in gaps:
            component = str(gap.get("component") or "Not reported")
            display = gap.get("scope_display") or describe_reference(component, gap.get("scope"))
            where = " ".join(filter(None, [display.get("type"), display.get("name")]))
            item, consequence = owners.get((component.lower(), _scope_key(gap.get("scope"))), (None, None))
            status = f" (HTTP {gap['http_status']})" if gap.get("http_status") else ""
            if item and consequence:
                follow += 1
                source = " ".join(filter(None, [item.get("scope_type"), item.get("scope_name") or item.get("scope_id")]))
                outcome = f"Not checked because of the {item['component']} item for {source}; same cause, not a separate permission"
            elif item:
                reads[item["id"]] = item["group"]
                outcome = labels.get(item["group"], "Incomplete read") + status
                if item["kind"] in {"PIM_SCHEDULE_REFUSED", "PIM_INVALID_RESOURCE", "INTERACTION_REQUIRED", "TENANT"}:
                    outcome += ": " + _READ_CAUSES[item["kind"]]
            else:
                outcome = "Incomplete read" + status
            lines.append(_line(f"{where} \u00b7 {outcome}" if where else outcome, component,
                               str(display.get("id") or ""), str(display.get("id_label") or "")))
        counts = {}
        for group in reads.values():
            counts[group] = counts.get(group, 0) + 1
        summary = ", ".join(f"{labels[key]}: {counts[key]}" for key, _, _ in GROUPS if counts.get(key))
        recorded = _merged_evidence_data(finding).get("gap_count")
        recorded = recorded if _is_nonnegative_int(recorded) else len(gaps)
        lead = (
            f"Review the {recorded} linked coverage record(s) under Missing permissions: they are"
            if recorded == len(gaps) else
            f"Review the {recorded} linked coverage record(s). The {len(gaps)} coverage gap(s) in this report are"
        )
        action = (
            f"{lead} {len(reads)} read(s) there"
            + (f" ({summary})" if summary else "")
            + (f", plus {follow} record(s) that follow from one of those items and need no separate access" if follow else "")
            + ". Restore or repeat only the exact read each item names; this summary is not another missing security control."
        )
        guidance = finding.setdefault("guidance", {})
        guidance["first_action"] = action
        guidance["next_steps"] = [action]
        guidance["customer_short_action"] = action
        finding["recommendation"] = action
        decision = finding.setdefault("decision", {})
        decision["missing"] = lines
        decision["action"] = [_line(action)]


def build_priority_actions(
    findings: list[dict],
) -> list[dict]:
    grouped: dict[tuple, dict] = {}
    for finding in findings:
        guidance = finding.get("guidance", {}) or {}
        status = (
            guidance.get("customer_derived_status")
            or finding.get("status")
        )
        severity = (
            guidance.get(
                "customer_derived_severity"
            )
            or finding.get("severity")
        )
        if status not in {
            "FAIL",
            "UNKNOWN",
            "REVIEW",
        }:
            continue
        if severity not in {
            "CRITICAL",
            "HIGH",
        }:
            continue
        group = str(finding.get("recommendation"))
        if finding.get("control") in {"RBAC and PIM", "AI data-plane access"}:
            data = _merged_evidence_data(finding)
            group = (
                _scope_key(guidance.get("customer_subject_id")),
                _scope_key(data.get("assignment_scope") or data.get("scope") or finding.get("scope")),
                _scope_key(data.get("assignment_id") or finding.get("resource_id") or finding.get("finding_id")),
                group,
            )
        key = (
            str(status),
            str(severity),
            str(finding.get("control")),
            group,
        )
        entry = grouped.setdefault(
            key,
            {
                "status": status,
                "severity": severity,
                "control": finding.get("control"),
                "action": finding.get("recommendation"),
                "finding_ids": [],
                "affected_assets": [],
                "subscription_labels": [],
            },
        )
        entry["finding_ids"].append(
            finding.get("finding_id")
        )
        asset = (
            finding.get("resource_id")
            or finding.get("scope")
        )
        if asset and asset not in entry["affected_assets"]:
            entry["affected_assets"].append(asset)
        label = finding.get("subscription_label")
        if (
            label
            and label not in entry["subscription_labels"]
        ):
            entry["subscription_labels"].append(label)
    order = {"CRITICAL": 0, "HIGH": 1}
    status_order = {
        "FAIL": 0,
        "UNKNOWN": 1,
        "REVIEW": 2,
    }
    return sorted(
        grouped.values(),
        key=lambda item: (
            order.get(str(item["severity"]), 9),
            status_order.get(str(item["status"]), 9),
            str(item["control"]).lower(),
        ),
    )


def least_privilege_read(component: str) -> str:
    lowered = component.lower()
    if lowered in {"graph service principal owners", "graph application owners"}:
        return "Application.Read.All to list owners; User.ReadBasic.All for user display names."
    if lowered == "graph group owners":
        return "GroupMember.Read.All to list owners; User.ReadBasic.All for user display names."
    if "graph risky users" in lowered:
        return (
            "IdentityRiskyUser.Read.All plus a supported delegated "
            "Microsoft Entra role and Microsoft Entra ID P2 licensing."
        )
    if "graph conditional access group membership" in lowered:
        return (
            "User.Read.All or GroupMember.Read.All for another user's "
            "transitive group memberships; Member.Read.Hidden can be "
            "required for hidden memberships."
        )
    if lowered == "graph conditional access":
        return (
            "Policy.Read.All (delegated) to list Conditional Access policies, "
            "plus a supported Microsoft Entra role such as Security Reader, "
            "Global Reader or Conditional Access Administrator."
        )
    if "graph privileged sign-ins" in lowered:
        return (
            "AuditLog.Read.All (delegated) to list sign-ins, plus a supported "
            "Microsoft Entra role such as Reports Reader or Security Reader "
            "and Microsoft Entra ID P1 or P2. Applied Conditional Access "
            "details also need Policy.Read.All or Policy.Read.ConditionalAccess "
            "and a role that can read Conditional Access data; without them "
            "Microsoft Graph omits those details."
        )
    if "graph privileged group membership" in lowered:
        return (
            "GroupMember.ReadBasic.All or GroupMember.Read.All for typed "
            "transitive group members; Member.Read.Hidden can be required "
            "for hidden memberships."
        )
    if "graph user resolution" in lowered:
        return (
            "User.ReadBasic.All for another user's basic display fields; "
            "User.Read only covers the signed-in user's own profile."
        )
    if "graph service principal resolution" in lowered:
        return (
            "Application.Read.All for the exact service-principal object ID."
        )
    if "graph group resolution" in lowered:
        return (
            "Group.ReadBasic.All or another endpoint-supported group read "
            "permission for the exact group object ID."
        )
    if "graph device resolution" in lowered:
        return "Device.Read.All for the exact device object ID."
    if "graph authentication registration" in lowered:
        return (
            "AuditLog.Read.All plus a supported delegated Microsoft Entra "
            "role for the tenant registration report."
        )
    if "graph" in lowered:
        return "The specific Microsoft Graph read scope documented for the requested check."
    if lowered in _RESOURCE_GRAPH_READS:
        return (
            "Azure Resource Graph: Microsoft.ResourceGraph/resources/read plus "
            f"read access to the queried {_RESOURCE_GRAPH_READS[lowered]} in "
            "each listed subscription. Results include only what the account "
            "can read."
        )
    if "microsoft entra diagnostic" in lowered:
        return (
            "Tenant-scoped microsoft.aadiam/diagnosticsettings/read; "
            "AIxSec evaluates the published category contract."
        )
    if "foundry projects" in lowered:
        return "Microsoft.CognitiveServices/accounts/projects/read on the named Foundry account."
    if "application insights aggregate ingestion" in lowered:
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted App* table data access on the named workspace."
        )
    if "microsoft entra aggregate ingestion" in lowered:
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted AuditLogs and AAD sign-in table data access on the named workspace."
        )
    if "linked subscription visibility" in lowered:
        return "Microsoft.Resources/subscriptions/read for the exact referenced destination subscription."
    if "log analytics data export metrics" in lowered:
        return "Microsoft.Insights/metrics/read on the named Log Analytics workspace."
    if "log analytics data export" in lowered:
        return "Microsoft.OperationalInsights/workspaces/dataExports/read on the named workspace."
    if "log analytics tables" in lowered:
        return "Microsoft.OperationalInsights/workspaces/read and workspaces/tables/read on the named workspace."
    if (
        "log analytics aggregate ingestion" in lowered
        or "log analytics query" in lowered
        or "sentinel health" in lowered
    ):
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted table data access on the named workspace."
        )
    if "log analytics workspaces" in lowered:
        return "Microsoft.OperationalInsights/workspaces/read on the named workspace."
    if "sentinel" in lowered:
        return "The specific Microsoft.SecurityInsights read operation at the named workspace."
    if "pim" in lowered or "rbac" in lowered or "role" in lowered:
        return "Microsoft.Authorization role/PIM read operations at the named scope."
    if "api management api defaults" in lowered:
        return (
            "Microsoft.ApiManagement/service/apis/read at the named API "
            "Management instance."
        )
    if "api management api operations" in lowered:
        return (
            "Microsoft.ApiManagement/service/apis/operations/read at the named "
            "API Management instance."
        )
    if "api management" in lowered and "policy routes" in lowered:
        if "operation" in lowered:
            return (
                "Microsoft.ApiManagement/service/apis/operations/policies/read "
                "at the named API Management instance."
            )
        if "api policy" in lowered:
            return (
                "Microsoft.ApiManagement/service/apis/policies/read at the "
                "named API Management instance."
            )
        return (
            "Microsoft.ApiManagement/service/policies/read at the named API "
            "Management instance."
        )
    if "api management product scope metadata" in lowered:
        return (
            "Microsoft.ApiManagement/service/products/read at the named API "
            "Management instance."
        )
    if "api management workspace scope metadata" in lowered:
        return (
            "Microsoft.ApiManagement/service/workspaces/read at the named API "
            "Management instance."
        )
    if "policy" in lowered:
        return "Azure Policy assignment, definition, exemption, and state read operations."
    if "api management api relationship" in lowered:
        return "Microsoft.ApiManagement/service/apis/read at the named API Management instance."
    if "cost" in lowered or "budget" in lowered:
        return "Cost Management budget, alert, or scheduled-action read at the named scope."
    if "defender" in lowered:
        return "Microsoft.Security pricing and assessment read operations."
    if "diagnostic" in lowered or "monitor" in lowered or "activity" in lowered:
        return "Azure Monitor diagnostic, alert, action-group, or Activity Log read operations."
    if "management group" in lowered:
        return "Management-group read only when tenant-wide scope is intentionally requested."
    if "inventory" in lowered:
        return (
            "Azure Resource Graph: Microsoft.ResourceGraph/resources/read plus "
            "read access to the queried resources in each listed subscription. "
            "Results include only what the account can read."
        )
    if "resource" in lowered:
        return (
            "Read access to the named resource: its resource provider's read "
            "operation, for example Microsoft.CognitiveServices/accounts/read."
        )
    return "The provider-specific read operation at the named scope."


# Collector reads that run as Azure Resource Graph queries across the selected
# subscriptions, and what each one queries.
_RESOURCE_GRAPH_READS = {
    DEFENDER_ASSESSMENTS_ARG.lower(): "Microsoft.Security/assessments for AI services",
    "subscription container inventory": "subscription records",
    "ai resource inventory": "AI resources",
    "resource group inventory": "resource groups",
    "ai dependency inventory": "dependency resources",
    "foundry app insights connections": "Foundry connection metadata",
    "application insights components": "Microsoft.Insights/components",
    "azure policy states": "Azure Policy compliance states",
    "azure policy enablement states": "Defender and Sentinel Azure Policy compliance states",
    "api management safe backend metadata": (
        "server-side projected Microsoft.ApiManagement/service/backends route fields"
    ),
    "managed identity resource links": "managed identities and the resources they're assigned to",
}


def access_guidance(component: str, category: str) -> dict[str, str]:
    lowered = component.lower()
    if category in {"TENANT_MISMATCH", "TENANT_ROUTE_UNVERIFIED"}:
        return {
            "portal_path": "Destination tenant > Subscription > Log Analytics workspace",
            "safe_next_step": (
                "Ask an authorized operator in the destination tenant to verify delivery for the recorded source, "
                "workspace and time window. Keep the configured route; this is not a separate permission request."
                if category == "TENANT_ROUTE_UNVERIFIED" else
                "Have an authorized operator in the destination tenant verify that subscription. "
                "This does not establish a missing role in the original tenant."
            ),
        }
    if category == "GRAPH_INTERACTION_REQUIRED":
        return {
            "portal_path": "Azure CLI > Intended Microsoft Entra tenant",
            "safe_next_step": "Sign in again interactively with the approved account in the intended tenant, complete the challenge and rerun AIxSec. No role change is indicated.",
        }
    if category == "PIM_SCHEDULE_REFUSED":
        return {
            "portal_path": "Microsoft Entra > Privileged Identity Management > Azure resources",
            "safe_next_step": (
                f"Have an authorized operator verify {component.removeprefix('PIM ')} at the exact recorded scope "
                "and retry that read. Do not assume a specific role is missing or infer assignment duration."
            ),
        }
    if category == "PIM_INVALID_RESOURCE":
        return {
            "portal_path": "Microsoft Entra > Privileged Identity Management > Azure resources > Settings",
            "safe_next_step": (
                "Check that roleManagementPolicyAssignments supports the recorded ARM scope and API version. "
                "Verify the policy there independently if the read is rejected. Do not request a role from this error."
            ),
        }
    if category == "OUT_OF_SCOPE":
        return {
            "portal_path": "Review the scan scope and the named relationship in the report.",
            "safe_next_step": "No permission change is implied. Expand scope only when explicitly intended.",
        }
    if category == "EXCLUDED_DESTINATION":
        return {
            "portal_path": "Review the linked-destination decision and selected scan scope.",
            "safe_next_step": "No permission change is implied. Include the destination only when the assessment scope intentionally covers it.",
        }
    if category == "LINKED_DESTINATION_UNVERIFIED":
        return {
            "portal_path": "Review the linked-destination decision, subscription state, tenant match, and selected scan scope.",
            "safe_next_step": "Establish why the destination was not included before calling it excluded, unreadable, or unsupported; do not broaden access from an unresolved decision.",
        }
    if (
        "graph authentication registration" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > "
                "Authentication methods > Activity"
            ),
            "safe_next_step": (
                "AuditLog.Read.All (delegated), the supported delegated role, "
                "report availability, license, and user state all apply. "
                "UnknownError or HTTP 403 does not prove missing registration "
                "or justify a tenant-wide admin grant. Confirm with the next "
                "AIxSec scan in the same tenant, not by inspecting a token."
            ),
        }
    if (
        "graph conditional access group membership" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Users > named privileged "
                "user > Groups; Conditional Access > named policy"
            ),
            "safe_next_step": (
                "Verify User.Read.All or GroupMember.Read.All for the "
                "targeted user's transitive memberships and "
                "Member.Read.Hidden only when hidden membership applies. "
                "Retry only the named user/policy groups; do not enumerate "
                "the directory or grant a blanket directory role."
            ),
        }
    if (
        "graph privileged group membership" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Groups > named privileged "
                "group > Members"
            ),
            "safe_next_step": (
                "Verify GroupMember.ReadBasic.All or GroupMember.Read.All "
                "for the typed transitive-member read and "
                "Member.Read.Hidden only for hidden memberships. Retry the "
                "named group without broad directory enumeration."
            ),
        }
    if (
        "graph risky users" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > ID Protection > Risky users"
            ),
            "safe_next_step": (
                "IdentityRiskyUser.Read.All (delegated), a supported role "
                "such as Global Reader or Security Reader/Operator/"
                "Administrator, and Microsoft Entra ID P2 all apply. A role "
                "does not add a missing token scope. Confirm with the next "
                "AIxSec scan in the same tenant, not by inspecting a token."
            ),
        }
    if (
        "api management" in lowered
        and category == "PROVIDER_MANAGEMENT_ERROR"
    ):
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Activity log"
            ),
            "safe_next_step": (
                "Repeat the documented read at the exact named service "
                "and API version, then inspect service state, provider "
                "health, and the matching Activity Log entry. HTTP 422 or "
                "ManagementApiRequestFailed does not prove a missing "
                "grant; do not broaden access solely from this result."
            ),
        }
    if (
        "api management" in lowered
        and category
        in {"AUTHORIZATION_DENIED", "FORBIDDEN_AMBIGUOUS"}
    ):
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Policies / Access control"
            ),
            "safe_next_step": (
                "Verify the exact component-specific APIM read named by "
                "this gap at the exact service. Preserve independent API "
                "default, backend, policy, and ingress evidence; do not "
                "grant a broader APIM role automatically."
            ),
        }
    if category == "SCANNER_REQUEST_ERROR":
        return {
            "portal_path": "Review the scanner request contract and provider API version/filter.",
            "safe_next_step": "Correct the request shape and rerun; do not broaden permissions to compensate for a rejected filter or parameter.",
        }
    if category == "PROVIDER_MANAGEMENT_ERROR":
        return {
            "portal_path": "Azure portal > named provider/resource > Activity log and provider health.",
            "safe_next_step": "Retry the same management read and inspect the provider operation; do not infer an RBAC denial from the management API wrapper error.",
        }
    if category == "BAD_REQUEST_UNCLASSIFIED":
        return {
            "portal_path": "Review the exact provider API request, version, resource type, and Activity log.",
            "safe_next_step": "Keep the evidence unknown until the bad request is reproduced and classified; do not change access from a generic HTTP 400.",
        }
    if category == "GRAPH_PERMISSION_OR_SCOPE":
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health / Protection; verify the active Graph token context.",
            "safe_next_step": "Verify the exact Microsoft Graph scope, supported role, license, and tenant. This is separate from Azure RBAC.",
        }
    if category in {"THROTTLED", "TRANSIENT"}:
        return {
            "portal_path": "Azure service health / Activity log for the named provider and scope.",
            "safe_next_step": "Retry the same read later with Retry-After; do not broaden permissions.",
        }
    if category == "AUTHENTICATION_REQUIRED":
        return {
            "portal_path": "Azure CLI active account or the configured Microsoft identity session.",
            "safe_next_step": "Sign in again with the approved account in the intended tenant and rerun AIxSec. No role change is indicated.",
        }
    if category == "REQUEST_REJECTED_AMBIGUOUS":
        if "api management" not in lowered:
            return {
                "portal_path": (
                    "Azure portal > named resource/provider > Activity log"
                ),
                "safe_next_step": (
                    "Repeat the documented read at the same scope and API "
                    "version, then inspect provider health, resource state, and "
                    "the matching Activity Log entry if it still fails. The "
                    "rejected request does not prove a missing grant; do not "
                    "broaden access solely from this result."
                ),
            }
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Activity log"
            ),
            "safe_next_step": (
                "Repeat the documented read at the exact named service and API "
                "version, then inspect service state, provider health, and the "
                "matching Activity Log entry if it still fails. HTTP 422 or "
                "ManagementApiRequestFailed does not prove a missing grant; do "
                "not broaden access solely from this result."
            ),
        }
    if "graph authentication registration" in lowered:
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > "
                "Authentication methods > Activity"
            ),
            "safe_next_step": (
                "Retry the tenant report with the current intended Azure CLI "
                "tenant. UnknownError does not prove missing privilege; verify "
                "endpoint availability, licensing, access policy, and user "
                "state without granting roles automatically."
            ),
        }
    if "graph risky users" in lowered:
        return {
            "portal_path": (
                "Microsoft Entra admin center > ID Protection > "
                "Risky users"
            ),
            "safe_next_step": (
                "IdentityRiskyUser.Read.All (delegated), a supported role "
                "such as Global Reader or Security Reader/Operator/"
                "Administrator, and Microsoft Entra ID P2 all apply. A tenant "
                "admin role does not add a missing token scope. Confirm with "
                "the next AIxSec scan in the same tenant."
            ),
        }
    if "graph" in lowered or "conditional" in lowered:
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health / Protection",
            "safe_next_step": "Verify the documented Graph scope and supported delegated role; do not grant tenant-wide admin by default.",
        }
    if "microsoft entra diagnostic" in lowered:
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health > Diagnostic settings",
            "safe_next_step": (
                "Grant only tenant-scoped microsoft.aadiam diagnostic-settings "
                "read; no category or write operation is required by AIxSec."
            ),
        }
    if "pim" in lowered or "rbac" in lowered or "role" in lowered:
        return {
            "portal_path": "Azure portal > named scope > Access control (IAM); Microsoft Entra ID > PIM",
            "safe_next_step": "Confirm the minimum role-assignment/PIM read operation at the exact scope.",
        }
    if "api management" in lowered:
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Policies / Network"
            ),
            "safe_next_step": (
                "Verify the exact documented APIM read named by this gap. "
                "Keep API defaults, projected backend metadata, optional policy "
                "inspection, and gateway ingress as independent checks; do not "
                "grant broader access automatically."
            ),
        }
    if "policy" in lowered:
        return {
            "portal_path": "Azure portal > Policy > Assignments / Compliance; Azure Monitor > Activity log",
            "safe_next_step": "Inspect the exact assignment, definition/member, effect, exemption, and policy state.",
        }
    if "log analytics" in lowered or "sentinel health" in lowered:
        return {
            "portal_path": "Azure portal > named Log Analytics workspace > Access control / Tables / Logs",
            "safe_next_step": (
                "Verify the exact workspace metadata, query, table-data, export-rule, "
                "or metrics read named by the gap; Sentinel access is not required for "
                "independent workspace checks."
            ),
        }
    if "sentinel" in lowered:
        return {
            "portal_path": "Azure portal > named Microsoft Sentinel workspace > Access control",
            "safe_next_step": "Verify only the named Microsoft.SecurityInsights read operation.",
        }
    if "diagnostic" in lowered:
        return {
            "portal_path": "Azure portal > named workspace/resource > Access control / Diagnostic settings / Logs",
            "safe_next_step": "Verify workspace/resource read access and source-specific routing without enabling sensitive payload logging.",
        }
    return {
        "portal_path": "Azure portal > named subscription/resource > Access control and Activity log",
        "safe_next_step": "Verify the provider's least-privilege read operation at the exact scope.",
    }
