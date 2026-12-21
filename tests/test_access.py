import copy
import unittest

from aixsec.assessment.access import build_access_events
from aixsec.assessment.guidance import least_privilege_read


SUBSCRIPTION_ID = "11111111-1111-1111-1111-111111111111"


def _activity(status, *, sub_status=None, operation="Contoso/widgets/write"):
    item = {
        "eventDataId": f"event-{status}-{sub_status}",
        "eventTimestamp": "2026-12-16T00:00:00Z",
        "operationName": {"value": operation, "localizedValue": "Localized operation"},
        "status": {"value": status, "localizedValue": "Denied"},
        "resourceId": f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/rg-one",
        "correlationId": "correlation-one",
        "authorization": {"action": operation},
    }
    if sub_status is not None:
        item["subStatus"] = {
            "value": sub_status,
            "localizedValue": "Localized denial text",
        }
    return item


class AccessEvidenceTests(unittest.TestCase):
    def test_graph_membership_guidance_is_api_specific(self):
        policy_membership = least_privilege_read(
            "Graph Conditional Access Group Membership"
        )
        privileged_membership = least_privilege_read(
            "Graph Privileged Group Membership"
        )
        self.assertIn("User.Read.All", policy_membership)
        self.assertIn("GroupMember.Read.All", policy_membership)
        self.assertIn("Member.Read.Hidden", policy_membership)
        self.assertIn(
            "GroupMember.ReadBasic.All",
            privileged_membership,
        )
        events = build_access_events(
            {
                "coverage_gaps": [
                    {
                        "component": (
                            "Graph Conditional Access Group Membership"
                        ),
                        "scope": "user-one",
                        "error_code": (
                            "Authorization_RequestDenied"
                        ),
                        "http_status": 403,
                        "reason": "Synthetic denial.",
                    },
                    {
                        "component": (
                            "Graph Privileged Group Membership"
                        ),
                        "scope": "group-one",
                        "error_code": (
                            "Authorization_RequestDenied"
                        ),
                        "http_status": 403,
                        "reason": "Synthetic denial.",
                    },
                ]
            }
        )
        by_source = {item["source"]: item for item in events}
        self.assertIn(
            "targeted user's transitive memberships",
            by_source[
                "Graph Conditional Access Group Membership"
            ]["safe_next_step"],
        )
        self.assertIn(
            "typed transitive-member read",
            by_source[
                "Graph Privileged Group Membership"
            ]["safe_next_step"],
        )

    def test_workspace_guidance_does_not_require_sentinel(self):
        query = least_privilege_read("Log Analytics Aggregate Ingestion")
        export = least_privilege_read("Log Analytics Data Exports")
        metrics = least_privilege_read("Log Analytics Data Export Metrics")
        sentinel = least_privilege_read("Microsoft Sentinel Analytics Rules")
        entra = least_privilege_read("Microsoft Entra Diagnostic Settings")
        projects = least_privilege_read("Foundry Projects")
        app_query = least_privilege_read(
            "Application Insights Aggregate Ingestion"
        )
        self.assertIn("Log Analytics Data Reader", query)
        self.assertNotIn("SecurityInsights", query)
        self.assertIn("dataExports/read", export)
        self.assertIn("Microsoft.Insights/metrics/read", metrics)
        self.assertIn("Microsoft.SecurityInsights", sentinel)
        self.assertIn("microsoft.aadiam/diagnosticsettings/read", entra)
        self.assertNotIn("categories", entra.lower())
        self.assertNotIn("write", entra.lower())
        self.assertIn("accounts/projects/read", projects)
        self.assertIn("Log Analytics Data Reader", app_query)
        self.assertNotIn("SecurityInsights", app_query)
        events = build_access_events(
            {
                "coverage_gaps": [
                    {
                        "component": "Log Analytics Data Export Metrics",
                        "scope": "/subscriptions/one/workspaces/logs",
                        "error_code": "AuthorizationFailed",
                        "reason": "denied",
                    },
                    {
                        "component": "Log Analytics Tables",
                        "scope": "/subscriptions/one/workspaces/logs",
                        "error_code": "AuthorizationFailed",
                        "reason": "denied",
                    },
                ]
            }
        )
        advice = {
            event["source"]: event["least_privilege_read"]
            for event in events
        }
        self.assertIn(
            "Microsoft.Insights/metrics/read",
            advice["Log Analytics Data Export Metrics"],
        )
        self.assertIn(
            "workspaces/tables/read",
            advice["Log Analytics Tables"],
        )
        self.assertNotIn(
            "SecurityInsights",
            advice["Log Analytics Tables"],
        )

    def test_coverage_failures_are_classified_without_blanket_permission_advice(self):
        snapshot = {
            "coverage_gaps": [
                {
                    "component": "Graph sign-ins",
                    "scope": "/tenants/current",
                    "error_code": "GRAPH_SKIPPED",
                    "reason": "Skipped by operator",
                },
                {
                    "component": "Azure Policy Assignments",
                    "scope": f"/subscriptions/{SUBSCRIPTION_ID}",
                    "error_code": "Forbidden",
                    "http_status": 403,
                    "reason": "Forbidden",
                },
                {
                    "component": "Azure Activity Log",
                    "scope": f"/subscriptions/{SUBSCRIPTION_ID}",
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "reason": "page 2 failed after rows were retained",
                },
                {
                    "component": "Azure Resource Graph",
                    "scope": f"/subscriptions/{SUBSCRIPTION_ID}",
                    "error_code": "TooManyRequests",
                    "http_status": 429,
                    "reason": "Retry later",
                },
                {
                    "component": "API Management API Relationships",
                    "scope": (
                        f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/"
                        "rg-gateway/providers/Microsoft.ApiManagement/"
                        "service/unreadable"
                    ),
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "reason": "Sanitized relationship read failure",
                },
                {
                    "component": "API Management API Defaults",
                    "scope": (
                        f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/"
                        "rg-gateway/providers/Microsoft.ApiManagement/"
                        "service/rejected"
                    ),
                    "error_code": "ManagementApiRequestFailed",
                    "http_status": 422,
                    "reason": "Sanitized route metadata read failure",
                },
            ]
        }
        events = build_access_events(snapshot)
        by_code = {item["error_code"]: item for item in events}
        self.assertEqual("OUT_OF_SCOPE", by_code["GRAPH_SKIPPED"]["category"])
        self.assertIn("No permission change", by_code["GRAPH_SKIPPED"]["safe_next_step"])
        self.assertEqual("FORBIDDEN_AMBIGUOUS", by_code["Forbidden"]["category"])
        self.assertFalse(by_code["Forbidden"]["explicit_denial"])
        partial = next(
            item
            for item in events
            if item["source"] == "Azure Activity Log"
            and item["error_code"] == "AuthorizationFailed"
        )
        self.assertEqual("PARTIAL_READ", partial["category"])
        self.assertEqual("THROTTLED", by_code["TooManyRequests"]["category"])
        self.assertIn("Retry", by_code["TooManyRequests"]["safe_next_step"])
        apim = next(
            item
            for item in events
            if item["source"] == "API Management API Relationships"
        )
        self.assertIn(
            "Microsoft.ApiManagement/service/apis/read",
            apim["least_privilege_read"],
        )
        self.assertIn("API Management service > APIs", apim["portal_path"])
        self.assertIn(
            "exact component-specific APIM read",
            apim["safe_next_step"],
        )
        rejected = by_code["ManagementApiRequestFailed"]
        self.assertEqual(
            "PROVIDER_MANAGEMENT_ERROR",
            rejected["category"],
        )
        self.assertFalse(rejected["explicit_denial"])
        self.assertIn("does not prove a missing grant", rejected["safe_next_step"])
        self.assertNotIn("Grant", rejected["safe_next_step"])

    def test_only_structured_activity_denials_count(self):
        snapshot = {
            "monitor": {
                "activity_events": {
                    SUBSCRIPTION_ID: [
                        _activity("Failed"),
                        _activity("Failed", sub_status="Conflict"),
                        _activity("Failed", sub_status="Internal Server Error"),
                        _activity("Forbidden"),
                        _activity("Denied"),
                        _activity("Failed", sub_status="AuthorizationFailed"),
                        _activity("Failed", sub_status="RequestDisallowedByPolicy"),
                        _activity(
                            "Failed",
                            operation="Microsoft.Resources/checkPolicyCompliance/read",
                        ),
                        _activity("Succeeded"),
                    ]
                }
            }
        }
        events = build_access_events(snapshot)
        explicit = [item for item in events if item["explicit_denial"]]
        categories = [item["category"] for item in events]
        self.assertEqual(3, len(explicit))
        self.assertIn("OBSERVED_AUTHORIZATION_DENIAL", categories)
        self.assertIn("POLICY_DENIAL_OBSERVED", categories)
        self.assertIn("POLICY_EVALUATION_FAILURE", categories)
        self.assertIn("OPERATION_FAILURE_AMBIGUOUS", categories)
        self.assertIn("OPERATION_TRANSIENT", categories)
        self.assertIn("FORBIDDEN_AMBIGUOUS", categories)
        self.assertEqual(8, len(events))

    def test_request_provider_scope_and_graph_gaps_are_distinct(self):
        events = build_access_events(
            {
                "coverage_gaps": [
                    {
                        "component": "Azure Policy Exemptions",
                        "scope": (
                            "/providers/Microsoft.Management/"
                            "managementGroups/mg"
                        ),
                        "error_code": "FilterNotFound",
                        "http_status": 400,
                        "reason": "required filter missing",
                    },
                    {
                        "component": "API Management API Relationships",
                        "scope": "/subscriptions/one/apim",
                        "error_code": "ManagementApiRequestFailed",
                        "http_status": 422,
                        "reason": "provider wrapper failure",
                    },
                    {
                        "component": "Cross-subscription Log Analytics Route",
                        "scope": "/subscriptions/one/resource",
                        "error_code": "LINKED_DESTINATION_NOT_INCLUDED",
                        "reason": (
                            "operator intentionally excluded destination "
                            "from selected scope"
                        ),
                    },
                    {
                        "component": "Graph Conditional Access",
                        "scope": "/tenants/current",
                        "error_code": "Forbidden",
                        "http_status": 403,
                        "reason": "token scope unavailable",
                    },
                    {
                        "component": "Unknown Provider",
                        "scope": "/subscriptions/one",
                        "error_code": "BadRequest",
                        "http_status": 400,
                        "reason": "bad request",
                    },
                    {
                        "component": "Known Unsupported Provider",
                        "scope": "/subscriptions/one",
                        "error_code": "InvalidResourceType",
                        "http_status": 400,
                        "reason": "unsupported resource type",
                    },
                ]
            }
        )
        by_source = {item["source"]: item for item in events}
        self.assertEqual(
            "SCANNER_REQUEST_ERROR",
            by_source["Azure Policy Exemptions"]["category"],
        )
        self.assertEqual(
            "PROVIDER_MANAGEMENT_ERROR",
            by_source["API Management API Relationships"][
                "category"
            ],
        )
        self.assertEqual(
            "EXCLUDED_DESTINATION",
            by_source["Cross-subscription Log Analytics Route"][
                "category"
            ],
        )
        self.assertEqual(
            "GRAPH_PERMISSION_OR_SCOPE",
            by_source["Graph Conditional Access"]["category"],
        )
        self.assertEqual(
            "BAD_REQUEST_UNCLASSIFIED",
            by_source["Unknown Provider"]["category"],
        )
        self.assertEqual(
            "UNSUPPORTED_OR_MISSING",
            by_source["Known Unsupported Provider"][
                "category"
            ],
        )
        self.assertTrue(
            all(
                item["explicit_denial"] is False
                for item in events
            )
        )
        self.assertNotIn(
            "role assignment",
            by_source["Azure Policy Exemptions"][
                "safe_next_step"
            ].lower(),
        )

    def test_unexplained_linked_destination_is_not_called_excluded(
        self,
    ):
        event = build_access_events(
            {
                "coverage_gaps": [
                    {
                        "component": (
                            "Cross-subscription Log Analytics Route"
                        ),
                        "scope": "/subscriptions/one/resource",
                        "error_code": (
                            "LINKED_DESTINATION_NOT_INCLUDED"
                        ),
                        "reason": (
                            "The linked destination decision was unavailable."
                        ),
                    }
                ]
            }
        )[0]
        self.assertEqual(
            "LINKED_DESTINATION_UNVERIFIED",
            event["category"],
        )
        self.assertNotIn(
            "excluded",
            event["reason"].lower(),
        )

    def test_invariant_value_wins_over_localized_text(self):
        snapshot = {
            "monitor": {
                "activity_events": {
                    SUBSCRIPTION_ID: [
                        {
                            **_activity("Succeeded"),
                            "status": {
                                "value": "Succeeded",
                                "localizedValue": "Denied",
                            },
                        }
                    ]
                }
            }
        }
        self.assertEqual([], build_access_events(snapshot))

    def test_graph_forbidden_is_distinct_from_activity_forbidden(self):
        snapshot = {
            "coverage_gaps": [
                {
                    "component": "Graph Authentication Registration",
                    "scope": "/tenants/current",
                    "error_code": "Forbidden",
                    "http_status": 403,
                    "reason": "safe registration report failure",
                }
            ],
            "monitor": {
                "activity_events": {
                    SUBSCRIPTION_ID: [
                        _activity("Forbidden"),
                    ]
                }
            },
        }
        events = build_access_events(snapshot)
        self.assertEqual(
            {
                (
                    "SCANNER_COVERAGE_GAP",
                    "GRAPH_PERMISSION_OR_SCOPE",
                ),
                (
                    "HISTORICAL_ACTIVITY_LOG",
                    "FORBIDDEN_AMBIGUOUS",
                ),
            },
            {
                (item["origin"], item["category"])
                for item in events
            },
        )

    def test_conditional_access_requires_53003_and_enforced_failure(self):
        base = {
            "id": "sign-in-one",
            "createdDateTime": "2026-12-16T00:00:00Z",
            "userId": "user-one",
            "userPrincipalName": "user@example.invalid",
            "appDisplayName": "Synthetic app",
            "status": {"errorCode": 53003},
            "riskLevelDuringSignIn": "high",
            "riskState": "atRisk",
        }
        snapshot = {
            "graph": {
                "sign_ins": [
                    {**base, "id": "missing-status", "status": None},
                    {
                        **base,
                        "id": "malformed-code",
                        "status": {"errorCode": "not-a-number"},
                    },
                    {**base, "conditionalAccessStatus": "failure"},
                    {
                        **base,
                        "id": "report-only",
                        "conditionalAccessStatus": "reportOnlyFailure",
                    },
                    {
                        **base,
                        "id": "other-code",
                        "conditionalAccessStatus": "failure",
                        "status": {"errorCode": 50126},
                    },
                ]
            }
        }
        events = build_access_events(snapshot)
        self.assertEqual(1, len(events))
        self.assertEqual("CONDITIONAL_ACCESS_DENIED", events[0]["category"])
        self.assertIsNone(events[0]["correlation_id"])
        self.assertTrue(events[0]["explicit_denial"])
        self.assertFalse(events[0]["current_user_risk_verified"])
        self.assertEqual(
            "high",
            events[0]["risk_level_during_sign_in"],
        )
        self.assertIn(
            "not a current risky-user",
            events[0]["unassessed"],
        )

    def test_sign_in_scope_is_the_scanned_log_directory_unless_recorded(self):
        scanned = "aaaaaaaa-0000-4000-8000-000000000001"
        other = "bbbbbbbb-0000-4000-8000-000000000002"
        base = {
            "createdDateTime": "2026-12-16T00:00:00Z",
            "status": {"errorCode": 53003},
            "conditionalAccessStatus": "failure",
            "homeTenantId": other,
            "resourceTenantId": other,
        }
        snapshot = {
            "metadata": {"tenant_id": scanned.upper()},
            "graph": {"sign_ins": [{**base, "id": "implicit"}, {**base, "id": "explicit", "tenantId": other}]},
        }
        before = copy.deepcopy(snapshot)
        scopes = {e["event_id"]: e["scope"] for e in build_access_events(snapshot)}
        self.assertEqual(scopes, {"implicit": f"/tenants/{scanned}", "explicit": f"/tenants/{other}"})
        self.assertEqual(snapshot, before)
        for metadata in ({}, {"tenant_id": "not-a-directory"}):
            events = build_access_events({"metadata": metadata, "graph": {"sign_ins": [{**base, "id": "implicit"}]}})
            self.assertEqual(events[0]["scope"], "/tenants/current")


if __name__ == "__main__":
    unittest.main()
