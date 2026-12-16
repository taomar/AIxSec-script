import time
import unittest

from aixsec.reporting import render_html


def _large_payload(
    subscription_count: int = 40,
    resource_count: int = 400,
    principal_count: int = 500,
    finding_count: int = 2000,
):
    subscriptions = [
        {
            "subscriptionId": f"00000000-0000-0000-0000-{index:012d}",
            "displayName": f"Shared Name {index % 7}",
            "displayLabel": (
                f"Shared Name {index % 7} "
                f"(00000000-0000-0000-0000-{index:012d})"
            ),
            "state": "Enabled",
        }
        for index in range(subscription_count)
    ]
    inventory = [
        {
            "id": (
                f"/subscriptions/{subscriptions[index % subscription_count]['subscriptionId']}"
                f"/resourceGroups/rg-{index % 80}/providers/Microsoft.CognitiveServices/"
                f"accounts/account-{index}"
            ),
            "name": f"account-{index}",
            "type": "microsoft.cognitiveservices/accounts",
            "classification": "Azure AI service",
            "classification_claim": "OBSERVED",
            "subscription_id": subscriptions[index % subscription_count]["subscriptionId"],
            "subscription_name": subscriptions[index % subscription_count]["displayName"],
            "resource_group": (
                f"RG-{index % 80}"
                if (index // 80) % 2
                else f"rg-{index % 80}"
            ),
            "boundary": None,
        }
        for index in range(resource_count)
    ]
    access = [
        {
            "principal_id": f"principal-{index:04d}",
            "principal_name": None,
            "principal_type": "ServicePrincipal" if index % 4 else "User",
            "principal_category": "workload" if index % 4 else "human",
            "name_resolution": "unknown-or-unreadable",
            "status": "FAIL" if index % 5 == 0 else "REVIEW",
            "severity": "CRITICAL" if index % 11 == 0 else "HIGH",
            "subscription_ids": [
                subscriptions[index % subscription_count]["subscriptionId"]
            ],
            "assignments": [
                {
                    "assignment_id": f"assignment-{index}",
                    "role_name": "Owner" if index % 11 == 0 else "AI Data User",
                    "role_definition_id": f"role-{index % 12}",
                    "scope": (
                        f"/subscriptions/"
                        f"{subscriptions[index % subscription_count]['subscriptionId']}"
                    ),
                    "observed_at_scopes": [],
                    "pim_state": "standing-active",
                    "high_impact_permissions": ["Broad privileged management access"],
                    "inherited_scope_count": 0,
                }
            ],
        }
        for index in range(principal_count)
    ]
    findings = []
    for index in range(finding_count):
        subscription = subscriptions[index % subscription_count]
        resource = inventory[index % resource_count]
        findings.append(
            {
                "finding_id": f"finding-{index:05d}",
                "control": ["RBAC and PIM", "Security logging", "Cost Management"][
                    index % 3
                ],
                "title": f"Finding {index}",
                "status": ["FAIL", "REVIEW", "UNKNOWN", "PASS"][index % 4],
                "severity": ["CRITICAL", "HIGH", "MEDIUM", "INFO"][index % 4],
                "scope": resource["id"],
                "subscription_id": subscription["subscriptionId"],
                "subscription_name": subscription["displayName"],
                "resource_id": resource["id"],
                "recommendation": "Review the observed configuration.",
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": f"Observed synthetic evidence {index}",
                        "source": "Synthetic scale generator",
                        "collected_at": "2026-12-16T00:00:00Z",
                        "data": {},
                    }
                ],
                "tags": ["synthetic-scale"],
            }
        )
    status_counts = {
        status: sum(item["status"] == status for item in findings)
        for status in ("PASS", "FAIL", "REVIEW", "UNKNOWN", "NOT_APPLICABLE")
    }
    return {
        "schema_version": "2.0",
        "metadata": {
            "generated_at": "2026-12-16T00:00:00Z",
            "scan_state": "PARTIAL",
            "synthetic": True,
        },
        "subscriptions": subscriptions,
        "summary": {
            "finding_count": finding_count,
            "affected_asset_count": resource_count,
            "unique_principal_count": principal_count,
            "coverage_gap_count": 1,
            "decision_counts": {
                "confirmed_failures": status_counts["FAIL"],
                "needs_review": status_counts["REVIEW"],
                "unknown_due_to_coverage": status_counts["UNKNOWN"],
            },
        },
        "priorities": [],
        "subscription_summary": [],
        "control_summary": [],
        "inventory": inventory,
        "findings": findings,
        "budget_assessments": [],
        "access_reviews": access,
        "landing_zone_alignment": [],
        "coverage_matrix": [],
        "coverage_gaps": [
            {
                "component": "Synthetic incomplete scope",
                "status": "UNKNOWN",
                "scope": f"/subscriptions/{subscriptions[-1]['subscriptionId']}",
                "reason": "Synthetic page two denial",
                "least_privilege_read": "Synthetic read",
            }
        ],
        "sources": [],
        "references": [],
    }


class ScaleRendererTests(unittest.TestCase):
    def test_fleet_payload_renders_without_evidence_caps(self) -> None:
        payload = _large_payload()
        started = time.perf_counter()
        html = render_html(payload)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 10.0)
        self.assertIn("finding-01999", html)
        self.assertIn("principal-0499", html)
        self.assertIn("Select all matches", html)
        self.assertIn("function pageData", html)
        self.assertIn("data-scope-id", html)
        self.assertIn("data-page-jump", html)
        self.assertIn("findingSubscriptionIds", html)
        self.assertIn("normalizeArmId", html)
        self.assertIn("inventoryGroupLabel", html)
        self.assertIn("directResourceFindings.index", html)
        self.assertIn('"policy_decisions"', html)
        self.assertIn('"access_events"', html)
        self.assertNotIn("<script src=", html)


if __name__ == "__main__":
    unittest.main()
