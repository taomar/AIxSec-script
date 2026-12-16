import io
import json
import unittest
from pathlib import Path

from aixsec import __version__
from aixsec.collectors import LiveAzureCollector
from aixsec.progress import ProgressReporter
from aixsec.transport import AzureRequestError
from aixsec.collection.transport import PagedResult


class _NotFoundClient:
    def get_paginated(self, url, tenant_id):
        raise AzureRequestError("not found", status=404, code="NotFound")


class CollectorScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.collector = LiveAzureCollector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        self.collector.tenant_id = "tenant"

    def test_explicit_selection_keeps_accessible_and_reports_missing(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Prod",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Disabled",
                "state": "Disabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(
            candidates,
            ["11111111-1111-1111-1111-111111111111", "missing"],
        )
        self.assertEqual(1, len(selected))
        self.assertEqual("Prod", selected[0]["displayName"])
        self.assertEqual("missing", unresolved[0]["selector"])

    def test_duplicate_display_names_select_every_matching_subscription(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Shared",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Shared",
                "state": "Enabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(
            candidates,
            ["Shared"],
        )
        self.assertEqual(2, len(selected))
        self.assertEqual([], unresolved)
        self.assertNotEqual(selected[0]["displayLabel"], selected[1]["displayLabel"])

    def test_default_discovery_returns_all_enabled_only(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Enabled",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Disabled",
                "state": "Disabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(candidates, [])
        self.assertEqual(["Enabled"], [item["displayName"] for item in selected])
        self.assertEqual([], unresolved)

    def test_arm_subscription_resource_id_is_normalized_to_guid(self) -> None:
        normalized = self.collector._normalize_subscription(
            {
                "id": "/subscriptions/11111111-1111-1111-1111-111111111111",
                "displayName": "ARM Name",
                "state": "Enabled",
            }
        )
        self.assertEqual(
            "11111111-1111-1111-1111-111111111111",
            normalized["subscriptionId"],
        )
        self.assertEqual("ARM Name", normalized["displayName"])

    def test_live_snapshot_uses_package_version(self) -> None:
        snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        self.assertEqual(__version__, snapshot["metadata"]["scanner_version"])
        fixture = json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "samples"
                / "synthetic-input.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(__version__, fixture["metadata"]["scanner_version"])

    def test_partial_arm_subscription_list_preserves_same_tenant_cli_candidates(self) -> None:
        self.collector.explicit_subscription_scope = False
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        candidates = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "name": "ARM disabled",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "CLI later page",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "44444444-4444-4444-4444-444444444444",
                    "name": "CLI tenant conflict",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "55555555-5555-5555-5555-555555555555",
                    "name": "Foreign tenant",
                    "state": "Enabled",
                    "tenantId": "other-tenant",
                }
            ),
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._paged = lambda *args, **kwargs: PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                },
                {
                    "subscriptionId": "22222222-2222-2222-2222-222222222222",
                    "displayName": "ARM disabled",
                    "state": "Disabled",
                    "tenantId": "tenant",
                },
                {
                    "subscriptionId": "44444444-4444-4444-4444-444444444444",
                    "displayName": "ARM conflicting tenant",
                    "state": "Enabled",
                    "tenantId": "other-tenant",
                },
                {
                    "subscriptionId": "66666666-6666-6666-6666-666666666666",
                    "displayName": "ARM omitted tenant",
                    "state": "Enabled",
                },
            ],
            pages=1,
            complete=False,
            error="page 2 denied",
            error_code="AuthorizationFailed",
            error_status=403,
        )

        confirmed = self.collector._confirm_subscriptions(candidates)

        self.assertEqual(
            {
                "11111111-1111-1111-1111-111111111111",
                "33333333-3333-3333-3333-333333333333",
                "66666666-6666-6666-6666-666666666666",
            },
            {item["subscriptionId"] for item in confirmed},
        )
        retained = next(
            item
            for item in confirmed
            if item["subscriptionId"]
            == "33333333-3333-3333-3333-333333333333"
        )
        self.assertIn("partial", retained["visibilitySource"].lower())
        self.assertFalse(
            self.collector.snapshot["metadata"]["scope"][
                "arm_subscription_enumeration_complete"
            ]
        )
        self.assertEqual(
            "tenant",
            next(
                item
                for item in confirmed
                if item["subscriptionId"]
                == "66666666-6666-6666-6666-666666666666"
            )["tenantId"],
        )
        self.assertEqual(
            "SUBSCRIPTION_TENANT_MISMATCH",
            next(
                gap
                for gap in self.collector.snapshot["coverage_gaps"]
                if gap["component"] == "Subscription Tenant Boundary"
            )["error_code"],
        )
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "excluded_tenant_mismatch_subscription_count"
            ],
        )
        self.assertEqual(
            4,
            self.collector.snapshot["metadata"]["scope"][
                "arm_returned_subscription_count"
            ],
        )
        self.assertEqual(
            3,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_complete_arm_subscription_list_remains_authoritative(self) -> None:
        self.collector.explicit_subscription_scope = False
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        candidates = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "CLI only",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._paged = lambda *args, **kwargs: PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM retained",
                    "state": "Enabled",
                }
            ],
            pages=1,
            complete=True,
        )

        confirmed = self.collector._confirm_subscriptions(candidates)

        self.assertEqual(
            ["11111111-1111-1111-1111-111111111111"],
            [item["subscriptionId"] for item in confirmed],
        )
        self.assertEqual(
            "complete-arm-authoritative",
            self.collector.snapshot["metadata"]["scope"][
                "subscription_reconciliation"
            ],
        )

    def test_apim_relationships_retain_only_unique_sanitized_ai_matches(self) -> None:
        unique_ai_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-account"
        )
        shared_ai_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/"
            "accounts/shared-regional"
        )
        translator_ai_id = shared_ai_id.replace(
            "shared-regional",
            "translator-global",
        )
        project_id = f"{unique_ai_id}/projects/project-one"
        ml_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.MachineLearningServices/"
            "workspaces/ml-one"
        )
        direct_apim_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/direct-gateway"
        )
        shared_apim_id = direct_apim_id.replace(
            "direct-gateway",
            "shared-gateway",
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": unique_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://foundry-account.services.ai.azure.com/"
                    },
                },
                {
                    "id": shared_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://eastus.api.cognitive.microsoft.com/"
                    },
                },
                {
                    "id": translator_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": (
                            "https://api.cognitive.microsofttranslator.com/"
                        )
                    },
                },
                {
                    "id": project_id,
                    "type": "Microsoft.CognitiveServices/accounts/projects",
                    "properties": {
                        "endpoint": (
                            "https://foundry-account.services.ai.azure.com/"
                            "api/projects/project-one"
                        )
                    },
                },
                {
                    "id": ml_id,
                    "type": "Microsoft.MachineLearningServices/workspaces",
                    "properties": {
                        "discoveryUrl": "https://eastus.api.azureml.ms/discovery"
                    },
                },
                {
                    "id": direct_apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
                {
                    "id": shared_apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        calls = []

        def fake_paged(component, scope, url, **kwargs):
            calls.append((component, scope, url))
            service_url = (
                "https://foundry-account.services.ai.azure.com/openai"
                "?api-version=synthetic"
                if scope == direct_apim_id
                else "https://eastus.api.cognitive.microsoft.com/"
            )
            items = [
                {
                    "properties": {
                        "serviceUrl": service_url,
                        "displayName": "must-not-be-retained",
                    }
                }
            ]
            if scope == shared_apim_id:
                items.append(
                    {
                        "properties": {
                            "serviceUrl": (
                                "https://api.cognitive.microsofttranslator.com/"
                            )
                        }
                    }
                )
            return PagedResult(
                items=items,
                pages=1,
                complete=True,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged

        self.collector._collect_apim_relationships()

        relationships = self.collector.snapshot["apim"]["relationships"]
        direct = relationships[direct_apim_id.lower()]
        shared = relationships[shared_apim_id.lower()]
        self.assertEqual(
            "DIRECT_AI_BACKEND_OBSERVED",
            direct["relationship_state"],
        )
        self.assertEqual([unique_ai_id], direct["matched_resource_ids"])
        self.assertEqual("UNRESOLVED", shared["relationship_state"])
        serialized = json.dumps(relationships)
        self.assertNotIn("api-version=synthetic", serialized)
        self.assertNotIn("must-not-be-retained", serialized)
        self.assertNotIn(project_id, serialized)
        self.assertNotIn(ml_id, serialized)
        self.assertNotIn(translator_ai_id, serialized)
        self.assertTrue(all("/apis" in call[2] for call in calls))
        self.assertTrue(all("/backends" not in call[2] for call in calls))

    def test_apim_relationship_failures_discard_raw_provider_details(self) -> None:
        apim_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/unreadable-gateway"
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                }
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            self.collector.snapshot["sources"].append(
                {
                    "component": component,
                    "scope": scope,
                    "url": (
                        "https://management.azure.com/provider/path"
                        "?api-version=raw&secret=must-not-remain"
                    ),
                    "error": (
                        "Forbidden at https://provider.example/"
                        "?token=must-not-remain"
                    ),
                    "complete": False,
                    "item_count": 0,
                    "page_count": 1,
                }
            )
            self.collector.snapshot["coverage_gaps"].append(
                {
                    "component": component,
                    "scope": scope,
                    "reason": (
                        "Raw provider URL https://provider.example/"
                        "?token=must-not-remain"
                    ),
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                }
            )
            return None

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual("UNREADABLE", relationship["relationship_state"])
        serialized = json.dumps(
            {
                "sources": self.collector.snapshot["sources"],
                "gaps": self.collector.snapshot["coverage_gaps"],
                "relationship": relationship,
            }
        )
        self.assertNotIn("must-not-remain", serialized)
        self.assertNotIn("api-version=raw", serialized)
        self.assertEqual(
            "AuthorizationFailed",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )
        self.assertEqual(
            403,
            self.collector.snapshot["coverage_gaps"][0]["http_status"],
        )

    def test_explicit_arm_tenant_conflict_is_excluded_without_cli_fallback(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "CLI candidate",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions/111"
        self.collector._get = lambda *args, **kwargs: {
            "subscriptionId": "11111111-1111-1111-1111-111111111111",
            "displayName": "Conflicting ARM subscription",
            "state": "Enabled",
            "tenantId": "other-tenant",
        }

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual([], confirmed)
        self.assertEqual(
            "SUBSCRIPTION_TENANT_MISMATCH",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "excluded_tenant_mismatch_subscription_count"
            ],
        )
        self.assertEqual(
            0,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_explicit_arm_payload_without_tenant_is_retained(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "CLI candidate",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions/111"
        self.collector._get = lambda *args, **kwargs: {
            "subscriptionId": "11111111-1111-1111-1111-111111111111",
            "displayName": "ARM without tenant",
            "state": "Enabled",
        }

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual(1, len(confirmed))
        self.assertEqual("tenant", confirmed[0]["tenantId"])
        self.assertIn("tenantId omitted", confirmed[0]["visibilitySource"])
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_explicit_arm_count_excludes_unreadable_cli_fallback(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": subscription_id,
                    "name": name,
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
            for subscription_id, name in (
                ("11111111-1111-1111-1111-111111111111", "Confirmed"),
                ("22222222-2222-2222-2222-222222222222", "Fallback"),
            )
        ]
        responses = iter(
            [
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM without tenant",
                    "state": "Enabled",
                },
                None,
            ]
        )
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._get = lambda *args, **kwargs: next(responses)

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual(2, len(confirmed))
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )
        self.assertEqual(
            "Azure CLI (ARM confirmation unreadable)",
            confirmed[1]["visibilitySource"],
        )

    def test_explicit_scope_skips_management_group_enumeration(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.selected_subscription_ids = {
            "11111111-1111-1111-1111-111111111111"
        }
        self.collector.snapshot = {
            "management_groups": [],
            "sources": [],
            "coverage_gaps": [],
        }
        self.collector._collect_management_groups()
        self.assertEqual([], self.collector.snapshot["management_groups"])
        self.assertEqual(
            "SCOPE_RESTRICTED",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )

    def test_sentinel_not_found_can_mean_not_onboarded(self) -> None:
        self.collector.client = _NotFoundClient()
        self.collector.snapshot = {"sources": [], "coverage_gaps": []}
        result = self.collector._paged(
            "Microsoft Sentinel Onboarding",
            "/subscriptions/111/workspaces/ws",
            "https://management.azure.com/subscriptions/111/workspaces/ws",
            not_found_is_empty=True,
        )
        self.assertIsNotNone(result)
        self.assertEqual([], result.items)
        self.assertEqual([], self.collector.snapshot["coverage_gaps"])

    def test_explicit_scope_blocks_external_workspace_ids(self) -> None:
        self.collector.selected_subscription_ids = {
            "11111111-1111-1111-1111-111111111111"
        }
        self.assertTrue(
            self.collector._resource_id_is_selected(
                "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
            )
        )
        self.assertFalse(
            self.collector._resource_id_is_selected(
                "/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
            )
        )


if __name__ == "__main__":
    unittest.main()
