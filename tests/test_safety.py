import unittest

from aixsec.safety import AzCommandGuard, KqlGuard, SafetyViolation, UrlRequestGuard


class SafetyTests(unittest.TestCase):
    def test_read_only_az_commands_are_allowed(self) -> None:
        AzCommandGuard.validate(["account", "show"])
        AzCommandGuard.validate(
            ["account", "get-access-token", "--resource", "https://management.azure.com"]
        )

    def test_mutating_az_command_is_rejected(self) -> None:
        with self.assertRaises(SafetyViolation):
            AzCommandGuard.validate(["account", "set", "--subscription", "example"])

    def test_only_resource_graph_post_is_allowed(self) -> None:
        allowed = {"management.azure.com", "graph.microsoft.com"}
        UrlRequestGuard.validate(
            "POST",
            "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
            allowed,
        )
        with self.assertRaises(SafetyViolation):
            UrlRequestGuard.validate(
                "POST",
                "https://graph.microsoft.com/v1.0/users",
                allowed,
            )
        with self.assertRaises(SafetyViolation):
            UrlRequestGuard.validate(
                "PATCH",
                "https://management.azure.com/subscriptions/example",
                allowed,
            )

    def test_next_link_cannot_change_host(self) -> None:
        with self.assertRaises(SafetyViolation):
            UrlRequestGuard.validate_next_link(
                "https://attacker.example/next",
                "management.azure.com",
            )

    def test_log_query_post_and_aggregate_kql_are_allowlisted(self) -> None:
        UrlRequestGuard.validate(
            "POST",
            "https://api.loganalytics.azure.com/v1/workspaces/c0000000-0000-0000-0000-000000000001/query",
            {"api.loganalytics.azure.com"},
        )
        KqlGuard.validate(
            "AzureActivity | where TimeGenerated > ago(1d) | summarize count()"
        )
        with self.assertRaises(SafetyViolation):
            KqlGuard.validate(".set-or-append output <| print value=1")
        with self.assertRaises(SafetyViolation):
            KqlGuard.validate(
                'externaldata(value:string)["https://attacker.example/data"]'
            )


if __name__ == "__main__":
    unittest.main()
