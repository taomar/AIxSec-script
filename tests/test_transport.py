import unittest
from unittest.mock import patch

from aixsec.transport import AzCli, AzureHttpClient, AzureRequestError, CloudProfile


class _TokenProvider:
    def get_token(self, resource: str, tenant_id: str) -> str:
        return "synthetic-token"

    def clear(self, resource: str, tenant_id: str) -> None:
        return None


class _SequenceClient(AzureHttpClient):
    def __init__(self, payloads):
        super().__init__(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            sleep=lambda _: None,
        )
        self.payloads = iter(payloads)

    def request_json(self, method, url, tenant_id, *, body=None):
        value = next(self.payloads)
        if isinstance(value, BaseException):
            raise value
        return value


class TransportTests(unittest.TestCase):
    def test_resource_graph_uses_every_skip_token(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "one"}],
                    "$skipToken": "token-1",
                    "resultTruncated": True,
                },
                {
                    "data": [{"id": "two"}],
                    "resultTruncated": False,
                },
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertTrue(result.complete)
        self.assertEqual(["one", "two"], [item["id"] for item in result.items])
        self.assertEqual(2, result.pages)

    def test_truncated_resource_graph_without_token_is_partial(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "one"}],
                    "resultTruncated": True,
                }
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertFalse(result.complete)
        self.assertIn("without a skip token", result.error)

    def test_string_false_truncation_flag_is_not_partial(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "one"}],
                    "resultTruncated": "false",
                }
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertTrue(result.complete)

    def test_windows_az_cmd_is_resolved_when_az_is_not_directly_executable(self) -> None:
        with patch(
            "aixsec.transport.shutil.which",
            side_effect=[None, r"C:\AzureCLI\az.cmd"],
        ):
            cli = AzCli()
        self.assertEqual(r"C:\AzureCLI\az.cmd", cli.executable)

    def test_repeated_next_link_is_partial_not_success(self) -> None:
        url = "https://management.azure.com/items?api-version=1"
        client = _SequenceClient(
            [
                {"value": [{"id": "one"}], "nextLink": url},
            ]
        )
        result = client.get_paginated(url, "tenant")
        self.assertFalse(result.complete)
        self.assertEqual(1, len(result.items))
        self.assertIn("repeated", result.error)

    def test_later_get_page_error_preserves_earlier_rows(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [{"id": "one"}],
                    "nextLink": "https://management.azure.com/items?page=2",
                },
                AzureRequestError(
                    "denied",
                    status=403,
                    code="AuthorizationFailed",
                ),
            ]
        )
        result = client.get_paginated(
            "https://management.azure.com/items?page=1",
            "tenant",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "one"}], result.items)
        self.assertEqual("AuthorizationFailed", result.error_code)
        self.assertIn("preserving 1 earlier item", result.error)

    def test_first_get_page_error_remains_an_error(self) -> None:
        client = _SequenceClient(
            [
                AzureRequestError(
                    "denied",
                    status=403,
                    code="AuthorizationFailed",
                )
            ]
        )
        with self.assertRaises(AzureRequestError):
            client.get_paginated(
                "https://management.azure.com/items?page=1",
                "tenant",
            )

    def test_unsafe_later_next_link_preserves_rows_and_blocks_host(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [{"id": "one"}],
                    "nextLink": "https://attacker.example/items?page=2",
                }
            ]
        )
        result = client.get_paginated(
            "https://management.azure.com/items?page=1",
            "tenant",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "one"}], result.items)
        self.assertEqual("UNSAFE_NEXT_LINK", result.error_code)

    def test_later_resource_graph_error_preserves_earlier_rows(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "one"}],
                    "$skipToken": "token-1",
                    "resultTruncated": True,
                },
                AzureRequestError(
                    "throttled",
                    status=429,
                    code="TooManyRequests",
                ),
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "one"}], result.items)
        self.assertEqual("TooManyRequests", result.error_code)


if __name__ == "__main__":
    unittest.main()
