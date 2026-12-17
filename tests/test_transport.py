import io
import unittest
import urllib.error
from unittest.mock import patch

from aixsec.transport import AzCli, AzureHttpClient, AzureRequestError, CloudProfile


class _TokenProvider:
    def get_token(self, resource: str, tenant_id: str) -> str:
        return "synthetic-token"

    def clear(self, resource: str, tenant_id: str) -> None:
        return None


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self):
        return self.payload


class _SequenceClient(AzureHttpClient):
    def __init__(self, payloads):
        super().__init__(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
                log_analytics_endpoint="https://api.loganalytics.io",
                log_analytics_resource="https://api.loganalytics.io",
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
    def test_request_retry_honors_retry_after(self) -> None:
        calls = 0
        sleeps = []

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise urllib.error.HTTPError(
                    request.full_url,
                    429,
                    "Too Many Requests",
                    {"Retry-After": "3"},
                    io.BytesIO(
                        b'{"error":{"code":"TooManyRequests","message":"slow"}}'
                    ),
                )
            return _Response(b'{"value":[]}')

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            max_retries=1,
            sleep=sleeps.append,
            opener=opener,
        )
        result = client.request_json(
            "GET",
            "https://management.azure.com/subscriptions?api-version=1",
            "tenant",
        )
        self.assertEqual({"value": []}, result)
        self.assertEqual([3.0], sleeps)

    def test_log_query_preserves_rows_but_marks_http_200_partial_error(self) -> None:
        client = _SequenceClient(
            [
                {
                    "tables": [
                        {
                            "columns": [{"name": "Count", "type": "long"}],
                            "rows": [[3]],
                        }
                    ],
                    "error": {
                        "code": "PartialError",
                        "message": "One source shard was unavailable.",
                    },
                }
            ]
        )
        result = client.query_log_analytics(
            "workspace",
            "tenant",
            "AzureActivity | take 1",
        )
        self.assertTrue(result.partial)
        self.assertEqual([{"Count": 3}], result.rows)
        self.assertEqual("PartialError", result.error_code)

    def test_log_query_accepts_valid_empty_rows_with_schema(self) -> None:
        client = _SequenceClient(
            [
                {
                    "tables": [
                        {
                            "columns": [{"name": "Count", "type": "long"}],
                            "rows": [],
                        }
                    ]
                }
            ]
        )
        result = client.query_log_analytics(
            "workspace",
            "tenant",
            "AzureActivity | take 1",
        )
        self.assertEqual([], result.rows)
        self.assertFalse(result.partial)

    def test_log_query_rejects_malformed_schema_and_rows(self) -> None:
        malformed_payloads = [
            {},
            {"tables": []},
            {"tables": ["not-an-object"]},
            {"tables": [{"columns": [], "rows": []}]},
            {
                "tables": [
                    {
                        "columns": [{"name": "One"}, {"name": "Two"}],
                        "rows": [[1]],
                    }
                ]
            },
            {
                "tables": [
                    {
                        "columns": [{"name": "One"}],
                        "rows": "not-a-list",
                    }
                ]
            },
        ]
        for payload in malformed_payloads:
            with self.subTest(payload=payload):
                client = _SequenceClient([payload])
                with self.assertRaises(AzureRequestError) as raised:
                    client.query_log_analytics(
                        "workspace",
                        "tenant",
                        "AzureActivity | take 1",
                    )
                self.assertEqual(
                    "INVALID_RESPONSE_SHAPE",
                    raised.exception.code,
                )

    def test_log_query_rejects_non_partial_http_200_error_envelope(self) -> None:
        client = _SequenceClient(
            [
                {
                    "tables": [
                        {
                            "columns": [{"name": "Count"}],
                            "rows": [[3]],
                        }
                    ],
                    "error": {
                        "code": "BadArgumentError",
                        "message": "Synthetic query error",
                    },
                }
            ]
        )
        with self.assertRaises(AzureRequestError) as raised:
            client.query_log_analytics(
                "workspace",
                "tenant",
                "AzureActivity | take 1",
            )
        self.assertEqual("BadArgumentError", raised.exception.code)
        self.assertEqual(200, raised.exception.status)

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
