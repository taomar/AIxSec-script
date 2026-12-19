import http.client
import io
import unittest
import urllib.error
from unittest.mock import patch

from aixsec.transport import (
    AzCli,
    AzureCliError,
    AzureHttpClient,
    AzureRequestError,
    CloudProfile,
    TokenProvider,
)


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
        if isinstance(self.payload, BaseException):
            raise self.payload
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
        self.request_headers = []

    def request_json(
        self,
        method,
        url,
        tenant_id,
        *,
        body=None,
        headers=None,
    ):
        self.request_headers.append(dict(headers or {}))
        value = next(self.payloads)
        if isinstance(value, BaseException):
            raise value
        return value


class TransportTests(unittest.TestCase):
    def test_paginated_explicit_empty_collection_is_complete(self) -> None:
        client = _SequenceClient([{"value": []}])
        result = client.get_paginated(
            "https://management.azure.com/items?api-version=1",
            "tenant",
        )
        self.assertTrue(result.complete)
        self.assertEqual([], result.items)

    def test_paginated_missing_collection_key_is_invalid(self) -> None:
        client = _SequenceClient([{}])
        with self.assertRaises(AzureRequestError) as raised:
            client.get_paginated(
                "https://management.azure.com/items?api-version=1",
                "tenant",
            )
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            raised.exception.code,
        )

    def test_paginated_reapplies_custom_headers_to_every_page(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [{"id": "one"}],
                    "@odata.nextLink": (
                        "https://graph.microsoft.com/v1.0/next"
                    ),
                },
                {"value": [{"id": "two"}]},
            ]
        )
        result = client.get_paginated(
            "https://graph.microsoft.com/v1.0/groups/group/members",
            "tenant",
            headers={"ConsistencyLevel": "eventual"},
        )
        self.assertTrue(result.complete)
        self.assertEqual(
            [
                {"ConsistencyLevel": "eventual"},
                {"ConsistencyLevel": "eventual"},
            ],
            client.request_headers,
        )

    def test_paginated_mixed_items_preserve_valid_rows(self) -> None:
        client = _SequenceClient(
            [{"value": [{"id": "valid"}, "malformed"]}]
        )
        result = client.get_paginated(
            "https://management.azure.com/items?api-version=1",
            "tenant",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "valid"}], result.items)
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            result.error_code,
        )

    def test_request_retry_honors_retry_after(self) -> None:
        calls = 0
        sleeps = []
        activity = []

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
            activity=activity.append,
        )
        result = client.request_json(
            "GET",
            "https://management.azure.com/subscriptions?api-version=1",
            "tenant",
        )
        self.assertEqual({"value": []}, result)
        self.assertEqual([3.0], sleeps)
        self.assertEqual(
            ["HTTP 429 retry 2/2; waiting 3s"],
            activity,
        )

    def test_request_retry_recovers_from_response_read_reset(self) -> None:
        calls = 0
        sleeps = []
        activity = []

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _Response(
                    ConnectionResetError(
                        10054,
                        "synthetic response-read reset",
                    )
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
            activity=activity.append,
        )
        result = client.request_json(
            "GET",
            "https://management.azure.com/subscriptions?api-version=1",
            "tenant",
        )
        self.assertEqual({"value": []}, result)
        self.assertEqual(2, calls)
        self.assertEqual([1.0], sleeps)
        self.assertEqual(
            ["Network retry 2/2; waiting 1s"],
            activity,
        )

    def test_response_read_reset_exhaustion_is_safe_network_error(
        self,
    ) -> None:
        calls = 0
        activity = []

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            return _Response(
                OSError(
                    10054,
                    "synthetic private reset detail",
                )
            )

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            max_retries=1,
            sleep=lambda _: None,
            opener=opener,
            activity=activity.append,
        )
        with self.assertRaises(AzureRequestError) as raised:
            client.request_json(
                "GET",
                (
                    "https://management.azure.com/subscriptions"
                    "?api-version=1"
                ),
                "tenant",
            )
        self.assertEqual("NETWORK_ERROR", raised.exception.code)
        self.assertEqual(2, calls)
        self.assertEqual(
            ["Network retry 2/2; waiting 1s"],
            activity,
        )
        message = str(raised.exception)
        self.assertNotIn("10054", message)
        self.assertNotIn("synthetic", message)
        self.assertNotIn("remote", message.lower())

    def test_wrapped_reset_exhaustion_is_safe_network_error(
        self,
    ) -> None:
        def opener(request, timeout):
            raise urllib.error.URLError(
                ConnectionResetError(
                    10054,
                    "synthetic wrapped reset detail",
                )
            )

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            max_retries=0,
            sleep=lambda _: None,
            opener=opener,
        )
        with self.assertRaises(AzureRequestError) as raised:
            client.request_json(
                "GET",
                (
                    "https://management.azure.com/subscriptions"
                    "?api-version=1"
                ),
                "tenant",
            )
        self.assertEqual("NETWORK_ERROR", raised.exception.code)
        message = str(raised.exception)
        self.assertNotIn("10054", message)
        self.assertNotIn("synthetic", message)
        self.assertNotIn("remote", message.lower())

    def test_incomplete_response_read_uses_network_retry(self) -> None:
        calls = 0

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _Response(
                    http.client.IncompleteRead(
                        b'{"value":',
                        2,
                    )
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
            sleep=lambda _: None,
            opener=opener,
        )
        result = client.request_json(
            "GET",
            "https://management.azure.com/subscriptions?api-version=1",
            "tenant",
        )
        self.assertEqual({"value": []}, result)
        self.assertEqual(2, calls)

    def test_http_403_unreadable_body_preserves_status(
        self,
    ) -> None:
        calls = 0
        activity = []

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            raise urllib.error.HTTPError(
                request.full_url,
                403,
                "Forbidden",
                {"Retry-After": "9"},
                _Response(
                    ConnectionResetError(
                        10054,
                        "synthetic error-body reset",
                    )
                ),
            )

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            max_retries=1,
            sleep=lambda _: None,
            opener=opener,
            activity=activity.append,
        )
        with self.assertRaises(AzureRequestError) as raised:
            client.request_json(
                "GET",
                (
                    "https://management.azure.com/subscriptions"
                    "?api-version=1"
                ),
                "tenant",
            )
        self.assertEqual(1, calls)
        self.assertEqual([], activity)
        self.assertEqual(403, raised.exception.status)
        self.assertEqual(9.0, raised.exception.retry_after)
        self.assertIsNone(raised.exception.code)
        message = str(raised.exception)
        self.assertIn("HTTP 403", message)
        self.assertNotIn("10054", message)
        self.assertNotIn("synthetic", message)
        self.assertNotIn("remote", message.lower())

    def test_http_401_unreadable_body_refreshes_token(self) -> None:
        calls = 0
        clears = []
        activity = []

        class Tokens(_TokenProvider):
            def clear(self, resource, tenant_id):
                clears.append((resource, tenant_id))

        def opener(request, timeout):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise urllib.error.HTTPError(
                    request.full_url,
                    401,
                    "Unauthorized",
                    {},
                    _Response(
                        ConnectionResetError(
                            10054,
                            "synthetic error-body reset",
                        )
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
            Tokens(),
            max_retries=1,
            sleep=lambda _: None,
            opener=opener,
            activity=activity.append,
        )
        result = client.request_json(
            "GET",
            "https://management.azure.com/subscriptions?api-version=1",
            "tenant",
        )
        self.assertEqual({"value": []}, result)
        self.assertEqual(2, calls)
        self.assertEqual(1, len(clears))
        self.assertEqual(
            [
                (
                    "HTTP 401 cleared the cached token; "
                    "retrying request 2/2"
                )
            ],
            activity,
        )

    def test_retryable_http_unreadable_body_uses_status_policy(
        self,
    ) -> None:
        for status, retry_after, expected_delay in (
            (429, "3", 3.0),
            (503, None, 1.0),
        ):
            with self.subTest(status=status):
                calls = 0
                sleeps = []
                activity = []

                def opener(request, timeout):
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        headers = (
                            {"Retry-After": retry_after}
                            if retry_after is not None
                            else {}
                        )
                        raise urllib.error.HTTPError(
                            request.full_url,
                            status,
                            "Synthetic HTTP failure",
                            headers,
                            _Response(
                                ConnectionResetError(
                                    10054,
                                    "synthetic error-body reset",
                                )
                            ),
                        )
                    return _Response(b'{"value":[]}')

                client = AzureHttpClient(
                    CloudProfile(
                        name="AzureCloud",
                        resource_manager=(
                            "https://management.azure.com"
                        ),
                        graph_endpoint=(
                            "https://graph.microsoft.com"
                        ),
                        graph_resource=(
                            "https://graph.microsoft.com"
                        ),
                    ),
                    _TokenProvider(),
                    max_retries=1,
                    sleep=sleeps.append,
                    opener=opener,
                    activity=activity.append,
                )
                result = client.request_json(
                    "GET",
                    (
                        "https://management.azure.com/"
                        "subscriptions?api-version=1"
                    ),
                    "tenant",
                )
                self.assertEqual({"value": []}, result)
                self.assertEqual(2, calls)
                self.assertEqual(
                    [expected_delay],
                    sleeps,
                )
                self.assertEqual(
                    [
                        f"HTTP {status} retry 2/2; "
                        f"waiting {expected_delay:g}s"
                    ],
                    activity,
                )

    def test_http_retry_side_effect_failures_remain_fatal(
        self,
    ) -> None:
        def opener(request, timeout):
            raise urllib.error.HTTPError(
                request.full_url,
                503,
                "Service Unavailable",
                {},
                _Response(
                    ConnectionResetError(
                        10054,
                        "synthetic error-body reset",
                    )
                ),
            )

        def fail(*_):
            raise FileNotFoundError(
                2,
                "synthetic retry side-effect failure",
            )

        for failing_stage in ("activity", "sleep"):
            with self.subTest(failing_stage=failing_stage):
                client = AzureHttpClient(
                    CloudProfile(
                        name="AzureCloud",
                        resource_manager=(
                            "https://management.azure.com"
                        ),
                        graph_endpoint=(
                            "https://graph.microsoft.com"
                        ),
                        graph_resource=(
                            "https://graph.microsoft.com"
                        ),
                    ),
                    _TokenProvider(),
                    max_retries=1,
                    sleep=(
                        fail
                        if failing_stage == "sleep"
                        else lambda _: None
                    ),
                    opener=opener,
                    activity=(
                        fail
                        if failing_stage == "activity"
                        else None
                    ),
                )
                with self.assertRaises(FileNotFoundError):
                    client.request_json(
                        "GET",
                        (
                            "https://management.azure.com/"
                            "subscriptions?api-version=1"
                        ),
                        "tenant",
                    )

    def test_unrelated_response_read_os_error_remains_fatal(
        self,
    ) -> None:
        def opener(request, timeout):
            return _Response(
                FileNotFoundError(
                    2,
                    "synthetic local file failure",
                )
            )

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            _TokenProvider(),
            max_retries=1,
            sleep=lambda _: None,
            opener=opener,
        )
        with self.assertRaises(FileNotFoundError):
            client.request_json(
                "GET",
                (
                    "https://management.azure.com/subscriptions"
                    "?api-version=1"
                ),
                "tenant",
            )

    def test_first_401_with_zero_retries_returns_azure_error(self) -> None:
        clears = []

        class Tokens(_TokenProvider):
            def clear(self, resource, tenant_id):
                clears.append((resource, tenant_id))

        def opener(request, timeout):
            raise urllib.error.HTTPError(
                request.full_url,
                401,
                "Unauthorized",
                {},
                io.BytesIO(
                    b'{"error":{"code":"InvalidAuthenticationToken",'
                    b'"message":"expired"}}'
                ),
            )

        client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            Tokens(),
            max_retries=0,
            sleep=lambda _: None,
            opener=opener,
        )
        with self.assertRaises(AzureRequestError) as context:
            client.request_json(
                "GET",
                (
                    "https://management.azure.com/subscriptions"
                    "?api-version=1"
                ),
                "tenant",
            )
        self.assertEqual(401, context.exception.status)
        self.assertEqual(
            "InvalidAuthenticationToken",
            context.exception.code,
        )
        self.assertEqual(1, len(clears))

    def test_empty_cli_token_response_is_safe_azure_cli_error(self) -> None:
        class EmptyCli:
            def run_json(self, args):
                return None

        provider = TokenProvider(EmptyCli())
        with self.assertRaises(AzureCliError) as context:
            provider.get_token(
                "https://graph.microsoft.com",
                "tenant",
            )
        self.assertIn("usable access-token response", str(context.exception))

    def test_paginated_later_cli_token_error_preserves_first_page(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [{"id": "target-one"}],
                    "@odata.nextLink": (
                        "https://graph.microsoft.com/v1.0/next"
                    ),
                },
                AzureCliError("sensitive CLI detail"),
            ]
        )
        result = client.get_paginated(
            (
                "https://graph.microsoft.com/v1.0/reports/"
                "authenticationMethods/userRegistrationDetails"
            ),
            "tenant",
            item_filter=lambda item: item.get("id") == "target-one",
            require_item_key=True,
        )
        self.assertFalse(result.complete)
        self.assertEqual(
            "GRAPH_TOKEN_UNAVAILABLE",
            result.error_code,
        )
        self.assertEqual(["target-one"], [item["id"] for item in result.items])
        self.assertNotIn("sensitive CLI detail", result.error)

        arm_client = _SequenceClient(
            [
                {
                    "value": [{"id": "subscription-one"}],
                    "nextLink": (
                        "https://management.azure.com/subscriptions?page=2"
                    ),
                },
                AzureCliError("private ARM CLI detail"),
            ]
        )
        arm_result = arm_client.get_paginated(
            (
                "https://management.azure.com/subscriptions"
                "?api-version=1"
            ),
            "tenant",
            require_item_key=True,
        )
        self.assertEqual(
            "AZURE_CLI_TOKEN_UNAVAILABLE",
            arm_result.error_code,
        )
        self.assertNotIn("private ARM CLI detail", arm_result.error)

    def test_paginated_filter_retains_only_targets_across_pages(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [
                        {"id": "target-one", "value": 1},
                        {"id": "other-user", "value": 2},
                    ],
                    "@odata.nextLink": (
                        "https://graph.microsoft.com/v1.0/next"
                    ),
                },
                {
                    "value": [
                        {"id": "target-two", "value": 3},
                    ]
                },
            ]
        )
        result = client.get_paginated(
            (
                "https://graph.microsoft.com/v1.0/reports/"
                "authenticationMethods/userRegistrationDetails"
            ),
            "tenant",
            item_filter=lambda item: item.get("id")
            in {"target-one", "target-two"},
            require_item_key=True,
            strict_items=True,
            strict_next_link=True,
        )
        self.assertTrue(result.complete)
        self.assertEqual(2, result.pages)
        self.assertEqual(
            ["target-one", "target-two"],
            [item["id"] for item in result.items],
        )

    def test_paginated_filter_preserves_target_on_malformed_later_page(self) -> None:
        client = _SequenceClient(
            [
                {
                    "value": [{"id": "target-one"}],
                    "@odata.nextLink": (
                        "https://graph.microsoft.com/v1.0/next"
                    ),
                },
                {"value": {"id": "malformed"}},
            ]
        )
        result = client.get_paginated(
            (
                "https://graph.microsoft.com/v1.0/reports/"
                "authenticationMethods/userRegistrationDetails"
            ),
            "tenant",
            item_filter=lambda item: item.get("id") == "target-one",
            require_item_key=True,
            strict_items=True,
            strict_next_link=True,
        )
        self.assertFalse(result.complete)
        self.assertEqual("INVALID_RESPONSE_SHAPE", result.error_code)
        self.assertEqual(["target-one"], [item["id"] for item in result.items])

    def test_paginated_required_list_rejects_missing_first_page(self) -> None:
        client = _SequenceClient([{}])
        with self.assertRaises(AzureRequestError) as context:
            client.get_paginated(
                (
                    "https://graph.microsoft.com/v1.0/reports/"
                    "authenticationMethods/userRegistrationDetails"
                ),
                "tenant",
                require_item_key=True,
            )
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            context.exception.code,
        )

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

    def test_resource_graph_missing_data_key_is_invalid(self) -> None:
        client = _SequenceClient([{"resultTruncated": False}])
        with self.assertRaises(AzureRequestError) as raised:
            client.query_resource_graph(
                "tenant",
                ["subscription"],
                "Resources | order by id asc",
            )
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            raised.exception.code,
        )

    def test_resource_graph_malformed_later_page_preserves_rows(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "one"}],
                    "$skipToken": "token-1",
                    "resultTruncated": True,
                },
                {
                    "data": {"id": "malformed"},
                    "resultTruncated": False,
                },
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "one"}], result.items)
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            result.error_code,
        )

    def test_resource_graph_mixed_items_preserve_valid_rows(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "valid"}, "malformed"],
                    "resultTruncated": False,
                }
            ]
        )
        result = client.query_resource_graph(
            "tenant",
            ["subscription"],
            "Resources | order by id asc",
        )
        self.assertFalse(result.complete)
        self.assertEqual([{"id": "valid"}], result.items)
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            result.error_code,
        )

    def test_resource_graph_non_string_skip_token_is_partial(self) -> None:
        client = _SequenceClient(
            [
                {
                    "data": [{"id": "valid"}],
                    "$skipToken": {"not": "a string"},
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
        self.assertEqual([{"id": "valid"}], result.items)
        self.assertEqual(
            "INVALID_RESPONSE_SHAPE",
            result.error_code,
        )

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
