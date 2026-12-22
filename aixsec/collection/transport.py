from __future__ import annotations

import errno
import http.client
import json
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import urlparse

from ..progress import ProgressReporter
from .safety import AzCommandGuard, KqlGuard, SafetyViolation, UrlRequestGuard


class AzureCliError(RuntimeError):
    pass


class AzureRequestError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.retry_after = retry_after


@dataclass(frozen=True)
class CloudProfile:
    name: str
    resource_manager: str
    graph_endpoint: str
    graph_resource: str
    log_analytics_endpoint: str | None = None
    log_analytics_resource: str | None = None

    @property
    def allowed_hosts(self) -> set[str]:
        hosts = {
            urlparse(self.resource_manager).hostname,
            urlparse(self.graph_endpoint).hostname,
            urlparse(self.log_analytics_endpoint).hostname
            if self.log_analytics_endpoint
            else None,
        }
        return {host.lower() for host in hosts if host}

    def audience_for_url(self, url: str) -> str:
        hostname = (urlparse(url).hostname or "").lower()
        if hostname == (urlparse(self.resource_manager).hostname or "").lower():
            return self.resource_manager
        if hostname == (urlparse(self.graph_endpoint).hostname or "").lower():
            return self.graph_resource
        if (
            self.log_analytics_endpoint
            and hostname
            == (urlparse(self.log_analytics_endpoint).hostname or "").lower()
            and self.log_analytics_resource
        ):
            return self.log_analytics_resource
        raise SafetyViolation(f"No token audience is defined for host {hostname!r}")


SUPPORTED_GRAPH_CLOUDS = {
    "AzureCloud": ("https://graph.microsoft.com", "https://graph.microsoft.com"),
    "AzureUSGovernment": (
        "https://graph.microsoft.us",
        "https://graph.microsoft.us",
    ),
    "AzureChinaCloud": (
        "https://microsoftgraph.chinacloudapi.cn",
        "https://microsoftgraph.chinacloudapi.cn",
    ),
}

SUPPORTED_LOG_ANALYTICS_CLOUDS = {
    "AzureCloud": (
        "https://api.loganalytics.azure.com",
        "https://api.loganalytics.io",
    ),
    "AzureUSGovernment": (
        "https://api.loganalytics.us",
        "https://api.loganalytics.us",
    ),
    "AzureChinaCloud": (
        "https://api.loganalytics.azure.cn",
        "https://api.loganalytics.azure.cn",
    ),
}

_CONNECTION_INTERRUPTION_ERROR_CODES = frozenset(
    code
    for code in (
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ENETRESET", None),
        getattr(errno, "EPIPE", None),
        10053,
        10054,
    )
    if code is not None
)
_CONNECTION_INTERRUPTION_MESSAGE = (
    "Network request did not complete because "
    "the connection was interrupted"
)


class AzCli:
    def __init__(
        self,
        executable: str = "az",
        *,
        default_timeout: int = 60,
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self.executable = (
            shutil.which(executable)
            or (shutil.which("az.cmd") if executable == "az" else None)
            or executable
        )
        self.default_timeout = default_timeout
        self._runner = runner

    def run_json(self, arguments: list[str], *, timeout: int | None = None) -> Any:
        AzCommandGuard.validate(arguments)
        command = [
            self.executable,
            *arguments,
            "--output",
            "json",
            "--only-show-errors",
        ]
        try:
            result = self._runner(
                command,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout or self.default_timeout,
            )
        except FileNotFoundError as exc:
            raise AzureCliError(
                "Azure CLI was not found. Azure Cloud Shell normally includes it. On Windows, "
                "run 'winget install --id Microsoft.AzureCLI --exact', reopen the terminal, "
                "verify 'az version', then use 'az login' and 'az account show' for a live scan."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise AzureCliError(
                f"Azure CLI command timed out after {timeout or self.default_timeout} seconds"
            ) from exc

        if result.returncode != 0:
            message = result.stderr.strip() or result.stdout.strip() or "Azure CLI failed"
            raise AzureCliError(message)
        if not result.stdout.strip():
            return None
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise AzureCliError("Azure CLI returned invalid JSON") from exc

    def active_cloud(self) -> CloudProfile:
        payload = self.run_json(["cloud", "show"])
        cloud_name = payload.get("name")
        if cloud_name not in SUPPORTED_GRAPH_CLOUDS:
            raise AzureCliError(
                f"Azure cloud {cloud_name!r} is not supported. "
                "Supported clouds: AzureCloud, AzureUSGovernment, AzureChinaCloud."
            )
        resource_manager = payload.get("endpoints", {}).get("resourceManager")
        if not resource_manager:
            raise AzureCliError("The active Azure cloud did not expose a Resource Manager endpoint")
        graph_endpoint, graph_resource = SUPPORTED_GRAPH_CLOUDS[cloud_name]
        log_endpoint, log_resource = SUPPORTED_LOG_ANALYTICS_CLOUDS[cloud_name]
        return CloudProfile(
            name=cloud_name,
            resource_manager=resource_manager.rstrip("/"),
            graph_endpoint=graph_endpoint.rstrip("/"),
            graph_resource=graph_resource.rstrip("/"),
            log_analytics_endpoint=log_endpoint.rstrip("/"),
            log_analytics_resource=log_resource.rstrip("/"),
        )


@dataclass
class _CachedToken:
    token: str
    expires_epoch: float


class TokenProvider:
    def __init__(self, cli: AzCli) -> None:
        self._cli = cli
        self._cache: dict[tuple[str, str], _CachedToken] = {}
        self._lock = threading.RLock()

    def clear(self, resource: str, tenant_id: str) -> None:
        with self._lock:
            self._cache.pop((resource, tenant_id), None)

    def get_token(self, resource: str, tenant_id: str) -> str:
        with self._lock:
            key = (resource, tenant_id)
            cached = self._cache.get(key)
            if cached and cached.expires_epoch - time.time() > 300:
                return cached.token

            payload = self._cli.run_json(
                [
                    "account",
                    "get-access-token",
                    "--resource",
                    resource,
                    "--tenant",
                    tenant_id,
                ]
            )
            if not isinstance(payload, dict):
                raise AzureCliError(
                    "Azure CLI did not return a usable access-token response"
                )
            token = payload.get("accessToken")
            if not token:
                raise AzureCliError("Azure CLI did not return an access token")
            expires_epoch = _parse_expiry(payload)
            self._cache[key] = _CachedToken(
                token=token,
                expires_epoch=expires_epoch,
            )
            return token


def _parse_expiry(payload: dict[str, Any]) -> float:
    epoch_value = payload.get("expires_on")
    if epoch_value is not None:
        try:
            return float(epoch_value)
        except (TypeError, ValueError):
            pass

    text_value = payload.get("expiresOn")
    if isinstance(text_value, str):
        for parser in (
            lambda value: datetime.fromisoformat(value.replace("Z", "+00:00")),
            parsedate_to_datetime,
        ):
            try:
                parsed = parser(text_value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.timestamp()
            except (TypeError, ValueError):
                continue
    return time.time() + 1800


@dataclass
class PagedResult:
    items: list[dict[str, Any]]
    pages: int
    complete: bool
    requests: list[str] = field(default_factory=list)
    error: str | None = None
    error_code: str | None = None
    error_status: int | None = None


@dataclass
class LogAnalyticsQueryResult:
    rows: list[dict[str, Any]]
    partial: bool = False
    error_code: str | None = None
    error_message: str | None = None


class AzureHttpClient:
    def __init__(
        self,
        profile: CloudProfile,
        token_provider: TokenProvider,
        *,
        request_timeout: int = 45,
        max_retries: int = 5,
        sleep: Callable[[float], None] = time.sleep,
        opener: Callable[..., Any] = urllib.request.urlopen,
        activity: Callable[[str], None] | None = None,
        progress: ProgressReporter | None = None,
    ) -> None:
        if request_timeout <= 0:
            raise ValueError("request_timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries cannot be negative")
        self.profile = profile
        self.token_provider = token_provider
        self.request_timeout = request_timeout
        self.max_retries = max_retries
        self._sleep = sleep
        self._opener = opener
        self._progress = progress
        self._activity = activity or (progress.activity if progress else None)

    def request_json(
        self,
        method: str,
        url: str,
        tenant_id: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        UrlRequestGuard.validate(method, url, self.profile.allowed_hosts)
        audience = self.profile.audience_for_url(url)
        encoded_body = (
            json.dumps(body, separators=(",", ":")).encode("utf-8")
            if body is not None
            else None
        )

        for attempt in range(self.max_retries + 1):
            number = f"{attempt + 1}/{self.max_retries + 1}"
            if self._progress:
                self._progress.read_state(f"preparing request {number}")
            token = self.token_provider.get_token(audience, tenant_id)
            request_headers = {
                "Accept": "application/json",
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "AIxSec/0.2 read-only-security-assessment",
            }
            for name, value in (headers or {}).items():
                if name.lower() == "authorization":
                    continue
                request_headers[str(name)] = str(value)
            request = urllib.request.Request(
                url,
                data=encoded_body,
                method=method.upper(),
                headers=request_headers,
            )
            http_retry_activity: str | None = None
            http_retry_delay: float | None = None
            if self._progress:
                self._progress.read_state(f"request open (attempt {number})")
            try:
                try:
                    with self._opener(
                        request,
                        timeout=self.request_timeout,
                    ) as response:
                        payload = response.read()
                        if not payload:
                            return {}
                        return json.loads(payload.decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    code, message = _http_error_details(exc)
                    retry_after = _retry_after_seconds(
                        (
                            exc.headers.get("Retry-After")
                            if exc.headers is not None
                            else None
                        )
                    )
                    if exc.code == 401 and attempt == 0:
                        self.token_provider.clear(
                            audience,
                            tenant_id,
                        )
                        if attempt < self.max_retries:
                            http_retry_activity = (
                                "HTTP 401 cleared the cached token; "
                                f"retrying request {attempt + 2}/"
                                f"{self.max_retries + 1}"
                            )
                        else:
                            raise AzureRequestError(
                                message,
                                status=exc.code,
                                code=code,
                                retry_after=retry_after,
                            ) from exc
                    elif (
                        exc.code == 429
                        or 500 <= exc.code <= 599
                    ):
                        if attempt < self.max_retries:
                            http_retry_delay = (
                                retry_after
                                if retry_after is not None
                                else float(2**attempt)
                            )
                            http_retry_activity = (
                                f"HTTP {exc.code} retry "
                                f"{attempt + 2}/"
                                f"{self.max_retries + 1}; "
                                f"waiting {http_retry_delay:g}s"
                            )
                        else:
                            raise AzureRequestError(
                                message,
                                status=exc.code,
                                code=code,
                                retry_after=retry_after,
                            ) from exc
                    else:
                        raise AzureRequestError(
                            message,
                            status=exc.code,
                            code=code,
                            retry_after=retry_after,
                        ) from exc
            except urllib.error.URLError as exc:
                message = (
                    _CONNECTION_INTERRUPTION_MESSAGE
                    if _is_connection_interruption(exc.reason)
                    else f"Network request failed: {exc.reason}"
                )
                self._retry_or_raise_transport(
                    attempt,
                    label="Network",
                    message=message,
                    code="NETWORK_ERROR",
                    error=exc,
                )
                continue
            except TimeoutError as exc:
                self._retry_or_raise_transport(
                    attempt,
                    label="Timeout",
                    message=(
                        "Request timed out after "
                        f"{self.request_timeout} seconds"
                    ),
                    code="TIMEOUT",
                    error=exc,
                )
                continue
            except (http.client.IncompleteRead, OSError) as exc:
                if not _is_connection_interruption(exc):
                    raise
                self._retry_or_raise_transport(
                    attempt,
                    label="Network",
                    message=_CONNECTION_INTERRUPTION_MESSAGE,
                    code="NETWORK_ERROR",
                    error=exc,
                )
                continue
            except json.JSONDecodeError as exc:
                raise AzureRequestError(
                    "Azure endpoint returned invalid JSON",
                    code="INVALID_JSON",
                ) from exc
            if http_retry_activity is None:
                raise AssertionError(
                    "HTTP retry state was not selected"
                )
            self._retry_wait(http_retry_activity, http_retry_delay)
            continue

        raise AssertionError("retry loop exited unexpectedly")

    def _retry_or_raise_transport(
        self,
        attempt: int,
        *,
        label: str,
        message: str,
        code: str,
        error: BaseException,
    ) -> None:
        if attempt < self.max_retries:
            delay = float(2**attempt)
            self._retry_wait(
                f"{label} retry "
                f"{attempt + 2}/{self.max_retries + 1}; "
                f"waiting {delay:g}s",
                delay,
            )
            return
        raise AzureRequestError(
            message,
            code=code,
        ) from error

    def _retry_wait(self, message: str, delay: float | None) -> None:
        if self._progress:
            self._progress.read_state(message)
        if self._activity is not None:
            self._activity(message)
        if delay is not None:
            self._sleep(delay)

    def get_paginated(
        self,
        url: str,
        tenant_id: str,
        *,
        item_key: str = "value",
        item_filter: Callable[[dict[str, Any]], bool] | None = None,
        require_item_key: bool = True,
        strict_items: bool = True,
        strict_next_link: bool = True,
        headers: dict[str, str] | None = None,
    ) -> PagedResult:
        initial_host = urlparse(url).hostname
        if initial_host is None:
            raise SafetyViolation("Pagination URL has no host")
        current_url: str | None = url
        items: list[dict[str, Any]] = []
        requests: list[str] = []
        seen_links: set[str] = set()
        pages = 0

        while current_url:
            if current_url in seen_links:
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error="Pagination nextLink repeated; collection stopped to prevent a loop",
                )
            seen_links.add(current_url)
            if pages:
                try:
                    UrlRequestGuard.validate_next_link(current_url, initial_host)
                except SafetyViolation as exc:
                    return PagedResult(
                        items=items,
                        pages=pages,
                        complete=False,
                        requests=requests,
                        error=str(exc),
                        error_code="UNSAFE_NEXT_LINK",
                    )
            try:
                payload = self.request_json(
                    "GET",
                    current_url,
                    tenant_id,
                    headers=headers,
                )
            except AzureRequestError as exc:
                if pages == 0:
                    raise
                requests.append(current_url)
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=f"Page {pages + 1} failed after preserving {len(items)} earlier item(s): {exc}",
                    error_code=exc.code or "PAGINATION_REQUEST_FAILED",
                    error_status=exc.status,
                )
            except AzureCliError:
                if pages == 0:
                    raise
                requests.append(current_url)
                graph_host = urlparse(
                    self.profile.graph_endpoint
                ).hostname
                current_host = urlparse(current_url).hostname
                graph_token = bool(
                    graph_host
                    and current_host
                    and graph_host.lower() == current_host.lower()
                )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        f"Page {pages + 1} token acquisition failed after "
                        f"preserving {len(items)} earlier item(s)"
                    ),
                    error_code=(
                        "GRAPH_TOKEN_UNAVAILABLE"
                        if graph_token
                        else "AZURE_CLI_TOKEN_UNAVAILABLE"
                    ),
                    error_status=None,
                )
            requests.append(current_url)
            pages += 1
            if not isinstance(payload, dict):
                error = "Paginated Azure response was not a JSON object"
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            if require_item_key and item_key not in payload:
                error = (
                    f"Paginated Azure response omitted required field "
                    f"{item_key!r}"
                )
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            page_items = payload.get(item_key, [])
            if not isinstance(page_items, list):
                error = (
                    f"Paginated Azure response field {item_key!r} was not a list"
                )
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            valid_page_items = [
                item
                for item in page_items
                if isinstance(item, dict)
            ]
            if self._progress:
                self._progress.page_received(len(valid_page_items))
            for item in valid_page_items:
                if item_filter is None or item_filter(item):
                    items.append(item)
            invalid_item_count = (
                len(page_items) - len(valid_page_items)
            )
            if strict_items and invalid_item_count:
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        f"Paginated Azure response field {item_key!r} "
                        f"contained {invalid_item_count} non-object item(s); "
                        f"preserved {len(valid_page_items)} valid row(s) "
                        "from the page"
                    ),
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            raw_next_link = (
                payload.get("nextLink")
                if "nextLink" in payload
                else payload.get("@odata.nextLink")
            )
            if (
                strict_next_link
                and raw_next_link is not None
                and not isinstance(raw_next_link, str)
            ):
                error = "Pagination nextLink was not a string"
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            next_link = raw_next_link
            current_url = next_link if isinstance(next_link, str) and next_link else None

        return PagedResult(
            items=items,
            pages=pages,
            complete=True,
            requests=requests,
        )

    def query_resource_graph(
        self,
        tenant_id: str,
        subscriptions: list[str],
        query: str,
    ) -> PagedResult:
        url = (
            f"{self.profile.resource_manager}/providers/Microsoft.ResourceGraph/resources"
            "?api-version=2022-10-01"
        )
        items: list[dict[str, Any]] = []
        requests: list[str] = []
        pages = 0
        skip_token: str | None = None
        seen_tokens: set[str] = set()

        while True:
            options: dict[str, Any] = {
                "$top": 1000,
                "resultFormat": "objectArray",
            }
            if skip_token:
                if skip_token in seen_tokens:
                    return PagedResult(
                        items=items,
                        pages=pages,
                        complete=False,
                        requests=requests,
                        error="Resource Graph repeated a skip token",
                    )
                seen_tokens.add(skip_token)
                options["$skipToken"] = skip_token
            try:
                payload = self.request_json(
                    "POST",
                    url,
                    tenant_id,
                    body={
                        "subscriptions": subscriptions,
                        "query": query,
                        "options": options,
                    },
                )
            except AzureRequestError as exc:
                if pages == 0:
                    raise
                requests.append(url)
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        f"Resource Graph page {pages + 1} failed after preserving "
                        f"{len(items)} earlier item(s): {exc}"
                    ),
                    error_code=exc.code or "RESOURCE_GRAPH_PAGE_FAILED",
                    error_status=exc.status,
                )
            requests.append(url)
            pages += 1
            if not isinstance(payload, dict):
                error = "Resource Graph response was not a JSON object"
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            if "data" not in payload:
                error = "Resource Graph response omitted required field 'data'"
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            data = payload["data"]
            if not isinstance(data, list):
                error = "Resource Graph response data was not a list"
                if pages == 1:
                    raise AzureRequestError(
                        error,
                        code="INVALID_RESPONSE_SHAPE",
                    )
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=error,
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            valid_data = [
                item for item in data if isinstance(item, dict)
            ]
            if self._progress:
                self._progress.page_received(len(valid_data))
            items.extend(valid_data)
            invalid_item_count = len(data) - len(valid_data)
            if invalid_item_count:
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        "Resource Graph response data contained "
                        f"{invalid_item_count} non-object item(s); "
                        f"preserved {len(valid_data)} valid row(s) "
                        "from the page"
                    ),
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            raw_skip_token = payload.get("$skipToken")
            if (
                raw_skip_token is not None
                and not isinstance(raw_skip_token, str)
            ):
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        "Resource Graph response $skipToken was not a string"
                    ),
                    error_code="INVALID_RESPONSE_SHAPE",
                )
            skip_token = (
                raw_skip_token
                if isinstance(raw_skip_token, str)
                and raw_skip_token
                else None
            )
            truncated = _as_bool(payload.get("resultTruncated"))
            if skip_token:
                continue
            if truncated:
                return PagedResult(
                    items=items,
                    pages=pages,
                    complete=False,
                    requests=requests,
                    error=(
                        "Resource Graph reported truncated results without a skip token; "
                        "the scan is partial"
                    ),
                )
            return PagedResult(
                items=items,
                pages=pages,
                complete=True,
                requests=requests,
            )

    def query_log_analytics(
        self,
        workspace_customer_id: str,
        tenant_id: str,
        query: str,
    ) -> LogAnalyticsQueryResult:
        if not self.profile.log_analytics_endpoint:
            raise AzureRequestError(
                f"Log Analytics endpoint is unavailable for cloud {self.profile.name}",
                code="UNSUPPORTED_LOG_ANALYTICS_CLOUD",
            )
        KqlGuard.validate(query)
        url = (
            f"{self.profile.log_analytics_endpoint}/v1/workspaces/"
            f"{workspace_customer_id}/query"
        )
        payload = self.request_json(
            "POST",
            url,
            tenant_id,
            body={"query": query},
        )
        if not isinstance(payload, dict):
            raise AzureRequestError(
                "Log Analytics response was not a JSON object",
                code="INVALID_RESPONSE_SHAPE",
            )
        error = payload.get("error", {}) or {}
        if error and not isinstance(error, dict):
            raise AzureRequestError(
                "Log Analytics error envelope was not a JSON object",
                status=200,
                code="INVALID_RESPONSE_SHAPE",
            )
        error_code = str(error.get("code") or "") if error else ""
        error_message = str(error.get("message") or "") if error else ""
        partial = error_code.lower() == "partialerror"
        if error and not partial:
            raise AzureRequestError(
                error_message or "Log Analytics returned an error envelope",
                status=200,
                code=error_code or "LOG_ANALYTICS_ERROR_ENVELOPE",
            )

        tables = payload.get("tables")
        if not isinstance(tables, list) or not tables:
            raise AzureRequestError(
                "Log Analytics response did not contain a result table",
                code="INVALID_RESPONSE_SHAPE",
            )
        table = tables[0]
        if not isinstance(table, dict):
            raise AzureRequestError(
                "Log Analytics result table was not a JSON object",
                code="INVALID_RESPONSE_SHAPE",
            )
        raw_columns = table.get("columns")
        if not isinstance(raw_columns, list) or not raw_columns:
            raise AzureRequestError(
                "Log Analytics result table did not contain a valid column schema",
                code="INVALID_RESPONSE_SHAPE",
            )
        columns: list[str] = []
        for item in raw_columns:
            if not isinstance(item, dict) or not item.get("name"):
                raise AzureRequestError(
                    "Log Analytics column metadata was malformed",
                    code="INVALID_RESPONSE_SHAPE",
                )
            columns.append(str(item["name"]))
        if len(set(columns)) != len(columns):
            raise AzureRequestError(
                "Log Analytics result contained duplicate column names",
                code="INVALID_RESPONSE_SHAPE",
            )
        raw_rows = table.get("rows")
        if not isinstance(raw_rows, list):
            raise AzureRequestError(
                "Log Analytics response rows were not a list",
                code="INVALID_RESPONSE_SHAPE",
            )
        rows: list[dict[str, Any]] = []
        for row in raw_rows:
            if not isinstance(row, list) or len(row) != len(columns):
                raise AzureRequestError(
                    "Log Analytics row length did not match the column schema",
                    code="INVALID_RESPONSE_SHAPE",
                )
            rows.append({name: value for name, value in zip(columns, row)})
        return LogAnalyticsQueryResult(
            rows=rows,
            partial=partial,
            error_code=error_code or None,
            error_message=error_message or None,
        )


def _is_connection_interruption(
    exc: object,
) -> bool:
    if isinstance(
        exc,
        (
            ConnectionError,
            http.client.IncompleteRead,
        ),
    ):
        return True
    if not isinstance(exc, OSError):
        return False
    error_codes = {
        getattr(exc, "errno", None),
        getattr(exc, "winerror", None),
    }
    return bool(
        error_codes.intersection(
            _CONNECTION_INTERRUPTION_ERROR_CODES
        )
    )


def _http_error_details(
    exc: urllib.error.HTTPError,
) -> tuple[str | None, str]:
    try:
        payload = exc.read()
    except urllib.error.URLError:
        return None, (
            f"Azure endpoint returned HTTP {exc.code}, but its "
            "error body could not be read because the response "
            "stream was interrupted"
        )
    except TimeoutError:
        return None, (
            f"Azure endpoint returned HTTP {exc.code}, but its "
            "error body could not be read before the response "
            "stream timed out"
        )
    except (http.client.IncompleteRead, OSError) as read_error:
        if not _is_connection_interruption(read_error):
            raise
        return None, (
            f"Azure endpoint returned HTTP {exc.code}, but its "
            "error body could not be read because the response "
            "stream was interrupted"
        )
    return _extract_error(
        payload.decode("utf-8", errors="replace"),
        exc.reason,
    )


def _extract_error(payload: str, fallback: object) -> tuple[str | None, str]:
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return None, payload.strip() or str(fallback)
    error = parsed.get("error", parsed) if isinstance(parsed, dict) else {}
    if isinstance(error, dict):
        code = error.get("code")
        message = error.get("message") or str(fallback)
        return str(code) if code is not None else None, str(message)
    return None, str(fallback)


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            target = parsedate_to_datetime(value)
            if target.tzinfo is None:
                target = target.replace(tzinfo=timezone.utc)
            return max(0.0, target.timestamp() - time.time())
        except (TypeError, ValueError):
            return None


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)
