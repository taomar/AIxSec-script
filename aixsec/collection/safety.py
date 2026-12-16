from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


class SafetyViolation(ValueError):
    pass


class AzCommandGuard:
    _ALLOWED_PREFIXES = (
        ("account", "show"),
        ("account", "list"),
        ("account", "get-access-token"),
        ("cloud", "show"),
        ("version",),
    )

    @classmethod
    def validate(cls, arguments: list[str]) -> None:
        normalized = tuple(part.lower() for part in arguments if not part.startswith("-"))
        if not any(normalized[: len(prefix)] == prefix for prefix in cls._ALLOWED_PREFIXES):
            raise SafetyViolation(
                "AIxSec only permits read-only Azure CLI account, cloud, token, and version commands"
            )


class UrlRequestGuard:
    _READ_ONLY_POST_PATHS = {
        "/providers/microsoft.resourcegraph/resources",
    }

    @classmethod
    def validate(
        cls,
        method: str,
        url: str,
        allowed_hosts: set[str],
    ) -> None:
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            raise SafetyViolation("AIxSec only sends HTTPS requests")
        if not parsed.hostname or parsed.hostname.lower() not in allowed_hosts:
            raise SafetyViolation(f"Request host is not trusted: {parsed.hostname!r}")

        normalized_method = method.upper()
        if normalized_method in {"GET", "HEAD"}:
            return
        if (
            normalized_method == "POST"
            and (
                parsed.path.rstrip("/").lower() in cls._READ_ONLY_POST_PATHS
                or re.fullmatch(
                    r"/v1/workspaces/[0-9a-f-]+/query",
                    parsed.path.rstrip("/").lower(),
                )
                is not None
            )
        ):
            return
        raise SafetyViolation(
            f"HTTP method/path is not on the read-only allowlist: "
            f"{normalized_method} {parsed.path}"
        )

    @staticmethod
    def validate_next_link(next_link: str, expected_host: str) -> None:
        parsed = urlparse(next_link)
        if parsed.scheme.lower() != "https" or parsed.hostname is None:
            raise SafetyViolation("Pagination nextLink must be an absolute HTTPS URL")
        if parsed.hostname.lower() != expected_host.lower():
            raise SafetyViolation(
                f"Pagination nextLink changed host from {expected_host!r} "
                f"to {parsed.hostname!r}"
            )


class KqlGuard:
    @staticmethod
    def validate(query: str) -> None:
        normalized = query.strip().lower()
        if not normalized:
            raise SafetyViolation("Log Analytics query cannot be empty")
        if normalized.startswith("."):
            raise SafetyViolation("Kusto control commands are not allowed")
        forbidden = (
            "externaldata(",
            "external_table(",
            "http_request",
            "evaluate python",
            "evaluate r",
        )
        if any(token in normalized for token in forbidden):
            raise SafetyViolation(
                "AIxSec Log Analytics queries cannot access external data or execute plugins"
            )


def redact_url(url: str) -> str:
    parsed = urlparse(url)
    redacted_query = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() in {"$skiptoken", "skiptoken", "continuationtoken"}:
            value = "<redacted-continuation-token>"
        redacted_query.append((key, value))
    return urlunparse(parsed._replace(query=urlencode(redacted_query)))
