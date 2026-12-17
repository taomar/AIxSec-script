from __future__ import annotations

import re
from typing import Any, Iterable


_GUID = re.compile(
    (
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
    flags=re.IGNORECASE,
)


def evidence_subscription_scope(
    item: dict[str, Any],
    known_subscription_ids: Iterable[str],
) -> tuple[list[str], bool]:
    known = {
        str(subscription_id).strip().lower(): str(
            subscription_id
        ).strip()
        for subscription_id in known_subscription_ids
        if str(subscription_id).strip()
    }
    matches: set[str] = set()
    scope = str(item.get("scope") or "").strip()
    component = str(item.get("component") or "").lower()
    has_subscription_scope = "/subscriptions/" in scope.lower()

    def add_exact(
        value: Any,
        *,
        allow_bare: bool,
    ) -> None:
        nonlocal has_subscription_scope
        if isinstance(value, (list, tuple, set)):
            for entry in value:
                add_exact(
                    entry,
                    allow_bare=allow_bare,
                )
            return
        text = str(value or "").strip()
        if not text:
            return
        for token in text.split(","):
            candidate = token.strip().strip("/")
            normalized = candidate.lower()
            if allow_bare and normalized in known:
                matches.add(known[normalized])
                has_subscription_scope = True
            elif (
                allow_bare
                and _GUID.fullmatch(candidate)
                and "subscription" in component
            ):
                has_subscription_scope = True

    add_exact(
        item.get("subscription_id"),
        allow_bare=True,
    )
    add_exact(
        item.get("subscription_ids"),
        allow_bare=True,
    )
    add_exact(
        scope,
        allow_bare=(
            "," in scope
            or any(
                marker in component
                for marker in (
                    "subscription",
                    "inventory",
                    "resource graph",
                )
            )
        ),
    )

    parts = [part for part in scope.strip("/").split("/") if part]
    lowered = [part.lower() for part in parts]
    for index, part in enumerate(lowered):
        if part != "subscriptions" or index + 1 >= len(parts):
            continue
        has_subscription_scope = True
        normalized = parts[index + 1].lower()
        if normalized in known:
            matches.add(known[normalized])

    return sorted(matches, key=str.lower), has_subscription_scope


def evidence_applies_to_subscription(
    item: dict[str, Any],
    subscription_id: str | None,
    known_subscription_ids: Iterable[str],
) -> bool:
    matches, has_subscription_scope = evidence_subscription_scope(
        item,
        known_subscription_ids,
    )
    if subscription_id is None:
        return not matches and not has_subscription_scope
    target = str(subscription_id).strip().lower()
    return any(
        target == match.lower()
        for match in matches
    )
