from __future__ import annotations

import copy
import hashlib
import json
from importlib.resources import files
from typing import Any

from ..assessment.guidance import (
    enrich_customer_action_payload,
)


def _embedded_payload(payload: dict[str, Any]) -> tuple[bytes, str]:
    """Return the enriched payload as compact JSON and as script-safe text for embedding."""
    prepared = copy.deepcopy(payload)
    enrich_customer_action_payload(prepared)
    raw_json = json.dumps(
        prepared,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    safe_json = (
        raw_json.decode("utf-8")
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return raw_json, safe_json


def render_html(payload: dict[str, Any]) -> str:
    """Render the classic investigation report (classic.html)."""
    raw_json, safe_json = _embedded_payload(payload)
    package_files = files(__package__)
    template = package_files.joinpath("template.html").read_text(encoding="utf-8")
    application = package_files.joinpath("app.js").read_text(encoding="utf-8")
    return (
        template.replace("__SOURCE_HASH__", hashlib.sha256(raw_json).hexdigest())
        .replace("__REPORT_DATA__", safe_json)
        .replace("__APP_JS__", application.replace("</script", "<\\/script"))
    )


def render_review_html(payload: dict[str, Any]) -> str:
    """Render the security review workspace (index.html) from the same embedded payload."""
    raw_json, safe_json = _embedded_payload(payload)
    package = files(__package__)
    template = package.joinpath("review.html").read_text(encoding="utf-8")
    assets = package.joinpath("landscape")
    styles = assets.joinpath("landscape.css").read_text(encoding="utf-8")
    scripts = "\n".join(
        assets.joinpath(name).read_text(encoding="utf-8")
        for name in ("icons.js", "map.js", "access.js", "atlas.js", "motion.js", "estate.js")
    )
    return (
        template.replace("__LANDSCAPE_CSS__", styles)
        .replace("__LANDSCAPE_JS__", scripts.replace("</script", "<\\/script"))
        .replace("__SOURCE_HASH__", hashlib.sha256(raw_json).hexdigest())
        .replace("__REPORT_DATA__", safe_json)
    )
