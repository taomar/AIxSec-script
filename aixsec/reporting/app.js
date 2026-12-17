(() => {
  "use strict";

  const report = JSON.parse(document.getElementById("report-data").textContent);
  [
    "subscriptions",
    "inventory",
    "findings",
    "policy_decisions",
    "access_events",
    "access_reviews",
    "budget_assessments",
    "coverage_gaps",
    "coverage_matrix",
    "landing_zone_alignment",
    "resource_summary",
    "sources",
  ].forEach((key) => {
    if (!Array.isArray(report[key])) report[key] = [];
  });
  const statusRank = { FAIL: 0, UNKNOWN: 1, REVIEW: 2, PASS: 3, NOT_APPLICABLE: 4 };
  const severityRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const navItems = [
    ["overview", "Overview"],
    ["findings", "Findings"],
    ["policies", "Policies / guardrails"],
    ["blocked", "Blocked / unreadable"],
    ["monitoring", "Monitoring & detections"],
    ["access", "Access"],
    ["budgets", "Budgets"],
    ["inventory", "Resources"],
    ["governance", "Governance & evidence"],
    ["review", "Review list"],
  ];
  const state = {
    view: "overview",
    query: "",
    statuses: new Set(),
    severities: new Set(),
    control: "",
    scopes: new Set(),
    scopeQuery: "",
    sort: "priority",
    relatedIds: null,
    excludedRelatedIds: null,
    review: new Map(),
    accessQuery: "",
    accessCategory: "",
    accessStatus: "",
    accessIdentityFilter: "",
    inventoryQuery: "",
    inventoryFamily: "",
    inventoryType: "",
    inventoryResourceGroup: "",
    inventoryScope: "",
    inventoryFindingState: "",
    inventoryGroupBy: "family",
    inventorySort: "group",
    policyQuery: "",
    policyState: "",
    policyCategory: "",
    policyScope: "",
    blockedQuery: "",
    blockedOrigin: "",
    blockedDenial: "",
    blockedCategory: "",
    blockedScope: "",
    findingPage: 1,
    policyPage: 1,
    blockedPage: 1,
    monitoringDetectionStatus: "",
    monitoringDetectionScope: "",
    monitoringDetectionPage: 1,
    overviewContext: "",
    governanceFocus: "",
    accessPage: 1,
    inventoryPage: 1,
    reviewPage: 1,
    pageSize: 50,
  };
  let scopeDismissBound = false;
  let drawerOpener = null;
  const reduceMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches;

  const escapeHtml = (value) =>
    String(value ?? "").replace(
      /[&<>"']/g,
      (character) =>
        ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
          character
        ],
    );
  const attr = escapeHtml;
  const normalizeArmId = (value) =>
    String(value ?? "").trim().replace(/\/+$/, "").toLowerCase();
  const normalizeIdentityPart = (value) =>
    String(value ?? "").trim().toLowerCase().replace(/\s+/g, " ");
  const legacyBudgetAssessmentId = (item) => {
    const kind = normalizeIdentityPart(item.kind || "budget");
    const scope =
      normalizeArmId(
        item.scope ||
          (item.subscription_id
            ? `/subscriptions/${item.subscription_id}`
            : ""),
      ) || "tenant/shared";
    const subject =
      normalizeArmId(item.budget_id || item.action_id) ||
      normalizeIdentityPart(item.name || "unnamed assessment");
    return `legacy-budget:${kind}:${scope}:${subject}`;
  };
  const seenBudgetAssessmentIds = new Map();
  report.budget_assessments = report.budget_assessments.map((item) => {
    const providedId = String(item.assessment_id || "").trim();
    const providedSource = String(
      item.assessment_identity_source || "",
    ).trim();
    const baseId = providedId || legacyBudgetAssessmentId(item);
    const occurrence = (seenBudgetAssessmentIds.get(baseId) || 0) + 1;
    seenBudgetAssessmentIds.set(baseId, occurrence);
    const identitySource =
      providedSource ||
      (providedId ? "" : "legacy-scoped-fallback");
    return {
      ...item,
      assessment_id:
        occurrence === 1 ? baseId : `${baseId}::occurrence:${occurrence}`,
      ...(identitySource
        ? { assessment_identity_source: identitySource }
        : {}),
      ...(occurrence === 1
        ? {}
        : { assessment_identity_collision: true }),
    };
  });
  report.landing_zone_alignment =
    report.landing_zone_alignment.map((item) => {
      if (Array.isArray(item.finding_ids)) return item;
      const controls = new Set(item.included_controls || []);
      const relatedById = new Map(
        (controls.size
          ? report.findings.filter((finding) =>
              controls.has(finding.control),
            )
          : []
        )
          .filter((finding) => finding.finding_id)
          .map((finding) => [finding.finding_id, finding]),
      );
      const related = [...relatedById.values()];
      const findingIds = [...relatedById.keys()];
      const statusCounts = related.reduce((counts, finding) => {
        counts[finding.status] =
          (counts[finding.status] || 0) + 1;
        return counts;
      }, {});
      return {
        ...item,
        finding_ids: findingIds,
        finding_count: findingIds.length,
        status_counts: statusCounts,
      };
    });
  const distinctSubscriptions = [
    ...new Map(
      report.subscriptions.map((item, index) => [
        normalizeArmId(item.subscriptionId || item.id || `missing-${index}`),
        item,
      ]),
    ).values(),
  ];
  const reviewKey = (kind, id) =>
    `${kind}:${kind === "inventory" ? normalizeArmId(id) : id}`;
  const reviewCount = () => state.review.size;
  const searchTextCache = new WeakMap();
  const matchesSearch = (item, normalizedQuery) => {
    if (!normalizedQuery) return true;
    if (!searchTextCache.has(item))
      searchTextCache.set(item, JSON.stringify(item).toLowerCase());
    return searchTextCache.get(item).includes(normalizedQuery);
  };
  const itemIndexes = {
    finding: new Map(
      report.findings.map((item) => [item.finding_id, item]),
    ),
    access: new Map(
      report.access_reviews.map((item) => [item.principal_id, item]),
    ),
    budget: new Map(
      report.budget_assessments.map((item) => [
        item.assessment_id,
        item,
      ]),
    ),
    inventory: new Map(
      report.inventory.map((item) => [normalizeArmId(item.id), item]),
    ),
    policy: new Map(
      report.policy_decisions.map((item) => [item.decision_id, item]),
    ),
    "access-event": new Map(
      report.access_events.map((item) => [item.event_id, item]),
    ),
  };
  const shortId = (value) => {
    const text = String(value ?? "");
    return text.length > 46 ? `${text.slice(0, 21)}…${text.slice(-18)}` : text;
  };
  const countedLabel = (count, singular, plural = `${singular}s`) =>
    `${count} ${count === 1 ? singular : plural}`;
  const principalDisplayName = (item) => {
    const name = String(item?.principal_name || "").trim();
    const id = String(item?.principal_id || "").trim();
    return name && name.toLowerCase() !== id.toLowerCase()
      ? name
      : "";
  };
  const principalLabel = (item) =>
    principalDisplayName(item) ||
    String(item?.principal_label || item?.principal_id || "").trim() ||
    "Object ID unavailable";
  const principalTypeLabel = (item) => {
    if (item?.principal_type_label)
      return String(item.principal_type_label);
    const type = String(item?.principal_type || "").trim().toLowerCase();
    const labels = {
      user: "User",
      group: "Group",
      foreigngroup: "Foreign group",
      serviceprincipal: "Service principal",
      managedidentity: "Managed identity",
      device: "Device",
      multiple: "Conflicting principal types",
    };
    const label = labels[type] || "Type unavailable";
    return type === "serviceprincipal" &&
      String(item?.principal_subtype || "").toLowerCase() ===
        "managedidentity"
      ? "Service principal (managed identity)"
      : label;
  };
  const principalCategory = (item) => {
    const type = String(item?.principal_type || "").trim().toLowerCase();
    if (type === "user") return "human";
    if (["group", "foreigngroup"].includes(type)) return "group";
    if (["serviceprincipal", "managedidentity"].includes(type))
      return "workload";
    if (type === "device") return "device";
    return item?.principal_category || "unknown";
  };
  const hasPrincipalDisplayName = (item) =>
    Boolean(principalDisplayName(item));
  const principalResolutionLabel = (item) =>
    hasPrincipalDisplayName(item)
      ? "Display name resolved"
      : item?.principal_id
        ? "Full object ID shown; display name unavailable"
        : "Object ID unavailable";
  const subscriptionLabel = (id) =>
    distinctSubscriptions.find((item) => item.subscriptionId === id)?.displayLabel ||
    id ||
    "Tenant/shared";
  const singleSubscription = () =>
    distinctSubscriptions.length === 1
      ? distinctSubscriptions.find(() => true)
      : null;
  const scopeLabel = () => {
    if (distinctSubscriptions.length === 1) return singleSubscription()?.displayLabel;
    const scope = report.metadata?.scope || {};
    const requested = Array.isArray(scope.requested_subscription_ids)
      ? scope.requested_subscription_ids.length
      : 0;
    const linked = Array.isArray(scope.automatically_included_subscription_ids)
      ? scope.automatically_included_subscription_ids.length
      : 0;
    return linked
      ? `${distinctSubscriptions.length} assessed subscriptions (${requested} requested + ${linked} linked log destinations)`
      : `${distinctSubscriptions.length} assessed subscriptions`;
  };
  const formatUtcTimestamp = (value) => {
    if (
      value === null ||
      value === undefined ||
      String(value).trim() === ""
    )
      return "Time unavailable";
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime()))
      return String(value || "Time unavailable");
    const pad = (part) => String(part).padStart(2, "0");
    return `${parsed.getUTCFullYear()}-${pad(
      parsed.getUTCMonth() + 1,
    )}-${pad(parsed.getUTCDate())} ${pad(
      parsed.getUTCHours(),
    )}:${pad(parsed.getUTCMinutes())} UTC`;
  };
  const subscriptionFromResourceId = (value) =>
    String(value ?? "").match(/\/subscriptions\/([^/?]+)/i)?.[1] || null;

  function inventoryFamily(item) {
    if (item.resource_family) return item.resource_family;
    const type = String(item.type || "").toLowerCase();
    const kind = String(item.kind || "").toLowerCase();
    if (type === "microsoft.cognitiveservices/accounts/projects") return "Foundry projects";
    if (type === "microsoft.cognitiveservices/accounts") {
      if (kind === "openai") return "Azure OpenAI";
      if (kind === "aiservices") return "Microsoft Foundry / AI Services";
      return "Azure AI Services accounts";
    }
    if (type === "microsoft.search/searchservices") return "Azure AI Search";
    if (type.startsWith("microsoft.machinelearningservices/")) return "Azure Machine Learning";
    if (type === "microsoft.apimanagement/service") return "API Management";
    if (["microsoft.compute/virtualmachines", "microsoft.compute/virtualmachinescalesets"].includes(type))
      return "GPU-capable compute";
    if (type === "microsoft.containerservice/managedclusters") return "AKS discovery boundary";
    if (type === "microsoft.network/privateendpoints") return "Private endpoints";
    return item.classification || "Other in-scope resources";
  }

  function directResourceFindings(item) {
    const resourceId = normalizeArmId(item.id);
    if (!resourceId) return [];
    if (!directResourceFindings.index) {
      const byId = new Map(
        report.findings.map((finding) => [finding.finding_id, finding]),
      );
      const byResource = new Map();
      report.findings.forEach((finding) => {
        [finding.resource_id, finding.scope].forEach((value) => {
          const key = normalizeArmId(value);
          if (!key) return;
          if (!byResource.has(key)) byResource.set(key, new Map());
          byResource.get(key).set(finding.finding_id, finding);
        });
      });
      directResourceFindings.index = { byId, byResource };
    }
    const matches = new Map(
      directResourceFindings.index.byResource.get(resourceId) || [],
    );
    (item.related_finding_ids || []).forEach((findingId) => {
      const finding = directResourceFindings.index.byId.get(findingId);
      if (finding) matches.set(finding.finding_id, finding);
    });
    return [...matches.values()];
  }

  function inventorySummaryRows() {
    if (report.resource_summary.length) return report.resource_summary;
    const rows = new Map();
    report.inventory.forEach((item) => {
      const family = inventoryFamily(item);
      const related = directResourceFindings(item);
      const row = rows.get(family) || {
        resource_family: family,
        resource_count: 0,
        resources_with_findings: 0,
        direct_finding_count: 0,
        status_counts: {},
      };
      row.resource_count += 1;
      if (related.length) row.resources_with_findings += 1;
      row.direct_finding_count += related.length;
      related.forEach((finding) => {
        row.status_counts[finding.status] = (row.status_counts[finding.status] || 0) + 1;
      });
      rows.set(family, row);
    });
    return [...rows.values()].sort(
      (left, right) =>
        right.resource_count - left.resource_count ||
        left.resource_family.localeCompare(right.resource_family),
    );
  }

  function inventoryLinkedFindingIds() {
    if (!inventoryLinkedFindingIds.cache) {
      inventoryLinkedFindingIds.cache = new Set(
        report.inventory.flatMap((item) =>
          directResourceFindings(item).map(
            (finding) => finding.finding_id,
          ),
        ),
      );
    }
    return inventoryLinkedFindingIds.cache;
  }

  function showToast(message) {
    const element = document.getElementById("toast");
    element.textContent = message;
    element.classList.add("show");
    clearTimeout(showToast.timeout);
    showToast.timeout = setTimeout(() => element.classList.remove("show"), 1800);
  }

  function badge(status) {
    return `<span class="badge ${attr(status)}">${escapeHtml(status)}</span>`;
  }

  function metric(label, value, className = "") {
    return `<div class="metric ${className}"><span>${escapeHtml(label)}</span><strong>${escapeHtml(
      value,
    )}</strong></div>`;
  }

  function metricLink(
    label,
    value,
    className,
    target,
    targetValue = "",
  ) {
    const liveReviewCount =
      target === "review-all" ? ' data-review-count-metric="true"' : "";
    return `<button class="metric metric-link ${className}" type="button"${liveReviewCount} data-overview-target="${attr(
      target,
    )}" data-overview-value="${attr(
      targetValue,
    )}" data-overview-label="${attr(
      `${label}: ${value}`,
    )}"><span>${escapeHtml(label)}</span><strong>${escapeHtml(
      value,
    )}</strong></button>`;
  }

  function overviewFactLink(
    label,
    value,
    detail,
    target,
    targetValue = "",
    className = "",
  ) {
    const numericValue = Number(value) || 0;
    const visibleLabel =
      numericValue === 1 ? label : `${label}s`;
    return `<button class="overview-fact ${className}" type="button" data-overview-target="${attr(
      target,
    )}" data-overview-value="${attr(
      targetValue,
    )}" data-overview-label="${attr(
      `${numericValue} ${visibleLabel}. ${detail}`,
    )}"><span class="overview-fact-main"><strong>${escapeHtml(
      value,
    )}</strong><span>${escapeHtml(
      visibleLabel,
    )}</span></span><small>${escapeHtml(detail)}</small></button>`;
  }

  function overviewBanner(view) {
    if (
      !state.overviewContext ||
      state.overviewContext.view !== view
    )
      return "";
    return `<div class="warning overview-context"><strong>Overview drill-down:</strong> ${escapeHtml(
      state.overviewContext.label,
    )} <button class="btn small" data-view="overview">Return to overview</button></div>`;
  }

  function viewHeader(title, description, actions = "") {
    return `<div class="view-head"><div><h1 tabindex="-1">${escapeHtml(title)}</h1><p>${escapeHtml(
      description,
    )}</p></div><div class="result-actions">${actions}</div></div>`;
  }

  function pageData(rows, page) {
    const pages = Math.max(1, Math.ceil(rows.length / state.pageSize));
    const current = Math.min(Math.max(1, page), pages);
    const start = (current - 1) * state.pageSize;
    return { pages, page: current, start, rows: rows.slice(start, start + state.pageSize) };
  }

  function pager(kind, total, page, pages) {
    if (total <= state.pageSize) {
      return `<span class="micro">All ${total} matches rendered</span>`;
    }
    return `<div class="result-actions">
      <button class="btn small" data-page-kind="${kind}" data-page="${page - 1}" ${
        page <= 1 ? "disabled" : ""
      }>Previous</button>
      <label class="micro">Page <input class="page-jump" data-page-jump="${kind}" type="number" min="1" max="${pages}" value="${page}"> of ${pages}</label>
      <button class="btn small" data-page-kind="${kind}" data-page="${page + 1}" ${
        page >= pages ? "disabled" : ""
      }>Next</button>
    </div>`;
  }

  function bindPager(root, kind, render) {
    root.querySelectorAll(`[data-page-kind="${kind}"]`).forEach((button) => {
      button.addEventListener("click", () => {
        state[`${kind}Page`] = Number(button.dataset.page);
        render();
      });
    });
    const jump = root.querySelector(`[data-page-jump="${kind}"]`);
    const applyJump = () => {
      if (!jump) return;
      state[`${kind}Page`] = Number(jump.value);
      render();
    };
    jump?.addEventListener("change", applyJump);
    jump?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        applyJump();
      }
    });
  }

  function focusViewHeading(view) {
    document
      .getElementById(`view-${view}`)
      ?.querySelector("h1")
      ?.focus({ preventScroll: true });
  }

  function setView(
    view,
    { focusHeading = true, scroll = true } = {},
  ) {
    if (document.getElementById("drawer")?.classList.contains("open"))
      closeDrawer({ restoreFocus: false });
    if (view === "overview") state.overviewContext = "";
    state.view = view;
    document.body.dataset.activeView = view;
    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.viewPanel === view);
    });
    document.querySelectorAll(".nav-btn").forEach((button) => {
      if (button.dataset.view === view)
        button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
    const render = {
      overview: renderOverview,
      findings: renderFindings,
      policies: renderPolicies,
      blocked: renderBlockedAccess,
      monitoring: renderMonitoring,
      access: renderAccess,
      budgets: renderBudgets,
      inventory: renderInventory,
      governance: renderGovernance,
      review: renderReview,
    }[view];
    render?.();
    if (focusHeading) focusViewHeading(view);
    if (scroll)
      window.scrollTo({
        top: 0,
        behavior: reduceMotion ? "auto" : "smooth",
      });
  }

  function monitoringFindings() {
    const controls = new Set([
      "Security logging",
      "Azure Activity Log",
      "Identity logging",
      "Foundry application observability",
      "Security monitoring",
      "Microsoft Sentinel",
      "Sentinel ingestion",
      "Sentinel analytics",
      "Sentinel retention",
      "Log Analytics data export",
    ]);
    return report.findings.filter((finding) => controls.has(finding.control));
  }

  function detectionFindings() {
    const controls = new Set([
      "Security monitoring",
      "Microsoft Sentinel",
      "Sentinel analytics",
    ]);
    return report.findings
      .filter((finding) => controls.has(finding.control))
      .sort(
        (left, right) =>
          statusRank[left.status] - statusRank[right.status] ||
          severityRank[left.severity] - severityRank[right.severity] ||
          left.title.localeCompare(right.title),
      );
  }

  function detectionType(finding) {
    const tags = new Set(finding.tags || []);
    if (tags.has("analytics-rule"))
      return "Analytics rule";
    if (tags.has("rules"))
      return "Analytics rule inventory";
    if (tags.has("connectors"))
      return "Connector health";
    if (tags.has("onboarding"))
      return "Sentinel onboarding";
    if (tags.has("change-review"))
      return "Retained activity";
    if (tags.has("alerts"))
      return "Alert configuration";
    return "Alert configuration";
  }

  function detectionSignal(finding) {
    const data = finding.evidence?.[0]?.data || {};
    if (detectionType(finding) === "Retained activity")
      return `${data.event_count ?? "Unknown number of"} retained management operation(s) require owner correlation. These are review records, not incident counts.`;
    if (finding.control === "Security monitoring") {
      const matched = data.matched_categories || [];
      return matched.length
        ? `Configuration text matched: ${matched.join(
            ", ",
          )}. A keyword or route is not proof that a rule is enabled, correct, delivered, or effective.`
        : finding.status === "UNKNOWN"
          ? "Alert/rule configuration evidence is partial or unreadable; detection coverage is unknown."
          : "No retained configuration hint matched the three management-plane patterns in the complete readable source.";
    }
    if (detectionType(finding) === "Analytics rule") {
      const reasons = data.evaluation_reasons || [];
      return reasons.length
        ? reasons.join(" ")
        : `Rule enabled: ${data.enabled}; matching health rows: ${
            (data.matching_health_rows || []).length
          }; recent relevant workspace ingestion: ${
            data.workspace_has_recent_relevant_ingestion
          }.`;
    }
    if (detectionType(finding) === "Analytics rule inventory")
      return `${finding.evidence?.[0]?.summary || "Analytics rule inventory evidence is unavailable."} No rule enabled state, health, or detection effectiveness is inferred from an empty/unreadable inventory.`;
    if (detectionType(finding) === "Connector health") {
      if (
        data.connector_count === undefined ||
        data.health_readable === false ||
        data.connector_collection_partial ||
        data.health_query_partial
      )
        return `${finding.evidence?.[0]?.summary || "Connector or health evidence is incomplete."} Missing values are unknown, not zero failures.`;
      return `Configured connectors: ${
        data.connector_count
      }; matching health rows: ${
        data.health_row_count ?? "unknown"
      }; health failures: ${
        data.health_failure_count ?? "unknown"
      }.`;
    }
    return `${finding.evidence?.[0]?.summary || "Sentinel onboarding evidence is unavailable."} This does not establish connector, rule, or detection effectiveness.`;
  }

  function filteredDetectionFindings() {
    return detectionFindings().filter((finding) => {
      const scopeMatch =
        !state.monitoringDetectionScope ||
        (state.monitoringDetectionScope === "shared"
          ? findingSubscriptionIds(finding).size === 0
          : findingSubscriptionIds(finding).has(
              state.monitoringDetectionScope,
            ));
      return (
        (!state.monitoringDetectionStatus ||
          finding.status === state.monitoringDetectionStatus) &&
        scopeMatch
      );
    });
  }

  function renderNavigation() {
    const counts = {
      findings: report.findings.length,
      policies: report.policy_decisions.length,
      blocked: report.access_events.length,
      monitoring: monitoringFindings().length,
      access: report.access_reviews.length,
      budgets: report.budget_assessments.length,
      inventory: report.inventory.length,
      governance: report.coverage_gaps.length,
      review: reviewCount(),
    };
    const navigation = document.getElementById("nav");
    navigation.innerHTML = navItems
      .map(
        ([id, name]) => `<button class="nav-btn" data-view="${id}"${
          id === state.view ? ' aria-current="page"' : ""
        }><span>${name}</span>${
          counts[id] === undefined
            ? ""
            : `<span class="count-pill" data-nav-count="${id}">${counts[id]}</span>`
        }</button>`,
      )
      .join("");
    bindViewButtons(navigation);
    updateReviewCounts();
  }

  function bindViewButtons(root) {
    root.querySelectorAll("[data-view]").forEach((button) => {
      button.addEventListener("click", () =>
        setView(button.dataset.view),
      );
    });
  }

  function updateReviewCounts() {
    const count = reviewCount();
    const topCount = document.getElementById("top-review-count");
    const navCount = document.querySelector('[data-nav-count="review"]');
    const findingCount = document.getElementById(
      "finding-review-count",
    );
    if (topCount) topCount.textContent = count;
    if (navCount) navCount.textContent = count;
    if (findingCount) findingCount.textContent = count;
    document
      .querySelectorAll('[data-review-count-metric="true"]')
      .forEach((button) => {
        button.querySelector("strong").textContent = count;
        button.dataset.overviewLabel = `Review items: ${count}`;
        button.setAttribute("aria-label", `Review items: ${count}`);
      });
  }

  function findingSubscriptionIds(finding) {
    const ids = new Set();
    if (finding.subscription_id) ids.add(finding.subscription_id);
    for (const value of [finding.scope, finding.resource_id]) {
      const id = subscriptionFromResourceId(value);
      if (id) ids.add(id);
    }
    for (const evidence of finding.evidence || []) {
      for (const key of ["observed_at_scopes", "inherited_into"]) {
        for (const value of evidence.data?.[key] || []) {
          const id = subscriptionFromResourceId(value);
          if (id) ids.add(id);
        }
      }
    }
    return ids;
  }

  function directCriticalCount() {
    return report.findings.filter(
      (finding) =>
        finding.control === "RBAC and PIM" &&
        finding.severity === "CRITICAL" &&
        /^\/subscriptions\/[^/]+$/i.test(finding.scope),
    ).length;
  }

  function inheritedCriticalCount() {
    return report.findings.filter(
      (finding) =>
        finding.control === "RBAC and PIM" &&
        finding.severity === "CRITICAL" &&
        /\/providers\/microsoft\.management\/managementgroups\//i.test(finding.scope),
    ).length;
  }

  function resetFindingFilterState({ clearOverviewContext = true } = {}) {
    if (clearOverviewContext) state.overviewContext = "";
    state.query = "";
    state.statuses.clear();
    state.severities.clear();
    state.control = "";
    state.scopes.clear();
    state.scopeQuery = "";
    state.sort = "priority";
    state.relatedIds = null;
    state.excludedRelatedIds = null;
    state.findingPage = 1;
  }

  function openOverviewTarget(target, value, label) {
    state.overviewContext = {
      view:
        target.startsWith("findings")
          ? "findings"
          : target.startsWith("inventory")
            ? "inventory"
            : target.startsWith("access")
              ? "access"
              : target.startsWith("blocked")
                ? "blocked"
                : target.startsWith("monitoring")
                  ? "monitoring"
                  : "governance",
      label,
    };
    if (target === "findings-all") {
      resetFindingFilterState({ clearOverviewContext: false });
      setView("findings");
      return;
    }
    if (target === "findings-status") {
      resetFindingFilterState({ clearOverviewContext: false });
      state.statuses.add(value);
      setView("findings");
      return;
    }
    if (target === "findings-related") {
      resetFindingFilterState({ clearOverviewContext: false });
      state.relatedIds = new Set(
        String(value)
          .split(",")
          .filter(Boolean),
      );
      setView("findings");
      return;
    }
    if (target === "inventory-all") {
      state.inventoryQuery = "";
      state.inventoryFamily = "";
      state.inventoryType = "";
      state.inventoryResourceGroup = "";
      state.inventoryScope = "";
      state.inventoryFindingState = "";
      state.inventoryGroupBy = "family";
      state.inventorySort = "group";
      state.inventoryPage = 1;
      setView("inventory");
      return;
    }
    if (target === "inventory-resource-groups") {
      state.inventoryQuery = "";
      state.inventoryFamily = "";
      state.inventoryType = "";
      state.inventoryResourceGroup = "";
      state.inventoryScope = "";
      state.inventoryFindingState = "";
      state.inventoryGroupBy = "resource-group";
      state.inventorySort = "group";
      state.inventoryPage = 1;
      setView("inventory");
      return;
    }
    if (target === "inventory-family") {
      state.inventoryQuery = "";
      state.inventoryFamily = value;
      state.inventoryType = "";
      state.inventoryResourceGroup = "";
      state.inventoryScope = "";
      state.inventoryFindingState = "";
      state.inventoryPage = 1;
      setView("inventory");
      return;
    }
    if (target === "inventory-family-with-findings") {
      state.inventoryQuery = "";
      state.inventoryFamily = value;
      state.inventoryType = "";
      state.inventoryResourceGroup = "";
      state.inventoryScope = "";
      state.inventoryFindingState = "with";
      state.inventoryPage = 1;
      setView("inventory");
      return;
    }
    if (target === "inventory-family-findings") {
      const familyResources = report.inventory.filter(
        (item) => inventoryFamily(item) === value,
      );
      const ids = new Set(
        familyResources.flatMap((item) =>
          directResourceFindings(item).map(
            (finding) => finding.finding_id,
          ),
        ),
      );
      openOverviewTarget(
        "findings-related",
        [...ids].join(","),
        label,
      );
      return;
    }
    if (target === "access-category") {
      state.accessQuery = "";
      state.accessCategory = value;
      state.accessStatus = "";
      state.accessIdentityFilter = "";
      state.accessPage = 1;
      setView("access");
      return;
    }
    if (target === "access-unknown-names") {
      state.accessQuery = "";
      state.accessCategory = "";
      state.accessStatus = "";
      state.accessIdentityFilter = "id-fallback";
      state.accessPage = 1;
      setView("access");
      return;
    }
    if (target === "access-critical") {
      const inherited = value === "inherited";
      const ids = report.findings
        .filter(
          (finding) =>
            finding.control === "RBAC and PIM" &&
            finding.severity === "CRITICAL" &&
            (inherited
              ? /\/providers\/microsoft\.management\/managementgroups\//i.test(
                  finding.scope,
                )
              : /^\/subscriptions\/[^/]+$/i.test(finding.scope)),
        )
        .map((finding) => finding.finding_id);
      openOverviewTarget(
        "findings-related",
        ids.join(","),
        label,
      );
      return;
    }
    if (target === "blocked-explicit") {
      state.blockedQuery = "";
      state.blockedOrigin = value;
      state.blockedDenial = "explicit";
      state.blockedCategory = "";
      state.blockedScope = "";
      state.blockedPage = 1;
      setView("blocked");
      return;
    }
    if (target === "coverage-gaps") {
      state.governanceFocus = "gaps";
      setView("governance");
      const panel = document.getElementById("coverage-gaps-panel");
      panel?.scrollIntoView({ block: "start" });
      panel?.focus({ preventScroll: true });
      return;
    }
    if (target === "review-all") {
      state.overviewContext = {
        view: "review",
        label,
      };
      state.reviewPage = 1;
      setView("review");
      return;
    }
    if (target === "governance-coverage") {
      state.governanceFocus = `coverage-${value}`;
      setView("governance");
      const row = document.getElementById(`coverage-row-${value}`);
      row?.scrollIntoView({ block: "center" });
      row?.focus({ preventScroll: true });
      return;
    }
  }

  function activateDrawer(title, body) {
    const drawer = document.getElementById("drawer");
    const activeElement = document.activeElement;
    if (
      activeElement instanceof HTMLElement &&
      !drawer.contains(activeElement)
    )
      drawerOpener = activeElement;
    document.getElementById("drawer-title").textContent = title;
    const drawerBody = document.getElementById("drawer-body");
    drawerBody.innerHTML = body;
    drawerBody.scrollTop = 0;
    drawer.inert = false;
    drawer.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
    bindCommon(drawerBody);
    document.getElementById("drawer-close").focus();
  }

  function openPriorityAssets(priority) {
    const assets = [
      ...new Set((priority?.affected_assets || []).filter(Boolean)),
    ];
    const title = `${
      priority?.control || "Priority"
    }: affected assets and scopes`;
    const body = `<div>${
      priority?.status ? badge(priority.status) : ""
    } ${
      priority?.severity
        ? `<span class="${attr(priority.severity)}">${escapeHtml(
            priority.severity,
          )}</span>`
        : ""
    }</div>
      <p><strong>${assets.length} distinct asset/scope path${
        assets.length === 1 ? "" : "s"
      }</strong></p>
      ${
        assets.length
          ? `<ol>${assets
              .map(
                (asset) =>
                  `<li><code>${escapeHtml(asset)}</code></li>`,
              )
              .join("")}</ol>`
          : '<p class="subtle">No affected asset or scope path was retained for this priority.</p>'
      }
      <p class="micro">This is the exact asset/scope breakdown used by the Overview count. It is separate from the ${countedLabel(
        priority?.finding_ids?.length || 0,
        "finding record",
      )} linked beside it.</p>`;
    activateDrawer(title, body);
  }

  function priorityRow(priority, index) {
    return `<article class="priority-row">
      <div class="priority-state">${badge(
        priority.status,
      )}<span class="${attr(priority.severity)}">${escapeHtml(
        priority.severity,
      )}</span></div>
      <div class="priority-summary"><h3>${escapeHtml(
        priority.control,
      )}</h3><p class="micro"><button class="count-link" data-overview-target="findings-related" data-overview-value="${attr(
        priority.finding_ids.join(","),
      )}" data-overview-label="${attr(
        `${priority.control}: ${countedLabel(
          priority.finding_ids.length,
          "prioritized finding",
        )}`,
      )}">${priority.finding_ids.length}</button> ${
        priority.finding_ids.length === 1 ? "finding" : "findings"
      } · <button class="count-link" data-priority-assets-index="${index}" aria-label="${attr(
        `${priority.control}: ${countedLabel(
          priority.affected_assets.length,
          "asset/scope",
          "assets/scopes",
        )}`,
      )}">${priority.affected_assets.length}</button> ${
        priority.affected_assets.length === 1
          ? "asset/scope"
          : "assets/scopes"
      }</p></div>
      <p class="priority-action">${escapeHtml(
        priority.action,
      )}</p>
      <div class="priority-cta"><button class="directional-link" data-priority-index="${index}" aria-label="${attr(
        `Investigate ${priority.control}: ${countedLabel(
          priority.finding_ids.length,
          "finding",
        )}`,
      )}">Investigate <span aria-hidden="true">→</span></button></div>
    </article>`;
  }

  function renderOverview() {
    const summary = report.summary;
    const decisions = summary.decision_counts;
    const resourceGroupCount =
      summary.resource_group_count ??
      new Set(
        report.inventory
          .filter((item) => item.resource_group)
          .map((item) => inventoryResourceGroupKey(item)),
      ).size;
    const inheritedCritical = inheritedCriticalCount();
    const directCritical = directCriticalCount();
    const humanPrincipals = report.access_reviews.filter(
      (item) => principalCategory(item) === "human",
    ).length;
    const workloadPrincipals = report.access_reviews.filter(
      (item) => principalCategory(item) === "workload",
    ).length;
    const statusDistribution = [
      {
        status: "FAIL",
        label: "Failures",
        count: Number(decisions.confirmed_failures || 0),
      },
      {
        status: "REVIEW",
        label: "Review",
        count: Number(decisions.needs_review || 0),
      },
      {
        status: "UNKNOWN",
        label: "Unknown",
        count: Number(decisions.unknown_due_to_coverage || 0),
      },
      {
        status: "PASS",
        label: "Pass",
        count: Number(decisions.passing_observations || 0),
      },
      {
        status: "NOT_APPLICABLE",
        label: "Not applicable",
        count: Number(decisions.not_applicable || 0),
      },
    ];
    const distributionTotal = statusDistribution.reduce(
      (total, item) => total + Number(item.count || 0),
      0,
    );
    const distributionLabel = statusDistribution
      .map((item) => `${item.label} ${item.count}`)
      .join(", ");
    const distributionBar = distributionTotal
      ? statusDistribution
          .filter((item) => Number(item.count) > 0)
          .map(
            (item) =>
              `<span class="distribution-segment ${attr(
                item.status,
              )}" style="width:${(
                (Number(item.count) / distributionTotal) *
                100
              ).toFixed(4)}%"></span>`,
          )
          .join("")
      : '<span class="distribution-empty">No finding statuses were emitted.</span>';
    const distributionLegend = statusDistribution
      .map(
        (item) =>
          `<button class="distribution-link" data-overview-target="findings-status" data-overview-value="${attr(
            item.status,
          )}" data-overview-label="${attr(
            `${item.label}: ${countedLabel(item.count, "finding")}`,
          )}"><span class="status-dot ${attr(
            item.status,
          )}" aria-hidden="true"></span><span>${escapeHtml(
            item.label,
          )}</span><strong>${escapeHtml(item.count)}</strong></button>`,
      )
      .join("");
    const syntheticWarning = report.metadata.synthetic
      ? '<div class="synthetic-note"><strong>Synthetic demonstration.</strong> Every identifier and finding in this report is fabricated.</div>'
      : "";
    const priorityRows = report.priorities.map(priorityRow);
    const priorityLead = priorityRows.slice(0, 4).join("");
    const priorityRemaining = priorityRows.slice(4).join("");
    const coverage = report.coverage_matrix
      .map((item, index) => ({ item, index }))
      .filter(
        ({ item }) =>
          item.subscription_id || item.state !== "UNASSESSED",
      )
      .map(
        ({ item, index }) => `<tr><td>${escapeHtml(
          item.subscription_label || item.scope_label,
        )}</td><td>${escapeHtml(item.control)}</td><td>${badge(
          item.state,
        )}</td><td><button class="count-link" data-overview-target="governance-coverage" data-overview-value="${index}" data-overview-label="${attr(
          `${item.subscription_label || item.scope_label} / ${
            item.control
          }: ${item.successful_source_count} complete, ${
            item.incomplete_source_count
          } incomplete, ${item.coverage_gap_count} coverage gaps`,
        )}">${item.successful_source_count} complete · ${
          item.incomplete_source_count
        } incomplete · ${item.coverage_gap_count} gaps</button></td></tr>`,
      )
      .join("");
    const scopeSummary = scopeLabel();
    const resourceRows = inventorySummaryRows()
      .map(
        (item) => `<tr><td class="resource-family"><button class="copy-id resource-family-link" data-overview-target="inventory-family" data-overview-value="${attr(
          item.resource_family,
        )}" data-overview-label="${attr(
          `${item.resource_family}: open resource family`,
        )}">${escapeHtml(item.resource_family)}</button></td><td class="numeric-cell"><button class="count-link table-count" data-overview-target="inventory-family" data-overview-value="${attr(
          item.resource_family,
        )}" data-overview-label="${attr(
          `${item.resource_family}: ${item.resource_count} resources`,
        )}">${item.resource_count}</button></td><td class="numeric-cell"><button class="count-link table-count" data-overview-target="inventory-family-with-findings" data-overview-value="${attr(
          item.resource_family,
        )}" data-overview-label="${attr(
          `${item.resource_family}: ${item.resources_with_findings} resources with direct findings`,
        )}">${item.resources_with_findings}</button></td><td class="numeric-cell"><button class="count-link table-count" data-overview-target="inventory-family-findings" data-overview-value="${attr(
          item.resource_family,
        )}" data-overview-label="${attr(
          `${item.resource_family}: ${item.direct_finding_count} direct findings`,
        )}">${item.direct_finding_count}</button>${
          item.direct_finding_count
            ? ""
            : ' <span class="micro">— not a pass</span>'
        }</td></tr>`,
      )
      .join("");
    document.getElementById("view-overview").innerHTML =
      viewHeader(
        "Investigation overview",
        "Prioritize confirmed failures, unresolved evidence, and the next owner action.",
        '<button class="btn primary" data-view="findings">Open findings</button>',
      ) +
      `${syntheticWarning}<div class="overview-context-bar">
        <div class="context-primary"><span class="context-state ${attr(
          report.metadata.scan_state,
        )}">${escapeHtml(report.metadata.scan_state)}</span><strong>${escapeHtml(
          scopeSummary,
        )}</strong></div>
        <div class="context-secondary"><time datetime="${attr(
          report.metadata.generated_at,
        )}">${escapeHtml(
          formatUtcTimestamp(report.metadata.generated_at),
        )}</time><span>Restricted · local-only</span></div>
      </div>
      <section class="overview-section status-briefing">
        <div class="overview-section-heading"><div><h2>Finding distribution</h2><p><button class="overview-total-link" data-overview-target="findings-all" data-overview-label="${attr(
          `Open all ${countedLabel(distributionTotal, "finding")}`,
        )}">${escapeHtml(
          countedLabel(distributionTotal, "finding"),
        )}</button> assessed. Select a status to see its findings. This is not a score.</p></div></div>
        <div class="finding-distribution" role="img" aria-label="${attr(
          distributionLabel,
        )}">${distributionBar}</div>
        <div class="distribution-legend" aria-label="Finding status links">${distributionLegend}</div>
        <p class="status-guidance"><strong>FAIL</strong> is confirmed evidence. <strong>REVIEW</strong> needs owner confirmation and is not a confirmed incident. <strong>UNKNOWN</strong> means evidence is incomplete.</p>
      </section>
      <div class="brief-facts" aria-label="Scope, access, and evidence links">
        ${overviewFactLink(
          "Resource",
          summary.inventory_count ?? report.inventory.length,
          "assessed inventory",
          "inventory-all",
        )}
        ${overviewFactLink(
          "Principal",
          summary.unique_principal_count,
          "access review subjects",
          "access-category",
          "",
        )}
        ${overviewFactLink(
          "Coverage gap",
          summary.coverage_gap_count,
          "missing or incomplete evidence",
          "coverage-gaps",
          "",
          "unknown",
        )}
        ${overviewFactLink(
          "Historical denial",
          summary.historical_explicit_denial_count || 0,
          "recorded activity",
          "blocked-explicit",
          "HISTORICAL",
          "fail",
        )}
        ${overviewFactLink(
          "Scanner read denial",
          summary.scanner_explicit_denial_count || 0,
          "missing visibility",
          "blocked-explicit",
          "SCANNER_COVERAGE_GAP",
          "unknown",
        )}
      </div>
      <section class="overview-section priority-briefing">
        <div class="overview-section-heading"><div><h2>Priority actions</h2><p>Start with critical and high-priority actions. Select Investigate for evidence and next steps.</p></div></div>
        <div class="priority-list">${
          priorityLead ||
          '<div class="overview-empty subtle">No critical/high priorities.</div>'
        }</div>
        ${
          priorityRemaining
            ? `<details class="priority-more"><summary><span class="priority-more-closed">Show remaining ${countedLabel(
                priorityRows.length - 4,
                "priority group",
              )}</span><span class="priority-more-open">Hide remaining ${countedLabel(
                priorityRows.length - 4,
                "priority group",
              )}</span></summary><div>${priorityRemaining}</div></details>`
            : ""
        }
      </section>
      <section class="overview-section resource-summary"><div class="overview-section-heading"><h2>Resources in scope</h2><button class="count-link micro" data-overview-target="inventory-resource-groups" data-overview-label="${resourceGroupCount} distinct subscription and resource group paths">${resourceGroupCount} distinct subscription/resource-group paths</button></div>
        <div class="table-wrap table-flush overview-table"><table><thead><tr><th>Resource family</th><th class="numeric-cell">Resources</th><th class="numeric-cell">With direct findings</th><th class="numeric-cell">Direct findings</th></tr></thead><tbody>${
          resourceRows ||
          '<tr><td colspan="4">No inventory evidence was retained. This is not an empty-environment conclusion.</td></tr>'
        }</tbody></table></div>
        <p class="overview-section-note">Counts use normalized ARM resource IDs. Tenant/subscription findings are not copied onto every resource. <button class="directional-link" id="overview-unlinked-findings">Open ${
          report.findings.length - inventoryLinkedFindingIds().size
        } wider / unlinked findings <span aria-hidden="true">→</span></button></p>
      </section>
      <section class="overview-section privilege-section"><div class="overview-section-heading"><div><h2>Privilege path</h2><p>Management access evidence remains separate from finding status and permission use.</p></div><button class="directional-link" data-view="access">Review access <span aria-hidden="true">→</span></button></div>
          <dl class="privilege-facts">
            <div><dt>Inherited critical grants</dt><dd><button class="count-link CRITICAL" data-overview-target="access-critical" data-overview-value="inherited" data-overview-label="${inheritedCritical} inherited critical RBAC findings">${inheritedCritical}</button></dd></div>
            <div><dt>Direct critical grants</dt><dd><button class="count-link CRITICAL" data-overview-target="access-critical" data-overview-value="direct" data-overview-label="${directCritical} direct subscription critical RBAC findings">${directCritical}</button></dd></div>
            <div><dt>${humanPrincipals === 1 ? "Human principal" : "Human principals"}</dt><dd><button class="count-link" data-overview-target="access-category" data-overview-value="human" data-overview-label="${countedLabel(humanPrincipals, "human principal access review")}">${humanPrincipals}</button></dd></div>
            <div><dt>${workloadPrincipals === 1 ? "Workload principal" : "Workload principals"}</dt><dd><button class="count-link" data-overview-target="access-category" data-overview-value="workload" data-overview-label="${countedLabel(workloadPrincipals, "workload principal access review")}">${workloadPrincipals}</button></dd></div>
          </dl>
          <p class="overview-section-note">Inherited counts use each observed assignment source scope; role potential is not proof of use.</p>
      </section>
      <section class="overview-section coverage-section"><div class="overview-section-heading"><div><h2>Coverage at a glance</h2><p>Complete, incomplete, and missing reads for each assessed scope.</p></div><button class="directional-link" data-view="governance">Open evidence <span aria-hidden="true">→</span></button></div>
        <div class="table-wrap table-flush overview-table"><table><thead><tr><th>Scope</th><th>Control</th><th>State</th><th>Evidence</th></tr></thead><tbody>${coverage}</tbody></table></div>
      </section>`;
    bindCommon(document.getElementById("view-overview"));
    document.querySelectorAll("[data-priority-index]").forEach((button) => {
      button.addEventListener("click", () => {
        const priority = report.priorities[Number(button.dataset.priorityIndex)];
        state.overviewContext = {
          view: "findings",
          label: `Priority: ${priority?.control || "selected findings"}`,
        };
        state.query = "";
        state.relatedIds = new Set(priority?.finding_ids || []);
        state.excludedRelatedIds = null;
        state.statuses.clear();
        state.severities.clear();
        state.scopes.clear();
        state.scopeQuery = "";
        state.sort = "priority";
        state.control = "";
        state.findingPage = 1;
        setView("findings");
      });
    });
    document
      .querySelectorAll("[data-priority-assets-index]")
      .forEach((button) => {
        button.addEventListener("click", () =>
          openPriorityAssets(
            report.priorities[
              Number(button.dataset.priorityAssetsIndex)
            ],
          ),
        );
      });
    document
      .getElementById("overview-unlinked-findings")
      ?.addEventListener("click", () => openWiderFindings());
  }

  function filteredFindings() {
    const query = state.query.trim().toLowerCase();
    const rows = report.findings.filter((finding) => {
      const scopeMatch =
        !state.scopes.size ||
        [...findingSubscriptionIds(finding)].some((id) => state.scopes.has(id));
      return (
        matchesSearch(finding, query) &&
        (!state.statuses.size || state.statuses.has(finding.status)) &&
        (!state.severities.size || state.severities.has(finding.severity)) &&
        (!state.control || finding.control === state.control) &&
        scopeMatch &&
        (!state.relatedIds || state.relatedIds.has(finding.finding_id)) &&
        (!state.excludedRelatedIds ||
          !state.excludedRelatedIds.has(finding.finding_id))
      );
    });
    return [...rows].sort((left, right) => {
      if (state.sort === "title") return left.title.localeCompare(right.title);
      if (state.sort === "control")
        return left.control.localeCompare(right.control) || left.title.localeCompare(right.title);
      if (state.sort === "scope") return String(left.scope).localeCompare(String(right.scope));
      return (
        statusRank[left.status] - statusRank[right.status] ||
        severityRank[left.severity] - severityRank[right.severity] ||
        left.control.localeCompare(right.control)
      );
    });
  }

  function chipGroup(values, selected, key) {
    return values
      .map(
        (value) => `<button class="chip filter-chip ${attr(value)} ${
          selected.has(value) ? "active" : ""
        }" data-chip-key="${key}" data-chip-value="${attr(
          value,
        )}" aria-pressed="${selected.has(value)}"><span class="chip-check" aria-hidden="true">✓</span>${escapeHtml(
          value.replaceAll("_", " "),
        )}</button>`,
      )
      .join("");
  }

  function findingFilterTokens() {
    const tokens = [];
    if (state.query)
      tokens.push({ kind: "query", label: `Search: ${state.query}` });
    [...state.statuses].forEach((value) =>
      tokens.push({ kind: "status", value, label: `Status: ${value.replaceAll("_", " ")}` }),
    );
    [...state.severities].forEach((value) =>
      tokens.push({ kind: "severity", value, label: `Severity: ${value}` }),
    );
    if (state.control)
      tokens.push({ kind: "control", value: state.control, label: `Control: ${state.control}` });
    if (state.sort !== "priority")
      tokens.push({
        kind: "sort",
        value: state.sort,
        label: `Sort: ${state.sort.replaceAll("-", " ")}`,
      });
    if (state.scopes.size)
      tokens.push({
        kind: "scope",
        label:
          state.scopes.size === 1
            ? `Subscription: ${subscriptionLabel([...state.scopes][0])}`
            : `Subscriptions: ${state.scopes.size} of ${distinctSubscriptions.length}`,
      });
    if (state.relatedIds)
      tokens.push({
        kind: "related",
        label: `Related findings: ${state.relatedIds.size}`,
      });
    if (state.excludedRelatedIds)
      tokens.push({
        kind: "excluded",
        label: `Wider / unlinked findings: ${
          report.findings.length - state.excludedRelatedIds.size
        }`,
      });
    return tokens;
  }

  function scopeSelectionLabel() {
    return state.scopes.size
      ? `${state.scopes.size} of ${distinctSubscriptions.length} subscriptions`
      : "All scopes";
  }

  function scopeSelectionNote() {
    return state.scopes.size
      ? "Includes findings linked to the selected subscriptions, including inherited findings; unlinked findings are excluded."
      : "Includes every finding, including unlinked tenant/shared findings.";
  }

  function scopeOptionsHtml() {
    const query = state.scopeQuery.toLowerCase();
    const subscriptions = distinctSubscriptions.filter((subscription) =>
      `${subscription.displayName} ${subscription.subscriptionId}`.toLowerCase().includes(query),
    );
    if (!subscriptions.length)
      return '<div class="scope-empty">No subscriptions match this search.</div>';
    return subscriptions
      .map(
        (subscription) => `<label class="subscription-option ${
          state.scopes.has(subscription.subscriptionId) ? "selected" : ""
        }"><input type="checkbox" data-scope-id="${attr(
          subscription.subscriptionId,
        )}" ${state.scopes.has(subscription.subscriptionId) ? "checked" : ""}>
          <span><strong>${escapeHtml(
            subscription.displayName || subscription.displayLabel || "Unnamed subscription",
          )}</strong><code>${escapeHtml(subscription.subscriptionId)}</code></span>
        </label>`,
      )
      .join("");
  }

  function renderScopePicker() {
    return `<details class="subscription-filter" id="scope-picker">
      <summary><span class="summary-label">Scope</span><strong id="scope-summary">${escapeHtml(
        scopeSelectionLabel(),
      )}</strong></summary>
      <div class="subscription-menu">
        <p id="scope-selection-note" class="micro">${escapeHtml(scopeSelectionNote())}</p>
        <div class="field"><label for="scope-search">Find a subscription</label><input type="search" id="scope-search" value="${attr(
          state.scopeQuery,
        )}" placeholder="Name or subscription ID" autocomplete="off"></div>
        <div class="scope-actions">
          <button class="btn small" id="scope-select-all" type="button">Select all subscriptions</button>
          <button class="btn small" id="scope-clear" type="button">Use all scopes</button>
          <span class="micro" id="scope-option-count"></span>
        </div>
        <div id="scope-options" class="scope-options">
          ${scopeOptionsHtml()}
        </div>
      </div>
    </details>`;
  }

  function bindScopeOptions() {
    document.querySelectorAll("#scope-options [data-scope-id]").forEach((checkbox) => {
      checkbox.addEventListener("change", () => {
        checkbox.checked
          ? state.scopes.add(checkbox.dataset.scopeId)
          : state.scopes.delete(checkbox.dataset.scopeId);
        checkbox.closest(".subscription-option")?.classList.toggle("selected", checkbox.checked);
        state.findingPage = 1;
        updateFindingFilterUi();
        renderFindingResults();
      });
    });
  }

  function renderScopeOptions() {
    const options = document.getElementById("scope-options");
    if (!options) return;
    options.innerHTML = scopeOptionsHtml();
    const query = state.scopeQuery.toLowerCase();
    const visibleCount = distinctSubscriptions.filter((subscription) =>
      `${subscription.displayName} ${subscription.subscriptionId}`.toLowerCase().includes(query),
    ).length;
    const count = document.getElementById("scope-option-count");
    if (count)
      count.textContent = `${visibleCount} of ${distinctSubscriptions.length} shown`;
    bindScopeOptions();
  }

  function renderFindings() {
    const controls = [...new Set(report.findings.map((finding) => finding.control))].sort();
    document.getElementById("view-findings").innerHTML =
      viewHeader(
        "Findings",
        "Filters and exports apply to all matches; only the current page is rendered.",
        '<button class="btn" data-export-filtered="json">Filtered JSON</button><button class="btn" data-export-filtered="csv">Filtered CSV</button><button class="btn" id="copy-filtered">Copy filtered</button>',
      ) +
      `${overviewBanner("findings")}<section class="filter-shell" aria-label="Findings filters">
        <div class="filter-shell-head">
          <div><h2>Filter findings</h2><p id="finding-match-summary" class="filter-match" role="status" aria-live="polite"></p></div>
          <button class="btn small filter-reset" id="reset-filters" type="button">Reset all filters</button>
        </div>
        <div class="findings-primary-filters">
          <div class="field filter-search"><label for="finding-search">Search findings</label><input type="search" id="finding-search" value="${attr(
            state.query,
          )}" placeholder="Asset, role, control, reason, ID…" autocomplete="off"></div>
          ${renderScopePicker()}
          <div class="field"><label for="control-filter">Control</label><select id="control-filter"><option value="">All controls</option>${controls
            .map(
              (control) =>
                `<option ${state.control === control ? "selected" : ""}>${escapeHtml(
                  control,
                )}</option>`,
            )
            .join("")}</select></div>
          <div class="field"><label for="sort-filter">Sort results</label><select id="sort-filter">
            <option value="priority" ${state.sort === "priority" ? "selected" : ""}>Priority</option>
            <option value="title" ${state.sort === "title" ? "selected" : ""}>Title</option>
            <option value="control" ${state.sort === "control" ? "selected" : ""}>Control</option>
            <option value="scope" ${state.sort === "scope" ? "selected" : ""}>Scope</option>
          </select></div>
        </div>
        <div class="findings-facet-row">
          <fieldset class="filter-group"><legend>Status</legend><div class="chip-row" aria-label="Status filters">${chipGroup(
            ["FAIL", "UNKNOWN", "REVIEW", "PASS", "NOT_APPLICABLE"],
            state.statuses,
            "status",
          )}</div></fieldset>
          <fieldset class="filter-group"><legend>Severity</legend><div class="chip-row" aria-label="Severity filters">${chipGroup(
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            state.severities,
            "severity",
          )}</div></fieldset>
        </div>
        <div class="applied-filter-row"><span class="micro">Applied filters</span><div class="active-filters" id="finding-active-filters"></div></div>
      </section>
      <div id="finding-results"></div>`;
    bindFindingControls();
    updateFindingFilterUi();
    renderFindingResults();
    bindCommon(
      document
        .getElementById("view-findings")
        .querySelector(".overview-context"),
    );
  }

  function updateFindingFilterUi() {
    const tokens = findingFilterTokens();
    const activeFilters = document.getElementById("finding-active-filters");
    if (activeFilters) {
      activeFilters.innerHTML = tokens.length
        ? tokens
            .map(
              (token) => `<button class="applied-filter" type="button" data-remove-filter="${attr(
                token.kind,
              )}" data-filter-value="${attr(
                token.value || "",
              )}" aria-label="Remove ${attr(token.label)}"><span>${escapeHtml(
                token.label,
              )}</span><span aria-hidden="true">×</span></button>`,
            )
            .join("")
        : '<span class="micro">None — showing all scopes and statuses</span>';
      activeFilters.querySelectorAll("[data-remove-filter]").forEach((button) => {
        button.addEventListener("click", () => {
          removeFindingFilter(button.dataset.removeFilter, button.dataset.filterValue);
        });
      });
    }
    const summary = document.getElementById("scope-summary");
    if (summary) summary.textContent = scopeSelectionLabel();
    const note = document.getElementById("scope-selection-note");
    if (note) note.textContent = scopeSelectionNote();
    const reset = document.getElementById("reset-filters");
    if (reset) reset.disabled = !tokens.length;
    document.querySelectorAll("[data-chip-key]").forEach((button) => {
      const selected =
        button.dataset.chipKey === "status" ? state.statuses : state.severities;
      const active = selected.has(button.dataset.chipValue);
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", String(active));
    });
    document.querySelectorAll("#scope-options [data-scope-id]").forEach((checkbox) => {
      checkbox.checked = state.scopes.has(checkbox.dataset.scopeId);
      checkbox.closest(".subscription-option")?.classList.toggle("selected", checkbox.checked);
    });
    const search = document.getElementById("finding-search");
    if (search && search.value !== state.query) search.value = state.query;
    const control = document.getElementById("control-filter");
    if (control && control.value !== state.control) control.value = state.control;
    const sort = document.getElementById("sort-filter");
    if (sort && sort.value !== state.sort) sort.value = state.sort;
  }

  function removeFindingFilter(kind, value) {
    const focusSelector =
      kind === "query"
        ? "#finding-search"
        : kind === "status"
          ? `[data-chip-key="status"][data-chip-value="${value}"]`
          : kind === "severity"
            ? `[data-chip-key="severity"][data-chip-value="${value}"]`
            : kind === "control"
              ? "#control-filter"
              : kind === "sort"
                ? "#sort-filter"
                : kind === "scope"
                  ? "#scope-picker > summary"
                  : "#reset-filters";
    if (kind === "query") state.query = "";
    if (kind === "status") state.statuses.delete(value);
    if (kind === "severity") state.severities.delete(value);
    if (kind === "control") state.control = "";
    if (kind === "scope") state.scopes.clear();
    if (kind === "sort") state.sort = "priority";
    if (kind === "related") state.relatedIds = null;
    if (kind === "excluded") state.excludedRelatedIds = null;
    state.findingPage = 1;
    updateFindingFilterUi();
    renderFindingResults();
    document.querySelector(focusSelector)?.focus();
  }

  function findingTaskSummary(finding) {
    const guidance = finding.guidance || {};
    const result =
      guidance.concrete_result ||
      guidance.what_was_observed ||
      finding.evidence?.[0]?.summary ||
      finding.title;
    const firstAction =
      guidance.first_action ||
      (guidance.next_steps || [])[0] ||
      finding.recommendation;
    return `<div><strong>${escapeHtml(
      guidance.disposition || "Review finding",
    )}</strong>${
      guidance.manual_checklist
        ? ' <span class="badge REVIEW">standard checklist</span>'
        : ""
    }</div><p><strong>Result:</strong> ${escapeHtml(
      result,
    )}</p><p><strong>First action:</strong> ${escapeHtml(
      firstAction,
    )}</p><span class="micro"><strong>Owner:</strong> ${escapeHtml(
      guidance.suggested_owner ||
        guidance.responsible_role ||
        "Named control owner",
    )} · <strong>Inspect:</strong> ${escapeHtml(
      guidance.inspect_destination ||
        guidance.where_to_go ||
        "Named scope and evidence source",
    )}</span>`;
  }

  function findingAffectedLabel(finding) {
    const resourceId = finding.resource_id || finding.scope;
    const inventoryItem = itemIndexes.inventory?.get(
      normalizeArmId(resourceId),
    );
    if (inventoryItem?.name) return inventoryItem.name;
    const parts = String(finding.scope || "")
      .split("/")
      .filter(Boolean);
    if (parts.length > 1 && parts[0].toLowerCase() !== "tenants")
      return parts[parts.length - 1];
    return finding.subscription_name || "Tenant/shared scope";
  }

  function guidanceContextHtml(context = {}) {
    const rows = Object.entries(context)
      .filter(([, value]) => value !== null && value !== undefined && value !== "")
      .map(
        ([label, value]) =>
          `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(
            Array.isArray(value)
              ? value
                  .map((item) =>
                    typeof item === "object"
                      ? JSON.stringify(item)
                      : String(item),
                  )
                  .join(", ")
              : typeof value === "object"
                ? JSON.stringify(value)
                : value,
          )}</dd></div>`,
      )
      .join("");
    return rows
      ? `<dl class="kvs evidence-context">${rows}</dl>`
      : "";
  }

  function renderFindingResults() {
    const root = document.getElementById("finding-results");
    if (!root) return;
    const all = filteredFindings();
    const page = pageData(all, state.findingPage);
    state.findingPage = page.page;
    const list = page.rows
      .map(
        (finding) => `<article class="finding">
          <label class="finding-check-target"><input class="finding-check" type="checkbox" aria-label="Add ${attr(
            finding.title,
          )} to review" data-review-kind="finding" data-review-id="${attr(
            finding.finding_id,
          )}" ${state.review.has(reviewKey("finding", finding.finding_id)) ? "checked" : ""}><span class="sr-only">Select ${escapeHtml(
            finding.title,
          )} for Review</span></label>
          <div>${badge(finding.status)}<br><span class="${attr(
            finding.severity,
          )}">${escapeHtml(finding.severity)}</span></div>
          <div><p class="micro">${escapeHtml(
            finding.control,
          )}</p><h3>${escapeHtml(finding.title)}</h3></div>
          <div class="scope-cell"><span class="micro">Affected resource / scope</span><strong>${escapeHtml(
            findingAffectedLabel(finding),
          )}</strong><p><code>${escapeHtml(
            finding.scope,
          )}</code></p><span class="micro"><strong>Checked:</strong> ${escapeHtml(
            finding.guidance?.what_was_checked ||
              finding.evidence?.[0]?.source ||
              "Open details for the evidence source",
          )}</span></div>
          <div class="action-cell">${findingTaskSummary(finding)}</div>
          <button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
            finding.finding_id,
          )}">Details</button>
        </article>`,
      )
      .join("");
    const from = all.length ? page.start + 1 : 0;
    const to = page.start + page.rows.length;
    const matchSummary = document.getElementById("finding-match-summary");
    if (matchSummary)
      matchSummary.textContent = `${all.length} of ${
        report.findings.length
      } findings · ${scopeSelectionLabel()}`;
    root.innerHTML = `<div class="resultbar findings-result-summary">
        <div><strong>${from}-${to}</strong> shown on this page · <strong>${
          all.length
        }</strong> matched</div>
        <div><strong id="finding-review-count">${state.review.size}</strong> review items</div>
      </div>
      <div class="resultbar">
        <div class="result-actions">
          <button class="btn small" id="select-page">Select this page (${page.rows.length})</button>
          <button class="btn small" id="select-all-matches">Select all matches (${all.length})</button>
        </div>
        ${pager("finding", all.length, page.page, page.pages)}
      </div>
      ${
        all.length
          ? `<div class="finding-list">${list}</div>`
          : '<div class="no-results"><h2>No findings match</h2><p>Clear one or more filters to recover the result set.</p><button class="btn primary" id="no-results-reset">Clear all filters and show results</button></div>'
      }`;
    root.querySelector("#select-page")?.addEventListener("click", () => {
      page.rows.forEach((finding) =>
        state.review.set(reviewKey("finding", finding.finding_id), {
          kind: "finding",
          id: finding.finding_id,
        }),
      );
      updateReviewCounts();
      renderFindingResults();
      showToast(`Selected ${page.rows.length} page items`);
    });
    root.querySelector("#select-all-matches")?.addEventListener("click", () => {
      all.forEach((finding) =>
        state.review.set(reviewKey("finding", finding.finding_id), {
          kind: "finding",
          id: finding.finding_id,
        }),
      );
      updateReviewCounts();
      renderFindingResults();
      showToast(`Selected ${all.length} matched items`);
    });
    root.querySelector("#no-results-reset")?.addEventListener("click", resetFindingFilters);
    root.querySelectorAll('[data-review-kind="finding"]').forEach((checkbox) => {
      checkbox.addEventListener("change", () =>
        toggleReview("finding", checkbox.dataset.reviewId, checkbox.checked),
      );
    });
    bindPager(root, "finding", renderFindingResults);
    bindCommon(root);
  }

  function resetFindingFilters() {
    resetFindingFilterState();
    const scopeSearch = document.getElementById("scope-search");
    if (scopeSearch) scopeSearch.value = "";
    renderScopeOptions();
    updateFindingFilterUi();
    renderFindingResults();
  }

  function bindScopePickerDismissal() {
    if (scopeDismissBound) return;
    scopeDismissBound = true;
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      const picker = document.getElementById("scope-picker");
      if (!picker?.open) return;
      picker.open = false;
      event.preventDefault();
      picker.querySelector("summary")?.focus();
    });
    document.addEventListener("click", (event) => {
      const picker = document.getElementById("scope-picker");
      if (picker?.open && !picker.contains(event.target))
        picker.open = false;
    });
    document.addEventListener("focusin", (event) => {
      const picker = document.getElementById("scope-picker");
      if (picker?.open && !picker.contains(event.target))
        picker.open = false;
    });
  }

  function bindFindingControls() {
    const root = document.getElementById("view-findings");
    root.querySelector("#finding-search")?.addEventListener("input", (event) => {
      state.query = event.target.value;
      state.findingPage = 1;
      updateFindingFilterUi();
      renderFindingResults();
    });
    root.querySelector("#control-filter")?.addEventListener("change", (event) => {
      state.control = event.target.value;
      state.findingPage = 1;
      updateFindingFilterUi();
      renderFindingResults();
    });
    root.querySelector("#sort-filter")?.addEventListener("change", (event) => {
      state.sort = event.target.value;
      state.findingPage = 1;
      updateFindingFilterUi();
      renderFindingResults();
    });
    root.querySelector("#reset-filters")?.addEventListener("click", resetFindingFilters);
    root.querySelector("#scope-search")?.addEventListener("input", (event) => {
      state.scopeQuery = event.target.value;
      renderScopeOptions();
    });
    root.querySelector("#scope-select-all")?.addEventListener("click", () => {
      distinctSubscriptions.forEach((subscription) =>
        state.scopes.add(subscription.subscriptionId),
      );
      state.findingPage = 1;
      renderScopeOptions();
      updateFindingFilterUi();
      renderFindingResults();
    });
    root.querySelector("#scope-clear")?.addEventListener("click", () => {
      state.scopes.clear();
      state.findingPage = 1;
      renderScopeOptions();
      updateFindingFilterUi();
      renderFindingResults();
    });
    bindScopeOptions();
    root.querySelectorAll("[data-chip-key]").forEach((button) => {
      button.addEventListener("click", () => {
        const selected = button.dataset.chipKey === "status" ? state.statuses : state.severities;
        selected.has(button.dataset.chipValue)
          ? selected.delete(button.dataset.chipValue)
          : selected.add(button.dataset.chipValue);
        state.findingPage = 1;
        updateFindingFilterUi();
        renderFindingResults();
      });
    });
    root.querySelectorAll("[data-export-filtered]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          filteredFindings(),
          `aixsec-filtered-findings.${button.dataset.exportFiltered}`,
          button.dataset.exportFiltered,
        ),
      );
    });
    root
      .querySelector("#copy-filtered")
      ?.addEventListener("click", () => copyText(JSON.stringify(filteredFindings(), null, 2)));
    bindScopePickerDismissal();
    renderScopeOptions();
  }

  function filteredPolicyDecisions() {
    const query = state.policyQuery.trim().toLowerCase();
    return report.policy_decisions.filter((decision) => {
      return (
        matchesSearch(decision, query) &&
        (!state.policyState || decision.decision_state === state.policyState) &&
        (!state.policyCategory || decision.category === state.policyCategory) &&
        (!state.policyScope || decision.subscription_id === state.policyScope)
      );
    });
  }

  function policyDecisionMeta(stateValue) {
    const states = {
      CONFIGURED_UNIVERSAL_DENY: {
        label: "Broad deny configured",
        explanation:
          "Readable policy semantics suggest this new-deployment scenario is denied across the applicable scope, subject to exceptions and enforcement mode.",
      },
      CONFIGURED_TARGETED_DENY: {
        label: "Targeted deny configured",
        explanation:
          "A deny appears targeted to this scenario or selected values; inspect parameters, selectors, scope, and exceptions.",
      },
      CONFIGURED_DENY: {
        label: "Deny configured",
        explanation:
          "Readable metadata contains an applicable deny, but the result is still an inferred create-time decision rather than a tested request.",
      },
      CONFIGURED_DENY_ALL_MODELS: {
        label: "Deny blocks all model options",
        explanation:
          "The retained model restriction appears to deny every evaluated model option; review the allowed baseline before deployment.",
      },
      CONFIGURED_RESTRICTIVE_DENY: {
        label: "Restrictive deny configured",
        explanation:
          "A deny restricts the allowed model or configuration set without necessarily blocking every option.",
      },
      CONFIGURED_TARGETED_OR_CONDITIONAL_DENY: {
        label: "Conditional or targeted deny",
        explanation:
          "A deny is present but depends on conditions, parameters, selectors, or a narrower target.",
      },
      CONFIGURED_TARGETED_OR_CONDITIONAL: {
        label: "Targeted or conditional control",
        explanation:
          "A control is configured for selected conditions or values; it is not a broad deny conclusion.",
      },
      CONFIGURED_DENY_EXEMPTIONS_UNREADABLE: {
        label: "Deny configured; exceptions unreadable",
        explanation:
          "A deny is visible, but unreadable exemptions prevent a complete effective-decision conclusion.",
      },
      DENY_AND_MODIFY_CONFIGURED: {
        label: "Deny and Modify overlap; outcome needs review",
        explanation:
          "Modify is evaluated before Deny and can change the request so Deny no longer applies. Compare both assignments, parameters, scope, and exceptions; AIxSec does not claim a tested outcome.",
      },
      DENY_EFFECT_WITH_NO_RESTRICTION: {
        label: "Deny effect does not restrict this scenario",
        explanation:
          "A deny effect exists, but its condition/allowed values do not restrict the evaluated scenario.",
      },
      NON_BLOCKING_CONTROL_ONLY: {
        label: "Only non-blocking controls found",
        explanation:
          "Readable applicable controls are Audit, Modify, DeployIfNotExists, or another non-blocking effect—not a deny.",
      },
      CONFIGURED_NON_BLOCKING: {
        label: "Configured control is non-blocking",
        explanation:
          "The configured effect records or modifies posture but does not deny the evaluated new deployment.",
      },
      CONFIGURED_NOT_ENFORCED: {
        label: "Configured but not enforced",
        explanation:
          "The assignment is disabled or DoNotEnforce, so the configured effect is not treated as an enforced deny.",
      },
      NO_DENY_EVIDENCE: {
        label: "No applicable deny found",
        explanation:
          "The readable policy set did not establish an applicable deny. This is not proof that the operator had every parent-scope read.",
      },
      NO_RESTRICTIVE_DENY_EVIDENCE: {
        label: "No restrictive deny found",
        explanation:
          "The readable model-policy evidence did not establish a restrictive deny for the scenario.",
      },
      NO_EVIDENCE_OPTIONAL_CONTROL: {
        label: "Optional supporting control not found",
        explanation:
          "No readable evidence was found for this optional supporting policy; absence is not a recorded failure or denial.",
      },
      UNKNOWN_PARTIAL_EVIDENCE: {
        label: "Policy evidence incomplete",
        explanation:
          "Partial or unreadable policy evidence prevents a reliable create-time decision.",
      },
      UNKNOWN_EFFECT_OVERRIDE: {
        label: "Policy effect override unresolved",
        explanation:
          "An effect override was malformed, unreadable, or could not be tied to this initiative member and resource location. Inspect the assignment override, policyDefinitionReferenceId, resourceLocation selector, and effective effect.",
      },
      CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT: {
        label: "Effect override is scoped or conditional",
        explanation:
          "The configured effect applies only to selected initiative members, resource locations, or selector conditions. Inspect the affected member/location and do not treat it as a universal effect.",
      },
      SUPPORTING_EVIDENCE: {
        label: "Supporting evidence only",
        explanation:
          "This row provides supporting configuration context and is not itself a deny decision.",
      },
    };
    if (states[stateValue]) return states[stateValue];
    return {
      label: String(stateValue || "Unreported policy outcome")
        .toLowerCase()
        .replaceAll("_", " ")
        .replace(/^\w/, (value) => value.toUpperCase()),
      explanation:
        "Review the raw decision state and complete trace; AIxSec has no specialized plain-language mapping for this value.",
    };
  }

  function renderPolicies() {
    const states = [...new Set(report.policy_decisions.map((item) => item.decision_state))].sort();
    const categories = [...new Set(report.policy_decisions.map((item) => item.category))].sort();
    document.getElementById("view-policies").innerHTML =
      viewHeader(
        "Policies and guardrails",
        "Separate current resource posture, existing compliance state, and inferred create-time prevention. A configured Deny is not recorded as an observed denial.",
        '<button class="btn" data-export-policies="json">Filtered JSON</button><button class="btn" data-export-policies="csv">Filtered CSV</button>',
      ) +
      `<div class="warning"><strong>Decision rule:</strong> Policy traces use exact assignment, definition or initiative member, effective parameters/effect, enforcement mode, selectors, exclusions, exemptions, and readable PolicyResources state. No deployment test or arbitrary expression execution occurs.</div>
      <div class="toolbar filter-toolbar">
        <div class="field"><label for="policy-search">Search scenarios, assignment IDs, effects or parameters</label><input id="policy-search" value="${attr(
          state.policyQuery,
        )}"></div>
        <div class="field"><label for="policy-state">What does the policy do?</label><select id="policy-state" aria-describedby="policy-state-help"><option value="">All inferred outcomes</option>${states
          .map(
            (value) =>
              `<option value="${attr(value)}" ${
                state.policyState === value ? "selected" : ""
              }>${escapeHtml(policyDecisionMeta(value).label)}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="policy-category">Category</label><select id="policy-category"><option value="">All categories</option>${categories
          .map(
            (value) =>
              `<option ${state.policyCategory === value ? "selected" : ""}>${escapeHtml(
                value,
              )}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="policy-scope">Subscription</label><select id="policy-scope"><option value="">All subscriptions</option>${distinctSubscriptions
          .map(
            (subscription) =>
              `<option value="${attr(subscription.subscriptionId)}" ${
                state.policyScope === subscription.subscriptionId ? "selected" : ""
              }>${escapeHtml(subscription.displayLabel)}</option>`,
          )
          .join("")}</select></div>
        <button class="btn filter-reset" id="policy-reset">Reset filters</button>
      </div>
      <p class="filter-help" id="policy-state-help">${escapeHtml(
        state.policyState
          ? policyDecisionMeta(state.policyState).explanation
          : "Narrows scenarios by the inferred behavior of policy configuration for a new deployment. It does not describe current resources, prove a request was tested, or record a historical denial.",
      )}</p>
      <div id="policy-results"></div>`;
    const root = document.getElementById("view-policies");
    const update = () => {
      state.policyPage = 1;
      renderPolicyResults();
    };
    root.querySelector("#policy-search")?.addEventListener("input", (event) => {
      state.policyQuery = event.target.value;
      update();
    });
    root.querySelector("#policy-state")?.addEventListener("change", (event) => {
      state.policyState = event.target.value;
      const help = root.querySelector("#policy-state-help");
      if (help)
        help.textContent = state.policyState
          ? policyDecisionMeta(state.policyState).explanation
          : "Narrows scenarios by the inferred behavior of policy configuration for a new deployment. It does not describe current resources, prove a request was tested, or record a historical denial.";
      update();
    });
    root.querySelector("#policy-category")?.addEventListener("change", (event) => {
      state.policyCategory = event.target.value;
      update();
    });
    root.querySelector("#policy-scope")?.addEventListener("change", (event) => {
      state.policyScope = event.target.value;
      update();
    });
    root.querySelector("#policy-reset")?.addEventListener("click", () => {
      state.policyQuery = "";
      state.policyState = "";
      state.policyCategory = "";
      state.policyScope = "";
      state.policyPage = 1;
      renderPolicies();
    });
    root.querySelectorAll("[data-export-policies]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          filteredPolicyDecisions(),
          `aixsec-policy-decisions.${button.dataset.exportPolicies}`,
          button.dataset.exportPolicies,
        ),
      );
    });
    renderPolicyResults();
  }

  function renderPolicyResults() {
    const root = document.getElementById("policy-results");
    if (!root) return;
    const all = filteredPolicyDecisions();
    const page = pageData(all, state.policyPage);
    state.policyPage = page.page;
    const cards = page.rows
      .map((decision) => {
        const posture = decision.current_posture || {};
        const postureText = [
          posture.unrestricted_public != null
            ? `${posture.unrestricted_public} unrestricted public`
            : null,
          posture.selected_networks != null ? `${posture.selected_networks} selected networks` : null,
          posture.public_disabled != null ? `${posture.public_disabled} public disabled` : null,
          posture.unresolved != null ? `${posture.unresolved} unresolved` : null,
        ]
          .filter(Boolean)
          .join(" · ");
        const outcome = policyDecisionMeta(
          decision.decision_state,
        );
        const exceptions = (decision.traces || []).reduce(
          (count, trace) =>
            count +
            (trace.exemptions || []).filter(
              (exemption) => exemption.applies_to_member && !exemption.expired,
            ).length,
          0,
        );
        return `<article class="item-card">
          <div>${badge(decision.status)} <span class="${attr(
            decision.severity,
          )}">${escapeHtml(decision.severity)}</span></div>
          <h3>${escapeHtml(decision.title)}</h3>
          <p class="micro">${escapeHtml(
            decision.subscription_name || subscriptionLabel(decision.subscription_id),
          )} · ${escapeHtml(decision.category)}</p>
          <p><strong>What the policy suggests for a new deployment:</strong> ${escapeHtml(
            outcome.label,
          )}</p>
          <p class="micro">${escapeHtml(outcome.explanation)}</p>
          <p><strong>Current resource posture:</strong> ${escapeHtml(
            postureText || "No existing-resource posture in this scenario.",
          )}</p>
          <p>${escapeHtml(decision.conclusion)}</p>
          <div class="kvs">
            <div><dt>Independent policy traces</dt><dd>${
              (decision.traces || []).length
            }</dd></div>
            <div><dt>Active matching exemptions</dt><dd>${exceptions}</dd></div>
            <div><dt>Policy state rows</dt><dd>${
              (decision.policy_state_evidence || []).length
            }</dd></div>
            <div><dt>Live deployment tested</dt><dd>No</dd></div>
          </div>
          <p><strong>Next step:</strong> ${escapeHtml(decision.action)}</p>
          <p><strong>Verify:</strong> ${escapeHtml(
            decision.verify ||
              "Review the complete trace and confirm the outcome through the approved policy workflow.",
          )}</p>
          <button class="btn small" data-detail-kind="policy" data-detail-id="${attr(
            decision.decision_id,
          )}">Trace</button>
          <button class="btn small" data-review-kind="policy" data-review-id="${attr(
            decision.decision_id,
          )}">Add to review</button>
        </article>`;
      })
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${
      all.length
    }</strong> matched decisions · showing ${all.length ? page.start + 1 : 0}-${
      page.start + page.rows.length
    }</span><div class="result-actions"><button class="btn small" id="policy-select-page">Select this page (${page.rows.length})</button><button class="btn small" id="policy-select-all">Select all matches (${all.length})</button></div>${pager(
      "policy",
      all.length,
      page.page,
      page.pages,
    )}</div>
      <div class="cards">${
        cards ||
        '<div class="no-results"><h2>No policy decisions match</h2><p>Reset the policy filters to recover the result set.</p></div>'
      }</div>`;
    root.querySelector("#policy-select-page")?.addEventListener("click", () => {
      page.rows.forEach((item) =>
        state.review.set(reviewKey("policy", item.decision_id), {
          kind: "policy",
          id: item.decision_id,
        }),
      );
      updateReviewCounts();
      renderPolicyResults();
      showToast(`Selected ${page.rows.length} policy decisions`);
    });
    root.querySelector("#policy-select-all")?.addEventListener("click", () => {
      all.forEach((item) =>
        state.review.set(reviewKey("policy", item.decision_id), {
          kind: "policy",
          id: item.decision_id,
        }),
      );
      updateReviewCounts();
      renderPolicyResults();
      showToast(`Selected ${all.length} matched policy decisions`);
    });
    bindPager(root, "policy", renderPolicyResults);
    bindCommon(root);
  }

  function accessOriginLabel(value) {
    return (
      {
        SCANNER_COVERAGE_GAP: "Scanner coverage gap",
        HISTORICAL_ACTIVITY_LOG: "Historical Activity Log",
        HISTORICAL_SIGN_IN: "Historical sign-in",
      }[value] ||
      value ||
      "Origin not reported"
    );
  }

  function filteredAccessEvents() {
    const query = state.blockedQuery.trim().toLowerCase();
    return report.access_events.filter((event) => {
      const originMatch =
        !state.blockedOrigin ||
        (state.blockedOrigin === "HISTORICAL"
          ? event.origin !== "SCANNER_COVERAGE_GAP"
          : event.origin === state.blockedOrigin);
      return (
        matchesSearch(event, query) &&
        originMatch &&
        (!state.blockedDenial ||
          (state.blockedDenial === "explicit"
            ? event.explicit_denial === true
            : event.explicit_denial !== true)) &&
        (!state.blockedCategory || event.category === state.blockedCategory) &&
        (!state.blockedScope ||
          (state.blockedScope === "shared"
            ? !event.subscription_id
            : event.subscription_id === state.blockedScope))
      );
    });
  }

  function renderBlockedAccess() {
    const categories = [...new Set(report.access_events.map((item) => item.category))].sort();
    const origins = [...new Set(report.access_events.map((item) => item.origin).filter(Boolean))].sort();
    const totals = Object.fromEntries(
      categories.map((category) => [
        category,
        report.access_events.filter((item) => item.category === category).length,
      ]),
    );
    document.getElementById("view-blocked").innerHTML =
      viewHeader(
        "Blocked, denied, and unreadable",
        "Answer what was blocked, how it is known, what remains unassessed, and where to investigate. Inferred future policy effects are excluded from denial totals.",
        '<button class="btn" data-export-blocked="json">Filtered JSON</button><button class="btn" data-export-blocked="csv">Filtered CSV</button>',
      ) +
      `${overviewBanner("blocked")}<div class="warning"><strong>History boundary:</strong> Activity and sign-in evidence can be partial. Generic failures, Policy evaluation errors, report-only Conditional Access, and configured Deny effects are not counted as blocked user requests.</div>
      <div class="chip-row">${Object.entries(totals)
        .map(([category, count]) => `<span class="badge">${escapeHtml(category)}: ${count}</span>`)
        .join("")}${origins
          .map(
            (origin) =>
              `<span class="badge">${escapeHtml(
                accessOriginLabel(origin),
              )}: ${report.access_events.filter(
                (item) => item.origin === origin,
              ).length}</span>`,
          )
          .join("")}</div>
      <div class="toolbar filter-toolbar">
        <div class="field"><label for="blocked-search">Search scope, source, operation, code or guidance</label><input id="blocked-search" value="${attr(
          state.blockedQuery,
        )}"></div>
        <div class="field"><label for="blocked-origin">Evidence origin</label><select id="blocked-origin"><option value="">All origins</option><option value="HISTORICAL" ${
          state.blockedOrigin === "HISTORICAL" ? "selected" : ""
        }>All historical records</option>${origins
          .map(
            (value) =>
              `<option value="${attr(value)}" ${
                state.blockedOrigin === value ? "selected" : ""
              }>${escapeHtml(accessOriginLabel(value))}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="blocked-denial">Denial evidence</label><select id="blocked-denial"><option value="">All records</option><option value="explicit" ${
          state.blockedDenial === "explicit" ? "selected" : ""
        }>Explicit denials only</option><option value="other" ${
          state.blockedDenial === "other" ? "selected" : ""
        }>Other failures / gaps</option></select></div>
        <div class="field"><label for="blocked-category">Category</label><select id="blocked-category"><option value="">All categories</option>${categories
          .map(
            (value) =>
              `<option ${state.blockedCategory === value ? "selected" : ""}>${escapeHtml(
                value,
              )}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="blocked-scope">Subscription</label><select id="blocked-scope"><option value="">All scopes</option>${distinctSubscriptions
          .map(
            (subscription) =>
              `<option value="${attr(subscription.subscriptionId)}" ${
                state.blockedScope === subscription.subscriptionId ? "selected" : ""
              }>${escapeHtml(subscription.displayLabel)}</option>`,
          )
          .join("")}<option value="shared" ${
            state.blockedScope === "shared" ? "selected" : ""
          }>Tenant/shared</option></select></div>
        <button class="btn filter-reset" id="blocked-reset">Reset filters</button>
      </div>
      <div id="blocked-results"></div>`;
    const root = document.getElementById("view-blocked");
    const update = () => {
      state.blockedPage = 1;
      renderBlockedResults();
    };
    root.querySelector("#blocked-search")?.addEventListener("input", (event) => {
      state.blockedQuery = event.target.value;
      update();
    });
    root.querySelector("#blocked-origin")?.addEventListener("change", (event) => {
      state.blockedOrigin = event.target.value;
      update();
    });
    root.querySelector("#blocked-denial")?.addEventListener("change", (event) => {
      state.blockedDenial = event.target.value;
      update();
    });
    root.querySelector("#blocked-category")?.addEventListener("change", (event) => {
      state.blockedCategory = event.target.value;
      update();
    });
    root.querySelector("#blocked-scope")?.addEventListener("change", (event) => {
      state.blockedScope = event.target.value;
      update();
    });
    root.querySelector("#blocked-reset")?.addEventListener("click", () => {
      state.overviewContext = "";
      state.blockedQuery = "";
      state.blockedOrigin = "";
      state.blockedDenial = "";
      state.blockedCategory = "";
      state.blockedScope = "";
      state.blockedPage = 1;
      renderBlockedAccess();
    });
    root.querySelectorAll("[data-export-blocked]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          filteredAccessEvents(),
          `aixsec-blocked-access.${button.dataset.exportBlocked}`,
          button.dataset.exportBlocked,
        ),
      );
    });
    bindCommon(root);
    renderBlockedResults();
  }

  function renderBlockedResults() {
    const root = document.getElementById("blocked-results");
    if (!root) return;
    const all = filteredAccessEvents();
    const page = pageData(all, state.blockedPage);
    state.blockedPage = page.page;
    const rows = page.rows
      .map(
        (event) => `<tr><td>${badge(event.category)}</td>
          <td><span class="badge">${escapeHtml(
            accessOriginLabel(event.origin),
          )}</span><br><strong>${escapeHtml(event.source)}</strong><br>${escapeHtml(
            event.operation,
          )}<br><span class="micro">${escapeHtml(event.observed_at || "Time unavailable")}</span></td>
          <td><strong>${escapeHtml(
            event.subscription_name || "Tenant/shared",
          )}</strong><br><code>${escapeHtml(event.scope)}</code></td>
          <td>${escapeHtml(event.reason)}<br><span class="micro">Code: ${escapeHtml(
            event.error_code,
          )} · Actor: ${escapeHtml(event.actor || "Not available")} · Correlation: ${escapeHtml(
            event.correlation_id || "Not available",
          )}</span></td>
          <td><strong>Where:</strong> ${escapeHtml(
            event.portal_path,
          )}<br><strong>Read:</strong> ${escapeHtml(
            event.least_privilege_read,
          )}<br><strong>Next:</strong> ${escapeHtml(
            event.safe_next_step,
          )}<br><strong>Unassessed:</strong> ${escapeHtml(event.unassessed)}</td>
          <td><button class="btn small" data-detail-kind="access-event" data-detail-id="${attr(
            event.event_id,
          )}">Details</button><button class="btn small" data-review-kind="access-event" data-review-id="${attr(
            event.event_id,
          )}">Review</button></td></tr>`,
      )
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${
      all.length
    }</strong> matched records · showing ${all.length ? page.start + 1 : 0}-${
      page.start + page.rows.length
    }</span><div class="result-actions"><button class="btn small" id="blocked-select-page">Select this page (${page.rows.length})</button><button class="btn small" id="blocked-select-all">Select all matches (${all.length})</button></div>${pager(
      "blocked",
      all.length,
      page.page,
      page.pages,
    )}</div>
      <div class="table-wrap"><table><thead><tr><th>Classification</th><th>Origin / source / operation</th><th>Scope</th><th>Observed reason</th><th>Where to look / safe verification</th><th>Actions</th></tr></thead><tbody>${
        rows ||
        '<tr><td colspan="6"><div class="no-results">No blocked/read evidence matches the current filters. This is not a zero-denial claim.</div></td></tr>'
      }</tbody></table></div>`;
    root.querySelector("#blocked-select-page")?.addEventListener("click", () => {
      page.rows.forEach((item) =>
        state.review.set(reviewKey("access-event", item.event_id), {
          kind: "access-event",
          id: item.event_id,
        }),
      );
      updateReviewCounts();
      renderBlockedResults();
      showToast(`Selected ${page.rows.length} access records`);
    });
    root.querySelector("#blocked-select-all")?.addEventListener("click", () => {
      all.forEach((item) =>
        state.review.set(reviewKey("access-event", item.event_id), {
          kind: "access-event",
          id: item.event_id,
        }),
      );
      updateReviewCounts();
      renderBlockedResults();
      showToast(`Selected ${all.length} matched access records`);
    });
    bindPager(root, "blocked", renderBlockedResults);
    bindCommon(root);
  }

  function diagnosticRecords() {
    return report.findings
      .filter((finding) => finding.control === "Security logging")
      .map((finding) => {
        const data = finding.evidence?.[0]?.data || {};
        return {
          finding,
          name: finding.title.replace(
            /^(Diagnostic logging|Foundry account diagnostic logging|Foundry project diagnostic logging|Activity Log export):\s*/,
            "",
          ),
          scope: finding.scope,
          status: finding.status,
          destinations: data.enabled_log_destinations || [],
          enabled: [
            ...(data.enabled_categories || []),
            ...(data.enabled_category_groups || []).map(
              (group) => `group:${group}`,
            ),
          ],
          required: data.required_security_categories || [],
          advertised:
            data.supported_log_categories ||
            data.advertised_required_categories ||
            data.supported_security_categories ||
            [],
          missing: data.missing_security_categories || [],
          unresolved: data.unresolved_required_categories || [],
          notAdvertised:
            data.required_categories_not_advertised || [],
          missingRecommended:
            data.missing_recommended_categories || [],
          evidenceState:
            data.source_evidence_complete === false
              ? "source incomplete or malformed"
              : data.settings_partial || data.categories_partial
              ? "source partial"
              : data.readable === false ||
                data.categories_readable === false
              ? "source unreadable"
              : "complete readable source",
          blanket: data.blanket_all_logs_enabled,
        };
      });
  }

  function unresolvedWorkspaceReferences() {
    const enabled = new Set(
      diagnosticRecords()
        .flatMap((record) => record.destinations.map((destination) => destination.destination))
        .filter(Boolean)
        .map((value) => String(value).toLowerCase()),
    );
    return report.findings
      .filter((finding) => finding.control === "Microsoft Sentinel")
      .map((finding) => ({
        finding,
        count: Number(finding.evidence?.[0]?.data?.diagnostic_route_count || 0),
      }))
      .filter(
        (item) =>
          item.count > 0 && !enabled.has(String(item.finding.scope || "").toLowerCase()),
      );
  }

  function renderMonitoring() {
    const records = diagnosticRecords();
    const destinations = {};
    for (const record of records) {
      for (const destination of record.destinations) {
        const key = destination.destination || "Unknown destination";
        (destinations[key] ??= []).push({
          name: record.name,
          scope: record.scope,
          categories: destination.categories || [],
        });
      }
    }
    const unresolved = unresolvedWorkspaceReferences();
    const unresolvedHtml = unresolved.length
      ? `<div class="warning"><strong>Unresolved workspace references.</strong> ${unresolved
          .map(
            (item) =>
              `${escapeHtml(item.finding.title)} reports ${item.count} diagnostic setting reference(s), but no enabled log source in the exported diagnostic findings resolves to that workspace`,
          )
          .join(
            " ",
          )}. This is ambiguous configuration evidence, not proof of log failure or ingestion.</div>`
      : "";
    const routeCards =
      Object.entries(destinations)
        .map(
          ([destination, sources]) => `<article class="route">
            <h3>${escapeHtml(shortId(destination))}</h3>
            <p><strong>${sources.length}</strong> configured source/resource routes</p>
            <ul>${sources
              .map(
                (source) =>
                  `<li><strong>${escapeHtml(source.name)}</strong> · ${escapeHtml(
                    source.categories.join(", ") || "category not reported",
                  )}</li>`,
              )
              .join("")}</ul>
            <p class="micro">Shared destination configuration is not per-source ingestion verification.</p>
            <button class="btn small copy-id" data-copy="${attr(
              destination,
            )}">Copy destination ID</button>
          </article>`,
        )
        .join("") || '<p class="subtle">No readable diagnostic workspace route.</p>';
    const diagnosticRows = records
      .map(
        (record) => `<tr><td>${badge(record.status)}</td>
          <td><strong>${escapeHtml(record.name)}</strong><br><code>${escapeHtml(
            record.scope,
          )}</code></td>
          <td><span class="micro">Required</span><br>${escapeHtml(
            record.required.join(", ") || "None defined",
          )}<br><span class="micro">Advertised</span><br>${escapeHtml(
            record.advertised.join(", ") || "None confirmed",
          )}</td>
          <td>${escapeHtml(record.enabled.join(", ") || "None observed")}${
            record.blanket ? '<br><span class="badge REVIEW">allLogs</span>' : ""
          }</td>
          <td>${escapeHtml(record.missing.join(", ") || "None")}</td>
          <td>${escapeHtml(
            [
              record.unresolved.length
                ? `Unresolved: ${record.unresolved.join(", ")}`
                : "",
              record.notAdvertised.length
                ? `Not advertised: ${record.notAdvertised.join(", ")}`
                : "",
              record.evidenceState,
            ]
              .filter(Boolean)
              .join(" · "),
          )}</td>
          <td>${escapeHtml(
            record.missingRecommended.join(", ") || "None",
          )}</td>
          <td>${
            record.destinations.length
              ? record.destinations
                  .map(
                    (destination) =>
                      `<span class="micro">${escapeHtml(
                        destination.destination_type || "Destination",
                      )}</span><br><code>${escapeHtml(
                        shortId(destination.destination),
                      )}</code>`,
                  )
                  .join("<br>")
              : "No destination"
          }</td>
          <td><button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
            record.finding.finding_id,
          )}">Evidence</button><button class="btn small" data-review-kind="finding" data-review-id="${attr(
            record.finding.finding_id,
          )}">Review</button></td></tr>`,
      )
      .join("");
    const manifest =
      report.sources
        .filter((source) =>
          [
            "Log Analytics Aggregate Ingestion",
            "Microsoft Entra Aggregate Ingestion",
            "Application Insights Aggregate Ingestion",
          ].includes(source.component),
        )
        .map(
          (source) => `<tr><td>${escapeHtml(
            source.component,
          )}</td><td>${escapeHtml(
            source.subscription_name || "Tenant/shared",
          )}</td><td><code>${escapeHtml(source.scope)}</code></td><td><strong>${
            source.item_count
          }</strong> aggregate evidence rows</td><td>${
            source.complete ? badge("ASSESSED") : badge("PARTIAL")
          }</td></tr>`,
        )
        .join("") || '<tr><td colspan="5">No aggregate Log Analytics query source.</td></tr>';
    const routeDecisions =
      report.findings
        .filter((finding) => finding.control === "Sentinel ingestion")
        .map((finding) => {
          const data = finding.evidence?.[0]?.data || {};
          const routeOutcome =
            data.route_outcome &&
            typeof data.route_outcome === "object"
              ? data.route_outcome
              : {};
          const workspaceId = data.workspace_id || finding.scope;
          const queryAttempted = data.query_attempted === true;
          const queryCompleted =
            data.query_completed === true &&
            String(data.query_state || "").toUpperCase() ===
              "COMPLETED" &&
            data.query_partial !== true;
          const matchingRows = Array.isArray(data.matching_rows)
            ? data.matching_rows.filter(
                (row) =>
                  row &&
                  typeof row === "object" &&
                  row.EventCount !== null &&
                  row.EventCount !== undefined &&
                  row.EventCount !== "" &&
                  typeof row.EventCount === "number" &&
                  Number.isFinite(row.EventCount) &&
                  Number.isInteger(row.EventCount) &&
                  row.EventCount >= 0,
              )
            : [];
          const uniqueRows = [
            ...new Map(
              matchingRows.map((row) => [
                JSON.stringify([
                  row.SourceTable || "",
                  row.SourceResourceId ||
                    row.SourceSubscriptionId ||
                    "",
                  row.EventCategory || "",
                  row.EventCount,
                  row.LastEvent || "",
                  row.LastArrival || "",
                ]),
                row,
              ]),
            ).values(),
          ];
          const eventCount = uniqueRows.reduce(
            (total, row) => total + row.EventCount,
            0,
          );
          const malformedRows =
            Array.isArray(data.malformed_count_rows) &&
            data.malformed_count_rows.length > 0;
          const unqueriedTables = Array.isArray(
            data.route_tables_not_queried,
          )
            ? data.route_tables_not_queried.filter(Boolean)
            : [];
          const rowsUnavailable =
            data.matching_rows === null ||
            (queryCompleted &&
              data.matching_rows !== undefined &&
              !Array.isArray(data.matching_rows));
          const fallbackMatchLabel =
            data.destination_status &&
            data.destination_status !== "INCLUDED"
              ? `destination unreadable · ${
                  (data.enabled_category_groups || [])
                    .map((value) => `${value} category group`)
                    .join(", ") ||
                  (data.enabled_categories || []).join(", ") ||
                  "categories not reported"
                }`
              : malformedRows
                ? "completed query · invalid event count"
                : unqueriedTables.length
                  ? `route table not queried · ${unqueriedTables.join(", ")}`
                  : !queryAttempted
                    ? "aggregate query not run"
                    : !queryCompleted
                      ? `aggregate query incomplete; ${uniqueRows.length} retained valid row(s)`
                      : rowsUnavailable
                        ? "completed query · route rows unavailable"
                        : uniqueRows.length && eventCount > 0
                          ? `${uniqueRows.length} matched row(s) · ${eventCount} event(s)`
                          : uniqueRows.length
                            ? "completed exact query · 0 events"
                            : "completed query · no exact route row";
          const matchLabel =
            routeOutcome.display_label || fallbackMatchLabel;
          const destinationBadge =
            data.external_destination === true
              ? badge("EXTERNAL")
              : data.external_destination === false
                ? badge("IN-SCOPE")
                : badge("UNKNOWN");
          const sourceTables = [
            ...new Set(
              uniqueRows
                .map((row) => row.SourceTable)
                .filter(Boolean),
            ),
          ];
          return `<tr><td>${badge(finding.status)}</td><td><strong>${escapeHtml(
            finding.title.replace(/^Diagnostic route ingestion:\s*/, ""),
          )}</strong><br><code>${escapeHtml(finding.scope)}</code></td><td><code>${escapeHtml(
            shortId(workspaceId),
          )}</code><br>${destinationBadge}</td><td>${escapeHtml(
            data.destination_status || "Unresolved",
          )}<br><span class="micro">${escapeHtml(
            data.destination_reason || "No destination decision was exported.",
          )}</span></td><td>${escapeHtml(matchLabel)}${
            sourceTables.length
              ? `<br><span class="micro">table ${escapeHtml(
                  sourceTables.join(", "),
                )}</span>`
              : ""
          }<br><span class="micro">event ${escapeHtml(
            data.latest_event_timestamp || "not observed",
          )}<br>arrival ${escapeHtml(
            data.latest_arrival_timestamp || "not observed",
          )}</span></td><td><button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
            finding.finding_id,
          )}">Evidence</button></td></tr>`;
        })
        .join("") ||
      '<tr><td colspan="6">No configured Log Analytics route decision was exported.</td></tr>';
    const detectionFindingIds = new Set(
      detectionFindings().map((finding) => finding.finding_id),
    );
    const other = monitoringFindings()
      .filter(
        (finding) =>
          finding.control !== "Security logging" &&
          !detectionFindingIds.has(finding.finding_id),
      )
      .map((finding) => {
        const data = finding.evidence?.[0]?.data || {};
        let evidenceSummary = "";
        if (finding.control === "Sentinel retention") {
          evidenceSummary = (data.table_retention || [])
            .map(
              (table) =>
                escapeHtml(
                `${table.name}: query ${
                  table.effective_query_retention_days ?? "unknown"
                }d · total ${table.effective_total_retention_days ?? "unknown"}d`,
                ),
            )
            .join("<br>");
        } else if (finding.control === "Log Analytics data export") {
          if (
            Object.prototype.hasOwnProperty.call(
              data,
              "rules_readable",
            )
          ) {
            evidenceSummary = [
              `Rule inventory: ${
                data.rules_readable === true
                  ? data.collection_partial === true
                    ? "partial"
                    : "complete"
                  : "unreadable"
              }`,
              `Retained rule count: ${
                data.rule_count ?? "not measured"
              }`,
            ]
              .map(escapeHtml)
              .join("<br>");
          } else {
            evidenceSummary = [
              `Enabled state: ${
                data.enabled === true
                  ? "Enabled"
                  : data.enabled === false
                    ? "Disabled"
                    : "Not reported"
              }`,
              `Tables: ${(data.configured_tables || []).join(", ") || "none observed"}`,
              `Target: ${data.destination_type || "unknown"} · ${shortId(
                data.destination_resource_id || "not reported",
              )}`,
              `Recent metrics: records ${data.records_exported ?? "no data"}, bytes ${
                data.bytes_exported ?? "no data"
              }, failures ${data.export_failed ?? "no data"}`,
            ]
              .map(escapeHtml)
              .join("<br>");
          }
        } else if (finding.control === "Identity logging") {
          evidenceSummary = data.category_ingestion
            ? [
                `Verified categories: ${
                  (data.verified_categories || []).join(", ") ||
                  "none observed"
                }`,
                `Unverified categories: ${Object.entries(
                  data.category_ingestion,
                )
                  .filter(([, value]) => value.status !== "VERIFIED")
                  .map(([name, value]) => `${name} (${value.status})`)
                  .join(", ") || "none"}`,
                `Destination evidence: ${Object.entries(
                  data.category_ingestion,
                )
                  .flatMap(([name, value]) =>
                    (value.destinations || []).map(
                      (destination) =>
                        `${name} → ${shortId(
                          destination.workspace_id ||
                            destination.destination_type ||
                            "unreported",
                        )}: ${destination.status || "UNKNOWN"}`,
                    ),
                  )
                  .join(", ") || "none"}`,
              ]
                .map(escapeHtml)
                .join("<br>")
            : [
                `Missing categories: ${
                  (data.missing_categories || []).join(", ") ||
                  "none observed"
                }`,
                `Aligned Foundry workspace: ${
                  (data.aligned_workspace_ids || []).join(", ") ||
                  "not established"
                }`,
              ]
                .map(escapeHtml)
                .join("<br>");
        } else if (
          finding.control === "Foundry application observability"
        ) {
          evidenceSummary = [
            `Component: ${shortId(
              data.selected_component_id ||
                (data.component_ids || []).join(", ") ||
                "not established",
            )}`,
            `Workspace: ${shortId(
              data.workspace_id ||
                (data.workspace_ids || []).join(", ") ||
                "not established",
            )}`,
            `Split workspace: ${
              data.split_workspace === undefined
                ? "not evaluated"
                : data.split_workspace
            }`,
            `Project trace use proven: ${
              data.project_trace_use_proven === undefined
                ? "no"
                : data.project_trace_use_proven
            }`,
            `Assessment boundary: ${
              data.configuration_check_only
                ? "account connection configuration only"
                : "project connection and component aggregate correlation"
            }`,
            `Unresolved connection records: ${
              (data.unresolved_connection_records || []).length
            }`,
            `Aggregate query: ${
              data.aggregate_query_state || "not evaluated"
            }`,
            `Eligible App tables: ${
              (data.eligible_analytics_tables || []).join(", ") ||
              "none observed"
            }`,
            `AppGenAIContent metadata: ${
              data.app_gen_ai_content_table_present === undefined ||
              data.app_gen_ai_content_table_present === null
                ? "not established"
                : data.app_gen_ai_content_table_present
                ? "present; protection scope still requires review"
                : "not present in the complete readable table inventory"
            }`,
          ]
            .map(escapeHtml)
            .join("<br>");
        }
        const guidance = finding.guidance || {};
        return `<article class="item-card"><div>${badge(
          finding.status,
        )} <span class="${attr(finding.severity)}">${escapeHtml(
          finding.severity,
        )}</span></div><p class="micro">Affected resource / scope</p><h3>${escapeHtml(
          findingAffectedLabel(finding),
        )}</h3><p>${escapeHtml(
          finding.title,
        )}</p><p><strong>Result:</strong> ${escapeHtml(
          guidance.concrete_result ||
            guidance.what_was_observed ||
            finding.evidence?.[0]?.summary ||
            finding.title,
        )}</p><p><strong>First action:</strong> ${escapeHtml(
          guidance.first_action ||
            guidance.next_steps?.[0] ||
            finding.recommendation,
        )}</p><p class="micro"><strong>Owner:</strong> ${escapeHtml(
          guidance.suggested_owner ||
            guidance.responsible_role ||
            "Monitoring owner",
        )}<br><strong>Inspect:</strong> ${escapeHtml(
          guidance.inspect_destination ||
            guidance.where_to_go ||
            "Named monitoring destination",
        )}<br><code>${escapeHtml(
          finding.scope,
        )}</code></p>${
          evidenceSummary
            ? `<details><summary>Evidence context</summary><p class="micro">${evidenceSummary}</p></details>`
            : ""
        }<button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
          finding.finding_id,
        )}">Details</button><button class="btn small" data-review-kind="finding" data-review-id="${attr(
          finding.finding_id,
        )}">Add to review</button></article>`;
      })
      .join("");
    document.getElementById("view-monitoring").innerHTML =
      viewHeader(
        "Monitoring and detections",
        "Start with detection decisions and retained activity, then trace the supporting routes, source evidence, health, retention, and exports below.",
      ) +
      `${overviewBanner("monitoring")}<section class="panel detection-panel"><div class="panel-head"><div><h2>Detection decisions and retained activity</h2><p class="micro">Configuration hints, analytics rules, connector health, and retained management activity are separate evidence. None is automatically an incident or proof of detection effectiveness.</p></div><span class="micro">${detectionFindings().length} finding records</span></div>
        <div class="panel-body"><div class="toolbar filter-toolbar detection-toolbar">
          <div class="field"><label for="detection-status">Status</label><select id="detection-status"><option value="">All statuses</option>${[
            "FAIL",
            "UNKNOWN",
            "REVIEW",
            "PASS",
            "NOT_APPLICABLE",
          ]
            .map(
              (value) =>
                `<option value="${value}" ${
                  state.monitoringDetectionStatus === value
                    ? "selected"
                    : ""
                }>${value.replaceAll("_", " ")}</option>`,
            )
            .join("")}</select></div>
          <div class="field"><label for="detection-scope">Scope</label><select id="detection-scope"><option value="">All scopes</option>${distinctSubscriptions
            .map(
              (subscription) =>
                `<option value="${attr(subscription.subscriptionId)}" ${
                  state.monitoringDetectionScope ===
                  subscription.subscriptionId
                    ? "selected"
                    : ""
                }>${escapeHtml(subscription.displayLabel)}</option>`,
            )
            .join("")}<option value="shared" ${
            state.monitoringDetectionScope === "shared" ? "selected" : ""
          }>Tenant/shared</option></select></div>
          <button class="btn filter-reset" id="detection-reset">Reset filters</button>
        </div><div id="monitoring-detection-results"></div></div>
      </section>
      <div class="warning stack-gap"><strong>Interpretation rule:</strong> Aggregate manifest rows are not source counts or proof that each configured source is fresh. Missing Search diagnostics and out-of-scope Activity Log destinations remain separate decisions.</div>
      ${unresolvedHtml}
      <div class="panel panel-gap"><div class="panel-head"><h2>Other monitoring findings and evidence gaps</h2><span class="micro">${other ? "Finding records, not event counts" : "No additional findings"}</span></div><div class="panel-body cards">${
        other ||
        '<div class="no-results">No additional monitoring findings were emitted. This does not prove complete monitoring coverage.</div>'
      }</div></div>
      <div class="panel"><div class="panel-head"><h2>Configured shared destinations</h2><span>${
        Object.keys(destinations).length
      } destinations</span></div><div class="panel-body route-grid">${routeCards}</div></div>
      <div class="panel stack-gap"><div class="panel-head"><h2>Per-source diagnostic posture</h2><span>${
        records.length
      } sources/scopes</span></div><div class="table-wrap table-flush"><table><thead><tr><th>Status</th><th>Source/account/project</th><th>Required / advertised</th><th>Enabled categories/groups</th><th>Confirmed missing</th><th>Unresolved / not advertised</th><th>Missing recommended</th><th>Destination</th><th>Actions</th></tr></thead><tbody>${diagnosticRows}</tbody></table></div></div>
      <div class="panel stack-gap"><div class="panel-head"><h2>Linked workspace decisions and source evidence</h2></div><div class="table-wrap table-flush"><table><thead><tr><th>Assessment</th><th>Source</th><th>Workspace</th><th>Destination decision</th><th>Recent source match</th><th>Action</th></tr></thead><tbody>${routeDecisions}</tbody></table></div></div>
      <div class="panel stack-gap"><div class="panel-head"><h2>Aggregate workspace evidence</h2></div><div class="table-wrap table-flush"><table><thead><tr><th>Aggregate source</th><th>Subscription</th><th>Workspace</th><th>Rows</th><th>State</th></tr></thead><tbody>${manifest}</tbody></table></div></div>`;
    const monitoringRoot = document.getElementById("view-monitoring");
    const refreshDetections = () => {
      state.monitoringDetectionPage = 1;
      renderDetectionResults();
    };
    monitoringRoot
      .querySelector("#detection-status")
      ?.addEventListener("change", (event) => {
        state.monitoringDetectionStatus = event.target.value;
        refreshDetections();
      });
    monitoringRoot
      .querySelector("#detection-scope")
      ?.addEventListener("change", (event) => {
        state.monitoringDetectionScope = event.target.value;
        refreshDetections();
      });
    monitoringRoot
      .querySelector("#detection-reset")
      ?.addEventListener("click", () => {
        state.overviewContext = "";
        state.monitoringDetectionStatus = "";
        state.monitoringDetectionScope = "";
        state.monitoringDetectionPage = 1;
        renderMonitoring();
      });
    bindCommon(monitoringRoot);
    renderDetectionResults();
  }

  function renderDetectionResults() {
    const root = document.getElementById(
      "monitoring-detection-results",
    );
    if (!root) return;
    const all = filteredDetectionFindings();
    const page = pageData(all, state.monitoringDetectionPage);
    state.monitoringDetectionPage = page.page;
    const rows = page.rows
      .map((finding) => {
        const guidance = finding.guidance || {};
        const firstAction =
          guidance.first_action ||
          guidance.next_steps?.[0] ||
          finding.recommendation;
        return `<article class="detection-item">
          <div>${badge(finding.status)}<br><span class="${attr(
            finding.severity,
          )}">${escapeHtml(finding.severity)}</span></div>
          <div><span class="micro">${escapeHtml(
            detectionType(finding),
          )}</span><p class="micro">Affected resource / scope</p><h3>${escapeHtml(
            findingAffectedLabel(finding),
          )}</h3><p>${escapeHtml(
            finding.title,
          )}</p><p class="micro"><code>${escapeHtml(
            finding.scope,
          )}</code></p></div>
          <div><strong>Concrete result</strong><p>${escapeHtml(
            guidance.concrete_result ||
              detectionSignal(finding),
          )}</p><span class="micro"><strong>Checked:</strong> ${escapeHtml(
            guidance.what_was_checked ||
              finding.evidence?.[0]?.source ||
              "Retained monitoring evidence",
          )}</span></div>
          <div><strong>First useful action</strong><p>${escapeHtml(
            firstAction,
          )}</p><p class="micro"><strong>Owner:</strong> ${escapeHtml(
            guidance.suggested_owner ||
              guidance.responsible_role ||
              "Monitoring owner",
          )}<br><strong>Inspect:</strong> ${escapeHtml(
            guidance.inspect_destination ||
              guidance.where_to_go ||
              "Named monitoring destination",
          )}</p><button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
            finding.finding_id,
          )}">Evidence</button><button class="btn small" data-review-kind="finding" data-review-id="${attr(
            finding.finding_id,
          )}">Add to review</button></div>
        </article>`;
      })
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${
      all.length
    }</strong> matched detection/monitoring finding records · showing ${
      all.length ? page.start + 1 : 0
    }-${page.start + page.rows.length}</span>${pager(
      "monitoringDetection",
      all.length,
      page.page,
      page.pages,
    )}</div>${
      rows
        ? `<div class="detection-list">${rows}</div>`
        : `<div class="no-results"><h3>No detection decisions match</h3><p>${
            detectionFindings().length
              ? "Reset the status/scope filters to recover the retained decision records."
              : "No detection decision records were emitted. This is not proof that detection coverage exists or is complete."
          }</p></div>`
    }`;
    bindPager(
      root,
      "monitoringDetection",
      renderDetectionResults,
    );
    bindCommon(root);
  }

  function filteredAccessReviews() {
    const query = state.accessQuery.trim().toLowerCase();
    return report.access_reviews.filter(
      (item) =>
        matchesSearch(item, query) &&
        (!state.accessCategory ||
          principalCategory(item) === state.accessCategory) &&
        (!state.accessStatus || item.status === state.accessStatus) &&
        (!state.accessIdentityFilter ||
          (state.accessIdentityFilter === "display-name" &&
            hasPrincipalDisplayName(item)) ||
          (state.accessIdentityFilter === "id-fallback" &&
            !hasPrincipalDisplayName(item) &&
            Boolean(item.principal_id)) ||
          (state.accessIdentityFilter === "id-unavailable" &&
            !item.principal_id)),
    );
  }

  function renderAccess() {
    const humanCount = report.access_reviews.filter(
      (item) => principalCategory(item) === "human",
    ).length;
    const workloadCount = report.access_reviews.filter(
      (item) => principalCategory(item) === "workload",
    ).length;
    const idFallbackCount = report.access_reviews.filter(
      (item) =>
        !hasPrincipalDisplayName(item) &&
        Boolean(item.principal_id),
    ).length;
    document.getElementById("view-access").innerHTML =
      viewHeader(
        "Access investigation",
        "Search and filter the complete principal set while rendering a bounded page.",
      ) +
      `${overviewBanner("access")}<div class="metrics">
        ${metricLink("Inherited critical grants", inheritedCriticalCount(), "fail", "access-critical", "inherited")}
        ${metricLink("Direct critical grants", directCriticalCount(), "fail", "access-critical", "direct")}
        ${metricLink(
          humanCount === 1 ? "Human principal" : "Human principals",
          humanCount,
          "",
          "access-category",
          "human",
        )}
        ${metricLink(
          workloadCount === 1 ? "Workload principal" : "Workload principals",
          workloadCount,
          "",
          "access-category",
          "workload",
        )}
        ${metricLink(
          idFallbackCount === 1 ? "Object ID fallback" : "Object ID fallbacks",
          idFallbackCount,
          "unknown",
          "access-unknown-names",
        )}
        ${metricLink("Review items", state.review.size, "", "review-all")}
      </div>
      <div class="toolbar filter-toolbar">
        <div class="field"><label for="access-search">Search principals, roles or scope</label><input id="access-search" value="${attr(
          state.accessQuery,
        )}"></div>
        <div class="field"><label for="access-category">Principal category</label><select id="access-category"><option value="">All categories</option>${[
          "human",
          "group",
          "workload",
          "device",
          "unknown",
        ]
          .map(
            (value) =>
              `<option ${state.accessCategory === value ? "selected" : ""}>${value}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="access-identity-label">Identity label</label><select id="access-identity-label"><option value="">All labels</option>${[
          ["display-name", "Known display name"],
          ["id-fallback", "Full object ID fallback"],
          ["id-unavailable", "Object ID unavailable"],
        ]
          .map(
            ([value, label]) =>
              `<option value="${value}" ${
                state.accessIdentityFilter === value ? "selected" : ""
              }>${label}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="access-status">Decision</label><select id="access-status"><option value="">All states</option>${[
          "FAIL",
          "UNKNOWN",
          "REVIEW",
        ]
          .map(
            (value) =>
              `<option ${state.accessStatus === value ? "selected" : ""}>${value}</option>`,
          )
          .join("")}</select></div>
        <button class="btn filter-reset" id="access-reset">Reset filters</button>
      </div>
      <div id="access-results"></div>`;
    const root = document.getElementById("view-access");
    root.querySelector("#access-search")?.addEventListener("input", (event) => {
      state.accessQuery = event.target.value;
      state.accessPage = 1;
      renderAccessResults();
    });
    root.querySelector("#access-category")?.addEventListener("change", (event) => {
      state.accessCategory = event.target.value;
      state.accessPage = 1;
      renderAccessResults();
    });
    root.querySelector("#access-status")?.addEventListener("change", (event) => {
      state.accessStatus = event.target.value;
      state.accessPage = 1;
      renderAccessResults();
    });
    root
      .querySelector("#access-identity-label")
      ?.addEventListener("change", (event) => {
        state.accessIdentityFilter = event.target.value;
        state.accessPage = 1;
        renderAccessResults();
      });
    root.querySelector("#access-reset")?.addEventListener("click", () => {
      state.overviewContext = "";
      state.accessQuery = "";
      state.accessCategory = "";
      state.accessStatus = "";
      state.accessIdentityFilter = "";
      state.accessPage = 1;
      renderAccess();
    });
    bindCommon(root);
    renderAccessResults();
  }

  function renderAccessResults() {
    const root = document.getElementById("access-results");
    if (!root) return;
    const all = filteredAccessReviews();
    const page = pageData(all, state.accessPage);
    state.accessPage = page.page;
    const rows = page.rows
      .map((item) => {
        const displayName = principalDisplayName(item);
        const identityLabel = principalLabel(item);
        const typeLabel = principalTypeLabel(item);
        const grants = item.assignments
          .map(
            (assignment) => `<li><strong>${escapeHtml(
              assignment.role_name,
            )}</strong> · ${escapeHtml(assignment.pim_state)} · ${
              assignment.scope.toLowerCase().includes("/managementgroups/")
                ? '<span class="badge UNKNOWN">inherited parent</span>'
                : '<span class="badge">direct/child scope</span>'
            }<br><code>${escapeHtml(assignment.scope)}</code>${
              assignment.condition ? " · condition present" : ""
            }${assignment.potentially_redundant ? " · potentially redundant" : ""}</li>`,
          )
          .join("");
        return `<tr><td>${badge(item.status)}<br><span class="${attr(
          item.severity,
        )}">${escapeHtml(item.severity)}</span></td>
        <td><strong>${escapeHtml(identityLabel)}</strong>${
          displayName && item.principal_id
            ? `<br><code>${escapeHtml(item.principal_id)}</code>`
            : ""
        }<br><span class="micro">${escapeHtml(
          typeLabel,
        )} · ${escapeHtml(principalResolutionLabel(item))}</span></td>
        <td>${countedLabel(item.assignment_count, "assignment")} · ${countedLabel(
          item.active_assignment_count,
          "active grant",
        )} · ${countedLabel(
          item.eligible_assignment_count,
          "eligible grant",
        )}<details><summary>Grant paths</summary><ul>${grants}</ul></details></td>
          <td>${
            (item.high_impact_permissions || [])
              .map((value) => `<span class="badge REVIEW">${escapeHtml(value)}</span>`)
              .join(" ") || "No high-impact permission classified"
          }</td>
          <td><button class="btn small" data-detail-kind="access" data-detail-id="${attr(
            item.principal_id,
          )}" aria-label="${attr(`Details for ${identityLabel}`)}">Details</button><button class="btn small" data-review-kind="access" data-review-id="${attr(
            item.principal_id,
          )}">Add to review</button></td></tr>`;
      })
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${countedLabel(
      all.length,
      "matched principal",
    )}</strong> · showing ${all.length ? page.start + 1 : 0}-${
      page.start + page.rows.length
    }</span>${pager("access", all.length, page.page, page.pages)}</div>
      <div class="table-wrap"><table><thead><tr><th>Status</th><th>Principal</th><th>Grant paths</th><th>High-impact potential</th><th>Actions</th></tr></thead><tbody>${
        rows ||
        '<tr><td colspan="5"><div class="no-results">No principals match. Reset the access filters.</div></td></tr>'
      }</tbody></table></div>`;
    bindPager(root, "access", renderAccessResults);
    bindCommon(root);
  }

  function budgetRoleDependencies(budget) {
    const dependencies = new Map();
    for (const notification of budget.notifications || []) {
      for (const group of notification.contact_groups || []) {
        const groupSubscription = subscriptionFromResourceId(group.id)?.toLowerCase();
        if (!groupSubscription) continue;
        for (const receiver of group.receivers || []) {
          if (receiver.kind !== "arm-role" || !receiver.role_id) continue;
          const roleId = receiver.role_id.toLowerCase();
          for (const principal of report.access_reviews.filter((item) =>
            ["human", "group"].includes(principalCategory(item)),
          )) {
            const exactDirect = principal.assignments.filter(
              (assignment) =>
                String(assignment.role_definition_id || "")
                  .toLowerCase()
                  .endsWith(roleId) &&
                String(assignment.scope || "").toLowerCase() ===
                  `/subscriptions/${groupSubscription}`,
            );
            const inherited = principal.assignments.filter(
              (assignment) =>
                String(assignment.role_definition_id || "")
                  .toLowerCase()
                  .endsWith(roleId) &&
                String(assignment.scope || "").toLowerCase().includes("/managementgroups/") &&
                (assignment.observed_at_scopes || []).some(
                  (scope) =>
                    subscriptionFromResourceId(scope)?.toLowerCase() === groupSubscription,
                ),
            );
            if (exactDirect.length || inherited.length) {
              const key = `${String(group.id).toLowerCase()}|${roleId}|${String(
                principal.principal_id,
              ).toLowerCase()}`;
              const existing = dependencies.get(key);
              dependencies.set(key, {
                roleId,
                groupId: group.id,
                principal,
                direct: Boolean(exactDirect.length) || Boolean(existing?.direct),
                inherited: Boolean(inherited.length) || Boolean(existing?.inherited),
              });
            }
          }
        }
      }
    }
    return [...dependencies.values()];
  }

  function money(value, currency) {
    if (value === null || value === undefined) return "Not reported";
    return `${Number(value).toLocaleString(undefined, {
      maximumFractionDigits: 2,
    })}${currency ? ` ${currency}` : " (currency unavailable)"}`;
  }

  function renderBudgets() {
    const cards = report.budget_assessments
      .map((budget) => {
        const dependencies = budgetRoleDependencies(budget);
        const directDependencyCount = dependencies.filter(
          (dependency) => dependency.direct,
        ).length;
        const inheritedDependencyCount = dependencies.filter(
          (dependency) => dependency.inherited,
        ).length;
        const dependencyWarning = dependencies.length
          ? `<div class="warning"><strong>Role-based delivery dependency:</strong> ${directDependencyCount} direct subscription candidate(s) and ${inheritedDependencyCount} inherited parent-evidence candidate(s) match the configured ARM-role receiver by exact role ID and action-group subscription scope (${dependencies.length} unique human/group candidates). ${dependencies
              .map(
                (dependency) =>
                  `${escapeHtml(
                    principalLabel(dependency.principal),
                  )} (${escapeHtml(principalTypeLabel(dependency.principal))}): ${
                    dependency.direct ? "direct subscription grant" : ""
                  }${
                    dependency.direct && dependency.inherited ? " + " : ""
                  }${dependency.inherited ? "inherited parent evidence" : ""}`,
              )
              .join(
                "; ",
              )}. Review this dependency before role cleanup; it does not prove recipient resolution or delivery.</div>`
          : "";
        return `<article class="item-card">
          <div>${badge(budget.status)} <span class="${attr(
            budget.severity,
          )}">${escapeHtml(budget.severity)}</span></div>
          <h3>${escapeHtml(budget.name)}</h3>
          <p class="micro">${escapeHtml(budget.kind)} · ${escapeHtml(
            budget.subscription_label || subscriptionLabel(budget.subscription_id),
          )}</p>
          <dl class="kvs">
            <div><dt>Budget</dt><dd>${escapeHtml(money(budget.amount, budget.currency))}</dd></div>
            <div><dt>Current spend</dt><dd>${escapeHtml(
              money(budget.current_spend, budget.currency),
            )}</dd></div>
            <div><dt>Utilization</dt><dd>${
              budget.utilization_percent == null
                ? "Not reported"
                : `${Number(budget.utilization_percent).toFixed(2)}%`
            }</dd></div>
            <div><dt>Fired evidence</dt><dd>${escapeHtml(
              budget.fired_evidence_state || "Not applicable",
            )}</dd></div>
            <div><dt>Actual threshold</dt><dd>${
              budget.actual_threshold_present === true
                ? "Yes"
                : budget.actual_threshold_present === false
                  ? "No"
                  : "Not reported"
            }</dd></div>
            <div><dt>Forecast threshold</dt><dd>${
              budget.forecast_threshold_present === true
                ? "Yes"
                : budget.forecast_threshold_present === false
                  ? "No"
                  : "Not reported"
            }</dd></div>
          </dl>
          ${
            budget.utilization_percent == null
              ? ""
              : `<div class="bar"><span style="width:${Math.min(
                  100,
                  Math.max(0, budget.utilization_percent),
                )}%"></span></div>`
          }
          ${dependencyWarning}
          <p>${
            (budget.reasons || []).length
              ? escapeHtml(budget.reasons.join(" "))
              : "No additional issue recorded."
          }</p>
          <p><strong>Action:</strong> ${escapeHtml(budget.action)}</p>
          <button class="btn small" data-detail-kind="budget" data-detail-id="${attr(
            budget.assessment_id,
          )}">Details</button>
          <button class="btn small" data-review-kind="budget" data-review-id="${attr(
            budget.assessment_id,
          )}">Add to review</button>
        </article>`;
      })
      .join("");
    document.getElementById("view-budgets").innerHTML =
      viewHeader(
        "Budgets and anomaly alerts",
        "Keep configured, crossed/fired, delivery, currency, time validity, and spending-cap semantics separate.",
      ) +
      `<div class="warning"><strong>Budget is not a hard cap.</strong> Missing spend is not zero, currencies are never mixed, and configured recipients do not prove ownership or delivery.</div><div class="cards">${cards}</div>`;
    bindCommon(document.getElementById("view-budgets"));
  }

  function filteredInventory() {
    const query = state.inventoryQuery.trim().toLowerCase();
    const rows = report.inventory.filter((item) => {
      const relatedCount = directResourceFindings(item).length;
      return (
        matchesSearch(item, query) &&
        (!state.inventoryFamily || inventoryFamily(item) === state.inventoryFamily) &&
        (!state.inventoryType ||
          String(item.type || "").toLowerCase() === state.inventoryType) &&
        (!state.inventoryResourceGroup ||
          inventoryResourceGroupKey(item) ===
            state.inventoryResourceGroup) &&
        (!state.inventoryScope || item.subscription_id === state.inventoryScope) &&
        (!state.inventoryFindingState ||
          (state.inventoryFindingState === "with"
            ? relatedCount > 0
            : relatedCount === 0))
      );
    });
    return [...rows].sort((left, right) => {
      const groupOrder =
        state.inventoryGroupBy === "none"
          ? 0
          : inventoryGroupKey(left).localeCompare(inventoryGroupKey(right));
      if (groupOrder) return groupOrder;
      if (state.inventorySort === "findings")
        return (
          directResourceFindings(right).length -
            directResourceFindings(left).length ||
          String(left.name).localeCompare(String(right.name))
        );
      if (state.inventorySort === "name")
        return String(left.name).localeCompare(String(right.name));
      if (state.inventorySort === "type")
        return (
          String(left.type).localeCompare(String(right.type)) ||
          String(left.name).localeCompare(String(right.name))
        );
      return (
        inventoryGroupLabel(left).localeCompare(inventoryGroupLabel(right)) ||
        String(left.name).localeCompare(String(right.name))
      );
    });
  }

  function inventoryGroupLabel(item) {
    if (state.inventoryGroupBy === "subscription")
      return `${
        item.subscription_name || subscriptionLabel(item.subscription_id)
      } (${item.subscription_id || "unknown"})`;
    if (state.inventoryGroupBy === "resource-group")
      return `${
        item.subscription_name || subscriptionLabel(item.subscription_id)
      } (${item.subscription_id || "unknown"}) / ${
        item.resource_group || "No resource group"
      }`;
    if (state.inventoryGroupBy === "type") return item.type || "Unknown type";
    if (state.inventoryGroupBy === "none") return "";
    return inventoryFamily(item);
  }

  function inventoryResourceGroupKey(item) {
    return `${String(item.subscription_id || "").toLowerCase()}|${String(
      item.resource_group || "",
    )
      .trim()
      .toLowerCase()}`;
  }

  function inventoryGroupKey(item) {
    if (state.inventoryGroupBy === "subscription")
      return String(item.subscription_id || "").toLowerCase();
    if (state.inventoryGroupBy === "resource-group")
      return inventoryResourceGroupKey(item);
    if (state.inventoryGroupBy === "type")
      return String(item.type || "").toLowerCase();
    if (state.inventoryGroupBy === "none") return "";
    return inventoryFamily(item).toLowerCase();
  }

  function inventoryFilterSummary() {
    return [
      ...(state.inventoryQuery ? [`Search: ${state.inventoryQuery}`] : []),
      ...(state.inventoryFamily ? [`Family: ${state.inventoryFamily}`] : []),
      ...(state.inventoryType ? [`Type: ${state.inventoryType}`] : []),
      ...(state.inventoryResourceGroup ? ["Resource group filtered"] : []),
      ...(state.inventoryScope ? [`Subscription: ${subscriptionLabel(state.inventoryScope)}`] : []),
      ...(state.inventoryFindingState
        ? [
            state.inventoryFindingState === "with"
              ? "Has direct findings"
              : "No direct findings (not a pass)",
          ]
        : []),
    ];
  }

  function renderInventory() {
    const families = [...new Set(report.inventory.map(inventoryFamily))].sort();
    const types = [
      ...new Map(
        report.inventory
          .filter((item) => item.type)
          .map((item) => [
            String(item.type).toLowerCase(),
            {
              value: String(item.type).toLowerCase(),
              label: String(item.type),
            },
          ]),
      ).values(),
    ].sort((left, right) => left.label.localeCompare(right.label));
    const resourceGroups = [
      ...new Map(
        report.inventory
          .filter((item) => item.resource_group)
          .map((item) => [
            inventoryResourceGroupKey(item),
            {
              value: inventoryResourceGroupKey(item),
              label: `${
                item.subscription_label ||
                subscriptionLabel(item.subscription_id)
              } / ${item.resource_group}`,
            },
          ]),
      ).values(),
    ].sort((left, right) => left.label.localeCompare(right.label));
    document.getElementById("view-inventory").innerHTML =
      viewHeader(
        "Resources",
        "Filter and group the complete in-scope inventory, then drill into only the findings directly tied to each exact ARM resource ID or exact resource scope.",
        '<button class="btn" data-export-inventory="json">Filtered JSON</button><button class="btn" data-export-inventory="csv">Filtered CSV</button>',
      ) +
      `${overviewBanner("inventory")}<div class="warning"><strong>Resource boundary:</strong> zero direct findings is not a pass. Tenant, subscription, and unlinked scopes stay in Findings and are never copied onto every resource. GPU rows remain metadata-only AI boundaries; AIxSec does not collect general VM or operating-system inventory.</div>
      <div class="toolbar filter-toolbar inventory-toolbar"><div class="field"><label for="inventory-search">Search name, exact ID, type, group or evidence</label><input id="inventory-search" value="${attr(
        state.inventoryQuery,
      )}"></div>
        <div class="field"><label for="inventory-family">Resource family</label><select id="inventory-family"><option value="">All families</option>${families
          .map(
            (value) =>
              `<option value="${attr(value)}" ${
                state.inventoryFamily === value ? "selected" : ""
              }>${escapeHtml(value)}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="inventory-type">ARM type</label><select id="inventory-type"><option value="">All types</option>${types
          .map(
            (item) =>
              `<option value="${attr(item.value)}" ${
                state.inventoryType === item.value ? "selected" : ""
              }>${escapeHtml(item.label)}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="inventory-group">Resource group</label><select id="inventory-group"><option value="">All groups</option>${resourceGroups
        .map(
          (item) =>
            `<option value="${attr(item.value)}" ${
              state.inventoryResourceGroup === item.value ? "selected" : ""
            }>${escapeHtml(item.label)}</option>`,
        )
        .join("")}</select></div>
        <div class="field"><label for="inventory-scope">Subscription</label><select id="inventory-scope"><option value="">All subscriptions</option>${distinctSubscriptions
        .map(
          (subscription) =>
            `<option value="${attr(subscription.subscriptionId)}" ${
              state.inventoryScope === subscription.subscriptionId ? "selected" : ""
            }>${escapeHtml(subscription.displayLabel)}</option>`,
        )
        .join("")}</select></div>
        <div class="field"><label for="inventory-findings">Direct findings</label><select id="inventory-findings"><option value="">All resources</option><option value="with" ${
        state.inventoryFindingState === "with" ? "selected" : ""
        }>Has direct findings</option><option value="without" ${
        state.inventoryFindingState === "without" ? "selected" : ""
        }>No direct findings — not a pass</option></select></div>
        <div class="field"><label for="inventory-group-by">Group rows by</label><select id="inventory-group-by"><option value="family" ${
        state.inventoryGroupBy === "family" ? "selected" : ""
        }>Resource family</option><option value="type" ${
        state.inventoryGroupBy === "type" ? "selected" : ""
        }>ARM type</option><option value="resource-group" ${
        state.inventoryGroupBy === "resource-group" ? "selected" : ""
        }>Subscription / resource group</option><option value="subscription" ${
        state.inventoryGroupBy === "subscription" ? "selected" : ""
        }>Subscription</option><option value="none" ${
        state.inventoryGroupBy === "none" ? "selected" : ""
        }>No grouping</option></select></div>
        <div class="field"><label for="inventory-sort">Sort</label><select id="inventory-sort"><option value="group" ${
        state.inventorySort === "group" ? "selected" : ""
        }>Group then name</option><option value="findings" ${
        state.inventorySort === "findings" ? "selected" : ""
        }>Most direct findings</option><option value="name" ${
        state.inventorySort === "name" ? "selected" : ""
        }>Name</option><option value="type" ${
        state.inventorySort === "type" ? "selected" : ""
        }>ARM type</option></select></div>
        <button class="btn filter-reset" id="inventory-reset">Reset filters</button>
      </div><div id="inventory-results"></div>`;
    const root = document.getElementById("view-inventory");
    const bindFilter = (selector, stateKey, eventName = "change") => {
      root.querySelector(selector)?.addEventListener(eventName, (event) => {
        state[stateKey] = event.target.value;
        state.inventoryPage = 1;
        renderInventoryResults();
      });
    };
    bindFilter("#inventory-search", "inventoryQuery", "input");
    bindFilter("#inventory-family", "inventoryFamily");
    bindFilter("#inventory-type", "inventoryType");
    bindFilter("#inventory-group", "inventoryResourceGroup");
    bindFilter("#inventory-scope", "inventoryScope");
    bindFilter("#inventory-findings", "inventoryFindingState");
    bindFilter("#inventory-group-by", "inventoryGroupBy");
    bindFilter("#inventory-sort", "inventorySort");
    root.querySelector("#inventory-reset")?.addEventListener("click", () => {
      state.overviewContext = "";
      state.inventoryQuery = "";
      state.inventoryFamily = "";
      state.inventoryType = "";
      state.inventoryResourceGroup = "";
      state.inventoryScope = "";
      state.inventoryFindingState = "";
      state.inventoryGroupBy = "family";
      state.inventorySort = "group";
      state.inventoryPage = 1;
      renderInventory();
    });
    root.querySelectorAll("[data-export-inventory]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          filteredInventory(),
          `aixsec-resources.${button.dataset.exportInventory}`,
          button.dataset.exportInventory,
        ),
      );
    });
    bindCommon(root);
    renderInventoryResults();
  }

  function renderInventoryResults() {
    const root = document.getElementById("inventory-results");
    if (!root) return;
    const all = filteredInventory();
    const page = pageData(all, state.inventoryPage);
    state.inventoryPage = page.page;
    const groupTotals = new Map();
    const groupLabels = new Map();
    all.forEach((item) => {
      const key = inventoryGroupKey(item);
      groupTotals.set(key, (groupTotals.get(key) || 0) + 1);
      if (!groupLabels.has(key))
        groupLabels.set(key, inventoryGroupLabel(item));
    });
    let previousGroup = null;
    const rows = page.rows
      .map((item) => {
        const group = inventoryGroupKey(item);
        const related = directResourceFindings(item);
        const statusCounts = related.reduce((result, finding) => {
          result[finding.status] = (result[finding.status] || 0) + 1;
          return result;
        }, {});
        const relationshipState =
          item.ai_gateway_relationship?.relationship_state || "";
        const ingressPosture =
          item.apim_network?.effective_gateway_posture || "";
        const ingressBadge =
          related.find(
            (finding) => finding.control === "AI gateway ingress",
          )?.status || "";
        const groupRow =
          state.inventoryGroupBy !== "none" && group !== previousGroup
            ? `<tr class="group-row"><td colspan="7"><strong>${escapeHtml(
                groupLabels.get(group) || inventoryGroupLabel(item),
              )}</strong><span>${groupTotals.get(group)} matched resources across all pages</span></td></tr>`
            : "";
        previousGroup = group;
        return `${groupRow}<tr><td><strong>${escapeHtml(
          item.name,
        )}</strong><br><code>${escapeHtml(item.id)}</code></td>
          <td><strong>${escapeHtml(inventoryFamily(item))}</strong><br>${escapeHtml(
            item.classification,
          )}<br>${badge(item.classification_claim)}${
            relationshipState
              ? `<br><span class="micro">AI relationship: ${escapeHtml(
                  relationshipState,
                )}</span>`
              : ""
          }${
            ingressPosture
              ? `<br>${ingressBadge ? badge(ingressBadge) : ""} <span class="micro">Ingress: ${escapeHtml(
                  ingressPosture,
                )}<br>Public setting: ${escapeHtml(
                  item.apim_network?.public_network_access || "Unresolved",
                )} · VNet: ${escapeHtml(
                  item.apim_network?.virtual_network_type || "Unresolved",
                )}</span>`
              : ""
          }</td>
          <td>${escapeHtml(item.type)}<br><span class="micro">${escapeHtml(
            item.kind || "",
          )}</span></td>
          <td>${escapeHtml(item.subscription_name || "Tenant/shared")}<br>${escapeHtml(
            item.resource_group || "",
          )}</td>
          <td><strong>${related.length}</strong> direct${
            related.length
              ? `<br>${Object.entries(statusCounts)
                  .map(([status, count]) => `${badge(status)} ${count}`)
                  .join(" ")}`
              : '<br><span class="micro">Not a pass</span>'
          }</td>
          <td>${escapeHtml(item.boundary || "")}</td>
          <td><button class="btn small" data-detail-kind="inventory" data-detail-id="${attr(
            item.id,
          )}">Details</button>${
            related.length
              ? `<button class="btn small" data-inventory-findings="${attr(
                  item.id,
                )}">Open findings</button>`
              : ""
          }<button class="btn small" data-review-kind="inventory" data-review-id="${attr(
            item.id,
          )}">Add to review</button></td></tr>`;
      })
      .join("");
    const active = inventoryFilterSummary();
    root.innerHTML = `<div class="resultbar"><div><strong>${
      all.length
    }</strong> matched assets · showing ${all.length ? page.start + 1 : 0}-${
      page.start + page.rows.length
    } · ${report.inventory.length} total</div><div class="active-filters">${
      active.length
        ? active.map((value) => `<span class="badge">${escapeHtml(value)}</span>`).join("")
        : '<span class="micro">No active resource filters</span>'
    }</div></div>
      <div class="resultbar"><div class="result-actions"><button class="btn small" id="inventory-select-page">Select this page (${page.rows.length})</button><button class="btn small" id="inventory-select-all">Select all matches (${all.length})</button></div>${pager(
        "inventory",
        all.length,
        page.page,
        page.pages,
      )}</div>
      <div class="table-wrap"><table><thead><tr><th>Resource</th><th>Family / classification</th><th>ARM type</th><th>Subscription / group</th><th>Direct findings</th><th>Boundary</th><th>Actions</th></tr></thead><tbody>${
        rows ||
        '<tr><td colspan="7"><div class="no-results">No resources match. Clear a filter to recover the inventory; this is not an empty-environment conclusion.</div></td></tr>'
      }</tbody></table></div>`;
    root.querySelector("#inventory-select-page")?.addEventListener("click", () => {
      page.rows.forEach((item) =>
        state.review.set(reviewKey("inventory", item.id), {
          kind: "inventory",
          id: item.id,
        }),
      );
      updateReviewCounts();
      renderInventoryResults();
      showToast(`Selected ${page.rows.length} resource records`);
    });
    root.querySelector("#inventory-select-all")?.addEventListener("click", () => {
      all.forEach((item) =>
        state.review.set(reviewKey("inventory", item.id), {
          kind: "inventory",
          id: item.id,
        }),
      );
      updateReviewCounts();
      renderInventoryResults();
      showToast(`Selected ${all.length} matched resources`);
    });
    root.querySelectorAll("[data-inventory-findings]").forEach((button) => {
      button.addEventListener("click", () => {
        const item = resolveItem("inventory", button.dataset.inventoryFindings);
        if (item) openInventoryFindings(item);
      });
    });
    bindPager(root, "inventory", renderInventoryResults);
    bindCommon(root);
  }

  function renderGovernance() {
    const landingZone = report.landing_zone_alignment
      .map((item) => {
        const findingIds = item.finding_ids || [];
        const included = item.included_controls || [];
        const excluded = item.explicitly_excluded_controls || [];
        const unmapped = item.unmapped_automated_controls || [];
        const statusBreakdown = Object.entries(
          item.status_counts || {},
        )
          .filter(([, count]) => Number(count) > 0)
          .map(
            ([status, count]) =>
              `${badge(status)} <strong>${escapeHtml(count)}</strong>`,
          )
          .join("");
        return `<article class="item-card"><div>${badge(
          item.state,
        )} <span class="micro">${escapeHtml(
          item.classification || "EVIDENCE_ALIGNMENT",
        )} · ${escapeHtml(item.plane)}</span></div><h3>${escapeHtml(
          item.area,
        )}</h3><p><strong>Automated:</strong> ${escapeHtml(
          item.automated_evidence,
        )}</p><p><strong>Not verified:</strong> ${escapeHtml(
          item.not_verified,
        )}</p><p><strong>Interpretation:</strong> ${escapeHtml(
          item.interpretation ||
            "Evidence alignment only; no certification.",
        )}</p><div class="status-breakdown" aria-label="${attr(
          `${item.area}: status counts`,
        )}">${statusBreakdown || '<span class="micro">No related finding statuses</span>'}</div><p class="micro">${
          findingIds.length
            ? `<button class="count-link" data-overview-target="findings-related" data-overview-value="${attr(
                findingIds.join(","),
              )}" data-overview-label="${attr(
                `${item.area}: ${findingIds.length} related findings`,
              )}">${findingIds.length}</button>`
            : "0"
        } related findings · no certification</p>
        <details class="technical-fields"><summary>Mapping and exclusions</summary>
          <dl class="kvs">
            <div><dt>Area ID</dt><dd><code>${escapeHtml(
              item.area_id || "Not reported",
            )}</code></dd></div>
            <div><dt>Included controls</dt><dd>${escapeHtml(
              included.join(", ") || "None",
            )}</dd></div>
            <div><dt>Explicit exclusions</dt><dd>${escapeHtml(
              excluded.join(", ") || "None",
            )}</dd></div>
            <div><dt>Unmapped automated controls</dt><dd>${escapeHtml(
              unmapped.join(", ") || "None",
            )}</dd></div>
          </dl>
        </details></article>`;
      })
      .join("");
    const coverage = report.coverage_matrix
      .map(
        (item, index) => `<tr id="coverage-row-${index}" tabindex="-1" class="${
          state.governanceFocus === `coverage-${index}`
            ? "focused-row"
            : ""
        }"><td>${escapeHtml(
          item.subscription_label || item.scope_label,
        )}</td><td>${escapeHtml(item.control)}</td><td>${badge(
          item.state,
        )}</td><td>${item.successful_source_count} complete · ${
          item.incomplete_source_count
        } incomplete · ${item.coverage_gap_count} gaps</td><td>${escapeHtml(
          (item.reasons || []).join(" ") || "No issue recorded.",
        )}<br><strong>Read needed:</strong> ${escapeHtml(item.least_privilege_read)}</td></tr>`,
      )
      .join("");
    const gaps = report.coverage_gaps
      .map(
        (item) => `<tr><td>${escapeHtml(item.component)}</td><td>${badge(
          item.status,
        )}</td><td><code>${escapeHtml(item.scope)}</code></td><td>${escapeHtml(
          item.reason,
        )}<br><strong>Read needed:</strong> ${escapeHtml(
          item.least_privilege_read,
        )}</td></tr>`,
      )
      .join("");
    const sources = report.sources
      .map(
        (item) => `<tr><td>${escapeHtml(item.component)}</td><td>${escapeHtml(
          item.method,
        )}</td><td><code>${escapeHtml(item.scope)}</code></td><td>${
          item.item_count
        } items · ${item.page_count} pages</td><td>${
          item.complete ? badge("ASSESSED") : badge("PARTIAL")
        }</td></tr>`,
      )
      .join("");
    document.getElementById("view-governance").innerHTML =
      viewHeader(
        "Governance and evidence",
        "Review CAF Landing Zone alignment, control coverage, unreadable scopes, and the original source manifest without treating this as compliance certification.",
      ) +
      `${overviewBanner("governance")}<div class="cards">${landingZone}</div>
      <div class="panel stack-gap"><div class="panel-head"><h2>Coverage matrix</h2></div><div class="table-wrap table-flush"><table><thead><tr><th>Scope</th><th>Control</th><th>State</th><th>Sources</th><th>Reason / required read</th></tr></thead><tbody>${coverage}</tbody></table></div></div>
      <div class="split stack-gap"><div class="panel" id="coverage-gaps-panel" tabindex="-1"><div class="panel-head"><h2>Coverage gaps</h2></div><div class="table-wrap table-flush"><table><thead><tr><th>Component</th><th>State</th><th>Scope</th><th>Reason</th></tr></thead><tbody>${gaps}</tbody></table></div></div>
      <div class="panel"><div class="panel-head"><h2>Source manifest</h2><span class="micro">${report.sources.length} request records</span></div><details class="panel-body"><summary>Show all source records</summary><div class="table-wrap"><table><thead><tr><th>Component</th><th>Method</th><th>Scope</th><th>Count</th><th>State</th></tr></thead><tbody>${sources}</tbody></table></div></details></div></div>`;
    bindCommon(document.getElementById("view-governance"));
  }

  function resolveItem(kind, id) {
    const key = kind === "inventory" ? normalizeArmId(id) : id;
    return itemIndexes[kind]?.get(key) || null;
  }

  function itemTitle(kind, item) {
    if (!item) return "Unknown item";
    if (kind === "finding") return item.title;
    if (kind === "access") return principalLabel(item);
    if (kind === "policy") return item.title || item.scenario || item.decision_id;
    if (kind === "access-event")
      return item.operation || item.reason || item.event_id;
    return item.name;
  }

  function toggleReview(kind, id, force) {
    const key = reviewKey(kind, id);
    const item = resolveItem(kind, id);
    if (!item) return;
    const add = force === undefined ? !state.review.has(key) : force;
    if (add) state.review.set(key, { kind, id });
    else state.review.delete(key);
    if (state.view === "review") renderReview();
    updateReviewCounts();
    syncReviewControls(kind, id);
    showToast(add ? "Added to review" : "Removed from review");
  }

  function syncReviewControls(kind, id) {
    const selected = state.review.has(reviewKey(kind, id));
    document
      .querySelectorAll("[data-review-kind][data-review-id]")
      .forEach((control) => {
        if (
          control.dataset.reviewKind !== kind ||
          control.dataset.reviewId !== id
        )
          return;
        applyReviewControlState(control, selected);
      });
  }

  function applyReviewControlState(control, selected) {
    if (control.matches('input[type="checkbox"]'))
      control.checked = selected;
    else {
      control.setAttribute("aria-pressed", String(selected));
      control.textContent = selected
        ? "Remove from review"
        : "Add to review";
    }
  }

  function reviewPayload() {
    return [...state.review.values()]
      .map((reference) => ({
        kind: reference.kind,
        id: reference.id,
        data: resolveItem(reference.kind, reference.id),
      }))
      .filter((item) => item.data);
  }

  function renderReview() {
    const all = reviewPayload();
    const page = pageData(all, state.reviewPage);
    state.reviewPage = page.page;
    const rows = page.rows
      .map(
        (item) => `<div class="review-item"><div><span class="badge">${escapeHtml(
          item.kind,
        )}</span> <strong>${escapeHtml(
          itemTitle(item.kind, item.data),
        )}</strong><p class="micro">${escapeHtml(item.id)}</p>${
          item.kind === "budget"
            ? `<p class="micro">${escapeHtml(
                item.data.subscription_label ||
                  subscriptionLabel(item.data.subscription_id),
              )} · <code>${escapeHtml(
                item.data.scope || "Scope not reported",
              )}</code></p>`
            : ""
        }</div><div>
          <button class="btn small" data-detail-kind="${item.kind}" data-detail-id="${attr(
            item.id,
          )}">Details</button>
          <button class="btn small" data-remove-review="${attr(
            reviewKey(item.kind, item.id),
          )}">Remove</button></div></div>`,
      )
      .join("");
    document.getElementById("view-review").innerHTML =
      viewHeader(
        "Review list",
        "Selections span filters and pages. Exports include the complete review set, not just this page.",
        '<button class="btn" data-export-review="json">Export JSON</button><button class="btn" data-export-review="csv">Export CSV</button><button class="btn" id="copy-review">Copy JSON</button><button class="btn" id="clear-review">Clear list</button>',
      ) +
      `${overviewBanner("review")}<div class="resultbar"><span><strong>${all.length}</strong> selected items · showing ${
        all.length ? page.start + 1 : 0
      }-${page.start + page.rows.length}</span>${pager(
        "review",
        all.length,
        page.page,
        page.pages,
      )}</div><div class="panel">${
        rows ||
        '<div class="review-empty"><h2>No review items yet</h2><p>Add items from any investigation view. Filters do not clear the list.</p></div>'
      }</div>`;
    const root = document.getElementById("view-review");
    root.querySelectorAll("[data-remove-review]").forEach((button) => {
      button.addEventListener("click", () => {
        state.review.delete(button.dataset.removeReview);
        renderReview();
        updateReviewCounts();
      });
    });
    root.querySelector("#clear-review")?.addEventListener("click", () => {
      state.review.clear();
      state.reviewPage = 1;
      renderReview();
      updateReviewCounts();
    });
    root
      .querySelector("#copy-review")
      ?.addEventListener("click", () => copyText(JSON.stringify(reviewPayload(), null, 2)));
    bindPager(root, "review", renderReview);
    bindCommon(root);
  }

  function scopePath(scope) {
    const parts = String(scope || "")
      .split("/")
      .filter(Boolean);
    return parts.length
      ? `<div class="scope-path">${parts
          .map((part) => `<span class="path-segment">${escapeHtml(part)}</span>`)
          .join("")}</div>`
      : '<span class="micro">No scope</span>';
  }

  function openRelatedFindings(item) {
    const ids = report.findings
      .filter(
        (finding) =>
          finding.finding_id !== item.finding_id &&
          (finding.scope === item.scope ||
            (item.resource_id && finding.resource_id === item.resource_id)),
      )
      .map((finding) => finding.finding_id);
    state.relatedIds = new Set(ids);
    state.excludedRelatedIds = null;
    state.findingPage = 1;
    closeDrawer({ restoreFocus: false });
    setView("findings");
  }

  function openInventoryFindings(item) {
    const ids = directResourceFindings(item).map(
      (finding) => finding.finding_id,
    );
    state.query = "";
    state.statuses.clear();
    state.severities.clear();
    state.control = "";
    state.scopes.clear();
    state.scopeQuery = "";
    state.sort = "priority";
    state.relatedIds = new Set(ids);
    state.excludedRelatedIds = null;
    state.findingPage = 1;
    closeDrawer({ restoreFocus: false });
    setView("findings");
  }

  function openWiderFindings() {
    const directIds = new Set(inventoryLinkedFindingIds());
    state.query = "";
    state.statuses.clear();
    state.severities.clear();
    state.control = "";
    state.scopes.clear();
    state.scopeQuery = "";
    state.sort = "priority";
    state.relatedIds = null;
    state.excludedRelatedIds = directIds;
    state.findingPage = 1;
    closeDrawer({ restoreFocus: false });
    setView("findings");
  }

  function guidanceHtml(guidance = {}) {
    const steps = guidance.next_steps || [];
    const firstAction =
      guidance.first_action ||
      steps[0] ||
      "Open the retained evidence and assign an owner.";
    return `<section class="guidance-block"><h3>${escapeHtml(
      guidance.disposition || "Operator action",
    )}</h3><div class="guidance-facts">
      <div><h4>What was checked</h4><p>${escapeHtml(
        guidance.what_was_checked ||
          "The named evidence sources at the affected scope.",
      )}</p></div>
      <div><h4>Concrete result</h4><p>${escapeHtml(
        guidance.concrete_result ||
          guidance.what_was_observed ||
          "Open the retained evidence for the observed result.",
      )}</p></div>
      <div><h4>Not checked / why</h4><p>${escapeHtml(
        guidance.what_was_not_checked ||
          "No conclusion extends beyond the retained management metadata.",
      )}</p></div>
    </div>${guidanceContextHtml(
      guidance.evidence_context || {},
    )}<div class="kvs">
      <div><dt>Suggested owner</dt><dd>${escapeHtml(
        guidance.suggested_owner ||
          guidance.responsible_role ||
          "Named owner",
      )}</dd></div>
      <div><dt>Inspect</dt><dd>${escapeHtml(
        guidance.inspect_destination ||
          guidance.where_to_go ||
          "Named scope and source",
      )}</dd></div>
      <div><dt>Consequence</dt><dd>${escapeHtml(
        guidance.consequence ||
          guidance.why_it_matters ||
          "An owner decision is required.",
      )}</dd></div>
      <div><dt>Affected scope</dt><dd><code>${escapeHtml(
        guidance.affected_scope || "See item scope",
      )}</code></dd></div>
    </div><p class="guidance-first-action"><strong>First useful action:</strong> ${escapeHtml(
      firstAction,
    )}</p>${
      steps.length
        ? `<h4>Full action sequence</h4><ol>${steps
            .map((step) => `<li>${escapeHtml(step)}</li>`)
            .join("")}</ol>`
        : ""
    }<p><strong>Evidence that closes this item:</strong> ${escapeHtml(
      guidance.closure_evidence ||
        guidance.expected_outcome ||
        "Owner records the verified outcome.",
    )}</p><p><strong>If unmet:</strong> ${escapeHtml(
      guidance.if_unmet || "Keep the item open and assign follow-up.",
    )}</p><p class="micro">${escapeHtml(
      guidance.status_explanation || "",
    )}</p>${
      guidance.severity_note
        ? `<div class="warning">${escapeHtml(
            guidance.severity_note,
          )}</div>`
        : ""
    }</section>`;
  }

  function technicalDetailsHtml(data, label = "Technical fields") {
    if (!data || typeof data !== "object" || Array.isArray(data))
      return "";
    if (!Object.keys(data).length) return "";
    return `<details class="technical-fields"><summary>${escapeHtml(
      label,
    )}</summary><pre>${escapeHtml(
      JSON.stringify(data, null, 2),
    )}</pre></details>`;
  }

  function itemGuidance(kind, item) {
    const status = item.status || "REVIEW";
    const dispositions = {
      FAIL: "Action required",
      UNKNOWN: "Evidence required",
      REVIEW: "Owner review",
      PASS: "No immediate change",
      NOT_APPLICABLE: "Document not applicable",
    };
    if (kind === "access") {
      return {
        disposition: dispositions[status] || "Owner review",
        status_explanation:
          status === "UNKNOWN"
            ? "Role-definition, condition, or PIM duration evidence is incomplete. A missing optional display name does not cause this UNKNOWN decision."
            : "Review role potential, assignment scope, PIM state, and ownership; this does not prove permission use.",
        responsible_role: "Identity and Azure RBAC owner",
        where_to_go: "Access investigation and the named IAM/PIM scope",
        why_it_matters:
          "Broad or standing access can inherit to multiple AI resources.",
        affected_scope: (item.assignments || [])[0]?.scope,
        next_steps: [
          item.narrowing_suggestion ||
            "Confirm business need and narrow unnecessary access.",
          "Confirm principal ownership, inheritance, PIM approval, and activation duration.",
          "Record the access-review decision and rerun after changes.",
        ],
        expected_outcome:
          "Every assignment is owned, justified, scoped, and supported by current PIM evidence.",
        if_unmet:
          "Assign identity follow-up; do not remove access without owner validation.",
      };
    }
    if (kind === "budget") {
      return {
        disposition: dispositions[status] || "Owner review",
        status_explanation:
          "Budget/anomaly configuration is visibility evidence, not a spending cap or proof of notification delivery.",
        responsible_role: "FinOps or subscription cost owner",
        where_to_go: "Budgets and anomaly alerts",
        why_it_matters:
          "Missing, expired, or unowned notifications can delay abnormal-spend response.",
        affected_scope: item.scope,
        next_steps: [
          item.action || "Review scope, thresholds, schedule, and recipients.",
          item.verify || "Rerun and validate delivery separately.",
        ],
        expected_outcome:
          item.expected_state ||
          "Current owned notifications and separately verified delivery.",
        if_unmet:
          "Keep the cost item open and assign it to the subscription/FinOps owner.",
      };
    }
    if (kind === "policy") {
      return {
        disposition: dispositions[status] || "Owner review",
        status_explanation:
          "The decision is inferred from readable Policy metadata; it is not a live deployment test.",
        responsible_role: "Azure Policy or landing-zone owner",
        where_to_go: "Policies / guardrails > exact decision trace",
        why_it_matters:
          "Scope, parameters, effects, exclusions, and exemptions determine the real create-time decision.",
        affected_scope: item.scope || item.subscription_id,
        next_steps: [
          item.action || "Review every policy trace and exception.",
          item.verify ||
            "Confirm the effective decision in the approved policy workflow.",
        ],
        expected_outcome:
          item.conclusion ||
          "The policy owner records the effective decision and any approved exception.",
        if_unmet:
          "Keep the scenario unresolved; do not claim a deny from assignment presence alone.",
      };
    }
    if (kind === "access-event") {
      const coverageGap = item.origin === "SCANNER_COVERAGE_GAP";
      const scannerReadDenied = coverageGap && item.explicit_denial;
      return {
        disposition: scannerReadDenied
          ? "Scanner read was denied"
          : coverageGap
            ? "Restore or document evidence"
          : item.explicit_denial
            ? "Investigate historical denial"
            : "Review historical record",
        status_explanation: scannerReadDenied
          ? "The service explicitly denied this scanner read. That proves only the evidence request was denied; it is not a historical workload operation or proof that the assessed control failed."
          : coverageGap
            ? "This record is a scanner coverage gap, not a historical operation or proof that access was denied."
          : "This is retained historical evidence; it is separate from current scanner coverage.",
        responsible_role: coverageGap
          ? "AIxSec scan operator or source owner"
          : "SOC or operation owner",
        where_to_go: item.portal_path,
        why_it_matters: item.reason,
        affected_scope: item.scope,
        next_steps: [item.safe_next_step],
        expected_outcome: coverageGap
          ? "The source becomes readable or the exclusion is approved and documented."
          : "The event is correlated with an approved change, incident, or documented benign outcome.",
        if_unmet: item.unassessed,
      };
    }
    return {
      disposition: "Owner review",
      status_explanation:
        "Review the item context and technical fields with the named resource owner.",
      responsible_role: "Resource owner",
      where_to_go: "Named Azure resource",
      why_it_matters: "The item contributes context to the security assessment.",
      affected_scope: item.scope || item.id,
      next_steps: [
        "Confirm ownership and compare the item with the approved design.",
      ],
      expected_outcome: "The owner records an approved disposition.",
      if_unmet: "Create owned follow-up work.",
    };
  }

  function openDrawer(kind, id) {
    const item = resolveItem(kind, id);
    if (!item) return;
    let body = `<div>${item.status ? badge(item.status) : ""} ${
      item.severity
        ? `<span class="${attr(item.severity)}">${escapeHtml(item.severity)}</span>`
        : ""
    }</div>`;
    if (kind === "finding") {
      const relatedCount = report.findings.filter(
        (finding) =>
          finding.finding_id !== id &&
          (finding.scope === item.scope ||
            (item.resource_id && finding.resource_id === item.resource_id)),
      ).length;
      body += `<h2>${escapeHtml(item.control)}</h2>${guidanceHtml(
        item.guidance,
      )}${scopePath(item.scope)}<h3>Evidence</h3>${(item.evidence || [])
        .map(
          (evidence) => `<div class="evidence"><strong>${escapeHtml(
            evidence.kind,
          )}</strong> ${escapeHtml(evidence.summary)}<p class="micro">${escapeHtml(
            evidence.source,
          )} · ${escapeHtml(
            evidence.collected_at,
          )}</p>${technicalDetailsHtml(
            evidence.data,
            "Show populated technical fields",
          )}</div>`,
        )
        .join("")}${
        relatedCount
          ? `<p><button class="btn" id="open-related">Open all ${relatedCount} related findings</button></p>`
          : ""
      }`;
    } else if (kind === "inventory") {
      const related = directResourceFindings(item);
      const relationship = item.ai_gateway_relationship || {};
      const network = item.apim_network || {};
      body += `<p><strong>${escapeHtml(inventoryFamily(item))}</strong> · ${escapeHtml(
        item.classification,
      )}</p>${scopePath(item.id)}
        <div class="kvs">
          <div><dt>Subscription</dt><dd>${escapeHtml(
            item.subscription_name || "Tenant/shared",
          )}</dd></div>
          <div><dt>Resource group</dt><dd>${escapeHtml(
            item.resource_group || "Not available",
          )}</dd></div>
          <div><dt>Direct findings</dt><dd>${related.length}${
            related.length ? "" : " — not a pass"
          }</dd></div>
          ${
            item.apim_network
              ? `<div><dt>AI gateway relationship</dt><dd>${escapeHtml(
                  relationship.relationship_state || "Unresolved",
                )}</dd></div>
          <div><dt>APIM ingress posture</dt><dd>${escapeHtml(
            network.effective_gateway_posture || "Unresolved",
          )}</dd></div>
          <div><dt>Public network setting</dt><dd>${escapeHtml(
            network.public_network_access || "Unresolved",
          )}</dd></div>
          <div><dt>Virtual network type / tier</dt><dd>${escapeHtml(
            network.virtual_network_type || "Unresolved",
          )} / ${escapeHtml(network.sku_name || "Unresolved")}</dd></div>`
              : ""
          }
        </div>
        ${
          item.boundary
            ? `<div class="warning">${escapeHtml(item.boundary)}</div>`
            : ""
        }
        ${
          item.apim_network
            ? `<h3>API Management network evidence</h3><pre>${escapeHtml(
                JSON.stringify(network, null, 2),
              )}</pre><h3>Sanitized AI relationship evidence</h3><pre>${escapeHtml(
                JSON.stringify(
                  {
                    ...relationship,
                    identity_ai_resource_ids:
                      item.identity_ai_resource_ids || [],
                  },
                  null,
                  2,
                ),
              )}</pre>`
            : ""
        }
        <h3>Directly related findings</h3>${
          related.length
            ? related
                .map(
                  (finding) => `<div class="evidence">${badge(
                    finding.status,
                  )} <span class="${attr(finding.severity)}">${escapeHtml(
                    finding.severity,
                  )}</span> <strong>${escapeHtml(
                    finding.title,
                  )}</strong><p>${escapeHtml(
                    finding.recommendation,
                  )}</p><button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
                    finding.finding_id,
                  )}">Finding evidence</button></div>`,
                )
                .join("") +
              `<p><button class="btn" id="open-resource-findings">Open all ${related.length} direct findings</button></p>`
            : '<div class="no-results">No finding is directly keyed to this exact resource ID or scope. Review coverage and tenant/shared findings; this is not a pass.</div>'
        }<p><button class="btn" id="open-wider-findings">Open ${
          report.findings.length - inventoryLinkedFindingIds().size
        } wider and unlinked findings</button> <button class="btn" id="open-all-findings">Reset to all findings</button></p>`;
    } else if (kind === "access") {
      const displayName = principalDisplayName(item);
      const identityLabel = principalLabel(item);
      const grants = (item.assignments || [])
        .map(
          (assignment) => `<tr><td>${escapeHtml(
            assignment.role_name || "Role name unavailable",
          )}</td><td>${escapeHtml(
            assignment.pim_state || "PIM state unavailable",
          )}</td><td><code>${escapeHtml(
            assignment.scope || "Scope unavailable",
          )}</code></td><td>${escapeHtml(
            assignment.role_definition_state === "READABLE"
              ? "Role definition read"
              : "Role definition unavailable",
          )}</td></tr>`,
        )
        .join("");
      body += `<h2>${escapeHtml(identityLabel)}</h2>${guidanceHtml(
        itemGuidance(kind, item),
      )}<dl class="kvs">
        <div><dt>Principal type</dt><dd>${escapeHtml(
          principalTypeLabel(item),
        )}</dd></div>
        <div><dt>Display name</dt><dd>${escapeHtml(
          displayName || "Not returned",
        )}</dd></div>
        <div><dt>Object ID</dt><dd><code>${escapeHtml(
          item.principal_id || "Unavailable",
        )}</code></dd></div>
        <div><dt>Identity evidence</dt><dd>${escapeHtml(
          principalResolutionLabel(item),
        )}</dd></div>
        <div><dt>Name source</dt><dd>${escapeHtml(
          item.identity_source ||
            item.name_source ||
            "No display-name source retained",
        )}</dd></div>
        <div><dt>Grant count</dt><dd>${escapeHtml(
          countedLabel(item.assignment_count || 0, "assignment"),
        )}</dd></div>
      </dl>${
        !displayName && item.identity_lookup_note
          ? `<div class="warning"><strong>Display-name lookup:</strong> ${escapeHtml(
              item.identity_lookup_note,
            )}</div>`
          : ""
      }<h3>Grant paths</h3><div class="table-wrap"><table><thead><tr><th>Role</th><th>PIM state</th><th>Scope</th><th>Definition evidence</th></tr></thead><tbody>${
        grants ||
        '<tr><td colspan="4">No grant path was retained.</td></tr>'
      }</tbody></table></div>`;
    } else {
      body += `${guidanceHtml(
        itemGuidance(kind, item),
      )}${technicalDetailsHtml(item, "Show technical fields")}`;
    }
    body += `<p><button class="btn" data-copy="${attr(
      id,
    )}">Copy item ID</button> <button class="btn" data-review-kind="${attr(
      kind,
    )}" data-review-id="${attr(id)}">Add/remove review</button></p>`;
    activateDrawer(itemTitle(kind, item), body);
    document.getElementById("open-related")?.addEventListener("click", () => openRelatedFindings(item));
    document
      .getElementById("open-resource-findings")
      ?.addEventListener("click", () => openInventoryFindings(item));
    document
      .getElementById("open-wider-findings")
      ?.addEventListener("click", () => openWiderFindings());
    document.getElementById("open-all-findings")?.addEventListener("click", () => {
      resetFindingFilters();
      closeDrawer({ restoreFocus: false });
      setView("findings");
    });
  }

  function closeDrawer({ restoreFocus = true } = {}) {
    const drawer = document.getElementById("drawer");
    const wasOpen = drawer.classList.contains("open");
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    drawer.inert = true;
    if (restoreFocus && wasOpen) {
      if (
        drawerOpener?.isConnected &&
        !drawerOpener.closest('[aria-hidden="true"]')
      )
        drawerOpener.focus();
      else focusViewHeading(state.view);
    }
    drawerOpener = null;
  }

  function bindCommon(root) {
    if (!root) return;
    root.querySelectorAll("[data-overview-target]").forEach((button) => {
      if (
        !button.getAttribute("aria-label") &&
        button.dataset.overviewLabel
      )
        button.setAttribute(
          "aria-label",
          button.dataset.overviewLabel,
        );
      button.addEventListener("click", () =>
        openOverviewTarget(
          button.dataset.overviewTarget,
          button.dataset.overviewValue || "",
          button.dataset.overviewLabel ||
            button.getAttribute("aria-label") ||
            button.textContent.trim(),
        ),
      );
    });
    bindViewButtons(root);
    root.querySelectorAll("[data-detail-kind]").forEach((button) => {
      button.addEventListener("click", () =>
        openDrawer(button.dataset.detailKind, button.dataset.detailId),
      );
    });
    root.querySelectorAll("[data-review-kind]").forEach((button) => {
      const kind = button.dataset.reviewKind;
      const id = button.dataset.reviewId;
      applyReviewControlState(
        button,
        state.review.has(reviewKey(kind, id)),
      );
      if (button.matches('input[type="checkbox"]')) return;
      button.addEventListener("click", () => toggleReview(kind, id));
    });
    root.querySelectorAll("[data-copy]").forEach((button) => {
      button.addEventListener("click", () => copyText(button.dataset.copy));
    });
    root.querySelectorAll("[data-export-review]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          reviewPayload(),
          `aixsec-review.${button.dataset.exportReview}`,
          button.dataset.exportReview,
        ),
      );
    });
  }

  function flatten(value, prefix = "", output = {}) {
    for (const [key, item] of Object.entries(value || {})) {
      const next = prefix ? `${prefix}.${key}` : key;
      if (item && typeof item === "object" && !Array.isArray(item)) flatten(item, next, output);
      else output[next] = Array.isArray(item) ? JSON.stringify(item) : item;
    }
    return output;
  }

  function toCsv(rows) {
    const flattened = rows.map((row) => flatten(row));
    const headers = [...new Set(flattened.flatMap((row) => Object.keys(row)))];
    const cell = (value) => {
      let text = String(value ?? "");
      if (/^[=+\-@\t\r]/.test(text.trimStart())) text = `'${text}`;
      return `"${text.replace(/"/g, '""')}"`;
    };
    return [
      headers.map(cell).join(","),
      ...flattened.map((row) => headers.map((header) => cell(row[header])).join(",")),
    ].join("\r\n");
  }

  function exportData(rows, name, type) {
    const text = type === "csv" ? toCsv(rows) : JSON.stringify(rows, null, 2);
    const blob = new Blob([text], {
      type: type === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Download requested for ${rows.length} items`);
  }

  function showManualCopy(text) {
    let dialog = document.getElementById("copy-dialog");
    if (!dialog) {
      dialog = document.createElement("dialog");
      dialog.id = "copy-dialog";
      dialog.className = "copy-dialog";
      dialog.setAttribute("aria-labelledby", "copy-dialog-title");
      dialog.innerHTML =
        '<form method="dialog"><div class="drawer-head"><h2 id="copy-dialog-title">Copy manually</h2><button class="btn small" value="close">Close</button></div><div class="panel-body"><p>Automatic copy was unavailable. Select the text below and copy it with the browser or operating-system command.</p><label for="copy-fallback-text">Report text</label><textarea id="copy-fallback-text" readonly></textarea></div></form>';
      document.body.appendChild(dialog);
    }
    const textarea = document.getElementById("copy-fallback-text");
    textarea.value = text;
    if (!dialog.open) dialog.showModal();
    textarea.focus();
    textarea.select();
  }

  async function copyText(text) {
    let copied = false;
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      document.body.appendChild(textarea);
      textarea.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      }
      textarea.remove();
    }
    if (copied) {
      showToast("Copied locally");
      return;
    }
    showManualCopy(text);
    showToast("Automatic copy unavailable; copy manually");
  }

  function printViewSummary() {
    const labels = Object.fromEntries(navItems);
    const summaries = {
      findings: `${filteredFindings().length} matched findings; page ${state.findingPage}`,
      policies: `${filteredPolicyDecisions().length} matched policy decisions; page ${state.policyPage}`,
      blocked: `${filteredAccessEvents().length} matched records; page ${state.blockedPage}`,
      monitoring: `${filteredDetectionFindings().length} matched detection records; page ${state.monitoringDetectionPage}`,
      access: `${filteredAccessReviews().length} matched access reviews; page ${state.accessPage}`,
      inventory: `${filteredInventory().length} matched resources; page ${state.inventoryPage}`,
      review: `${reviewPayload().length} selected items; page ${state.reviewPage}`,
    };
    return `Printed view: ${labels[state.view] || state.view}. ${
      summaries[state.view] || "Current rendered view"
    }. This printout includes only the visible view and rendered page, not hidden views or every unrendered match.`;
  }

  function preparePrint() {
    document.getElementById("print-context")?.remove();
    const context = document.createElement("section");
    context.id = "print-context";
    context.className = "print-context";
    context.innerHTML =
      "<h2>AIxSec print scope</h2><p></p><p class=\"micro\"></p>";
    context.querySelector("p").textContent = printViewSummary();
    context.querySelector(".micro").textContent = `${formatUtcTimestamp(
      report.metadata.generated_at,
    )} · ${scopeLabel()} · ${report.metadata.scan_state}`;
    document
      .querySelector('[data-view-panel].active')
      ?.prepend(context);
  }

  function cleanupPrint() {
    document.getElementById("print-context")?.remove();
  }

  function init() {
    const scope = scopeLabel();
    document.getElementById(
      "scope-line",
    ).textContent = `${report.metadata.scan_state} · ${scope} · ${formatUtcTimestamp(
      report.metadata.generated_at,
    )}`;
    const drawer = document.getElementById("drawer");
    drawer.setAttribute("role", "dialog");
    drawer.setAttribute("aria-labelledby", "drawer-title");
    drawer.inert = true;
    document
      .getElementById("drawer-close")
      .addEventListener("click", () => closeDrawer());
    document.addEventListener("keydown", (event) => {
      if (
        event.key === "Escape" &&
        drawer.classList.contains("open")
      )
        closeDrawer();
    });
    window.addEventListener("beforeprint", preparePrint);
    window.addEventListener("afterprint", cleanupPrint);
    document.querySelectorAll("[data-export-review]").forEach((button) => {
      button.addEventListener("click", () =>
        exportData(
          reviewPayload(),
          `aixsec-review.${button.dataset.exportReview}`,
          button.dataset.exportReview,
        ),
      );
    });
    renderNavigation();
    bindViewButtons(document.querySelector(".topbar"));
    setView("overview", { focusHeading: false, scroll: false });
  }

  init();
})();
