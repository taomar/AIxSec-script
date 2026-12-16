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
    ["monitoring", "Logging paths"],
    ["access", "Access"],
    ["budgets", "Budgets"],
    ["inventory", "Inventory"],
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
    review: new Map(),
    accessQuery: "",
    accessCategory: "",
    accessStatus: "",
    inventoryQuery: "",
    policyQuery: "",
    policyState: "",
    policyCategory: "",
    policyScope: "",
    blockedQuery: "",
    blockedCategory: "",
    blockedScope: "",
    findingPage: 1,
    policyPage: 1,
    blockedPage: 1,
    accessPage: 1,
    inventoryPage: 1,
    reviewPage: 1,
    pageSize: 50,
  };

  const escapeHtml = (value) =>
    String(value ?? "").replace(
      /[&<>"']/g,
      (character) =>
        ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
          character
        ],
    );
  const attr = escapeHtml;
  const reviewKey = (kind, id) => `${kind}:${id}`;
  const reviewCount = () => state.review.size;
  const shortId = (value) => {
    const text = String(value ?? "");
    return text.length > 46 ? `${text.slice(0, 21)}…${text.slice(-18)}` : text;
  };
  const subscriptionLabel = (id) =>
    report.subscriptions.find((item) => item.subscriptionId === id)?.displayLabel ||
    id ||
    "Tenant/shared";
  const singleSubscription = () =>
    report.subscriptions.length === 1
      ? report.subscriptions.find(() => true)
      : null;
  const subscriptionFromResourceId = (value) =>
    String(value ?? "").match(/\/subscriptions\/([^/?]+)/i)?.[1] || null;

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

  function viewHeader(title, description, actions = "") {
    return `<div class="view-head"><div><h1>${escapeHtml(title)}</h1><p>${escapeHtml(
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
      <label class="micro">Page <input data-page-jump="${kind}" type="number" min="1" max="${pages}" value="${page}" style="width:4.5rem;height:30px;background:var(--p);color:var(--text);border:1px solid var(--line);border-radius:5px;padding:.2rem .35rem"> of ${pages}</label>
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

  function setView(view) {
    state.view = view;
    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.viewPanel === view);
    });
    document.querySelectorAll(".nav-btn").forEach((button) => {
      button.setAttribute("aria-selected", String(button.dataset.view === view));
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
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function monitoringFindings() {
    const controls = new Set([
      "Security logging",
      "Security monitoring",
      "Microsoft Sentinel",
      "Sentinel ingestion",
      "Sentinel analytics",
      "Sentinel retention",
    ]);
    return report.findings.filter((finding) => controls.has(finding.control));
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
    document.getElementById("nav").innerHTML = navItems
      .map(
        ([id, name]) => `<button class="nav-btn" data-view="${id}" aria-selected="${
          id === state.view
        }"><span>${name}</span>${
          counts[id] === undefined ? "" : `<span class="count-pill">${counts[id]}</span>`
        }</button>`,
      )
      .join("");
    document.getElementById("top-review-count").textContent = reviewCount();
    document.querySelectorAll("[data-view]").forEach((button) => {
      button.addEventListener("click", () => setView(button.dataset.view));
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

  function renderOverview() {
    const summary = report.summary;
    const decisions = summary.decision_counts;
    const syntheticWarning = report.metadata.synthetic
      ? '<div class="warning"><strong>Synthetic demonstration:</strong> Every identifier and finding in this report is fabricated.</div>'
      : "";
    const priorities = report.priorities
      .map(
        (priority) => `<div class="priority">
          <div>${badge(priority.status)}<br><span class="${attr(priority.severity)}">${escapeHtml(
            priority.severity,
          )}</span></div>
          <div><strong>${escapeHtml(priority.control)}</strong><p class="micro">${
            priority.finding_ids.length
          } findings · ${priority.affected_assets.length} assets/scopes</p></div>
          <div>${escapeHtml(priority.action)}</div>
          <div><button class="btn small" data-priority-control="${attr(
            priority.control,
          )}" data-priority-status="${attr(priority.status)}">Investigate</button></div>
        </div>`,
      )
      .join("");
    const coverage = report.coverage_matrix
      .filter((item) => item.subscription_id || item.state !== "UNASSESSED")
      .map(
        (item) => `<tr><td>${escapeHtml(
          item.subscription_label || item.scope_label,
        )}</td><td>${escapeHtml(item.control)}</td><td>${badge(
          item.state,
        )}</td><td>${item.successful_source_count} complete · ${
          item.incomplete_source_count
        } incomplete · ${item.coverage_gap_count} gaps</td></tr>`,
      )
      .join("");
    const scopeSummary =
      report.subscriptions.length === 1
        ? singleSubscription()?.displayLabel
        : `${report.subscriptions.length} assessed subscriptions`;
    document.getElementById("view-overview").innerHTML =
      viewHeader(
        "Investigation overview",
        "Start with decisions and evidence gaps. Passing observations never offset failures or unknown coverage.",
        '<button class="btn" data-view="findings">Open findings</button>',
      ) +
      `${syntheticWarning}<div class="warning restricted"><strong>Restricted report.</strong> ${escapeHtml(
        scopeSummary,
      )} · ${escapeHtml(report.metadata.generated_at)} · Scan ${escapeHtml(
        report.metadata.scan_state,
      )}. Exports remain local.</div>
      <div class="metrics">
        ${metric("Confirmed failures", decisions.confirmed_failures, "fail")}
        ${metric("Needs review", decisions.needs_review, "review")}
        ${metric("Unknown / unreadable", decisions.unknown_due_to_coverage, "unknown")}
        ${metric("Assets/scopes", summary.affected_asset_count)}
        ${metric("Principals", summary.unique_principal_count)}
        ${metric("Observed denial records*", summary.explicit_denial_count || 0)}
        ${metric("Coverage gaps", summary.coverage_gap_count)}
      </div>
      <p class="micro">* Retained explicit-denial evidence only; history and visibility can be incomplete. Open Blocked / unreadable for classifications and scope.</p>
      <div class="split">
        <div class="panel"><div class="panel-head"><h2>Prioritized actions</h2><span class="micro">Critical/high only, original scores</span></div>${
          priorities || '<div class="panel-body subtle">No critical/high priorities.</div>'
        }</div>
        <div class="panel"><div class="panel-head"><h2>Privilege path</h2></div><div class="panel-body">
          <div class="kvs">
            <div><dt>Inherited critical grants</dt><dd class="CRITICAL"><strong>${inheritedCriticalCount()}</strong></dd></div>
            <div><dt>Direct critical grants</dt><dd class="CRITICAL"><strong>${directCriticalCount()}</strong></dd></div>
            <div><dt>Human principals</dt><dd>${
              report.access_reviews.filter((item) => item.principal_category === "human").length
            }</dd></div>
            <div><dt>Workload principals</dt><dd>${
              report.access_reviews.filter((item) => item.principal_category === "workload").length
            }</dd></div>
          </div>
          <p class="micro">Inherited counts use each observed assignment source scope. Parent grants are not blindly copied into every subscription.</p>
          <button class="btn" data-view="access">Review access</button>
        </div></div>
      </div>
      <div class="panel" style="margin-top:1rem"><div class="panel-head"><h2>Coverage at a glance</h2><button class="btn small" data-view="governance">Open evidence</button></div>
        <div class="table-wrap" style="border:0;border-radius:0"><table><thead><tr><th>Scope</th><th>Control</th><th>State</th><th>Evidence</th></tr></thead><tbody>${coverage}</tbody></table></div>
      </div>`;
    bindCommon(document.getElementById("view-overview"));
    document.querySelectorAll("[data-priority-control]").forEach((button) => {
      button.addEventListener("click", () => {
        state.control = button.dataset.priorityControl;
        state.statuses = new Set([button.dataset.priorityStatus]);
        state.findingPage = 1;
        setView("findings");
      });
    });
  }

  function filteredFindings() {
    let rows = report.findings.filter((finding) => {
      const text = JSON.stringify(finding).toLowerCase();
      const scopeMatch =
        !state.scopes.size ||
        [...findingSubscriptionIds(finding)].some((id) => state.scopes.has(id));
      return (
        (!state.query || text.includes(state.query.toLowerCase())) &&
        (!state.statuses.size || state.statuses.has(finding.status)) &&
        (!state.severities.size || state.severities.has(finding.severity)) &&
        (!state.control || finding.control === state.control) &&
        scopeMatch &&
        (!state.relatedIds || state.relatedIds.has(finding.finding_id))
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
        (value) => `<button class="chip ${selected.has(value) ? "active" : ""}" data-chip-key="${
          key
        }" data-chip-value="${attr(value)}" aria-pressed="${selected.has(value)}">${escapeHtml(
          value,
        )}</button>`,
      )
      .join("");
  }

  function findingFilterSummary() {
    return [
      ...(state.query ? [`Search: ${state.query}`] : []),
      ...[...state.statuses].map((value) => `Status: ${value}`),
      ...[...state.severities].map((value) => `Severity: ${value}`),
      ...(state.control ? [`Control: ${state.control}`] : []),
      ...[...state.scopes].map((value) => `Scope: ${subscriptionLabel(value)}`),
      ...(state.relatedIds ? [`Related findings: ${state.relatedIds.size}`] : []),
    ];
  }

  function scopeOptionsHtml() {
    const query = state.scopeQuery.toLowerCase();
    const subscriptions = report.subscriptions.filter((subscription) =>
      `${subscription.displayName} ${subscription.subscriptionId}`.toLowerCase().includes(query),
    );
    return subscriptions
      .map(
        (subscription) => `<label><input type="checkbox" data-scope-id="${attr(
          subscription.subscriptionId,
        )}" ${state.scopes.has(subscription.subscriptionId) ? "checked" : ""}> ${escapeHtml(
          subscription.displayLabel,
        )}</label>`,
      )
      .join("");
  }

  function renderScopePicker() {
    return `<details class="panel-body" style="padding:.45rem .6rem">
      <summary>Subscriptions (${state.scopes.size || "all"} selected)</summary>
      <div class="field" style="margin-top:.45rem"><label for="scope-search">Find subscription</label><input id="scope-search" value="${attr(
        state.scopeQuery,
      )}" placeholder="Name or ID"></div>
      <div id="scope-options" style="display:grid;gap:.25rem;max-height:180px;overflow:auto;margin-top:.4rem">
        ${scopeOptionsHtml()}
      </div>
    </details>`;
  }

  function bindScopeOptions() {
    document.querySelectorAll("#scope-options [data-scope-id]").forEach((checkbox) => {
      checkbox.addEventListener("change", () => {
        checkbox.checked
          ? state.scopes.add(checkbox.dataset.scopeId)
          : state.scopes.delete(checkbox.dataset.scopeId);
        state.findingPage = 1;
        renderFindingResults();
      });
    });
  }

  function renderScopeOptions() {
    const options = document.getElementById("scope-options");
    if (!options) return;
    options.innerHTML = scopeOptionsHtml();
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
      `<div class="toolbar">
        <div class="field"><label for="finding-search">Search all finding content</label><input id="finding-search" value="${attr(
          state.query,
        )}" placeholder="Asset, role, control, reason, ID…"></div>
        <div class="field"><label for="control-filter">Control</label><select id="control-filter"><option value="">All controls</option>${controls
          .map(
            (control) =>
              `<option ${state.control === control ? "selected" : ""}>${escapeHtml(
                control,
              )}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="sort-filter">Sort</label><select id="sort-filter">
          <option value="priority" ${state.sort === "priority" ? "selected" : ""}>Priority</option>
          <option value="title" ${state.sort === "title" ? "selected" : ""}>Title</option>
          <option value="control" ${state.sort === "control" ? "selected" : ""}>Control</option>
          <option value="scope" ${state.sort === "scope" ? "selected" : ""}>Scope</option>
        </select></div>
        <button class="btn" id="reset-filters">Reset filters</button>
      </div>
      ${renderScopePicker()}
      <div class="chip-row" aria-label="Status filters">${chipGroup(
        ["FAIL", "UNKNOWN", "REVIEW", "PASS", "NOT_APPLICABLE"],
        state.statuses,
        "status",
      )}</div>
      <div class="chip-row" aria-label="Severity filters">${chipGroup(
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        state.severities,
        "severity",
      )}</div>
      <div id="finding-results"></div>`;
    bindFindingControls();
    renderFindingResults();
    bindCommon(document.getElementById("view-findings"));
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
          <input class="finding-check" type="checkbox" aria-label="Add ${attr(
            finding.title,
          )} to review" data-review-kind="finding" data-review-id="${attr(
            finding.finding_id,
          )}" ${state.review.has(reviewKey("finding", finding.finding_id)) ? "checked" : ""}>
          <div>${badge(finding.status)}<br><span class="${attr(
            finding.severity,
          )}">${escapeHtml(finding.severity)}</span></div>
          <div><h3>${escapeHtml(finding.title)}</h3><p class="micro">${escapeHtml(
            finding.control,
          )}</p></div>
          <div class="scope-cell"><strong>${escapeHtml(
            finding.subscription_name || "Tenant/shared",
          )}</strong><p><code>${escapeHtml(finding.scope)}</code></p></div>
          <div class="action-cell"><p>${escapeHtml(
            finding.recommendation,
          )}</p><span class="micro">${escapeHtml(
            finding.evidence?.[0]?.summary || "Evidence available in details",
          )}</span></div>
          <button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
            finding.finding_id,
          )}">Details</button>
        </article>`,
      )
      .join("");
    const from = all.length ? page.start + 1 : 0;
    const to = page.start + page.rows.length;
    const active = findingFilterSummary();
    root.innerHTML = `<div class="resultbar">
        <div><strong>${from}-${to}</strong> on this page · <strong>${
          all.length
        }</strong> matched · ${report.findings.length} total · <strong>${
          state.review.size
        }</strong> review items</div>
        <div class="active-filters">${
          active.length
            ? active.map((value) => `<span class="badge">${escapeHtml(value)}</span>`).join("")
            : '<span class="micro">No active filters</span>'
        }</div>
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
      renderNavigation();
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
      renderNavigation();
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
    state.query = "";
    state.statuses.clear();
    state.severities.clear();
    state.control = "";
    state.scopes.clear();
    state.scopeQuery = "";
    state.sort = "priority";
    state.relatedIds = null;
    state.findingPage = 1;
    renderFindings();
  }

  function bindFindingControls() {
    const root = document.getElementById("view-findings");
    root.querySelector("#finding-search")?.addEventListener("input", (event) => {
      state.query = event.target.value;
      state.findingPage = 1;
      renderFindingResults();
    });
    root.querySelector("#control-filter")?.addEventListener("change", (event) => {
      state.control = event.target.value;
      state.findingPage = 1;
      renderFindingResults();
    });
    root.querySelector("#sort-filter")?.addEventListener("change", (event) => {
      state.sort = event.target.value;
      state.findingPage = 1;
      renderFindingResults();
    });
    root.querySelector("#reset-filters")?.addEventListener("click", resetFindingFilters);
    root.querySelector("#scope-search")?.addEventListener("input", (event) => {
      state.scopeQuery = event.target.value;
      renderScopeOptions();
    });
    bindScopeOptions();
    root.querySelectorAll("[data-chip-key]").forEach((button) => {
      button.addEventListener("click", () => {
        const selected = button.dataset.chipKey === "status" ? state.statuses : state.severities;
        selected.has(button.dataset.chipValue)
          ? selected.delete(button.dataset.chipValue)
          : selected.add(button.dataset.chipValue);
        state.findingPage = 1;
        renderFindings();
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
  }

  function filteredPolicyDecisions() {
    return report.policy_decisions.filter((decision) => {
      const text = JSON.stringify(decision).toLowerCase();
      return (
        (!state.policyQuery || text.includes(state.policyQuery.toLowerCase())) &&
        (!state.policyState || decision.decision_state === state.policyState) &&
        (!state.policyCategory || decision.category === state.policyCategory) &&
        (!state.policyScope || decision.subscription_id === state.policyScope)
      );
    });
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
      <div class="toolbar">
        <div class="field"><label for="policy-search">Search scenarios, assignment IDs, effects or parameters</label><input id="policy-search" value="${attr(
          state.policyQuery,
        )}"></div>
        <div class="field"><label for="policy-state">Decision state</label><select id="policy-state"><option value="">All states</option>${states
          .map(
            (value) =>
              `<option ${state.policyState === value ? "selected" : ""}>${escapeHtml(
                value,
              )}</option>`,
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
        <div class="field"><label for="policy-scope">Subscription</label><select id="policy-scope"><option value="">All subscriptions</option>${report.subscriptions
          .map(
            (subscription) =>
              `<option value="${attr(subscription.subscriptionId)}" ${
                state.policyScope === subscription.subscriptionId ? "selected" : ""
              }>${escapeHtml(subscription.displayLabel)}</option>`,
          )
          .join("")}</select></div>
        <button class="btn" id="policy-reset">Reset</button>
      </div>
      <div id="policy-results"></div>`;
    const root = document.getElementById("view-policies");
    const update = () => {
      state.policyPage = 1;
      renderPolicyResults();
    };
    root.querySelector("#policy-search")?.addEventListener("input", (event) => {
      state.policyQuery = event.target.value;
      renderPolicyResults();
    });
    root.querySelector("#policy-state")?.addEventListener("change", (event) => {
      state.policyState = event.target.value;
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
        const denyText =
          decision.would_deny === true
            ? "Configured semantics support Deny"
            : decision.would_deny === false
              ? "Configured semantics are non-blocking"
              : "Deny outcome unresolved";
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
          )} · ${escapeHtml(decision.category)} · ${escapeHtml(
            decision.decision_state,
          )}</p>
          <p><strong>Create-time decision:</strong> ${escapeHtml(denyText)}</p>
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
      renderNavigation();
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
      renderNavigation();
      renderPolicyResults();
      showToast(`Selected ${all.length} matched policy decisions`);
    });
    bindPager(root, "policy", renderPolicyResults);
    bindCommon(root);
  }

  function filteredAccessEvents() {
    return report.access_events.filter((event) => {
      const text = JSON.stringify(event).toLowerCase();
      return (
        (!state.blockedQuery || text.includes(state.blockedQuery.toLowerCase())) &&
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
      `<div class="warning"><strong>History boundary:</strong> Activity and sign-in evidence can be partial. Generic failures, Policy evaluation errors, report-only Conditional Access, and configured Deny effects are not counted as blocked user requests.</div>
      <div class="chip-row">${Object.entries(totals)
        .map(([category, count]) => `<span class="badge">${escapeHtml(category)}: ${count}</span>`)
        .join("")}</div>
      <div class="toolbar">
        <div class="field"><label for="blocked-search">Search scope, source, operation, code or guidance</label><input id="blocked-search" value="${attr(
          state.blockedQuery,
        )}"></div>
        <div class="field"><label for="blocked-category">Category</label><select id="blocked-category"><option value="">All categories</option>${categories
          .map(
            (value) =>
              `<option ${state.blockedCategory === value ? "selected" : ""}>${escapeHtml(
                value,
              )}</option>`,
          )
          .join("")}</select></div>
        <div class="field"><label for="blocked-scope">Subscription</label><select id="blocked-scope"><option value="">All scopes</option>${report.subscriptions
          .map(
            (subscription) =>
              `<option value="${attr(subscription.subscriptionId)}" ${
                state.blockedScope === subscription.subscriptionId ? "selected" : ""
              }>${escapeHtml(subscription.displayLabel)}</option>`,
          )
          .join("")}<option value="shared" ${
            state.blockedScope === "shared" ? "selected" : ""
          }>Tenant/shared</option></select></div>
        <button class="btn" id="blocked-reset">Reset</button>
      </div>
      <div id="blocked-results"></div>`;
    const root = document.getElementById("view-blocked");
    const update = () => {
      state.blockedPage = 1;
      renderBlockedResults();
    };
    root.querySelector("#blocked-search")?.addEventListener("input", (event) => {
      state.blockedQuery = event.target.value;
      renderBlockedResults();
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
      state.blockedQuery = "";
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
          <td><strong>${escapeHtml(event.source)}</strong><br>${escapeHtml(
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
      <div class="table-wrap"><table><thead><tr><th>Classification</th><th>Source / operation</th><th>Scope</th><th>Observed reason</th><th>Where to look / safe verification</th><th>Actions</th></tr></thead><tbody>${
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
      renderNavigation();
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
      renderNavigation();
      renderBlockedResults();
      showToast(`Selected ${all.length} matched access records`);
    });
    bindPager(root, "blocked", renderBlockedResults);
    bindCommon(root);
  }

  function diagnosticRecords() {
    return report.findings
      .filter((finding) => finding.control === "Security logging" && finding.resource_id)
      .map((finding) => {
        const data = finding.evidence?.[0]?.data || {};
        return {
          finding,
          name: finding.title.replace(/^Diagnostic logging:\s*/, ""),
          scope: finding.scope,
          status: finding.status,
          destinations: data.enabled_log_destinations || [],
          enabled: data.enabled_categories || [],
          missing: data.missing_security_categories || [],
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
          <td>${escapeHtml(record.enabled.join(", ") || "None observed")}${
            record.blanket ? '<br><span class="badge REVIEW">allLogs</span>' : ""
          }</td>
          <td>${escapeHtml(record.missing.join(", ") || "None")}</td>
          <td>${
            record.destinations.length
              ? record.destinations
                  .map((destination) => `<code>${escapeHtml(shortId(destination.destination))}</code>`)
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
        .filter((source) => source.component === "Log Analytics Aggregate Ingestion")
        .map(
          (source) => `<tr><td>${escapeHtml(
            source.subscription_name || "Tenant/shared",
          )}</td><td><code>${escapeHtml(source.scope)}</code></td><td><strong>${
            source.item_count
          }</strong> aggregate evidence rows</td><td>${
            source.complete ? badge("ASSESSED") : badge("PARTIAL")
          }</td></tr>`,
        )
        .join("") || '<tr><td colspan="4">No aggregate Log Analytics query source.</td></tr>';
    const other = monitoringFindings()
      .filter((finding) => finding.control !== "Security logging")
      .map(
        (finding) => `<article class="item-card"><div>${badge(
          finding.status,
        )} <span class="${attr(finding.severity)}">${escapeHtml(
          finding.severity,
        )}</span></div><h3>${escapeHtml(finding.title)}</h3><p>${escapeHtml(
          finding.recommendation,
        )}</p><p class="micro">${escapeHtml(
          finding.scope,
        )}</p><button class="btn small" data-detail-kind="finding" data-detail-id="${attr(
          finding.finding_id,
        )}">Details</button><button class="btn small" data-review-kind="finding" data-review-id="${attr(
          finding.finding_id,
        )}">Add to review</button></article>`,
      )
      .join("");
    document.getElementById("view-monitoring").innerHTML =
      viewHeader(
        "Logging paths",
        "Trace each source through category configuration, destination, aggregate evidence, and monitoring state—without crediting unrelated shared-workspace data.",
      ) +
      `<div class="warning"><strong>Interpretation rule:</strong> Aggregate manifest rows are not source counts or proof that each configured source is fresh. Missing Search diagnostics and out-of-scope Activity Log destinations remain separate decisions.</div>
      ${unresolvedHtml}
      <div class="panel"><div class="panel-head"><h2>Configured shared destinations</h2><span>${
        Object.keys(destinations).length
      } destinations</span></div><div class="panel-body route-grid">${routeCards}</div></div>
      <div class="panel" style="margin-top:1rem"><div class="panel-head"><h2>Per-source diagnostic posture</h2><span>${
        records.length
      } resources</span></div><div class="table-wrap" style="border:0"><table><thead><tr><th>Status</th><th>Source/account/project</th><th>Enabled categories/groups</th><th>Missing security categories</th><th>Destination</th><th>Actions</th></tr></thead><tbody>${diagnosticRows}</tbody></table></div></div>
      <div class="split" style="margin-top:1rem"><div class="panel"><div class="panel-head"><h2>Aggregate workspace evidence</h2></div><div class="table-wrap" style="border:0"><table><thead><tr><th>Subscription</th><th>Workspace</th><th>Rows</th><th>State</th></tr></thead><tbody>${manifest}</tbody></table></div></div><div class="panel"><div class="panel-head"><h2>Monitoring decisions</h2></div><div class="panel-body cards">${other}</div></div></div>`;
    bindCommon(document.getElementById("view-monitoring"));
  }

  function filteredAccessReviews() {
    return report.access_reviews.filter(
      (item) =>
        (!state.accessQuery ||
          JSON.stringify(item).toLowerCase().includes(state.accessQuery.toLowerCase())) &&
        (!state.accessCategory || item.principal_category === state.accessCategory) &&
        (!state.accessStatus || item.status === state.accessStatus),
    );
  }

  function renderAccess() {
    document.getElementById("view-access").innerHTML =
      viewHeader(
        "Access investigation",
        "Search and filter the complete principal set while rendering a bounded page.",
      ) +
      `<div class="metrics">
        ${metric("Inherited critical grants", inheritedCriticalCount(), "fail")}
        ${metric("Direct critical grants", directCriticalCount(), "fail")}
        ${metric(
          "Human principals",
          report.access_reviews.filter((item) => item.principal_category === "human").length,
        )}
        ${metric(
          "Workload principals",
          report.access_reviews.filter((item) => item.principal_category === "workload").length,
        )}
        ${metric(
          "Unknown names",
          report.access_reviews.filter((item) => item.name_resolution !== "resolved").length,
          "unknown",
        )}
        ${metric("Review items", state.review.size)}
      </div>
      <div class="toolbar">
        <div class="field"><label for="access-search">Search principals, roles or scope</label><input id="access-search" value="${attr(
          state.accessQuery,
        )}"></div>
        <div class="field"><label for="access-category">Principal category</label><select id="access-category"><option value="">All categories</option>${[
          "human",
          "group",
          "workload",
          "unknown",
        ]
          .map(
            (value) =>
              `<option ${state.accessCategory === value ? "selected" : ""}>${value}</option>`,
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
        <button class="btn" id="access-reset">Reset</button>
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
    root.querySelector("#access-reset")?.addEventListener("click", () => {
      state.accessQuery = "";
      state.accessCategory = "";
      state.accessStatus = "";
      state.accessPage = 1;
      renderAccess();
    });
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
          <td><strong>${escapeHtml(
            item.principal_name || "Name unavailable",
          )}</strong><br><code>${escapeHtml(
            item.principal_id,
          )}</code><br><span class="micro">${escapeHtml(
            item.principal_category,
          )} · ${escapeHtml(item.name_resolution)}</span></td>
          <td>${item.assignment_count} assignments · ${item.active_assignment_count} active · ${
            item.eligible_assignment_count
          } eligible<details><summary>Grant paths</summary><ul>${grants}</ul></details></td>
          <td>${
            (item.high_impact_permissions || [])
              .map((value) => `<span class="badge REVIEW">${escapeHtml(value)}</span>`)
              .join(" ") || "No high-impact permission classified"
          }</td>
          <td><button class="btn small" data-detail-kind="access" data-detail-id="${attr(
            item.principal_id,
          )}">Details</button><button class="btn small" data-review-kind="access" data-review-id="${attr(
            item.principal_id,
          )}">Add to review</button></td></tr>`;
      })
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${
      all.length
    }</strong> matched principals · showing ${all.length ? page.start + 1 : 0}-${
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
            ["human", "group"].includes(item.principal_category),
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
                    dependency.principal.principal_name ||
                      shortId(dependency.principal.principal_id),
                  )} (${escapeHtml(dependency.principal.principal_category)}): ${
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
            budget.budget_id || budget.action_id || budget.name,
          )}">Details</button>
          <button class="btn small" data-review-kind="budget" data-review-id="${attr(
            budget.budget_id || budget.action_id || budget.name,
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
    return report.inventory.filter(
      (item) =>
        !state.inventoryQuery ||
        JSON.stringify(item).toLowerCase().includes(state.inventoryQuery.toLowerCase()),
    );
  }

  function renderInventory() {
    document.getElementById("view-inventory").innerHTML =
      viewHeader(
        "Inventory",
        "Search spans the complete inventory while rendering a bounded page.",
      ) +
      `<div class="toolbar"><div class="field"><label for="inventory-search">Search assets, type, resource group or ID</label><input id="inventory-search" value="${attr(
        state.inventoryQuery,
      )}"></div><button class="btn" id="inventory-reset">Reset</button></div><div id="inventory-results"></div>`;
    const root = document.getElementById("view-inventory");
    root.querySelector("#inventory-search")?.addEventListener("input", (event) => {
      state.inventoryQuery = event.target.value;
      state.inventoryPage = 1;
      renderInventoryResults();
    });
    root.querySelector("#inventory-reset")?.addEventListener("click", () => {
      state.inventoryQuery = "";
      state.inventoryPage = 1;
      renderInventory();
    });
    renderInventoryResults();
  }

  function renderInventoryResults() {
    const root = document.getElementById("inventory-results");
    if (!root) return;
    const all = filteredInventory();
    const page = pageData(all, state.inventoryPage);
    state.inventoryPage = page.page;
    const rows = page.rows
      .map(
        (item) => `<tr><td><strong>${escapeHtml(
          item.name,
        )}</strong><br><code>${escapeHtml(item.id)}</code></td>
          <td>${escapeHtml(item.classification)}<br>${badge(
            item.classification_claim,
          )}</td>
          <td>${escapeHtml(item.type)}<br><span class="micro">${escapeHtml(
            item.kind || "",
          )}</span></td>
          <td>${escapeHtml(item.subscription_name || "Tenant/shared")}<br>${escapeHtml(
            item.resource_group || "",
          )}</td>
          <td>${escapeHtml(item.boundary || "")}</td>
          <td><button class="btn small" data-detail-kind="inventory" data-detail-id="${attr(
            item.id,
          )}">Details</button><button class="btn small" data-review-kind="inventory" data-review-id="${attr(
            item.id,
          )}">Add to review</button></td></tr>`,
      )
      .join("");
    root.innerHTML = `<div class="resultbar"><span><strong>${
      all.length
    }</strong> matched assets · showing ${all.length ? page.start + 1 : 0}-${
      page.start + page.rows.length
    }</span>${pager("inventory", all.length, page.page, page.pages)}</div>
      <div class="table-wrap"><table><thead><tr><th>Asset</th><th>Classification</th><th>Type</th><th>Subscription / group</th><th>Boundary</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    bindPager(root, "inventory", renderInventoryResults);
    bindCommon(root);
  }

  function renderGovernance() {
    const landingZone = report.landing_zone_alignment
      .map(
        (item) => `<article class="item-card"><div>${badge(
          item.state,
        )} <span class="micro">${escapeHtml(item.plane)}</span></div><h3>${escapeHtml(
          item.area,
        )}</h3><p><strong>Automated:</strong> ${escapeHtml(
          item.automated_evidence,
        )}</p><p><strong>Not verified:</strong> ${escapeHtml(
          item.not_verified,
        )}</p><p class="micro">${item.finding_count} related findings · no certification</p></article>`,
      )
      .join("");
    const coverage = report.coverage_matrix
      .map(
        (item) => `<tr><td>${escapeHtml(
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
      `<div class="cards">${landingZone}</div>
      <div class="panel" style="margin-top:1rem"><div class="panel-head"><h2>Coverage matrix</h2></div><div class="table-wrap" style="border:0"><table><thead><tr><th>Scope</th><th>Control</th><th>State</th><th>Sources</th><th>Reason / required read</th></tr></thead><tbody>${coverage}</tbody></table></div></div>
      <div class="split" style="margin-top:1rem"><div class="panel"><div class="panel-head"><h2>Coverage gaps</h2></div><div class="table-wrap" style="border:0"><table><thead><tr><th>Component</th><th>State</th><th>Scope</th><th>Reason</th></tr></thead><tbody>${gaps}</tbody></table></div></div>
      <div class="panel"><div class="panel-head"><h2>Source manifest</h2><span class="micro">${report.sources.length} request records</span></div><details class="panel-body"><summary>Show all source records</summary><div class="table-wrap"><table><thead><tr><th>Component</th><th>Method</th><th>Scope</th><th>Count</th><th>State</th></tr></thead><tbody>${sources}</tbody></table></div></details></div></div>`;
  }

  function resolveItem(kind, id) {
    if (kind === "finding") return report.findings.find((item) => item.finding_id === id);
    if (kind === "access") return report.access_reviews.find((item) => item.principal_id === id);
    if (kind === "budget")
      return report.budget_assessments.find(
        (item) => (item.budget_id || item.action_id || item.name) === id,
      );
    if (kind === "inventory") return report.inventory.find((item) => item.id === id);
    if (kind === "policy")
      return report.policy_decisions.find((item) => item.decision_id === id);
    if (kind === "access-event")
      return report.access_events.find((item) => item.event_id === id);
    return null;
  }

  function itemTitle(kind, item) {
    if (!item) return "Unknown item";
    if (kind === "finding") return item.title;
    if (kind === "access") return item.principal_name || item.principal_id;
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
    renderNavigation();
    if (state.view === "review") renderReview();
    showToast(add ? "Added to review" : "Removed from review");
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
        )}</strong><p class="micro">${escapeHtml(item.id)}</p></div><div>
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
      `<div class="resultbar"><span><strong>${all.length}</strong> selected items · showing ${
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
        renderNavigation();
      });
    });
    root.querySelector("#clear-review")?.addEventListener("click", () => {
      state.review.clear();
      state.reviewPage = 1;
      renderReview();
      renderNavigation();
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
    state.findingPage = 1;
    closeDrawer();
    setView("findings");
  }

  function openDrawer(kind, id) {
    const item = resolveItem(kind, id);
    if (!item) return;
    document.getElementById("drawer-title").textContent = itemTitle(kind, item);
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
      body += `<h2>${escapeHtml(item.control)}</h2><p>${escapeHtml(
        item.recommendation,
      )}</p>${scopePath(item.scope)}<h3>Evidence</h3>${(item.evidence || [])
        .map(
          (evidence) => `<div class="evidence"><strong>${escapeHtml(
            evidence.kind,
          )}</strong> ${escapeHtml(evidence.summary)}<p class="micro">${escapeHtml(
            evidence.source,
          )} · ${escapeHtml(evidence.collected_at)}</p><pre>${escapeHtml(
            JSON.stringify(evidence.data, null, 2),
          )}</pre></div>`,
        )
        .join("")}${
        relatedCount
          ? `<p><button class="btn" id="open-related">Open all ${relatedCount} related findings</button></p>`
          : ""
      }`;
    } else {
      body += `<pre>${escapeHtml(JSON.stringify(item, null, 2))}</pre>`;
    }
    body += `<p><button class="btn" data-copy="${attr(
      id,
    )}">Copy item ID</button> <button class="btn" data-review-kind="${attr(
      kind,
    )}" data-review-id="${attr(id)}">Add/remove review</button></p>`;
    document.getElementById("drawer-body").innerHTML = body;
    const drawer = document.getElementById("drawer");
    drawer.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
    bindCommon(document.getElementById("drawer-body"));
    document.getElementById("open-related")?.addEventListener("click", () => openRelatedFindings(item));
    document.getElementById("drawer-close").focus();
  }

  function closeDrawer() {
    const drawer = document.getElementById("drawer");
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
  }

  function bindCommon(root) {
    root.querySelectorAll("[data-view]").forEach((button) => {
      button.addEventListener("click", () => setView(button.dataset.view));
    });
    root.querySelectorAll("[data-detail-kind]").forEach((button) => {
      button.addEventListener("click", () =>
        openDrawer(button.dataset.detailKind, button.dataset.detailId),
      );
    });
    root.querySelectorAll("[data-review-kind]").forEach((button) => {
      if (button.matches('input[type="checkbox"]')) return;
      button.addEventListener("click", () =>
        toggleReview(button.dataset.reviewKind, button.dataset.reviewId),
      );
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
    showToast(`Downloaded ${rows.length} items`);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied locally");
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      textarea.remove();
      showToast("Copied locally");
    }
  }

  function init() {
    const scope =
      report.subscriptions.length === 1
        ? singleSubscription()?.displayLabel
        : `${report.subscriptions.length} assessed subscriptions`;
    document.getElementById(
      "scope-line",
    ).textContent = `${scope} · ${report.metadata.generated_at} · ${report.metadata.scan_state}`;
    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeDrawer();
    });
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
    setView("overview");
  }

  init();
})();
