import copy
import csv
import json
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from aixsec.evaluate import evaluate_snapshot
from aixsec.assessment.guidance import (
    _attach_related_finding_ids,
    enrich_customer_action_payload,
)
from aixsec.assessment.models import _with_scope_subscription, _with_subscription
from aixsec.progress import ProgressReporter
from aixsec.reporting import write_bundle, write_payload_bundle
from aixsec.reporting.bundle import (
    _with_budget_assessment_ids,
    _with_landing_zone_findings,
)
from aixsec.reporting.html import render_html, render_review_html
from aixsec.scanner import load_fixture, run_fixture_scan


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "samples" / "synthetic-input.json"


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to execute the offline report renderer")
class FindingsPathTests(unittest.TestCase):
    def run_model(self, page, checks, change=None):
        data = json.loads(re.search(r'<script id="report-data" type="application/json">(.*?)</script>', page, re.S)[1])
        if change:
            change(data["findings"])
        # Run the generated model and HTML functions up to DOM event wiring.
        script = page.split("<script>")[1].split("  const POP = document.createElement")[0]
        program = (
            "const document = {getElementById: () => ({textContent: " + json.dumps(json.dumps(data)) + "})};\n"
            + script + checks + "\n})();"
        )
        result = subprocess.run(["node", "-"], input=program, text=True, encoding="utf-8",
                                capture_output=True, check=True)
        return data, json.loads(result.stdout)

    def render_rows(self, snapshot, change=None):
        page = render_review_html(evaluate_snapshot(snapshot).to_dict())
        data, rows = self.run_model(page, """
            const all = findingsHtml(fresh({v: 'findings', b: 'ALL'}));
            const rows = [...all.matchAll(/<tr class="r" data-id="([^"]+)">([\\s\\S]*?)<\\/tr>/g)];
            console.log(JSON.stringify(rows.map(([, id, html]) => [id, html])));
        """, change)
        self.assertCountEqual([row[0] for row in rows], [f["finding_id"] for f in data["findings"]])
        by_id = dict(rows)
        return [(f, by_id[f["finding_id"]]) for f in data["findings"]]

    def test_overview_map_keeps_empty_cells_named_and_drilldowns_exact(self):
        page = render_review_html(evaluate_snapshot(load_fixture(FIXTURE)).to_dict())
        _, result = self.run_model(page, r"""
            const {rows, cols} = MAPS[DEFAULT_TAB];
            let empty = 0, populated = 0;
            for (const subject of rows) for (const control of cols) {
              const expected = idsOf(subject.findings.filter(f => f.control === control));
              const cell = mapCell(subject, control);
              if (expected.length) {
                const ids = cell.match(/data-ids="([^"]+)"/)[1].split(' ');
                if (JSON.stringify(ids) !== JSON.stringify(expected)) throw Error(control);
                populated++;
              } else if (/^<td [^>]*aria-label="No finding"[^>]*><\/td>$/.test(cell)) empty++;
            }
            console.log(JSON.stringify({empty, populated, total: rows.length * cols.length}));
        """)
        self.assertGreater(result["empty"], 0)
        self.assertGreater(result["populated"], 0)
        self.assertEqual(result["empty"] + result["populated"], result["total"])

    def test_inventory_failure_is_visible_in_the_workspace_and_bundle(self):
        sid = "11111111-1111-1111-1111-111111111111"
        snapshot = {
            "subscriptions": [{"subscriptionId": sid, "displayName": "Synthetic"}],
            "sources": [{"component": "Activity Log Alerts", "scope": f"/subscriptions/{sid}", "complete": True}],
            "coverage_gaps": [
                {"component": name, "scope": sid, "reason": "connection interrupted", "error_code": "NETWORK_ERROR"}
                for name in ("AI Resource Inventory", "Resource Group Inventory")
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            paths = write_bundle(evaluate_snapshot(snapshot), Path(directory))
            data, views = self.run_model(paths["html"].read_text(encoding="utf-8"), """
                const overview = fresh({v:'overview'});
                console.log(JSON.stringify([inventoryNotice() + mapSection(DEFAULT_TAB, overview),
                    mFilterBar(fresh({v:'landscape'})), scopeHtml(fresh({v:'scope'}))]));
            """)
            self.assertIsNone(data["summary"]["inventory_count"])
            for html in views:
                self.assertIn("Resource and resource-group totals unknown", html)
                self.assertNotIn("0 resources", html)
            self.assertIn("resource diagnostic settings", views[-1])
            with paths["coverage_csv"].open(encoding="utf-8-sig", newline="") as stream:
                rows = {r["control"]: r for r in csv.DictReader(stream) if r["subscription_id"] == sid}
            self.assertEqual("PARTIAL", rows["Monitoring"]["state"])
            self.assertIn("AI Resource Inventory", rows["Monitoring"]["reasons"])
            self.assertIn("Resource Group Inventory", rows["RBAC and PIM"]["reasons"])
            self.assertEqual(2, sum(int(r["coverage_gap_count"]) for r in rows.values()))

    def test_overview_opens_review_only_subjects_without_action_rows_or_large_urls(self):
        page = render_review_html(evaluate_snapshot(load_fixture(FIXTURE)).to_dict())
        def review_only(findings):
            for f in findings:
                if f["subject"]["kind"] == "resource":
                    f["guidance"]["customer_action_band"] = "VERIFY_DECIDE"
        data, result = self.run_model(page, """
            const tab = parseHash('#/overview?t=resource');
            const html = mapSection(tab.t, tab);
            const scope = parseHash('#/findings?subjects=resource&review=only');
            const href = evHref(rowsFor(scope)[0], scopeOf(scope));
            console.log(JSON.stringify([tab.t, MAPS.resource.rows.length, html.includes('Review only:'),
              href, idsOf(rowsFor(parseHash(href)))]));
        """, review_only)
        self.assertEqual(result[:3], ["resource", 0, True])
        self.assertNotIn("f=", result[3])
        self.assertCountEqual(result[4], [f["finding_id"] for f in data["findings"] if f["subject"]["kind"] == "resource"])

    def test_landscape_owns_each_finding_once_and_opens_its_evidence(self):
        page = render_review_html(evaluate_snapshot(load_fixture(FIXTURE)).to_dict())
        data, model = self.run_model(page, r"""
            const selected = [];
            for (const node of mNodes) {
              for (const f of node.fs) {
                const s = parseHash(mHash(fresh({v:'landscape', path:[node], no:f._no})));
                const {f:chosen, related, course} = mxReading(s);
                const panel = mPanel(s, node, ORDERED);
                const href = panel.match(/href="([^"]+)" id="m-evidence"/)[1].replaceAll('&amp;', '&');
                const evidence = parseHash(href);
                if (chosen !== f || related.includes(f) || mSource(f) !== node ||
                    (course && course.f !== f && !course.route?.fs.includes(f)) ||
                    evidence.id !== f.finding_id || !rowsFor(evidence).includes(f)) continue;
                selected.push(f.finding_id);
              }
            }
            const links = mEdges.filter(e=>e.kind==='pe' && e.confirmed).map(e=>[e.a.id,e.b.id]);
            console.log(JSON.stringify({selected,links}));
        """)
        self.assertCountEqual(model["selected"], [f["finding_id"] for f in data["findings"]])
        self.assertCountEqual(model["links"], [
            [row["id"], link["resource_id"]]
            for row in data["inventory"] for link in row["linked_resources"]
            if link.get("connection_state") == "approved"
        ])

    def test_landscape_old_references_are_not_approvals_or_missing_subjects(self):
        payload = evaluate_snapshot(load_fixture(FIXTURE)).to_dict()
        payload.pop("subscriptions")
        payload["access_reviews"][0].pop("assignments")
        for row in payload["inventory"]:
            for link in row["linked_resources"]:
                link.pop("connection_state", None)
        data, result = self.run_model(render_review_html(payload), """
            const links = mEdges.filter(e=>e.kind==='pe');
            const grouped = mNodes.every(n=>{
              const s = fresh({v:'landscape',path:[n],ms:'FAIL'});
              const {count,peers} = mNeighborhood(s);
              const members = peers.flatMap(peer=>peer.members||[peer]);
              const expected = new Set(n.links.map(e=>mOther(e,n)).filter(p=>p.fs.some(f=>f.status==='FAIL')));
              return count===expected.size && members.length===count && new Set(members).size===count &&
                members.every(p=>expected.has(p));
            });
            console.log(JSON.stringify({grouped,confirmed:links.map(e=>e.confirmed),
              reachable:ORDERED.filter(f=>mSource(f)?.fs.includes(f)).length}));
        """)
        self.assertTrue(result["grouped"])
        self.assertEqual([False, False], result["confirmed"])
        self.assertEqual(len(data["findings"]), result["reachable"])

    def test_landscape_lists_show_selected_evidence_and_preserve_scope(self):
        page = render_review_html(evaluate_snapshot(load_fixture(FIXTURE)).to_dict())
        _, results = self.run_model(page, """
            const innerHeight = 768;
            const lenses = ['risk', 'work', 'people', 'scope'];
            console.log(JSON.stringify(lenses.map(lens=>{
              const s=parseHash('#/landscape?list=1&lens='+lens+'&ms=FAIL');
              const html=landscapeHtml(s);
              const {root,n,f}=mxBranch(s);
              return root.fs.every(item=>item.status==='FAIL') && html.includes('id="mx-board"') &&
                html.includes(esc(n.name)) && (!f || html.includes('Evidence #'+f._no));
            })));
        """)
        self.assertEqual([True] * 4, results)

    def test_findings_keep_one_scoped_graphic_per_check_in_mixed_results(self):
        rows = self.render_rows(load_fixture(FIXTURE))
        logs = [(f, row) for f, row in rows if f["guidance"]["customer_action_family"] == "Logging and telemetry"]
        self.assertTrue(logs)
        for f, row in logs:
            with self.subTest(finding=f["finding_id"]):
                self.assertIn('class="mini"', row)
                self.assertNotIn('data-label="Next action"', row)
                self.assertEqual(row.count("Evidence for finding "), 1)
                self.assertIn('id=' + f["finding_id"], row)
                self.assertIn('class="st ' + f["guidance"]["customer_action_band"] + '"', row)

        def find(control, status):
            return next(row for f, row in rows if f["control"] == control and f["status"] == status)

        missing = find("Security logging", "FAIL")
        for label in ("No diagnostic setting", "Audit logs", "Required", "RequestResponse", "Recommended"):
            self.assertIn(label, missing)
        quiet = find("Sentinel ingestion", "INFO")
        self.assertIn("No matching records", quiet)
        self.assertIn("might not have been used", quiet)
        self.assertNotIn("Not exported", quiet)
        self.assertIn("Unreadable", find("Sentinel ingestion", "UNKNOWN"))
        self.assertIn("2 failed", find("Sentinel analytics", "FAIL"))
        self.assertIn("Not verified", find("Cost Management", "PASS"))
        self.assertTrue(any('data-label="Next action"' in row for _, row in rows))

    def test_partial_and_competing_routes_never_borrow_delivery(self):
        snapshot = load_fixture(FIXTURE)
        settings = snapshot["monitor"]["diagnostic_settings"]
        target = next(k for k in settings if k.endswith("/aoai-public"))
        settings[target] = None

        def change(findings):
            route = next(f for f in findings if f["control"] == "Sentinel ingestion" and f["status"] == "PASS")
            conflicting = copy.deepcopy(route)
            conflicting["finding_id"] += "-other"
            conflicting["finding_number"] = len(findings) + 1
            findings.append(conflicting)
            self.source = route["resource_id"]
            tenant = next(f for f in findings if f["control"] == "Identity logging"
                          and "category_ingestion" in f["evidence"][0]["data"])
            categories = tenant["evidence"][0]["data"]["category_ingestion"]
            for category in categories.values():
                category["destinations"][0]["aggregate_query_completed"] = False

        rows = self.render_rows(snapshot, change)
        partial = next(row for f, row in rows if f["control"] == "Security logging" and f["resource_id"] == target)
        self.assertIn("Settings not fully read", partial)
        self.assertNotIn("No diagnostic setting", partial)
        self.assertNotIn("Not exported", partial)
        source = next(row for f, row in rows if f["control"] == "Security logging" and f["resource_id"] == self.source)
        self.assertNotIn("Logs found", source)
        tenant = next(row for f, row in rows if f["control"] == "Identity logging" and "category_ingestion" in f["evidence"][0]["data"])
        self.assertIn("Not checked", tenant)
        self.assertNotIn("Logs found", tenant)

    def test_one_source_with_two_destinations_shows_only_matching_records(self):
        def change(findings):
            source = next(f for f in findings if f["control"] == "Security logging" and f["subject"]["name"] == "foundry-private")
            data = source["evidence"][0]["data"]
            route = copy.deepcopy(data["enabled_log_destinations"][0])
            route["destination"] += "-secondary"
            data["enabled_log_destinations"].append(route)
            data["setting_details"][0]["destinations"].append(route)

        rows = self.render_rows(load_fixture(FIXTURE), change)
        row = next(html for f, html in rows if f["control"] == "Security logging" and f["subject"]["name"] == "foundry-private")
        _, first, second = row.split('class="mini"')
        self.assertIn("Logs found", first)
        self.assertIn("security-secondary", second)
        self.assertIn("No delivery check", second)
        self.assertNotIn("Logs found", second)

    def test_mixed_measurements_are_not_interpreted_as_a_quiet_or_missing_export(self):
        def change(findings):
            route = next(f for f in findings if f["control"] == "Sentinel ingestion" and f["subject"]["name"] == "foundry-private")
            zero, shared, incomplete = route["guidance"]["customer_route_categories"]
            zero.update(state="ZERO", event_count=0)
            shared.update(state="SHARED_TABLE", shared_result="ZERO")
            incomplete.update(state="NOT_CHECKED", reason="Table plan <unavailable>")

        rows = self.render_rows(load_fixture(FIXTURE), change)
        row = next(html for f, html in rows if f["control"] == "Sentinel ingestion" and f["subject"]["name"] == "foundry-private")
        for label in ("0 records measured", "Table-level 0", "Not checked", "Table plan &lt;unavailable&gt;"):
            self.assertIn(label, row)
        for label in ("Logs found", "No matching records", "Not exported"):
            self.assertNotIn(label, row)


class ReportingTests(unittest.TestCase):
    def test_saved_report_keeps_tenant_id_distinct_from_root_group_across_exports(self):
        saved = evaluate_snapshot(load_fixture(FIXTURE)).to_dict()
        metadata = saved["metadata"]
        tenant = metadata["tenant_id"]
        metadata.pop("tenant_name")
        metadata.pop("tenant_name_source", None)
        metadata["scope_names"].pop(f"/tenants/{tenant}", None)
        metadata["scope_names"][f"/providers/Microsoft.Management/managementGroups/{tenant}"] = "Tenant Root Group"
        for f in saved["findings"]:
            if f["subject"]["kind"] == "tenant":
                f["subject"]["name"] = f["guidance"]["customer_subject_label"] = "Name unavailable"
        saved["access_events"].append({"source": "Tenant check", "scope": "/tenants/" + tenant})
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(saved, Path(temporary), create_zip=False)
            report = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(report, enrich_customer_action_payload(copy.deepcopy(report)))
            subject = report["tenant_display"]
            self.assertEqual((subject["id"], subject["name"]), (tenant, "Microsoft Entra tenant"))
            self.assertIn("No tenant display name", subject["name_note"])
            affected = [f for f in report["findings"] if f["subject"]["kind"] == "tenant"]
            self.assertTrue(affected)
            self.assertTrue(all(f["subject"] == subject for f in affected))
            for key in ("html", "classic_html"):
                page = paths[key].read_text(encoding="utf-8")
                embedded = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', page, re.S)
                self.assertEqual(json.loads(embedded.group(1))["tenant_display"], subject)
            with paths["findings_csv"].open(encoding="utf-8-sig", newline="") as stream:
                rows = [r for r in csv.DictReader(stream) if r["subject_type"] == "Tenant"]
                self.assertEqual(len(rows), len(affected))
                for row in rows:
                    self.assertEqual(row["subject_id"], tenant)
                    self.assertEqual(row["subject_name"], subject["name"])
                    self.assertEqual(row["guidance_customer_subject_label"], subject["name"])
                    self.assertEqual(row["subject_name_note"], subject["name_note"])
            with paths["access_events_csv"].open(encoding="utf-8-sig", newline="") as stream:
                event = list(csv.DictReader(stream))[-1]
                self.assertEqual(event["scope_name"], "")
                self.assertEqual(event["scope_name_note"], subject["name_note"])
        metadata["tenant_name"] = "Research"
        self.assertEqual(enrich_customer_action_payload(saved)["tenant_display"]["name"], "Research")

    def test_saved_sign_in_marker_resolves_only_for_the_scanned_log_directory(self):
        saved = evaluate_snapshot(load_fixture(FIXTURE)).to_dict()
        tenant = saved["metadata"]["tenant_id"]
        foreign = "bbbbbbbb-0000-4000-8000-000000000002"
        sign_in = {"origin": "HISTORICAL_SIGN_IN", "source": "Microsoft Graph sign-ins"}
        saved["access_events"] += [
            {**sign_in, "event_id": "legacy", "scope": "/tenants/current"},
            {**sign_in, "event_id": "explicit", "scope": f"/tenants/{foreign}"},
            {"origin": "COVERAGE_GAP", "source": "Tenant check", "event_id": "other", "scope": "/tenants/current"},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(saved, Path(temporary), create_zip=False)
            report = json.loads(paths["json"].read_text(encoding="utf-8"))
            events = {e["event_id"]: e for e in report["access_events"]}
            with paths["access_events_csv"].open(encoding="utf-8-sig", newline="") as stream:
                rows = {r["event_id"]: r for r in csv.DictReader(stream)}
        legacy = events["legacy"]
        self.assertEqual(legacy["scope"], "/tenants/current")
        self.assertEqual((legacy["scope_display"]["id"], legacy["scope_display"]["name"]),
                         (tenant, saved["metadata"]["tenant_name"]))
        self.assertNotIn("name_note", legacy["scope_display"])
        self.assertEqual(events["explicit"]["scope_display"]["id"], foreign)
        self.assertEqual(events["other"]["scope_display"]["id"], "current")
        self.assertEqual((rows["legacy"]["scope"], rows["legacy"]["scope_id"]), ("/tenants/current", tenant))
        self.assertEqual((rows["explicit"]["scope_id"], rows["other"]["scope_id"]), (foreign, "current"))

    def test_identity_context_is_exported_and_older_reports_use_saved_resource_links(self):
        snapshot = load_fixture(FIXTURE)
        pid, twin = "60000000-0000-4000-8000-00000000000a", "60000000-0000-4000-8000-00000000000b"
        for key in (pid, twin):
            grant = copy.deepcopy(next(r for r in snapshot["role_assignments"]
                                       if r["properties"]["principalType"] == "ServicePrincipal"))
            grant["id"] = grant["id"][:-1] + key[-1]
            grant["properties"]["principalId"] = key
            snapshot["role_assignments"].append(grant)
            snapshot["graph"]["objects"][key] = {"id": key, "principalType": "ServicePrincipal",
                                                 "servicePrincipalType": "ManagedIdentity", "displayName": key[-24:]}
        saved = evaluate_snapshot(snapshot).to_dict()
        reviews = {r["principal_id"]: r for r in saved["access_reviews"]}
        self.assertEqual(reviews[pid]["principal_subtype"], "ManagedIdentity")
        sub = f"/subscriptions/{saved['subscriptions'][0]['subscriptionId']}/resourceGroups/rg/providers"
        site, other = f"{sub}/Microsoft.Web/sites/synthetic-app", f"{sub}/Microsoft.Web/sites/other-app"
        uami, consumer = f"{sub}/Microsoft.ManagedIdentity/userAssignedIdentities/uami-shared", f"{sub}/Microsoft.Web/sites/consumer"
        # An older report: saved ARM links only. A known Application, user or group cannot acquire managed-identity
        # context from conflicting saved data, and one resource saved for two principals is shown for neither.
        for key, links in ((pid, [{"kind": "SystemAssigned", "resource_id": site, "attachments": []}]),
                           (twin, [{"kind": "UserAssigned", "resource_id": uami, "attachments": [consumer]}]),
                           ("50000000-0000-0000-0000-000000000003", [{"kind": "SystemAssigned", "resource_id": other,
                                                                       "attachments": []}])):
            reviews[key].pop("identity_context", None)
            reviews[key]["managed_identities"] = links
        for key in ("50000000-0000-0000-0000-000000000001", "50000000-0000-0000-0000-000000000002"):
            reviews[key]["identity_context"] = [{"kind": "RESOURCE", "evidence": "ARM_CONFIRMED", "id": f"{other}-{key[-1]}"}]
        before = {f["finding_id"]: (f["status"], f["severity"]) for f in saved["findings"]}
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(copy.deepcopy(saved), Path(temporary), create_zip=False)
            report = json.loads(paths["json"].read_text(encoding="utf-8"))
            with paths["access_csv"].open(encoding="utf-8-sig", newline="") as stream:
                access = list(csv.DictReader(stream))
            with paths["findings_csv"].open(encoding="utf-8-sig", newline="") as stream:
                findings = [r for r in csv.DictReader(stream) if r["subject_id"] == pid]
            pages = [paths[key].read_text(encoding="utf-8") for key in ("html", "classic_html")]
        text = "Identity of resource synthetic-app (ARM-confirmed)"
        shown = {r["principal_id"]: r.get("principal_display") or {} for r in report["access_reviews"]}
        self.assertEqual((shown[pid]["context"]["text"], shown[pid]["context"]["id"]), (text, site))
        self.assertEqual(shown[pid]["name"], reviews[pid]["principal_name"])
        self.assertEqual(shown[twin]["context"]["text"], "User-assigned identity resource uami-shared (ARM-confirmed)")
        self.assertEqual({key for key, value in shown.items() if value.get("context")}, {pid, twin})
        rows = [r for r in access if r["principal_id"] == pid]
        self.assertTrue(rows and all((r["principal_context"], r["principal_context_id"]) == (text, site) for r in rows))
        self.assertFalse([r for r in access if r["principal_id"] not in {pid, twin} and r["principal_context"]])
        self.assertTrue(findings and all((r["subject_context"], r["subject_context_id"]) == (text, site) for r in findings))
        for page in pages:
            embedded = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', page, re.S)
            self.assertIn(text, embedded.group(1))
        self.assertEqual({f["finding_id"]: (f["status"], f["severity"]) for f in report["findings"]}, before)
        reviews[twin]["managed_identities"] = [{"kind": "SystemAssigned", "resource_id": site, "attachments": []}]
        rebuilt = enrich_customer_action_payload(copy.deepcopy(saved))
        self.assertFalse([r for r in rebuilt["access_reviews"] if (r.get("principal_display") or {}).get("context")])

    def test_unnamed_subscriptions_show_one_typed_id_everywhere(self):
        snapshot = load_fixture(FIXTURE)
        sub = snapshot["subscriptions"][1]
        sid = sub["subscriptionId"]
        stale = f"{sid} ({sid})"
        sub.update(displayName=sid, displayLabel=stale)
        sub.pop("managementGroupAncestorsChain", None)
        for path in list((snapshot["metadata"].get("scope_names") or {})):
            if path.lower() == f"/subscriptions/{sid}":
                snapshot["metadata"]["scope_names"].pop(path)
        named = snapshot["subscriptions"][0]
        report = evaluate_snapshot(snapshot).to_dict()
        rows = {s["subscriptionId"]: s for s in report["subscriptions"]}
        self.assertEqual(rows[sid]["displayLabel"], f"Subscription {sid}")
        self.assertEqual(rows[named["subscriptionId"]]["displayLabel"], named["displayLabel"])
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(report, Path(temporary), create_zip=False)
            rebuilt = json.loads(paths["json"].read_text(encoding="utf-8"))
            exports = [paths[key].read_text(encoding="utf-8") for key in paths if key != "directory"]
        self.assertEqual(rebuilt, enrich_customer_action_payload(copy.deepcopy(rebuilt)))
        self.assertEqual({s["subscriptionId"] for s in rebuilt["subscriptions"]}, set(rows))
        for text in [json.dumps(rebuilt), *exports]:
            self.assertNotIn(stale, text)
            self.assertNotIn(f"{sid} ({sid})".upper(), text.upper())
        labels = {r.get("subscription_label") for r in rebuilt["coverage_matrix"] if r.get("subscription_id") == sid}
        self.assertEqual(labels, {f"Subscription {sid}"})

    def test_offline_rebuild_keeps_the_collector_version_it_was_given(
        self,
    ) -> None:
        from aixsec import __version__

        base = evaluate_snapshot(load_fixture(FIXTURE)).to_dict()
        older = "0.3.9" if __version__ != "0.3.9" else "0.3.8"
        embedded = re.compile(
            r'<script id="report-data" type="application/json">(.*?)</script>',
            re.DOTALL,
        )
        for saved_version in (older, None):
            payload = copy.deepcopy(base)
            if saved_version is None:
                payload["metadata"].pop("scanner_version", None)
            else:
                payload["metadata"]["scanner_version"] = saved_version
            with self.subTest(saved_version=saved_version), tempfile.TemporaryDirectory() as temporary:
                paths = write_payload_bundle(payload, Path(temporary), create_zip=False)
                reports = [json.loads(paths["json"].read_text(encoding="utf-8"))]
                pages = [paths["html"].read_text(encoding="utf-8"), paths["classic_html"].read_text(encoding="utf-8")]
                reports += [json.loads(embedded.search(page).group(1)) for page in pages]
                for report in reports:
                    self.assertEqual(saved_version, report["metadata"].get("scanner_version"))
                self.assertIn('<p class="ver">', pages[0])
                self.assertIn("Collector version not recorded", pages[0])
                self.assertIn("renderCollectorVersion()", pages[1])
                self.assertIn("Collector version not recorded", pages[1])

    def test_aml_shared_table_guidance_is_consistent_across_report_rows(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/destination-sub/resourceGroups/monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/logs"
        )
        setting_id = (
            f"{source_id}/providers/Microsoft.Insights/"
            "diagnosticSettings/logs"
        )
        categories = [
            "ModelsActionEvent",
            "ModelsChangeEvent",
            "ModelsReadEvent",
            "ManagedNetworkEvent",
        ]
        route_data = {
            "diagnostic_setting_id": setting_id,
            "workspace_id": workspace_id,
            "enabled_categories": categories,
            "enabled_category_groups": [],
            "lookback_days": 30,
            "query_state": "COMPLETED",
            "query_attempted": True,
            "query_completed": True,
            "query_partial": False,
            "shared_table_unverified_categories": (
                categories[:3]
            ),
            "shared_table_latest_event_timestamp": (
                "2026-12-18T10:00:00Z"
            ),
            "shared_table_latest_arrival_timestamp": (
                "2026-12-18T10:02:00Z"
            ),
            "shared_table_positive_rows": [
                {
                    "SourceTable": "AmlModelsEvent",
                    "SourceResourceId": source_id,
                    "EventCategory": "",
                    "EventCount": 9,
                }
            ],
            "unqueried_category_plans": [
                {
                    "category": "ManagedNetworkEvent",
                    "state": (
                        "NO_DOCUMENTED_RESOURCE_SPECIFIC_TABLE"
                    ),
                    "candidates": [],
                    "missing_tables": [],
                    "skipped_tables": [],
                }
            ],
            "route_outcome": {
                "decision": (
                    "SHARED_TABLE_WITH_UNQUERIED_CATEGORIES"
                ),
                "summary": "Evaluator summary.",
                "evidence_limit": "Evaluator limit.",
                "first_action": "Evaluator action.",
                "display_label": "shared table",
                "category_counts": [],
                "shared_table_counts": [
                    {
                        "source_table": "AmlModelsEvent",
                        "event_count": 9,
                    }
                ],
                "status": "REVIEW",
            },
        }

        def finding(
            finding_id: str,
            control: str,
            status: str,
            severity: str,
            data: dict,
        ) -> dict:
            return {
                "finding_id": finding_id,
                "control": control,
                "title": finding_id,
                "status": status,
                "severity": severity,
                "scope": source_id,
                "subscription_id": "source-sub",
                "resource_id": source_id,
                "recommendation": "Legacy action.",
                "guidance": {
                    "first_action": "Legacy action.",
                    "next_steps": [
                        "Legacy action."
                    ],
                    "concrete_result": "Legacy result.",
                },
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": "Synthetic AML logging evidence.",
                        "source": "synthetic",
                        "collected_at": (
                            "2026-12-18T00:00:00Z"
                        ),
                        "data": data,
                    }
                ],
            }

        route_finding = finding(
            "aml-shared-route",
            "Sentinel ingestion",
            "REVIEW",
            "MEDIUM",
            route_data,
        )
        security_finding = finding(
            "aml-security-logging",
            "Security logging",
            "PASS",
            "INFO",
            {
                "source_evidence_complete": True,
                "required_security_categories": (
                    categories
                ),
                "missing_security_categories": [],
                "enabled_categories": categories,
                "enabled_category_groups": [],
                "enabled_log_destinations": [
                    {
                        "setting_id": setting_id,
                        "workspace_id": workspace_id,
                        "destination": workspace_id,
                        "destination_type": (
                            "Log Analytics workspace"
                        ),
                        "categories": categories,
                    }
                ],
            },
        )
        payload = {
            "schema_version": "test",
            "metadata": {
                "cloud": "AzureCloud",
                "lookback_days": 30,
                "scan_state": "COMPLETE",
            },
            "summary": {},
            "subscriptions": [
                {
                    "subscriptionId": "source-sub",
                    "displayName": "Synthetic AML",
                }
            ],
            "findings": [
                route_finding,
                security_finding,
            ],
            "inventory": [],
            "resource_summary": [],
            "access_reviews": [],
            "access_events": [],
            "budget_assessments": [],
            "policy_decisions": [],
            "coverage_gaps": [],
            "coverage_matrix": [],
            "sources": [],
            "landing_zone_alignment": [],
            "references": [],
            "priorities": [],
            "control_summary": [],
            "subscription_summary": [],
        }
        enrich_customer_action_payload(
            payload
        )
        route = next(
            item
            for item in payload["findings"]
            if item["finding_id"]
            == "aml-shared-route"
        )
        security = next(
            item
            for item in payload["findings"]
            if item["finding_id"]
            == "aml-security-logging"
        )
        for item in (
            route,
            security,
        ):
            customer_text = " ".join(
                [
                    str(
                        item["guidance"].get(
                            "customer_missing_summary"
                        )
                        or ""
                    ),
                    str(
                        item["guidance"].get(
                            "customer_short_action"
                        )
                        or ""
                    ),
                ]
            )
            self.assertIn(
                "AmlModelsEvent",
                customer_text,
            )
            # Record volumes stay in the technical reading, not customer summaries.
            self.assertNotIn(
                "9 AmlModelsEvent records",
                customer_text,
            )
            self.assertIn(
                "latest event 2026-12-18T10:00:00Z",
                customer_text,
            )
            self.assertIn(
                "latest arrival 2026-12-18T10:02:00Z",
                customer_text,
            )
            self.assertIn(
                "does not separate",
                customer_text,
            )
            self.assertNotIn(
                "No source/category match",
                customer_text,
            )
            self.assertNotIn(
                "select a table",
                item["guidance"][
                    "customer_short_action"
                ].replace(
                    "do not select a table",
                    "",
                ).lower(),
            )
        self.assertIn(
            "Observed logs · category detail unavailable",
            route["guidance"][
                "customer_missing_label"
            ],
        )
        self.assertIn(
            "Rows reached AmlModelsEvent",
            security["guidance"][
                "customer_security_route_result"
            ],
        )
        self.assertNotIn(
            "9 AmlModelsEvent records",
            security["guidance"][
                "customer_security_route_result"
            ],
        )
        self.assertIn(
            "9 AmlModelsEvent records reached",
            route["guidance"]["concrete_result"],
        )
        html = render_html(payload)
        self.assertIn(
            "9 AmlModelsEvent records",
            html,
        )
        self.assertIn(
            "ManagedNetworkEvent",
            html,
        )
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(
                payload,
                Path(temporary),
                create_zip=True,
            )
            with paths[
                "findings_csv"
            ].open(
                encoding="utf-8-sig",
                newline="",
            ) as handle:
                rows = {
                    row["finding_id"]: row
                    for row in csv.DictReader(
                        handle
                    )
                }
            self.assertIn(
                "9 AmlModelsEvent records",
                rows["aml-shared-route"][
                    "guidance_concrete_result"
                ],
            )
            for row_id in ("aml-shared-route", "aml-security-logging"):
                self.assertIn(
                    "AmlModelsEvent",
                    rows[row_id]["guidance_customer_missing_summary"],
                )
                self.assertNotIn(
                    "9 AmlModelsEvent records",
                    rows[row_id]["guidance_customer_missing_summary"],
                )

    def test_aml_intentional_nonquery_and_blockers_use_authoritative_decision(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/destination-sub/resourceGroups/monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/logs"
        )
        setting_id = (
            f"{source_id}/providers/Microsoft.Insights/"
            "diagnosticSettings/logs"
        )

        def finding(
            finding_id: str,
            control: str,
            status: str,
            severity: str,
            data: dict,
        ) -> dict:
            return {
                "finding_id": finding_id,
                "control": control,
                "title": finding_id,
                "status": status,
                "severity": severity,
                "scope": source_id,
                "subscription_id": "source-sub",
                "resource_id": source_id,
                "recommendation": "Legacy action.",
                "guidance": {
                    "first_action": "Legacy action.",
                    "next_steps": [
                        "Legacy action."
                    ],
                    "concrete_result": "Legacy result.",
                },
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": "Synthetic AML logging evidence.",
                        "source": "synthetic",
                        "collected_at": (
                            "2026-12-18T00:00:00Z"
                        ),
                        "data": data,
                    }
                ],
            }

        def payload_for(
            route_data: dict,
        ) -> tuple[dict, dict, dict]:
            categories = (
                route_data.get(
                    "enabled_categories"
                )
                or [
                    "AmlComputeClusterNodeEvent"
                ]
            )
            route = finding(
                "aml-route",
                "Sentinel ingestion",
                "UNKNOWN",
                "MEDIUM",
                route_data,
            )
            security = finding(
                "aml-security",
                "Security logging",
                "PASS",
                "INFO",
                {
                    "source_evidence_complete": True,
                    "required_security_categories": (
                        categories
                    ),
                    "missing_security_categories": [],
                    "enabled_categories": categories,
                    "enabled_category_groups": [],
                    "enabled_log_destinations": [
                        {
                            "setting_id": setting_id,
                            "workspace_id": workspace_id,
                            "destination": workspace_id,
                            "destination_type": (
                                "Log Analytics workspace"
                            ),
                            "categories": categories,
                        }
                    ],
                },
            )
            payload = {
                "schema_version": "test",
                "metadata": {
                    "cloud": "AzureCloud",
                    "lookback_days": 30,
                    "scan_state": "COMPLETE",
                },
                "summary": {},
                "subscriptions": [],
                "findings": [
                    route,
                    security,
                ],
                "inventory": [],
                "resource_summary": [],
                "access_reviews": [],
                "access_events": [],
                "budget_assessments": [],
                "policy_decisions": [],
                "coverage_gaps": [],
                "coverage_matrix": [],
                "sources": [],
                "landing_zone_alignment": [],
                "references": [],
                "priorities": [],
                "control_summary": [],
                "subscription_summary": [],
            }
            enrich_customer_action_payload(
                payload
            )
            return (
                payload,
                next(
                    item
                    for item in payload[
                        "findings"
                    ]
                    if item["finding_id"]
                    == "aml-route"
                ),
                next(
                    item
                    for item in payload[
                        "findings"
                    ]
                    if item["finding_id"]
                    == "aml-security"
                ),
            )

        def assert_export(
            payload: dict,
            phrase: str,
            absent: str,
        ) -> None:
            with tempfile.TemporaryDirectory() as temporary:
                paths = write_payload_bundle(
                    payload,
                    Path(temporary),
                    create_zip=True,
                )
                with paths[
                    "findings_csv"
                ].open(
                    encoding="utf-8-sig",
                    newline="",
                ) as handle:
                    rows = list(
                        csv.DictReader(handle)
                    )
                for row in rows:
                    text = " ".join(
                        [
                            row[
                                "guidance_customer_missing_summary"
                            ],
                            row[
                                "guidance_customer_short_action"
                            ],
                        ]
                    )
                    self.assertIn(
                        phrase,
                        text,
                    )
                    self.assertNotIn(
                        absent,
                        text,
                    )

        source_id_plan = {
            "diagnostic_setting_id": setting_id,
            "workspace_id": workspace_id,
            "enabled_categories": [
                "AmlComputeClusterNodeEvent"
            ],
            "enabled_category_groups": [],
            "lookback_days": 30,
            "query_state": "NOT_ATTEMPTED",
            "query_attempted": False,
            "query_completed": False,
            "query_partial": False,
            "query_not_attempted_due_to_table_plan": True,
            "query_gap_details": [
                {
                    "error_code": (
                        "NO_ELIGIBLE_ANALYTICS_TABLES"
                    ),
                    "reason": (
                        "No eligible Analytics table was planned."
                    ),
                }
            ],
            "effective_attribution_categories": [
                "AmlComputeClusterNodeEvent"
            ],
            "shared_table_unverified_categories": [],
            "unqueried_category_plans": [
                {
                    "category": (
                        "AmlComputeClusterNodeEvent"
                    ),
                    "state": "SOURCE_ID_NOT_DOCUMENTED",
                    "candidates": [
                        "AmlComputeClusterNodeEvent"
                    ],
                    "missing_tables": [],
                    "skipped_tables": [],
                }
            ],
            "route_outcome": {
                "decision": "ROUTE_TABLES_NOT_QUERIED",
                "summary": "Query was not attempted.",
                "evidence_limit": "No query.",
                "first_action": "Retry.",
                "display_label": "not attempted",
                "category_counts": [],
                "shared_table_counts": [],
                "status": "UNKNOWN",
            },
        }
        source_payload, source_route, source_security = (
            payload_for(source_id_plan)
        )
        for item in (
            source_route,
            source_security,
        ):
            customer_text = " ".join(
                [
                    item["guidance"][
                        "customer_missing_summary"
                    ],
                    item["guidance"][
                        "customer_short_action"
                    ],
                ]
            )
            self.assertIn(
                "does not expose a source ML workspace identifier",
                customer_text,
            )
            self.assertIn(
                "do not retry this aggregate or change logging",
                customer_text,
            )
            self.assertNotIn(
                "query did not complete",
                customer_text,
            )
            self.assertNotIn(
                "does not separate",
                customer_text,
            )
            self.assertNotIn(
                "access",
                item["guidance"][
                    "customer_short_action"
                ].lower(),
            )
        self.assertEqual(
            "Source identification unavailable",
            source_route["guidance"][
                "customer_missing_label"
            ],
        )
        assert_export(
            source_payload,
            "does not expose a source ML workspace identifier",
            "query did not complete",
        )

        for state, expected in (
            (
                "SOURCE_TYPE_CATEGORY_MISMATCH",
                "saved source-type/category mapping did not match",
            ),
            (
                "REPORTED_TABLE_MODE_MISMATCH",
                "saved destination mode did not match",
            ),
        ):
            mismatch = copy.deepcopy(
                source_id_plan
            )
            mismatch[
                "unqueried_category_plans"
            ][0]["state"] = state
            mismatch[
                "unqueried_category_plans"
            ][0]["category"] = "ManagedNetworkEvent"
            _, route, security = payload_for(
                mismatch
            )
            for item in (
                route,
                security,
            ):
                self.assertIn(
                    expected,
                    item["guidance"][
                        "customer_missing_summary"
                    ],
                )

        blocked = copy.deepcopy(
            source_id_plan
        )
        blocked.update(
            {
                "enabled_categories": [
                    "ModelsReadEvent",
                    "ModelsChangeEvent",
                    "AmlComputeClusterNodeEvent",
                ],
                "query_state": "FAILED",
                "query_attempted": True,
                "query_partial": True,
                "query_not_attempted_due_to_table_plan": False,
                "query_gap_details": [
                    {
                        "http_status": 403,
                        "error_code": (
                            "AuthorizationFailed"
                        ),
                        "reason": (
                            "Synthetic exact read denied."
                        ),
                        "least_privilege_read": (
                            "Microsoft.OperationalInsights/"
                            "workspaces/query/read"
                        ),
                    }
                ],
                "shared_table_unverified_categories": [
                    "ModelsReadEvent",
                    "ModelsChangeEvent",
                ],
                "shared_table_positive_rows": [
                    {
                        "SourceTable": "AmlModelsEvent",
                        "SourceResourceId": source_id,
                        "EventCategory": "",
                        "EventCount": 9,
                    }
                ],
                "route_outcome": {
                    "decision": "QUERY_INCOMPLETE",
                    "summary": "Synthetic exact read denied.",
                    "evidence_limit": "Denied.",
                    "first_action": "Retry with access.",
                    "display_label": "denied",
                    "category_counts": [],
                    "shared_table_counts": [
                        {
                            "source_table": (
                                "AmlModelsEvent"
                            ),
                            "event_count": 9,
                        }
                    ],
                    "status": "UNKNOWN",
                },
            }
        )
        blocked_payload, blocked_route, blocked_security = (
            payload_for(blocked)
        )
        for item in (
            blocked_route,
            blocked_security,
        ):
            customer_text = " ".join(
                [
                    item["guidance"][
                        "customer_missing_summary"
                    ],
                    item["guidance"][
                        "customer_short_action"
                    ],
                ]
            )
            self.assertIn(
                "denied",
                customer_text.lower(),
            )
            self.assertNotIn(
                "9 AmlModelsEvent records",
                customer_text,
            )
            self.assertNotIn(
                "source ML workspace identifier",
                customer_text,
            )
        assert_export(
            blocked_payload,
            "denied",
            "9 AmlModelsEvent records",
        )

    def test_related_finding_ids_require_exact_meaningful_context(
        self,
    ) -> None:
        subscription_scope = (
            "/subscriptions/"
            "22222222-2222-2222-2222-222222222222"
        )
        setting_a = (
            f"{subscription_scope}/providers/"
            "Microsoft.Insights/diagnosticSettings/central-siem"
        )
        setting_b = (
            f"{subscription_scope}/providers/"
            "Microsoft.Insights/diagnosticSettings/secondary-siem"
        )
        workspace = (
            "/subscriptions/"
            "33333333-3333-3333-3333-333333333333/"
            "resourceGroups/rg-central/providers/"
            "Microsoft.OperationalInsights/workspaces/central"
        )
        account = (
            f"{subscription_scope}/resourceGroups/rg-ai/providers/"
            "Microsoft.CognitiveServices/accounts/aoai"
        )
        assignment = (
            f"{account}/providers/Microsoft.Authorization/"
            "roleAssignments/assignment-one"
        )
        rule_one = (
            f"{workspace}/providers/Microsoft.SecurityInsights/"
            "alertRules/rule-one"
        )
        rule_two = (
            f"{workspace}/providers/Microsoft.SecurityInsights/"
            "alertRules/rule-two"
        )

        def finding(
            finding_id: str,
            *,
            resource_id: str | None = None,
            scope: str = subscription_scope,
            data: dict | None = None,
            related_ids: list[str] | None = None,
        ) -> dict:
            return {
                "finding_id": finding_id,
                "control": "Synthetic control",
                "title": finding_id,
                "scope": scope,
                "resource_id": resource_id,
                "related_finding_ids": (
                    related_ids or []
                ),
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": "Synthetic relationship evidence.",
                        "source": "synthetic",
                        "data": data or {},
                    }
                ],
            }

        findings = [
            finding(
                "route-read",
                resource_id=subscription_scope,
                data={
                    "diagnostic_setting_id": setting_a,
                    "workspace_id": workspace,
                },
                related_ids=[
                    "route-read",
                    "missing-id",
                ],
            ),
            finding(
                "activity-export",
                data={
                    "enabled_log_destinations": [
                        {
                            "setting_id": setting_a,
                            "destination": workspace,
                        }
                    ]
                },
            ),
            finding(
                "destination-only",
                data={
                    "workspace_id": workspace,
                },
            ),
            finding(
                "different-route",
                data={
                    "diagnostic_setting_id": setting_b,
                    "workspace_id": workspace,
                },
            ),
            finding(
                "broad-scope-only",
            ),
            finding(
                "resource-primary",
                resource_id=account,
            ),
            finding(
                "resource-scope",
                scope=account,
            ),
            finding(
                "assignment-one",
                data={
                    "role_assignment_id": assignment,
                },
            ),
            finding(
                "assignment-two",
                data={
                    "matching_assignments": [
                        {
                            "assignment_id": assignment,
                        }
                    ]
                },
            ),
            finding(
                "workspace-primary",
                resource_id=workspace,
            ),
            finding(
                "child-rule-one",
                resource_id=rule_one,
                scope=workspace,
                data={
                    "workspace_id": workspace,
                },
            ),
            finding(
                "child-rule-two",
                resource_id=rule_two,
                scope=workspace,
                data={
                    "workspace_id": workspace,
                },
            ),
        ]

        _attach_related_finding_ids(
            findings
        )
        related = {
            item["finding_id"]: item[
                "related_finding_ids"
            ]
            for item in findings
        }
        self.assertEqual(
            ["activity-export"],
            related["route-read"],
        )
        self.assertEqual(
            ["route-read"],
            related["activity-export"],
        )
        self.assertEqual(
            [],
            related["destination-only"],
        )
        self.assertEqual(
            [],
            related["different-route"],
        )
        self.assertEqual(
            [],
            related["broad-scope-only"],
        )
        self.assertEqual(
            ["resource-scope"],
            related["resource-primary"],
        )
        self.assertEqual(
            ["resource-primary"],
            related["resource-scope"],
        )
        self.assertEqual(
            ["assignment-two"],
            related["assignment-one"],
        )
        self.assertEqual(
            ["assignment-one"],
            related["assignment-two"],
        )
        self.assertEqual(
            [],
            related["workspace-primary"],
        )
        self.assertEqual(
            [],
            related["child-rule-one"],
        )
        self.assertEqual(
            [],
            related["child-rule-two"],
        )

    def test_synthetic_fix_high_filter_has_authoritative_resource_split(
        self,
    ) -> None:
        payload = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        matches = [
            finding
            for finding in payload["findings"]
            if finding["guidance"][
                "customer_action_band"
            ]
            == "FIX_NOW"
            and finding["severity"] == "HIGH"
        ]
        match_ids = {
            finding["finding_id"]
            for finding in matches
        }
        impacted = []
        linked_ids = set()
        for resource in payload["inventory"]:
            related = match_ids.intersection(
                resource.get(
                    "related_finding_ids",
                    [],
                )
                or []
            )
            if not related:
                continue
            impacted.append(
                (
                    resource["name"],
                    len(related),
                )
            )
            linked_ids.update(related)

        self.assertEqual(17, len(matches))
        self.assertEqual(
            {
                ("aoai-public", 3),
                ("security", 3),
                ("search-with-private-endpoint", 2),
                ("synthetic-ml-vault", 1),
            },
            set(impacted),
        )
        self.assertEqual(9, len(linked_ids))
        self.assertEqual(8, len(match_ids - linked_ids))

    def test_saved_data_role_identity_join_requires_one_exact_assignment(
        self,
    ) -> None:
        assignment_id = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.Authorization/roleAssignments/exact"
        )
        finding = {
            "finding_id": "saved-data-role",
            "control": "AI data-plane access",
            "title": "Cognitive Services User data access",
            "status": "REVIEW",
            "severity": "HIGH",
            "scope": "/subscriptions/sub/resourceGroups/rg",
            "resource_id": assignment_id,
            "recommendation": "Review.",
            "guidance": {},
            "evidence": [
                {
                    "kind": "OBSERVED",
                    "summary": "Observed.",
                    "source": "Synthetic regression",
                    "collected_at": "2026-12-18T00:00:00Z",
                    "data": {
                        "role_name": "Cognitive Services User",
                        "scope": (
                            "/subscriptions/sub/resourceGroups/rg"
                        ),
                        "data_actions": [
                            "Microsoft.CognitiveServices/*"
                        ],
                    },
                }
            ],
        }

        def review(principal_id, label):
            return {
                "principal_id": principal_id,
                "principal_label": label,
                "principal_type": "ServicePrincipal",
                "principal_type_label": "Service principal",
                "principal_category": "workload",
                "assignments": [
                    {
                        "assignment_id": assignment_id,
                        "role_name": "Cognitive Services User",
                        "scope": (
                            "/subscriptions/sub/resourceGroups/rg"
                        ),
                    }
                ],
            }

        ambiguous = {
            "findings": [copy.deepcopy(finding)],
            "access_reviews": [
                review("one", "Workload One"),
                review("two", "Workload Two"),
            ],
        }
        enrich_customer_action_payload(ambiguous)
        ambiguous_result = ambiguous["findings"][0][
            "guidance"
        ]["concrete_result"]
        self.assertNotIn("Workload One", ambiguous_result)
        self.assertNotIn("Workload Two", ambiguous_result)

        exact = {
            "findings": [copy.deepcopy(finding)],
            "access_reviews": [
                review("one", "Workload One"),
            ],
        }
        enrich_customer_action_payload(exact)
        self.assertIn(
            "Service principal Workload One",
            exact["findings"][0]["guidance"][
                "concrete_result"
            ],
        )

    def test_customer_guidance_is_specific_across_control_families(
        self,
    ) -> None:
        def finding(
            finding_id,
            control,
            status,
            data,
            *,
            title=None,
            scope="/subscriptions/sub/resourceGroups/rg/providers/example/type/item",
            resource_id=None,
            extra_evidence=None,
        ):
            evidence = [
                {
                    "kind": "OBSERVED",
                    "summary": "Observed.",
                    "source": "Synthetic regression",
                    "collected_at": "2026-12-18T00:00:00Z",
                    "data": data,
                }
            ]
            evidence.extend(extra_evidence or [])
            return {
                "finding_id": finding_id,
                "control": control,
                "title": title or finding_id,
                "status": status,
                "severity": "HIGH",
                "scope": scope,
                "resource_id": resource_id or scope,
                "recommendation": "Generic action.",
                "guidance": {
                    "concrete_result": "Generic result.",
                    "first_action": "Generic action.",
                    "next_steps": ["Generic action."],
                    "closure_evidence": "Generic closure.",
                },
                "evidence": evidence,
            }

        required_entra = [
            "AuditLogs",
            "SignInLogs",
            "NonInteractiveUserSignInLogs",
            "ServicePrincipalSignInLogs",
            "ManagedIdentitySignInLogs",
        ]
        findings = [
            finding(
                "search-logging",
                "Security logging",
                "FAIL",
                {
                    "source_evidence_complete": True,
                    "readable": True,
                    "setting_count": 0,
                    "required_security_categories": [
                        "OperationLogs"
                    ],
                    "missing_security_categories": [
                        "OperationLogs"
                    ],
                    "enabled_log_destinations": [],
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.Search/searchServices/search"
                ),
            ),
            finding(
                "foundry-configured",
                "Security logging",
                "PASS",
                {
                    "source_evidence_complete": True,
                    "readable": True,
                    "setting_count": 1,
                    "required_security_categories": ["Audit"],
                    "missing_security_categories": [],
                    "enabled_category_groups": ["allLogs"],
                    "enabled_log_destinations": [
                        {
                            "setting_id": (
                                "/subscriptions/sub/settings/foundry"
                            ),
                            "destination_type": (
                                "Log Analytics workspace"
                            ),
                            "destination": (
                                "/subscriptions/sub/workspaces/logs"
                            ),
                            "categories": ["allLogs"],
                        },
                        {
                            "setting_id": (
                                "/subscriptions/sub/settings/"
                                "foundry-secondary"
                            ),
                            "destination_type": (
                                "Log Analytics workspace"
                            ),
                            "destination": (
                                "/subscriptions/sub/workspaces/logs-two"
                            ),
                            "categories": ["allLogs"],
                        },
                    ],
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry"
                ),
            ),
            finding(
                "logging-category-off",
                "Security logging",
                "FAIL",
                {
                    "source_evidence_complete": True,
                    "readable": True,
                    "setting_count": 1,
                    "required_security_categories": [
                        "Audit",
                        "RequestResponse",
                    ],
                    "missing_security_categories": [
                        "RequestResponse"
                    ],
                    "enabled_categories": ["Audit"],
                    "enabled_log_destinations": [
                        {
                            "setting_id": (
                                "/subscriptions/sub/settings/"
                                "foundry-audit"
                            ),
                            "destination_type": (
                                "Log Analytics workspace"
                            ),
                            "destination": (
                                "/subscriptions/sub/workspaces/logs"
                            ),
                            "categories": ["Audit"],
                        }
                    ],
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry-off"
                ),
            ),
            finding(
                "logging-enabled-unrouted",
                "Security logging",
                "FAIL",
                {
                    "source_evidence_complete": True,
                    "readable": True,
                    "setting_count": 1,
                    "required_security_categories": ["Audit"],
                    "missing_security_categories": ["Audit"],
                    "enabled_categories": ["Audit"],
                    "enabled_log_destinations": [],
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry-unrouted"
                ),
            ),
            finding(
                "entra-logging",
                "Identity logging",
                "FAIL",
                {
                    "missing_categories": required_entra,
                    "required_categories": required_entra,
                    "routing_evidence_complete": True,
                    "settings_partial": False,
                    "settings_readable": True,
                    "category_destinations": {
                        category: []
                        for category in required_entra
                    },
                },
                scope="/tenants/tenant",
            ),
            finding(
                "entra-incomplete-leftover",
                "Identity logging",
                "UNKNOWN",
                {
                    "missing_categories": required_entra,
                    "required_categories": required_entra,
                    "routing_evidence_complete": False,
                    "settings_partial": True,
                    "settings_readable": True,
                    "category_destinations": {
                        category: []
                        for category in required_entra
                    },
                },
                scope="/tenants/tenant",
            ),
            finding(
                "activity-destination",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/source/settings/activity"
                    ),
                    "workspace_id": (
                        "/subscriptions/destination/workspaces/central"
                    ),
                    "enabled_categories": [
                        "Administrative",
                        "Security",
                    ],
                    "destination_status": "UNREADABLE",
                    "destination_reason": (
                        "The configured destination could not be queried."
                    ),
                    "external_destination": True,
                    "lookback_days": 30,
                    "route_outcome": {
                        "decision": "DESTINATION_UNREADABLE"
                    },
                },
                scope="/subscriptions/source",
            ),
            finding(
                "activity-unrelated-403",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/source/settings/activity-two"
                    ),
                    "workspace_id": (
                        "/subscriptions/other/workspaces/central-two"
                    ),
                    "enabled_categories": ["Security"],
                    "destination_status": "UNREADABLE",
                    "destination_reason": (
                        "Tenant administration read returned HTTP 403."
                    ),
                    "external_destination": True,
                    "route_outcome": {
                        "decision": "DESTINATION_UNREADABLE"
                    },
                },
                scope="/subscriptions/source",
            ),
            finding(
                "foundry-destination-unreadable",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "source_type": (
                        "microsoft.cognitiveservices/accounts"
                    ),
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/foundry-unreadable"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/unreadable"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "UNREADABLE",
                    "destination_reason": (
                        "Workspace metadata was not returned."
                    ),
                    "route_outcome": {
                        "decision": "DESTINATION_UNREADABLE"
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/"
                    "foundry-unreadable"
                ),
            ),
            finding(
                "foundry-destination-tenant",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "source_type": (
                        "microsoft.cognitiveservices/accounts"
                    ),
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/foundry-tenant"
                    ),
                    "workspace_id": (
                        "/subscriptions/other/workspaces/tenant"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "UNREADABLE",
                    "destination_reason": (
                        "InvalidAuthenticationTokenTenant"
                    ),
                    "route_outcome": {
                        "decision": "DESTINATION_UNREADABLE"
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry-tenant"
                ),
            ),
            finding(
                "route-generic-401",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/foundry"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "query_state": "FAILED",
                    "query_attempted": True,
                    "query_completed": False,
                    "query_gap_details": [
                        {
                            "error_code": "Unauthorized",
                            "http_status": 401,
                            "reason": "Token was rejected.",
                        }
                    ],
                    "route_outcome": {
                        "decision": "QUERY_INCOMPLETE",
                        "summary": "The query failed.",
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry"
                ),
            ),
            finding(
                "route-denied-403",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/denied"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "query_state": "FAILED",
                    "query_attempted": True,
                    "query_completed": False,
                    "query_gap_details": [
                        {
                            "error_code": (
                                "AuthorizationFailed"
                            ),
                            "http_status": 403,
                            "reason": "Workspace query denied.",
                            "least_privilege_read": (
                                "Microsoft.OperationalInsights/"
                                "workspaces/query/read on workspace logs"
                            ),
                        }
                    ],
                    "route_outcome": {
                        "decision": "QUERY_INCOMPLETE",
                        "summary": "The query was denied.",
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/denied"
                ),
            ),
            finding(
                "route-tenant-403",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/tenant"
                    ),
                    "workspace_id": (
                        "/subscriptions/other/workspaces/tenant"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "query_state": "FAILED",
                    "query_attempted": True,
                    "query_completed": False,
                    "query_gap_details": [
                        {
                            "error_code": (
                                "InvalidAuthenticationTokenTenant"
                            ),
                            "http_status": 403,
                            "reason": "Wrong tenant token.",
                            "least_privilege_read": (
                                "Do not use this for tenant mismatch"
                            ),
                        }
                    ],
                    "route_outcome": {
                        "decision": "QUERY_INCOMPLETE",
                        "summary": "The query used the wrong tenant.",
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/tenant"
                ),
            ),
            finding(
                "non-apim-timestamp",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "source_type": (
                        "microsoft.cognitiveservices/accounts"
                    ),
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/foundry-old"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "query_state": "COMPLETED",
                    "latest_event_timestamp": (
                        "2026-12-18T02:18:32Z"
                    ),
                    "queried_route_tables": [
                        "AzureDiagnostics"
                    ],
                    "route_outcome": {
                        "decision": (
                            "ROUTE_TABLES_NOT_QUERIED"
                        )
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry-old"
                ),
            ),
            finding(
                "route-second",
                "Sentinel ingestion",
                "REVIEW",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/"
                        "foundry-secondary"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs-two"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "query_state": "COMPLETED",
                    "query_attempted": True,
                    "query_completed": True,
                    "matching_rows": [],
                    "route_outcome": {
                        "decision": "NO_EXACT_ROWS",
                    },
                    "lookback_days": 14,
                },
                title="Second exact route",
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry"
                ),
            ),
            finding(
                "route-unrelated",
                "Sentinel ingestion",
                "REVIEW",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/unrelated"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/unrelated"
                    ),
                    "enabled_categories": ["Audit"],
                    "destination_status": "INCLUDED",
                    "route_outcome": {
                        "decision": "NO_EXACT_ROWS",
                    },
                    "lookback_days": 14,
                },
                title="Unrelated same-source route",
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry"
                ),
            ),
            finding(
                "logging-malformed",
                "Security logging",
                "UNKNOWN",
                {
                    "source_evidence_complete": False,
                    "readable": True,
                    "categories_readable": True,
                    "settings_partial": False,
                    "categories_partial": False,
                    "settings_inventory_well_formed": False,
                    "category_inventory_well_formed": True,
                    "required_security_categories": ["Audit"],
                    "enabled_log_destinations": [],
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/malformed"
                ),
            ),
            finding(
                "apim-table",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/apim"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": ["GatewayLogs"],
                    "destination_status": "INCLUDED",
                    "route_tables_not_queried": [
                        "ApiManagementGatewayLogs"
                    ],
                    "route_outcome": {
                        "decision": "ROUTE_TABLES_NOT_QUERIED"
                    },
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/gateway"
                ),
            ),
            finding(
                "apim-fresh-table",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/apim-fresh"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": ["GatewayLogs"],
                    "destination_status": "INCLUDED",
                    "log_analytics_destination_mode": (
                        "DEDICATED"
                    ),
                    "category_table_candidates": {
                        "GatewayLogs": [
                            "ApiManagementGatewayLogs"
                        ]
                    },
                    "route_tables_not_queried": [
                        "ApiManagementGatewayLogs"
                    ],
                    "route_outcome": {
                        "decision": "ROUTE_TABLES_NOT_QUERIED"
                    },
                    "lookback_days": 30,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/gateway"
                ),
            ),
            finding(
                "apim-unmapped-table",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/apim-unmapped"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_categories": [
                        "UndocumentedCategory"
                    ],
                    "destination_status": "INCLUDED",
                    "log_analytics_destination_mode": (
                        "DEDICATED"
                    ),
                    "category_table_candidates": {
                        "UndocumentedCategory": []
                    },
                    "unqueried_category_plans": [
                        {
                            "category": (
                                "UndocumentedCategory"
                            ),
                            "state": "UNMAPPED_CATEGORY",
                            "candidates": [],
                        }
                    ],
                    "route_outcome": {
                        "decision": "ROUTE_TABLES_NOT_QUERIED"
                    },
                    "lookback_days": 30,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/gateway"
                ),
            ),
            finding(
                "apim-legacy-match",
                "Sentinel ingestion",
                "UNKNOWN",
                {
                    "diagnostic_setting_id": (
                        "/subscriptions/sub/settings/apim-legacy"
                    ),
                    "workspace_id": (
                        "/subscriptions/sub/workspaces/logs"
                    ),
                    "enabled_category_groups": ["allLogs"],
                    "destination_status": "INCLUDED",
                    "query_state": "COMPLETED",
                    "latest_event_timestamp": (
                        "2026-12-18T02:18:32Z"
                    ),
                    "queried_route_tables": [
                        "AmlOnlineEndpointConsoleLog",
                        "AmlOnlineEndpointEventLog",
                        "AmlOnlineEndpointTrafficLog",
                        "ApiManagementGatewayLlmLog",
                        "ApiManagementGatewayLogs",
                        "ApiManagementGatewayMCPLog",
                        (
                            "ApiManagementWebSocketConnectionLogs"
                        ),
                        "APIMDevPortalAuditDiagnosticLog",
                        "AzureActivity",
                    ],
                    "route_outcome": {
                        "decision": "ROUTE_TABLES_NOT_QUERIED"
                    },
                    "lookback_days": 14,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/gateway"
                ),
            ),
            finding(
                "human-rbac",
                "RBAC and PIM",
                "FAIL",
                {
                    "role_name": "Owner",
                    "assignment_scope": (
                        "/subscriptions/sub/resourceGroups/rg/providers/"
                        "Microsoft.Search/searchServices/search"
                    ),
                    "principal_id": (
                        "11111111-1111-1111-1111-111111111111"
                    ),
                    "principal_name": "Human Owner",
                    "principal_type_label": "User",
                    "principal_category": "human",
                    "pim_state": "standing-active",
                    "pim_duration_state": (
                        "NO_END_REPORTED"
                    ),
                    "end_dates": [None, "none"],
                },
                title="Owner: standing active access",
            ),
            finding(
                "workload-rbac",
                "RBAC and PIM",
                "FAIL",
                {
                    "role_name": "Contributor",
                    "assignment_scope": "/subscriptions/sub",
                    "principal_id": (
                        "22222222-2222-2222-2222-222222222222"
                    ),
                    "principal_type_label": "Service principal",
                    "principal_category": "workload",
                },
                title="Contributor: standing active access",
            ),
            finding(
                "search-network",
                "AI network exposure",
                "FAIL",
                {
                    "posture": "unrestricted-public",
                    "public_network_access": "Enabled",
                    "search_ip_rule_count": 0,
                    "private_endpoint_observed": False,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.Search/searchServices/search"
                ),
            ),
            finding(
                "policy",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": "NO_DENY_EVIDENCE",
                    "would_deny": False,
                },
                title="Restrict public AI deployment",
            ),
            finding(
                "policy-audit",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "CONFIGURED_NON_BLOCKING"
                    ),
                    "would_deny": None,
                    "policy_state_complete": True,
                    "traces": [
                        {
                            "effect": "Audit",
                            "enforcement_mode": (
                                "DoNotEnforce"
                            ),
                        }
                    ],
                },
                title="Audit-only model deployment guardrail",
            ),
            finding(
                "policy-no-deny",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "NO_RESTRICTIVE_DENY_EVIDENCE"
                    ),
                    "would_deny": None,
                    "policy_state_complete": True,
                },
                title="No-trace deployment guardrail",
            ),
            finding(
                "policy-optional",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "NO_EVIDENCE_OPTIONAL_CONTROL"
                    ),
                    "would_deny": None,
                    "policy_state_complete": True,
                },
                title="Optional deployment guardrail",
            ),
            finding(
                "policy-incomplete",
                "AI policy guardrails",
                "UNKNOWN",
                {
                    "decision_state": "EVIDENCE_INCOMPLETE",
                    "would_deny": None,
                    "policy_state_complete": False,
                },
                title="Incomplete deployment guardrail",
            ),
            finding(
                "policy-not-enforced",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "CONFIGURED_NOT_ENFORCED"
                    ),
                    "would_deny": None,
                    "policy_state_complete": True,
                    "traces": [
                        {
                            "effect": "Audit",
                            "enforcement_mode": (
                                "DoNotEnforce"
                            ),
                        }
                    ],
                },
                title="Disabled enforcement guardrail",
            ),
            finding(
                "policy-no-restriction",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "DENY_EFFECT_WITH_NO_RESTRICTION"
                    ),
                    "would_deny": None,
                    "policy_state_complete": True,
                },
                title="Unrestricted Deny parameters",
            ),
            finding(
                "policy-optional-incomplete",
                "AI policy guardrails",
                "UNKNOWN",
                {
                    "decision_state": (
                        "NO_EVIDENCE_OPTIONAL_CONTROL"
                    ),
                    "would_deny": None,
                    "policy_state_complete": False,
                },
                title="Optional policy with unreadable compliance",
            ),
            finding(
                "policy-targeted-incomplete",
                "AI policy guardrails",
                "REVIEW",
                {
                    "decision_state": (
                        "CONFIGURED_TARGETED_DENY"
                    ),
                    "would_deny": None,
                    "policy_state_complete": False,
                },
                title="Targeted Deny with unreadable compliance",
            ),
            finding(
                "model",
                "AI model lifecycle",
                "REVIEW",
                {
                    "model_name": "model-a",
                    "model_version": "v2",
                    "provisioning_state": "Succeeded",
                    "rai_policy_name": "policy-a",
                },
            ),
            finding(
                "cost",
                "Cost Management",
                "REVIEW",
                {
                    "kind": "budget",
                    "name": "AI budget",
                    "amount": 1000,
                    "currency": "USD",
                    "reasons": ["forecast threshold missing"],
                    "action": "Add the approved forecast threshold.",
                    "verify": "Verify the threshold and owner.",
                },
            ),
            finding(
                "keyless",
                "Keyless authentication",
                "PASS",
                {"disable_local_auth": True},
            ),
            finding(
                "key-access",
                "AI key access",
                "REVIEW",
                {
                    "local_auth_disabled": True,
                    "permission_may_permit_key_access": True,
                    "matching_assignments": [
                        {"id": "assignment"}
                    ],
                },
            ),
            finding(
                "manual",
                "Manual AI security assessment",
                "REVIEW",
                {},
                title="Check document authorization",
            ),
            finding(
                "mfa",
                "MFA and Conditional Access",
                "REVIEW",
                {
                    "principal_id": (
                        "33333333-3333-3333-3333-333333333333"
                    ),
                    "principal_label": "Privileged User",
                    "matching_required_mfa_policy_ids": [
                        "p1",
                        "p2",
                    ],
                    "matching_optional_mfa_policy_ids": [],
                    "unresolved_policy_ids": ["p3"],
                    "policy_targeting": [],
                },
                extra_evidence=[
                    {
                        "kind": "OBSERVED",
                        "summary": "Registration observed.",
                        "source": "Synthetic regression",
                        "collected_at": "2026-12-18T00:00:00Z",
                        "data": {
                            "registration_evidence_state": (
                                "OBSERVED_VALID"
                            ),
                            "is_mfa_registered": True,
                            "is_mfa_capable": True,
                        },
                    }
                ],
            ),
            finding(
                "mfa-not-registered",
                "MFA and Conditional Access",
                "REVIEW",
                {
                    "principal_id": (
                        "44444444-4444-4444-4444-444444444444"
                    ),
                    "principal_label": "Privileged User Two",
                    "matching_required_mfa_policy_ids": ["p4"],
                    "matching_optional_mfa_policy_ids": [],
                    "unresolved_policy_ids": [],
                    "policy_targeting": [],
                    "registration_evidence_state": (
                        "OBSERVED_VALID"
                    ),
                    "is_mfa_registered": False,
                    "is_mfa_capable": False,
                },
            ),
            finding(
                "mfa-no-unresolved",
                "MFA and Conditional Access",
                "REVIEW",
                {
                    "principal_id": (
                        "55555555-5555-5555-5555-555555555555"
                    ),
                    "principal_label": "Privileged User Three",
                    "matching_required_mfa_policy_ids": ["p5"],
                    "matching_optional_mfa_policy_ids": [],
                    "unresolved_policy_ids": [],
                    "policy_targeting": [],
                    "registration_evidence_state": (
                        "OBSERVED_VALID"
                    ),
                    "is_mfa_registered": True,
                    "is_mfa_capable": True,
                },
            ),
            finding(
                "data-plane-principal",
                "AI data-plane access",
                "REVIEW",
                {
                    "role_name": "AI Data Operator",
                    "principal_id": (
                        "66666666-6666-6666-6666-666666666666"
                    ),
                    "principal_type": "ServicePrincipal",
                    "principal_type_label": "Service principal",
                    "principal_category": "workload",
                    "assignment_scope": "/subscriptions/sub",
                    "data_actions": [
                        (
                            "Microsoft.CognitiveServices/accounts/"
                            "OpenAI/deployments/chat/completions/action"
                        )
                    ],
                },
                scope="/subscriptions/sub",
            ),
            finding(
                "data-plane-saved-join",
                "AI data-plane access",
                "REVIEW",
                {
                    "role_name": "Cognitive Services User",
                    "scope": (
                        "/subscriptions/sub/resourceGroups/rg"
                    ),
                    "data_actions": [
                        "Microsoft.CognitiveServices/*"
                    ],
                },
                scope="/subscriptions/sub/resourceGroups/rg",
                resource_id=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.Authorization/roleAssignments/"
                    "saved-assignment"
                ),
            ),
            finding(
                "model-incomplete",
                "AI model lifecycle",
                "UNKNOWN",
                {},
            ),
            finding(
                "cost-incomplete",
                "Cost Management",
                "UNKNOWN",
                {
                    "kind": "budget-coverage",
                    "name": "Budget collection",
                    "configured": None,
                    "action": "Resolve the budget read.",
                },
            ),
            finding(
                "key-access-clean",
                "AI key access",
                "PASS",
                {
                    "local_auth_disabled": True,
                    "permission_may_permit_key_access": False,
                    "permission_evidence_complete": True,
                    "matching_assignments": [],
                },
            ),
            finding(
                "trace-incomplete",
                "Foundry application observability",
                "REVIEW",
                {
                    "direct_project_connections": [],
                    "selected_link_in_scope": False,
                    "workspace_id": None,
                    "aggregate_query_state": (
                        "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
                    ),
                    "connection_collection_partial": False,
                    "component_collection_partial": False,
                    "table_metadata_readable": False,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry/"
                    "projects/project"
                ),
            ),
            finding(
                "trace-connection-partial",
                "Foundry application observability",
                "UNKNOWN",
                {
                    "direct_project_connections": [],
                    "selected_link_in_scope": False,
                    "workspace_id": None,
                    "aggregate_query_state": (
                        "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
                    ),
                    "connection_collection_partial": True,
                    "component_collection_partial": False,
                    "table_metadata_readable": False,
                },
                scope=(
                    "/subscriptions/sub/resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/foundry/"
                    "projects/project-partial"
                ),
            ),
            finding(
                "coverage-complete",
                "Coverage",
                "PASS",
                {"gap_count": 0},
            ),
            finding(
                "coverage",
                "Coverage",
                "UNKNOWN",
                {"gap_count": 3},
            ),
            finding(
                "risk-access",
                "Compromised identities",
                "UNKNOWN",
                {
                    "error_codes": ["HTTP_403"],
                    "gap_count": 1,
                },
                scope="/tenants/tenant",
            ),
            finding(
                "correlation",
                "Correlated AI risk",
                "FAIL",
                {"signals": ["public access", "local auth"]},
            ),
        ]
        payload = {
            "findings": findings,
            "access_reviews": [
                {
                    "principal_id": (
                        "77777777-7777-7777-7777-777777777777"
                    ),
                    "principal_name": "Managed Identity Seven",
                    "principal_label": "Managed Identity Seven",
                    "principal_type": "ServicePrincipal",
                    "principal_type_label": (
                        "Service principal (managed identity)"
                    ),
                    "principal_category": "workload",
                    "assignments": [
                        {
                            "assignment_id": (
                                "/subscriptions/sub/resourceGroups/rg/"
                                "providers/Microsoft.Authorization/"
                                "roleAssignments/saved-assignment"
                            ),
                            "role_name": (
                                "Cognitive Services User"
                            ),
                            "scope": (
                                "/subscriptions/sub/resourceGroups/rg"
                            ),
                        }
                    ],
                }
            ],
            "coverage_gaps": [
                {
                    "component": (
                        "Log Analytics Aggregate Ingestion"
                    ),
                    "scope": "/subscriptions/destination",
                    "error_code": (
                        "InvalidAuthenticationTokenTenant"
                    ),
                    "http_status": 401,
                    "reason": "The destination rejected this tenant token.",
                },
                {
                    "component": "Graph risky users",
                    "scope": "/subscriptions/destination",
                    "error_code": "HTTP_403",
                    "http_status": 403,
                    "reason": "Unrelated Graph denial.",
                }
            ],
            "sources": [
                {
                    "component": (
                        "Microsoft Entra Diagnostic Settings"
                    ),
                    "complete": True,
                    "item_count": 0,
                }
            ],
        }

        reversed_payload = copy.deepcopy(payload)
        reversed_payload["findings"].reverse()
        reversed_foundry = next(
            item
            for item in reversed_payload["findings"]
            if item["finding_id"]
            == "foundry-configured"
        )
        reversed_foundry["evidence"][0]["data"][
            "enabled_log_destinations"
        ].reverse()
        enrich_customer_action_payload(payload)
        enrich_customer_action_payload(
            reversed_payload
        )
        by_id = {
            item["finding_id"]: item
            for item in payload["findings"]
        }
        reversed_by_id = {
            item["finding_id"]: item
            for item in reversed_payload["findings"]
        }

        self.assertIn(
            "Search service > Monitoring > Diagnostic settings > Add diagnostic setting",
            by_id["search-logging"]["recommendation"],
        )
        self.assertEqual(
            (
                "Operation logs (OperationLogs) are not exported. "
                "No diagnostic setting exists."
            ),
            by_id["search-logging"]["guidance"][
                "customer_missing_summary"
            ],
        )
        search = by_id["search-logging"]["guidance"]
        self.assertIn("Under Logs, select Operation logs (OperationLogs)", search["customer_short_action"])
        self.assertIn("Choose an approved destination and save", search["customer_short_action"])
        self.assertIn("Send to Log Analytics workspace", " ".join(search["next_steps"]))
        self.assertIn(
            "Operation logs (OperationLogs)",
            by_id["search-logging"]["recommendation"],
        )
        self.assertIn(
            "AzureDiagnostics",
            " ".join(
                by_id["search-logging"]["guidance"][
                    "next_steps"
                ]
            ),
        )
        self.assertIn(
            "rerun AIxSec",
            " ".join(
                by_id["search-logging"]["guidance"][
                    "next_steps"
                ]
            ),
        )
        self.assertIn(
            "allLogs",
            by_id["foundry-configured"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "destination check did not complete: Token was rejected",
            by_id["foundry-configured"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "no matching source/category records were visible",
            by_id["foundry-configured"]["guidance"][
                "customer_missing_summary"
            ].lower(),
        )
        self.assertIn(
            "last 14 days",
            by_id["foundry-configured"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "resolve the recorded query or authentication issue",
            by_id["foundry-configured"]["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertIn(
            "repeat the exact source/category check",
            by_id["foundry-configured"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertNotIn(
            "use the linked route outcome",
            by_id["foundry-configured"]["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertNotIn(
            "Unrelated same-source route",
            by_id["foundry-configured"]["recommendation"],
        )
        self.assertEqual(
            by_id["foundry-configured"]["guidance"][
                "customer_missing_summary"
            ],
            reversed_by_id["foundry-configured"][
                "guidance"
            ]["customer_missing_summary"],
        )
        self.assertEqual(
            by_id["foundry-configured"]["guidance"][
                "customer_short_action"
            ],
            reversed_by_id["foundry-configured"][
                "guidance"
            ]["customer_short_action"],
        )
        category_off = by_id[
            "logging-category-off"
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "request/response metadata (requestresponse) are not exported",
            category_off.lower(),
        )
        self.assertIn(
            "category is not enabled",
            category_off,
        )
        self.assertIn(
            "Audit logs (Audit)",
            category_off,
        )
        enabled_unrouted = by_id[
            "logging-enabled-unrouted"
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "category is enabled, but no destination is configured",
            enabled_unrouted,
        )
        self.assertIn(
            "Re-read the malformed",
            by_id["logging-malformed"]["recommendation"],
        )
        self.assertNotIn(
            "Restore read access",
            by_id["logging-malformed"]["recommendation"],
        )
        self.assertIn(
            "malformed",
            by_id["logging-malformed"]["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertNotIn(
            "enable",
            by_id["logging-malformed"]["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertIn(
            "zero Microsoft Entra diagnostic settings",
            by_id["entra-logging"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertTrue(
            all(
                category in by_id["entra-logging"][
                    "recommendation"
                ]
                for category in required_entra
            )
        )
        entra_action = by_id["entra-logging"]["guidance"]["customer_short_action"]
        self.assertIn("Add diagnostic setting", entra_action)
        self.assertNotIn("listed categories", entra_action)
        for category in required_entra:
            self.assertIn(category, entra_action)
        self.assertNotIn(
            "existing Microsoft Entra diagnostic setting",
            by_id["entra-logging"]["guidance"][
                "customer_short_action"
            ],
        )
        incomplete_entra = by_id[
            "entra-incomplete-leftover"
        ]["guidance"]
        self.assertIn(
            "not read completely",
            incomplete_entra["customer_missing_summary"],
        )
        self.assertNotIn(
            "are not exported",
            incomplete_entra["customer_missing_summary"],
        )
        self.assertNotIn(
            "Add a Microsoft Entra diagnostic setting",
            incomplete_entra["customer_short_action"],
        )
        self.assertIn(
            "destination tenant's authorized workspace owner",
            by_id["activity-destination"]["recommendation"],
        )
        activity_action = by_id[
            "activity-destination"
        ]["recommendation"].lower()
        self.assertIn("grant a role", activity_action)
        self.assertIn("create a new route", activity_action)
        activity_missing = by_id[
            "activity-destination"
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "Administrative and Security events",
            activity_missing,
        )
        self.assertIn(
            "workspace central",
            activity_missing,
        )
        self.assertIn("last 30 days", activity_missing)
        self.assertIn(
            "different Azure tenant",
            activity_missing,
        )
        self.assertNotIn(
            "not exported",
            activity_missing,
        )
        self.assertIn(
            "destination tenant's authorized operator",
            by_id["activity-destination"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            (
                "Administrative Activity Log events (Administrative) and "
                "Security Activity Log events (Security)"
            ),
            by_id["activity-destination"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "last 30 days",
            by_id["activity-destination"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "Administrative and Security events",
            by_id["activity-destination"]["guidance"][
                "concrete_result"
            ],
        )
        unrelated_action = by_id[
            "activity-unrelated-403"
        ]["recommendation"]
        unrelated_result = by_id[
            "activity-unrelated-403"
        ]["guidance"]["concrete_result"]
        self.assertNotIn(
            "different Azure tenant",
            unrelated_result,
        )
        self.assertNotIn(
            "destination tenant's authorized",
            unrelated_action,
        )
        self.assertIn(
            "recorded destination read blocker",
            unrelated_action,
        )
        # The decision shown in Log paths, Findings and Evidence keeps the route's own scoped action and reason.
        activity_decision = by_id["activity-destination"]["decision"]
        decision_action = " ".join(line["text"] for line in activity_decision["action"])
        self.assertIn("destination tenant's authorized workspace owner", decision_action)
        self.assertIn("AzureActivity for the last 30 days", decision_action)
        self.assertNotIn("resolve the destination read", decision_action)
        blocker = " ".join(line["text"] for line in activity_decision["missing"])
        self.assertIn("different tenant than workspace subscription", blocker)
        self.assertIn("InvalidAuthenticationTokenTenant, HTTP 401", blocker)
        # The subscription is shown by name and labeled ID, never as a raw scope dict.
        self.assertIn("workspace subscription destination (InvalidAuthenticationTokenTenant, HTTP 401)", blocker)
        self.assertNotIn("{'", blocker)
        self.assertIn("not a missing role or export", blocker)
        unrelated_blocker = " ".join(line["text"] for line in by_id["activity-unrelated-403"]["decision"]["missing"])
        self.assertNotIn("different tenant", unrelated_blocker)
        foundry_unreadable = by_id[
            "foundry-destination-unreadable"
        ]
        foundry_unreadable_action = foundry_unreadable[
            "recommendation"
        ]
        self.assertIn(
            "Workspace metadata was not returned",
            foundry_unreadable["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "approved read/query access",
            foundry_unreadable_action,
        )
        self.assertNotIn(
            "grant a role",
            foundry_unreadable_action,
        )
        self.assertIn(
            "without a confirmed denial",
            foundry_unreadable_action,
        )
        foundry_tenant_action = by_id[
            "foundry-destination-tenant"
        ]["recommendation"]
        self.assertIn(
            "destination tenant",
            foundry_tenant_action,
        )
        self.assertNotIn(
            "approved read/query access",
            foundry_tenant_action,
        )
        self.assertIn(
            "Do not change logging, grant a role, or create a new route",
            foundry_tenant_action,
        )
        generic_401_action = by_id[
            "route-generic-401"
        ]["recommendation"]
        generic_401_result = by_id[
            "route-generic-401"
        ]["guidance"]["concrete_result"]
        self.assertIn(
            "generic 401 is not evidence",
            generic_401_action,
        )
        self.assertIn(
            "without an exact tenant-mismatch code",
            generic_401_result,
        )
        denied_action = by_id[
            "route-denied-403"
        ]["guidance"]["customer_short_action"]
        self.assertIn("workspace logs", denied_action)
        self.assertIn(
            "Microsoft.OperationalInsights/workspaces/query/read",
            denied_action,
        )
        tenant_403_action = by_id[
            "route-tenant-403"
        ]["guidance"]["customer_short_action"]
        self.assertIn(
            "destination tenant",
            tenant_403_action,
        )
        self.assertNotIn(
            "Do not use this for tenant mismatch",
            tenant_403_action,
        )
        self.assertEqual(
            "Log table not queried",
            by_id["non-apim-timestamp"]["guidance"][
                "customer_status_label"
            ],
        )
        self.assertNotIn(
            "APIM",
            by_id["non-apim-timestamp"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "APIM",
            by_id["non-apim-timestamp"]["recommendation"],
        )
        self.assertIn(
            "Azure AI Services account",
            by_id["non-apim-timestamp"]["recommendation"],
        )
        self.assertIn(
            "AIxSec operator run a fresh APIM route check",
            by_id["apim-table"]["recommendation"],
        )
        self.assertIn(
            "no table selection or logging change is indicated",
            by_id["apim-table"]["recommendation"],
        )
        self.assertIn(
            "resource-specific",
            by_id["apim-fresh-table"]["recommendation"],
        )
        self.assertIn(
            "ApiManagementGatewayLogs",
            by_id["apim-fresh-table"]["recommendation"],
        )
        self.assertIn(
            "do not configure both table modes",
            by_id["apim-fresh-table"]["recommendation"],
        )
        self.assertIn(
            "do not ask the customer to choose a table",
            by_id["apim-unmapped-table"]["recommendation"],
        )
        self.assertIn(
            "not evidence that logging is missing",
            by_id["apim-unmapped-table"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "grant a role",
            by_id["apim-unmapped-table"]["recommendation"],
        )
        apim_legacy_result = by_id[
            "apim-legacy-match"
        ]["guidance"]["concrete_result"]
        self.assertIn("During the last 14 days", apim_legacy_result)
        self.assertIn(
            "ApiManagementGatewayLogs",
            apim_legacy_result,
        )
        self.assertNotIn(
            "AmlOnlineEndpoint",
            apim_legacy_result,
        )
        self.assertNotIn(
            "AzureActivity",
            apim_legacy_result,
        )
        apim_compact = by_id[
            "apim-legacy-match"
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "source activity was observed during the last 14 days",
            apim_compact,
        )
        self.assertNotIn(
            "ApiManagementGateway",
            apim_compact,
        )
        self.assertNotIn(
            "2026-12-18T02:18:32Z",
            apim_compact,
        )
        self.assertIn(
            "Human Owner",
            by_id["human-rbac"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "PIM directly",
            by_id["human-rbac"]["recommendation"],
        )
        human_result = by_id[
            "human-rbac"
        ]["guidance"]["concrete_result"]
        self.assertIn(
            "no end date was reported",
            human_result,
        )
        self.assertNotIn(
            "NO_END_REPORTED",
            human_result,
        )
        self.assertNotIn(
            "observed end none",
            human_result,
        )
        self.assertIn(
            "22222222-2222-2222-2222-222222222222",
            by_id["workload-rbac"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "do not interrupt",
            by_id["workload-rbac"]["recommendation"],
        )
        self.assertIn(
            "zero IP firewall rules",
            by_id["search-network"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "test every authorized Search client",
            by_id["search-network"]["recommendation"],
        )
        self.assertIn(
            "approved baseline",
            by_id["policy"]["recommendation"],
        )
        self.assertIn(
            "does not block creation",
            by_id["policy-audit"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "unresolved",
            by_id["policy-audit"]["guidance"][
                "concrete_result"
            ].lower(),
        )
        self.assertIn(
            "optional control",
            by_id["policy-optional"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "Restore",
            by_id["policy-optional"]["recommendation"],
        )
        self.assertIn(
            "No effective restrictive Deny",
            by_id["policy-no-deny"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "unresolved",
            by_id["policy-no-deny"]["guidance"][
                "concrete_result"
            ].lower(),
        )
        self.assertIn(
            "could not be established",
            by_id["policy-incomplete"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "complete the unresolved policy-assignment evidence",
            by_id["policy-incomplete"][
                "recommendation"
            ].lower(),
        )
        self.assertIn(
            "Audit policy is assigned with DoNotEnforce",
            by_id["policy-not-enforced"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Enabling enforcement alone leaves Audit non-blocking",
            by_id["policy-not-enforced"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "conditions or parameters do not restrict",
            by_id["policy-no-restriction"]["guidance"][
                "customer_missing_summary"
            ],
        )
        optional_incomplete = by_id[
            "policy-optional-incomplete"
        ]["guidance"]
        self.assertIn(
            "No matching optional policy assignment was found",
            optional_incomplete["customer_missing_summary"],
        )
        self.assertIn(
            "Current compliance could not be checked",
            optional_incomplete["customer_missing_summary"],
        )
        self.assertNotIn(
            "assignment, definition, exemption",
            optional_incomplete["customer_short_action"],
        )
        targeted_incomplete = by_id[
            "policy-targeted-incomplete"
        ]["guidance"]
        self.assertIn(
            "A targeted Deny is configured",
            targeted_incomplete["customer_missing_summary"],
        )
        self.assertIn(
            "Repeat only the scoped Policy States query",
            targeted_incomplete["customer_short_action"],
        )
        self.assertIn(
            "model-a",
            by_id["model"]["recommendation"],
        )
        self.assertIn(
            "forecast notification",
            by_id["cost"]["recommendation"],
        )
        self.assertIn(
            "Keep local authentication disabled",
            by_id["keyless"]["recommendation"],
        )
        self.assertIn(
            "do not rotate/remove",
            by_id["key-access"]["recommendation"],
        )
        self.assertIn(
            "If not, narrow only the confirmed unnecessary permission",
            by_id["key-access"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "No incident",
            by_id["manual"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "Do not retry registration",
            by_id["mfa"]["recommendation"],
        )
        self.assertIn(
            "valid registration response says Privileged User Two is not registered",
            by_id["mfa-not-registered"]["recommendation"],
        )
        self.assertIn(
            "Do not treat this as missing scanner access",
            by_id["mfa-not-registered"]["recommendation"],
        )
        self.assertIn(
            "there are no unresolved policy matches to review",
            by_id["mfa-no-unresolved"]["recommendation"],
        )
        self.assertNotIn(
            "Review the 0 unresolved",
            by_id["mfa-no-unresolved"]["recommendation"],
        )
        self.assertIn(
            "Service principal 66666666-6666-6666-6666-666666666666",
            by_id["data-plane-principal"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "Service principal (managed identity) Managed Identity Seven",
            by_id["data-plane-saved-join"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "Managed Identity Seven",
            by_id["data-plane-saved-join"][
                "recommendation"
            ],
        )
        self.assertEqual(
            "Managed Identity Seven",
            by_id["data-plane-saved-join"]["guidance"][
                "customer_subject_label"
            ],
        )
        self.assertIn(
            "Full data actions remain in Details",
            by_id["data-plane-saved-join"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Managed Identity Seven",
            by_id["data-plane-saved-join"]["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "no deployed model",
            by_id["model-incomplete"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            (
                "exact subscription budget inventory evidence was not "
                "retained"
            ),
            by_id["cost-incomplete"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "create",
            by_id["cost-incomplete"][
                "recommendation"
            ].lower(),
        )
        self.assertNotIn(
            "Anomaly",
            by_id["cost-incomplete"]["guidance"][
                "inspect_destination"
            ],
        )
        self.assertIn(
            "No key-permission change is needed",
            by_id["key-access-clean"]["recommendation"],
        )
        self.assertNotIn(
            "Restore",
            by_id["key-access-clean"]["recommendation"],
        )
        self.assertIn(
            "Confirm whether project tracing is required",
            by_id["trace-incomplete"]["recommendation"],
        )
        self.assertIn(
            "complete readable connection inventory",
            by_id["trace-incomplete"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "Keep the current project configuration unchanged",
            by_id["trace-connection-partial"][
                "recommendation"
            ],
        )
        self.assertNotIn(
            "add one direct",
            by_id["trace-connection-partial"][
                "recommendation"
            ].lower(),
        )
        self.assertEqual(
            "CONFIGURED",
            by_id["coverage-complete"]["guidance"][
                "customer_action_band"
            ],
        )
        self.assertIn(
            "Scan coverage is complete",
            by_id["coverage-complete"]["guidance"][
                "concrete_result"
            ],
        )
        self.assertEqual(
            "COVERAGE_SUMMARY",
            by_id["coverage"]["guidance"][
                "customer_action_band"
            ],
        )
        self.assertIn(
            "another missing control",
            by_id["coverage"]["guidance"][
                "customer_status_reason"
            ],
        )
        self.assertIn(
            "the 3 linked coverage record(s)",
            by_id["coverage"]["recommendation"],
        )
        self.assertNotIn(
            "three underlying",
            by_id["coverage"]["recommendation"],
        )
        self.assertEqual(
            "VERIFY_DECIDE",
            by_id["correlation"]["guidance"][
                "customer_action_band"
            ],
        )
        self.assertEqual(
            "Risky users: access denied",
            by_id["risk-access"]["guidance"][
                "customer_status_label"
            ],
        )
        self.assertIn(
            "denied (HTTP 403)",
            by_id["risk-access"]["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertEqual(
            "Activity Log export enabled · tenant check blocked",
            by_id["activity-destination"]["guidance"][
                "customer_status_label"
            ],
        )
        self.assertEqual(
            "Log table not queried",
            by_id["apim-table"]["guidance"][
                "customer_status_label"
            ],
        )

    def test_saved_payload_is_enriched_for_customer_actions(
        self,
    ) -> None:
        payload = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        for finding in payload["findings"]:
            finding["guidance"].pop(
                "customer_action_band",
                None,
            )
            finding["guidance"].pop(
                "customer_action_family",
                None,
            )
        saved_no_link = {
            "finding_id": "saved-foundry-no-link",
            "control": "Foundry application observability",
            "title": "Saved Foundry project observability",
            "status": "REVIEW",
            "severity": "MEDIUM",
            "scope": "/subscriptions/example/projects/project",
            "recommendation": "Connect the project.",
            "guidance": {
                "concrete_result": "Project observability at None.",
                "first_action": "Connect the project.",
                "next_steps": ["Connect the project."],
                "closure_evidence": "Connected.",
            },
            "evidence": [
                {
                    "kind": "OBSERVED",
                    "summary": "Saved evidence.",
                    "source": "Saved report",
                    "collected_at": "2026-12-18T00:00:00Z",
                    "data": {
                        "direct_project_connections": [],
                        "selected_link_in_scope": False,
                        "workspace_id": None,
                        "aggregate_query_state": (
                            "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
                        ),
                        "project_trace_use_proven": False,
                    },
                }
            ],
        }
        payload["findings"].append(saved_no_link)
        original = copy.deepcopy(payload)

        html = render_html(payload)

        self.assertIn("What to do next", html)
        self.assertEqual(original, payload)
        match = re.search(
            (
                r'<script id="report-data" '
                r'type="application/json">(.*?)</script>'
            ),
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        embedded = json.loads(match.group(1))
        self.assertTrue(
            all(
                finding["guidance"].get(
                    "customer_action_band"
                )
                for finding in embedded["findings"]
            )
        )
        embedded_saved = next(
            finding
            for finding in embedded["findings"]
            if finding["finding_id"]
            == "saved-foundry-no-link"
        )
        self.assertIn(
            "complete readable connection inventory",
            embedded_saved["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "None",
            embedded_saved["guidance"]["concrete_result"],
        )
        self.assertNotEqual(
            "Connect the project.",
            embedded_saved["recommendation"],
        )
        self.assertTrue(
            all(
                finding["guidance"].get(
                    "customer_action_family"
                )
                for finding in embedded["findings"]
            )
        )

    def test_scope_subscription_attribution_is_exact_and_component_aware(
        self,
    ) -> None:
        first = "11111111-1111-1111-1111-111111111111"
        second = "22222222-2222-2222-2222-222222222222"
        subscriptions = {
            first: {
                "displayName": "First",
                "displayLabel": f"First ({first})",
            },
            second: {
                "displayName": "Second",
                "displayLabel": f"Second ({second})",
            },
        }
        graph_principal = _with_scope_subscription(
            {
                "component": "Graph Privileged Sign-ins",
                "scope": first,
            },
            subscriptions,
        )
        self.assertEqual([], graph_principal["subscription_ids"])
        self.assertEqual(
            "Tenant or shared scope",
            graph_principal["subscription_label"],
        )

        inventory_batch = _with_scope_subscription(
            {
                "component": "Resource Inventory",
                "scope": f"{second.upper()},{first}",
            },
            subscriptions,
        )
        self.assertEqual(
            [first, second],
            inventory_batch["subscription_ids"],
        )
        self.assertIsNone(inventory_batch["subscription_id"])
        self.assertEqual(
            "2 subscriptions",
            inventory_batch["subscription_label"],
        )

        exact_arm = _with_scope_subscription(
            {
                "component": "RBAC Assignments",
                "scope": (
                    f"/subscriptions/{first.upper()}/"
                    "resourceGroups/rg"
                ),
            },
            subscriptions,
        )
        self.assertEqual(first, exact_arm["subscription_id"])

        external = _with_scope_subscription(
            {
                "component": "Linked Subscription Visibility",
                "scope": "33333333-3333-3333-3333-333333333333",
            },
            subscriptions,
        )
        self.assertEqual([], external["subscription_ids"])
        self.assertEqual(
            "Outside assessed subscription scope",
            external["subscription_label"],
        )
        # A differently cased ID still finds its one subscription and keeps its own casing; two candidates find neither.
        lettered = "abcdef12-3456-4789-8abc-def012345678"
        named = {"displayName": "Lettered", "displayLabel": f"Lettered ({lettered})"}
        cased = _with_subscription({"subscription_id": lettered.upper()}, {lettered: named})
        self.assertEqual(("Lettered", lettered.upper()), (cased["subscription_name"], cased["subscription_id"]))
        ambiguous = _with_subscription(
            {"subscription_id": lettered.title()},
            {lettered: named, lettered.upper(): subscriptions[second]},
        )
        self.assertEqual((None, lettered.title()), (ambiguous["subscription_name"], ambiguous["subscription_label"]))

    def test_external_visibility_gap_exports_exact_route_without_expanding_scope(self):
        snapshot = load_fixture(FIXTURE)
        route = next(r for r in snapshot["sentinel"]["routes"] if r["external_destination"])
        destination = route["workspace_id"].split("/resourceGroups/")[0]
        source = route["source_id"]
        snapshot["coverage_gaps"] = [
            dict(snapshot["coverage_gaps"][0], component=component, scope=scope, error_code=code,
                 http_status=status, reason="The monitoring workspace is in a different tenant.")
            for component, scope, code, status in [
                ("Linked Subscription Visibility", destination, "InvalidAuthenticationTokenTenant", 401),
                ("Cross-subscription Log Analytics Route", source, "LINKED_DESTINATION_NOT_INCLUDED", None),
            ]
        ]
        with tempfile.TemporaryDirectory() as temp:
            paths = write_bundle(evaluate_snapshot(snapshot), Path(temp), create_zip=False)
            payload = json.loads(paths["json"].read_text(encoding="utf-8"))
            with paths["coverage_csv"].open(encoding="utf-8-sig") as file:
                rows = list(csv.DictReader(file))
        self.assertEqual(sum(int(r["coverage_gap_count"]) for r in rows), 2)
        external, = [r for r in rows if r["external_subscription_scopes"]]
        self.assertEqual(json.loads(external["external_subscription_scopes"]), [destination])
        self.assertFalse(external["subscription_id"])
        self.assertNotIn(destination.split("/")[-1], {r["subscription_id"] for r in rows})
        findings = {f["finding_id"]: f for f in payload["findings"]}
        linked = json.loads(external["linked_finding_ids"])
        self.assertCountEqual([findings[k]["control"] for k in linked], ["Security logging", "Sentinel ingestion"])
        self.assertTrue(all(findings[k]["scope"] == source for k in linked))
        self.assertTrue(all(g["linked_finding_ids"] == linked for g in payload["coverage_gaps"]))
        self.assertEqual(payload["operator_access"]["missing_permission_count"], 0)
        tenant, = [item for item in payload["operator_access"]["items"] if item["kind"] == "TENANT"]
        self.assertEqual([c["scope"] for c in tenant["consequences"]], [source])
        self.assertNotIn("Cross-subscription Log Analytics Route", [item["component"] for item in payload["operator_access"]["items"]])
        self.assertEqual(next(findings[k]["status"] for k in linked if findings[k]["control"] == "Sentinel ingestion"), "UNKNOWN")

    def test_defender_assessments_link_only_same_target_failures_and_do_not_create_direct_findings(self):
        snapshot = load_fixture(FIXTURE)
        assessment = next(a for rows in snapshot["defender"]["assessments"].values() for a in rows)
        resource = assessment["properties"]["resourceDetails"]["id"]
        assessment["properties"]["resourceDetails"]["id"] = resource.upper()
        payload = evaluate_snapshot(snapshot).to_dict()
        findings = {f["finding_id"]: f for f in payload["findings"]}
        rollup = next(f for k, f in findings.items() if k.startswith("defender-ai-unhealthy-"))
        target, = rollup["guidance"]["customer_assessment_targets"]
        self.assertEqual(target["resource_id"], resource)
        related = [findings[k] for k in rollup["related_finding_ids"]]
        self.assertCountEqual([f["control"] for f in related],
                              ["Security logging", "AI network exposure", "Correlated AI risk"])
        for item in related:
            self.assertEqual(item["resource_id"], resource)
            self.assertIn(rollup["finding_id"], item["related_finding_ids"])
        inventory = next(item for item in payload["inventory"] if item["id"] == resource)
        self.assertNotIn(rollup["finding_id"], inventory["related_finding_ids"])
        data = rollup["evidence"][0]["data"]
        data.pop("assessment_resource_ids")
        data["assessment_ids"] = [resource + "/providers/Microsoft.Security/assessments/legacy"]
        enrich_customer_action_payload(payload)
        self.assertEqual(rollup["guidance"]["customer_assessment_targets"], [target])
        data["assessment_ids"] = [resource + "-other/providers/Microsoft.Security/assessments/legacy"]
        enrich_customer_action_payload(payload)
        self.assertEqual(rollup["related_finding_ids"], [])

    def test_summary_counts_distinct_subscription_ids(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot = copy.deepcopy(snapshot)
        duplicate = copy.deepcopy(snapshot["subscriptions"][0])
        duplicate["subscriptionId"] = duplicate["subscriptionId"].upper()
        duplicate["displayName"] = "Duplicate spelling"
        snapshot["subscriptions"].append(duplicate)
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(2, payload["summary"]["subscription_count"])

    def test_renderer_has_one_lazy_implementation_per_view(self) -> None:
        application = (ROOT / "aixsec" / "reporting" / "app.js").read_text(
            encoding="utf-8"
        )
        for function_name in (
            "renderFindings",
            "renderMonitoring",
            "renderAccess",
            "renderBudgets",
            "renderInventory",
            "renderReview",
        ):
            self.assertEqual(
                1,
                application.count(f"function {function_name}("),
                function_name,
            )
        self.assertIn(
            "function budgetNotificationLabel",
            application,
        )
        self.assertIn(
            "function roleDefinitionSegment",
            application,
        )
        self.assertIn(
            "function anomalyRuleStatusLabel",
            application,
        )
        self.assertIn(
            "function anomalyRecipientLabel",
            application,
        )
        self.assertNotIn(
            (
                'data.latest_event_timestamp || '
                '"not observed"'
            ),
            application,
        )
        self.assertIn(
            "table-level event ${data.shared_table_latest_event_timestamp}",
            application,
        )
        self.assertIn(
            (
                "source/category query intentionally not run "
                "for the retained table-plan limit"
            ),
            application,
        )
        self.assertIn(
            "function relatedFindingsForFinding",
            application,
        )
        self.assertIn(
            "function openExactFindingSet",
            application,
        )
        self.assertNotIn(
            "finding.scope === item.scope",
            application,
        )
        exact_set_start = application.index(
            "function openExactFindingSet"
        )
        exact_set_end = application.index(
            "function openRelatedFindings",
            exact_set_start,
        )
        exact_set_source = application[
            exact_set_start:exact_set_end
        ]
        self.assertIn(
            "findingFilterSnapshot",
            exact_set_source,
        )
        self.assertLess(
            exact_set_source.index(
                "resetFindingFilterState();"
            ),
            exact_set_source.index(
                "state.relatedIds = new Set(ids);"
            ),
        )
        self.assertIn(
            (
                "openExactFindingSet(\n"
                "      relatedFindingsForFinding(item)"
            ),
            application,
        )
        self.assertIn(
            (
                "openExactFindingSet(\n"
                "      directResourceFindings(item)"
            ),
            application,
        )
        self.assertIn(
            "const effectiveStatus =",
            application,
        )
        self.assertIn(
            "customerFindingSeverity(item)",
            application,
        )
        self.assertIn(
            'itemKind === "budget-coverage"',
            application,
        )
        self.assertIn(
            "item.presentation_destination",
            application,
        )
        self.assertIn(
            "Historical raw scan statuses",
            application,
        )
        self.assertIn(
            "customerFindingStatus(finding)",
            application,
        )
        self.assertIn(
            "assignment.active_assignment_observed ===",
            application,
        )
        self.assertIn(
            "eligible direct subscription User/Group candidate(s)",
            application,
        )
        self.assertIn(
            "inherited-only context record(s)",
            application,
        )
        self.assertNotIn(
            ".endsWith(roleId)",
            application,
        )
        self.assertNotIn(
            "<dt>Actual threshold</dt>",
            application,
        )
        self.assertNotIn("subscriptions[0]", application)
        self.assertIn("const distinctSubscriptions", application)
        self.assertIn("aggregate query not run", application)
        self.assertIn("routeOutcome.display_label", application)
        self.assertIn("route table not queried", application)
        self.assertIn("route rows unavailable", application)
        self.assertIn("Rule inventory:", application)
        self.assertIn("Retained rule count:", application)
        self.assertIn("Enabled state:", application)
        self.assertIn("Not reported", application)
        self.assertNotIn(
            "successful query · no exact source/category row",
            application,
        )
        self.assertIn('"Azure Activity Log"', application)
        self.assertIn('"Identity logging"', application)
        self.assertIn('"Foundry application observability"', application)
        self.assertIn("Destination evidence:", application)
        self.assertIn("Aggregate query:", application)
        self.assertIn("AppGenAIContent metadata:", application)
        self.assertIn("Required / advertised", application)
        self.assertIn("Confirmed missing", application)
        self.assertIn("Unresolved / not advertised", application)
        self.assertIn(
            "account connection configuration only",
            application,
        )
        self.assertIn('id="blocked-origin"', application)
        self.assertIn("Scanner coverage gap", application)
        self.assertIn("Historical Activity Log", application)
        self.assertIn("Historical sign-in", application)
        self.assertIn("guidanceHtml", application)
        self.assertIn(
            "function completeItemGuidance",
            application,
        )
        self.assertIn(
            "Historical scan result:",
            application,
        )
        self.assertIn(
            "customer_missing_summary:",
            application,
        )
        self.assertIn(
            "customer_short_action:",
            application,
        )
        self.assertIn(
            "affected_subject:",
            application,
        )
        self.assertIn(
            "decision.missingSummary",
            application,
        )
        self.assertIn(
            "<strong>Next:</strong>",
            application,
        )
        self.assertNotIn(
            "function guidanceSentences",
            application,
        )
        self.assertNotIn(
            "presentedFirstAction",
            application,
        )
        self.assertNotIn(
            ".match(/[^.!?]+[.!?]?/g)",
            application,
        )
        self.assertIn("technicalDetailsHtml", application)
        self.assertIn("Show populated technical fields", application)
        self.assertIn("standard checklist", application)
        self.assertIn("What does the policy do?", application)
        self.assertIn("Broad deny configured", application)
        self.assertIn("Only non-blocking controls found", application)
        self.assertIn("Policy evidence incomplete", application)
        self.assertIn("Deny and Modify overlap", application)
        self.assertNotIn("Deny outcome unresolved", application)
        for state in (
            "CONFIGURED_UNIVERSAL_DENY",
            "CONFIGURED_TARGETED_DENY",
            "CONFIGURED_DENY",
            "CONFIGURED_DENY_ALL_MODELS",
            "CONFIGURED_RESTRICTIVE_DENY",
            "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY",
            "CONFIGURED_TARGETED_OR_CONDITIONAL",
            "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE",
            "DENY_AND_MODIFY_CONFIGURED",
            "DENY_EFFECT_WITH_NO_RESTRICTION",
            "NON_BLOCKING_CONTROL_ONLY",
            "CONFIGURED_NON_BLOCKING",
            "CONFIGURED_NOT_ENFORCED",
            "NO_DENY_EVIDENCE",
            "NO_RESTRICTIVE_DENY_EVIDENCE",
            "NO_EVIDENCE_OPTIONAL_CONTROL",
            "UNKNOWN_PARTIAL_EVIDENCE",
            "UNKNOWN_EFFECT_OVERRIDE",
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
            "SUPPORTING_EVIDENCE",
        ):
            self.assertIn(state, application)
        self.assertIn("data-overview-target", application)
        self.assertIn("Overview drill-down:", application)
        self.assertIn('"Historical denial"', application)
        self.assertIn('"recorded activity"', application)
        self.assertIn('"Scanner read denial"', application)
        self.assertIn('"missing visibility"', application)
        self.assertIn("formatUtcTimestamp", application)
        timestamp_body = application.split(
            "const formatUtcTimestamp",
            1,
        )[1].split("const subscriptionFromResourceId", 1)[0]
        self.assertIn('return "Time unavailable"', timestamp_body)
        prepare_print_body = application.split(
            "function preparePrint()",
            1,
        )[1].split("function cleanupPrint()", 1)[0]
        self.assertIn(
            "formatUtcTimestamp(\n      report.metadata.generated_at,",
            prepare_print_body,
        )
        self.assertIn("countedLabel", application)
        self.assertIn("function customerActionPlanHtml", application)
        self.assertIn("function customerActionClusters", application)
        self.assertIn("data-customer-findings", application)
        self.assertIn("Confirmed gaps by work area", application)
        self.assertIn("decision.limit", application)
        self.assertIn("JSON.stringify(decision.steps)", application)
        self.assertNotIn(
            "customerActionFamilyByControl",
            application,
        )
        overview_body = application.split(
            "function renderOverview()",
            1,
        )[1].split("function filteredFindings", 1)[0]
        for marker in (
            'class="overview-context-bar"',
            'class="overview-section status-briefing"',
            'class="finding-distribution"',
            'class="distribution-legend"',
            'class="brief-facts"',
            'class="overview-section resource-summary"',
            'class="overview-section privilege-section"',
            'class="overview-section coverage-section"',
        ):
            self.assertIn(marker, overview_body)
        self.assertIn(
            "${customerActionPlanHtml()}",
            overview_body,
        )
        self.assertNotIn(
            'class="overview-section priority-briefing"',
            overview_body,
        )
        self.assertNotIn('class="metrics"', overview_body)
        self.assertNotIn('class="panel', overview_body)
        self.assertNotIn("warning restricted", overview_body)
        self.assertNotIn("decision-workspace", overview_body)
        self.assertIn("This is not a score", overview_body)
        self.assertIn(
            "Verify or decide</strong> items need owner evidence",
            overview_body,
        )
        self.assertIn('data-overview-target="findings-all"', overview_body)
        self.assertLess(
            overview_body.index("customerActionPlanHtml()"),
            overview_body.index("status-briefing"),
        )
        self.assertIn("Monitoring & detections", application)
        self.assertIn("Detection decisions and retained activity", application)
        self.assertIn("Analytics rule inventory", application)
        self.assertIn("Missing values are unknown, not zero failures", application)
        self.assertIn("function openOverviewTarget", application)
        self.assertIn("function resetFindingFilterState", application)
        self.assertIn('target === "findings-all"', application)
        self.assertIn('target === "coverage-gaps"', application)
        self.assertIn('target === "blocked-explicit"', application)
        self.assertIn('target === "inventory-resource-groups"', application)
        self.assertIn('state.inventoryGroupBy = "resource-group"', application)
        self.assertIn("function openPriorityAssets", application)
        self.assertIn("drawerBody.scrollTop = 0;", application)
        self.assertIn("data-priority-assets-index", application)
        self.assertIn(
            "This is the exact asset/scope breakdown used by the Overview count.",
            application,
        )
        self.assertIn("data-overview-label", application)
        self.assertIn("const principalLabel =", application)
        self.assertIn("const principalTypeLabel =", application)
        self.assertIn("accessIdentityFilter", application)
        self.assertIn("Full object ID shown; display name unavailable", application)
        self.assertNotIn("Name unavailable", application)
        self.assertNotIn("unknown-or-unreadable", application)
        self.assertIn("What was checked", application)
        self.assertIn("Full retained result", application)
        self.assertIn("Evidence limit", application)
        self.assertIn("Do this next", application)
        self.assertIn("Verify success", application)
        self.assertIn(
            'class="customer-guidance-result"',
            application,
        )
        self.assertIn("const presentedSteps = [];", application)
        self.assertIn(
            "distinctGuidanceText(",
            application,
        )
        self.assertIn("<h4>Supporting steps</h4>", application)
        self.assertIn("guidanceContextHtml", application)
        self.assertIn(
            "report.metadata.presentation_refresh_note",
            application,
        )
        self.assertIn(
            "report.metadata.presentation_refresh",
            application,
        )
        self.assertIn(
            "guidance.customer_status_reason",
            application,
        )
        self.assertIn(
            'kind === "finding"\n          ? findingBadge(item)',
            application,
        )
        self.assertIn(
            "state.relatedIds = new Set(bandIds);",
            application,
        )
        self.assertNotIn(
            "new Set([definition.status])",
            application,
        )
        self.assertIn(
            "principalIds.has(match.toLowerCase())",
            application,
        )
        self.assertIn(
            "function findingImpactModel(findings)",
            application,
        )
        self.assertIn(
            "<th>Subject and check</th><th>Existing</th><th>Missing</th><th>Next action</th>",
            application,
        )
        self.assertIn(
            'class="impact-resource-index"',
            application,
        )
        self.assertIn(
            "restoreFindingFilterSnapshot(snapshot)",
            application,
        )
        result_body = application.split(
            "function renderFindingResults()",
            1,
        )[1].split(
            "function resetFindingFilters()",
            1,
        )[0]
        self.assertNotIn(
            "finding.scope",
            result_body,
        )
        self.assertIn(
            'pager("finding"',
            result_body,
        )
        self.assertIn(
            'bindPager(root, "finding", renderFindingResults)',
            result_body,
        )
        self.assertIn(
            'if (state.sort !== "priority")',
            result_body,
        )
        self.assertIn(
            "tableRows = page.rows",
            result_body,
        )
        confirmed_body = application.split(
            "function customerConfirmedWorkHtml()",
            1,
        )[1].split(
            "function customerActionPlanHtml",
            1,
        )[0]
        self.assertLess(
            confirmed_body.index('"Logging and telemetry"'),
            confirmed_body.index('"Identity and access"'),
        )
        self.assertIn("sorted.map(customerScopeLink)", confirmed_body)
        self.assertNotIn(
            "Missing Search diagnostics and out-of-scope Activity Log destinations remain separate decisions.",
            application,
        )
        self.assertIn("aggregate query not run", application)
        self.assertIn(
            "completed exact query · 0 matching log records",
            application,
        )
        self.assertIn(
            "data.external_destination === false",
            application,
        )
        self.assertIn(
            "Number.isInteger(row.EventCount)",
            application,
        )
        self.assertIn("legacyBudgetAssessmentId", application)
        self.assertIn("budget.assessment_id", application)
        self.assertIn("itemIndexes[kind]?.get", application)
        self.assertIn("matchesSearch", application)
        self.assertIn('id="finding-review-count"', application)
        self.assertIn("function updateReviewCounts", application)
        self.assertIn("data-review-count-metric", application)
        self.assertIn("function syncReviewControls", application)
        self.assertIn("function applyReviewControlState", application)
        self.assertIn('class="finding-check-target"', application)
        self.assertIn("bindViewButtons(navigation)", application)
        bind_common_body = application.split(
            "function bindCommon(root)",
            1,
        )[1].split("function flatten", 1)[0]
        self.assertNotIn("reviewItems", bind_common_body)
        self.assertNotIn(
            "syncReviewControls(",
            bind_common_body,
        )
        self.assertIn(
            "applyReviewControlState(",
            bind_common_body,
        )
        open_drawer_body = application.split(
            "function openDrawer",
            1,
        )[1].split("function closeDrawer", 1)[0]
        self.assertNotIn(
            "syncReviewControls(",
            open_drawer_body,
        )
        search_body = application.split(
            "const matchesSearch",
            1,
        )[1].split("const itemIndexes", 1)[0]
        self.assertNotIn("String(query", search_body)
        self.assertNotIn("normalizedQuery =", search_body)
        self.assertIn(
            "JSON.stringify(item).toLowerCase()",
            search_body,
        )
        navigation_body = application.split(
            "function renderNavigation()",
            1,
        )[1].split("function bindViewButtons", 1)[0]
        self.assertNotIn(
            'document.querySelectorAll("[data-view]")',
            navigation_body,
        )
        toggle_body = application.split(
            "function toggleReview",
            1,
        )[1].split("function reviewPayload", 1)[0]
        self.assertIn("updateReviewCounts();", toggle_body)
        self.assertNotIn("renderNavigation();", toggle_body)
        close_body = application.split(
            "function closeDrawer",
            1,
        )[1].split("function bindCommon", 1)[0]
        self.assertIn("drawer.inert = true", close_body)
        self.assertIn("drawerOpener.focus()", close_body)
        self.assertIn("focusViewHeading(state.view)", close_body)
        self.assertIn("panel?.focus({ preventScroll: true })", application)
        self.assertIn("row?.focus({ preventScroll: true })", application)
        self.assertIn('aria-labelledby", "drawer-title"', application)
        self.assertIn('aria-current", "page"', application)
        self.assertIn("focusViewHeading", application)
        self.assertIn("Download requested for", application)
        self.assertIn("showManualCopy", application)
        self.assertIn("copied = document.execCommand", application)
        self.assertIn("function preparePrint", application)
        self.assertIn("This printout includes only the visible view", application)
        self.assertIn('class="status-breakdown"', application)
        self.assertIn("Confirmed logging changes", application)
        self.assertIn("Alert and detection changes", application)
        self.assertIn("Delivery, access and owner checks", application)
        self.assertIn(
            "Configured logging and observed route results",
            application,
        )
        self.assertIn(
            "function routeCheckRecords",
            application,
        )
        self.assertIn(
            "function monitoringDestinationRecords",
            application,
        )
        self.assertIn(
            "Observed destination inventory",
            application,
        )
        self.assertNotIn(
            "Unknown destination",
            application,
        )
        self.assertNotIn(
            "unknownd",
            application.lower(),
        )
        self.assertIn(
            "Open technical monitoring evidence, filters and route tables",
            application,
        )
        self.assertNotIn(
            "Other monitoring findings and evidence gaps",
            application,
        )
        self.assertNotIn(
            "Finding records, not event counts",
            application,
        )
        self.assertIn('return state.scopes.size', application)
        self.assertIn('"All scopes"', application)
        self.assertIn("Select all subscriptions", application)
        self.assertIn("Use all scopes", application)
        self.assertIn("findingFilterTokens", application)
        self.assertIn("updateFindingFilterUi", application)
        self.assertIn("bindScopePickerDismissal", application)
        self.assertIn('event.key !== "Escape"', application)
        self.assertIn("document.querySelector(focusSelector)?.focus()", application)
        self.assertIn(
            "including inherited findings; unlinked findings are excluded",
            application,
        )
        self.assertIn("data-remove-filter", application)
        self.assertIn("Required / advertised", application)
        chip_handler = application.split(
            'root.querySelectorAll("[data-chip-key]")',
            1,
        )[1].split('root.querySelectorAll("[data-export-filtered]")', 1)[0]
        self.assertIn("renderFindingResults();", chip_handler)
        self.assertNotIn("renderFindings();", chip_handler)
        self.assertNotIn(
            'finding.control === "Security logging" && finding.resource_id',
            application,
        )
        findings_body = application.split(
            "function renderFindings()",
            1,
        )[1].split("function updateFindingFilterUi", 1)[0]
        self.assertNotIn(
            'bindCommon(document.getElementById("view-findings"))',
            findings_body,
        )
        self.assertIn(
            '.querySelector(".overview-context")',
            findings_body,
        )
        self.assertIn(
            "`${subscription.displayName} ${subscription.subscriptionId}`",
            application,
        )
        init_body = application.split("function init()", 1)[1]
        self.assertNotIn("renderFindings();", init_body)
        self.assertIn(
            'setView("overview", { focusHeading: false, scroll: false })',
            init_body,
        )
        template = (ROOT / "aixsec" / "reporting" / "template.html").read_text(
            encoding="utf-8"
        )
        responsive_rule = template.split(
            "@media (max-width: 1100px)",
            1,
        )[1].split("@media (max-width: 760px)", 1)[0]
        self.assertIn(
            ".cards,\n  .route-grid { grid-template-columns: minmax(0, 1fr); }",
            responsive_rule,
        )
        self.assertNotIn("@media (max-width: 1200px)", template)
        self.assertNotIn(".priority-row > :nth-child", template)
        self.assertIn(
            ".priority-row > .priority-action,",
            template,
        )
        self.assertIn(
            ".subscription-option.selected code { color: var(--muted); }",
            template,
        )
        self.assertIn("(pointer: coarse)", template)
        self.assertIn("@media (prefers-reduced-motion: reduce)", template)
        self.assertIn(".view.active { display: block !important;", template)
        self.assertIn(".print-context { display: block;", template)
        self.assertEqual(1, template.count("@media print"))
        self.assertNotIn('[aria-selected="true"]', template)
        self.assertIn(".HIGH{color:var(--high)}", template)
        self.assertIn(
            ".subscription-option.selected{background:var(--selection-bg);",
            template,
        )
        self.assertIn(".metric span,", template)
        self.assertIn(".metric.fail strong,", template)
        self.assertIn(".finding-check-target {", template)
        self.assertIn(".subscription-option:hover code,", template)
        self.assertIn("--focus-ring: var(--accent);", template)
        self.assertIn(
            ".metric-link { border: 0; background: transparent;",
            template,
        )
        self.assertIn(".finding-distribution {", template)
        self.assertIn(".brief-facts {", template)
        self.assertIn(".overview-total-link {", template)
        self.assertIn(".overview-fact-main {", template)
        self.assertIn(".priority-row { display: grid;", template)
        self.assertIn(".overview-section {", template)
        self.assertIn(".directional-link:focus-visible,", template)
        self.assertNotIn("gap-inline", template)
        self.assertNotIn(".overview-lead {", template)
        self.assertNotIn(".decision-metrics {", template)
        self.assertNotIn(".overview-scope-summary {", template)
        self.assertNotIn(".priority{grid-template-columns:", template)
        self.assertIn(
            ".priority-more:not([open]) > :not(summary) { display: block !important; }",
            template,
        )
        self.assertIn(
            ".priority-more::details-content { content-visibility: visible !important;",
            template,
        )
        self.assertIn(
            ".distribution-segment { background: #555 !important;",
            template,
        )
        self.assertIn(".status-guidance strong,", template)
        self.assertIn(".impact-table {", template)
        self.assertIn(
            ".impact-finding-row td::before { content: attr(data-label);",
            template,
        )
        self.assertIn(".impact-resource-link {", template)
        self.assertIn(".overview-section .count-link,", template)
        self.assertIn(
            ".resource-summary .count-link,\n  .resource-summary .copy-id { color: #111 !important; }",
            template,
        )

    def test_budget_assessment_ids_are_scoped_and_collision_safe(self) -> None:
        rows = _with_budget_assessment_ids(
            [
                {
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "subscription_id": "sub-a",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "subscription_id": "sub-b",
                    "scope": "/subscriptions/sub-b",
                },
                {
                    "kind": "cost-anomaly",
                    "name": "No anomaly observed",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "kind": "cost-anomaly",
                    "name": "No anomaly observed",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "assessment_id": "provided-stable-id",
                    "kind": "budget",
                    "name": "Named budget",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "assessment_id": (
                        "legacy-budget:budget-coverage:"
                        "/subscriptions/sub-c:no budget observed"
                    ),
                    "assessment_identity_source": (
                        "legacy-scoped-fallback"
                    ),
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "scope": "/subscriptions/sub-c",
                },
            ]
        )
        self.assertNotEqual(rows[0]["assessment_id"], rows[1]["assessment_id"])
        self.assertIn("/subscriptions/sub-a", rows[0]["assessment_id"])
        self.assertIn("/subscriptions/sub-b", rows[1]["assessment_id"])
        self.assertNotEqual(rows[2]["assessment_id"], rows[3]["assessment_id"])
        self.assertTrue(rows[3]["assessment_identity_collision"])
        self.assertEqual("provided-stable-id", rows[4]["assessment_id"])
        self.assertNotIn("assessment_identity_source", rows[4])
        self.assertEqual(
            "legacy-scoped-fallback",
            rows[5]["assessment_identity_source"],
        )

    def test_landing_zone_export_preserves_authoritative_mapping(self) -> None:
        authoritative = {
            "area_id": "governance",
            "included_controls": ["AI policy guardrails"],
            "finding_ids": ["finding-a"],
            "finding_count": 1,
            "status_counts": {
                "PASS": 0,
                "FAIL": 0,
                "REVIEW": 1,
                "UNKNOWN": 0,
                "NOT_APPLICABLE": 0,
            },
        }
        finding = {
            "finding_id": "finding-b",
            "control": "AI policy guardrails",
            "status": "FAIL",
        }
        normalized = _with_landing_zone_findings(
            [authoritative],
            [finding],
        )
        self.assertEqual([authoritative], normalized)

        legacy = _with_landing_zone_findings(
            [
                {
                    "area_id": "governance",
                    "included_controls": [
                        "AI policy guardrails"
                    ],
                }
            ],
            [finding, finding],
        )[0]
        self.assertEqual(["finding-b"], legacy["finding_ids"])
        self.assertEqual(1, legacy["finding_count"])
        self.assertEqual({"FAIL": 1}, legacy["status_counts"])

    def test_bundle_index_is_review_workspace_and_classic_report_is_kept(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = run_fixture_scan(
                FIXTURE,
                Path(temporary),
                create_zip=False,
                progress=ProgressReporter(),
            )
            saved = json.loads(paths["json"].read_text(encoding="utf-8"))
            review = paths["html"].read_text(encoding="utf-8")
            classic = paths["classic_html"].read_text(encoding="utf-8")
            self.assertEqual("index.html", paths["html"].name)
            self.assertEqual("classic.html", paths["classic_html"].name)
            self.assertIn("<title>AIxSec security review</title>", review)
            self.assertIn('href="classic.html"', review)
            self.assertIn("<title>AIxSec Investigation Workspace</title>", classic)
            for html in (review, classic):
                self.assertNotIn("__REPORT_DATA__", html)
                self.assertNotIn("__SOURCE_HASH__", html)
                match = re.search(
                    r'<script id="report-data" type="application/json">(.*?)</script>',
                    html,
                    re.DOTALL,
                )
                self.assertIsNotNone(match)
                self.assertEqual(saved, json.loads(match.group(1)))

    def test_offline_bundle_contains_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = run_fixture_scan(
                FIXTURE,
                Path(temporary),
                create_zip=True,
                progress=ProgressReporter(),
            )
            for path in paths.values():
                self.assertTrue(path.exists(), path)
            with zipfile.ZipFile(paths["zip"]) as archive:
                self.assertEqual(
                    {
                        "index.html",
                        "classic.html",
                        "report.json",
                        "findings.csv",
                        "inventory.csv",
                        "subscriptions.csv",
                        "budgets.csv",
                        "access-reviews.csv",
                        "blocked-access.csv",
                        "policy-decisions.csv",
                        "policy-checks.csv",
                        "coverage.csv",
                        "landing-zone.csv",
                    },
                    set(archive.namelist()),
                )
            html = paths["classic_html"].read_text(encoding="utf-8")
            review = paths["html"].read_text(encoding="utf-8")
            self.assertNotIn("<script src=", review)
            blocked_header = paths["access_events_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn("origin", blocked_header.split(","))
            # Each blocked-access row keeps its recorded scope and adds the typed scope shown beside it.
            with paths["access_events_csv"].open(encoding="utf-8-sig", newline="") as handle:
                blocked_rows = list(csv.DictReader(handle))
            saved_events = json.loads(paths["json"].read_text(encoding="utf-8"))["access_events"]
            self.assertEqual(
                [row["scope"] for row in blocked_rows],
                [str(event.get("scope") or "") for event in saved_events],
            )
            self.assertTrue(blocked_rows)
            self.assertTrue(all(row["scope_type"] for row in blocked_rows if row["scope"]))
            findings_header = paths["findings_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn(
                "guidance_disposition",
                findings_header.lstrip("\ufeff").split(","),
            )
            self.assertIn(
                "guidance_next_steps",
                findings_header.lstrip("\ufeff").split(","),
            )
            self.assertIn(
                "related_finding_ids",
                findings_header.lstrip("\ufeff").split(","),
            )
            access_header = paths["access_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "principal_label",
                "principal_type_label",
                "principal_subtype",
                "identity_source",
                "identity_lookup_state",
                "identity_lookup_note",
            ):
                self.assertIn(column, access_header)
            for column in (
                "guidance_customer_action_band",
                "guidance_customer_action_family",
                "guidance_customer_status_label",
                "guidance_customer_status_reason",
                "guidance_customer_derived_status",
                "guidance_customer_derived_severity",
                "guidance_customer_legacy_interpretation_note",
                "guidance_customer_missing_label",
                "guidance_customer_missing_summary",
                "guidance_customer_short_action",
                "guidance_customer_subject_label",
                "guidance_customer_subject_type",
                "guidance_customer_subject_scope",
                "guidance_customer_subject_role",
                "guidance_what_was_checked",
                "guidance_concrete_result",
                "guidance_what_was_not_checked",
                "guidance_consequence",
                "guidance_first_action",
                "guidance_closure_evidence",
                "guidance_evidence_state",
                "guidance_evidence_context",
            ):
                self.assertIn(
                    column,
                    findings_header.lstrip("\ufeff").split(","),
                )
            payload = json.loads(
                paths["json"].read_text(encoding="utf-8")
            )
            with paths["findings_csv"].open(
                encoding="utf-8-sig",
                newline="",
            ) as findings_file:
                findings_rows = list(
                    csv.DictReader(findings_file)
                )
            foundry_route_json = next(
                item
                for item in payload["findings"]
                if item["control"] == "Sentinel ingestion"
                and item["title"].endswith("foundry-private")
            )
            foundry_route_csv = next(
                item
                for item in findings_rows
                if item["finding_id"]
                == foundry_route_json["finding_id"]
            )
            self.assertEqual(
                foundry_route_json["guidance"][
                    "concrete_result"
                ],
                foundry_route_csv[
                    "guidance_concrete_result"
                ],
            )
            self.assertIn(
                "Matching log records during the last 30 days: Audit: 120;",
                foundry_route_csv[
                    "guidance_concrete_result"
                ],
            )
            for finding in payload["findings"]:
                row = next(
                    item
                    for item in findings_rows
                    if item["finding_id"]
                    == finding["finding_id"]
                )
                self.assertEqual(
                    finding["recommendation"],
                    row["recommendation"],
                )
                self.assertEqual(
                    finding[
                        "related_finding_ids"
                    ],
                    json.loads(
                        row[
                            "related_finding_ids"
                        ]
                    ),
                )
                self.assertEqual(
                    finding["guidance"]["first_action"],
                    row["guidance_first_action"],
                )
                self.assertEqual(
                    finding["recommendation"],
                    row["guidance_first_action"],
                )
                self.assertEqual(
                    finding["guidance"]["next_steps"][0],
                    row["guidance_next_steps"].split(
                        " | ",
                        1,
                    )[0],
                )
                self.assertEqual(
                    finding["guidance"]["closure_evidence"],
                    row["guidance_closure_evidence"],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_action_band"
                    ],
                    row["guidance_customer_action_band"],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_action_family"
                    ],
                    row["guidance_customer_action_family"],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_status_label"
                    ],
                    row["guidance_customer_status_label"],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_status_reason"
                    ],
                    row["guidance_customer_status_reason"],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_missing_summary"
                    ],
                    row[
                        "guidance_customer_missing_summary"
                    ],
                )
                self.assertEqual(
                    finding["guidance"][
                        "customer_short_action"
                    ],
                    row["guidance_customer_short_action"],
                )
            inaccessible_route = next(
                item
                for item in payload["findings"]
                if item["finding_id"]
                == (
                    "sentinel-route-workspace-"
                    "unavailable-a4dcca9a33dd"
                )
            )
            self.assertEqual(
                [
                    "activity-export-"
                    "05d17100b346"
                ],
                inaccessible_route[
                    "related_finding_ids"
                ],
            )
            self.assertFalse(
                any(
                    finding_id.startswith(
                        "policy-"
                    )
                    for finding_id in inaccessible_route[
                        "related_finding_ids"
                    ]
                )
            )
            activity_export = next(
                item
                for item in payload["findings"]
                if item["finding_id"]
                == "activity-export-05d17100b346"
            )
            self.assertEqual(
                [
                    (
                        "sentinel-route-workspace-"
                        "unavailable-a4dcca9a33dd"
                    )
                ],
                activity_export[
                    "related_finding_ids"
                ],
            )
            readable_route = next(
                item
                for item in payload["findings"]
                if item["finding_id"]
                == "sentinel-route-1bf5fb97b87b"
            )
            self.assertEqual(
                [
                    "activity-export-bafde89c041e"
                ],
                readable_route[
                    "related_finding_ids"
                ],
            )
            readable_export = next(
                item
                for item in payload["findings"]
                if item["finding_id"]
                == "activity-export-bafde89c041e"
            )
            self.assertEqual(
                [
                    "sentinel-route-1bf5fb97b87b"
                ],
                readable_export[
                    "related_finding_ids"
                ],
            )
            self.assertTrue(
                all(
                    not item[
                        "related_finding_ids"
                    ]
                    for item in payload[
                        "findings"
                    ]
                    if item["control"]
                    == "Sentinel analytics"
                )
            )
            with paths["budgets_csv"].open(
                encoding="utf-8-sig",
                newline="",
            ) as budget_file:
                budget_rows = list(
                    csv.DictReader(
                        budget_file,
                    )
                )
            self.assertTrue(budget_rows)
            self.assertTrue(
                all(row["assessment_id"] for row in budget_rows)
            )
            for column in (
                "budget_id",
                "action_id",
                "schedule_state",
                "actual_notification_state",
                "forecast_notification_state",
                "presentation_status",
                "presentation_severity",
                "presentation_summary",
                "presentation_destination",
                "legacy_interpretation",
                "anomaly_event_state",
                "anomaly_event_count",
                "matching_alerts",
                "ambiguous_alerts",
            ):
                self.assertIn(column, budget_rows[0])
            self.assertEqual(
                {
                    item["assessment_id"]
                    for item in payload["budget_assessments"]
                },
                {row["assessment_id"] for row in budget_rows},
            )
            budget_rows_by_id = {
                row["assessment_id"]: row
                for row in budget_rows
            }
            for assessment in payload[
                "budget_assessments"
            ]:
                self.assertEqual(
                    str(
                        assessment.get(
                            "presentation_destination"
                        )
                        or ""
                    ),
                    budget_rows_by_id[
                        assessment["assessment_id"]
                    ]["presentation_destination"],
                )
            self.assertNotIn("<script src=", html)
            self.assertIn("Synthetic demonstration", html)
            self.assertIn("SYNTHETIC-AI-Production", html)
            self.assertIn("What to do next", html)
            self.assertIn("Confirmed gaps by work area", html)
            self.assertIn("Do this next", html)
            self.assertNotIn("Priority actions", html)
            self.assertIn("Budgets and anomaly alerts", html)
            self.assertIn("CAF Landing Zone", html)
            self.assertIn('id="reset-filters"', html)
            self.assertIn('class="filter-shell"', html)
            self.assertIn('id="finding-match-summary"', html)
            self.assertIn('id="finding-active-filters"', html)
            self.assertIn("All scopes", html)
            self.assertIn("Select all subscriptions", html)
            self.assertIn(
                "including inherited findings; unlinked findings are excluded",
                html,
            )
            self.assertIn("Select all matches", html)
            self.assertIn("Policies / guardrails", html)
            self.assertIn("Blocked / unreadable", html)
            self.assertIn("Resources in scope", html)
            self.assertIn('id="inventory-family"', html)
            self.assertIn('id="inventory-group-by"', html)
            self.assertIn('data-export-inventory="json"', html)
            self.assertIn("No direct findings — not a pass", html)
            self.assertIn(
                ".map((item) => inventoryResourceGroupKey(item))",
                html,
            )
            self.assertIn("policy-select-all", html)
            self.assertIn("blocked-select-all", html)
            self.assertIn('kind === "policy"', html)
            self.assertIn('kind === "access-event"', html)
            self.assertIn('state.blockedScope === "shared"', html)
            self.assertIn("function pageData", html)
            self.assertIn(
                "function hasDistinctRetainedResult",
                html,
            )
            self.assertIn(
                "function distinctGuidanceText",
                html,
            )
            self.assertNotIn(
                "decision.result !== decision.missingSummary",
                html,
            )
            self.assertIn("@media(max-width:760px)", html)
            self.assertTrue(payload["resource_summary"])
            for item in payload["landing_zone_alignment"]:
                self.assertEqual(
                    item["finding_count"],
                    len(item["finding_ids"]),
                )
                self.assertEqual(
                    len(item["finding_ids"]),
                    len(set(item["finding_ids"])),
                )
                self.assertEqual(
                    item["finding_count"],
                    sum(item["status_counts"].values()),
                )
            governance = next(
                item
                for item in payload["landing_zone_alignment"]
                if item["area_id"] == "governance"
            )
            self.assertGreater(governance["finding_count"], 0)
            self.assertTrue(
                any(
                    item.get("resource_family") == "API Management"
                    for item in payload["inventory"]
                )
            )
            linked_finding_ids = {
                finding_id
                for item in payload["inventory"]
                for finding_id in item.get("related_finding_ids", [])
            }
            app_findings = {f["finding_id"] for f in payload["findings"] if f["control"] == "Hosted AI application"}
            self.assertEqual(3, len(app_findings))
            self.assertTrue(app_findings <= linked_finding_ids)
            self.assertEqual(43, len(linked_finding_ids - app_findings))
            self.assertEqual(
                62,
                len(payload["findings"]) - len(linked_finding_ids),
            )
            gateway_priority = next(
                item
                for item in payload["priorities"]
                if item["control"] == "AI gateway ingress"
            )
            self.assertEqual(1, len(gateway_priority["finding_ids"]))
            serialized = json.dumps(payload)
            self.assertNotIn('"serviceUrl"', serialized)
            self.assertNotIn('"backend-id"', serialized)
            self.assertNotIn("<set-backend-service", serialized)
            self.assertIn(
                "--include-apim-policy-routing",
                serialized,
            )
            # The resource's own Azure-supplied hostname is shown for that resource only,
            # never as APIM route or backend evidence.
            gateway_evidence = json.dumps([
                item for item in payload["findings"]
                if item["control"] in {"AI gateway ingress", "AI gateway relationship"}
            ] + [item.get("ai_gateway_relationship") for item in payload["inventory"]])
            self.assertNotIn("foundry-private.services.ai.azure.com", gateway_evidence)
            host_owners = {
                item["resource_id"].rsplit("/", 1)[-1]
                for item in payload["findings"]
                if "foundry-private.services.ai.azure.com" in json.dumps(item)
            }
            self.assertEqual({"foundry-private"}, host_owners)
            self.assertNotIn("InstrumentationKey", serialized)
            self.assertNotIn("ConnectionString", serialized)
            self.assertNotIn("sensitive.example", serialized)
            inventory_header = paths["inventory_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn("resource_family", inventory_header)
            self.assertIn("related_finding_count", inventory_header)
            landing_header = paths["landing_zone_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "area_id",
                "classification",
                "included_controls",
                "explicitly_excluded_controls",
                "unmapped_automated_controls",
                "finding_ids",
            ):
                self.assertIn(column, landing_header)
            access_header = paths["access_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "active_assignment_count",
                "eligible_assignment_count",
                "active_assignment_observed",
                "pim_eligibility_observed",
                "pim_active_schedule_observed",
                "pim_duration_state",
                "pim_evidence_complete",
                "pim_policy_indicators",
            ):
                self.assertIn(column, access_header)

    def test_saved_payload_bundle_uses_same_enrichment_contract(
        self,
    ) -> None:
        payload = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        payload["findings"][0]["guidance"].pop(
            "customer_action_band",
            None,
        )
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(
                payload,
                Path(temporary),
                create_zip=True,
            )
            saved = json.loads(
                paths["json"].read_text(encoding="utf-8")
            )
            self.assertTrue(
                all(
                    item["guidance"].get(
                        "customer_action_band"
                    )
                    for item in saved["findings"]
                )
            )
            self.assertNotIn(
                "customer_action_band",
                payload["findings"][0]["guidance"],
            )
            with zipfile.ZipFile(paths["zip"]) as archive:
                self.assertEqual(
                    {
                        path.name
                        for key, path in paths.items()
                        if key != "zip"
                    },
                    set(archive.namelist()),
                )

    def test_saved_anomaly_status_is_retained_with_current_derived_gap(
        self,
    ) -> None:
        payload = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name")
            == "No cost anomaly scheduled action observed"
        )
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        assessment["status"] = "REVIEW"
        assessment["severity"] = "MEDIUM"
        assessment["action"] = (
            "Configure a notification if required."
        )
        finding["status"] = "REVIEW"
        finding["severity"] = "MEDIUM"
        finding["recommendation"] = assessment[
            "action"
        ]
        finding["evidence"][0]["data"].update(
            {
                "status": "REVIEW",
                "severity": "MEDIUM",
                "action": assessment["action"],
            }
        )
        payload["metadata"][
            "presentation_refresh"
        ] = {
            "scan_performed": False,
            "source": "saved evidence",
        }
        count_before = len(
            payload["budget_assessments"]
        )
        enrich_customer_action_payload(payload)

        self.assertEqual("REVIEW", assessment["status"])
        self.assertEqual("MEDIUM", assessment["severity"])
        self.assertEqual(
            "FAIL",
            assessment["presentation_status"],
        )
        self.assertEqual(
            "HIGH",
            assessment["presentation_severity"],
        )
        self.assertTrue(
            assessment["legacy_interpretation"]
        )
        self.assertIn(
            "Historic scan status REVIEW/MEDIUM retained",
            assessment["legacy_interpretation_note"],
        )
        self.assertIn(
            "No daily cost-anomaly notification is configured",
            assessment["presentation_summary"],
        )
        self.assertEqual("REVIEW", finding["status"])
        self.assertEqual("MEDIUM", finding["severity"])
        self.assertEqual(
            "FAIL",
            finding["guidance"][
                "customer_derived_status"
            ],
        )
        self.assertEqual(
            "HIGH",
            finding["guidance"][
                "customer_derived_severity"
            ],
        )
        self.assertEqual(
            "FIX_NOW",
            finding["guidance"][
                "customer_action_band"
            ],
        )
        self.assertEqual(
            "Action required",
            finding["guidance"]["disposition"],
        )
        self.assertIn(
            "HIGH is the current presentation priority",
            finding["guidance"]["severity_note"],
        )
        self.assertEqual(
            "Confirmed gap",
            finding["guidance"][
                "customer_status_label"
            ],
        )
        self.assertIn(
            "No daily cost-anomaly notification is configured",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertTrue(
            finding["guidance"][
                "customer_missing_summary"
            ].startswith(
                "No daily cost-anomaly notification is configured"
            )
        )
        self.assertNotIn(
            "Historic scan status",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "Cost Analysis > Smart views > Insights",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Cost Analysis > Smart views > Insights",
            finding["guidance"][
                "what_was_not_checked"
            ],
        )
        self.assertIn(
            "without a new Azure scan",
            finding["guidance"][
                "customer_legacy_interpretation_note"
            ],
        )
        self.assertEqual(
            count_before,
            len(payload["budget_assessments"]),
        )

        uncertain = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        uncertain_assessment = next(
            item
            for item in uncertain[
                "budget_assessments"
            ]
            if item.get("name")
            == "No cost anomaly scheduled action observed"
        )
        uncertain_finding = next(
            item
            for item in uncertain["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == uncertain_assessment["assessment_id"]
        )
        uncertain_assessment.update(
            {
                "status": "REVIEW",
                "severity": "MEDIUM",
                "reasons": [
                    "No configuration details were retained."
                ],
            }
        )
        for key in (
            "scheduled_action_inventory_complete",
            "scheduled_action_inventory_scope",
            "scheduled_action_item_count",
        ):
            uncertain_assessment.pop(
                key,
                None,
            )
        uncertain_finding["status"] = "REVIEW"
        uncertain_finding["severity"] = "MEDIUM"
        uncertain_finding["evidence"][0][
            "data"
        ].update(
            {
                "status": "REVIEW",
                "severity": "MEDIUM",
                "reasons": [
                    "No configuration details were retained."
                ],
            }
        )
        for key in (
            "scheduled_action_inventory_complete",
            "scheduled_action_inventory_scope",
            "scheduled_action_item_count",
        ):
            uncertain_finding["evidence"][0][
                "data"
            ].pop(
                key,
                None,
            )
        uncertain["metadata"][
            "presentation_refresh"
        ] = {
            "scan_performed": False,
            "source": "saved evidence",
        }
        uncertain["sources"] = [
            source
            for source in uncertain.get(
                "sources",
                [],
            )
            if source.get("component")
            != "Cost Anomaly Scheduled Actions"
        ]
        enrich_customer_action_payload(uncertain)
        first_status = uncertain_finding[
            "guidance"
        ]["customer_derived_status"]
        enrich_customer_action_payload(uncertain)
        self.assertEqual("UNKNOWN", first_status)
        self.assertEqual(
            first_status,
            uncertain_finding["guidance"][
                "customer_derived_status"
            ],
        )

        def saved_variant(
            *,
            scope_suffix: str = "",
            add_gap: bool = False,
        ) -> dict:
            current = evaluate_snapshot(
                load_fixture(FIXTURE)
            ).to_dict()
            current_assessment = next(
                item
                for item in current[
                    "budget_assessments"
                ]
                if item.get("name")
                == "No cost anomaly scheduled action observed"
            )
            current_finding = next(
                item
                for item in current["findings"]
                if item["control"] == "Cost Management"
                and item["evidence"][0]["data"].get(
                    "assessment_id"
                )
                == current_assessment["assessment_id"]
            )
            current_assessment["status"] = "REVIEW"
            current_assessment["severity"] = "MEDIUM"
            current_finding["status"] = "REVIEW"
            current_finding["severity"] = "MEDIUM"
            if scope_suffix:
                scope = (
                    current_assessment["scope"]
                    + scope_suffix
                )
                current_assessment["scope"] = scope
                current_finding["scope"] = scope
                current_finding["evidence"][0][
                    "data"
                ]["scope"] = scope
            current["metadata"][
                "presentation_refresh"
            ] = {
                "scan_performed": False,
                "source": "saved evidence",
            }
            if add_gap:
                current["coverage_gaps"].append(
                    {
                        "component": (
                            "Cost Anomaly Scheduled Actions"
                        ),
                        "scope": (
                            f"/subscriptions/"
                            f"{current_assessment['subscription_id']}"
                        ),
                        "reason": "Synthetic later page failed.",
                        "error_code": "PARTIAL_PAGE",
                        "status": "UNKNOWN",
                    }
                )
            enrich_customer_action_payload(current)
            return current_finding

        mismatched = saved_variant(
            scope_suffix="/resourceGroups/rg"
        )
        self.assertEqual(
            "UNKNOWN",
            mismatched["guidance"][
                "customer_derived_status"
            ],
        )
        partial = saved_variant(add_gap=True)
        self.assertEqual(
            "UNKNOWN",
            partial["guidance"][
                "customer_derived_status"
            ],
        )

    def test_guidance_enrichment_is_repeatable_and_bundle_payloads_match(
        self,
    ) -> None:
        payload = evaluate_snapshot(
            load_fixture(FIXTURE)
        ).to_dict()
        enriched_once = copy.deepcopy(payload)
        enrich_customer_action_payload(enriched_once)
        enriched_twice = copy.deepcopy(enriched_once)
        enrich_customer_action_payload(enriched_twice)
        self.assertEqual(enriched_once, enriched_twice)

        legacy = copy.deepcopy(enriched_once)
        defender = next(
            item
            for item in legacy["findings"]
            if item["finding_id"].startswith(
                "defender-unavailable-"
            )
        )
        guidance = defender["guidance"]
        blocker_result = guidance[
            "customer_exact_blocker_result"
        ]
        blocker_action = guidance[
            "customer_exact_blocker_action"
        ]
        for key in (
            "concrete_result",
            "what_was_observed",
        ):
            guidance[key] = (
                f"{guidance[key]} {blocker_result} "
                f"{blocker_result}"
            )
        guidance["first_action"] = (
            f"{guidance['first_action']} {blocker_action} "
            f"{blocker_action}"
        )
        guidance["next_steps"][0] = guidance[
            "first_action"
        ]
        guidance["customer_missing_summary"] = guidance[
            "concrete_result"
        ]
        guidance["customer_short_action"] = guidance[
            "first_action"
        ]
        defender["recommendation"] = guidance[
            "first_action"
        ]
        legacy["priorities"] = [{"stale": True}]

        canonical = copy.deepcopy(legacy)
        enrich_customer_action_payload(canonical)
        defender = next(
            item
            for item in canonical["findings"]
            if item["finding_id"].startswith(
                "defender-unavailable-"
            )
        )
        guidance = defender["guidance"]
        self.assertEqual(
            1,
            guidance["concrete_result"].count(
                guidance["customer_exact_blocker_result"]
            ),
        )
        self.assertEqual(
            guidance["customer_exact_blocker_result"],
            guidance["customer_missing_summary"],
        )
        self.assertEqual(
            guidance["customer_exact_blocker_action"],
            guidance["customer_short_action"],
        )
        self.assertEqual(
            1,
            guidance["first_action"].count(
                guidance["customer_exact_blocker_action"]
            ),
        )
        self.assertIn(
            "Restore the exact Defender assessment read",
            " ".join(guidance["next_steps"]),
        )
        self.assertNotEqual(
            [{"stale": True}],
            canonical["priorities"],
        )

        stale_removed = copy.deepcopy(canonical)
        stale_removed["coverage_gaps"] = [
            gap
            for gap in stale_removed["coverage_gaps"]
            if gap.get("component")
            != "Defender for Cloud Assessments"
        ]
        enrich_customer_action_payload(stale_removed)
        stale_defender = next(
            item
            for item in stale_removed["findings"]
            if item["finding_id"].startswith(
                "defender-unavailable-"
            )
        )
        self.assertNotIn(
            "customer_exact_blocker_result",
            stale_defender["guidance"],
        )
        self.assertNotIn(
            blocker_result,
            stale_defender["guidance"][
                "concrete_result"
            ],
        )

        render_input = copy.deepcopy(legacy)
        standalone_html = render_html(render_input)
        self.assertEqual(legacy, render_input)
        standalone_match = re.search(
            (
                r'<script id="report-data" '
                r'type="application/json">(.*?)</script>'
            ),
            standalone_html,
            re.DOTALL,
        )
        self.assertIsNotNone(standalone_match)
        self.assertEqual(
            canonical,
            json.loads(standalone_match.group(1)),
        )

        with tempfile.TemporaryDirectory() as temporary:
            paths = write_payload_bundle(
                legacy,
                Path(temporary),
                create_zip=True,
            )
            saved = json.loads(
                paths["json"].read_text(encoding="utf-8")
            )
            html = paths["html"].read_text(encoding="utf-8")
            match = re.search(
                (
                    r'<script id="report-data" '
                    r'type="application/json">(.*?)</script>'
                ),
                html,
                re.DOTALL,
            )
            self.assertIsNotNone(match)
            embedded = json.loads(match.group(1))
            self.assertEqual(saved, embedded)
            self.assertEqual(
                saved["priorities"],
                embedded["priorities"],
            )
            saved_defender = next(
                item
                for item in saved["findings"]
                if item["finding_id"].startswith(
                    "defender-unavailable-"
                )
            )
            with paths["findings_csv"].open(
                encoding="utf-8-sig",
                newline="",
            ) as handle:
                csv_row = next(
                    item
                    for item in csv.DictReader(handle)
                    if item["finding_id"]
                    == saved_defender["finding_id"]
                )
            self.assertEqual(
                saved_defender["guidance"][
                    "customer_missing_summary"
                ],
                csv_row[
                    "guidance_customer_missing_summary"
                ],
            )
            self.assertEqual(
                saved_defender["guidance"][
                    "customer_short_action"
                ],
                csv_row["guidance_customer_short_action"],
            )

    def test_saved_anomaly_interpretation_requires_exact_complete_source_evidence(
        self,
    ) -> None:
        subscription_id = (
            "22222222-2222-2222-2222-222222222222"
        )
        scope = f"/subscriptions/{subscription_id}"
        valid_url = (
            "https://management.azure.com"
            f"{scope}/providers/Microsoft.CostManagement/"
            "scheduledActions?api-version=2024-08-01"
        )

        def payload(
            *,
            source_url: str = valid_url,
            item_count: object = 1,
            excluded_count: object = 1,
            unrecognized_count: object = 0,
            retained_item_count: object | None = None,
            page_count: object = 1,
            inventory_complete: object = True,
            include_retained_inventory_fields: bool = True,
            source_subscription_id: str | None = None,
            gap: dict | None = None,
            action_data: dict | None = None,
            refresh_metadata: object | None = None,
        ) -> tuple[dict, dict, dict]:
            assessment = {
                "assessment_id": "legacy-anomaly",
                "kind": "cost-anomaly",
                "subscription_id": subscription_id,
                "scope": scope,
                "name": (
                    "No cost anomaly InsightAlert observed"
                ),
                "status": "REVIEW",
                "severity": "MEDIUM",
                "reasons": [
                    (
                        "The complete scheduled-action collection contained "
                        "no InsightAlert; 1 unrelated scheduled action was "
                        "excluded."
                    )
                ],
                "action": "Legacy optional action.",
                "verify": "Legacy verify.",
                **(action_data or {}),
            }
            if include_retained_inventory_fields:
                assessment.update(
                    {
                        "excluded_non_anomaly_action_count": (
                            excluded_count
                        ),
                        "unrecognized_action_count": (
                            unrecognized_count
                        ),
                        "scheduled_action_inventory_complete": (
                            inventory_complete
                        ),
                        "scheduled_action_inventory_scope": (
                            scope
                        ),
                        "scheduled_action_item_count": (
                            item_count
                            if retained_item_count
                            is None
                            else retained_item_count
                        ),
                    }
                )
            finding = {
                "finding_id": "legacy-anomaly-finding",
                "control": "Cost Management",
                "title": assessment["name"],
                "status": "REVIEW",
                "severity": "MEDIUM",
                "scope": scope,
                "subscription_id": subscription_id,
                "recommendation": assessment[
                    "action"
                ],
                "guidance": {},
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": (
                            "Saved anomaly configuration evidence."
                        ),
                        "source": (
                            "Microsoft.CostManagement/scheduledActions"
                        ),
                        "collected_at": (
                            "2026-12-18T00:00:00Z"
                        ),
                        "data": copy.deepcopy(
                            assessment
                        ),
                    }
                ],
            }
            current = {
                "metadata": {
                    "cloud": "AzureCloud",
                    "presentation_refresh": (
                        refresh_metadata
                        or {
                            "scan_performed": False,
                            "source": "saved evidence",
                        }
                    ),
                },
                "subscriptions": [
                    {
                        "subscriptionId": subscription_id,
                        "displayName": "Research",
                    }
                ],
                "budget_assessments": [
                    assessment
                ],
                "findings": [finding],
                "sources": [
                    {
                        "component": (
                            "Cost Anomaly Scheduled Actions"
                        ),
                        "scope": scope,
                        "method": "GET",
                        "url": source_url,
                        "complete": True,
                        "item_count": item_count,
                        "page_count": page_count,
                        "error": None,
                        **(
                            {
                                "subscription_id": (
                                    source_subscription_id
                                )
                            }
                            if source_subscription_id
                            else {}
                        ),
                    }
                ],
                "coverage_gaps": (
                    [gap]
                    if gap
                    else []
                ),
                "access_reviews": [],
            }
            enrich_customer_action_payload(current)
            return current, assessment, finding

        _, complete, complete_finding = payload()
        self.assertEqual(
            "FAIL",
            complete["presentation_status"],
        )
        self.assertIn(
            "Cost Management > Cost alerts > + Add > Anomaly",
            complete["action"],
        )
        self.assertEqual(
            "FIX_NOW",
            complete_finding["guidance"][
                "customer_action_band"
            ],
        )
        _, historical_marker, historical_finding = (
            payload(
                refresh_metadata={
                    "kind": (
                        "customer-first-offline-presentation"
                    ),
                    "evidence_unchanged": True,
                    "note": (
                        "Presentation-only replay."
                    ),
                }
            )
        )
        self.assertEqual(
            "REVIEW",
            historical_marker["status"],
        )
        self.assertEqual(
            "MEDIUM",
            historical_marker["severity"],
        )
        self.assertEqual(
            "FAIL",
            historical_marker[
                "presentation_status"
            ],
        )
        self.assertEqual(
            "HIGH",
            historical_marker[
                "presentation_severity"
            ],
        )
        self.assertEqual(
            "FIX_NOW",
            historical_finding["guidance"][
                "customer_action_band"
            ],
        )
        self.assertIn(
            "+ Add > Anomaly",
            historical_finding["guidance"][
                "inspect_destination"
            ],
        )
        _, arbitrary_marker, _ = payload(
            refresh_metadata={
                "kind": "unrecognized-refresh-marker",
                "evidence_unchanged": True,
            }
        )
        self.assertEqual(
            "REVIEW",
            arbitrary_marker.get(
                "presentation_status",
                arbitrary_marker["status"],
            ),
        )
        _, contradictory_marker, _ = payload(
            refresh_metadata={
                "kind": (
                    "customer-first-offline-presentation"
                ),
                "evidence_unchanged": True,
                "scan_performed": True,
            }
        )
        self.assertEqual(
            "REVIEW",
            contradictory_marker.get(
                "presentation_status",
                contradictory_marker["status"],
            ),
        )
        _, explicit_null_marker, _ = payload(
            refresh_metadata={
                "kind": (
                    "customer-first-offline-presentation"
                ),
                "evidence_unchanged": True,
                "scan_performed": None,
            }
        )
        self.assertEqual(
            "REVIEW",
            explicit_null_marker.get(
                "presentation_status",
                explicit_null_marker["status"],
            ),
        )
        _, malformed_marker, _ = payload(
            refresh_metadata="not-a-refresh-object"
        )
        self.assertEqual(
            "REVIEW",
            malformed_marker.get(
                "presentation_status",
                malformed_marker["status"],
            ),
        )

        def assert_evidence_blocked(
            assessment: dict,
            expected_reason: str,
        ) -> None:
            self.assertEqual(
                "UNKNOWN",
                assessment["presentation_status"],
            )
            self.assertIn(
                expected_reason,
                assessment["presentation_summary"],
            )
            self.assertNotIn(
                "contained no InsightAlert",
                assessment["presentation_summary"],
            )
            self.assertNotIn(
                "+ Add > Anomaly",
                assessment["action"],
            )

        _, old_zero_source, old_zero_finding = (
            payload(
                item_count=0,
                include_retained_inventory_fields=False,
            )
        )
        self.assertEqual(
            "FAIL",
            old_zero_source["presentation_status"],
        )
        self.assertEqual(
            "HIGH",
            old_zero_source[
                "presentation_severity"
            ],
        )
        self.assertIn(
            "+ Add > Anomaly",
            old_zero_source["action"],
        )
        self.assertEqual(
            "FIX_NOW",
            old_zero_finding["guidance"][
                "customer_action_band"
            ],
        )

        _, contradictory_zero, _ = payload(
            item_count=0,
            excluded_count=1,
            unrecognized_count=0,
        )
        assert_evidence_blocked(
            contradictory_zero,
            "zero-item source contradicted",
        )

        _, explicitly_incomplete, _ = payload(
            item_count=0,
            excluded_count=0,
            unrecognized_count=0,
            inventory_complete=False,
        )
        assert_evidence_blocked(
            explicitly_incomplete,
            "explicitly marked its scheduled-action inventory incomplete",
        )

        _, boolean_item_count, _ = payload(
            item_count=True,
        )
        assert_evidence_blocked(
            boolean_item_count,
            "source item count was missing or invalid",
        )

        _, boolean_page_count, _ = payload(
            page_count=True,
        )
        assert_evidence_blocked(
            boolean_page_count,
            "page count was missing or invalid",
        )

        _, count_only, _ = payload(
            excluded_count=None,
            unrecognized_count=None,
        )
        assert_evidence_blocked(
            count_only,
            "retained rule kinds did not reconcile",
        )

        _, mismatched, _ = payload(
            source_url=valid_url.replace(
                subscription_id,
                "33333333-3333-3333-3333-333333333333",
            )
        )
        assert_evidence_blocked(
            mismatched,
            "not the exact unfiltered subscription",
        )

        filtered_payload, filtered, _ = payload(
            source_url=(
                valid_url
                + "&$filter=properties/status eq 'Enabled'"
            )
        )
        assert_evidence_blocked(
            filtered,
            "was filtered or did not use the required",
        )
        filtered_html = render_html(
            filtered_payload
        )
        self.assertIn(
            (
                "Historic scan reason "
                "(not a current conclusion)"
            ),
            filtered_html,
        )
        self.assertNotIn(
            (
                "<strong>Configuration evidence:</strong> "
                "The complete scheduled-action collection "
                "contained no InsightAlert"
            ),
            filtered_html,
        )

        _, child_url, _ = payload(
            source_url=valid_url.replace(
                "scheduledActions?",
                "scheduledActions/one-rule?",
            )
        )
        assert_evidence_blocked(
            child_url,
            "not the exact unfiltered subscription",
        )

        _, conflicting_source, _ = payload(
            source_subscription_id=(
                "33333333-3333-3333-3333-333333333333"
            )
        )
        assert_evidence_blocked(
            conflicting_source,
            "source subscription identity conflicted",
        )

        _, count_mismatch, _ = payload(
            retained_item_count=2,
        )
        assert_evidence_blocked(
            count_mismatch,
            "item count did not match",
        )

        partial_gap = {
            "component": (
                "Cost Anomaly Scheduled Actions"
            ),
            "scope": scope,
            "reason": "Synthetic later page failed.",
            "error_code": "PARTIAL_PAGE",
            "status": "UNKNOWN",
        }
        _, partial, partial_finding = payload(
            gap=partial_gap
        )
        self.assertEqual(
            "UNKNOWN",
            partial["presentation_status"],
        )
        self.assertNotIn(
            "scheduledActions/read",
            partial["action"],
        )
        self.assertNotIn(
            "+ Add > Anomaly",
            partial["action"],
        )
        self.assertIn(
            "Synthetic later page failed",
            partial["presentation_summary"],
        )
        self.assertNotIn(
            "complete scheduled-action collection",
            partial["presentation_summary"],
        )
        self.assertNotIn(
            "+ Add > Anomaly",
            partial_finding["guidance"][
                "inspect_destination"
            ],
        )

        denied_gap = {
            **partial_gap,
            "reason": "Synthetic access denied.",
            "error_code": "AuthorizationFailed",
            "http_status": 403,
        }
        _, denied, denied_finding = payload(
            gap=denied_gap
        )
        self.assertEqual(
            "UNKNOWN",
            denied["presentation_status"],
        )
        self.assertIn(
            subscription_id,
            denied["action"],
        )
        self.assertIn(
            (
                "Microsoft.CostManagement/"
                "scheduledActions/read"
            ),
            denied["action"],
        )
        self.assertIn(
            "Synthetic access denied",
            denied["presentation_summary"],
        )
        self.assertNotIn(
            "complete scheduled-action collection",
            denied["presentation_summary"],
        )
        self.assertNotIn(
            "+ Add > Anomaly",
            denied_finding["guidance"][
                "inspect_destination"
            ],
        )

        _, contradictory, _ = payload(
            action_data={
                "action_id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/disabled"
                ),
                "enabled": False,
                "status_state": "disabled",
                "frequency": "Daily",
                "frequency_state": "daily",
                "schedule_state": "active",
                "recipient_state": "configured",
                "recipients": [
                    "owner@example.invalid"
                ],
                "usable_daily_notification": True,
                "configuration_evidence_indeterminate": False,
            }
        )
        self.assertEqual(
            "FAIL",
            contradictory["presentation_status"],
        )
        self.assertNotIn(
            "Keep this enabled daily",
            contradictory["action"],
        )

    def test_budget_coverage_presentation_is_budget_specific_and_idempotent(
        self,
    ) -> None:
        subscription_id = (
            "22222222-2222-2222-2222-222222222222"
        )
        scope = f"/subscriptions/{subscription_id}"
        assessments = [
            {
                "assessment_id": "budget-empty",
                "kind": "budget-coverage",
                "subscription_id": subscription_id,
                "scope": scope,
                "name": "No budget observed",
                "status": "FAIL",
                "severity": "HIGH",
                "reasons": [
                    (
                        "The complete readable subscription budget "
                        "collection was empty."
                    )
                ],
                "action": "Legacy setup action.",
                "verify": "Rerun.",
            },
            {
                "assessment_id": "budget-partial",
                "kind": "budget-coverage",
                "subscription_id": subscription_id,
                "scope": scope,
                "name": "No budget observed",
                "status": "UNKNOWN",
                "severity": "HIGH",
                "reasons": [
                    "Budget pagination was incomplete."
                ],
                "action": "Legacy partial action.",
                "verify": "Rerun.",
            },
            {
                "assessment_id": "budget-unreadable",
                "kind": "budget-coverage",
                "subscription_id": subscription_id,
                "scope": scope,
                "name": "Budget evidence unavailable",
                "status": "UNKNOWN",
                "severity": "HIGH",
                "reasons": [
                    "Budget API was unreadable."
                ],
                "action": "Legacy unreadable action.",
                "verify": "Rerun.",
            },
        ]
        findings = []
        for assessment in assessments:
            findings.append(
                {
                    "finding_id": (
                        assessment["assessment_id"]
                        + "-finding"
                    ),
                    "control": "Cost Management",
                    "title": assessment["name"],
                    "status": assessment["status"],
                    "severity": assessment["severity"],
                    "scope": scope,
                    "subscription_id": subscription_id,
                    "recommendation": assessment[
                        "action"
                    ],
                    "guidance": {},
                    "evidence": [
                        {
                            "kind": "OBSERVED",
                            "summary": (
                                "Saved budget coverage evidence."
                            ),
                            "source": (
                                "Microsoft.Consumption/budgets"
                            ),
                            "data": copy.deepcopy(
                                assessment
                            ),
                        }
                    ],
                }
            )
        payload = {
            "metadata": {
                "cloud": "AzureCloud",
                "presentation_refresh": {
                    "scan_performed": False,
                },
            },
            "subscriptions": [
                {
                    "subscriptionId": subscription_id,
                    "displayName": "Research",
                }
            ],
            "budget_assessments": assessments,
            "findings": findings,
            "access_reviews": [],
            "sources": [],
            "coverage_gaps": [],
        }

        enrich_customer_action_payload(payload)
        enriched_once = copy.deepcopy(payload)
        enrich_customer_action_payload(payload)
        self.assertEqual(enriched_once, payload)

        by_id = {
            item["assessment_id"]: item
            for item in payload["budget_assessments"]
        }
        self.assertEqual(
            "No budget is configured for this subscription.",
            by_id["budget-empty"][
                "presentation_summary"
            ],
        )
        self.assertIn(
            "create an approved budget",
            by_id["budget-empty"]["action"],
        )
        for assessment_id in (
            "budget-partial",
            "budget-unreadable",
        ):
            item = by_id[assessment_id]
            self.assertIn(
                "could not be determined",
                item["presentation_summary"],
            )
            self.assertIn(
                "Retry the exact budget inventory",
                item["action"],
            )
            self.assertNotIn(
                "create",
                item["action"].lower(),
            )
            self.assertNotIn(
                "Anomaly",
                item["presentation_destination"],
            )

        findings_by_id = {
            item["finding_id"]: item
            for item in payload["findings"]
        }
        for assessment in by_id.values():
            finding = findings_by_id[
                assessment["assessment_id"]
                + "-finding"
            ]
            self.assertEqual(
                assessment["presentation_summary"],
                finding["guidance"][
                    "customer_missing_summary"
                ],
            )
            self.assertEqual(
                assessment["action"],
                finding["recommendation"],
            )
            self.assertEqual(
                assessment[
                    "presentation_destination"
                ],
                finding["guidance"][
                    "inspect_destination"
                ],
            )

    def test_policy_state_gap_uses_collector_subscription_membership_only(
        self,
    ) -> None:
        subscription_id = (
            "22222222-2222-2222-2222-222222222222"
        )
        other_id = (
            "33333333-3333-3333-3333-333333333333"
        )

        def payload(scopes: list[str]) -> dict:
            return {
                "metadata": {},
                "sources": [],
                "access_reviews": [],
                "coverage_gaps": [
                    {
                        "component": "Azure Policy States",
                        "scope": scope,
                        "reason": "Synthetic collector query denied.",
                        "error_code": "AuthorizationFailed",
                        "http_status": 403,
                    }
                    for scope in scopes
                ],
                "findings": [
                    {
                        "finding_id": "collector-policy-scope",
                        "control": "AI policy guardrails",
                        "title": "Collector-shaped policy scope",
                        "status": "PASS",
                        "severity": "INFO",
                        "scope": (
                            f"/subscriptions/{subscription_id}"
                        ),
                        "subscription_id": subscription_id,
                        "subscription_label": (
                            f"Research ({subscription_id})"
                        ),
                        "recommendation": "Keep the Deny.",
                        "guidance": {},
                        "evidence": [
                            {
                                "kind": "OBSERVED",
                                "summary": (
                                    "Assignment and compliance evidence "
                                    "were retained."
                                ),
                                "source": "Synthetic PolicyResources",
                                "collected_at": (
                                    "2026-12-18T00:00:00Z"
                                ),
                                "data": {
                                    "decision_state": (
                                        "CONFIGURED_UNIVERSAL_DENY"
                                    ),
                                    "would_deny": True,
                                    "policy_state_complete": False,
                                    "policy_state_evidence": [
                                        {
                                            "complianceState": (
                                                "NonCompliant"
                                            )
                                        }
                                    ],
                                },
                            }
                        ],
                    }
                ],
            }

        cases = {
            "subscription-path": (
                [f"/subscriptions/{subscription_id}"],
                True,
                False,
            ),
            "bare-subscription": (
                [subscription_id],
                True,
                False,
            ),
            "collector-batch": (
                [f"{subscription_id},{other_id}"],
                True,
                True,
            ),
            "unrelated": ([other_id], False, False),
            "resource-scoped": (
                [
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/rg"
                ],
                False,
                False,
            ),
            "empty": ([""], False, False),
            "malformed-batch": (
                [f"{subscription_id},not-a-subscription"],
                False,
                False,
            ),
            "ambiguous-two-gaps": (
                [subscription_id, subscription_id],
                False,
                False,
            ),
        }
        for name, (
            scopes,
            expected_exact,
            expected_batch,
        ) in cases.items():
            with self.subTest(name=name):
                current = payload(scopes)
                enrich_customer_action_payload(current)
                finding = current["findings"][0]
                guidance = finding["guidance"]
                self.assertEqual(
                    expected_exact,
                    "customer_exact_blocker_result"
                    in guidance,
                )
                self.assertEqual(
                    [{"complianceState": "NonCompliant"}],
                    finding["evidence"][0]["data"][
                        "policy_state_evidence"
                    ],
                )
                condition = guidance[
                    "customer_missing_summary"
                ]
                self.assertIn(
                    "An effective create-time deny is configured",
                    condition,
                )
                self.assertEqual(
                    1,
                    condition.count(
                        "compliance"
                    ),
                )
                if expected_batch:
                    self.assertIn(
                        "query that included subscription Research",
                        condition,
                    )
                    self.assertNotIn(
                        "denied the current-compliance read at",
                        condition,
                    )
                elif expected_exact:
                    self.assertIn(
                        "denied the current-compliance read at",
                        condition,
                    )
                else:
                    self.assertIn(
                        "Policy States evidence is incomplete",
                        condition,
                    )
                    self.assertNotIn(
                        "scan identity's Policy States read access",
                        guidance["customer_short_action"],
                    )

        strict_payload = payload([])
        strict_payload["coverage_gaps"] = [
            {
                "component": (
                    "API Management API Relationships"
                ),
                "scope": subscription_id,
                "reason": "Unrelated batch-shaped scope.",
                "error_code": "AuthorizationFailed",
                "http_status": 403,
            }
        ]
        strict_payload["findings"] = [
            {
                "finding_id": "strict-apim-scope",
                "control": "AI gateway relationship",
                "title": "Strict APIM scope",
                "status": "UNKNOWN",
                "severity": "MEDIUM",
                "scope": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/apim"
                ),
                "resource_id": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/rg/providers/"
                    "Microsoft.ApiManagement/service/apim"
                ),
                "recommendation": "Review APIM.",
                "guidance": {},
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "summary": "Relationship read incomplete.",
                        "source": "Synthetic",
                        "collected_at": (
                            "2026-12-18T00:00:00Z"
                        ),
                        "data": {"complete": False},
                    }
                ],
            }
        ]
        enrich_customer_action_payload(strict_payload)
        self.assertNotIn(
            "customer_exact_blocker_result",
            strict_payload["findings"][0]["guidance"],
        )

        exemption_payload = payload([])
        exemption_data = exemption_payload["findings"][0][
            "evidence"
        ][0]["data"]
        exemption_data.update(
            {
                "decision_state": (
                    "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
                ),
                "would_deny": None,
                "policy_state_complete": True,
            }
        )
        enrich_customer_action_payload(exemption_payload)
        exemption_condition = exemption_payload["findings"][
            0
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "Deny assignment is configured",
            exemption_condition,
        )
        self.assertIn(
            "applicable exemptions could not be read",
            exemption_condition,
        )
        self.assertNotIn(
            "effective policy outcome could not be established",
            exemption_condition,
        )

    def test_html_escapes_script_termination(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["subscriptions"][0]["displayName"] = "</script><script>alert(1)</script>"
        report = evaluate_snapshot(snapshot)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_bundle(report, Path(temporary), create_zip=False)
            for key in ("html", "classic_html"):
                html = paths[key].read_text(encoding="utf-8")
                self.assertNotIn("</script><script>alert(1)</script>", html, key)
                self.assertIn("\\u003c/script\\u003e", html, key)

    def test_csv_prefixes_formula_like_resource_names(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["resources"][0]["name"] = "=HYPERLINK(\"https://attacker.example\")"
        report = evaluate_snapshot(snapshot)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_bundle(report, Path(temporary), create_zip=False)
            inventory_csv = paths["inventory_csv"].read_text(encoding="utf-8-sig")
            self.assertIn("'=HYPERLINK", inventory_csv)


if __name__ == "__main__":
    unittest.main()
