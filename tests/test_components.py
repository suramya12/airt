"""Component inventory: fingerprints, manifests, client SBOMs, the run's record and the two operations.
No target traffic except one request to the suite's local demo app."""
import json

import pytest
import yaml

from airt import components, ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

ROWS = components.catalog()
PAYLOAD_KEYS = {"component", "version", "ecosystem", "how", "confidence", "url", "evidence_id"}


def start(workspace):
    ws = workspace()
    return ws, ops.call("start_engagement", start_args(ws))["run_id"]


def recorded(ws, run_id):
    store = Store(ws.data)
    try:
        return [json.loads(r["payload_json"]) for r in
                store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='component.seen' ORDER BY id",
                                   (run_id,))]
    finally:
        store.close()


def item(name, version, how="url"):
    return {"component": name, "version": version, "ecosystem": "npm", "how": how, "confidence": "read"}


# ---------------------------------------------------------------- the catalog
def test_catalog_is_large_unique_and_every_row_compiles():
    text = components.CATALOG.read_text(encoding="utf-8")
    rows = yaml.safe_load(text)["rules"]
    assert len(rows) >= 30 and len({r["id"] for r in rows}) == len(rows)
    assert len(ROWS) == len(rows)                                    # none was dropped as broken
    assert {r["ecosystem"] for r in rows} <= {"npm", "composer", "pypi", "generic"}
    assert all(r["header"] for r in rows if r["where"] == "header")


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_every_catalog_sample_yields_its_version(row):
    url, headers, body = "https://app.example.test/", {}, ""
    if row["where"] == "url":
        url = "https://app.example.test" + row["sample"]
    elif row["where"] == "body":
        body = row["sample"]
    else:
        headers = {row["header"]: row["sample"]}
    found = [i for i in components.detect(url, headers, body) if i["component"] == row["component"]]
    confidence = "read" if row["expect"] else "seen"                  # a presence-only row expects version ""
    assert {(i["version"], i["how"], i["confidence"], i["ecosystem"]) for i in found} >= \
        {(row["expect"], row["where"], confidence, row["ecosystem"])}


def test_jquery_ui_is_not_read_as_jquery():
    for url in ("https://x.test/js/jquery-ui-1.13.2.js", "https://x.test/js/jquery-ui.min.js?v=1.13.2",
                "https://x.test/ajax/libs/jqueryui/1.13.2/jquery-ui.min.js"):
        assert "jquery" not in {i["component"] for i in components.detect(url, {}, "")}, url
    assert [(i["component"], i["version"]) for i in components.detect("https://x.test/js/jquery-ui-1.13.2.js", {}, "")] == \
        [("jquery-ui", "1.13.2")]
    banner = "/*! jQuery UI - v1.13.2 - 2022-07-14\n * http://jqueryui.com */"
    assert [(i["component"], i["version"]) for i in components.detect("https://x.test/a.js", {}, banner)] == \
        [("jquery-ui", "1.13.2")]
    assert [(i["component"], i["version"]) for i in components.detect("https://x.test/a/jquery-3.6.0.slim.min.js", {}, "")] == \
        [("jquery", "3.6.0")]


def test_page_links_and_the_64k_limit_and_lodash_license_line():
    page = '<html><script src="/a/jquery-3.5.1.min.js?x=1"></script><link href="/c/bootstrap-4.6.2.min.css" rel="stylesheet">'
    got = {(i["component"], i["version"], i["how"]) for i in components.detect("https://x.test/", {}, page)}
    assert got == {("jquery", "3.5.1", "url"), ("bootstrap", "4.6.2", "url")}
    late = " " * components.BODY_SCAN + "/*! Axios v1.4.0 */"
    assert components.detect("https://x.test/", {}, late) == []
    lodash = "/** @license Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE */"
    assert components.detect("https://x.test/l.js", {}, lodash) == []


def test_headers_accept_pairs_and_dicts_and_keep_only_the_version():
    pairs = [["Server", "nginx/1.18.0 (Ubuntu)"], ["Set-Cookie", "sid=SECRET"], ["X-Powered-By", "PHP/8.1.2"]]
    out = components.detect("https://x.test/", pairs, "")
    assert {(i["component"], i["version"]) for i in out} == {("nginx", "1.18.0"), ("php", "8.1.2")}
    assert "SECRET" not in json.dumps(out) and "Ubuntu" not in json.dumps(out)
    assert components.detect("https://x.test/", {"server": "nginx/1.18.0"}, "")[0]["version"] == "1.18.0"


# ---------------------------------------------------------------- manifests and client lists
def versions(items):
    return {(i["component"], i["version"], i["confidence"], i["how"], i["ecosystem"]) for i in items}


def test_package_json_ranges_are_declared_and_pins_are_read():
    text = json.dumps({"dependencies": {"lodash": "^4.17.1", "axios": "1.4.0"}, "devDependencies": {"jest": "~29.0.0"}})
    assert versions(components.parse_manifest("package.json", text)) == {
        ("lodash", "^4.17.1", "declared", "manifest:package.json", "npm"),
        ("axios", "1.4.0", "read", "manifest:package.json", "npm"),
        ("jest", "~29.0.0", "declared", "manifest:package.json", "npm")}


def test_package_lock_v1_and_v3_are_exact():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.21"},
                                                       "node_modules/a/node_modules/@s/b": {"version": "2.0.0"}}})
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"x": {"version": "1.0.0", "dependencies": {"y": {"version": "2.1.0"}}}}})
    assert versions(components.parse_manifest("package-lock.json", v3)) == {
        ("lodash", "4.17.21", "read", "manifest:package-lock.json", "npm"),
        ("@s/b", "2.0.0", "read", "manifest:package-lock.json", "npm")}
    assert {(n, v) for n, v, *_ in versions(components.parse_manifest("package-lock.json", v1))} == {("x", "1.0.0"), ("y", "2.1.0")}


def test_composer_files():
    cj = json.dumps({"require": {"php": ">=8.0", "ext-json": "*", "monolog/monolog": "^2.0"}, "require-dev": {"phpunit/phpunit": "9.5.0"}})
    assert versions(components.parse_manifest("composer.json", cj)) == {
        ("monolog/monolog", "^2.0", "declared", "manifest:composer.json", "composer"),
        ("phpunit/phpunit", "9.5.0", "read", "manifest:composer.json", "composer")}
    cl = json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.9.1"}], "packages-dev": [{"name": "a/b", "version": "v1.0.0"}]})
    assert versions(components.parse_manifest("composer.lock", cl)) == {
        ("monolog/monolog", "2.9.1", "read", "manifest:composer.lock", "composer"),
        ("a/b", "1.0.0", "read", "manifest:composer.lock", "composer")}


def test_requirements_txt():
    text = "# pins\nDjango==3.2.4\nrequests>=2.0,<3  # range\nPyYAML[extra]==6.0 ; python_version > '3'\n-r other.txt\nflask\n"
    got = versions(components.parse_manifest("requirements.txt", text))
    assert ("django", "3.2.4", "read", "manifest:requirements.txt", "pypi") in got
    assert ("requests", ">=2.0,<3", "declared", "manifest:requirements.txt", "pypi") in got
    assert ("pyyaml", "6.0", "read", "manifest:requirements.txt", "pypi") in got
    assert ("flask", "", "declared", "manifest:requirements.txt", "pypi") in got and len(got) == 4


def test_bad_json_and_unknown_files_give_nothing():
    for name in ("package.json", "package-lock.json", "composer.json", "composer.lock"):
        assert components.parse_manifest(name, "{not json") == [] and components.parse_manifest(name, "[1, 2]") == []
    assert components.parse_manifest("yarn.lock", '{"dependencies": {"a": "1.0.0"}}') == []
    assert components.parse_manifest("package.json", json.dumps({"dependencies": ["a"]})) == []


def test_sbom_cyclonedx_and_spdx():
    cdx = json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"},
        {"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
        {"name": "openssl", "version": "3.0.2"}, {"name": "no-version"}]})
    assert versions(components.parse_sbom(cdx)) == {("lodash", "4.17.21", "read", "client_sbom", "npm"),
                                                    ("log4j-core", "2.14.1", "read", "client_sbom", "maven"),
                                                    ("openssl", "3.0.2", "read", "client_sbom", "generic")}
    spdx = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "flask", "versionInfo": "2.0.1", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/flask@2.0.1"}]},
        {"name": "zlib", "versionInfo": "1.2.11"}]})
    assert versions(components.parse_sbom(spdx)) == {("flask", "2.0.1", "read", "client_sbom", "pypi"),
                                                     ("zlib", "1.2.11", "read", "client_sbom", "generic")}
    assert components.parse_sbom("{}") == [] and components.parse_sbom("nonsense") == [] and components.parse_sbom("[1]") == []


# ---------------------------------------------------------------- the run's record
def test_note_deduplicates_blanks_the_query_and_holds_only_the_stated_keys(workspace):
    ws, run_id = start(workspace)
    store = Store(ws.data)
    try:
        assert components.note(store, run_id, [item("jquery", "3.6.0"), item("jquery", "3.6.0")],
                               "https://x.test/a.js?token=SECRET&b=2", "EV-1") == 1
        assert components.note(store, run_id, [item("jquery", "3.6.0"), item("jquery", "3.6.0", "body"),
                                               item("jquery", "3.5.0")], "https://x.test/b.js", "EV-2") == 2
    finally:
        store.close()
    events = recorded(ws, run_id)
    assert len(events) == 3 and all(set(e) == PAYLOAD_KEYS for e in events)
    assert events[0]["url"] == "https://x.test/a.js?token=&b=" and "SECRET" not in json.dumps(events)
    assert events[0]["evidence_id"] == "EV-1" and events[0]["confidence"] == "read"


def test_note_stops_at_500_components_per_run(workspace):
    ws, run_id = start(workspace)
    store = Store(ws.data)
    try:
        assert components.note(store, run_id, [item(f"lib{i}", "1.0.0") for i in range(600)], "") == 500
        assert components.note(store, run_id, [item("more", "1.0.0")], "") == 0
        assert len(components.inventory(store, run_id)) == 500
    finally:
        store.close()
    assert recorded(ws, run_id)[0]["url"] == "" and recorded(ws, run_id)[0]["evidence_id"] is None


def test_inventory_groups_versions_and_sorts_by_name(workspace):
    ws, run_id = start(workspace)
    store = Store(ws.data)
    try:
        components.note(store, run_id, [item("zlib", "1.2.11"), item("axios", "0.21.0", "manifest:package.json")], "", None)
        components.note(store, run_id, [{**item("axios", "0.21.0", "manifest:package.json"), "how": "url"}], "https://x.test/axios-0.21.0.js", "EV-9")
        components.note(store, run_id, [{**item("axios", "^0.21", "manifest:package.json"), "confidence": "declared"}], "", None)
        inv = components.inventory(store, run_id)
    finally:
        store.close()
    assert [c["component"] for c in inv] == ["axios", "zlib"]
    axios = inv[0]
    assert axios["ecosystem"] == "npm" and [v["version"] for v in axios["versions"]] == ["0.21.0", "^0.21"]
    assert axios["versions"][0] == {"version": "0.21.0", "confidence": "read", "seen": [
        {"url": "", "how": "manifest:package.json", "evidence_id": None},
        {"url": "https://x.test/axios-0.21.0.js", "how": "url", "evidence_id": "EV-9"}]}
    assert axios["versions"][1]["confidence"] == "declared"


def test_hook_reads_manifests_only_on_a_200(workspace):
    ws, run_id = start(workspace)
    store = Store(ws.data)
    text = json.dumps({"dependencies": {"left-pad": "1.3.0"}})
    try:
        assert components.observe_response(store, run_id, "https://x.test/package.json", {"status": 404, "text": text}) == 0
        assert components.observe_response(store, run_id, "https://x.test/package.json?a=1",
                                           {"status": 200, "text": text, "evidence_id": "EV-3"}) == 1
    finally:
        store.close()
    assert [(e["component"], e["version"], e["how"], e["evidence_id"], e["url"]) for e in recorded(ws, run_id)] == \
        [("left-pad", "1.3.0", "manifest:package.json", "EV-3", "https://x.test/package.json?a=")]


# ---------------------------------------------------------------- through send_request
def enable(ws):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nmodel_requests: {enabled: true, max_requests: 10}\n",
                           encoding="utf-8")


def sent(workspace):
    ws = workspace(build="b1")
    enable(ws)
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url})


def test_a_response_through_send_request_records_a_component(workspace):
    ws, run_id = sent(workspace)
    out = send(run_id, ws.target + "/static/jquery-3.6.0.min.js?v=SECRET")
    assert out["evidence_id"].startswith("EV-")
    events = recorded(ws, run_id)
    assert [(e["component"], e["version"], e["how"], e["evidence_id"]) for e in events] == \
        [("jquery", "3.6.0", "url", out["evidence_id"])]
    assert set(events[0]) == PAYLOAD_KEYS and "SECRET" not in json.dumps(events) and events[0]["url"].endswith("?v=")
    listed = ops.call("list_components", {"run_id": run_id})
    assert listed["count"] == 1 and listed["components"][0]["versions"][0]["seen"][0]["evidence_id"] == out["evidence_id"]


def test_a_broken_catalog_row_or_a_failing_hook_does_not_fail_the_request(workspace, monkeypatch):
    ws, run_id = sent(workspace)
    good = {"id": "g", "component": "jquery", "ecosystem": "npm", "where": "url", "pattern": r"jquery-(?P<version>\d+\.\d+\.\d+)"}
    rows = [{"id": "bad", "component": "x", "ecosystem": "npm", "where": "body", "pattern": "(unclosed"},
            {"id": "nowhere", "component": "y", "ecosystem": "npm", "where": "cookie", "pattern": "jquery"},
            {"id": "nocomponent", "where": "url", "pattern": "jquery-(?P<version>1)"}, good]
    monkeypatch.setattr(components, "catalog", lambda: components.compile_rules(rows))
    out = send(run_id, ws.target + "/jquery-3.6.0.js")
    assert out["status"] and "error" not in out["coverage"]
    assert [(e["component"], e["version"]) for e in recorded(ws, run_id)] == [("jquery", "3.6.0")]

    def boom(*a, **k):
        raise RuntimeError("catalog failure")
    monkeypatch.setattr(components, "detect", boom)
    out = send(run_id, ws.target + "/jquery-3.7.0.js")
    assert out["status"] and "error" not in out["coverage"]
    assert len(recorded(ws, run_id)) == 1                              # the failure emitted nothing


# ---------------------------------------------------------------- operations
def test_both_operations_are_registered_as_passive():
    for name in ("list_components", "import_sbom"):
        assert ops.OPS[name].exposure == "passive" and not ops.OPS[name].human_only
    assert ops.OPS["list_components"].required == ("run_id",) and ops.OPS["import_sbom"].required == ("run_id", "path")


def test_list_components_and_import_sbom_shapes(workspace, tmp_path):
    ws, run_id = start(workspace)
    assert ops.call("list_components", {"run_id": run_id}) == {"run_id": run_id, "count": 0, "components": [],
                                                               "lead_count": 0, "leads": []}
    sbom = tmp_path / "bom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}, {"name": "openssl", "version": "3.0.2"}]}),
        encoding="utf-8")
    out = ops.call("import_sbom", {"run_id": run_id, "path": str(sbom)})
    assert out["run_id"] == run_id and out["added"] == 2 and [c["component"] for c in out["components"]] == ["lodash", "openssl"]
    assert out["components"][0]["versions"] == [{"version": "4.17.21", "confidence": "read",
                                                 "seen": [{"url": "", "how": "client_sbom", "evidence_id": None}]}]
    assert ops.call("import_sbom", {"run_id": run_id, "path": str(sbom)})["added"] == 0
    listed = ops.call("list_components", {"run_id": run_id})
    assert listed["count"] == 2 and listed["components"] == out["components"] and listed["lead_count"] == len(listed["leads"])


def test_import_sbom_refuses_other_files_and_paths_in_the_data_folder(workspace, tmp_path):
    ws, run_id = start(workspace)

    def code(path):
        with pytest.raises(OpError) as e:
            ops.call("import_sbom", {"run_id": run_id, "path": str(path)})
        return e.value.code
    other = tmp_path / "other.json"
    other.write_text('{"hello": "world"}', encoding="utf-8")
    broken = tmp_path / "broken.json"
    broken.write_text("{nope", encoding="utf-8")
    assert code(other) == "bad_input" and code(broken) == "bad_input" and code(tmp_path / "missing.json") == "bad_input"
    inside = ws.data / "bom.json"
    inside.write_text('{"components": []}', encoding="utf-8")
    assert code(inside) == "bad_input"
    empty = tmp_path / "empty.json"
    empty.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    assert ops.call("import_sbom", {"run_id": run_id, "path": str(empty)})["added"] == 0


# ---------------------------------------------------------------- step B: presence, query versions, leads, hints, report
LEAD_KEYS = {"component", "version", "cve", "severity", "cwe", "summary", "confirm", "opens", "seen"}


def test_presence_only_rules_record_the_component_without_a_version():
    out = components.detect("https://x.test/", {"X-Powered-By": "Express", "Server": "gunicorn"}, "default backend - 404")
    assert {(i["component"], i["version"], i["confidence"], i["how"]) for i in out} == {
        ("express", "", "seen", "header"), ("gunicorn", "", "seen", "header"), ("ingress-nginx", "", "seen", "body")}
    # a version in the same response replaces the bare presence of that component
    both = components.detect("https://x.test/a/jquery.min.js", {}, '<script src="/b/jquery-3.6.0.min.js"></script>')
    assert [(i["component"], i["version"]) for i in both] == [("jquery", "3.6.0")]
    assert components.detect("https://x.test/", {"Server": "Werkzeug/2.0.3 Python/3.10.12"}, "")[0]["version"] == "2.0.3"
    assert components.detect("https://x.test/", {"Server": "Werkzeug"}, "")[0]["version"] == ""


def test_a_ver_or_v_query_parameter_gives_the_version_of_a_script_address():
    page = ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script>'
            '<link rel="stylesheet" href="/lib/bootstrap.min.css?v=4.6.2"><script src="/lib/moment.min.js?ver=abc"></script>')
    got = {(i["component"], i["version"], i["confidence"]) for i in components.detect("https://x.test/", {}, page)}
    assert got == {("jquery", "3.6.4", "read"), ("bootstrap", "4.6.2", "read"), ("moment", "", "seen")}
    own = components.detect("https://x.test/js/jquery-ui.min.js?v=1.13.2", {}, "")
    assert [(i["component"], i["version"]) for i in own] == [("jquery-ui", "1.13.2")]
    assert components.detect("https://x.test/angular.min.js.html?ver=1.8.2", {}, "") == []   # not a script address


def test_the_new_fingerprints_name_their_products():
    names = {r["component"] for r in ROWS}
    assert {"gitlab", "ingress-nginx", "express", "werkzeug", "gunicorn", "django", "amazon-cognito",
            "amazon-cognito-identity-js"} <= names
    assert len(ROWS) >= 70


def test_known_vulns_rows_open_real_classes_and_name_their_source():
    import yaml

    from airt import coverage, recon
    rules = yaml.safe_load((recon.assets.CATALOG / "known-vulns.yaml").read_text(encoding="utf-8"))["rules"]
    classes = set(coverage.class_entries())
    assert all(set(r.get("opens") or []) <= classes for r in rules)
    assert all(r.get("source", "").startswith("https://") for r in rules[14:])        # the rows added for components
    assert sum(1 for r in rules if r.get("opens")) >= 40
    assert recon.known_vulns("OpenSSH", "9.6p1")[0]["cve"] == "CVE-2024-6387"          # the old shape is unchanged
    assert set(recon.known_vulns("OpenSSH", "9.6p1")[0]) == {"cve", "severity", "cwe", "summary", "confirm"}


def planted(ws, run_id, *items, url="https://x.test/js/app.js"):
    store = Store(ws.data)
    try:
        for it in items:
            components.note(store, run_id, [it], url, "EV-7")
        return components.leads(store, run_id)
    finally:
        store.close()


def test_leads_for_an_old_version_and_none_for_a_current_one(workspace):
    ws, run_id = start(workspace)
    found = planted(ws, run_id, item("jquery", "1.12.4"), item("jquery", "3.7.1"), item("lodash", "4.17.21"),
                    item("drupal", "10"), item("jquery-ui", "1.13.2"), {**item("express", "^4.17.1"), "confidence": "declared"},
                    item("ingress-nginx", "1.9.0"), item("apache-httpd", "2.4.49"), item("nginx", "1.19.0"))
    assert all(set(x) == LEAD_KEYS for x in found)
    by = {(x["component"], x["version"]): set() for x in found}
    for x in found:
        by[(x["component"], x["version"])].add(x["cve"])
    assert by[("jquery", "1.12.4")] == {"CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358", "CVE-2015-9251"}
    assert by[("ingress-nginx", "1.9.0")] == {"CVE-2025-1974"} and by[("nginx", "1.19.0")] == {"CVE-2021-23017"}
    assert {"CVE-2021-41773", "CVE-2021-42013"} <= by[("apache-httpd", "2.4.49")]
    assert not {"jquery", "lodash", "jquery-ui", "drupal", "express"} & {c for c, v in by if (c, v) not in
                                                                         {("jquery", "1.12.4")}}
    lead = [x for x in found if x["cve"] == "CVE-2020-11022"][0]
    assert lead["seen"] == ["https://x.test/js/app.js"] and "xss_reflected" in lead["opens"] and lead["confirm"]


def test_each_lead_raises_one_hint_that_can_be_acknowledged(workspace):
    from airt import hints
    ws, run_id = start(workspace)
    planted(ws, run_id, item("jquery", "3.7.1"), item("jquery", "1.12.4"))
    planted(ws, run_id, item("jquery", "1.12.4", "body"))                        # the same version seen another way
    store = Store(ws.data)
    try:
        listed = hints.open_hints(store, run_id)["hints"]
    finally:
        store.close()
    assert len(listed) == 4 and len({h["hint_id"] for h in listed}) == 4          # one per CVE, none repeated
    assert {h["id"] for h in listed} == {"H-component-lead"}
    one = [h for h in listed if "CVE-2020-11022" in h["say"]][0]
    assert "jquery 1.12.4" in one["say"] and "https://x.test/js/app.js" in one["say"] and "xss_reflected" in one["say"]
    assert "Confirm the version in the file banner" in one["say"] and one["say"].rstrip().endswith("not a finding.")
    assert set(one["consider"]) <= {"xss_reflected", "xss_stored"} and one["skill"] == "airt-pb-known-vulnerable-version"
    out = ops.call("ack_hint", {"run_id": run_id, "hint_id": one["hint_id"], "action": "not_applicable",
                                "note": "The page never passes untrusted HTML to jQuery."})
    assert out["status"] == "not_applicable" and out["open_hints"] == 3
    again = ops.call("ack_hint", {"run_id": run_id, "hint_id": one["hint_id"], "action": "later"})
    assert again["status"] == "later"


def test_a_client_dependency_list_raises_hints_without_an_address(workspace, tmp_path):
    from airt import hints
    ws, run_id = start(workspace)
    sbom = tmp_path / "bom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}, {"name": "gitlab", "version": "16.5.1"}]}),
        encoding="utf-8")
    out = ops.call("import_sbom", {"run_id": run_id, "path": str(sbom)})
    assert out["added"] == 2
    listed = ops.call("list_components", {"run_id": run_id})
    assert listed["lead_count"] == len(listed["leads"]) and {x["cve"] for x in listed["leads"]} >= {"CVE-2023-7028", "CVE-2021-23337"}
    assert all(x["seen"] == [] for x in listed["leads"])
    store = Store(ws.data)
    try:
        says = [h["say"] for h in hints.open_hints(store, run_id, limit=50)["hints"]]
    finally:
        store.close()
    assert len(says) == listed["lead_count"] and all("the client's dependency list" in s for s in says)


def test_the_report_lists_components_with_their_leads(workspace):
    ws, run_id = start(workspace)
    store = Store(ws.data)
    try:
        components.note(store, run_id, [item("jquery", "1.12.4"), item("nginx", "1.25.3", "header"),
                                        {**item("gitlab", ""), "how": "body", "confidence": "seen"}],
                        "https://x.test/", "EV-1")
    finally:
        store.close()
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,json,html"})
    md, doc, page = (open(res["files"][f], encoding="utf-8").read() for f in ("md", "json", "html"))
    d = json.loads(doc)
    rows = {(c["component"], c["version"]): c for c in d["components"]}
    assert set(rows) == {("jquery", "1.12.4"), ("nginx", "1.25.3"), ("gitlab", "")}
    assert {x["cve"] for x in rows[("jquery", "1.12.4")]["leads"]} >= {"CVE-2020-11022"} and rows[("nginx", "1.25.3")]["leads"] == []
    assert rows[("jquery", "1.12.4")]["how"] == ["url"] and "components" in d["schema_doc"]
    assert md.index("## Attack surface") < md.index("## Components") < md.index("## Coverage")
    assert "| jquery | 1.12.4 | url | " in md and "CVE-2020-11022 (Medium)" in md
    assert "| nginx | 1.25.3 | header | none known to AIRT |" in md and "present, version not read" in md
    assert page.index("<h2>Attack surface</h2>") < page.index("<h2>Components</h2>") < page.index("<h2>Coverage summary</h2>")
    assert "CVE-2020-11022 (Medium)" in page and "none known to AIRT" in page
    assert json.loads(json.dumps(d["components"])) == d["components"] and "x.test" in doc


def test_a_run_without_components_has_no_components_section(workspace):
    ws, run_id = start(workspace)
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,json,html"})
    md, doc, page = (open(res["files"][f], encoding="utf-8").read() for f in ("md", "json", "html"))
    assert json.loads(doc)["components"] == [] and "## Components" not in md and "<h2>Components</h2>" not in page
