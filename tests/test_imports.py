"""An import must recognise its own file. Another tool's result, an unsupported format or an empty file is a failed import with a
reason, never 'nothing detected'. The check looks at what the format says it is, never at how many results it holds: a clean report has none."""
import json
from pathlib import Path

import pytest

from ksc import db, evidence, i18n, imports, reports

FIX = Path(__file__).parent / "fixtures" / "import"
SAMPLES = {"openvas": "openvas.xml", "suricata": "eve.json", "pingcastle": "pingcastle.xml", "trivy": "trivy.json",
           "checkov": "checkov.json", "lynis": "lynis-report.dat", "airodump": "airodump.csv"}


def load(project, tmp_path, kind, data):
    f = tmp_path / "in"
    f.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
    jid = imports.run(project, kind, evidence.store(project, "in", f, "upload", "t"), "t")
    j = db.one("SELECT * FROM jobs WHERE id=?", jid)
    return j, reports.outcome(j)


@pytest.mark.parametrize("sample", SAMPLES)
@pytest.mark.parametrize("kind", SAMPLES)
def test_only_the_tools_own_file_is_accepted(project, tmp_path, kind, sample):
    j, outcome = load(project, tmp_path, kind, (FIX / SAMPLES[sample]).read_bytes())
    assert (j["status"] == "success") == (kind == sample), (kind, sample, j["error"], outcome)
    if kind != sample:
        assert outcome == "failed" and j["error"] and not j["summary"]
        assert not db.one("SELECT 1 FROM findings WHERE project_id=?", project)


# a clean Trivy report has no Results; an empty Checkov run prints only its counters, without check_type
CLEAN = {
    "trivy": {"SchemaVersion": 2, "ArtifactName": "lab/web:1.0", "ArtifactType": "container_image"},
    "checkov": {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.2.0"},
    "suricata": {"timestamp": "2026-12-01T10:15:02.120+0900", "event_type": "stats", "stats": {}},
    "openvas": b'<get_reports_response status="200"><report id="r"><report id="r"><results start="1" max="100"/></report></report></get_reports_response>',
    "pingcastle": b"<HealthcheckData><DomainFQDN>lab.local</DomainFQDN><GlobalScore>0</GlobalScore><RiskRules/></HealthcheckData>",
    "lynis": b"# Lynis Report\nreport_version_major=1\nlynis_version=3.1.2\nhostname=lab\n",
}


@pytest.mark.parametrize("kind", CLEAN)
def test_a_clean_report_is_still_a_success(project, tmp_path, kind):
    j, outcome = load(project, tmp_path, kind, CLEAN[kind])
    assert (j["status"], outcome) == ("success", "none"), j["error"]


def test_checkov_runs_of_several_frameworks(project, tmp_path):
    run = json.loads((FIX / "checkov.json").read_text())
    j, _ = load(project, tmp_path, "checkov", [run, {**run, "check_type": "kubernetes"}])
    assert j["status"] == "success" and json.loads(j["summary"])["failed"] == 4


@pytest.mark.parametrize("kind,data", [
    *[(k, b"") for k in SAMPLES], *[(k, b"\n \n") for k in SAMPLES],
    ("trivy", {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []}),
    ("trivy", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [], "vulnerabilities": []}),
    ("trivy", {"ClusterName": "lab", "Resources": []}),
    ("checkov", {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []}),
    ("checkov", []), ("checkov", {"summary": {"failed": 0}}),
    ("checkov", {**CLEAN["checkov"], "failed": 3}),  # says three failures but does not list them
    ("suricata", b"plain text log\n"), ("lynis", b"key=value\nhostname=x\n"),
    ("openvas", b"<nmaprun><host/></nmaprun>"), ("openvas", b"<html><body>report</body></html>"), ("openvas", b"<report/>"),
    ("pingcastle", b"<x/>")])
def test_empty_or_unsupported_files_fail_with_a_reason(project, tmp_path, kind, data):
    j, outcome = load(project, tmp_path, kind, data)
    assert (j["status"], outcome) == ("failed", "failed") and not j["summary"]
    code = j["error"].split(":")[0]
    assert code == "empty_file" if data == b"" else code in ("wrong_file", "parse_error")
    for lang in ("ko", "en"):
        assert i18n.t(lang, f"evr.{code}") != f"evr.{code}"
