import io
import json
from contextlib import redirect_stderr, redirect_stdout

import pytest

from osv_check import cli


# ---------- parsing ----------

@pytest.mark.parametrize(
    "line, expected",
    [
        ("jinja2==2.4.1", ("jinja2", "2.4.1")),
        ("Jinja2 == 2.4.1", ("jinja2", "2.4.1")),
        ("Jinja_2===2.4.1", ("jinja-2", "2.4.1")),
        ("requests[security]==2.20.0", ("requests", "2.20.0")),
        ("flask==2.0.0  # web framework", ("flask", "2.0.0")),
        ("django==3.2 ; python_version < '3.9'", ("django", "3.2")),
        ("", None),
        ("   ", None),
        ("# just a comment", None),
    ],
)
def test_parse_requirement_line(line, expected):
    assert cli.parse_requirement_line(line) == expected


@pytest.mark.parametrize("line", ["flask>=2.0", "-r other.txt", "--index-url https://example.com", "numpy"])
def test_parse_requirement_line_rejects_unpinned(line):
    with pytest.raises(ValueError):
        cli.parse_requirement_line(line)


def test_parse_requirements_file(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("jinja2==2.4.1\n# comment\nrequests>=2.0\nclick==8.1.7\n")
    packages, warnings = cli.parse_requirements_file(str(f))
    assert packages == [("jinja2", "2.4.1"), ("click", "8.1.7")]
    assert len(warnings) == 1
    assert "requests>=2.0" in warnings[0]


# ---------- alias grouping ----------

def test_group_aliases_merges_shared_cve():
    details = {
        "GHSA-aaaa": {"aliases": ["CVE-2020-1"]},
        "PYSEC-2020-1": {"aliases": ["CVE-2020-1", "GHSA-aaaa"]},
        "GHSA-bbbb": {"aliases": []},
    }
    groups = cli.group_aliases(["PYSEC-2020-1", "GHSA-aaaa", "GHSA-bbbb"], details)
    assert groups == [["GHSA-aaaa", "PYSEC-2020-1"], ["GHSA-bbbb"]]


def test_group_aliases_without_details_keeps_ids_separate():
    groups = cli.group_aliases(["A-1", "B-2"], {})
    assert groups == [["A-1"], ["B-2"]]


# ---------- table ----------

def test_format_table_and_shorten():
    rows = [("jinja2", "2.4.1", "GHSA-1, PYSEC-1", "x" * 100)]
    table = cli.format_table(rows)
    lines = table.splitlines()
    assert lines[0].startswith("Package")
    assert "jinja2" in lines[2]
    assert lines[2].endswith("...")
    assert len(lines[2].split("  ")[-1]) <= 70


# ---------- end to end with mocked HTTP ----------

BATCH_RESPONSE = {
    "results": [
        {"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-2020-1"}]},
        {},
    ]
}
VULN_DETAILS = {
    "GHSA-aaaa": {"summary": "Sandbox escape", "aliases": ["CVE-2020-1"]},
    "PYSEC-2020-1": {"details": "Same issue, PyPI advisory.\nMore text.", "aliases": ["CVE-2020-1"]},
}


@pytest.fixture
def fake_http(monkeypatch):
    calls = []

    def fake(url, payload=None):
        calls.append((url, payload))
        if url == cli.OSV_QUERYBATCH_URL:
            n = len(payload["queries"])
            return {"results": BATCH_RESPONSE["results"][:n]}
        vuln_id = url.rsplit("/", 1)[-1]
        return VULN_DETAILS.get(vuln_id, {})

    monkeypatch.setattr(cli, "http_json", fake)
    return calls


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def test_main_reports_vulnerabilities_and_exits_1(fake_http):
    code, out, _ = run(["jinja2==2.4.1", "click==8.1.7"])
    assert code == 1
    assert "GHSA-aaaa, PYSEC-2020-1" in out
    assert "Sandbox escape" in out
    assert "Found 1 known vulnerability(ies) in 1 of 2 package(s)." in out
    # one batch call + one details call per vulnerability id
    assert sum(1 for url, _ in fake_http if url == cli.OSV_QUERYBATCH_URL) == 1


def test_main_clean_package_exits_0(monkeypatch):
    monkeypatch.setattr(cli, "http_json", lambda url, payload=None: {"results": [{}]})
    code, out, _ = run(["click==8.1.7"])
    assert code == 0
    assert "No known vulnerabilities found in 1 package(s)." in out


def test_main_reads_requirements_file(fake_http, tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("jinja2==2.4.1\nclick==8.1.7\n")
    code, out, _ = run(["-r", str(f)])
    assert code == 1
    batch_payload = [p for url, p in fake_http if url == cli.OSV_QUERYBATCH_URL][0]
    assert batch_payload["queries"][0] == {
        "package": {"name": "jinja2", "ecosystem": "PyPI"},
        "version": "2.4.1",
    }


def test_main_network_error_exits_2(monkeypatch):
    def boom(url, payload=None):
        raise cli.OsvError("Could not reach OSV API: offline")

    monkeypatch.setattr(cli, "http_json", boom)
    code, _, err = run(["jinja2==2.4.1"])
    assert code == 2
    assert "Could not reach OSV API" in err


def test_main_missing_requirements_file_exits_2():
    code, _, err = run(["-r", "/nonexistent/requirements.txt"])
    assert code == 2
    assert "error:" in err
