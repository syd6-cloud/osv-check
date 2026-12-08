"""Command-line tool that checks PyPI packages against the OSV database.

Usage examples:
    osv-check jinja2==2.4.1
    osv-check -r requirements.txt
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request

from osv_check import __version__

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
USER_AGENT = f"osv-check/{__version__}"
TIMEOUT = 20

# Matches "name==version" with optional extras, e.g. "requests[security]==2.20.0".
PINNED_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;\\]+)")


class OsvError(Exception):
    """Raised when the OSV API cannot be reached or returns bad data."""


def normalize_name(name):
    """Normalize a PyPI project name (PEP 503): lowercase, collapse - _ . to -."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirement_line(line):
    """Return (name, version) for a pinned line, or None for blank/comment lines.

    Raises ValueError if the line is a requirement we cannot use (not pinned
    with ==, a URL, an include, etc.).
    """
    # Drop inline comments and environment markers.
    line = line.split("#", 1)[0]
    line = line.split(";", 1)[0]
    line = line.strip().rstrip("\\").strip()
    if not line:
        return None
    if line.startswith("-"):
        raise ValueError(f"skipped option line: {line}")
    match = PINNED_RE.match(line)
    if not match:
        raise ValueError(f"skipped (not pinned with ==): {line}")
    name, _extras, version = match.groups()
    return normalize_name(name), version


def parse_requirements_file(path):
    """Parse a requirements.txt file. Returns (packages, warnings)."""
    packages, warnings = [], []
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, start=1):
            try:
                parsed = parse_requirement_line(line)
            except ValueError as exc:
                warnings.append(f"{path}:{number}: {exc}")
                continue
            if parsed:
                packages.append(parsed)
    return packages, warnings


def http_json(url, payload=None):
    """GET (or POST if payload is given) JSON from a URL."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raise OsvError(f"OSV API returned HTTP {exc.code} for {url}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise OsvError(f"Could not reach OSV API: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise OsvError(f"OSV API returned invalid JSON for {url}") from exc


def query_batch(packages):
    """Ask OSV which vulnerabilities affect each (name, version).

    Returns a list (same order as packages) of lists of vulnerability IDs.
    """
    queries = [
        {"package": {"name": name, "ecosystem": "PyPI"}, "version": version}
        for name, version in packages
    ]
    data = http_json(OSV_QUERYBATCH_URL, {"queries": queries})
    results = data.get("results", [])
    if len(results) != len(packages):
        raise OsvError("OSV API returned an unexpected number of results")
    return [[v["id"] for v in result.get("vulns", [])] for result in results]


def fetch_summary(vuln_id):
    """Get a one-line description of a vulnerability from OSV."""
    try:
        data = http_json(OSV_VULN_URL.format(id=vuln_id))
    except OsvError:
        return ""
    summary = data.get("summary")
    if not summary:
        details = (data.get("details") or "").strip()
        summary = details.split("\n", 1)[0]
    return " ".join(summary.split())


def group_aliases(vuln_ids, details_by_id):
    """Group IDs that describe the same vulnerability (e.g. a GHSA and its PYSEC copy).

    Two IDs belong together if one lists the other as an alias, or if they share
    an alias (for example both list the same CVE). Each group is a list of IDs;
    a GHSA ID is put first when there is one.
    """
    groups = []  # each item: [ids in the group, all ids + aliases seen]
    for vuln_id in vuln_ids:
        names = {vuln_id, *details_by_id.get(vuln_id, {}).get("aliases", [])}
        matches = [g for g in groups if names & g[1]]
        if not matches:
            groups.append([[vuln_id], set(names)])
            continue
        first = matches[0]
        if vuln_id not in first[0]:
            first[0].append(vuln_id)
        first[1] |= names
        for other in matches[1:]:
            first[0].extend(i for i in other[0] if i not in first[0])
            first[1] |= other[1]
            groups.remove(other)
    groups = [g[0] for g in groups]

    def order(vuln_id):
        return (0 if vuln_id.startswith("GHSA-") else 1, vuln_id)

    return [sorted(group, key=order) for group in groups]


def shorten(text, width):
    if len(text) <= width:
        return text
    return text[: width - 3].rstrip() + "..."


def format_table(rows):
    """Format rows of (package, version, vuln_ids, summary) as a text table."""
    headers = ("Package", "Version", "Vuln IDs", "Summary")
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    widths[3] = min(widths[3], 70)

    def line(cells):
        cells = list(cells)
        cells[3] = shorten(cells[3], widths[3])
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    out = [line(headers), "  ".join("-" * w for w in widths)]
    out.extend(line(row) for row in rows)
    return "\n".join(out)


def build_rows(packages, ids_per_package):
    """Fetch details and build table rows, one row per distinct vulnerability."""
    details_cache = {}

    def details(vuln_id):
        if vuln_id not in details_cache:
            try:
                details_cache[vuln_id] = http_json(OSV_VULN_URL.format(id=vuln_id))
            except OsvError:
                details_cache[vuln_id] = {}
        return details_cache[vuln_id]

    rows = []
    for (name, version), vuln_ids in zip(packages, ids_per_package):
        for vuln_id in vuln_ids:
            details(vuln_id)
        for group in group_aliases(vuln_ids, details_cache):
            summary = ""
            for vuln_id in group:
                summary = details(vuln_id).get("summary") or ""
                if summary:
                    break
            if not summary:
                for vuln_id in group:
                    text = (details(vuln_id).get("details") or "").strip()
                    if text:
                        summary = text.split("\n", 1)[0]
                        break
            rows.append((name, version, ", ".join(group), " ".join(summary.split())))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="osv-check",
        description="Check PyPI packages for known vulnerabilities using the OSV database (https://osv.dev).",
    )
    parser.add_argument(
        "packages",
        nargs="*",
        metavar="package==version",
        help="pinned packages to check, e.g. jinja2==2.4.1",
    )
    parser.add_argument(
        "-r",
        "--requirements",
        action="append",
        default=[],
        metavar="FILE",
        help="requirements.txt file to read (can be given more than once)",
    )
    parser.add_argument("--version", action="version", version=f"osv-check {__version__}")
    args = parser.parse_args(argv)

    packages, warnings = [], []
    for path in args.requirements:
        try:
            found, file_warnings = parse_requirements_file(path)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        packages.extend(found)
        warnings.extend(file_warnings)
    for spec in args.packages:
        try:
            parsed = parse_requirement_line(spec)
        except ValueError as exc:
            warnings.append(str(exc))
            continue
        if parsed:
            packages.append(parsed)

    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if not packages:
        parser.error("no pinned packages given (use package==version or -r requirements.txt)")

    # Remove duplicates, keep order.
    packages = list(dict.fromkeys(packages))

    try:
        ids_per_package = query_batch(packages)
        rows = build_rows(packages, ids_per_package)
    except OsvError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    checked = len(packages)
    if not rows:
        print(f"No known vulnerabilities found in {checked} package(s).")
        return 0

    print(format_table(rows))
    affected = len({(row[0], row[1]) for row in rows})
    print(f"\nFound {len(rows)} known vulnerability(ies) in {affected} of {checked} package(s).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
