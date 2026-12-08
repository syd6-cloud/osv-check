# osv-check

A small command-line tool that checks pinned Python packages for known security vulnerabilities, using the public [OSV](https://osv.dev) database.

Give it packages like `jinja2==2.4.1` or a `requirements.txt` file, and it prints a table of the known vulnerabilities it finds.

## Features

- Checks packages passed on the command line or read from one or more `requirements.txt` files
- Uses the public OSV API (`/v1/querybatch` to find vulnerabilities, `/v1/vulns/{id}` to get summaries)
- Normalizes PyPI names, so `Jinja2`, `jinja_2` and `jinja2` are treated as the same package
- Groups duplicate advisories (for example a GHSA ID and its PYSEC copy) into one row
- Warns about lines it cannot check (unpinned versions, `-r` includes, etc.) instead of failing
- Exit codes that work in scripts and CI: `0` = no known vulnerabilities, `1` = vulnerabilities found, `2` = error
- No third-party dependencies (Python standard library only)

## Install

Requires Python 3.11 or newer.

```bash
git clone https://github.com/syd6-cloud/osv-check.git
cd osv-check
pip install .
```

## Usage

```bash
osv-check jinja2==2.4.1
osv-check -r requirements.txt
osv-check -r requirements.txt flask==2.0.0
```

Only pinned versions (`name==version`) can be checked. Lines with `>=`, `~=` or similar are skipped with a warning.

## Example output

```
$ osv-check jinja2==2.4.1 requests==2.31.0 click==8.1.7
Package   Version  Vuln IDs                              Summary
--------  -------  ------------------------------------  ----------------------------------------------------------------------
jinja2    2.4.1    GHSA-462w-v97r-4m45, PYSEC-2019-217   Jinja2 sandbox escape via string formatting
jinja2    2.4.1    GHSA-8r7q-cvjq-x353, PYSEC-2014-8     Incorrect Privilege Assignment in Jinja2
jinja2    2.4.1    GHSA-cpwx-vrp4-4pq7, PYSEC-2026-1471  Jinja2 vulnerable to sandbox breakout through attr filter selecting...
jinja2    2.4.1    GHSA-fqh9-2qgg-h84h, PYSEC-2014-82    Insecure Temporary File in Jinja2
jinja2    2.4.1    GHSA-g3rq-g295-4j3m, PYSEC-2021-66    Regular Expression Denial of Service (ReDoS) in Jinja2
jinja2    2.4.1    GHSA-h5c8-rqwp-cp95, PYSEC-2026-1473  Jinja vulnerable to HTML attribute injection when passing user inpu...
jinja2    2.4.1    GHSA-h75v-3vvj-5mfj, PYSEC-2026-1474  Jinja vulnerable to HTML attribute injection when passing user inpu...
jinja2    2.4.1    GHSA-hj2j-77xm-mc5v, PYSEC-2019-220   Jinja2 sandbox escape vulnerability
jinja2    2.4.1    GHSA-q2x7-8rv6-6q7h, PYSEC-2026-1475  Jinja has a sandbox breakout through indirect reference to format m...
requests  2.31.0   GHSA-9hjg-9r4m-mvj7, PYSEC-2026-1872  Requests vulnerable to .netrc credentials leak via malicious URLs
requests  2.31.0   GHSA-9wx4-h78v-vm56, PYSEC-2026-1873  Requests `Session` object does not verify requests after making fir...
requests  2.31.0   GHSA-gc5v-m9x4-r6x2, PYSEC-2026-2275  Requests has Insecure Temp File Reuse in its extract_zipped_paths()...

Found 12 known vulnerability(ies) in 2 of 3 package(s).
```

## Tests

```bash
pip install pytest
pytest
```

The tests mock the HTTP calls, so they run offline. GitHub Actions runs them on Python 3.11, 3.12 and 3.13.

## Limitations

- Only PyPI packages are supported.
- Only pinned versions are checked.
- Results depend on what OSV has recorded; no result does not guarantee a package is safe.

## License

MIT
