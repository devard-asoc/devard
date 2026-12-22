# Offline references in Findings

Open a finding and expand its reference section. Devard separates scanner evidence from public descriptions, potential impact and mitigation guidance. A CWE category describes a class of problems. The access conditions in a CVSS vector describe the published assessment. Neither proves reachability or the presence of that condition in a specific deployment.

## How sources are selected

- Exact CWE identifiers select definitions and selected consequences and mitigations from [MITRE CWE](https://cwe.mitre.org/data/downloads.html). The packaged catalog includes its license. Reviewed Russian excerpts appear with their English source text. The English definition remains available when a translation is missing or from a different release.
- A dependency advisory or alias with an exact CVE ID links to the [NVD](https://nvd.nist.gov/) and [CVE Program](https://www.cve.org/). If installed, the local NVD index supplies a short English excerpt when available, mapped CWEs and validated CVSS v3 or v4 metrics. [FIRST](https://www.first.org/cvss/) defines the metrics. The date in the card is the publication record's last modification date.
- Recognized GHSA and OSV identifiers link to their respective databases. Selected CWEs link to [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/). Secret handling and a small set of Docker and AWS configuration checks have separate documentation links.
- Unknown identifiers leave the section empty or show verified source links. Devard does not infer the class from a title, file path or partial rule name. Public descriptions do not affect severity, the recorded report or the gate decision.

The API reads packaged files and a local SQLite snapshot on demand, including for historical findings. No repository data or finding IDs are sent to a feed. Following an external reference in the browser contacts that publisher.

## Refresh the optional NVD index

Use the application Python environment on a maintenance host with a writable staging directory. The downloader uses [NVD 2.0 annual feeds](https://nvd.nist.gov/vuln/data-feeds), supports the operator's HTTPS proxy and checks lengths and SHA-256 against each feed's metadata.

```sh
python -m integrations.advisories.nvd --directory .local/advisories
```

The default range starts at 2002 and ends in the current UTC year. Use `--start-year` and `--end-year` for a partial refresh. Start with a copy of the current index when refreshing selected years. Other years are preserved. For an offline build, add `--from-dir /path/to/feeds` with matching `nvdcve-2.0-YYYY.meta` and `nvdcve-2.0-YYYY.json.gz` files. The importer builds a temporary database and atomically replaces the index only after validation. Keep room for both copies and the compressed feed.

In development, the default path is `.local/advisories/nvd.sqlite`. For a Docker API with `/runtime/runtime.json`, use `/runtime/advisories/nvd.sqlite`. An explicit `APPSEC_ADVISORY_CACHE` directory overrides either default. Use the host side of the read-only mount to publish the snapshot. Retain the previous file, copy the new file under a temporary name on the same filesystem, grant the API account read access and rename it to `nvd.sqlite`. Repeat with the previous copy to roll back. Do not edit a published database in place. The index is an operator-maintained snapshot and is not included in Git or release archives.

To check the packaged MITRE catalog, run `python infra/ops/build_cwe_catalog.py --check` or add `--archive /path/to/cwe.zip` to use a local archive. Updating a release requires reviewing the pinned hash, license, excerpt selection and translation version before rebuilding the API.
