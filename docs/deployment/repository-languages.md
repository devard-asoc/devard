# Repository languages

Projects shows a compact distribution of the languages in each repository. Open the project to see the full breakdown on Home. A manually supplied technology stack remains visible alongside this information. Language labels cannot establish which frameworks or services are deployed.

## Data sources

- A new or updated GitLab connection saves the names and percentages returned by the project's `/languages` endpoint. A successful source import refreshes this display metadata without resetting the connection revision. Statistics apply to the repository as reported by GitLab and may differ from a particular branch or historical commit.
- For a ZIP project, Devard estimates the percentage by adding the uncompressed sizes of recognized source files in the latest ZIP manifest. The estimate excludes unknown extensions and common generated and dependency files. It does not inspect the text of the files. If a linked repository has no usable GitLab distribution, a matching GitLab snapshot can supply this estimate. Snapshots from a different connection or an unrelated ZIP cannot supply the chart of a linked repository.
- When only language names are available, the UI lists the names without a chart. Only an explicit GitLab empty-repository flag together with no reported languages produces an empty-repository label. On a first commit, refreshing the GitLab connection or completing a source import updates this status.
- Viewing or searching the portfolio reads stored data. It never contacts GitLab or launches a scan.

## Upgrade from an earlier release

Apply Django migration `core.0054_repositoryconnection_language_percentages` before upgrading the API and fetcher. The new columns have backwards-compatible database defaults. In a Docker deployment, run the following once from the Docker host after the upgrade to populate existing records.

```sh
docker exec devard-api-1 python -m infra.production.entry manage refresh_project_languages --snapshots --gitlab
```

Use the actual API container name for the installation. Add `--project <project-uuid>` for a single project. Use only `--snapshots` for an offline refresh from stored manifests. The `--gitlab` option requests language statistics using each existing verified connection and checks project metadata for empty results. A failed request preserves previously cached values. The command prints aggregate counts and neither downloads repository archives nor schedules work.
