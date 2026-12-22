# Third-party components

Devard's terms do not replace the licenses of integrated scanners and services.
Notices for included third-party materials are preserved alongside them:

- scanners/adapters/checkov/LICENSE
- scanners/adapters/gitleaks/LICENSE
- scanners/adapters/osv/LICENSE
- scanners/adapters/semgrep/GitLab-rules-LICENSE
- scanners/adapters/semgrep/gosec-LICENSE
- scanners/adapters/syft/schemas/LICENSE
- scanners/adapters/trivy/LICENSE
- fixtures/reports/NOTICE.txt
- [MITRE CWE license](docs/cwe-catalog-license.txt) for the bundled definitions,
  selected mitigation excerpts and their Russian translations. See the
  [CWE terms of use](https://cwe.mitre.org/about/termsofuse.html).

The optional [NVD index](docs/deployment/finding-knowledge.md) uses data from
the NVD annual feeds but is not endorsed or certified by the NVD.

Dependencies are recorded in uv.lock, pnpm-lock.yaml, and requirements.production.txt.
Container images are recorded in infrastructure profiles and lock files.
This list is not a complete legal audit of dependencies.

CodeQL CLI, SonarQube, and other external products are used under their own terms.
A Devard integration does not grant additional rights to these products.
