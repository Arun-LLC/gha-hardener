# gha-hardener

[![CI](https://github.com/Arun-LLC/gha-hardener/actions/workflows/ci.yml/badge.svg)](https://github.com/Arun-LLC/gha-hardener/actions/workflows/ci.yml)

Static security & reliability linter for **GitHub Actions** workflows (`.github/workflows/*.yml`).

## Checks Included
- Missing top-level `permissions:` or dangerous `permissions: write-all`
- Unsafe `pull_request_target` checkout of untrusted PR head (`github.event.pull_request.head.*`)
- `${{ github.event.* }}` expression injection inside `run:` shell scripts
- Mutable `@main` / `@master` / `@HEAD` references in `uses:`
- Jobs missing `timeout-minutes`

## Quickstart

```bash
pip install git+https://github.com/Arun-LLC/gha-hardener.git
gha-hardener scan . --strict
```

Guard every GitHub PR automatically with **[PR Guard AI by Arun LLC](https://mcp.arunkhatua.me/)**.
