# Buildsitter Scanner (`v5.1.0`)

Formerly Buildrig, then Flightworthy. The `buildrig` command, `.buildrigignore` files, `buildrig-ignore` comments and the `buildrig-api-key` and `buildrig-api-url` Action inputs still work. The website is still at buildrig.app.

Open-source (`MIT`), zero-dependency, local-first deterministic security engine, live deployment verifier, SARIF 2.1.0 generator, zero-egress GitHub Action, and zero-token-burn local stdio MCP server for AI-built web and Python apps.

Website & Hosted Stateless API: https://buildrig.app
Agent Discovery: https://buildrig.app/llms.txt | https://buildrig.app/.well-known/mcp.json | https://buildrig.app/.well-known/openapi.json

## 1. Run Locally (Zero Source Egress, Zero Dependencies)

```bash
# Pinned non-interactive scan (Node 20+)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.1.0 check --json --include-patches

# 100% offline air-gapped scan
npx --yes github:hodgen-ai/buildsitter-scanner#v5.1.0 check --offline --json

# Apply ONLY safe non-DB patches atomically (exits 0 with pass_partial_safe when human-gated patches are skipped)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.1.0 apply --safe --json --with-post-steps

# Verify live production deployment (headers, CORS, /.env, FastAPI/Django/Flask, client JS secrets, honest Supabase table checks)
npx --yes github:hodgen-ai/buildsitter-scanner#v5.1.0 probe https://yourapp.com --root . --json

# Export SARIF 2.1.0 for GitHub Code Scanning
npx --yes github:hodgen-ai/buildsitter-scanner#v5.1.0 check --format sarif > buildsitter.sarif
```

## 2. Local Stdio MCP (Zero LLM Token Burn)

Reads `rootPath` directly from disk instead of serializing repository files into LLM context. Exposes strictly 4 tools: `check_repo`, `probe_live_url`, `get_rule_guide`, and `add_ignore_rule`.

```json
{
  "mcpServers": {
    "buildsitter": {
      "command": "npx",
      "args": ["--yes", "github:hodgen-ai/buildsitter-scanner#v5.1.0", "mcp"]
    }
  }
}
```

## 3. Zero-Egress GitHub Action (`hodgen-ai/buildsitter-scanner@v5`)

Runs 100% inside your own GitHub Actions runner with zero cloud source fetching:

```yaml
name: Buildsitter Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  buildsitter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Buildsitter Scanner
        id: buildsitter
        uses: hodgen-ai/buildsitter-scanner@v5
        with:
          sarif-file: buildsitter.sarif
          fail-on-block: "true"

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.buildsitter.outputs.sarif-file }}
```

## Exit Codes

- `0`: Pass (`pass` or `pass_partial_safe`)
- `1`: Block (Critical/High security finding or confirmed live exposure)
- `2`: Warning (`unverified_empty`, `auth_gated`, `needs_key`, or medium/low findings)
- `3`: Execution or input error (`GIT_STATE_MISMATCH`, `BASE_SHA256_MISMATCH`, invalid args, unreachable)

## Changed in 5.1.0

- Checks every package version it can read from your lockfiles, and says so when an advisory lookup fails or a file could not be read. The GitHub Action fails on an incomplete review unless `fail-on-block` is `"false"`.
- The GitHub Action now reads settings with hyphens in their names, such as `fail-on-block` and `sarif-file`. Version 5.0.0 ignored them.
- The default report file is `buildsitter.sarif`.

## License

MIT
