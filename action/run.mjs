#!/usr/bin/env node
/**
 * Buildsitter Zero-Egress GitHub Action Runner (Node 20+, zero external dependencies).
 * Executes packages/engine 100% inside the caller's GitHub Actions runner:
 * - Writes SARIF 2.1.0 for GitHub Code Scanning
 * - Emits native PR diff annotations (::error / ::warning) and $GITHUB_STEP_SUMMARY
 * - Optionally sends ONLY zero-source metadata (finding counts, probeHints, ignoredCount)
 *   to Buildsitter Calm Inbox when metadata-webhook=true.
 */
import fs from "node:fs";
import path from "node:path";
import { checkLocalRepo, probeLiveUrl, toSarif210 } from "../src/index.mjs";

function input(name, fallback = "") {
  // GitHub keeps the hyphens: `fail-on-block` arrives as INPUT_FAIL-ON-BLOCK.
  const key = `INPUT_${name.toUpperCase()}`;
  const val = process.env[key] || process.env[key.replace(/[^A-Z0-9]/g, "_")];
  return val ? val.trim() : fallback;
}

function escapeAnnotation(msg) {
  return String(msg ?? "").replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function setOutput(key, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  fs.appendFileSync(outFile, `${key}=${String(value)}\n`, "utf8");
}

export async function runBuildsitterAction(overrides = {}) {
  const rootPath = path.resolve(overrides.path ?? input("path", "."));
  const sarifPath = path.resolve(overrides.sarifFile ?? input("sarif-file", "buildsitter.sarif"));
  const offline = (overrides.offline ?? input("offline", "false")) === "true" || overrides.offline === true;
  const failOnBlock = (overrides.failOnBlock ?? input("fail-on-block", "true")) !== "false" && overrides.failOnBlock !== false;
  const liveUrl = overrides.liveUrl ?? input("live-url", "");
  const metadataWebhook = (overrides.metadataWebhook ?? input("metadata-webhook", "false")) === "true" || overrides.metadataWebhook === true;
  const apiKey = overrides.apiKey ?? (input("buildrig-api-key") || input("buildsitter-api-key"));
  const apiUrl = (overrides.apiUrl ?? (input("buildrig-api-url") || input("buildsitter-api-url", "https://buildrig.app"))).replace(/\/+$/, "");

  const check = await checkLocalRepo({
    rootPath,
    repoName: process.env.GITHUB_REPOSITORY || path.basename(rootPath),
    includePatches: true,
    offline,
    fetchImpl: overrides.fetchImpl,
  });

  // 1. Write SARIF 2.1.0 report
  const sarif = toSarif210(check, "5.1.0");
  fs.mkdirSync(path.dirname(sarifPath), { recursive: true });
  fs.writeFileSync(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, "utf8");

  // 2. Emit native GitHub Actions PR diff annotations
  for (const f of check.findings) {
    const level = f.severity === "critical" || f.severity === "high" ? "error" : "warning";
    const linePart = f.line ? `,line=${f.line}` : "";
    console.log(`::${level} file=${f.path}${linePart},title=Buildsitter ${f.ruleId}::${escapeAnnotation(f.message)}`);
  }

  // 3. Optional live URL verification using local probeHints
  let probe = null;
  if (liveUrl) {
    probe = await probeLiveUrl(liveUrl, {
      rootPath,
      supabaseUrl: check.probeHints.supabaseUrl ?? undefined,
      tables: check.probeHints.tables,
      rlsConfirmedTables: check.probeHints.rlsConfirmedTables,
      fetchImpl: overrides.fetchImpl,
      skipDnsCheck: overrides.skipDnsCheck,
    });
  }

  // 4. Optional zero-egress metadata-only webhook (Catch #5: ZERO source code sent!)
  let webhookStatus = null;
  if (metadataWebhook && apiKey) {
    const metaPayload = {
      repoFullName: process.env.GITHUB_REPOSITORY || check.repoName,
      branch: check.git?.branch || process.env.GITHUB_REF_NAME || "main",
      commitSha: check.git?.commitSha || process.env.GITHUB_SHA || null,
      verdict: check.verdict,
      filesScanned: check.filesScanned,
      packagesChecked: check.packagesChecked,
      ignoredCount: check.ignoredCount,
      findingsSummary: check.findings.map((f) => ({
        findingId: f.findingId,
        ruleId: f.ruleId,
        severity: f.severity,
        category: f.category,
      })),
      probeHints: check.probeHints,
      ...(liveUrl ? { liveUrl } : {}),
    };

    try {
      const fetchFn = overrides.fetchImpl ?? fetch;
      const res = await fetchFn(`${apiUrl}/api/v1/ci-webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify(metaPayload),
      });
      webhookStatus = res.status;
    } catch {
      webhookStatus = 0;
    }
  }

  // 5. Write GitHub Job Summary markdown
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    const lines = [
      `## Buildsitter Zero-Egress Security Check (${check.verdict.toUpperCase()})`,
      "",
      `- Read ${check.filesScanned}/${check.fileCoverage?.listed ?? "?"} local files in ${check.durationMs} ms (${check.coverageStatus}).`,
      `- Checked ${check.packagesChecked}/${check.packagesListed} package versions (${check.advisoryStatus}).`,
      `- **Findings:** ${check.findings.length} active | **Ignored (.buildsitterignore):** ${check.ignoredCount}`,
      `- **SARIF 2.1.0:** \`${path.basename(sarifPath)}\``,
      ...(probe ? [`- **Live URL Probe (${probe.url}):** \`${probe.probeState}\` (${probe.verdict.toUpperCase()})`] : []),
      "",
    ];
    if (check.findings.length > 0) {
      lines.push("| Severity | Rule | Path | Human Approval |");
      lines.push("| --- | --- | --- | --- |");
      for (const f of check.findings.slice(0, 20)) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${f.path}${f.line ? `:${f.line}` : ""}\` | ${f.requiresHumanApproval ? "Required" : "Safe Auto-Apply"} |`);
      }
    }
    fs.appendFileSync(summaryFile, `${lines.join("\n")}\n`, "utf8");
  }

  setOutput("verdict", check.verdict);
  setOutput("exit-code", check.exitCode);
  setOutput("findings-count", check.findings.length);
  setOutput("ignored-count", check.ignoredCount);
  setOutput("sarif-file", sarifPath);

  const shouldFail = failOnBlock && (check.coverageStatus === "incomplete" || check.exitCode === 1 || probe?.exitCode === 1);
  return { check, probe, sarifPath, webhookStatus, shouldFail };
}

if (process.argv[1] && path.resolve(process.argv[1]).endsWith(path.join("action", "run.mjs"))) {
  runBuildsitterAction()
    .then((res) => {
      if (res.shouldFail) process.exit(1);
    })
    .catch((err) => {
      console.error(`::error::Buildsitter Action failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(3);
    });
}
