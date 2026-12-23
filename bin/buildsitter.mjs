#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  applyLocalPatches,
  checkLocalRepo,
  discoverLocalRepos,
  formatBuildsitterIgnoreLine,
  getRuleGuide,
  listRuleGuides,
  probeLiveUrl,
  startStdioMcpServer,
  toSarif210,
} from "../src/index.mjs";

const VERSION = "5.1.0";

function printHelp() {
  console.log(`Buildsitter CLI v${VERSION} (MIT) - Local-first deterministic security & live verification

Commands:
  buildsitter check [path] [flags]        Scan local repo (offline static + optional OSV runtime CVEs)
    --json                             Emit compact JSON output
    --format text|json|sarif           Output format (default: text)
    --include-patches                  Include deterministic line-anchored patches (default: true)
    --no-patches                       Omit patches array
    --max-patches <n>                  Cap returned patches (default: 20)
    --offline                          Skip OSV.dev network calls (100% air-gapped)
    --verbose-network                  Log narrow outbound OSV package tuple requests to stderr

  buildsitter apply [patchId...] [flags]  Apply deterministic patches atomically (defaults to --dry-run)
    --safe                             Apply all autoApplySafe=true patches (skips human-gated cleanly, exit 0)
    --write                            Write explicit <patchId> edits to disk (implies human approval)
    --dry-run                          Preview changes without touching disk
    --expect-sha <shortSha>            Abort with exit 3 (GIT_STATE_MISMATCH) if HEAD mismatches
    --expect-branch <branch>           Abort with exit 3 (GIT_STATE_MISMATCH) if branch mismatches
    --with-post-steps                  Run allowlisted lockfile refresh after dependency bumps
    --root <path>                      Target repository root (default: cwd)
    --json                             Emit JSON apply summary

  buildsitter probe <url> [flags]         Read-only live URL verification (headers, CORS, secrets, Supabase)
    --root <path>                      Auto-read local migrations and .buildsitterignore
    --key <publishableKey>             Optional public anon/publishable key (never service_role)
    --auth-gated                       Treat clean login-protected app as passing (exit 0)
    --json                             Emit JSON probe output

  buildsitter ignore <ruleId> <target> --reason "<reason>" [--root <path>]
                                       Append a canonical line to .buildsitterignore (human approval required)

  buildsitter repos [--active 30d] [--dir <path>] [--gh] [--json]
                                       List recently active local or gh repositories before installing GitHub App

  buildsitter hook install|uninstall [--root <path>]
                                       Install/remove lightweight <3s offline git pre-push hook

  buildsitter rules [ruleId] [--json]     List rule IDs or print a compact remediation guide
  buildsitter mcp                         Start zero-token-burn local stdio MCP server (4 tools)

Exit codes:
  0 = pass (or apply --safe partial pass)
  1 = block (Critical/High security finding or confirmed live exposure)
  2 = warn (unverified_empty, auth_gated, needs_key, or medium/low findings)
  3 = error (invalid args, git drift, sha/hunk mismatch, unreachable)`);
}

function getFlagValue(args, name) {
  const idx = args.indexOf(name);
  if (idx < 0 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function hasFlag(args, name) {
  return args.includes(name);
}

function positionalArgs(args, valueFlags = []) {
  const valueSet = new Set(valueFlags);
  const out = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (valueSet.has(a)) {
      i += 1;
      continue;
    }
    if (a.startsWith("--")) continue;
    out.push(a);
  }
  return out;
}

function installPrePushHook(rootDir, uninstall = false) {
  const absRoot = path.resolve(rootDir);
  const gitHooksDir = path.join(absRoot, ".git", "hooks");
  if (!fs.existsSync(gitHooksDir)) {
    throw new Error(`No .git/hooks directory found at ${absRoot}. Run inside a git repository.`);
  }
  const hookPath = path.join(gitHooksDir, "pre-push");
  const marker = "# buildsitter-pre-push-hook";
  const isOurs = () => /^# (?:buildsitter|buildrig)-pre-push-hook$/m.test(fs.readFileSync(hookPath, "utf8"));

  if (uninstall) {
    if (fs.existsSync(hookPath) && isOurs()) {
      fs.unlinkSync(hookPath);
      return { action: "uninstalled", hookPath };
    }
    return { action: "not_installed", hookPath };
  }

  if (fs.existsSync(hookPath) && !isOurs()) {
    throw new Error(`Existing pre-push hook found at ${hookPath}. Add 'buildsitter check --offline' manually to avoid overwriting.`);
  }

  const script = `#!/usr/bin/env sh
${marker}
# Runs offline static Buildsitter security checks (<3s). Bypass anytime with standard: git push --no-verify
buildsitter check --offline
`;
  fs.writeFileSync(hookPath, script, { mode: 0o755 });
  return { action: "installed", hookPath };
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    process.exit(0);
  }

  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(VERSION);
    process.exit(0);
  }

  const rest = argv.slice(1);

  if (cmd === "mcp") {
    startStdioMcpServer();
    return;
  }

  if (cmd === "check") {
    const pos = positionalArgs(rest, ["--format", "--max-patches"]);
    const targetPath = pos[0] || process.cwd();
    const format = hasFlag(rest, "--json") ? "json" : (getFlagValue(rest, "--format") || "text").toLowerCase();
    const includePatches = !hasFlag(rest, "--no-patches");
    const maxPatchesRaw = getFlagValue(rest, "--max-patches");
    const maxPatches = maxPatchesRaw ? Number.parseInt(maxPatchesRaw, 10) : 20;
    const offline = hasFlag(rest, "--offline");
    const verboseNetwork = hasFlag(rest, "--verbose-network");

    const res = await checkLocalRepo({
      rootPath: targetPath,
      includePatches,
      maxPatches: Number.isFinite(maxPatches) ? maxPatches : 20,
      offline,
      verboseNetwork,
    });

    if (format === "sarif") {
      console.log(JSON.stringify(toSarif210(res, VERSION), null, 2));
    } else if (format === "json") {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `Buildsitter v${VERSION} | ${res.repoName} | ${res.verdict.toUpperCase()} | ${res.filesScanned}/${res.fileCoverage?.listed ?? "?"} files, ${res.packagesChecked}/${res.packagesListed} package versions (${res.advisoryStatus}, ${res.durationMs}ms)`,
      );
      if (res.coverageStatus === "incomplete") console.error("Incomplete review. Check file sizes, links, read permissions and advisory access.");
      if (res.findings.length === 0) {
        console.log("  0 security findings.");
      } else {
        for (const f of res.findings) {
          console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.path}${f.line ? `:${f.line}` : ""}`);
          console.log(`    ${f.message}`);
          if (f.patchId) {
            console.log(
              `    patchId: ${f.patchId} (${f.autoApplySafe ? "autoApplySafe" : "requiresHumanApproval"})`,
            );
          }
        }
      }
    }
    process.exit(res.exitCode);
  }

  if (cmd === "apply") {
    const pos = positionalArgs(rest, ["--expect-sha", "--expect-branch", "--root"]);
    const safe = hasFlag(rest, "--safe");
    const explicitWrite = hasFlag(rest, "--write");
    const explicitDryRun = hasFlag(rest, "--dry-run");
    const dryRun = explicitDryRun ? true : !(safe || explicitWrite);
    const jsonOut = hasFlag(rest, "--json");

    const res = await applyLocalPatches({
      rootPath: getFlagValue(rest, "--root") || process.cwd(),
      patchIds: pos,
      safe,
      dryRun,
      expectSha: getFlagValue(rest, "--expect-sha"),
      expectBranch: getFlagValue(rest, "--expect-branch"),
      withPostSteps: hasFlag(rest, "--with-post-steps"),
      offline: !hasFlag(rest, "--online"),
    });

    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.error === "GIT_STATE_MISMATCH") {
      console.error(`GIT_STATE_MISMATCH: expected ${JSON.stringify(res.expected)}, actual ${JSON.stringify(res.actual)}`);
      console.error(`Next step: ${res.nextStep}`);
    } else {
      console.log(
        `Buildsitter apply (${res.dryRun ? "dry-run" : res.verdict}): ${res.applied.length} applied, ${res.skippedHumanApproval.length} skipped (human approval), ${res.failed.length} failed.`,
      );
    }
    process.exit(res.exitCode);
  }

  if (cmd === "probe") {
    const pos = positionalArgs(rest, ["--root", "--key"]);
    const url = pos[0];
    if (!url) {
      console.error("Usage: buildsitter probe <https://yourapp.com> [--root .] [--json]");
      process.exit(3);
    }
    const res = await probeLiveUrl(url, {
      rootPath: getFlagValue(rest, "--root") || undefined,
      supabasePublishableKey: getFlagValue(rest, "--key") || undefined,
      authGatedExpected: hasFlag(rest, "--auth-gated"),
    });
    if (hasFlag(rest, "--json")) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Buildsitter Live Probe | ${res.url} | ${res.probeState} (${res.verdict.toUpperCase()})`);
      if (res.missingHeaders.length > 0) console.log(`  Missing headers: ${res.missingHeaders.join(", ")}`);
      if (res.exposedPaths.length > 0) console.log(`  Exposed paths: ${res.exposedPaths.join(", ")}`);
      if (res.leakedBundleSecrets.length > 0) console.log(`  Leaked bundle secrets: ${res.leakedBundleSecrets.length}`);
      if (res.corsIssues.length > 0) console.log(`  CORS issues: ${res.corsIssues.length}`);
      if (res.debugExposures.length > 0) console.log(`  Debug exposures: ${res.debugExposures.length}`);
      for (const t of res.exposedTables) {
        console.log(`  Table ${t.table}: ${t.status}${t.note ? ` (${t.note})` : ""}`);
      }
    }
    process.exit(res.exitCode);
  }

  if (cmd === "ignore") {
    const pos = positionalArgs(rest, ["--reason", "--root"]);
    const [ruleId, target] = pos;
    const reason = getFlagValue(rest, "--reason");
    const rootDir = path.resolve(getFlagValue(rest, "--root") || process.cwd());
    if (!ruleId || !target || !reason) {
      console.error('Usage: buildsitter ignore <ruleId> <target> --reason "<human-confirmed reason>"');
      process.exit(3);
    }
    const formatted = formatBuildsitterIgnoreLine({ ruleId, target, reason });
    const ignorePath = path.join(rootDir, ".buildsitterignore");
    const existing = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, "utf8") : "";
    const prefix = existing && !existing.endsWith("\n") ? "\n" : "";
    fs.writeFileSync(ignorePath, `${existing}${prefix}${formatted.line}\n`, "utf8");
    console.log(`Appended to ${ignorePath}:\n  ${formatted.line}`);
    process.exit(0);
  }

  if (cmd === "repos") {
    const activeRaw = getFlagValue(rest, "--active") || "30d";
    const activeDays = Number.parseInt(activeRaw.replace(/d$/i, ""), 10);
    const baseDir = getFlagValue(rest, "--dir") || process.cwd();
    const list = discoverLocalRepos({
      baseDir,
      activeDays: Number.isFinite(activeDays) ? activeDays : 30,
      includeGh: hasFlag(rest, "--gh"),
    });
    if (hasFlag(rest, "--json")) {
      console.log(JSON.stringify({ repos: list }, null, 2));
    } else {
      console.log(`Found ${list.length} active repo(s) (last ${Number.isFinite(activeDays) ? activeDays : 30}d):`);
      for (const r of list) {
        console.log(`  ${r.name} (${r.language || "unknown"}) ${r.pushedAt ? `- ${r.pushedAt.slice(0, 10)}` : ""}`);
      }
    }
    process.exit(0);
  }

  if (cmd === "hook") {
    const sub = rest[0];
    const rootDir = getFlagValue(rest, "--root") || process.cwd();
    if (sub !== "install" && sub !== "uninstall") {
      console.error("Usage: buildsitter hook install|uninstall [--root <path>]");
      process.exit(3);
    }
    const out = installPrePushHook(rootDir, sub === "uninstall");
    console.log(`Pre-push hook ${out.action}: ${out.hookPath}`);
    process.exit(0);
  }

  if (cmd === "rules") {
    const pos = positionalArgs(rest);
    const id = pos[0];
    if (!id) {
      const all = listRuleGuides();
      if (hasFlag(rest, "--json")) console.log(JSON.stringify({ rules: all }, null, 2));
      else for (const r of all) console.log(`  ${r.ruleId} [${r.severity}] ${r.title}`);
      process.exit(0);
    }
    const guide = getRuleGuide(id);
    if (!guide) {
      console.error(`Rule '${id}' not found.`);
      process.exit(3);
    }
    console.log(JSON.stringify(guide, null, 2));
    process.exit(0);
  }

  console.error(`Unknown command '${cmd}'. Run 'buildsitter --help'.`);
  process.exit(3);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(3);
});
