import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { checkLocalRepo, EMPTY_FILE_SHA256, sha256Hex } from "./scanner.mjs";
import { readGitState } from "./walker.mjs";

const ALLOWLISTED_POST_STEPS = [
  { match: "pnpm-lock.yaml", cmd: "pnpm", args: ["install", "--lockfile-only"] },
  { match: "package-lock.json", cmd: "npm", args: ["install", "--package-lock-only"] },
  { match: "uv.lock", cmd: "uv", args: ["lock"] },
  { match: "poetry.lock", cmd: "poetry", args: ["lock", "--no-update"] },
];

/**
 * Atomic, seek-safe patch applier implementing V5 contracts & Round-4 catches:
 * - Defaults to dryRun: true unless safe: true or explicit patchId is passed with write intent.
 * - Catch #3: `--safe` filters batch patches to `autoApplySafe === true`; targeting an explicit
 *   `<patchId>` means the operator explicitly approved that patch (never silently skipped!).
 * - `--expect-sha` / `--expect-branch` drift check -> exitCode 3 with GIT_STATE_MISMATCH diagnostics.
 * - Never rejects `git.dirty === true` unless an actual target file `baseSha256` or hunk fails.
 * - Reverse-line atomic writes with overlap detection and `new_file` collision guard.
 * - Mixed batch `--safe` returns exitCode 0 (`verdict: "pass_partial_safe"`) when safe patches succeed
 *   and human-gated patches are cleanly skipped (prevents agent retry loops!).
 */
/**
 * @param {object} [options]
 * @param {string} [options.rootPath]
 * @param {string[]} [options.patchIds]
 * @param {boolean} [options.safe]
 * @param {boolean} [options.dryRun]
 * @param {string | null} [options.expectSha]
 * @param {string | null} [options.expectBranch]
 * @param {boolean} [options.withPostSteps]
 * @param {boolean} [options.offline]
 */
export async function applyLocalPatches({
  rootPath = process.cwd(),
  patchIds = [],
  safe = false,
  dryRun = true,
  expectSha = null,
  expectBranch = null,
  withPostSteps = false,
  offline = true,
} = {}) {
  const absRoot = path.resolve(rootPath || process.cwd());
  const git = readGitState(absRoot);

  // Git drift check (only on explicit --expect-sha or --expect-branch; uncommitted dirty state alone is allowed!)
  if (expectSha || expectBranch) {
    const shaMismatch = expectSha && (!git?.shortSha || !git.commitSha.startsWith(expectSha));
    const branchMismatch = expectBranch && (!git?.branch || git.branch !== expectBranch);
    if (shaMismatch || branchMismatch) {
      return {
        verdict: "error",
        exitCode: 3,
        error: "GIT_STATE_MISMATCH",
        expected: {
          ...(expectBranch ? { branch: expectBranch } : {}),
          ...(expectSha ? { shortSha: expectSha } : {}),
        },
        actual: git ?? { branch: null, shortSha: null, dirty: false },
        nextStep: git?.branch
          ? `Switch to ${expectBranch || "the expected branch"} or run 'buildsitter check --json --include-patches' on ${git.branch}.`
          : "Initialize or checkout the expected git commit before applying patches.",
      };
    }
  }

  // Recompute fresh deterministic patches (maxPatches: 100 so --safe never truncates at 20!)
  const scan = await checkLocalRepo({
    rootPath: absRoot,
    includePatches: true,
    maxPatches: 100,
    offline,
  });

  if (scan.coverageStatus === "incomplete") {
    return { verdict: "error", exitCode: 3, error: "Incomplete scan. No changes applied.", applied: [], failed: [], skippedHumanApproval: [] };
  }

  const explicitTargetSet = new Set(patchIds.filter(Boolean));
  const hasExplicitTargets = explicitTargetSet.size > 0;

  const selected = [];
  const skippedHumanApproval = [];
  const failed = [];

  for (const patch of scan.patches) {
    if (hasExplicitTargets) {
      if (!explicitTargetSet.has(patch.patchId)) continue;
      // Catch #3: explicit <patchId> means operator explicitly approved it
      selected.push(patch);
    } else if (safe) {
      if (patch.autoApplySafe && !patch.requiresHumanApproval) {
        selected.push(patch);
      } else {
        skippedHumanApproval.push({
          patchId: patch.patchId,
          path: patch.path,
          reason: "requires_human_approval",
        });
      }
    } else {
      selected.push(patch);
    }
  }

  if (hasExplicitTargets) {
    for (const reqId of explicitTargetSet) {
      if (!selected.some((p) => p.patchId === reqId)) {
        failed.push({ patchId: reqId, path: "", error: "PATCH_ID_NOT_FOUND" });
      }
    }
  }

  // Group edits by target file for atomic multi-hunk writes
  const byPath = new Map();
  for (const patch of selected) {
    const list = byPath.get(patch.path) ?? [];
    list.push(patch);
    byPath.set(patch.path, list);
  }

  const applied = [];
  const touchedPaths = new Set();

  for (const [relPath, patchGroup] of byPath.entries()) {
    const absTarget = path.resolve(absRoot, relPath);
    if (!absTarget.startsWith(absRoot + path.sep) && absTarget !== absRoot) {
      for (const p of patchGroup) {
        failed.push({ patchId: p.patchId, path: relPath, error: "PATH_TRAVERSAL_BLOCKED" });
      }
      continue;
    }

    const firstFormat = patchGroup[0].format;

    if (firstFormat === "new_file") {
      const patch = patchGroup[0];
      if (patch.baseSha256 !== EMPTY_FILE_SHA256) {
        failed.push({ patchId: patch.patchId, path: relPath, error: "INVALID_NEW_FILE_SHA256" });
        continue;
      }
      if (fs.existsSync(absTarget)) {
        failed.push({ patchId: patch.patchId, path: relPath, error: "TARGET_FILE_ALREADY_EXISTS" });
        continue;
      }
      const nextContent = patch.hunks.map((h) => h.replace).join("\n");
      if (!dryRun) {
        fs.mkdirSync(path.dirname(absTarget), { recursive: true });
        fs.writeFileSync(absTarget, nextContent, "utf8");
      }
      applied.push({ patchId: patch.patchId, path: relPath, format: "new_file", dryRun });
      touchedPaths.add(relPath);
      continue;
    }

    if (firstFormat === "delete") {
      const patch = patchGroup[0];
      if (!fs.existsSync(absTarget)) {
        failed.push({ patchId: patch.patchId, path: relPath, error: "TARGET_FILE_MISSING" });
        continue;
      }
      const diskContent = fs.readFileSync(absTarget, "utf8");
      if (sha256Hex(diskContent) !== patch.baseSha256) {
        failed.push({ patchId: patch.patchId, path: relPath, error: "BASE_SHA256_MISMATCH" });
        continue;
      }
      if (!dryRun) fs.unlinkSync(absTarget);
      applied.push({ patchId: patch.patchId, path: relPath, format: "delete", dryRun });
      touchedPaths.add(relPath);
      continue;
    }

    // "edit": verify baseSha256 once, check overlaps, sort hunks in reverse line order, apply in memory, write atomically
    if (!fs.existsSync(absTarget)) {
      for (const p of patchGroup) {
        failed.push({ patchId: p.patchId, path: relPath, error: "TARGET_FILE_MISSING" });
      }
      continue;
    }

    const diskContent = fs.readFileSync(absTarget, "utf8");
    const diskSha = sha256Hex(diskContent);
    const shaMismatch = patchGroup.some((p) => p.baseSha256 !== diskSha);
    if (shaMismatch) {
      for (const p of patchGroup) {
        failed.push({ patchId: p.patchId, path: relPath, error: "BASE_SHA256_MISMATCH" });
      }
      continue;
    }

    const allHunks = [];
    for (const p of patchGroup) {
      for (const h of p.hunks) {
        allHunks.push({ ...h, patchId: p.patchId });
      }
    }

    // Check overlapping line ranges
    const asc = [...allHunks].sort((a, b) => a.startLine - b.startLine || a.endLine - b.endLine);
    let overlap = false;
    for (let i = 1; i < asc.length; i += 1) {
      if (asc[i].startLine <= asc[i - 1].endLine) {
        overlap = true;
        break;
      }
    }
    if (overlap) {
      for (const p of patchGroup) {
        failed.push({ patchId: p.patchId, path: relPath, error: "OVERLAPPING_HUNK_RANGES" });
      }
      continue;
    }

    const lines = diskContent.split("\n");
    const desc = [...allHunks].sort((a, b) => b.startLine - a.startLine);
    let hunkError = null;
    for (const h of desc) {
      const startIdx = h.startLine - 1;
      const endIdx = h.endLine - 1;
      if (startIdx < 0 || endIdx >= lines.length) {
        hunkError = "HUNK_LINE_OUT_OF_RANGE";
        break;
      }
      const sliceText = lines.slice(startIdx, endIdx + 1).join("\n");
      if (sliceText !== h.find) {
        hunkError = "HUNK_FIND_MISMATCH";
        break;
      }
      const replacementLines = h.replace.split("\n");
      lines.splice(startIdx, endIdx - startIdx + 1, ...replacementLines);
    }

    if (hunkError) {
      for (const p of patchGroup) {
        failed.push({ patchId: p.patchId, path: relPath, error: hunkError });
      }
      continue;
    }

    const nextContent = lines.join("\n");
    if (!dryRun) {
      const tmp = `${absTarget}.buildsitter.tmp.${process.pid}`;
      fs.writeFileSync(tmp, nextContent, "utf8");
      fs.renameSync(tmp, absTarget);
    }
    for (const p of patchGroup) {
      applied.push({ patchId: p.patchId, path: relPath, format: "edit", dryRun });
    }
    touchedPaths.add(relPath);
  }

  // Optional allowlisted lockfile refresh post-steps (strictly off by default)
  const postStepsRun = [];
  if (withPostSteps && !dryRun && failed.length === 0) {
    const touchedDepManifest = Array.from(touchedPaths).some((p) =>
      /(^|\/)(package\.json|pyproject\.toml|requirements.*\.txt)$/i.test(p),
    );
    if (touchedDepManifest) {
      for (const step of ALLOWLISTED_POST_STEPS) {
        if (fs.existsSync(path.join(absRoot, step.match))) {
          try {
            execFileSync(step.cmd, step.args, { cwd: absRoot, stdio: "ignore", timeout: 30_000 });
            postStepsRun.push({ command: `${step.cmd} ${step.args.join(" ")}`, status: "ok" });
          } catch {
            postStepsRun.push({ command: `${step.cmd} ${step.args.join(" ")}`, status: "failed" });
          }
          break;
        }
      }
    }
  }

  if (failed.length > 0) {
    return {
      verdict: "error",
      exitCode: 3,
      dryRun,
      git,
      applied,
      skippedHumanApproval,
      unpatchableCriticalFindingIds: scan.unpatchableCriticalFindingIds,
      failed,
      postStepsRun,
    };
  }

  const verdict = dryRun
    ? "dry_run"
    : skippedHumanApproval.length > 0 || scan.unpatchableCriticalFindingIds.length > 0
      ? "pass_partial_safe"
      : "pass";

  return {
    verdict,
    exitCode: 0,
    dryRun,
    git,
    applied,
    skippedHumanApproval,
    unpatchableCriticalFindingIds: scan.unpatchableCriticalFindingIds,
    failed: [],
    postStepsRun,
  };
}
