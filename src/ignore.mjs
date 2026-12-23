/**
 * Canonical `.buildsitterignore` parser, matcher, and formatter.
 * Zero external dependencies. Shared identically by CLI, stdio MCP, probe, and GitHub Action.
 */

const RULE_ALIASES = {
  "supabase-rls-missing": "SUPA-RLS-0013",
  "supabase-open-table": "SUPA-RLS-0013",
  "supabase-rls-write-open": "SUPA-RLS-0024",
  "supabase-user-metadata": "SUPA-RLS-0015",
  "supabase-service-role-client": "SUPA-CLIENT-SERVICE-KEY",
  "stripe-webhook-unsigned": "STRIPE-RAW-BODY",
  "nextjs-route-no-auth": "NEXT-ROUTE-NO-AUTH",
  "nextjs-action-no-auth": "NEXT-ACTION-NO-AUTH",
  "secret-stripe-live": "SECRET-STRIPE-LIVE",
  "fastapi-docs-exposed": "PROBE-API-DOCS-EXPOSED",
  "cors-wildcard-credentials": "CORS-WILDCARD-CREDENTIALS",
};

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function normalizeRuleAlias(ruleId) {
  const clean = String(ruleId ?? "").trim();
  if (clean === "*") return "*";
  return RULE_ALIASES[clean.toLowerCase()] ?? clean.toUpperCase();
}

export function matchSimpleGlob(pattern, candidate) {
  const normPattern = String(pattern).trim().replace(/^\/+/, "");
  const normCandidate = String(candidate).trim().replace(/^\/+/, "");
  if (normPattern === "*" || normPattern === "**") return true;

  let rx = "^";
  for (let i = 0; i < normPattern.length; i += 1) {
    const ch = normPattern[i];
    if (ch === "*" && normPattern[i + 1] === "*") {
      rx += ".*";
      i += 1;
      if (normPattern[i + 1] === "/") i += 1;
    } else if (ch === "*") {
      rx += "[^/]*";
    } else if (ch === "?") {
      rx += "[^/]";
    } else {
      rx += escapeRegex(ch);
    }
  }
  rx += "$";
  try {
    return new RegExp(rx, "i").test(normCandidate);
  } catch {
    return normPattern.toLowerCase() === normCandidate.toLowerCase();
  }
}

export function parseBuildsitterIgnore(rawText) {
  if (!rawText || !String(rawText).trim()) return [];
  const entries = [];

  for (const rawLine of String(rawText).split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const hashIdx = trimmed.indexOf("#");
    const body = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).trim();
    const reason =
      (hashIdx >= 0 ? trimmed.slice(hashIdx + 1) : "Ignored in .buildsitterignore").trim() ||
      "Ignored in .buildsitterignore";

    const tokens = body.split(/\s+/).filter(Boolean);
    if (tokens.length < 2) continue;
    const [first, second] = tokens;

    if (/^osv:/i.test(first) && /^pkg:/i.test(second)) {
      entries.push({
        kind: "osv",
        ruleId: first.slice(4).toUpperCase(),
        target: second.slice(4).toLowerCase(),
        reason,
        rawLine: trimmed,
      });
    } else if (/^table:/i.test(second)) {
      entries.push({
        kind: "table",
        ruleId: normalizeRuleAlias(first),
        target: second.slice(6).toLowerCase().replace(/^public\./, ""),
        reason,
        rawLine: trimmed,
      });
    } else if (/^path:/i.test(second)) {
      entries.push({
        kind: "path",
        ruleId: normalizeRuleAlias(first),
        target: second.slice(5).toLowerCase(),
        reason,
        rawLine: trimmed,
      });
    } else {
      entries.push({
        kind: "file",
        ruleId: normalizeRuleAlias(first),
        target: second,
        reason,
        rawLine: trimmed,
      });
    }
  }
  return entries;
}

export function findInlineIgnoreReason(fileContent, ruleId, startLine) {
  if (!fileContent) return null;
  const lines = fileContent.split(/\r?\n/);
  const normRule = normalizeRuleAlias(ruleId);
  const indices = [];

  if (typeof startLine === "number" && startLine >= 1) {
    indices.push(startLine - 1);
    if (startLine >= 2) indices.push(startLine - 2);
  } else {
    for (let i = 0; i < Math.min(5, lines.length); i += 1) indices.push(i);
  }

  for (const idx of indices) {
    const line = lines[idx];
    if (!line) continue;
    const match = /(?:\/\/|#)\s*(?:buildsitter|buildrig)-ignore\s+([A-Za-z0-9_:*.-]+)\s*(?::\s*(.+))?$/i.exec(line.trim());
    if (!match) continue;
    const ignoredRule = normalizeRuleAlias(match[1]);
    if (ignoredRule === "*" || ignoredRule === normRule) {
      return (match[2] ?? "Inline buildsitter-ignore comment").trim();
    }
  }
  return null;
}

export function isFindingIgnored(finding, entries, fileContent) {
  const inline = findInlineIgnoreReason(fileContent, finding.ruleId, finding.line ?? undefined);
  if (inline) return { ignored: true, reason: `Inline buildsitter-ignore: ${inline}` };

  const normRule = normalizeRuleAlias(finding.ruleId);
  const advId = finding.advisoryRef?.id?.toUpperCase();
  const advPkg = finding.advisoryRef?.packageName?.toLowerCase();
  const related = new Set(
    [advId, ...(finding.advisoryRef?.relatedVulnIds ?? []).map((x) => x.toUpperCase())].filter(Boolean),
  );

  for (const entry of entries) {
    if (entry.kind === "osv") {
      if (advPkg && entry.target === advPkg && (entry.ruleId === "*" || related.has(entry.ruleId) || normRule === entry.ruleId)) {
        return { ignored: true, reason: `.buildsitterignore (${entry.reason})` };
      }
      continue;
    }
    if (entry.kind === "table") {
      if (entry.ruleId === "*" || entry.ruleId === normRule) {
        if (finding.tableName && finding.tableName.toLowerCase() === entry.target) {
          return { ignored: true, reason: `.buildsitterignore (${entry.reason})` };
        }
      }
      continue;
    }
    if (entry.kind === "file") {
      if ((entry.ruleId === "*" || entry.ruleId === normRule) && matchSimpleGlob(entry.target, finding.path)) {
        return { ignored: true, reason: `.buildsitterignore (${entry.reason})` };
      }
    }
  }
  return { ignored: false };
}

export function isLiveTargetIgnored(entries, kind, target, ruleId) {
  const normTarget = String(target).trim().toLowerCase().replace(/^public\./, "");
  const normRule = ruleId ? normalizeRuleAlias(ruleId) : null;
  for (const entry of entries) {
    if (entry.kind !== kind) continue;
    const ruleOk = !normRule || entry.ruleId === "*" || entry.ruleId === normRule;
    if (!ruleOk) continue;
    if (entry.target === normTarget || matchSimpleGlob(entry.target, normTarget)) {
      return { ignored: true, reason: entry.reason };
    }
  }
  return { ignored: false };
}

export function formatBuildsitterIgnoreLine({ ruleId, target, reason }) {
  const cleanRule = String(ruleId ?? "").trim().replace(/[\r\n#]+/g, "");
  const cleanTarget = String(target ?? "").trim().replace(/[\r\n#]+/g, "");
  const cleanReason = String(reason ?? "").trim().replace(/[\r\n]+/g, " ").slice(0, 180);

  if (!cleanRule || !cleanTarget) {
    throw new Error("Both ruleId and target are required to format a .buildsitterignore entry.");
  }
  if (!cleanReason || cleanReason.length < 3) {
    throw new Error("A human-confirmed reason (at least 3 characters) is required for every .buildsitterignore entry.");
  }

  if (/^osv:/i.test(cleanRule)) {
    const normalizedRuleId = `osv:${cleanRule.slice(4).toUpperCase()}`;
    const normalizedTarget = /^pkg:/i.test(cleanTarget)
      ? `pkg:${cleanTarget.slice(4).toLowerCase()}`
      : `pkg:${cleanTarget.toLowerCase()}`;
    return { line: `${normalizedRuleId} ${normalizedTarget} # ${cleanReason}`, normalizedRuleId, normalizedTarget, kind: "osv" };
  }
  if (/^table:/i.test(cleanTarget)) {
    const normalizedTarget = `table:${cleanTarget.slice(6).toLowerCase().replace(/^public\./, "")}`;
    return { line: `${cleanRule} ${normalizedTarget} # ${cleanReason}`, normalizedRuleId: cleanRule, normalizedTarget, kind: "table" };
  }
  if (/^path:/i.test(cleanTarget)) {
    const p = cleanTarget.slice(5).trim();
    const normalizedTarget = `path:${p.startsWith("/") ? p : `/${p}`}`;
    return { line: `${cleanRule} ${normalizedTarget} # ${cleanReason}`, normalizedRuleId: cleanRule, normalizedTarget, kind: "path" };
  }
  return { line: `${cleanRule} ${cleanTarget} # ${cleanReason}`, normalizedRuleId: cleanRule, normalizedTarget: cleanTarget, kind: "file" };
}
