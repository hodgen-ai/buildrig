import crypto from "node:crypto";
import { isFindingIgnored, parseBuildrigIgnore } from "./ignore.mjs";
import { walkLocalRepo } from "./walker.mjs";

export const EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export function sha256Hex(content) {
  return crypto.createHash("sha256").update(String(content), "utf8").digest("hex");
}

/**
 * Catch #2: Timestamp-free deterministic patchId hashed strictly from (ruleId, semanticTarget)
 * so patchId stays identical between check_repo and apply runs.
 */
export function computeDeterministicPatchId(ruleId, semanticTarget) {
  const normRule = String(ruleId).trim().toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
  const normTarget = String(semanticTarget).trim().toLowerCase();
  const shortHash = sha256Hex(`${normRule}::${normTarget}`).slice(0, 6);
  const targetSlug = normTarget.replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 24);
  return `${normRule.slice(0, 20)}_${targetSlug || "patch"}_${shortHash}`;
}

function lineOfIndex(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function isTestOrFixturePath(p) {
  return /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|mocks?|examples?|stories)\/|\.(?:test|spec)\.[jt]sx?$|_test\.py$|test_[^/]+\.py$/i.test(
    p,
  );
}

// =========================================================================
// 1. SUPABASE RLS & CLIENT PRIVILEGE DETECTOR
// =========================================================================
function detectSupabaseRls(files) {
  const findings = [];
  const rlsEnabled = new Set();

  for (const f of files) {
    if (!/\.sql$/i.test(f.path)) continue;
    for (const m of f.content.matchAll(
      /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["']?([a-zA-Z0-9_]+)["']?\.)?["']?([a-zA-Z0-9_]+)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi,
    )) {
      const schema = (m[1] || "public").toLowerCase();
      const table = m[2].toLowerCase();
      rlsEnabled.add(`${schema}.${table}`);
      rlsEnabled.add(table);
    }
  }

  for (const f of files) {
    if (!/\.sql$/i.test(f.path)) continue;
    const createRx =
      /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["']?([a-zA-Z0-9_]+)["']?\.)?["']?([a-zA-Z0-9_]+)["']?/gi;
    for (const m of f.content.matchAll(createRx)) {
      const schema = (m[1] || "public").toLowerCase();
      const table = m[2].toLowerCase();
      const qualified = `${schema}.${table}`;
      if (!rlsEnabled.has(qualified) && !rlsEnabled.has(table)) {
        findings.push({
          ruleId: "SUPA-RLS-0013",
          severity: "critical",
          category: "rls-auth",
          path: f.path,
          line: lineOfIndex(f.content, m.index ?? 0),
          tableName: table,
          message: `Table ${qualified} has no ENABLE ROW LEVEL SECURITY statement. Anyone with your public anon key can read or modify every row.`,
        });
      }
    }

    const openWriteRx = /CREATE\s+POLICY[\s\S]{0,220}?\bFOR\s+(?:INSERT|UPDATE|DELETE|ALL)\b[\s\S]{0,220}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
    for (const m of f.content.matchAll(openWriteRx)) {
      findings.push({
        ruleId: "SUPA-RLS-0024",
        severity: "critical",
        category: "rls-auth",
        path: f.path,
        line: lineOfIndex(f.content, m.index ?? 0),
        message: "RLS write policy uses USING (true) or WITH CHECK (true), allowing unrestricted public writes.",
      });
    }

    const userMetaRx = /CREATE\s+POLICY[\s\S]{0,300}?user_metadata/gi;
    for (const m of f.content.matchAll(userMetaRx)) {
      findings.push({
        ruleId: "SUPA-RLS-0015",
        severity: "critical",
        category: "rls-auth",
        path: f.path,
        line: lineOfIndex(f.content, m.index ?? 0),
        message: "RLS policy trusts editable user_metadata claims instead of app_metadata or a roles table.",
      });
    }
  }

  // Browser-exposed service_role key
  for (const f of files) {
    if (isTestOrFixturePath(f.path) || !/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) continue;
    if (/(?:^|\/)(?:evals|scanner)\//i.test(f.path) || f.path.endsWith("packages/engine/src/scanner.mjs")) continue;
    const isClientComponent = /^\s*["']use client["']/.test(f.content);
    const hasPublicServiceEnv = /(?:process\.env|import\.meta\.env)\.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE/i.test(f.content);
    const hasClientServiceEnv = isClientComponent && /(?:process\.env|import\.meta\.env)\.[A-Z0-9_]*SERVICE_ROLE/i.test(f.content);
    if (hasPublicServiceEnv || hasClientServiceEnv) {
      const idx = f.content.search(/SERVICE_ROLE/i);
      findings.push({
        ruleId: "SUPA-CLIENT-SERVICE-KEY",
        severity: "critical",
        category: "secrets",
        path: f.path,
        line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
        message: "Supabase service_role key referenced in client-exposed code. Move to server-only handler and rotate key.",
      });
    }
  }

  return findings;
}

// =========================================================================
// 2. NEXT.JS ROUTE, SERVER ACTION & STRIPE WEBHOOK DETECTOR
// =========================================================================
function detectNextAndStripe(files) {
  const findings = [];
  const authGuardRx = /\b(?:getUser|getServerSession|auth\s*\(|currentUser|requireAuth|requireUser|authenticateRequest|authenticateBearerKey|verifySession|verifySignedSessionToken|validateSession|checkAuth|x-cron-secret|CRON_SECRET)\b/i;

  for (const f of files) {
    if (isTestOrFixturePath(f.path) || !/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) continue;

    // Stripe webhook raw body check
    if (/stripe/i.test(f.content) && /webhook/i.test(f.path)) {
      const usesConstruct = /constructEvent\s*\(/.test(f.content);
      const readsJsonDirectly = /await\s+req(?:uest)?\.json\s*\(/.test(f.content);
      if (!usesConstruct || readsJsonDirectly) {
        const idx = f.content.search(/req(?:uest)?\.json|POST/);
        findings.push({
          ruleId: "STRIPE-RAW-BODY",
          severity: "high",
          category: "payments",
          path: f.path,
          line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
          message: "Stripe webhook parses req.json() or skips stripe.webhooks.constructEvent() raw-body signature verification.",
        });
      }
      continue;
    }

    // Mutating Next.js App Router API routes
    const isApiRoute = /(^|\/)(?:src\/)?app\/api\/.*\/route\.[jt]sx?$/.test(f.path);
    if (isApiRoute && !/\/(?:health|ping|webhooks?|auth|login|callback|public|token|mcp|v1\/)\b/i.test(f.path)) {
      const hasMutationExport = /export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)\b/.test(f.content);
      const mutatesDb = /\.(?:insert|update|delete|upsert)\s*\(|prisma\.\w+\.(?:create|update|delete)/i.test(f.content);
      if (hasMutationExport && mutatesDb && !authGuardRx.test(f.content)) {
        const idx = f.content.search(/export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)/);
        findings.push({
          ruleId: "NEXT-ROUTE-NO-AUTH",
          severity: "high",
          category: "rls-auth",
          path: f.path,
          line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
          message: "Mutating Next.js Route Handler writes to database without checking user authentication.",
        });
      }
    }

    // Mutating Server Actions
    if (/^\s*["']use server["']/.test(f.content)) {
      const mutatesDb = /\.(?:insert|update|delete|upsert)\s*\(|prisma\.\w+\.(?:create|update|delete)/i.test(f.content);
      if (mutatesDb && !authGuardRx.test(f.content)) {
        const idx = f.content.search(/export\s+async\s+function/);
        findings.push({
          ruleId: "NEXT-ACTION-NO-AUTH",
          severity: "critical",
          category: "rls-auth",
          path: f.path,
          line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
          message: 'Mutating "use server" Action updates database without calling auth.getUser() or an auth guard.',
        });
      }
    }

    // Hardening checks
    const httpScriptMatch = /<script\b[^>]*\bsrc\s*=\s*["']http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^"']+["']/i.exec(f.content);
    if (httpScriptMatch) {
      findings.push({
        ruleId: "FRONTEND-INSECURE-SCRIPT",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, httpScriptMatch.index),
        message: "External <script> loads over unencrypted http://. Upgrade to https://.",
      });
    }

    if (/(^|\/)next\.config\.[cm]?[jt]s$/i.test(f.path)) {
      const disabledMatch = /\b(?:ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/.exec(f.content);
      if (disabledMatch) {
        findings.push({
          ruleId: "CONFIG-BUILD-CHECKS-DISABLED",
          severity: "medium",
          category: "headers-config",
          path: f.path,
          line: lineOfIndex(f.content, disabledMatch.index),
          message: "Next.js config disables TypeScript or ESLint build checks in production.",
        });
      }
    }

    if (/Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']/i.test(f.content) && /Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true/i.test(f.content)) {
      const idx = f.content.search(/Access-Control-Allow-Origin/i);
      findings.push({
        ruleId: "CORS-WILDCARD-CREDENTIALS",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, idx >= 0 ? idx : 0),
        message: "Wildcard CORS Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true.",
      });
    }
  }
  return findings;
}

// =========================================================================
// 3. PYTHON (FASTAPI / DJANGO / FLASK) SECURITY DETECTOR
// =========================================================================
function detectPythonSecurity(files) {
  const findings = [];
  for (const f of files) {
    if (isTestOrFixturePath(f.path) || !/\.py$/i.test(f.path)) continue;

    const debugMatch = /\b(?:app|application)\.run\s*\([^)\n]*?\bdebug\s*=\s*True\b/.exec(f.content);
    if (debugMatch) {
      findings.push({
        ruleId: "PY-DEBUG-TRUE",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, debugMatch.index),
        message: "Python web server runs with debug=True unconditionally. Gate behind an env var defaulting to false.",
      });
    }

    const djangoDebugMatch = /^\s*DEBUG\s*=\s*True\b/m.exec(f.content);
    if (djangoDebugMatch && /settings\.py$/i.test(f.path)) {
      findings.push({
        ruleId: "PY-DEBUG-TRUE",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, djangoDebugMatch.index),
        message: "Django settings.py hardcodes DEBUG = True. Load from environment variable defaulting to False.",
      });
    }

    const yamlMatch = /\byaml\.load\s*\([^,)\n]+\)/.exec(f.content);
    if (yamlMatch) {
      findings.push({
        ruleId: "PY-UNSAFE-YAML",
        severity: "high",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, yamlMatch.index),
        message: "Unsafe yaml.load() without SafeLoader can execute arbitrary Python objects. Use yaml.safe_load().",
      });
    }

    const shellMatch = /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)\n]*\bshell\s*=\s*True\b/.exec(f.content);
    if (shellMatch) {
      findings.push({
        ruleId: "PY-SUBPROCESS-SHELL",
        severity: "high",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, shellMatch.index),
        message: "subprocess called with shell=True. Pass an argv list with shell=False to prevent command injection.",
      });
    }

    const sqliMatch = /\.execute\s*\(\s*f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{/i.exec(f.content);
    if (sqliMatch) {
      findings.push({
        ruleId: "PY-SQL-INJECTION",
        severity: "critical",
        category: "injection",
        path: f.path,
        line: lineOfIndex(f.content, sqliMatch.index),
        message: "Dynamic f-string interpolation inside SQL execute(). Use parameterized query arguments instead.",
      });
    }

    const pyCorsMatch = /CORSMiddleware[\s\S]{0,260}?allow_origins\s*=\s*\[\s*["']\*["']\s*\][\s\S]{0,200}?allow_credentials\s*=\s*True/i.exec(
      f.content,
    );
    if (pyCorsMatch) {
      findings.push({
        ruleId: "PY-CORS-WILDCARD-CREDS",
        severity: "high",
        category: "headers-config",
        path: f.path,
        line: lineOfIndex(f.content, pyCorsMatch.index),
        message: 'FastAPI CORSMiddleware allows wildcard allow_origins=["*"] with allow_credentials=True.',
      });
    }
  }
  return findings;
}

// =========================================================================
// 4. PROVIDER SECRET SCANNER (ZERO FALSE POSITIVES ON .env.example / TESTS)
// =========================================================================
const SECRET_PATTERNS = [
  { ruleId: "SECRET-STRIPE-LIVE", rx: /\b(?:sk_live_|rk_live_)[0-9a-zA-Z]{16,}\b/g, msg: "Hardcoded Stripe live secret key detected. Rotate key in Stripe and move to process.env.STRIPE_SECRET_KEY." },
  { ruleId: "SECRET-STRIPE-WEBHOOK", rx: /\bwhsec_[0-9a-zA-Z]{24,}\b/g, msg: "Hardcoded Stripe webhook signing secret detected. Rotate and move to server env." },
  { ruleId: "SECRET-ANTHROPIC", rx: /\bsk-ant-api03-[A-Za-z0-9_-]{24,}\b/g, msg: "Hardcoded Anthropic API key detected. Rotate and move to server env." },
  { ruleId: "SECRET-OPENAI", rx: /\bsk-proj-[A-Za-z0-9_-]{32,}\b/g, msg: "Hardcoded OpenAI API key detected. Rotate and move to server env." },
  { ruleId: "SECRET-AWS-KEY", rx: /\bAKIA[0-9A-Z]{16}\b/g, msg: "Hardcoded AWS access key ID detected. Rotate in IAM immediately." },
  { ruleId: "SECRET-GITHUB", rx: /\b(?:ghp|gho|ghs)_[A-Za-z0-9]{30,}\b/g, msg: "Hardcoded GitHub token detected. Revoke and rotate immediately." },
  { ruleId: "SECRET-PRIVATE-KEY", rx: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, msg: "Private key material committed in source file. Rotate key and remove from git." },
];

function detectSecrets(files) {
  const findings = [];
  for (const f of files) {
    if (isTestOrFixturePath(f.path)) continue;
    if (/\.env\.example$|\.env\.sample$|\.env\.template$/i.test(f.path)) continue;

    if (/(^|\/)\.env(?:\.[^/]+)?$/i.test(f.path) && /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(f.content)) {
      findings.push({
        ruleId: "ENV-COMMITTED-IN-REPO",
        severity: "critical",
        category: "secrets",
        path: f.path,
        line: 1,
        message: `Tracked environment file ${f.path} appears committed in repository. Remove from git and rotate all live secrets.`,
      });
      continue;
    }

    for (const pat of SECRET_PATTERNS) {
      pat.rx.lastIndex = 0;
      const m = pat.rx.exec(f.content);
      if (m) {
        if (/example|placeholder|changeme|dummy|test_key|xxxx/i.test(m[0])) continue;
        findings.push({
          ruleId: pat.ruleId,
          severity: "critical",
          category: "secrets",
          path: f.path,
          line: lineOfIndex(f.content, m.index),
          message: pat.msg,
        });
      }
    }
  }
  return findings;
}

// =========================================================================
// 5. UNIVERSAL RUNTIME LOCKFILE PARSER + OPTIONAL OSV.DEV CHECK
//    (Sends ONLY { ecosystem, name, version } tuples, inspectable via --verbose-network)
// =========================================================================
export function parseManifestDependencies(files) {
  const deps = [];
  const seen = new Set();
  const add = (ecosystem, name, version, filePath) => {
    const cleanVer = String(version ?? "").trim().replace(/^[\^~>=<]+\s*/, "");
    if (!name || !cleanVer || !/^[0-9]/.test(cleanVer)) return;
    const key = `${ecosystem}::${name.toLowerCase()}::${cleanVer}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ ecosystem, name, version: cleanVer, filePath });
  };

  for (const f of files) {
    const base = f.path.split("/").pop()?.toLowerCase() ?? "";
    if (base === "package.json") {
      try {
        const pkg = JSON.parse(f.content);
        for (const [name, ver] of Object.entries(pkg.dependencies ?? {})) {
          if (typeof ver === "string") add("npm", name, ver, f.path);
        }
      } catch {}
    } else if (/^requirements.*\.txt$/i.test(base)) {
      for (const line of f.content.split(/\r?\n/)) {
        const m = /^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][0-9A-Za-z._-]*)/.exec(line);
        if (m) add("PyPI", m[1], m[2], f.path);
      }
    } else if (base === "pyproject.toml") {
      for (const m of f.content.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([0-9][0-9A-Za-z._-]*)/g)) {
        add("PyPI", m[1], m[2], f.path);
      }
    } else if (base === "go.mod") {
      for (const m of f.content.matchAll(/^\s*([a-zA-Z0-9._/-]+)\s+v([0-9]+\.[0-9]+\.[0-9A-Za-z.-]*)/gm)) {
        add("Go", m[1], m[2], f.path);
      }
    } else if (base === "cargo.lock") {
      for (const m of f.content.matchAll(/\[\[package\]\][\s\S]{0,160}?name\s*=\s*"([^"]+)"[\s\S]{0,80}?version\s*=\s*"([^"]+)"/g)) {
        add("crates.io", m[1], m[2], f.path);
      }
    }
  }
  return deps;
}

async function queryOsvBatch(deps, { fetchImpl = fetch, verboseNetwork = false } = {}) {
  if (deps.length === 0) return [];
  const batch = deps.slice(0, 80);
  const queries = batch.map((d) => ({
    package: { name: d.name, ecosystem: d.ecosystem },
    version: d.version,
  }));

  if (verboseNetwork) {
    process.stderr.write(`[buildrig network] POST https://api.osv.dev/v1/querybatch (${queries.length} package tuples, zero source code)\n`);
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const res = await fetchImpl("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return [];
    const data = await res.json();
    const findings = [];
    const results = Array.isArray(data?.results) ? data.results : [];

    for (let i = 0; i < results.length; i += 1) {
      const vulns = results[i]?.vulns;
      if (!Array.isArray(vulns) || vulns.length === 0) continue;
      const dep = batch[i];
      const top = vulns[0];
      const vulnIds = vulns.map((v) => String(v.id ?? "")).filter(Boolean);
      findings.push({
        ruleId: String(top.id || "OSV-RUNTIME-CVE"),
        severity: "high",
        category: "deps",
        path: dep.filePath,
        line: 1,
        message: `Runtime package ${dep.name}@${dep.version} (${dep.ecosystem}) matches ${vulnIds.length} OSV advisory(ies): ${vulnIds.slice(0, 3).join(", ")}.`,
        advisoryRef: {
          id: String(top.id || "OSV-RUNTIME-CVE"),
          packageName: dep.name,
          installedVersion: dep.version,
          relatedVulnIds: vulnIds,
        },
      });
    }
    return findings;
  } catch {
    return [];
  }
}

// =========================================================================
// 6. PROBE HINTS & AFFECTED ROUTES EXTRACTOR
// =========================================================================
export function extractProbeHints(files) {
  let supabaseUrl = null;
  const tables = new Set();
  const rlsConfirmedTables = new Set();
  let apiFramework = "unknown";

  for (const f of files) {
    if (!supabaseUrl) {
      const m = /https:\/\/([a-z0-9]{16,24})\.supabase\.co/i.exec(f.content);
      if (m) supabaseUrl = m[0];
    }
    if (apiFramework === "unknown") {
      if (/(^|\/)next\.config\./i.test(f.path) || /"next"\s*:/.test(f.content)) apiFramework = "nextjs";
      else if (/\bFastAPI\s*\(/i.test(f.content)) apiFramework = "fastapi";
      else if (/\bDJANGO_SETTINGS_MODULE\b|\bfrom\s+django\b/i.test(f.content)) apiFramework = "django";
      else if (/\bFlask\s*\(/i.test(f.content)) apiFramework = "flask";
    }
    if (/\.sql$/i.test(f.path)) {
      for (const m of f.content.matchAll(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["']?[a-zA-Z0-9_]+["']?\.)?["']?([a-zA-Z0-9_]+)["']?/gi)) {
        tables.add(m[1].toLowerCase());
      }
      for (const m of f.content.matchAll(/ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["']?[a-zA-Z0-9_]+["']?\.)?["']?([a-zA-Z0-9_]+)["']?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi)) {
        rlsConfirmedTables.add(m[1].toLowerCase());
      }
    }
    if (/\.(?:ts|tsx|js|jsx|mjs)$/i.test(f.path)) {
      for (const m of f.content.matchAll(/\.from\(\s*["']([a-zA-Z0-9_]+)["']\s*\)/g)) {
        tables.add(m[1].toLowerCase());
      }
    }
  }

  return {
    supabaseUrl,
    tables: Array.from(tables).slice(0, 25),
    rlsConfirmedTables: Array.from(rlsConfirmedTables).slice(0, 25),
    apiFramework,
  };
}

function detectAffectedRoutes(files, tableName) {
  const routes = [];
  const escaped = tableName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tableRx = new RegExp(`\\.from\\(\\s*["']${escaped}["']\\s*\\)`, "i");
  for (const f of files) {
    const isApi = /(^|\/)(?:src\/)?app\/.*\/route\.[jt]sx?$/.test(f.path);
    const isAction = /^\s*["']use server["']/.test(f.content);
    if (!isApi && !isAction) continue;
    if (!tableRx.test(f.content)) continue;

    const usesServiceRole = /SERVICE_ROLE|supabaseAdmin|createAdminClient/i.test(f.content);
    const usesSsrAuth = /@supabase\/ssr|createServerClient|auth\.getUser\s*\(/i.test(f.content);
    const supabaseClient = usesServiceRole
      ? "service_role"
      : usesSsrAuth
        ? "ssr_authenticated"
        : "anon_unauthenticated";
    const rlsImpact =
      supabaseClient === "service_role"
        ? "safe_bypasses_rls"
        : supabaseClient === "ssr_authenticated"
          ? "enforces_auth_uid_policy"
          : "blocked_without_anon_insert_policy";
    routes.push({ path: f.path, kind: isAction ? "server_action" : "api_route", supabaseClient, rlsImpact });
  }
  return routes;
}

// =========================================================================
// 7. CANONICAL LINE-ANCHORED PATCH PLANNER (ZERO unifiedDiff BLOAT)
// =========================================================================
function buildPatchForFinding(f, findingId, files, fileMap, timestampSlug) {
  if (f.ruleId === "SUPA-RLS-0013" && f.tableName) {
    const patchId = computeDeterministicPatchId(f.ruleId, `table:${f.tableName}`);
    const affectedRoutes = detectAffectedRoutes(files, f.tableName);
    const anonRoutes = affectedRoutes.filter((r) => r.supabaseClient === "anon_unauthenticated");
    const breakingRiskNote =
      anonRoutes.length > 0
        ? `Unauthenticated route(s) (${anonRoutes.map((r) => r.path).join(", ")}) write/read ${f.tableName}; add an explicit policy before pushing.`
        : `Enabling RLS blocks unauthenticated PostgREST reads on public.${f.tableName}; verify public forms still work.`;

    const migrationPath = `supabase/migrations/${timestampSlug}_lock_${f.tableName}.sql`;
    const sqlBody = [
      `-- Idempotent Buildrig RLS migration for public.${f.tableName}`,
      "BEGIN;",
      `ALTER TABLE public.${f.tableName} ENABLE ROW LEVEL SECURITY;`,
      `DROP POLICY IF EXISTS "authenticated_owner_read_${f.tableName}" ON public.${f.tableName};`,
      `CREATE POLICY "authenticated_owner_read_${f.tableName}" ON public.${f.tableName}`,
      "  FOR SELECT TO authenticated",
      "  USING (user_id = (SELECT auth.uid()));",
      "COMMIT;",
      "",
    ].join("\n");

    return {
      patchId,
      findingId,
      category: "rls-auth",
      path: migrationPath,
      baseSha256: EMPTY_FILE_SHA256,
      format: "new_file",
      hunks: [{ startLine: 1, endLine: 1, find: "", replace: sqlBody, occurrence: "unique" }],
      autoApplySafe: false,
      requiresHumanApproval: true,
      affectedRoutes,
      breakingRiskNote,
      postApplySteps: [
        `Apply SQL via 'supabase db push' (or if pasted in Supabase SQL Editor, run 'supabase migration repair --status applied ${timestampSlug}')`,
        "Run 'buildrig probe <your-live-url>' to verify table protection",
      ],
    };
  }

  const content = fileMap.get(f.path);
  if (content === undefined || !f.line) return null;
  const lines = content.split("\n");
  const idx = f.line - 1;
  const orig = lines[idx];
  if (orig === undefined) return null;

  const makeLinePatch = (updated, autoApplySafe, postApplySteps = []) => {
    if (!updated || updated === orig) return null;
    return {
      patchId: computeDeterministicPatchId(f.ruleId, `${f.path}:${f.line}`),
      findingId,
      category: f.category,
      path: f.path,
      baseSha256: sha256Hex(content),
      format: "edit",
      hunks: [{ startLine: f.line, endLine: f.line, find: orig, replace: updated, occurrence: "unique" }],
      autoApplySafe,
      requiresHumanApproval: !autoApplySafe,
      postApplySteps,
    };
  };

  if (f.ruleId === "FRONTEND-INSECURE-SCRIPT") {
    return makeLinePatch(orig.replace(/(src\s*=\s*["'])http:\/\//i, "$1https://"), true);
  }
  if (f.ruleId === "CONFIG-BUILD-CHECKS-DISABLED") {
    return makeLinePatch(orig.replace(/\b(ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/g, "$1: false"), true, [
      "Run typecheck and build to verify zero regressions",
    ]);
  }
  if (f.ruleId === "PY-DEBUG-TRUE") {
    if (/\bdebug\s*=\s*True\b/.test(orig)) {
      return makeLinePatch(orig.replace(/\bdebug\s*=\s*True\b/, 'debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"'), true, [
        "Verify `import os` is present and run pytest",
      ]);
    }
    if (/^\s*DEBUG\s*=\s*True\b/.test(orig)) {
      return makeLinePatch(orig.replace(/\bDEBUG\s*=\s*True\b/, 'DEBUG = os.getenv("DJANGO_DEBUG", "false").lower() == "true"'), true, [
        "Verify `import os` is present in settings.py",
      ]);
    }
  }
  if (f.ruleId === "PY-UNSAFE-YAML") {
    return makeLinePatch(orig.replace(/\byaml\.load\s*\(([^,)\n]+)\)/g, "yaml.safe_load($1)"), true);
  }

  return null;
}

// =========================================================================
// MAIN LOCAL CHECK ENTRYPOINT
// =========================================================================
export async function checkLocalRepo(options = {}) {
  const t0 = Date.now();
  let files = options.files ?? null;
  let git = options.git ?? null;
  let repoName = options.repoName ?? "workspace";
  let buildrigignore = options.buildrigignore ?? "";

  if (!files && options.rootPath) {
    const walked = walkLocalRepo(options.rootPath, { maxFiles: options.maxFiles ?? 400 });
    files = walked.files;
    git = walked.git;
    repoName = options.repoName ?? walked.repoName;
    buildrigignore = [walked.buildrigignore, buildrigignore].filter(Boolean).join("\n");
  }

  files = files ?? [];
  const fileMap = new Map(files.map((f) => [f.path, f.content]));
  const ignoreEntries = parseBuildrigIgnore(buildrigignore);
  const probeHints = extractProbeHints(files);

  const rawDeps = parseManifestDependencies(files);
  const osvFindings = options.offline
    ? []
    : await queryOsvBatch(rawDeps, {
        fetchImpl: options.fetchImpl ?? fetch,
        verboseNetwork: Boolean(options.verboseNetwork),
      });

  const rawFindings = [
    ...detectSecrets(files),
    ...detectSupabaseRls(files),
    ...detectPythonSecurity(files),
    ...detectNextAndStripe(files),
    ...osvFindings,
  ];

  const sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
  rawFindings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));

  let ignoredCount = 0;
  const active = [];
  for (const f of rawFindings) {
    const ig = isFindingIgnored(f, ignoreEntries, fileMap.get(f.path));
    if (ig.ignored) {
      ignoredCount += 1;
    } else {
      active.push(f);
    }
  }

  const includePatches = options.includePatches !== false;
  const maxPatches = Math.max(1, Math.min(100, options.maxPatches ?? 20));
  const timestampSlug = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);

  const findings = [];
  const allPatches = [];
  const unpatchableCriticalFindingIds = [];

  for (const f of active) {
    const anchor = f.tableName ? f.tableName : `${f.path}${f.line ? `:${f.line}` : ""}`;
    const findingId = `${f.ruleId.toLowerCase()}:${anchor}`;
    const patch = includePatches ? buildPatchForFinding(f, findingId, files, fileMap, timestampSlug) : null;

    if (patch) {
      allPatches.push(patch);
    } else if (f.severity === "critical") {
      unpatchableCriticalFindingIds.push(findingId);
    }

    findings.push({
      findingId,
      ruleId: f.ruleId,
      severity: f.severity,
      category: f.category,
      path: f.path,
      line: f.line ?? null,
      message: f.message,
      patchId: patch?.patchId ?? null,
      autoApplySafe: patch ? patch.autoApplySafe : false,
      requiresHumanApproval: patch ? patch.requiresHumanApproval : true,
    });
  }

  const patches = allPatches.slice(0, maxPatches);
  const truncatedPatchesCount = Math.max(0, allPatches.length - patches.length);

  const hasBlocker = findings.some((f) => f.severity === "critical" || f.severity === "high");
  const verdict = hasBlocker ? "block" : findings.length > 0 ? "warn" : "pass";
  const exitCode = hasBlocker ? 1 : findings.length > 0 ? 2 : 0;

  return {
    verdict,
    exitCode,
    git,
    repoName,
    filesScanned: files.length,
    packagesChecked: rawDeps.length,
    findings,
    patches,
    unpatchableCriticalFindingIds,
    probeHints,
    ignoredCount,
    truncatedPatchesCount,
    durationMs: Math.max(1, Date.now() - t0),
  };
}
