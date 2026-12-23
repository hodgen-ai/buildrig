import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { isLiveTargetIgnored, parseBuildsitterIgnore } from "./ignore.mjs";
import { extractProbeHints } from "./scanner.mjs";
import { walkLocalRepo } from "./walker.mjs";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

export function isPrivateOrReservedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    return (
      a === 0 ||
      a === 10 ||
      (a === 100 && b >= 64 && b <= 127) ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) {
      return true;
    }
    if (lower.startsWith("::ffff:")) return isPrivateOrReservedIp(lower.slice(7));
    return false;
  }
  return true;
}

export function validateProbeUrl(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed || trimmed.length > 300) throw new Error("Enter a valid public website URL.");
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") throw new Error("Only http:// and https:// URLs are allowed.");
  const host = parsed.hostname.toLowerCase();
  if (!host.includes(".") || BLOCKED_HOSTNAMES.has(host) || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) {
    throw new Error("Private, local, or internal hostnames cannot be probed.");
  }
  if (net.isIP(host) && isPrivateOrReservedIp(host)) throw new Error("Private or loopback IPs cannot be probed.");
  if (parsed.username || parsed.password) throw new Error("URLs with embedded credentials are not allowed.");
  return parsed;
}

async function assertPublicDns(hostname) {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) throw new Error("Target IP address is private or reserved.");
    return;
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) throw new Error(`Could not resolve DNS for ${hostname}.`);
  for (const r of records) {
    if (isPrivateOrReservedIp(r.address)) throw new Error(`Blocked probe to private IP for ${hostname}.`);
  }
}

async function safeFetch(url, { fetchImpl, timeoutMs = 4500, maxBytes = 200_000, headers = {} }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "Buildsitter-CLI-Probe/5.0 (+https://buildrig.app)",
        Accept: "text/html,application/json,text/plain;q=0.9,*/*;q=0.8",
        ...headers,
      },
    });
    const text = (await res.text()).slice(0, maxBytes);
    return { status: res.status, finalUrl: res.url || url, headers: res.headers, text };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function decodeJwtRole(jwt) {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const json = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
    return typeof json.role === "string" ? json.role : null;
  } catch {
    return null;
  }
}

function redact(val) {
  const s = String(val).trim();
  return s.length <= 12 ? `${s.slice(0, 4)}...` : `${s.slice(0, 10)}...${s.slice(-4)}`;
}

function scanBundleSecrets(assetUrl, text) {
  const out = [];
  const seen = new Set();
  const add = (secretType, raw) => {
    const redactedPreview = redact(raw);
    const k = `${assetUrl}::${secretType}::${redactedPreview}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ assetUrl, secretType, redactedPreview });
  };

  for (const m of text.matchAll(/eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}/g)) {
    if (decodeJwtRole(m[0]) === "service_role") add("supabase_service_role_jwt", m[0]);
  }
  for (const m of text.matchAll(/\b(?:sk_live_|rk_live_)[0-9a-zA-Z]{16,}\b/g)) add("stripe_live_secret_key", m[0]);
  for (const m of text.matchAll(/\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b/g)) add("anthropic_api_key", m[0]);
  for (const m of text.matchAll(/\bAKIA[0-9A-Z]{16}\b/g)) add("aws_access_key_id", m[0]);
  return out;
}

const REQUIRED_HEADERS = [
  ["strict-transport-security", "Strict-Transport-Security"],
  ["content-security-policy", "Content-Security-Policy"],
  ["x-frame-options", "X-Frame-Options"],
  ["x-content-type-options", "X-Content-Type-Options"],
  ["referrer-policy", "Referrer-Policy"],
];

export async function probeLiveUrl(rawUrl, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const parsed = validateProbeUrl(rawUrl);
  if (!options.skipDnsCheck) await assertPublicDns(parsed.hostname);

  // Auto-load local migrations & .buildsitterignore when rootPath is supplied
  let buildsitterignore = options.buildsitterignore ?? "";
  let tables = [...(options.tables ?? [])];
  let rlsConfirmedTables = [...(options.rlsConfirmedTables ?? [])];
  let supabaseUrl = options.supabaseUrl ?? null;

  if (options.rootPath) {
    const walked = walkLocalRepo(options.rootPath, { maxFiles: 200 });
    buildsitterignore = [walked.buildsitterignore, buildsitterignore].filter(Boolean).join("\n");
    const hints = extractProbeHints(walked.files);
    if (!supabaseUrl && hints.supabaseUrl) supabaseUrl = hints.supabaseUrl;
    tables = Array.from(new Set([...tables, ...hints.tables]));
    rlsConfirmedTables = Array.from(new Set([...rlsConfirmedTables, ...hints.rlsConfirmedTables]));
  }

  const ignoreEntries = parseBuildsitterIgnore(buildsitterignore);
  const customHeaders = options.headers ?? {};
  const probeOrigin = "https://evil.buildsitter-probe.invalid";

  const mainRes = await safeFetch(parsed.toString(), {
    fetchImpl,
    timeoutMs: 6500,
    headers: { Origin: probeOrigin, ...customHeaders },
  });
  if (!mainRes) {
    return {
      verdict: "error",
      exitCode: 3,
      probeState: "unreachable",
      url: parsed.origin,
      checkedAt: new Date().toISOString(),
      exposedTables: [],
      missingHeaders: [],
      exposedPaths: [],
      leakedBundleSecrets: [],
      apiDocsExposed: [],
      corsIssues: [],
      debugExposures: [],
      error: `Could not reach ${parsed.host}.`,
    };
  }

  const finalParsed = new URL(mainRes.finalUrl);
  if (!options.skipDnsCheck && finalParsed.hostname !== parsed.hostname) {
    await assertPublicDns(finalParsed.hostname);
  }

  const missingHeaders = [];
  const csp = mainRes.headers.get("content-security-policy") || "";
  for (const [key, label] of REQUIRED_HEADERS) {
    const ok = Boolean(mainRes.headers.get(key)) || (key === "x-frame-options" && /frame-ancestors/i.test(csp));
    if (!ok) missingHeaders.push(label);
  }

  const corsIssues = [];
  const acao = mainRes.headers.get("access-control-allow-origin")?.trim() || "";
  const acac = mainRes.headers.get("access-control-allow-credentials")?.trim().toLowerCase() === "true";
  if (acac && (acao === "*" || acao.toLowerCase() === probeOrigin)) {
    corsIssues.push({
      originSent: probeOrigin,
      allowOrigin: acao,
      allowCredentials: true,
      issue: "Wildcard or reflected Origin combined with Access-Control-Allow-Credentials: true.",
    });
  }

  const noncePath = `/__buildsitter_404_probe_${crypto.randomBytes(4).toString("hex")}`;
  const [envRes, gitRes, openapiRes, docsRes, debugRes] = await Promise.all([
    safeFetch(`${finalParsed.origin}/.env`, { fetchImpl, timeoutMs: 3000, maxBytes: 8000, headers: customHeaders }),
    safeFetch(`${finalParsed.origin}/.git/config`, { fetchImpl, timeoutMs: 3000, maxBytes: 8000, headers: customHeaders }),
    safeFetch(`${finalParsed.origin}/openapi.json`, { fetchImpl, timeoutMs: 3000, maxBytes: 24_000, headers: customHeaders }),
    safeFetch(`${finalParsed.origin}/docs`, { fetchImpl, timeoutMs: 3000, maxBytes: 16_000, headers: customHeaders }),
    safeFetch(`${finalParsed.origin}${noncePath}`, { fetchImpl, timeoutMs: 3000, maxBytes: 24_000, headers: customHeaders }),
  ]);

  const exposedPaths = [];
  const apiDocsExposed = [];
  const debugExposures = [];

  if (envRes?.status === 200 && !/<!doctype html|<html/i.test(envRes.text.slice(0, 400)) && /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(envRes.text)) {
    exposedPaths.push("/.env");
  }
  if (gitRes?.status === 200 && !/<!doctype html|<html/i.test(gitRes.text.slice(0, 400)) && /\[core\]|\[remote\s+"/i.test(gitRes.text)) {
    exposedPaths.push("/.git/config");
  }
  if (openapiRes?.status === 200 && /"openapi"\s*:\s*"3\.|"swagger"\s*:\s*"2\./.test(openapiRes.text.slice(0, 600)) && !isLiveTargetIgnored(ignoreEntries, "path", "/openapi.json", "PROBE-API-DOCS-EXPOSED").ignored) {
    apiDocsExposed.push({ path: "/openapi.json", framework: /fastapi/i.test(openapiRes.text) ? "fastapi" : "openapi", status: 200 });
    exposedPaths.push("/openapi.json");
  }
  if (docsRes?.status === 200 && /swagger-ui|SwaggerUIBundle|FastAPI/i.test(docsRes.text) && !isLiveTargetIgnored(ignoreEntries, "path", "/docs", "PROBE-API-DOCS-EXPOSED").ignored) {
    apiDocsExposed.push({ path: "/docs", framework: /fastapi/i.test(docsRes.text) ? "fastapi" : "swagger", status: 200 });
    if (!exposedPaths.includes("/docs")) exposedPaths.push("/docs");
  }
  if (debugRes?.text) {
    if (/You['’]re seeing this error because you have\s*<code>DEBUG = True<\/code>/i.test(debugRes.text)) {
      debugExposures.push({ path: noncePath, framework: "django", status: debugRes.status, evidence: "Django DEBUG=True page rendered." });
    } else if (/Werkzeug Debugger|__debugger__=yes|Traceback \(most recent call last\)/i.test(debugRes.text)) {
      debugExposures.push({ path: noncePath, framework: "flask", status: debugRes.status, evidence: "Flask/Werkzeug traceback rendered." });
    }
  }

  // Client JS chunk secret scanning
  const leakedBundleSecrets = [...scanBundleSecrets(finalParsed.pathname || "/", mainRes.text)];
  let bundleText = mainRes.text;
  const scriptPaths = [];
  for (const m of mainRes.text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']/gi)) {
    try {
      const u = new URL(m[1], finalParsed.origin);
      if (u.origin === finalParsed.origin && !scriptPaths.includes(u.pathname + u.search)) {
        scriptPaths.push(u.pathname + u.search);
      }
    } catch {}
    if (scriptPaths.length >= 6) break;
  }
  if (scriptPaths.length > 0) {
    const chunks = await Promise.all(
      scriptPaths.map((sp) => safeFetch(`${finalParsed.origin}${sp}`, { fetchImpl, timeoutMs: 3500, maxBytes: 180_000, headers: customHeaders }).then((r) => ({ sp, r }))),
    );
    for (const c of chunks) {
      if (c.r?.status === 200 && c.r.text) {
        leakedBundleSecrets.push(...scanBundleSecrets(c.sp, c.r.text));
        bundleText += `\n${c.r.text.slice(0, 60_000)}`;
      }
    }
  }

  // Honest Supabase PostgREST probing
  const detectedSupaUrl = supabaseUrl || /https:\/\/([a-z0-9]{16,24})\.supabase\.co/i.exec(bundleText)?.[0] || null;
  let pubKey = options.supabasePublishableKey?.trim() || /\bsb_publishable_[A-Za-z0-9_-]{16,}\b/.exec(bundleText)?.[0] || null;
  if (!pubKey) {
    for (const m of bundleText.matchAll(/eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}/g)) {
      const role = decodeJwtRole(m[0]);
      if (role === "anon" || role === null) {
        pubKey = m[0];
        break;
      }
    }
  }

  const exposedTables = [];
  const rlsSet = new Set(rlsConfirmedTables.map((t) => t.toLowerCase().replace(/^public\./, "")));
  const candidateTables = Array.from(new Set(tables.map((t) => t.toLowerCase().replace(/^public\./, ""))))
    .filter((t) => /^[a-z0-9_]+$/.test(t) && !isLiveTargetIgnored(ignoreEntries, "table", t).ignored)
    .slice(0, 8);

  const needsKey = Boolean(detectedSupaUrl && !pubKey);
  if (detectedSupaUrl && pubKey && candidateTables.length > 0) {
    const supaOrigin = detectedSupaUrl.replace(/\/+$/, "");
    const supaHeaders = { apikey: pubKey, Authorization: `Bearer ${pubKey}` };
    const results = await Promise.all(
      candidateTables.map((t) => safeFetch(`${supaOrigin}/rest/v1/${encodeURIComponent(t)}?limit=1`, { fetchImpl, timeoutMs: 3500, maxBytes: 12_000, headers: supaHeaders }).then((r) => ({ t, r }))),
    );
    for (const { t, r } of results) {
      if (!r) continue;
      if (r.status === 401 || r.status === 403) {
        exposedTables.push({ table: t, rowSampleCount: 0, status: "verified_blocked" });
      } else if (r.status === 200) {
        try {
          const rows = JSON.parse(r.text);
          if (Array.isArray(rows)) {
            if (rows.length > 0) exposedTables.push({ table: t, rowSampleCount: rows.length, status: "exposed" });
            else if (rlsSet.has(t)) exposedTables.push({ table: t, rowSampleCount: 0, status: "verified_blocked" });
            else exposedTables.push({ table: t, rowSampleCount: 0, status: "unverified_empty_table", note: "0 rows returned and no RLS migration confirmed in supabase/migrations/" });
          }
        } catch {}
      }
    }
  }

  const hasExposure =
    exposedPaths.includes("/.env") ||
    exposedPaths.includes("/.git/config") ||
    leakedBundleSecrets.length > 0 ||
    corsIssues.length > 0 ||
    debugExposures.length > 0 ||
    exposedTables.some((t) => t.status === "exposed") ||
    finalParsed.protocol !== "https:";

  const hasUnverifiedEmpty = exposedTables.some((t) => t.status === "unverified_empty_table");
  const isLoginWall = mainRes.status === 401 || mainRes.status === 403 || /\/(login|signin|sign-in|auth)\b/i.test(finalParsed.pathname);

  let probeState = "verified_clean";
  let verdict = "pass";
  let exitCode = 0;

  if (hasExposure) {
    probeState = "exposed";
    verdict = "block";
    exitCode = 1;
  } else if (hasUnverifiedEmpty) {
    probeState = "unverified_empty";
    verdict = "warn";
    exitCode = 2;
  } else if (needsKey) {
    probeState = "needs_key";
    verdict = "warn";
    exitCode = 2;
  } else if (isLoginWall) {
    probeState = "auth_gated";
    verdict = options.authGatedExpected ? "pass" : "warn";
    exitCode = options.authGatedExpected ? 0 : 2;
  } else if (missingHeaders.length > 0 || apiDocsExposed.length > 0) {
    probeState = "verified_clean";
    verdict = "warn";
    exitCode = 2;
  }

  return {
    verdict,
    exitCode,
    probeState,
    url: parsed.origin,
    finalUrl: mainRes.finalUrl,
    checkedAt: new Date().toISOString(),
    exposedTables,
    missingHeaders,
    exposedPaths,
    leakedBundleSecrets,
    apiDocsExposed,
    corsIssues,
    debugExposures,
  };
}
