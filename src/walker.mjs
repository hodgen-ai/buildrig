import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "dist",
  "build",
  "out",
  "coverage",
  ".vercel",
  ".turbo",
  ".cache",
  ".venv",
  "venv",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  "target",
  "vendor",
  ".worktrees",
  "_worktrees",
  ".idea",
  ".vscode",
]);

const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".bmp", ".svgz",
  ".mp4", ".mov", ".webm", ".mp3", ".wav", ".ogg", ".flac",
  ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".dmg", ".pkg", ".exe", ".dll", ".so", ".dylib",
  ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".sqlite", ".db", ".wasm", ".bin", ".pyc",
]);

const INSPECTABLE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts|py|sql|vue|svelte|astro|html|htm|toml|yaml|yml|json|go|rs|tf|env)$/i;
const INSPECTABLE_BASENAME_RE = /^(?:\.(?:buildsitter|buildrig)ignore|package\.json|pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lock|pyproject\.toml|uv\.lock|poetry\.lock|requirements[^/]*\.txt|go\.mod|Cargo\.lock|vercel\.json|wrangler\.toml|next\.config\.[cm]?[jt]s|\.env(?:\.[^/]+)?)$/i;

function runGit(cwd, args) {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
    }).trim();
  } catch {
    return null;
  }
}

export function readGitState(rootDir) {
  const abs = path.resolve(rootDir);
  const inside = runGit(abs, ["rev-parse", "--is-inside-work-tree"]);
  if (inside !== "true") return null;

  const commitSha = runGit(abs, ["rev-parse", "HEAD"]) || "";
  const shortSha = commitSha ? commitSha.slice(0, 7) : "";
  const branch = runGit(abs, ["rev-parse", "--abbrev-ref", "HEAD"]) || "HEAD";
  const porcelain = runGit(abs, ["status", "--porcelain"]) || "";
  const dirty = porcelain.length > 0;

  let aheadBy = 0;
  let behindBy = 0;
  const counts = runGit(abs, ["rev-list", "--left-right", "--count", "@{upstream}...HEAD"]);
  if (counts) {
    const parts = counts.split(/\s+/).map((n) => Number.parseInt(n, 10));
    if (parts.length === 2 && Number.isFinite(parts[0]) && Number.isFinite(parts[1])) {
      behindBy = parts[0];
      aheadBy = parts[1];
    }
  }

  return { branch, commitSha, shortSha, dirty, aheadBy, behindBy };
}

function parseGitignoreSimple(rootDir) {
  const p = path.join(rootDir, ".gitignore");
  if (!fs.existsSync(p)) return [];
  try {
    return fs
      .readFileSync(p, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#") && !l.startsWith("!"))
      .map((l) => l.replace(/\/+$/, "").replace(/^\/+/, ""));
  } catch {
    return [];
  }
}

function isIgnoredBySimpleGitignore(rel, patterns) {
  for (const pat of patterns) {
    if (!pat) continue;
    if (rel === pat || rel.startsWith(`${pat}/`)) return true;
    if (pat.startsWith("*.") && rel.endsWith(pat.slice(1))) return true;
  }
  return false;
}

function isLikelyBinary(buf) {
  const len = Math.min(buf.length, 512);
  for (let i = 0; i < len; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Walks a local repository respecting .gitignore and skipping binaries/vendor directories.
 * Never reads untracked local .env secret files unless tracked in git (via git ls-files check).
 */
export function walkLocalRepo(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  const maxFiles = options.maxFiles ?? Infinity;
  const maxFileBytes = options.maxFileBytes ?? 4 * 1024 * 1024;
  const maxBytes = options.maxBytes ?? 256 * 1024 * 1024;
  let bytes = 0;
  let listed = 0;
  let unreadableDirs = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const gitignorePatterns = parseGitignoreSimple(absRoot);

  // Determine git-tracked .env files so we catch committed .env files without scanning untracked local secrets
  const trackedEnvFiles = new Set();
  const gitEnvList = runGit(absRoot, ["ls-files", ".env", ".env.*", "**/.env", "**/.env.*"]);
  if (gitEnvList) {
    for (const line of gitEnvList.split(/\r?\n/)) {
      if (line.trim()) trackedEnvFiles.add(line.trim());
    }
  }

  const allPaths = [];
  const files = [];
  let buildsitterignore = "";

  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      unreadableDirs++;
      return;
    }

    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(absRoot, full).split(path.sep).join("/");

      if (ent.isDirectory()) {
        if (IGNORED_DIRS.has(ent.name)) continue;
        if (isIgnoredBySimpleGitignore(rel, gitignorePatterns)) continue;
        walk(full);
        continue;
      }

      if (!ent.isFile() && !ent.isSymbolicLink()) continue;

      if ((rel === ".buildsitterignore" || rel === ".buildrigignore") && ent.isFile()) {
        try {
          buildsitterignore += `${fs.readFileSync(full, "utf8")}\n`;
        } catch {}
        continue;
      }

      if (isIgnoredBySimpleGitignore(rel, gitignorePatterns) && !trackedEnvFiles.has(rel)) {
        continue;
      }

      // Skip untracked local .env files (keep .env.example or git-tracked .env)
      if (/^\.env(\.|$)/i.test(ent.name) && !/\.example$|\.sample$|\.template$/i.test(ent.name) && !trackedEnvFiles.has(rel)) {
        continue;
      }

      const ext = path.extname(ent.name).toLowerCase();
      if (BINARY_EXTS.has(ext)) continue;

      allPaths.push(rel);

      if (!INSPECTABLE_EXT_RE.test(ent.name) && !INSPECTABLE_BASENAME_RE.test(ent.name)) continue;
      listed++;
      if (ent.isSymbolicLink() || files.length >= maxFiles) continue;

      try {
        const st = fs.statSync(full);
        if (st.size > maxFileBytes || st.size + bytes > maxBytes) continue;
        const buf = fs.readFileSync(full);
        if (buf.length !== st.size || isLikelyBinary(buf)) continue;
        const content = decoder.decode(buf);
        if (content.startsWith("version https://git-lfs.github.com/spec/v1")) continue;
        files.push({ path: rel, content });
        bytes += buf.length;
      } catch {
        // skip unreadable
      }
    }
  }

  walk(absRoot);

  return {
    fileCoverage: { read: files.length, listed, unreadableDirs },
    rootDir: absRoot,
    repoName: path.basename(absRoot),
    git: readGitState(absRoot),
    buildsitterignore,
    allPaths,
    files,
  };
}

/**
 * Catch #1: Local pre-install repo discovery (zero classic GitHub OAuth `repo` scope needed).
 * Scans immediate subdirectories of baseDir (or uses `gh repo list` if available) to list active repos.
 */
export function discoverLocalRepos({ baseDir = process.cwd(), activeDays = 30, includeGh = false } = {}) {
  const absBase = path.resolve(baseDir);
  const cutoffMs = activeDays > 0 ? Date.now() - activeDays * 24 * 3600 * 1000 : 0;
  const results = [];

  if (includeGh) {
    try {
      const raw = execFileSync(
        "gh",
        ["repo", "list", "--limit", "100", "--json", "nameWithOwner,isPrivate,primaryLanguage,pushedAt,isArchived,isFork,url"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 8000 },
      );
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const r of parsed) {
          const pushedMs = r.pushedAt ? Date.parse(r.pushedAt) : 0;
          if (cutoffMs && pushedMs < cutoffMs) continue;
          results.push({
            source: "gh",
            name: r.nameWithOwner,
            language: r.primaryLanguage?.name ?? null,
            isPrivate: Boolean(r.isPrivate),
            archived: Boolean(r.isArchived),
            fork: Boolean(r.isFork),
            pushedAt: r.pushedAt ?? null,
            url: r.url ?? null,
          });
        }
        return results;
      }
    } catch {
      // Fall back cleanly to local disk git discovery
    }
  }

  let entries = [];
  try {
    entries = fs.readdirSync(absBase, { withFileTypes: true });
  } catch {
    return results;
  }

  for (const ent of entries) {
    if (!ent.isDirectory() || ent.name.startsWith(".")) continue;
    const repoPath = path.join(absBase, ent.name);
    if (!fs.existsSync(path.join(repoPath, ".git"))) continue;

    const lastCommitIso = runGit(repoPath, ["log", "-1", "--format=%cI"]);
    const pushedMs = lastCommitIso ? Date.parse(lastCommitIso) : 0;
    if (cutoffMs && pushedMs > 0 && pushedMs < cutoffMs) continue;

    const remoteUrl = runGit(repoPath, ["remote", "get-url", "origin"]) || null;
    const branch = runGit(repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]) || "main";
    let language = null;
    if (fs.existsSync(path.join(repoPath, "tsconfig.json"))) language = "TypeScript";
    else if (fs.existsSync(path.join(repoPath, "package.json"))) language = "JavaScript";
    else if (fs.existsSync(path.join(repoPath, "pyproject.toml")) || fs.existsSync(path.join(repoPath, "requirements.txt"))) language = "Python";
    else if (fs.existsSync(path.join(repoPath, "go.mod"))) language = "Go";
    else if (fs.existsSync(path.join(repoPath, "Cargo.toml"))) language = "Rust";

    results.push({
      source: "local_git",
      name: ent.name,
      path: repoPath,
      branch,
      language,
      pushedAt: lastCommitIso || null,
      remoteUrl,
    });
  }

  return results.sort((a, b) => (Date.parse(b.pushedAt || "0") || 0) - (Date.parse(a.pushedAt || "0") || 0));
}
