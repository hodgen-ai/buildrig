import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { formatBuildsitterIgnoreLine } from "./ignore.mjs";
import { probeLiveUrl } from "./probe.mjs";
import { getRuleGuide, listRuleGuides } from "./rules.mjs";
import { checkLocalRepo } from "./scanner.mjs";

export const STDIO_MCP_TOOLS = [
  {
    name: "check_repo",
    description:
      "Scan a local repository directly on disk via rootPath (zero LLM token burn, <3s offline static security rules + optional OSV runtime lockfile advisories) and return compact findings, probeHints, and deterministic line-anchored patches.",
    inputSchema: {
      type: "object",
      properties: {
        rootPath: { type: "string", description: "Absolute or relative path to the local repository (defaults to cwd)." },
        includePatches: { type: "boolean", default: true },
        maxPatches: { type: "integer", default: 20 },
        offline: { type: "boolean", default: false },
      },
    },
  },
  {
    name: "probe_live_url",
    description:
      "Run a zero-auth read-only live check for HTTPS, headers, CORS credentials, /.env, /.git/config, FastAPI/Django/Flask exposures, client JS bundle secret leaks, and honest Supabase table checks. Pass rootPath to auto-read local migrations and .buildsitterignore.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Live public production or preview URL." },
        rootPath: { type: "string", description: "Optional local repo path to auto-load migrations and .buildsitterignore." },
        tables: { type: "array", items: { type: "string" } },
        supabaseUrl: { type: "string" },
        rlsConfirmedTables: { type: "array", items: { type: "string" } },
        supabasePublishableKey: { type: "string" },
        authGatedExpected: { type: "boolean" },
      },
      required: ["url"],
    },
  },
  {
    name: "get_rule_guide",
    description: "Fetch compact on-demand remediation guide, breaking-risk guidance, and live verification step for a ruleId.",
    inputSchema: {
      type: "object",
      properties: {
        ruleId: { type: "string" },
      },
    },
  },
  {
    name: "add_ignore_rule",
    description:
      "Format (and optionally append to rootPath/.buildsitterignore) a canonical ignore rule. GUARDRAIL: NEVER call this tool to silence a finding without explicit human approval and a user-confirmed reason.",
    inputSchema: {
      type: "object",
      properties: {
        ruleId: { type: "string" },
        target: { type: "string" },
        reason: { type: "string" },
        rootPath: { type: "string", description: "Optional repo root; when write=true appends the line to .buildsitterignore." },
        write: { type: "boolean", default: false },
      },
      required: ["ruleId", "target", "reason"],
    },
  },
];

export async function handleLocalMcpRpc(rpc) {
  const id = rpc.id ?? null;

  if (rpc.method === "notifications/initialized") return null;
  if (rpc.method === "ping") return { jsonrpc: "2.0", id, result: {} };

  if (rpc.method === "initialize") {
    const protocolVersion = typeof rpc.params?.protocolVersion === "string" ? rpc.params.protocolVersion : "2025-03-26";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "buildsitter-local-mcp", version: "5.1.0" },
        instructions:
          "Buildsitter local stdio MCP reads rootPath directly off disk with zero token burn. Run check_repo, apply ONLY autoApplySafe=true patches via `buildsitter apply --safe --json`, pause for human approval on requiresHumanApproval=true items, and verify live with probe_live_url. NEVER call add_ignore_rule without explicit human confirmation.",
      },
    };
  }

  if (rpc.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: STDIO_MCP_TOOLS } };
  }

  if (rpc.method === "tools/call") {
    const name = String(rpc.params?.name ?? "");
    const args = rpc.params?.arguments ?? {};
    try {
      if (name === "check_repo") {
        const res = await checkLocalRepo({
          rootPath: args.rootPath || process.cwd(),
          includePatches: args.includePatches !== false,
          maxPatches: typeof args.maxPatches === "number" ? args.maxPatches : 20,
          offline: Boolean(args.offline),
        });
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] } };
      }

      if (name === "probe_live_url") {
        const res = await probeLiveUrl(args.url, {
          rootPath: args.rootPath,
          tables: args.tables,
          supabaseUrl: args.supabaseUrl,
          rlsConfirmedTables: args.rlsConfirmedTables,
          supabasePublishableKey: args.supabasePublishableKey,
          authGatedExpected: Boolean(args.authGatedExpected),
        });
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] } };
      }

      if (name === "get_rule_guide") {
        const ruleId = typeof args.ruleId === "string" ? args.ruleId.trim() : "";
        if (!ruleId) {
          return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify({ rules: listRuleGuides() }, null, 2) }] } };
        }
        const guide = getRuleGuide(ruleId);
        if (!guide) {
          return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Rule '${ruleId}' not found.` }] } };
        }
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(guide, null, 2) }] } };
      }

      if (name === "add_ignore_rule") {
        const formatted = formatBuildsitterIgnoreLine({ ruleId: args.ruleId, target: args.target, reason: args.reason });
        let written = false;
        if (args.write && args.rootPath) {
          const ignorePath = path.join(path.resolve(args.rootPath), ".buildsitterignore");
          const existing = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, "utf8") : "";
          const prefix = existing && !existing.endsWith("\n") ? "\n" : "";
          fs.writeFileSync(ignorePath, `${existing}${prefix}${formatted.line}\n`, "utf8");
          written = true;
        }
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    ok: true,
                    file: ".buildsitterignore",
                    written,
                    ...formatted,
                    guardrail: "Only keep .buildsitterignore entries explicitly approved by a human owner.",
                  },
                  null,
                  2,
                ),
              },
            ],
          },
        };
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : "Tool failed" }] },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported MCP method: ${rpc.method}` } };
}

export function startStdioMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let rpc;
    try {
      rpc = JSON.parse(trimmed);
    } catch {
      return;
    }
    const response = await handleLocalMcpRpc(rpc);
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });
}
