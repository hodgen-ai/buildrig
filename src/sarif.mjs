/**
 * Standards-compliant SARIF 2.1.0 writer for GitHub Code Scanning & zero-egress CI.
 */

function toSarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function toSecuritySeverityScore(severity) {
  if (severity === "critical") return "9.5";
  if (severity === "high") return "8.0";
  if (severity === "medium") return "5.5";
  return "3.0";
}

export function toSarif210(checkResult, toolVersion = "5.1.0") {
  const rulesMap = new Map();
  const results = [];

  for (const f of checkResult.findings ?? []) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.ruleId },
        fullDescription: { text: f.message },
        defaultConfiguration: { level: toSarifLevel(f.severity) },
        properties: {
          tags: ["security", f.category],
          "security-severity": toSecuritySeverityScore(f.severity),
        },
      });
    }

    results.push({
      ruleId: f.ruleId,
      level: toSarifLevel(f.severity),
      message: { text: f.message },
      partialFingerprints: {
        primaryLocationLineHash: f.findingId,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.path },
            region: {
              startLine: Math.max(1, f.line ?? 1),
            },
          },
        },
      ],
      properties: {
        category: f.category,
        severity: f.severity,
        patchId: f.patchId ?? null,
        autoApplySafe: Boolean(f.autoApplySafe),
        requiresHumanApproval: Boolean(f.requiresHumanApproval),
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Buildsitter",
            version: toolVersion,
            informationUri: "https://buildrig.app",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}
