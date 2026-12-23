// Keep each request bounded without treating one batch as the whole project.
// Count a version only after its last page. Retain matches even if a later page fails.
/**
 * @template {{ecosystem:string, name:string, version:string}} T
 * @param {T[]} deps
 * @param {typeof fetch} fetchImpl
 * @returns {Promise<Array<{dep:T, ids:Set<string>, complete:boolean}>>}
 */
export async function queryAdvisories(deps, fetchImpl) {
  const rows = deps.map(dep => ({ dep, ids: new Set(), complete: false, tokens: new Set(), token: "" }));
  const signal = AbortSignal.timeout(10_000);
  const batchSize = 250;
  let next = 0;
  async function worker() {
    while (next < rows.length && !signal.aborted) {
      let page = rows.slice(next, next + batchSize);
      next += batchSize;
      try {
        while (page.length && !signal.aborted) {
          const queries = page.map(({dep, token}) => ({
            package: { ecosystem: dep.ecosystem, name: dep.name }, version: dep.version,
            ...(token ? {page_token: token} : {}),
          }));
          const response = await fetchImpl("https://api.osv.dev/v1/querybatch", {
            method: "POST", signal, body: JSON.stringify({queries}),
            headers: {"Content-Type":"application/json", "User-Agent":"batten-xray/1.0"},
          });
          if (!response.ok) break;
          const {results} = await response.json();
          // The API maps by position. A truncated array cannot establish that mapping.
          if (!Array.isArray(results) || results.length !== page.length) break;
          page = page.filter((row, i) => {
            const result = results[i];
            if (!result || typeof result !== "object" || Array.isArray(result) || "error" in result) return false;
            const matches = result.vulns === undefined ? [] : result.vulns;
            if (!Array.isArray(matches) || !matches.every(v => typeof v?.id === "string" && v.id.trim())) return false;
            for (const match of matches) row.ids.add(match.id);
            const token = result.next_page_token;
            if (token === undefined || token === "") {
              row.complete = true;
              return false;
            }
            if (typeof token !== "string" || row.tokens.has(token)) return false;
            row.tokens.add(token);
            row.token = token;
            return true;
          });
        }
      } catch {
        // Leave failed versions incomplete. Other independent batches still count.
      }
    }
  }
  await Promise.all(Array.from({length: Math.min(3, Math.ceil(rows.length / batchSize))}, worker));
  return rows;
}
