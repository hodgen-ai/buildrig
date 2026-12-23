import { normalizeRuleAlias } from "./ignore.mjs";

const RULE_GUIDES = [
  {
    ruleId: "SUPA-RLS-0013",
    aliases: ["supabase-rls-missing", "supabase-open-table"],
    title: "Supabase table has Row Level Security (RLS) disabled",
    severity: "critical",
    category: "rls-auth",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters:
      "Any caller with your public Supabase publishable/anon key can read or modify every row in this table over PostgREST.",
    howToFix:
      "Create an idempotent forward SQL migration enabling Row Level Security and adding explicit SELECT/INSERT/UPDATE policies matched to your auth model.",
    breakingRiskGuidance:
      "Check public forms (waitlists, bookings, checkout leads) and unauthenticated anon routes before locking down. Server routes using service_role bypass RLS safely; @supabase/ssr routes enforce auth.uid() policies.",
    exampleFix:
      'ALTER TABLE public.checkout_leads ENABLE ROW LEVEL SECURITY;\nDROP POLICY IF EXISTS "owner_select_checkout_leads" ON public.checkout_leads;\nCREATE POLICY "owner_select_checkout_leads" ON public.checkout_leads FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));',
    liveVerificationStep:
      "Apply migration via `supabase db push` (or run in Supabase SQL Editor + `supabase migration repair --status applied <timestamp>`), then run `buildsitter probe <url>`.",
  },
  {
    ruleId: "SUPA-RLS-0024",
    aliases: ["supabase-rls-write-open"],
    title: "Supabase RLS policy allows unrestricted public writes (USING true / WITH CHECK true)",
    severity: "critical",
    category: "rls-auth",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "An overly open write policy lets anonymous callers overwrite or delete rows even with RLS enabled.",
    howToFix: "Replace `USING (true)` / `WITH CHECK (true)` with an ownership check using `(SELECT auth.uid())`.",
    breakingRiskGuidance: "Verify whether a public form submits directly to this table before tightening INSERT policies.",
    exampleFix:
      'CREATE POLICY "owner_insert_orders" ON public.orders FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()));',
    liveVerificationStep: "Re-run `buildsitter check --json` and test form submission in a private window.",
  },
  {
    ruleId: "SUPA-RLS-0015",
    aliases: ["supabase-user-metadata"],
    title: "RLS policy trusts user-editable user_metadata claims",
    severity: "critical",
    category: "rls-auth",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Users can edit their own user_metadata via auth.updateUser() and escalate privileges.",
    howToFix: "Use app_metadata or a server-managed roles/memberships table instead of user_metadata.",
    breakingRiskGuidance: "Confirm admin roles are populated in app_metadata or your memberships table before rollout.",
    exampleFix: "USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')",
    liveVerificationStep: "Verify a non-admin account cannot read or modify protected rows.",
  },
  {
    ruleId: "SUPA-CLIENT-SERVICE-KEY",
    aliases: ["supabase-service-role-client"],
    title: "Supabase service_role key exposed in browser-bundled code",
    severity: "critical",
    category: "secrets",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "The service_role key bypasses all RLS policies and gives anyone full database admin access.",
    howToFix: "Move privileged queries to server-only routes using non-NEXT_PUBLIC_ env vars and rotate the key in Supabase.",
    breakingRiskGuidance: "Client components must only use publishable/anon keys or call your authenticated API routes.",
    exampleFix: 'import "server-only";\nconst admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);',
    liveVerificationStep: "Deploy and run `buildsitter probe <url>` to confirm zero service_role JWTs appear in built JS chunks.",
  },
  {
    ruleId: "NEXT-ROUTE-NO-AUTH",
    aliases: ["nextjs-route-no-auth"],
    title: "Next.js API route mutates state without verifying authentication",
    severity: "high",
    category: "rls-auth",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Attackers can POST directly to /api/... even when the frontend button is hidden behind a login page.",
    howToFix: "Verify user session with auth.getUser() at the top of the handler and return HTTP 401 when missing.",
    breakingRiskGuidance: "Confirm whether the endpoint is intentionally public (e.g. waitlist or verified webhook) before adding auth.",
    exampleFix: 'const { data: { user } } = await supabase.auth.getUser();\nif (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });',
    liveVerificationStep: "Send an unauthenticated curl POST and verify HTTP 401.",
  },
  {
    ruleId: "NEXT-ACTION-NO-AUTH",
    aliases: ["nextjs-action-no-auth"],
    title: 'Next.js "use server" Action mutates data without checking authentication',
    severity: "critical",
    category: "rls-auth",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Server Actions are public HTTP POST endpoints; middleware redirects alone do not prevent direct invocation.",
    howToFix: "Call auth.getUser() and validate inputs with Zod inside every mutating Server Action.",
    breakingRiskGuidance: "Check if anonymous users legitimately invoke this action before requiring sign-in.",
    exampleFix: '"use server";\nconst { data: { user } } = await (await createServerClient()).auth.getUser();\nif (!user) throw new Error("Unauthorized");',
    liveVerificationStep: "Re-run `buildsitter check --json` and verify signed-in vs signed-out behavior.",
  },
  {
    ruleId: "STRIPE-RAW-BODY",
    aliases: ["stripe-webhook-unsigned"],
    title: "Stripe webhook parses req.json() and skips signature verification",
    severity: "high",
    category: "payments",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Anyone can forge checkout.session.completed requests and grant paid access without paying.",
    howToFix: "Read `await req.text()`, check `stripe-signature`, and call `stripe.webhooks.constructEvent(rawBody, sig, secret)`.",
    breakingRiskGuidance: "Confirm STRIPE_WEBHOOK_SECRET is configured in production env vars before deploying.",
    exampleFix: 'const rawBody = await req.text();\nconst sig = req.headers.get("stripe-signature");\nconst event = stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);',
    liveVerificationStep: "Send an unsigned POST to your webhook endpoint and verify HTTP 400.",
  },
  {
    ruleId: "SECRET-STRIPE-LIVE",
    aliases: ["secret-stripe-live", "SECRET-OPENAI", "SECRET-ANTHROPIC", "SECRET-AWS-KEY", "SECRET-GITHUB", "SECRET-PRIVATE-KEY", "ENV-COMMITTED-IN-REPO"],
    title: "Hardcoded live credential or committed .env file detected",
    severity: "critical",
    category: "secrets",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Anyone with repo or bundle access can copy this live key and run up charges or steal customer data.",
    howToFix: "Rotate the credential in the provider dashboard immediately, move it to server env vars, and remove it from code.",
    breakingRiskGuidance: "Always rotate exposed credentials even after deleting them from source files.",
    exampleFix: "const key = process.env.STRIPE_SECRET_KEY;",
    liveVerificationStep: "Re-run `buildsitter check --json` and `buildsitter probe <url>`.",
  },
  {
    ruleId: "CORS-WILDCARD-CREDENTIALS",
    aliases: ["PY-CORS-WILDCARD-CREDS", "cors-wildcard-credentials"],
    title: "Wildcard CORS paired with Access-Control-Allow-Credentials: true",
    severity: "high",
    category: "headers-config",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "Allows malicious websites to issue authenticated requests as your signed-in users.",
    howToFix: "Replace `*` with an explicit allowlist of trusted frontend origins.",
    breakingRiskGuidance: "Include both production and staging frontend origins.",
    exampleFix: 'CORSMiddleware(app, allow_origins=["https://yourapp.com"], allow_credentials=True)',
    liveVerificationStep: "Run `buildsitter probe <url>` and confirm corsIssues is empty.",
  },
  {
    ruleId: "PY-DEBUG-TRUE",
    aliases: ["python-debug-true"],
    title: "Python web server runs with debug=True unconditionally",
    severity: "high",
    category: "headers-config",
    autoApplySafe: true,
    requiresHumanApproval: false,
    whyItMatters: "Exposes interactive tracebacks or Werkzeug remote code execution in production.",
    howToFix: 'Gate debug behind an environment variable defaulting to false (`os.getenv("FLASK_DEBUG", "false").lower() == "true"`).',
    breakingRiskGuidance: "Safe to auto-apply; local developers can set FLASK_DEBUG=true.",
    exampleFix: 'app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")',
    liveVerificationStep: "Run `buildsitter probe <url>` and confirm debugExposures is empty.",
  },
  {
    ruleId: "PY-SQL-INJECTION",
    aliases: ["sql-injection"],
    title: "String interpolation inside SQL query execution",
    severity: "critical",
    category: "injection",
    autoApplySafe: false,
    requiresHumanApproval: true,
    whyItMatters: "User input formatted directly into SQL lets attackers read or wipe database tables.",
    howToFix: "Pass user values via parameterized placeholders (%s, ?, or :param).",
    breakingRiskGuidance: "Keep dynamic column/table identifiers allowlisted.",
    exampleFix: 'cursor.execute("SELECT * FROM users WHERE email = %s", (email,))',
    liveVerificationStep: "Re-run `buildsitter check --json` and test query routes.",
  },
  {
    ruleId: "FRONTEND-INSECURE-SCRIPT",
    aliases: ["insecure-http-script"],
    title: "External <script> loaded over unencrypted http://",
    severity: "high",
    category: "headers-config",
    autoApplySafe: true,
    requiresHumanApproval: false,
    whyItMatters: "Plain HTTP scripts can be tampered with on the network and break HTTPS pages.",
    howToFix: "Upgrade the script src URL from http:// to https://.",
    breakingRiskGuidance: "Verify the third-party host supports HTTPS.",
    exampleFix: '<script src="https://cdn.example.com/widget.js"></script>',
    liveVerificationStep: "Re-run `buildsitter check --json`.",
  },
  {
    ruleId: "CONFIG-BUILD-CHECKS-DISABLED",
    aliases: ["disabled-build-checks"],
    title: "TypeScript or ESLint production build checks disabled",
    severity: "medium",
    category: "headers-config",
    autoApplySafe: true,
    requiresHumanApproval: false,
    whyItMatters: "Ignoring build checks lets runtime crashes ship silently to production.",
    howToFix: "Set ignoreBuildErrors: false and ignoreDuringBuilds: false in next.config.*",
    breakingRiskGuidance: "Fix any surfaced TypeScript errors before deploying.",
    exampleFix: "typescript: { ignoreBuildErrors: false }",
    liveVerificationStep: "Run your project build command.",
  },
  {
    ruleId: "OSV-RUNTIME-CVE",
    aliases: ["osv-runtime-cve", "CVE-2025-29927"],
    title: "Known runtime vulnerability in installed dependency",
    severity: "high",
    category: "deps",
    autoApplySafe: true,
    requiresHumanApproval: false,
    whyItMatters: "Attackers actively scan for published runtime package vulnerabilities.",
    howToFix: "Bump the dependency to the highest fixed version and refresh your lockfile.",
    breakingRiskGuidance: "Run typecheck, build, and tests after refreshing lockfiles.",
    exampleFix: '"next": ">=15.5.7"',
    liveVerificationStep: "Re-run `buildsitter check --json` after lockfile refresh.",
  },
];

export function listRuleGuides() {
  return RULE_GUIDES.map((g) => ({
    ruleId: g.ruleId,
    title: g.title,
    severity: g.severity,
    category: g.category,
    autoApplySafe: g.autoApplySafe,
  }));
}

export function getRuleGuide(rawRuleId) {
  const clean = String(rawRuleId ?? "").trim();
  if (!clean) return null;
  const lower = clean.toLowerCase();
  const normalized = normalizeRuleAlias(clean);

  const exact = RULE_GUIDES.find(
    (g) =>
      g.ruleId.toUpperCase() === normalized ||
      g.ruleId.toLowerCase() === lower ||
      g.aliases.some((a) => a.toLowerCase() === lower || a.toUpperCase() === normalized),
  );
  if (exact) return exact;

  if (/^(CVE|GHSA|PYSEC|OSV)-/i.test(clean)) {
    const base = RULE_GUIDES.find((g) => g.ruleId === "OSV-RUNTIME-CVE");
    return { ...base, ruleId: clean.toUpperCase(), title: `Runtime dependency advisory ${clean.toUpperCase()}` };
  }
  if (/^SECRET-/i.test(clean) || clean.toUpperCase() === "PY-HARDCODED-SECRET") {
    const base = RULE_GUIDES.find((g) => g.ruleId === "SECRET-STRIPE-LIVE");
    return { ...base, ruleId: clean.toUpperCase(), title: `Hardcoded credential detected (${clean.toUpperCase()})` };
  }
  return null;
}
