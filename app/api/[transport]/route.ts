import { createMcpHandler } from "mcp-handler";
import { AsyncLocalStorage } from "node:async_hooks";
import { unseal, originOf, now, type AccessToken } from "@/lib/oauth";
import { isRevoked, anonRateAllow } from "@/lib/kv";
import { connectorUA } from "@/lib/ua";
// Deep-import tool definitions from the committed dist/ of the pinned package.
// No vendoring — bump the dependency to pick up new tool versions.
// @ts-ignore — package ships dist/*.js without type declarations
// Version reported to clients in serverInfo. Read from the INSTALLED
// warp-agent-mcp rather than a hardcoded literal, so it always matches the
// tool code actually deployed — a stale literal here once read as "the fix
// isn't deployed" when it was.
import toolPkg from "warp-agent-mcp/package.json";
import { registerTools } from "warp-agent-mcp/dist/tools.js";
// @ts-ignore
import { WarpClient } from "warp-agent-mcp/dist/client.js";
// Widget card resources (the inline cards). Registered below — mirrors
// warp-agent-mcp/dist/index.js. Deep imports; package ships no exports map.
// @ts-ignore
import { QUOTE_CARD_RESOURCE_URI, QUOTE_CARD_MCP_RESOURCE_URI, MCP_APP_MIME_TYPE, quoteCardTemplate, quoteCardMcpTemplate } from "warp-agent-mcp/dist/widgets/quote-card.js";
// @ts-ignore
import { BOOKINGS_CARD_RESOURCE_URI, BOOKINGS_CARD_MCP_RESOURCE_URI, bookingsCardTemplate, bookingsCardMcpTemplate } from "warp-agent-mcp/dist/widgets/bookings-card.js";
// @ts-ignore
import { BATCH_QUOTE_CARD_RESOURCE_URI, BATCH_QUOTE_CARD_MCP_RESOURCE_URI, batchQuoteCardTemplate, batchQuoteCardMcpTemplate } from "warp-agent-mcp/dist/widgets/batch-quote-card.js";
// @ts-ignore
import { BATCH_BOOK_CARD_RESOURCE_URI, BATCH_BOOK_CARD_MCP_RESOURCE_URI, batchBookCardTemplate, batchBookCardMcpTemplate } from "warp-agent-mcp/dist/widgets/batch-book-card.js";

export const runtime = "nodejs";
export const maxDuration = 120;

const WARP_API_URL = process.env.WARP_API_URL ?? "https://www.wearewarp.com/api/v1/warp";

// Per-request auth context, scoped via AsyncLocalStorage (multi-tenant):
// `key` is the resolved Warp API key (absent = ANONYMOUS session — keyless
// discovery, backlog step 4); `ip` is the END CLIENT's IP, forwarded upstream
// so warp-site's anonymous quote limiter (60/hr PER IP, keyed on the first
// x-forwarded-for entry) buckets each end user separately instead of all
// anonymous traffic sharing — and exhausting — this server's single egress IP.
type ReqCtx = { key?: string; ip?: string; as?: string; ua?: string };
const ctxStore = new AsyncLocalStorage<ReqCtx>();
const getApiKey = (): string | undefined => ctxStore.getStore()?.key;
const getClientIp = (): string | undefined => ctxStore.getStore()?.ip;
const getAssistant = (): string | undefined => ctxStore.getStore()?.as;
/** True when ChatGPT (or OpenAI's plugin scan) is calling: by the User-Agent it
 *  sends, or by the assistant the user signed in from. Only picks tool labels;
 *  never used for access decisions. */
const isOpenAI = (): boolean => {
  const c = ctxStore.getStore();
  return /openai|chatgpt/i.test(`${c?.ua ?? ""} ${c?.as ?? ""}`);
};

/** Tools an ANONYMOUS session may call — exactly the surface that is public
 *  and keyless on the REST API (each verified: upstream prices these with the
 *  house account when no key is sent). Everything else needs a Warp account:
 *  multistop_quote is NOT here because its upstream 401s without a key, and
 *  booking/tracking/account tools obviously gate. `status` is the public
 *  health check. */
const ANON_TOOLS = new Set([
  // Pure guidance/calculation tools. No upstream calls or account data access.
  "freight_workflow",
  "compare_freight_costs",
  "van_quote",
  "box_truck_quote",
  "ftl_quote",
  "ltl_quote",
  "ltl_market_options",
  "compare_modes",
  "batch_quote",
  "consolidate",
  "hs_code_search",
  "status",
]);

/** Keyless discovery kill switch: set ANON_DISCOVERY=0 to restore the old
 *  401-on-everything behavior instantly (env change, no code rollback). */
const anonDiscoveryEnabled = () =>
  !/^(0|false|off)$/i.test(process.env.ANON_DISCOVERY ?? "");

function authRequiredText(tool: string): string {
  return (
        `Sign in to Warp to use \`${tool}\`. Quotes are free and need no account — ` +
        `\`compare_modes\`, \`ltl_quote\`, \`ftl_quote\`, \`van_quote\`, \`box_truck_quote\`, ` +
        `\`ltl_market_options\`, \`batch_quote\`, and \`consolidate\` all work right now, unauthenticated.\n\n` +
        `Next: connect your Warp account using your assistant's connector sign-in — open this ` +
        `connector's settings and complete the sign-in prompt (or remove and re-add ` +
        `https://mcp.wearewarp.com/api/mcp). New to Warp? Create an account at ` +
        `https://www.wearewarp.com/agents/account — then retry \`${tool}\`.`
  );
}

function authRequiredResult(tool: string) {
  return { content: [{ type: "text" as const, text: authRequiredText(tool) }], isError: true };
}

const handler = createMcpHandler(
  (server: unknown) => {
    // Third arg forwards the end client's IP upstream (see ReqCtx above) — added
    // in warp-agent-mcp 0.16.0; core headers always win on conflict.
    const client = new WarpClient(WARP_API_URL, getApiKey, (): Record<string, string> => {
      const ip = getClientIp();
      // Identify connector traffic as warp-mcp-remote/* (overrides the package's
      // default warp-agent-mcp UA, which is set before the extraHeaders spread).
      const h: Record<string, string> = { "user-agent": connectorUA(getAssistant()) };
      if (ip) h["x-forwarded-for"] = ip;
      return h;
    });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const s = server as any;
    registerTools(s, client as any, getApiKey);
    // Gate non-public tools for ANONYMOUS sessions at the dispatch layer, not
    // just via upstream 401s: the rejection is instant, costs no upstream call,
    // and names the fix (the Anthropic error-UX bar). Wraps the registered
    // callbacks in place; authenticated sessions pass straight through.
    // Best-effort on SDK internals: if the registry shape ever changes, tools
    // stay ungated and anonymous calls fall through to upstream auth errors —
    // uglier message, still fail-closed (booking REQUIRES a key upstream).
    try {
      // SDK ≥1.26 stores the executable as `handler` (its update({callback})
      // maps onto .handler); older builds used `callback`. Wrap whichever is
      // present and write BOTH back, so the gate holds across SDK versions —
      // verified live: wrapping only `callback` on 1.26 was a silent no-op and
      // anonymous calls sailed through to the real handlers.
      const reg = (s as {
        _registeredTools?: Record<string, {
          handler?: (...a: unknown[]) => unknown;
          callback?: (...a: unknown[]) => unknown;
        }>;
      })._registeredTools ?? {};
      const setImpl = (tool: { handler?: unknown; callback?: unknown }, fn: (...a: unknown[]) => unknown) => {
        tool.handler = fn;
        tool.callback = fn;
      };
      for (const [name, tool] of Object.entries(reg)) {
        const orig = tool.handler ?? tool.callback;
        if (typeof orig !== "function") continue;
        if (name === "login") {
          // The in-chat email+password login is for the LOCAL npx install (it
          // persists a key to the machine's own disk). On a shared, serverless
          // remote the auth path is OAuth and passwords must never transit a
          // multi-tenant lambda, so the tool is not offered here at all.
          delete reg[name];
          continue;
        }
        if (ANON_TOOLS.has(name)) continue;
        setImpl(tool, (...args: unknown[]) => {
          if (!getApiKey()) return authRequiredResult(name);
          return orig(...args);
        });
      }
    } catch (e) {
      console.error("[mcp] anonymous tool-gating unavailable:", e);
    }
    // OpenAI plugin review (guideline 6.3) requires readOnlyHint, destructiveHint
    // and openWorldHint as explicit booleans on every tool; warp-agent-mcp leaves
    // some unset. Fill the gaps, and override the package only for the named sets:
    // read-only tools are non-destructive, writes default to destructive except
    // the purely additive template save, and every tool is confined to the
    // caller's Warp account / Warp's own rate catalog, so openWorld is false.
    try {
      const reg = (s as {
        _registeredTools?: Record<string, { annotations?: Record<string, unknown>; description?: string; inputSchema?: any }>;
      })._registeredTools ?? {};
      const ADDITIVE_WRITES = new Set(["save_load_template"]);
      // shipper_profile's set_preferences can overwrite or clear saved
      // preferences, so it is a hard-to-reverse write despite the package's false.
      const FORCE_DESTRUCTIVE = new Set(["shipper_profile"]);
      // Pricing a shipment saves the quote (warp-site quote_cache / parcel quotes,
      // or gw for international) so it can be booked and listed later. Guideline
      // 6.3 counts that as a write, so OpenAI requires readOnlyHint false on these.
      // Only OpenAI gets that label: elsewhere it could add an approval prompt
      // before every quote. Each only adds a record, so they stay non-destructive.
      // scripts/test-annotations.mjs pins every tool's labels for both.
      const SAVES_QUOTES = new Set([
        "van_quote", "box_truck_quote", "ftl_quote", "ltl_quote", "ltl_market_options",
        "compare_modes", "batch_quote", "parcel_quote", "international_quote",
        "multistop_quote", "consolidate",
      ]);
      const SAVES_NOTE = " Saves the returned quotes with Warp so they can be booked or looked up later; it does not book anything.";
      // OpenAI rejects descriptions that don't match behaviour. These correct the
      // package's text for OpenAI only; scripts/test-annotations.mjs fails if the
      // package wording moves and a correction stops applying.
      const OPENAI_TEXT: Record<string, [string, string][]> = {
        shipper_profile: [
          ["Read how this account actually ships — top lanes", "Read how this account actually ships, or update its saved preferences. Returns top lanes"],
          ["standard pallet dims, max transit days.", "standard pallet dims, max transit days, notes."],
          // The tool's input schema rejects null, so nothing can be cleared here.
          ["(merge-partial; allowlisted keys only; null clears a key)", "(only the fields you pass change; saved values can be replaced here, not cleared)"],
        ],
        // The hosted tool has no `update` field (removed below).
        international_customs: [["Read, or add to, the customs data", "Read, add to or correct the customs data"], ["Omit customs and update to read", "Omit customs to read"]],
        // Live lanes return under 20 carriers, so promise no number.
        ltl_market_options: [["returns 30+ carrier rates ranked by price", "returns the carrier rates available on the lane, ranked by price"]],
        compare_modes: [["against the live 30+ carrier market for the lane", "against the live carrier market for the lane"]],
        analytics: [["your bookings via the agent API (warp-site /bookings)", "your bookings via the agent API, or your Warp shipments list when that has none"]],
      };
      const OPENAI_FIELD_TEXT: Record<string, [string, string, string][]> = {
        batch_book: [["bookings", "one freight shipment, one card charge.", "one freight shipment."]],
        compare_modes: [["benchmark_market", "30+ carrier", "carrier"]],
      };
      const HOW_CHARGED = "(terms accounts are billed on terms; others pay from the Warp balance, with the saved card covering any shortfall)";
      const BATCH_BOOK_TEXT =
        "Book up to 25 already-quoted freight shipments in one call, one after another. " +
        "Each row needs the quote_id of an earlier freight quote, such as those batch_quote returns (not parcel, international or multi-stop quotes). " +
        "Give each row its own pickup and delivery, or set shared_pickup and shared_delivery for the rows that have none. " +
        "Returns each row's result: booked with its tracking number, still processing, or failed with the reason. If the account has no payment method, the remaining rows are skipped. " +
        `Charges the account for each booked row ${HOW_CHARGED}. ` +
        "Use it only after the user has confirmed which rows to book and their prices. Requires a signed-in Warp account.";
      const CHARGES: Record<string, string> = {
        book: ` Charges the account ${HOW_CHARGED}. Only call after the user explicitly confirms this option and price.`,
      };
      for (const [name, tool] of Object.entries(reg)) {
        const a = { ...(tool.annotations ?? {}) };
        if (FORCE_DESTRUCTIVE.has(name)) a.destructiveHint = true;
        // Plugin guideline: descriptions must not tell the model to favour Warp
        // over the market results it shows alongside.
        if (typeof tool.description === "string") {
          tool.description = tool.description
            .replace(/\s*Present Warp's quote first, then list market options as context\./g, "")
            .replace(/\s*Show Warp's quote first, then market options as context\./g, "");
        }
        if (isOpenAI() && SAVES_QUOTES.has(name)) {
          a.readOnlyHint = false;
          a.destructiveHint = false;
          if (typeof tool.description === "string" && !tool.description.includes(SAVES_NOTE)) tool.description += SAVES_NOTE;
        }
        if (isOpenAI()) {
          if (name === "batch_book") {
            tool.description = BATCH_BOOK_TEXT;
            // The server resolves quote ids itself, so they need not be from this session.
            const quoteId = tool.inputSchema?.shape?.bookings?.element?.shape?.quote_id;
            if (quoteId) {
              const rows = tool.inputSchema.shape.bookings;
              const row = rows.element.extend({ quote_id: quoteId.describe("Quote ID from an earlier freight quote. Quotes expire, so book soon after quoting.") });
              tool.inputSchema = tool.inputSchema.extend({ bookings: row.array().min(1).max(25).describe(rows.description) });
            }
          }
          for (const [from, to] of OPENAI_TEXT[name] ?? []) {
            if (typeof tool.description === "string") tool.description = tool.description.replace(from, to);
          }
          if (CHARGES[name] && typeof tool.description === "string") tool.description += CHARGES[name];
          const schema = tool.inputSchema;
          for (const [field, from, to] of OPENAI_FIELD_TEXT[name] ?? []) {
            const f = schema?.shape?.[field];
            if (f?.description && typeof schema.extend === "function") {
              tool.inputSchema = schema.extend({ [field]: f.describe(f.description.replace(from, to)) });
            }
          }
        }
        if (typeof a.readOnlyHint !== "boolean") a.readOnlyHint = false;
        if (typeof a.destructiveHint !== "boolean") {
          a.destructiveHint = a.readOnlyHint ? false : !ADDITIVE_WRITES.has(name);
        }
        if (typeof a.openWorldHint !== "boolean") a.openWorldHint = false;
        tool.annotations = a;
      }
    } catch (e) {
      console.error("[mcp] annotation normalisation unavailable:", e);
    }
    // Customs identifiers (EINs, IOR / bond / importer registration numbers such
    // as Brazil's personal CPF, ISF parties, third-party records) are never needed
    // to book: ExFreight takes the shipper EIN from the account's customs profile,
    // and gw accepts every one of these after booking (POST_BOOKING_CUSTOMS_FIELDS),
    // with ops forwarding them. Plugin guidelines forbid soliciting government
    // identifiers in chat, so the hosted tools don't offer the fields; customers add
    // them in the Warp portal after booking. Hazmat, EEI choice and commodity lines stay.
    try {
      const reg = (s as {
        _registeredTools?: Record<string, { inputSchema?: any; description?: string }>;
      })._registeredTools ?? {};
      const ID_FIELDS = {
        shipper_tax_id: true, consignee_tax_id: true, importer_of_record_number: true,
        customs_bond: true, importer_registration_number: true,
        exporter_of_record: true, importer_of_record: true, isf: true,
      } as const;
      const RAW_FIELD: Record<string, string> = { international_book: "international_info", international_customs: "update" };
      const NOTE = " Tax ids, importer of record, customs bond, importer registration and ISF are added by the customer in the Warp portal after booking; do not ask for them here.";
      for (const name of ["international_book", "international_customs"]) {
        const tool = reg[name];
        const schema = tool?.inputSchema;
        const customs = schema?.shape?.customs;
        if (!tool || !customs || typeof schema.extend !== "function") continue;
        const inner = typeof customs.unwrap === "function" ? customs.unwrap() : customs;
        const trimmed = inner.omit(ID_FIELDS).optional().describe(
          name === "international_book"
            ? "Customs data: hazmat confirmation, EEI choice and commodity lines. Anything missing can follow with international_customs."
            : "Customs fields to add or correct: hazmat confirmation, EEI choice and commodity lines",
        );
        // The raw passthrough record would let the same identifiers in by another name.
        tool.inputSchema = schema.omit({ [RAW_FIELD[name]]: true }).extend({ customs: trimmed });
        if (typeof tool.description === "string") {
          tool.description = tool.description
            .replace(/, tax ids, EEI choice for US exports\)/, ", EEI choice for US exports)")
            .replace(/hazmat confirmation, tax ids, importer or exporter of record, commodities/, "hazmat confirmation, commodities")
            .replace(/, EEI authorization or ITN, ISF\./, ", EEI authorization or ITN.") + NOTE;
        }
      }
    } catch (e) {
      console.error("[mcp] customs identifier trim unavailable:", e);
    }
    // Widget card resources. registerTools tags each tool result with one of these
    // resource URIs; without the resources registered, the client can't fetch the card
    // HTML and shows "There was a problem displaying content from Warp". Mirrors
    // warp-agent-mcp/dist/index.js exactly — two host variants per card (text/html for
    // ChatGPT Apps, MCP_APP_MIME_TYPE for Claude MCP Apps).
    s.registerResource("warp-quote-card", QUOTE_CARD_RESOURCE_URI,
      { description: "Inline quote card after van_quote / box_truck_quote / ftl_quote / ltl_quote.", mimeType: "text/html" },
      async () => ({ contents: [{ uri: QUOTE_CARD_RESOURCE_URI, mimeType: "text/html", text: quoteCardTemplate() }] }));
    s.registerResource("warp-quote-card-mcp", QUOTE_CARD_MCP_RESOURCE_URI,
      { description: "Inline quote card (MCP Apps) after van_quote / box_truck_quote / ftl_quote / ltl_quote.", mimeType: MCP_APP_MIME_TYPE },
      async () => ({ contents: [{ uri: QUOTE_CARD_MCP_RESOURCE_URI, mimeType: MCP_APP_MIME_TYPE, text: quoteCardMcpTemplate() }] }));
    s.registerResource("warp-bookings-card", BOOKINGS_CARD_RESOURCE_URI,
      { description: "Inline shipments card after list_bookings.", mimeType: "text/html" },
      async () => ({ contents: [{ uri: BOOKINGS_CARD_RESOURCE_URI, mimeType: "text/html", text: bookingsCardTemplate() }] }));
    s.registerResource("warp-bookings-card-mcp", BOOKINGS_CARD_MCP_RESOURCE_URI,
      { description: "Inline shipments card (MCP Apps) after list_bookings.", mimeType: MCP_APP_MIME_TYPE },
      async () => ({ contents: [{ uri: BOOKINGS_CARD_MCP_RESOURCE_URI, mimeType: MCP_APP_MIME_TYPE, text: bookingsCardMcpTemplate() }] }));
    s.registerResource("warp-batch-quote-card", BATCH_QUOTE_CARD_RESOURCE_URI,
      { description: "Inline batch-quote card after batch_quote.", mimeType: "text/html" },
      async () => ({ contents: [{ uri: BATCH_QUOTE_CARD_RESOURCE_URI, mimeType: "text/html", text: batchQuoteCardTemplate() }] }));
    s.registerResource("warp-batch-quote-card-mcp", BATCH_QUOTE_CARD_MCP_RESOURCE_URI,
      { description: "Inline batch-quote card (MCP Apps) after batch_quote.", mimeType: MCP_APP_MIME_TYPE },
      async () => ({ contents: [{ uri: BATCH_QUOTE_CARD_MCP_RESOURCE_URI, mimeType: MCP_APP_MIME_TYPE, text: batchQuoteCardMcpTemplate() }] }));
    s.registerResource("warp-batch-book-card", BATCH_BOOK_CARD_RESOURCE_URI,
      { description: "Inline batch-book progress card after batch_book.", mimeType: "text/html" },
      async () => ({ contents: [{ uri: BATCH_BOOK_CARD_RESOURCE_URI, mimeType: "text/html", text: batchBookCardTemplate() }] }));
    s.registerResource("warp-batch-book-card-mcp", BATCH_BOOK_CARD_MCP_RESOURCE_URI,
      { description: "Inline batch-book progress card (MCP Apps) after batch_book.", mimeType: MCP_APP_MIME_TYPE },
      async () => ({ contents: [{ uri: BATCH_BOOK_CARD_MCP_RESOURCE_URI, mimeType: MCP_APP_MIME_TYPE, text: batchBookCardMcpTemplate() }] }));
  },
  {
    // MCP 2025-11-25 (SEP-973) `icons`: clients that render server icons (Claude
    // Desktop, future claude.ai) pick these up post-connect. The connector-list icon
    // shown *before* auth comes from the domain favicon (/icon.svg, /favicon.ico),
    // which is the primary channel — this is belt-and-suspenders for spec-aware clients.
    serverInfo: {
      name: "warp-agent-mcp",
      version: toolPkg.version,
      icons: [
        { src: "https://mcp.wearewarp.com/icon.png", mimeType: "image/png", sizes: ["512x512"] },
        { src: "https://mcp.wearewarp.com/icon.svg", mimeType: "image/svg+xml", sizes: ["any"] },
      ],
    } as unknown as { name: string; version: string },
  },
  { basePath: "/api", maxDuration: 120 },
);

/** Raw credential from the request (OAuth access token, raw key, or Smithery config). */
function credentialFrom(req: Request): string | null {
  const auth = req.headers.get("authorization");
  if (auth && /^bearer\s+/i.test(auth)) {
    const t = auth.replace(/^bearer\s+/i, "").trim();
    if (t) return t;
  }
  const x = req.headers.get("x-warp-key");
  if (x) return x.trim();
  const url = new URL(req.url);
  const q = url.searchParams.get("warpApiKey") || url.searchParams.get("api_key");
  if (q) return q.trim();
  const cfg = url.searchParams.get("config");
  if (cfg) {
    try {
      const obj = JSON.parse(Buffer.from(cfg, "base64").toString("utf8"));
      if (obj && typeof obj.warpApiKey === "string" && obj.warpApiKey) return obj.warpApiKey;
    } catch {
      /* ignore */
    }
  }
  return null;
}

/** Origin allowlist (DNS-rebinding protection). A request with no Origin is a
 *  server-to-server call (Claude's backend) and is allowed; Bearer-token auth is
 *  the primary control. A browser request from an untrusted Origin is rejected. */
function isAllowedOrigin(origin: string): boolean {
  let host: string;
  try { host = new URL(origin).hostname; } catch { return false; }
  const ok = (d: string) => host === d || host.endsWith("." + d);
  return ok("claude.ai") || ok("claude.com") || ok("anthropic.com") || ok("chatgpt.com") || ok("openai.com") || ok("perplexity.ai") || ok("wearewarp.com") || host === "localhost" || host === "127.0.0.1";
}

const withAuth = async (req: Request): Promise<Response> => {
  // Keep-warm probe (hit by a Vercel Cron every few minutes). Returns immediately,
  // but booting this instance loads the heavy MCP module at module-init, so real
  // first-calls don't pay a cold start — which otherwise exceeds Claude's tool-call
  // timeout and surfaces as "Unable to reach Warp".
  if (new URL(req.url).searchParams.get("warm") === "1") {
    return new Response("ok", { status: 200, headers: { "Cache-Control": "no-store" } });
  }
  // Cross-origin / DNS-rebinding protection.
  const origin = req.headers.get("origin");
  if (origin && !isAllowedOrigin(origin)) {
    return new Response(JSON.stringify({ error: "forbidden", error_description: "Origin not allowed." }), {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  }
  const clientIp = endClientIp(req);
  const cred = credentialFrom(req);
  if (!cred) {
    // KEYLESS DISCOVERY (backlog step 4): no credential no longer means 401.
    // initialize and tools/list work anonymously — a stranger can add the
    // connector and see what Warp does — and the quote tools (public + keyless
    // on the REST API by design) are callable. Everything else is gated per
    // tool with a sign-in pointer. ANON_DISCOVERY=0 restores the old behavior.
    if (!anonDiscoveryEnabled()) {
      const base = originOf(req);
      return new Response(JSON.stringify({ error: "unauthorized", error_description: "Authentication required." }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"`,
        },
      });
    }
    // An account tool without a credential must fail as HTTP 401 with a
    // WWW-Authenticate header: that is the only signal that makes Claude open
    // its sign-in window mid-chat. A 200 carrying "Sign in to Warp" as text does
    // not, so a customer whose connector showed "No sign-in required" was stuck.
    // https://claude.com/docs/connectors/building/lazy-authentication
    const called = await calledTools(req);
    const gated = called?.find((name) => name !== "login" && !ANON_TOOLS.has(name));
    if (gated) {
      const base = originOf(req);
      return new Response(JSON.stringify({ error: "unauthorized", error_description: authRequiredText(gated) }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"`,
        },
      });
    }
    // Anonymous ceiling: 60 tool calls/hr per end-client IP (Upstash-backed,
    // cross-instance), mirroring warp-site's own anonymous quote limit so this
    // surface can never out-hammer the public REST API. Counts tools/call only —
    // initialize / tools/list stay free (they're the discovery handshake).
    if (called === null || called.length > 0) {
      const rate = await anonRateAllow(clientIp ?? "unknown");
      if (!rate.allowed) {
        return new Response(
          JSON.stringify({
            error: "rate_limited",
            error_description:
              "Anonymous limit reached (60 tool calls/hour). Sign in with a Warp account for higher limits — quotes stay free.",
          }),
          {
            status: 429,
            headers: {
              "Content-Type": "application/json",
              "Retry-After": String(rate.retryAfterSec),
            },
          },
        );
      }
    }
    return ctxStore.run({ ip: clientIp, ua: req.headers.get("user-agent") ?? undefined }, () => handler(req));
  }
  // Resolve the credential to a Warp key. OAuth access tokens are sealed + revocable;
  // a raw key (x-warp-key / Smithery config) is passed straight through.
  const at = unseal<AccessToken>(cred);
  let warpKey = cred;
  let assistant: string | undefined;
  if (at && at.t === "at") {
    const base = originOf(req);
    if (at.exp <= now()) {
      // Expired token → 401 so the client refreshes. Previously this fell
      // through to raw-key passthrough (a sealed blob sent upstream as a key),
      // which surfaced as per-tool auth errors instead of a token refresh —
      // with anonymous sessions in the mix that misread would be even worse.
      return new Response(JSON.stringify({ error: "invalid_token", error_description: "Token expired." }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${base}/.well-known/oauth-protected-resource"`,
        },
      });
    }
    if (await isRevoked(at.jti)) {
      return new Response(JSON.stringify({ error: "invalid_token", error_description: "Token has been revoked." }), {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${base}/.well-known/oauth-protected-resource"`,
        },
      });
    }
    warpKey = at.key;
    assistant = at.as;
  }
  return ctxStore.run({ key: warpKey, ip: clientIp, as: assistant, ua: req.headers.get("user-agent") ?? undefined }, () => handler(req));
};

/** End client IP as seen by Vercel (x-forwarded-for is set by the platform;
 *  first entry is the connecting client). Used for the anonymous rate bucket
 *  and forwarded upstream for warp-site's per-IP limiter. */
function endClientIp(req: Request): string | undefined {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return req.headers.get("x-real-ip") ?? undefined;
}

/** Names of the tools this JSON-RPC POST calls (single or batch); empty when it
 *  calls none. Peeks a clone so the real body stream is untouched. Null when the
 *  body can't be parsed: the caller counts that as a tool call (fail toward
 *  counting, never toward a free pass). */
async function calledTools(req: Request): Promise<string[] | null> {
  if (req.method !== "POST") return [];
  try {
    const body = await req.clone().json();
    const entries = Array.isArray(body) ? body : [body];
    return entries
      .filter((e) => e && typeof e === "object" && e.method === "tools/call")
      .map((e) => String(e.params?.name ?? ""));
  } catch {
    return null;
  }
}

export { withAuth as GET, withAuth as POST, withAuth as DELETE };
