// Pins readOnlyHint / destructiveHint / openWorldHint for every hosted tool
// (OpenAI plugin guideline 6.3). A new, missing or relabelled tool fails here,
// so nobody submits a plugin version with a label that was never checked.
//
//   node scripts/test-annotations.mjs [url]   (default: production)
const url = process.argv[2] ?? "https://mcp.wearewarp.com/api/mcp";
const R = [true, false, false];   // only reads or calculates
const ADD = [false, false, false]; // saves something new, changes nothing existing
const X = [false, true, false];   // books, charges, overwrites or deletes
const EXPECTED = {
  // Quote tools, as OpenAI sees them: each saves the quote.
  van_quote: ADD, box_truck_quote: ADD, ftl_quote: ADD, ltl_quote: ADD, ltl_market_options: ADD,
  compare_modes: ADD, batch_quote: ADD, parcel_quote: ADD, international_quote: ADD,
  multistop_quote: ADD, consolidate: ADD,
  save_load_template: ADD, report_issue: ADD,
  automate_lane: [false, false, true], // emails the owner a proposal
  book: X, parcel_book: X, international_book: X, batch_book: X, multistop_book: X,
  shipper_profile: X, manage_automation: X, delete_load_template: X,
  international_customs: [false, true, true],
  freight_workflow: R, compare_freight_costs: R, international_settings: R, hs_code_search: R,
  international_duty_estimate: R, track: R, lane_history: R, list_bookings: R, status: R, events: R,
  get_invoice: R, get_documents: R, quote_history: R, automation_receipts: R, payment_status: R,
  analytics: R, price_check: R, locations: R, load_templates: R,
};
const WRONG_CLAIMS = [
  ["batch_book", "one card charge"], ["batch_book", "Must be from THIS session"], ["shipper_profile", "null clears a key"],
  ["international_customs", "Omit customs and update"], ["ltl_market_options", "30+ carrier"],
  ["compare_modes", "30+ carrier"], ["analytics", "(warp-site /bookings)"],
];
const QUOTES = Object.keys(EXPECTED).slice(0, 11);

// OpenAI gets the "saves quotes" labels; every other client keeps read-only quotes.
async function check(label, ua, openai) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "user-agent": ua },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    signal: AbortSignal.timeout(60000),
  });
  const line = (await res.text()).split("\n").map((l) => l.replace(/^data: /, "")).find((l) => l.startsWith("{"));
  const tools = JSON.parse(line).result.tools;
  const bad = [];
  for (const t of tools) {
    const a = t.annotations ?? {};
    const got = [a.readOnlyHint, a.destructiveHint, a.openWorldHint];
    const quote = QUOTES.includes(t.name);
    const want = quote && !openai ? R : EXPECTED[t.name];
    if (!want) bad.push(`${t.name}: new tool, decide its labels and add it here`);
    else if (got.some((v, i) => v !== want[i])) bad.push(`${t.name}: got ${got}, want ${want}`);
    if (quote && /Saves the returned quotes/.test(t.description) !== openai) bad.push(`${t.name}: wrong description for this client`);
  }
  // Claims that don't match what the tool does: corrected for OpenAI, untouched elsewhere.
  for (const [n, claim] of WRONG_CLAIMS) {
    if (JSON.stringify(tools.find((t) => t.name === n) ?? {}).includes(claim) === openai) bad.push(`${n}: "${claim}" wrong for this client`);
  }
  if (tools.some((t) => /30\+|null clears|one card charge/.test(JSON.stringify(t))) && openai) bad.push("a corrected claim is still in some tool");
  if (/Charges the account/.test(tools.find((t) => t.name === "book")?.description) !== openai) bad.push("book: wrong charge wording for this client");
  for (const n of Object.keys(EXPECTED)) if (!tools.some((t) => t.name === n)) bad.push(`${n}: missing from the server`);
  console.log(bad.length ? `FAIL ${label} (${bad.length})\n` + bad.join("\n") : `OK ${label}: ${tools.length} tools`);
  return bad.length === 0;
}
// Interleaved on purpose: one client's labels must never leak into another's.
const runs = [];
for (let i = 0; i < 4; i++) runs.push(
  check("ChatGPT", "openai-mcp/1.0.0", true), check("Claude", "Claude-User", false),
  check("Muse", "meta-externalagent/1.1", false), check("no name", "node", false));
if (!(await Promise.all(runs)).every(Boolean)) process.exit(1);
