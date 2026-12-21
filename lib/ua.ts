// Distinctive User-Agent for every call this hosted connector makes to the Warp
// backend, so its traffic is attributable server-side (the MCP "door") instead
// of arriving as anonymous serverless egress. Bump the version on release.
//
// Note: the warp-agent-mcp package (which this connector wraps) defaults its own
// `warp-agent-mcp/*` UA *before* the extraHeaders() spread, so passing this
// through extraHeaders correctly overrides it — connector traffic identifies as
// warp-mcp-remote, direct npm/stdio traffic as warp-agent-mcp.
export const CONNECTOR_UA = "warp-mcp-remote/0.4.2";

/**
 * Short, stable name for the assistant a user connected from, derived from the
 * clientName() of its OAuth redirect_uri. Lands in warp-site's api_event
 * user_agent column, so quotes, sign-ups and bookings can be counted per
 * assistant (Muse, Claude, ChatGPT...). The source classification is a prefix
 * match on "warp-mcp-remote/", so this suffix never changes it.
 */
export function assistantSlug(client?: string): string | undefined {
  if (!client) return undefined;
  const c = client.trim().toLowerCase();
  if (!c || c === "unknown") return undefined;
  if (c === "agent.meta.ai" || c === "meta.ai" || c.endsWith(".meta.ai")) return "muse";
  const slug = c.replace(/[^a-z0-9.-]/g, "").slice(0, 40);
  return slug || undefined;
}

/** CONNECTOR_UA plus the assistant, e.g. "warp-mcp-remote/0.4.2 (assistant=muse)". */
export function connectorUA(assistant?: string): string {
  return assistant ? `${CONNECTOR_UA} (assistant=${assistant})` : CONNECTOR_UA;
}
