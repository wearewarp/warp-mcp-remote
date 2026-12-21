// Card-on-file for the connector auth page. After a user signs up (or signs in)
// we can let them add a card without leaving the connect window, writing to the
// SAME card on file the wearewarp.com/agents/account page uses.
//
// Flow (mirrors the onboard "update card" path):
//   1. update-card-intent { agent_id, session_token } -> { client_secret }
//      (a fresh Stripe SetupIntent on the agent's existing Stripe customer;
//       setup-card is new-account-only and 409s an existing account by design)
//   2. browser: Stripe Elements + stripe.confirmSetup(client_secret) -> payment_method
//   3. save-payment-method { agent_id, payment_method_id, session_token }
//      -> sets it as the default so /api/v1/book stops returning 402.
//
// All the Stripe *secret*-key work stays server-side inside warp-site; this
// service only ever handles the public client_secret + publishable key.
import { connectorUA } from "./ua";

const WARP_SITE = process.env.WARP_SITE_URL ?? "https://www.wearewarp.com";

function headers(ip?: string, assistant?: string): Record<string, string> {
  return {
    "user-agent": connectorUA(assistant),
    "Content-Type": "application/json",
    ...(ip ? { "X-Forwarded-For": ip } : {}),
  };
}

export type CardIntent = { ok: true; clientSecret: string } | { ok: false; error: string };

/** Step 1 — mint a SetupIntent client_secret for an existing agent's customer. */
export async function cardIntent(agentId: string, sessionToken: string, ip?: string, assistant?: string): Promise<CardIntent> {
  try {
    const res = await fetch(`${WARP_SITE}/api/v1/agents/update-card-intent`, {
      method: "POST",
      headers: headers(ip, assistant),
      body: JSON.stringify({ agent_id: agentId, session_token: sessionToken }),
      signal: AbortSignal.timeout(20000),
    });
    const data = (await res.json().catch(() => ({}))) as { client_secret?: string; error?: string };
    if (!res.ok || !data.client_secret) {
      return { ok: false, error: data.error || "Could not start the card setup." };
    }
    return { ok: true, clientSecret: data.client_secret };
  } catch {
    return { ok: false, error: "Could not reach the Warp card service." };
  }
}

export type SaveCard = { ok: true } | { ok: false; error: string };

/** Step 3 — record the confirmed payment method as the account's default. */
export async function savePaymentMethod(
  agentId: string,
  paymentMethodId: string,
  sessionToken: string,
  ip?: string,
  assistant?: string,
): Promise<SaveCard> {
  try {
    const res = await fetch(`${WARP_SITE}/api/v1/agents/save-payment-method`, {
      method: "POST",
      headers: headers(ip, assistant),
      body: JSON.stringify({ agent_id: agentId, payment_method_id: paymentMethodId, session_token: sessionToken }),
      signal: AbortSignal.timeout(20000),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) return { ok: false, error: data.error || "Could not save the card." };
    return { ok: true };
  } catch {
    return { ok: false, error: "Could not reach the Warp card service." };
  }
}

// ── NMI (Warp billing's card gateway since 2026-12-15) ─────────────
// gw refuses Stripe cards on NMI accounts, so a Stripe card saved here could
// never be charged. The card page now draws NMI's Collect.js fields with gw's
// public tokenization key, and the single-use token is saved on the account by
// warp-site (POST /api/v1/agents/save-nmi-card), which calls gw with the
// customer's session. No charge; this service never sees the card number.

/** gw's public NMI tokenization key, served by warp-site. Null when unavailable. */
export async function nmiTokenizationKey(): Promise<string | null> {
  try {
    const res = await fetch(`${WARP_SITE}/api/v1/agents/save-nmi-card`, { headers: { "user-agent": connectorUA() }, signal: AbortSignal.timeout(10000) });
    const data = (await res.json().catch(() => ({}))) as { tokenization_key?: string };
    return res.ok && data.tokenization_key ? data.tokenization_key : null;
  } catch {
    return null;
  }
}

export type SaveNmi = { ok: true } | { ok: false; error: string; code?: string };

/** Save the card behind a single-use NMI payment token on the agent's Warp account. Never retried. */
export async function saveNmiCard(
  agentId: string,
  sessionToken: string,
  paymentToken: string,
  cardHolder: string,
  ip?: string,
  assistant?: string,
): Promise<SaveNmi> {
  try {
    const res = await fetch(`${WARP_SITE}/api/v1/agents/save-nmi-card`, {
      method: "POST",
      headers: headers(ip, assistant),
      body: JSON.stringify({ agent_id: agentId, session_token: sessionToken, payment_token: paymentToken, card_holder: cardHolder }),
      signal: AbortSignal.timeout(80000),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string; code?: string };
    if (!res.ok) return { ok: false, error: data.error || "The card was not saved. Nothing was charged.", code: data.code };
    return { ok: true };
  } catch {
    return { ok: false, error: "We could not confirm the card was saved. Nothing was charged. Try again, or add it later at wearewarp.com/agents/account." };
  }
}
