import { unseal, seal, now, CODE_TTL, randomId, type ClientToken, type AuthCode } from "@/lib/oauth";
import { loginAndGetKey } from "@/lib/warpAuth";
import { startSignup, verifySignup, type SignupFields } from "@/lib/warpSignup";
import { nmiTokenizationKey, saveNmiCard } from "@/lib/warpCard";
import { notifyConnector, clientName, isAlertableFailure } from "@/lib/alerts";
import { assistantSlug } from "@/lib/ua";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type P = {
  response_type: string;
  client_id: string;
  redirect_uri: string;
  state: string;
  code_challenge: string;
  code_challenge_method: string;
  scope: string;
};

const FIELDS: (keyof P)[] = ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope"];

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ESC[c] ?? c);

function readParams(src: URLSearchParams | FormData): P {
  const g = (k: string) => String(src.get(k) ?? "");
  return { response_type: g("response_type"), client_id: g("client_id"), redirect_uri: g("redirect_uri"), state: g("state"), code_challenge: g("code_challenge"), code_challenge_method: g("code_challenge_method"), scope: g("scope") };
}

function validate(p: P): { ok: boolean; error?: string } {
  if (p.response_type !== "code") return { ok: false, error: "response_type must be 'code'" };
  if (!p.code_challenge) return { ok: false, error: "PKCE code_challenge is required" };
  if (p.code_challenge_method !== "S256") return { ok: false, error: "code_challenge_method must be S256" };
  const client = unseal<ClientToken>(p.client_id);
  if (!client || client.t !== "client") return { ok: false, error: "invalid client_id" };
  if (!client.redirect_uris.includes(p.redirect_uri)) return { ok: false, error: "redirect_uri not registered for this client" };
  return { ok: true };
}

const hiddenParams = (p: P) => FIELDS.map((f) => `<input type="hidden" name="${f}" value="${esc(p[f])}">`).join("");

// The authorize page (login), the create-account page (signup), and the code
// entry page (otp) share one card + dithered backdrop. Palette + backdrop notes
// live with STYLE / DITHER below; each screen only swaps the card body.
const STYLE = `<style>
  /* Matches the wearewarp.com hero: Space Grotesk, glass card, inset input wells,
     and the mint CTA with its sheen sweep and press-down feel. */
  :root{
    --ink:#0c121e; --panel:rgba(19,28,42,.65);
    --text:#f0f2f5; --muted:rgba(240,242,245,.62); --dim:rgba(240,242,245,.45);
    --line:rgba(255,255,255,.08); --line-2:rgba(255,255,255,.1);
    --mint:#4ade80; --danger:#f87171;
    --ease:cubic-bezier(.22,1,.36,1);
  }
  *{box-sizing:border-box}
  html,body{margin:0;min-height:100vh}
  body{
    font-family:"Space Grotesk",-apple-system,system-ui,"Segoe UI",sans-serif;
    color:var(--text);-webkit-font-smoothing:antialiased;
    background:radial-gradient(120% 90% at 80% -10%,#16283a 0%,#131c2a 55%,#0a111b 100%);
    display:flex;align-items:center;justify-content:center;padding:24px 16px;
  }
  #dither{position:fixed;inset:0;width:100vw;height:100vh;z-index:0;pointer-events:none}
  .card{
    position:relative;z-index:1;width:100%;max-width:420px;
    background:radial-gradient(circle at 0 0,rgba(74,222,128,.05),transparent 40%),var(--panel);
    border:1px solid var(--line-2);border-radius:20px;padding:32px 28px 26px;
    box-shadow:inset 0 1px 0 rgba(255,255,255,.06),0 8px 32px rgba(0,0,0,.3);
    backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  }
  .logo{display:block;margin:0 auto 26px;height:26px;width:auto}
  h1{font-size:26px;font-weight:700;letter-spacing:-.02em;line-height:1.15;margin:0 0 8px;text-align:center}
  .sub{font-size:14.5px;color:var(--muted);line-height:1.55;margin:0 0 20px;text-align:center}
  .chip{
    display:flex;align-items:center;justify-content:center;gap:8px;width:fit-content;max-width:100%;
    margin:0 auto 22px;padding:7px 14px;border-radius:999px;
    background:rgba(12,18,30,.7);border:1px solid var(--line);font-size:12.5px;
  }
  .chip .dot{width:7px;height:7px;border-radius:99px;background:var(--mint);box-shadow:0 0 10px rgba(74,222,128,.7);flex:0 0 auto}
  .chip span{color:var(--dim)} .chip strong{color:var(--text);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .err{
    background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.35);color:#fecaca;
    border-radius:10px;padding:10px 12px;font-size:13.5px;margin:0 0 16px;line-height:1.5;
  }
  label{display:block;font-size:10.5px;font-weight:500;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);margin:0 0 7px 2px}
  input[type=email],input[type=password],input[type=text],input[type=tel]{
    width:100%;height:52px;padding:0 16px;margin-bottom:16px;outline:none;appearance:none;
    font-family:inherit;font-size:16px;font-weight:500;color:var(--text);caret-color:var(--mint);
    background:rgba(12,18,30,.7);border:1px solid var(--line);border-radius:10px;
    box-shadow:inset 0 1px 2px rgba(0,0,0,.45),inset 0 -1px 0 rgba(255,255,255,.03);
    transition:border-color .2s,box-shadow .2s,background .2s;
  }
  input::placeholder{color:rgba(176,184,196,.35)}
  /* Keep browser autofill on the dark input wells instead of the default tint. */
  input:-webkit-autofill,input:-webkit-autofill:hover,input:-webkit-autofill:focus{
    -webkit-text-fill-color:var(--text);caret-color:var(--mint);
    -webkit-box-shadow:0 0 0 1000px #0e1522 inset,inset 0 1px 2px rgba(0,0,0,.45);
    transition:background-color 9999s ease-out 0s;
  }
  label.check{display:flex;align-items:center;gap:10px;margin:2px 0 8px 2px;font-size:13px;font-weight:400;letter-spacing:normal;text-transform:none;color:var(--muted);cursor:pointer}
  label.check input{width:16px;height:16px;margin:0;accent-color:var(--mint)}
  input:focus{
    background:rgba(12,18,30,.9);border-color:rgba(74,222,128,.5);
    box-shadow:inset 0 0 0 1px rgba(74,222,128,.4),inset 0 1px 2px rgba(0,0,0,.4),0 0 18px -4px rgba(74,222,128,.35);
  }
  .row{display:flex;gap:12px} .row > div{flex:1 1 0;min-width:0}
  .otp{letter-spacing:.5em;text-align:center;font-size:22px;font-weight:600}
  .hp{position:absolute;left:-9999px;width:1px;height:1px;opacity:0}
  button{
    position:relative;isolation:isolate;overflow:hidden;cursor:pointer;
    width:100%;height:52px;margin-top:6px;padding:0 20px;
    font-family:inherit;font-size:15.2px;font-weight:700;letter-spacing:-.01em;color:#06140b;
    background-color:var(--mint);
    background-image:linear-gradient(rgba(255,255,255,.22),rgba(255,255,255,0) 46%,rgba(0,0,0,.14));
    border:1px solid transparent;border-radius:10px;
    box-shadow:0 10px 26px rgba(74,222,128,.32),0 2px 10px rgba(74,222,128,.22),inset 0 1px 0 rgba(255,255,255,.45),inset 0 -1px 0 rgba(0,0,0,.12);
    transition:transform .18s var(--ease),box-shadow .24s ease;
    -webkit-tap-highlight-color:transparent;touch-action:manipulation;
  }
  button::after{
    content:"";position:absolute;top:0;bottom:0;left:-60%;width:45%;z-index:1;pointer-events:none;
    background:linear-gradient(100deg,transparent,rgba(255,255,255,.55),transparent);
    transform:translateX(0);animation:glimmer 4.2s var(--ease) 1.2s infinite;
  }
  @keyframes glimmer{0%{transform:translateX(0)}22%,100%{transform:translateX(360%)}}
  button:hover:not(:disabled){
    transform:translateY(-2px);
    box-shadow:0 16px 42px rgba(74,222,128,.52),0 0 26px rgba(74,222,128,.3),inset 0 1px 0 rgba(255,255,255,.5),inset 0 -1px 0 rgba(0,0,0,.12);
  }
  button:active:not(:disabled),button.pressed{
    transform:translateY(0) scale(.97);
    box-shadow:0 2px 8px rgba(74,222,128,.2),inset 0 1px 0 rgba(255,255,255,.2),inset 0 -1px 0 rgba(0,0,0,.12);
  }
  button:disabled{opacity:.7;cursor:wait}
  button.ghost{background:transparent;background-image:none;box-shadow:none;color:var(--dim);height:40px;font-weight:500;font-size:13.5px}
  button.ghost::after{display:none}
  .cancel{display:block;text-align:center;margin-top:16px;font-size:13.5px;color:var(--dim);text-decoration:none}
  .cancel:hover{color:var(--muted)}
  .foot{font-size:13.5px;color:var(--dim);line-height:1.6;text-align:center;margin:20px 0 0}
  .foot a{color:var(--mint);font-weight:600;text-decoration:none;cursor:pointer}
  .fine{font-size:12px;color:var(--dim);line-height:1.6;text-align:center;margin:18px 0 0;padding-top:16px;border-top:1px solid var(--line)}
  @media (prefers-reduced-motion: reduce){
    button,button:hover:not(:disabled),button:active:not(:disabled){transition:none!important;transform:none!important}
    button::after{animation:none!important}
  }
</style>`;

const LOGO = `<svg class="logo" viewBox="0 0 660 186" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Warp">
  <path d="M660 185.035H0V0H660V185.035ZM14.0597 171.327H646.141V13.9593H14.0597V171.327Z" fill="#00FF33"/>
  <path d="M300.976 53.2756L332.509 131.608H351.239L319.705 53.2756H300.976Z" fill="#00FF33"/>
  <path d="M215.919 131.608H234.648L266.182 53.2756H247.453L215.919 131.608Z" fill="#00FF33"/>
  <path d="M150.892 107.405L136.431 71.3523H115.593L101.131 107.405L78.2342 53.2756H60.0068L93.047 131.608H109.517L125.987 90.5839L142.457 131.608H158.927L192.017 53.2756H173.739L150.892 107.405Z" fill="#00FF33"/>
  <path d="M471.856 82.8511C471.816 75.0646 468.691 67.6113 463.166 62.1242C457.642 56.6371 450.167 53.5636 442.381 53.5769H388.502V131.608H405.323V112.125H440.021L447.854 131.608H465.981L456.691 108.41C461.258 105.886 465.065 102.183 467.715 97.6881C470.364 93.1928 471.759 88.0691 471.755 82.8511H471.856ZM405.323 70.3481H442.381C445.71 70.3481 448.903 71.6706 451.257 74.0248C453.611 76.379 454.934 79.572 454.934 82.9013C454.934 86.2307 453.611 89.4236 451.257 91.7778C448.903 94.132 445.71 95.4546 442.381 95.4546H405.323V70.3481Z" fill="#00FF33"/>
  <path d="M570.768 53.5769H516.939V131.608H533.711V112.125H570.768C574.612 112.125 578.419 111.368 581.971 109.897C585.522 108.426 588.749 106.269 591.468 103.551C594.186 100.833 596.342 97.6055 597.814 94.0538C599.285 90.5021 600.042 86.6954 600.042 82.8511C600.042 79.0067 599.285 75.2 597.814 71.6483C596.342 68.0966 594.186 64.8695 591.468 62.1511C588.749 59.4327 585.522 57.2764 581.971 55.8053C578.419 54.3341 574.612 53.5769 570.768 53.5769ZM570.768 95.4043H533.711V70.2978H570.768C574.097 70.2978 577.29 71.6204 579.644 73.9746C581.998 76.3288 583.321 79.5217 583.321 82.8511C583.321 86.1804 581.998 89.3734 579.644 91.7276C577.29 94.0818 574.097 95.4043 570.768 95.4043Z" fill="#00FF33"/>
  <path d="M292.04 76.1794H275.219V94.1557H292.04V76.1794Z" fill="#00FF33"/>
  <path d="M275.219 131.615H292.04V113.84H275.219V131.615Z" fill="#00FF33"/>
</svg>`;

const PRESS = `<script>
document.addEventListener("pointerdown", function (e) {
  var b = e.target.closest && e.target.closest("button");
  if (!b || b.disabled) return;
  b.classList.add("pressed");
  try { if (navigator.vibrate) navigator.vibrate(8); } catch (err) {}
}, { passive: true });
["pointerup", "pointercancel", "pointerleave"].forEach(function (t) {
  document.addEventListener(t, function () { document.querySelectorAll("button.pressed").forEach(function (b) { b.classList.remove("pressed"); }); }, { passive: true });
});
</script>`;

const DITHER = `<script>
(function () {
  "use strict";
  var cv = document.getElementById("dither");
  if (!cv || !cv.getContext) return;
  var ctx = cv.getContext("2d");
  if (!ctx) return;
  var PIXEL = 3, LEVELS = 4, RADIUS = 0.5, SOFTNESS = 1, STRENGTH = 0.8, BASE = 0.14, FOLLOW = 3;
  var DARK = [10, 17, 27], MINT = [74, 222, 128], BLUE = [56, 189, 248];
  var B = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
  var W = 0, H = 0, CW = 0, CH = 0, img = null, off = null, octx = null;
  function size() {
    W = Math.max(1, window.innerWidth); H = Math.max(1, window.innerHeight);
    CW = Math.ceil(W / PIXEL); CH = Math.ceil(H / PIXEL);
    cv.width = W; cv.height = H;
    off = document.createElement("canvas"); off.width = CW; off.height = CH;
    octx = off.getContext("2d");
    img = octx ? octx.createImageData(CW, CH) : null;
  }
  size();
  var px = 0.72, py = 0.3, tx = px, ty = py, act = 0, tact = 0, lastMove = 0;
  var reduce = false;
  try { reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) {}
  function frame(t) {
    if (!img || !octx) return;
    var d = img.data, aspect = W / H;
    var minorR = RADIUS * (aspect > 1 ? 1 : aspect);
    var inner = minorR * (1 - SOFTNESS), i = 0;
    for (var y = 0; y < CH; y++) {
      var v = y / CH;
      for (var x = 0; x < CW; x++) {
        var u = x / CW, drift = t * 0.00004;
        var mintD = Math.hypot((u - (0.78 + Math.sin(drift * 2.1) * 0.05)) * aspect, v - (0.22 + Math.cos(drift * 1.7) * 0.05));
        var blueD = Math.hypot((u - (0.15 + Math.cos(drift * 1.3) * 0.04)) * aspect, v - (0.85 + Math.sin(drift * 1.9) * 0.04));
        var lum = 0.16 + 0.1 * (1 - v) + Math.max(0, 0.66 - mintD * 1.15) + Math.max(0, 0.3 - blueD * 0.9);
        if (lum > 1) lum = 1;
        var thr = (B[(y % 4) * 4 + (x % 4)] + 0.5) / 16;
        var q = Math.floor(lum * LEVELS + thr) / LEVELS; if (q > 1) q = 1;
        var dist = Math.hypot((u - px) * aspect, v - py), lens = 0;
        if (act > 0.003) { var rr = minorR * act; lens = dist >= rr ? 0 : (dist <= inner * act ? 1 : 1 - (dist - inner * act) / Math.max(rr - inner * act, 1e-4)); }
        var mask = Math.max(lens, BASE) * STRENGTH, apply = thr <= mask ? 1 : 0;
        var bmix = Math.max(0, 0.5 - blueD) * 1.2; if (bmix > 0.55) bmix = 0.55;
        var lr = MINT[0] + (BLUE[0] - MINT[0]) * bmix, lg = MINT[1] + (BLUE[1] - MINT[1]) * bmix, lb = MINT[2] + (BLUE[2] - MINT[2]) * bmix;
        var qq = apply ? q : lum * 0.4;
        d[i] = DARK[0] + (lr - DARK[0]) * qq; d[i + 1] = DARK[1] + (lg - DARK[1]) * qq; d[i + 2] = DARK[2] + (lb - DARK[2]) * qq; d[i + 3] = 255;
        i += 4;
      }
    }
    octx.putImageData(img, 0, 0);
    ctx.imageSmoothingEnabled = false; ctx.clearRect(0, 0, W, H);
    ctx.drawImage(off, 0, 0, CW, CH, 0, 0, CW * PIXEL, CH * PIXEL);
  }
  frame(0);
  if (reduce) return;
  var running = false, prev = 0;
  function loop(ts) {
    if (!running) return;
    var dt = Math.min((ts - prev) / 1000, 1 / 30) || 0; prev = ts;
    var ease = 1 - Math.exp(-dt * FOLLOW);
    px += (tx - px) * ease; py += (ty - py) * ease; act += (tact - act) * ease;
    frame(ts);
    var settled = Math.abs(tx - px) < 5e-4 && Math.abs(ty - py) < 5e-4 && Math.abs(tact - act) < 1e-3 && (performance.now() - lastMove > 4000);
    if (settled || document.hidden) { running = false; return; }
    requestAnimationFrame(loop);
  }
  function start() { if (running) return; running = true; prev = performance.now(); requestAnimationFrame(loop); }
  window.addEventListener("pointermove", function (e) { tx = e.clientX / W; ty = e.clientY / H; tact = 1; lastMove = performance.now(); start(); }, { passive: true });
  window.addEventListener("pointerleave", function () { tact = 0; start(); }, { passive: true });
  window.addEventListener("resize", function () { size(); frame(performance.now()); start(); });
  document.addEventListener("visibilitychange", function () { if (!document.hidden) { frame(performance.now()); start(); } });
  start();
})();
</script>`;

function destOf(p: P): { dest: string; deny: string } {
  let dest = p.redirect_uri, deny = "";
  try {
    const u = new URL(p.redirect_uri);
    dest = u.host;
    u.searchParams.set("error", "access_denied");
    if (p.state) u.searchParams.set("state", p.state);
    deny = u.toString();
  } catch { /* invalid redirect_uri — already rejected by validate() */ }
  return { dest, deny };
}

function shell(p: P, opts: { title: string; sub: string; error?: string; body: string; foot: string }): Response {
  const { dest } = destOf(p);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#131c2a"><title>${esc(opts.title)} · Warp</title>
<meta property="og:title" content="Connect your Warp account"><meta property="og:description" content="Sign in or sign up with Warp to connect your freight assistant.">
<meta property="og:image" content="https://mcp.wearewarp.com/og-connect.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta property="og:site_name" content="Warp"><meta name="twitter:card" content="summary_large_image">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
${STYLE}</head>
<body>
  <canvas id="dither" aria-hidden="true"></canvas>
  <main class="card">
    ${LOGO}
    <h1>${esc(opts.title)}</h1>
    <p class="sub">${opts.sub}</p>
    <div class="chip"><span class="dot"></span><span>Authorizing</span><strong>${esc(dest)}</strong></div>
    ${opts.error ? `<div class="err">${esc(opts.error)}</div>` : ""}
    ${opts.body}
    ${opts.foot}
  </main>
  ${DITHER}
  ${PRESS}
</body></html>`;
  return new Response(html, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

/** Screen 1 — sign in (default). */
function loginPage(p: P, errorMsg?: string): Response {
  const { deny } = destOf(p);
  const signupUrl = `/authorize?screen=signup&${FIELDS.map((f) => `${f}=${encodeURIComponent(p[f])}`).join("&")}`;
  const body = `<form method="POST" action="/authorize">
      ${hiddenParams(p)}
      <input type="hidden" name="mode" value="login">
      <label for="email">Email</label>
      <input id="email" name="email" type="email" autocomplete="email" required autofocus>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <label class="check"><input type="checkbox" name="update_card" value="1"> Update the card on file after signing in</label>
      <button type="submit">Sign in &amp; authorize</button>
    </form>
    ${deny ? `<a class="cancel" href="${esc(deny)}">Cancel and return</a>` : ""}`;
  const foot = `<p class="foot">New to Warp? <a href="${esc(signupUrl)}">Create an account &rarr;</a></p>
    <p class="fine">Your password goes only to Warp, never to the assistant. Booking through the assistant charges the card on file with your Warp account.</p>`;
  return shell(p, { title: "Sign in to Warp", sub: "Connect your Warp account so this assistant can quote, book, and track freight on your behalf.", error: errorMsg, body, foot });
}

/** Screen 2 — create account. */
function signupPage(p: P, errorMsg?: string, prefill: Partial<SignupFields> = {}): Response {
  const loginUrl = `/authorize?${FIELDS.map((f) => `${f}=${encodeURIComponent(p[f])}`).join("&")}`;
  const v = (s?: string) => esc(s ?? "");
  const body = `<form method="POST" action="/authorize">
      ${hiddenParams(p)}
      <input type="hidden" name="mode" value="signup">
      <input type="hidden" name="form_rendered_at" value="${Date.now()}">
      <div class="hp" aria-hidden="true"><label>Website<input type="text" name="website" tabindex="-1" autocomplete="off"></label><label>Preferred contact<input type="text" name="contact_pref_alt" tabindex="-1" autocomplete="off"></label></div>
      <div class="row">
        <div><label for="firstName">First name</label><input id="firstName" name="firstName" type="text" autocomplete="given-name" value="${v(prefill.firstName)}" required autofocus></div>
        <div><label for="lastName">Last name</label><input id="lastName" name="lastName" type="text" autocomplete="family-name" value="${v(prefill.lastName)}" required></div>
      </div>
      <label for="company">Company <span style="text-transform:none;color:var(--dim);font-weight:400">(optional)</span></label>
      <input id="company" name="companyName" type="text" autocomplete="organization" value="${v(prefill.companyName)}">
      <label for="su-email">Email</label>
      <input id="su-email" name="email" type="email" autocomplete="email" value="${v(prefill.email)}" required>
      <label for="phone">Phone</label>
      <input id="phone" name="phone" type="tel" autocomplete="tel" value="${v(prefill.phone)}" required>
      <label for="su-password">Password</label>
      <input id="su-password" name="password" type="password" autocomplete="new-password" required>
      <button type="submit">Create account</button>
    </form>`;
  const foot = `<p class="foot">Already have an account? <a href="${esc(loginUrl)}">Sign in &rarr;</a></p>
    <p class="fine">8+ characters with an uppercase letter and a number. We'll email a code to confirm it's you. Your details go only to Warp.</p>`;
  return shell(p, { title: "Create your Warp account", sub: "Set up freight booking without leaving this window. Takes about a minute.", error: errorMsg, body, foot });
}

/** Screen 3 — verify the emailed code (carries the signup fields forward). */
function otpPage(p: P, f: SignupFields, challengeId: string, errorMsg?: string): Response {
  const carried: (keyof SignupFields)[] = ["email", "password", "firstName", "lastName", "phone", "companyName"];
  const carry = carried.map((k) => `<input type="hidden" name="${k}" value="${esc(String(f[k] ?? ""))}">`).join("");
  const body = `<form method="POST" action="/authorize">
      ${hiddenParams(p)}
      <input type="hidden" name="mode" value="otp">
      <input type="hidden" name="challenge_id" value="${esc(challengeId)}">
      ${carry}
      <label for="otp">Verification code</label>
      <input id="otp" name="otp" class="otp" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="8" required autofocus>
      <button type="submit">Verify &amp; create account</button>
    </form>`;
  const foot = `<p class="fine">We emailed a code to <strong style="color:var(--muted)">${esc(f.email)}</strong>. Enter it above to finish. Check spam if it's not there in a minute.</p>`;
  return shell(p, { title: "Check your email", sub: "Enter the code we just sent to confirm your account.", error: errorMsg, body, foot });
}

function fieldsFrom(form: FormData): SignupFields {
  const s = (k: string) => String(form.get(k) ?? "").trim();
  return {
    email: s("email"),
    password: String(form.get("password") ?? ""),
    firstName: s("firstName"),
    lastName: s("lastName"),
    phone: s("phone"),
    companyName: s("companyName") || undefined,
    website: String(form.get("website") ?? ""),
    contactPrefAlt: String(form.get("contact_pref_alt") ?? ""),
    formRenderedAt: s("form_rendered_at") || undefined,
  };
}

function issueCode(p: P, key: string): Response {
  const as = assistantSlug(clientName(p.redirect_uri));
  const code = seal<AuthCode>({ t: "code", key, cc: p.code_challenge, ru: p.redirect_uri, ci: p.client_id, exp: now() + CODE_TTL, jti: randomId(), ...(as ? { as } : {}) });
  const dest = new URL(p.redirect_uri);
  dest.searchParams.set("code", code);
  if (p.state) dest.searchParams.set("state", p.state);
  return Response.redirect(dest.toString(), 302);
}

// The card step happens BEFORE the auth code is issued, so the wak_live_ key
// can't live in a client-side field while the user types a card. Seal it (plus
// the ids the save call needs) into a short-lived encrypted blob the browser
// only echoes back. Same AES-GCM sealing the auth code uses.
type Pending = { t: "pending"; key: string; ai: string; st: string; exp: number };
const CARD_TTL = 900; // 15 min to enter a card

/** Screen 4 — add a card through NMI (Collect.js), saved on the same Warp
 *  account as wearewarp.com/agents/account. Stripe cards can't be charged since
 *  Warp billing moved cards to NMI on 2026-12-15. */
function cardPage(p: P, nmiKey: string, pending: string, updating = false, error = ""): Response {
  const box = "height:44px;border:1px solid rgba(127,127,127,.35);border-radius:10px;padding:0 10px;margin:0 0 10px;background:rgba(127,127,127,.06)";
  const body = `<div id="pay-err" class="err" style="${error ? "" : "display:none"}">${esc(error)}</div>
    <form id="card-form" method="POST" action="/authorize">
      ${hiddenParams(p)}
      <input type="hidden" name="mode" value="card_done">
      <input type="hidden" name="pending" value="${esc(pending)}">
      <input type="hidden" id="ptok" name="payment_token" value="">
      <label for="holder">Name on card</label>
      <input id="holder" name="card_holder" autocomplete="cc-name" maxlength="100" required>
      <label>Card number</label><div id="ccnumber" style="${box}"></div>
      <div style="display:flex;gap:10px"><div style="flex:1"><label>Expiry</label><div id="ccexp" style="${box}"></div></div>
      <div style="flex:1"><label>CVC</label><div id="cvv" style="${box}"></div></div></div>
      <button id="card-submit" type="submit" disabled>Loading…</button>
    </form>
    <form method="POST" action="/authorize">
      ${hiddenParams(p)}
      <input type="hidden" name="mode" value="card_skip">
      <input type="hidden" name="pending" value="${esc(pending)}">
      <button type="submit" class="ghost">Skip for now</button>
    </form>
    <script src="https://secure.nmi.com/token/Collect.js" data-tokenization-key="${esc(nmiKey)}" data-variant="inline"></script>
    <script>
    (function () {
      var form = document.getElementById("card-form"), btn = document.getElementById("card-submit"), errEl = document.getElementById("pay-err");
      function fail(m) { errEl.textContent = m; errEl.style.display = "block"; btn.disabled = false; btn.textContent = "Save card & connect"; }
      if (!window.CollectJS) { fail("The card form didn't load. Skip for now and add your card later at wearewarp.com/agents/account."); return; }
      CollectJS.configure({
        variant: "inline", styleSniffer: false,
        customCss: { "font-size": "15px", "background-color": "transparent", border: "0", height: "42px" },
        invalidCss: { color: "#ef4444" },
        fields: { ccnumber: { selector: "#ccnumber", placeholder: "Card number" }, ccexp: { selector: "#ccexp", placeholder: "MM / YY" }, cvv: { selector: "#cvv", placeholder: "CVC", display: "show" } },
        fieldsAvailableCallback: function () { btn.disabled = false; btn.textContent = "Save card & connect"; },
        timeoutDuration: 15000,
        timeoutCallback: function () { fail("The card check timed out. Check the details and try again."); },
        callback: function (r) {
          if (!r || !r.token) { fail("The card could not be read. Check the details and try again."); return; }
          document.getElementById("ptok").value = r.token;
          form.submit();
        }
      });
      form.addEventListener("submit", function (ev) {
        if (document.getElementById("ptok").value) return;
        ev.preventDefault();
        if (!document.getElementById("holder").value.trim()) { fail("Enter the name on the card."); return; }
        btn.disabled = true; btn.textContent = "Saving…"; errEl.style.display = "none";
        CollectJS.startPaymentRequest();
      });
    })();
    </script>`;
  const foot = `<p class="fine">Your card is checked with your bank and saved on your Warp account, the same card on file at wearewarp.com. Nothing is charged until the assistant books a shipment you approved.</p>`;
  const title = updating ? "Update your payment method" : "Add a payment method";
  const sub = updating
    ? "Add a new card to replace the one on file. Skip to keep your current card."
    : "Add a card so the assistant can book freight for you. You can skip and add it later.";
  return shell(p, { title, sub, body, foot });
}

// After a successful login/signup: offer the card step when the account has no
// card yet, OR when a returning user explicitly asked to update the card on file
// (forceCard). Otherwise issue the auth code and connect. Card failures never
// block connecting — a carded account always falls through to connect.
async function afterAuth(
  p: P,
  acct: { key: string; agentId?: string; sessionToken?: string; hasCard?: boolean },
  ip?: string,
  forceCard = false,
): Promise<Response> {
  const wantCard = !acct.hasCard || forceCard;
  if (acct.agentId && acct.sessionToken && wantCard) {
    const nmiKey = await nmiTokenizationKey();
    if (nmiKey) {
      const pending = seal<Pending>({ t: "pending", key: acct.key, ai: acct.agentId, st: acct.sessionToken, exp: now() + CARD_TTL });
      return cardPage(p, nmiKey, pending, !!acct.hasCard);
    }
  }
  return issueCode(p, acct.key);
}

export async function GET(req: Request) {
  const url = new URL(req.url);
  const p = readParams(url.searchParams);
  const v = validate(p);
  if (!v.ok) return new Response(`Invalid authorization request: ${v.error}`, { status: 400 });
  if (url.searchParams.get("screen") === "signup") return signupPage(p);
  return loginPage(p);
}

export async function POST(req: Request) {
  const form = await req.formData();
  const p = readParams(form);
  const v = validate(p);
  if (!v.ok) return new Response(`Invalid authorization request: ${v.error}`, { status: 400 });

  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || undefined;
  const mode = String(form.get("mode") ?? "login");
  const client = clientName(p.redirect_uri);
  const as = assistantSlug(client);

  if (mode === "signup") {
    const f = fieldsFrom(form);
    if (!f.email || !f.password || !f.firstName || !f.lastName || !f.phone) {
      return signupPage(p, "Fill in your name, email, phone, and a password.", f);
    }
    const r = await startSignup(f, ip, as);
    if (!r.ok) return signupPage(p, r.error, f);
    if (r.verification_required) return otpPage(p, f, r.challengeId);
    await notifyConnector({ kind: "new_account", email: f.email, agentId: r.agentId, client });
    return afterAuth(p, { key: r.key, agentId: r.agentId, sessionToken: r.sessionToken, hasCard: false }, ip);
  }

  if (mode === "otp") {
    const f = fieldsFrom(form);
    const challengeId = String(form.get("challenge_id") ?? "");
    const otp = String(form.get("otp") ?? "").trim();
    if (!challengeId) return signupPage(p, "That took too long. Please create your account again.", f);
    if (!otp) return otpPage(p, f, challengeId, "Enter the code from your email.");
    const r = await verifySignup(f, challengeId, otp, ip, as);
    if (!r.ok) return otpPage(p, f, challengeId, r.error);
    await notifyConnector({ kind: "new_account", email: f.email, agentId: r.agentId, client });
    return afterAuth(p, { key: r.key, agentId: r.agentId, sessionToken: r.sessionToken, hasCard: false }, ip);
  }

  if (mode === "card_done" || mode === "card_skip") {
    const pending = unseal<Pending>(String(form.get("pending") ?? ""));
    if (!pending || pending.t !== "pending" || pending.exp < now()) {
      return loginPage(p, "That took too long. Please sign in again.");
    }
    if (mode === "card_done") {
      const ptok = String(form.get("payment_token") ?? "").trim();
      if (ptok) {
        const saved = await saveNmiCard(pending.ai, pending.st, ptok, String(form.get("card_holder") ?? "").trim().slice(0, 100), ip, as);
        if (!saved.ok) {
          // The token is spent: show fresh fields with the reason, the account stays signed in.
          const nmiKey = await nmiTokenizationKey();
          if (nmiKey) return cardPage(p, nmiKey, String(form.get("pending") ?? ""), false, saved.error);
        }
      }
    }
    return issueCode(p, pending.key);
  }

  // default: login
  const email = String(form.get("email") ?? "").trim();
  const password = String(form.get("password") ?? "");
  if (!email || !password) return loginPage(p, "Enter your email and password.");
  const r = await loginAndGetKey(email, password, ip, as);
  if (!r.ok) {
    if (isAlertableFailure(r.error)) await notifyConnector({ kind: "sign_in_failed", email, error: r.error, client });
    return loginPage(p, r.error);
  }
  await notifyConnector({ kind: "signed_in", email: r.email ?? email, agentId: r.agentId, hasCard: r.hasCard, client });
  const forceCard = form.get("update_card") === "1";
  return afterAuth(p, { key: r.key, agentId: r.agentId, sessionToken: r.sessionToken, hasCard: r.hasCard }, ip, forceCard);
}
