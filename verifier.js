// Shared verification engine. Works in popup pages and the service worker.
(function (root) {
  const DISPOSABLE = new Set(`
10minutemail.com 10minutemail.net 20minutemail.com 33mail.com anonbox.net binkmail.com bobmail.info
burnermail.io chacuo.net discard.email dispostable.com dropmail.me emailondeck.com emailfake.com
emailtemp.org fakeinbox.com fakemail.net getairmail.com getnada.com guerrillamail.biz guerrillamail.com
guerrillamail.de guerrillamail.info guerrillamail.net guerrillamail.org guerrillamailblock.com harakirimail.com
inboxbear.com incognitomail.org jetable.org mail-temp.com mailcatch.com maildrop.cc mailinator.com
mailinator.net mailinator2.com mailnesia.com mailnull.com mailpoof.com mailsac.com mailtemp.info
mintemail.com mohmal.com moakt.com mytemp.email mytrashmail.com nada.email nwytg.net throwawaymail.com
sharklasers.com spam4.me spambog.com spambox.us spamgourmet.com spamex.com temp-mail.io temp-mail.org
tempail.com tempinbox.com tempmail.dev tempmail.net tempmail.plus tempmailo.com tempr.email tempmail.com
temporarymail.com trash-mail.com trashmail.com trashmail.de trashmail.net trashmail.io wegwerfmail.de
yopmail.com yopmail.fr yopmail.net zetmail.com mailto.plus fexpost.com fexbox.org rover.info
inboxkitten.com emltmp.com tmpmail.org tmpmail.net tmails.net 1secmail.com 1secmail.org 1secmail.net
byom.de cool.fr.nf jourrapide.com armyspy.com cuvox.de dayrep.com einrot.com fleckens.hu gustr.com
rhyta.com superrito.com teleworm.us tmail.ws luxusmail.org minuteinbox.com linshiyouxiang.net
emailnax.com mailbox.in.ua tempmailaddress.com fakemailgenerator.com crazymailing.com`.split(/\s+/).filter(Boolean));

  const ROLE = new Set(`admin administrator billing contact help hello hr info inquiries jobs legal mail
marketing media no-reply noreply office postmaster press privacy root sales security support team webmaster
abuse careers accounts accounting enquiries feedback newsletter orders service staff`.split(/\s+/).filter(Boolean));

  const FREE = new Set(`gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.in ymail.com hotmail.com
hotmail.co.uk outlook.com live.com msn.com aol.com icloud.com me.com mac.com proton.me protonmail.com
gmx.com gmx.de mail.com zoho.com yandex.com yandex.ru mail.ru web.de tutanota.com hey.com`.split(/\s+/).filter(Boolean));

  const COMMON = ["gmail.com","yahoo.com","hotmail.com","outlook.com","icloud.com","aol.com",
    "live.com","protonmail.com","yandex.com","gmx.com","mail.com","zoho.com","msn.com"];

  const EMAIL_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

  function lev(a, b) {
    const m = a.length, n = b.length, d = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 1; j <= n; j++) d[0][j] = j;
    for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1));
    return d[m][n];
  }

  function suggest(domain) {
    if (COMMON.includes(domain)) return null;
    let best = null, bestD = 3;
    for (const c of COMMON) { const dd = lev(domain, c); if (dd < bestD) { bestD = dd; best = c; } }
    return bestD <= 2 ? best : null;
  }

  const dnsCache = new Map();
  async function doh(name, type) {
    const key = name + "|" + type;
    if (dnsCache.has(key)) return dnsCache.get(key);
    const urls = [
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`
    ];
    for (const u of urls) {
      try {
        const r = await fetch(u, { headers: { accept: "application/dns-json" } });
        if (!r.ok) continue;
        const j = await r.json();
        const out = { status: j.Status, answers: (j.Answer || []).map(a => ({ type: a.type, data: a.data })) };
        dnsCache.set(key, out);
        return out;
      } catch (_) { /* try next resolver */ }
    }
    throw new Error("DNS lookup failed");
  }

  async function lookupMx(domain) {
    const mx = await doh(domain, "MX");
    const all = mx.answers.filter(a => a.type === 15).map(a => {
      const [pri, host] = a.data.split(/\s+/);
      return { priority: +pri, host: (host || "").replace(/\.$/, "") };
    });
    // "Null MX" (RFC 7505) means the domain explicitly accepts no mail
    if (all.length === 1 && all[0].host === "") return { records: [], nullMx: true };
    const records = all.filter(r => r.host).sort((a, b) => a.priority - b.priority);
    if (records.length) return { records, nullMx: false };
    if (mx.status === 3) return { records: [], nxdomain: true };
    const a = await doh(domain, "A"); // implicit MX fallback
    if (a.answers.some(x => x.type === 1)) return { records: [{ priority: 0, host: domain }], implicit: true };
    return { records: [] };
  }

  async function smtpCheck(email, serverUrl) {
    try {
      const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 25000);
      const r = await fetch(serverUrl.replace(/\/$/, "") + "/verify?email=" + encodeURIComponent(email), { signal: ctrl.signal });
      clearTimeout(t);
      return await r.json();
    } catch (e) { return { smtp: "unknown", reason: "SMTP server unreachable" }; }
  }

  // Online verification services (no Node.js needed). Returns the same shape as the SMTP server.
  async function apiCheck(email, api) {
    const get = async (url) => {
      for (let i = 0; i < 4; i++) {
        const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 30000);
        const r = await fetch(url, { signal: ctrl.signal }); clearTimeout(t);
        if (r.status === 202) { await new Promise((ok) => setTimeout(ok, 3000)); continue; } // Hunter: still working
        let j = null; try { j = await r.json(); } catch {}
        return { r, j };
      }
      return { r: { ok: false, status: 202 }, j: null };
    };
    try {
      if (api.provider === "hunter") {
        const { r, j } = await get(`https://api.hunter.io/v2/email-verifier?email=${encodeURIComponent(email)}&api_key=${encodeURIComponent(api.key)}`);
        if (!r.ok || !j?.data) return { smtp: "unknown", reason: "Hunter: " + (j?.errors?.[0]?.details || (r.status === 202 ? "still checking, try again" : "error " + r.status)), apiError: true };
        const d = j.data, st = d.status;
        if (st === "valid") return { smtp: "deliverable", catchAll: false, via: "Hunter" };
        if (st === "invalid") return { smtp: "undeliverable", reason: "Mailbox does not exist", via: "Hunter" };
        if (st === "accept_all") return { smtp: "deliverable", catchAll: true, via: "Hunter" };
        if (st === "disposable") return { smtp: "undeliverable", reason: "Disposable address", via: "Hunter" };
        if (st === "webmail") return d.result === "deliverable" ? { smtp: "deliverable", catchAll: false, via: "Hunter" } : { smtp: "unknown", reason: "Personal email provider would not confirm", via: "Hunter" };
        if (d.block) return { smtp: "blocked", reason: "Mail server blocked the check", via: "Hunter" };
        return { smtp: "unknown", reason: "Mail server would not confirm", via: "Hunter" };
      }
      if (api.provider === "zerobounce") {
        const { r, j } = await get(`https://api.zerobounce.net/v2/validate?api_key=${encodeURIComponent(api.key)}&email=${encodeURIComponent(email)}&ip_address=`);
        if (!r.ok || !j || j.error || !j.status) return { smtp: "unknown", reason: "ZeroBounce: " + (j?.error || "error " + r.status), apiError: true };
        const st = String(j.status).toLowerCase(), sub = j.sub_status || "";
        if (st === "valid") return { smtp: "deliverable", catchAll: false, via: "ZeroBounce" };
        if (st === "invalid") return { smtp: "undeliverable", reason: sub === "mailbox_not_found" || !sub ? "Mailbox does not exist" : "Invalid (" + sub.replace(/_/g, " ") + ")", via: "ZeroBounce" };
        if (st === "catch-all") return { smtp: "deliverable", catchAll: true, via: "ZeroBounce" };
        if (st === "spamtrap" || st === "abuse" || st === "do_not_mail") return { smtp: "undeliverable", reason: "Do not mail (" + (sub || st).replace(/_/g, " ") + ")", via: "ZeroBounce" };
        return { smtp: "unknown", reason: "Mail server would not confirm" + (sub ? " (" + sub.replace(/_/g, " ") + ")" : ""), via: "ZeroBounce" };
      }
    } catch (e) { return { smtp: "unknown", reason: (typeof window !== "undefined" && window.IS_WEB) ? "the service didn't allow this website to connect (use the Chrome extension for mailbox checks)" : "Could not reach the verification service", apiError: true }; }
    return { smtp: "unknown", reason: "No service selected" };
  }

  async function verify(raw, opts = {}) {
    const email = String(raw || "").trim().toLowerCase();
    const res = { email, state: "unknown", score: 0, reason: "", checks: {}, suggestion: null, mx: [] };
    const at = email.lastIndexOf("@");
    const local = at > 0 ? email.slice(0, at) : "", domain = at > 0 ? email.slice(at + 1) : "";

    res.checks.syntax = EMAIL_RE.test(email) && email.length <= 254 && local.length <= 64 && !email.includes("..");
    if (!res.checks.syntax) return Object.assign(res, { state: "undeliverable", reason: "Invalid syntax" });

    res.domain = domain; res.local = local;
    const sug = suggest(domain); if (sug) res.suggestion = local + "@" + sug;
    res.checks.disposable = DISPOSABLE.has(domain);
    res.checks.role = ROLE.has(local.split("+")[0]);
    res.checks.free = FREE.has(domain);

    let mx;
    try { mx = await lookupMx(domain); }
    catch (e) { return Object.assign(res, { state: "unknown", reason: "DNS lookup failed (offline?)" }); }
    res.mx = mx.records.map(r => r.host);
    res.checks.mx = mx.records.length > 0;
    if (!res.checks.mx) return Object.assign(res, { state: "undeliverable", reason: mx.nxdomain ? "Domain does not exist" : "Domain has no mail server" });

    let score = 60;
    if (res.checks.disposable) score -= 40;
    if (res.checks.role) score -= 15;
    if (res.suggestion) score -= 20;
    if (mx.implicit) score -= 10;

    const useApi = opts.api && opts.api.provider && opts.api.key;
    if (useApi || opts.smtpServer) {
      const s = useApi ? await apiCheck(email, opts.api) : await smtpCheck(email, opts.smtpServer);
      res.checkedVia = s.via || (useApi ? opts.api.provider : "your server"); res.apiError = !!s.apiError;
      res.checks.smtp = s.smtp; res.checks.catchAll = !!s.catchAll; res.smtpReason = s.reason; res.smtpDetail = s.detail;
      if (s.smtp === "undeliverable") return Object.assign(res, { state: "undeliverable", score: 0, reason: s.reason || "Mailbox does not exist" });
      if (s.smtp === "blocked") return Object.assign(res, { state: "risky", score: Math.min(score, 40),
        reason: "Blocked by recipient server (spam/policy) — mailbox not confirmed, your mail may be rejected too" });
      if (s.smtp === "deliverable" && !s.catchAll) score += 40;
      else if (s.catchAll) score += 10;
    }

    res.score = Math.max(0, Math.min(100, score));
    if (res.checks.disposable) { res.state = "risky"; res.reason = "Disposable / temporary address"; }
    else if (res.suggestion) { res.state = "risky"; res.reason = "Possible typo — did you mean " + res.suggestion + "?"; }
    else if (res.checks.catchAll) { res.state = "risky"; res.reason = "Catch-all domain (accepts any address)"; }
    else if (res.checks.smtp === "deliverable") { res.state = "deliverable"; res.reason = "Mailbox confirmed"; }
    else if (res.checks.role) { res.state = "risky"; res.reason = "Role-based address"; }
    else if (useApi || opts.smtpServer) { res.state = "unknown"; res.reason = "Domain OK, mailbox " + (res.smtpReason || "could not be checked"); }
    else { res.state = "unknown"; res.reason = "Domain OK, but mailbox NOT verified — turn on the mailbox check in ⚙"; }
    return res;
  }

  // Classify a bounce ("Undeliverable" / "Mail Delivery Failed") message you got back.
  function classifyBounce(text) {
    const t = String(text || "");
    const code = (t.match(/\b([45]\.\d{1,3}\.\d{1,3})\b/) || [])[1] || "";
    const has = (re) => re.test(t);
    if (/^5\.1\.[0-2]$/.test(code) || /^5\.1\.10$/.test(code) ||
        has(/user unknown|does ?n[o']t exist|no such (user|mailbox)|recipient not found|unknown recipient|invalid recipient|address rejected|mailbox unavailable|couldn'?t be found|wasn'?t found/i))
      return { type: "no_mailbox", code, title: "❌ Mailbox does not exist",
        advice: "The address is wrong or the person left. Remove it and find the correct contact (check spelling, e.g. first.last@)." };
    if (/^5\.7\./.test(code) ||
        has(/blocked|blacklist|blocklist|spamhaus|spam|policy|reputation|not authorized|access denied|relay denied|rejected.*(content|message)|SPF|DKIM|DMARC/i))
      return { type: "blocked", code, title: "🚫 Blocked by the client's server",
        advice: "The address is probably fine — your email was rejected. Set up SPF/DKIM/DMARC on your domain, avoid links/attachments in a first email, send from a normal mailbox (not bulk), or ask the client to whitelist you." };
    if (/^[45]\.2\.2$/.test(code) || has(/mailbox (is )?full|quota|over ?quota|insufficient storage/i))
      return { type: "full", code, title: "📦 Mailbox full", advice: "Address exists. Try again later or use another contact." };
    if (/^4\./.test(code) || has(/deferred|delayed|try again later|greylist|temporar/i))
      return { type: "temporary", code, title: "⏳ Temporary delay", advice: "Nothing to fix yet — the server will retry. If it still fails in 24–48h, check the final bounce." };
    return { type: "other", code, title: "❔ Couldn't classify", advice: "Look for a code like 550 5.1.1 or 5.7.1 in the bounce and paste that part." };
  }

  function extractEmails(text) {
    const m = String(text).match(/[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,63}/gi) || [];
    return [...new Set(m.map(e => e.toLowerCase()))];
  }

  async function credits(api) {
    try {
      if (api.provider === "hunter") {
        const j = await (await fetch(`https://api.hunter.io/v2/account?api_key=${encodeURIComponent(api.key)}`)).json();
        if (!j.data) return { ok: false, msg: j.errors?.[0]?.details || "Invalid API key" };
        const v = j.data.requests?.verifications;
        return { ok: true, msg: v ? `${Math.max(0, v.available - v.used)} checks left this month` : "Key works" };
      }
      if (api.provider === "zerobounce") {
        const j = await (await fetch(`https://api.zerobounce.net/v2/getcredits?api_key=${encodeURIComponent(api.key)}`)).json();
        const c = Number(j.Credits ?? j.credits);
        if (!(c >= 0)) return { ok: false, msg: "Invalid API key" };
        return { ok: true, msg: `${c} checks left` };
      }
    } catch { return { ok: false, msg: (typeof window !== "undefined" && window.IS_WEB) ? "This service doesn't allow websites to connect directly. Use the Chrome extension for mailbox checks." : "Could not reach the service" }; }
    return { ok: false, msg: "Choose a service" };
  }

  root.EmailVerifier = { verify, extractEmails, classifyBounce, credits, _doh: doh };
})(typeof self !== "undefined" ? self : window);
