// Deeper analysis + plain-English explanation for every verified email.
// Load after verifier.js. Usage: await EmailInsights.analyze(resultsArray, { sender })
(function (root) {
  const FIRST_NAMES = new Set(`aaron abby abigail adam adrian aiden alan albert alex alexa alexander alexandra alexis alice alicia allison
alyssa amanda amber amy andrea andrew angela angelica anita ann anna anne anthony april ariana ashley austin barbara ben benjamin beth
betty beverly bill billy blake bob bobby brad bradley brandon brenda brian brianna bridget brittany brooke bruce bryan caitlin cameron
carl carla carlos carmen carol caroline carolyn casey catherine cathy charles charlie charlotte chad chelsea cheryl chris christian
christina christine christopher cindy claire clara cody colin connor courtney craig crystal curtis cynthia dale dan dana daniel danielle
darren dave david dawn dean debbie deborah debra denise dennis derek destiny diana diane dominic don donald donna doris dorothy doug
douglas dustin dylan ed eddie edward elaine eleanor elena eli elijah elizabeth ella ellen emily emma eric erica erik erin ethan eugene
eva evan evelyn faith frances frank fred gabriel gabriella gary gavin george gerald gina giovanni glenn gloria grace greg gregory hailey
haley hannah harold harry heather helen henry holly howard ian isaac isabel isabella jack jackie jacob jacqueline jake james jamie jane
janet janice jared jasmine jason jay jean jeff jeffrey jenna jennifer jenny jeremy jerry jesse jessica jill jim jimmy joan joann joe joel
john johnny jon jonathan jordan jose joseph josh joshua joy joyce juan judith judy julia julian julie justin kaitlyn karen karl kate
katherine kathleen kathryn kathy katie kayla keith kelly ken kendra kenneth kevin kim kimberly kristen kristin kyle lance larry laura
lauren lawrence leah lee leo leslie lily linda lindsay lisa logan lori louis lucas lucy luis luke lynn madison maggie mandy marc marcus
margaret maria marie marilyn mario mark martha martin mary mason matt matthew megan melanie melissa michael michele michelle miguel mike
mila mindy molly monica morgan nancy natalie nathan nicholas nick nicole noah nora olivia oscar pam pamela patricia patrick paul paula
peggy peter philip phillip rachel ralph randy ray raymond rebecca regina renee rhonda ricardo richard rick ricky rita rob robert roberto
robin rodney roger ron ronald rose ross roy ruby russell ruth ryan sabrina sam samantha samuel sandra sara sarah scott sean shane
shannon sharon shawn sheila shelby shirley sophia stacy stephanie stephen steve steven sue susan sydney tammy tanya tara taylor teresa
terry theresa thomas tiffany tim timothy tina todd tom tommy tony tracy travis trevor troy tyler valerie vanessa victor victoria vincent
virginia walter wanda wayne wendy william willie zachary zoe`.split(/\s+/).filter(Boolean));

  const PROVIDERS = [
    [/mail\.protection\.outlook\.com$|\.outlook\.com$/i, "Microsoft 365", "m365"],
    [/(aspmx\.l\.google\.com|googlemail\.com|\.google\.com|smtp\.google\.com)$/i, "Google Workspace", "google"],
    [/pphosted\.com$|ppe-hosted\.com$/i, "Proofpoint (security filter)", "gateway"],
    [/mimecast\.com$|mimecast-offshore\.com$/i, "Mimecast (security filter)", "gateway"],
    [/barracudanetworks\.com$|cudamail\.com$/i, "Barracuda (security filter)", "gateway"],
    [/iphmx\.com$/i, "Cisco Secure Email (security filter)", "gateway"],
    [/mailcontrol\.com$/i, "Forcepoint (security filter)", "gateway"],
    [/sophos\.com$|hydra\.sophos\.com$/i, "Sophos (security filter)", "gateway"],
    [/trendmicro\.com$|tmes\.trendmicro/i, "Trend Micro (security filter)", "gateway"],
    [/messagelabs\.com$/i, "Symantec/Broadcom (security filter)", "gateway"],
    [/arsmtp\.com$|appriver/i, "AppRiver/Zix (security filter)", "gateway"],
    [/secureserver\.net$/i, "GoDaddy email", "host"],
    [/zoho\.(com|eu|in)$/i, "Zoho Mail", "host"],
    [/yahoodns\.net$/i, "Yahoo", "consumer"],
    [/icloud\.com$|apple\.com$/i, "iCloud", "consumer"],
    [/emailsrvr\.com$/i, "Rackspace email", "host"],
    [/ionos|1and1|kundenserver\.de$/i, "IONOS email", "host"],
    [/hostinger|titan\.email$/i, "Hostinger/Titan email", "host"],
  ];

  const PROVIDER_NOTE = {
    m365: "Hosted on Microsoft 365. Microsoft usually rejects unknown addresses, so a wrong address bounces back with \"550 5.1.10\" or \"5.4.1 Recipient address rejected\". Cold emails from new or unauthenticated domains often land in Junk or Quarantine.",
    google: "Hosted on Google Workspace. Google rejects unknown addresses with \"550 5.1.1\". Spam filtering is strong for bulk-looking mail.",
    gateway: "Protected by a corporate security filter. These often accept the email and then quarantine it silently, so you may get no bounce and no delivery. Mailbox checks are also less reliable here.",
    host: "Hosted on a web-hosting email service. Mailbox checks usually work.",
    consumer: "Personal email provider.",
  };

  async function txt(name) {
    try { return (await self.EmailVerifier._doh(name, "TXT")).answers.filter(a => a.type === 16).map(a => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "")); }
    catch { return null; }
  }
  async function hasA(name) {
    try { return (await self.EmailVerifier._doh(name, "A")).answers.some(a => a.type === 1 || a.type === 5); } catch { return null; }
  }
  async function domainAge(domain) {
    try {
      const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 7000);
      const r = await fetch("https://rdap.org/domain/" + encodeURIComponent(domain), { signal: ctrl.signal });
      clearTimeout(t);
      if (!r.ok) return null;
      const j = await r.json();
      const ev = (j.events || []).find(e => e.eventAction === "registration");
      return ev ? new Date(ev.eventDate) : null;
    } catch { return null; }
  }

  const domainCache = new Map();
  function domainInfo(domain, mxHosts) {
    if (domainCache.has(domain)) return domainCache.get(domain);
    const p = (async () => {
      let provider = null;
      for (const h of mxHosts) { const m = PROVIDERS.find(([re]) => re.test(h)); if (m) { provider = { name: m[1], kind: m[2] }; break; } }
      const [spfTxt, dmarcTxt, web, wwwWeb, reg] = await Promise.all([txt(domain), txt("_dmarc." + domain), hasA(domain), hasA("www." + domain), domainAge(domain)]);
      const spf = spfTxt ? spfTxt.find(t => /^v=spf1/i.test(t)) || "" : null;
      const dm = dmarcTxt ? dmarcTxt.find(t => /^v=DMARC1/i.test(t)) || "" : null;
      const dmarcPolicy = dm ? ((dm.match(/;\s*p=(\w+)/i) || [])[1] || "none").toLowerCase() : (dm === "" ? "missing" : null);
      const ageDays = reg ? Math.floor((Date.now() - reg) / 864e5) : null;
      return { provider, spf: spf === null ? null : !!spf, dmarcPolicy, website: (web || wwwWeb) ?? null, registered: reg ? reg.toISOString().slice(0, 10) : null, ageDays };
    })();
    domainCache.set(domain, p);
    return p;
  }

  function namePattern(localRaw) {
    const local = localRaw.split("+")[0];
    const digits = /\d/.test(local);
    const clean = local.replace(/\d+/g, "");
    const parts = clean.split(/[._-]/).filter(Boolean);
    let pattern = "other", first = null;
    if (parts.length === 2) {
      const [a, b] = parts;
      pattern = a.length === 1 ? "f.last" : b.length === 1 ? "first.l" : FIRST_NAMES.has(b) && !FIRST_NAMES.has(a) ? "last.first" : "first.last";
      first = a.length > 1 ? a : null;
    } else if (parts.length === 1 && /^[a-z]+$/.test(clean)) {
      let best = "";
      for (let i = Math.min(clean.length, 11); i >= 3; i--) if (FIRST_NAMES.has(clean.slice(0, i))) { best = clean.slice(0, i); break; }
      const rest = best ? clean.slice(best.length) : "";
      if (best && rest.length === 0) pattern = "first";
      else if (best && rest.length === 1) pattern = "firstl";
      else if (best && rest.length >= 2) pattern = "firstlast";
      else if (clean.length >= 4 && FIRST_NAMES.has(clean.slice(1)) === false) pattern = "flast";
      first = best || null;
    }
    const randomLooking = clean.length >= 6 && (!/[aeiouy]/.test(clean) || /[bcdfghjklmnpqrstvwxz]{5,}/.test(clean));
    return { pattern, first, digits, randomLooking };
  }

  const PATTERN_LABEL = {
    "first.last": "first.last", "f.last": "f.last (initial.last)", "first.l": "first.l", "last.first": "last.first",
    firstlast: "firstlast", flast: "flast (first initial + last name)", firstl: "firstl (first name + last initial)",
    first: "first name only", other: "custom/unrecognized"
  };

  // ---------- sender (your) domain ----------
  const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mxvault", "zoho", "protonmail"];
  async function checkSender(emailOrDomain) {
    const domain = String(emailOrDomain || "").trim().toLowerCase().split("@").pop();
    if (!domain) return null;
    if (/^(gmail|googlemail|yahoo|hotmail|outlook|live|aol|icloud|proton|protonmail)\./.test(domain))
      return { domain, free: true, ok: true, problems: [], note: "You send from a personal provider; it handles SPF/DKIM for you. For business outreach a company domain is trusted more." };
    const [spfTxt, dmarcTxt, ...dk] = await Promise.all([txt(domain), txt("_dmarc." + domain),
      ...DKIM_SELECTORS.map(s => txt(`${s}._domainkey.${domain}`))]);
    const spf = (spfTxt || []).find(t => /^v=spf1/i.test(t)) || null;
    const dm = (dmarcTxt || []).find(t => /^v=DMARC1/i.test(t)) || null;
    const dkimSel = DKIM_SELECTORS.filter((s, i) => (dk[i] || []).some(t => /k=rsa|p=/i.test(t)));
    const problems = [];
    if (!spf) problems.push("No SPF record");
    else if (/\+all/.test(spf)) problems.push("SPF uses +all (anyone can send as you)");
    if (!dkimSel.length) problems.push("No DKIM found on common selectors");
    if (!dm) problems.push("No DMARC record");
    return { domain, free: false, spf, dmarc: dm, dkimSelectors: dkimSel, problems, ok: problems.length === 0 };
  }

  // ---------- explanation ----------
  function explain(r, sender) {
    const c = r.checks || {}, d = r.domainInfo || {}, n = r.name || {};
    const why = [], todo = [];
    let verdict;

    if (r.state === "undeliverable") verdict = "❌ Don't send";
    else if (c.smtp === "blocked") verdict = "🚫 Server blocked the check";
    else if (c.smtp === "deliverable" && !c.catchAll && r.state === "deliverable") verdict = "✅ Safe to send";
    else if (r.state === "risky") verdict = "⚠️ Send with caution";
    else verdict = "❔ Not verified: domain OK, inbox not confirmed";

    // core reason
    if (!c.syntax) { why.push("The address is not written correctly."); todo.push("Fix the spelling or format."); }
    else if (c.mx === false) { why.push(r.reason + ". Email to this domain cannot be delivered."); todo.push("Check the domain spelling or the company's website for the right domain."); }
    else {
      if (c.smtp === "deliverable" && !c.catchAll) why.push("The mail server confirmed that this inbox exists.");
      if (c.smtp === "undeliverable") { why.push("The mail server said this inbox does NOT exist" + (r.smtpDetail ? ` (\"${r.smtpDetail.slice(0, 90)}\")` : "") + "."); todo.push("Remove it. Find the correct contact on the company website or LinkedIn, or ask a colleague of theirs."); }
      if (c.catchAll) { why.push("This domain accepts mail for ANY address (catch-all), so the inbox can't be confirmed. A wrong address may silently disappear."); todo.push("Only send if you are confident about the name and spelling."); }
      if (c.smtp === "blocked") { why.push("The client's mail server refused our check because of spam/policy/IP reputation" + (r.smtpDetail ? ` (\"${r.smtpDetail.slice(0, 90)}\")` : "") + "."); todo.push("Your real email may be blocked too. Run the checker from a server with a clean IP, and make sure your own domain has SPF, DKIM and DMARC."); }
      if (c.smtp === "unknown") why.push("Mailbox check ran but the server would not confirm" + (r.smtpReason ? `: ${r.smtpReason}` : "") + ".");
      if (!c.smtp) { why.push("Only the domain was checked: it has a working mail server. Whether this exact person's inbox exists is NOT known."); todo.push("Turn on the mailbox check in ⚙ (free Hunter.io or ZeroBounce key) to confirm the inbox, or send one plain test email and watch for a bounce."); }
      if (c.disposable) { why.push("This is a temporary/disposable email service."); todo.push("Don't use it for business contact."); }
      if (r.suggestion) { why.push(`The domain looks like a typo of ${r.suggestion.split("@")[1]}.`); todo.push(`Use ${r.suggestion} instead.`); }
      if (c.role) why.push("This is a shared role inbox (info@, sales@ …). It is read by a team, often filtered, and replies are slower.");
    }

    // provider
    if (d.provider) why.push(PROVIDER_NOTE[d.provider.kind] ? PROVIDER_NOTE[d.provider.kind].replace(/^Hosted on [^.]+\./, `Mail provider: ${d.provider.name}.`) : `Mail provider: ${d.provider.name}.`);
    // domain health
    if (d.ageDays != null && d.ageDays < 180) { why.push(`The domain is very new (registered ${d.registered}, ${d.ageDays} days ago). New domains are often used for spam or scams.`); todo.push("Double-check that this is the company's real domain."); }
    else if (d.ageDays != null) why.push(`Domain registered ${d.registered} (${Math.floor(d.ageDays / 365)}+ years old). That's an established domain.`);
    if (d.spf === false && c.mx) why.push("The domain has no SPF record. It may not be actively managed for email.");
    if (d.website === false) why.push("The domain has no website. That's unusual for a real business.");

    // name pattern
    if (n.randomLooking) { why.push("The part before @ looks random, not like a person's name."); todo.push("Confirm the address from a reliable source."); }
    if (n.pattern && c.mx) {
      let line = `Name format: ${PATTERN_LABEL[n.pattern]}.`;
      if (r.patternNote) line += " " + r.patternNote;
      why.push(line);
      if (r.patternMixed) todo.push("Find ONE confirmed address at this company (from an email signature, their website, or a reply you got) and rewrite the others in that same format.");
      if (r.patternMismatch) todo.push(`Check whether this person's address really follows ${PATTERN_LABEL[r.patternMismatch]} like the others${r.patternTry ? `, e.g. try ${r.patternTry}` : ""}.`);
    }

    // your own sending setup (affects "blocked"/junk)
    if (sender && !sender.ok && sender.problems?.length) todo.push(`Your sending domain ${sender.domain} has problems (${sender.problems.join(", ")}). Fix these or your emails may be blocked or sent to junk.`);
    if (!todo.length) todo.push(verdict.startsWith("✅") ? "Go ahead and send." : "No action needed beyond normal care.");

    return { verdict, why, todo, ...simple(r) };
  }

  // One big answer + one short reason, for the front of the popup.
  function simple(r) {
    const c = r.checks || {}, d = r.domainInfo || {};
    const NO = (line) => ({ answer: "no", label: "NOT SENDABLE", line });
    const MAYBE = (line) => ({ answer: "maybe", label: "MAYBE", line });
    const YES = (line) => ({ answer: "yes", label: "SENDABLE", line });
    if (!c.syntax) return NO("The email address is written wrong.");
    if (c.mx === false) return NO("This domain can't receive email.");
    if (c.smtp === "undeliverable") return NO("This inbox does not exist.");
    if (c.disposable) return NO("Temporary throwaway email.");
    if (r.suggestion) return MAYBE(`Possible typo. Did you mean ${r.suggestion}?`);
    if (d.ageDays != null && d.ageDays < 180) return MAYBE("Domain is brand new. Be careful.");
    if (r.name?.randomLooking) return MAYBE("Doesn't look like a real person's address.");
    if (c.smtp === "deliverable" && !c.catchAll) return c.role ? YES("Inbox exists (shared team inbox).") : YES("Inbox confirmed by the mail server.");
    if (c.catchAll) return MAYBE("Company accepts any address, so this person can't be confirmed.");
    if (c.smtp === "blocked") return MAYBE("Company server blocked the check. Can't confirm.");
    if (r.patternMixed || r.patternMismatch) return MAYBE("Name format doesn't match other emails at this company. It may be guessed.");
    if (c.role) return MAYBE("Shared team inbox (info@, sales@…), not a person.");
    if (r.apiError) return MAYBE("Mailbox check failed: " + (r.smtpReason || "service error") + ".");
    if (!c.smtp) return MAYBE("Company email works, but inbox not confirmed. Turn on the mailbox check in ⚙.");
    return MAYBE("Mail server wouldn't confirm this inbox.");
  }

  // ---------- batch analysis ----------
  async function analyze(results, opts = {}) {
    // per-email domain + name analysis
    await Promise.all(results.map(async (r) => {
      if (!r.checks.syntax) return;
      r.name = namePattern(r.local || "");
      if (r.checks.mx) {
        r.domainInfo = await domainInfo(r.domain, r.mx);
        let adj = 0;
        if (r.domainInfo.ageDays != null && r.domainInfo.ageDays < 180) { adj -= 15; if (r.state === "deliverable" && !r.checks.smtp) r.state = "risky"; }
        if (r.domainInfo.website === false) adj -= 5;
        if (r.name.randomLooking) adj -= 15;
        r.score = Math.max(0, Math.min(100, r.score + adj));
      }
    }));

    // naming pattern consistency within each company domain (skip free providers)
    const byDomain = {};
    results.filter(r => r.checks.mx && !r.checks.free && !r.checks.role && r.name).forEach(r => (byDomain[r.domain] ||= []).push(r));
    for (const [domain, list] of Object.entries(byDomain)) {
      if (list.length < 2) continue;
      const counts = {}; list.forEach(r => counts[r.name.pattern] = (counts[r.name.pattern] || 0) + 1);
      const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
      const [top, topN] = sorted[0];
      const distinct = sorted.length;
      for (const r of list) {
        if (distinct === 1) { r.patternNote = `All ${list.length} addresses at ${domain} use this same format. Good sign.`; continue; }
        if (topN > 1 && r.name.pattern !== top) {
          r.patternMismatch = top; r.score = Math.max(0, r.score - 10);
          r.patternNote = `Most addresses at ${domain} in your list use ${PATTERN_LABEL[top]}, so this one may be guessed.`;
        } else if (topN === 1) {
          r.patternNote = `Your ${list.length} addresses at ${domain} each use a DIFFERENT format (${sorted.map(s => s[0]).join(", ")}). Companies usually use one format, so some of these are probably guessed.`;
          r.patternMixed = true; r.score = Math.max(0, r.score - 5);
        }
      }
    }
    for (const r of results) r.explain = explain(r, opts.sender);
    return results;
  }

  root.EmailInsights = { analyze, checkSender, namePattern, explain };
})(typeof self !== "undefined" ? self : window);
