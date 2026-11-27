const $ = (s) => document.querySelector(s);
let smtpServer = "";
let api = null; // { provider, key }
let bulkResults = [];
let sender = null;
chrome.storage.local.get("sender").then(({ sender: s }) => sender = s || null);

chrome.storage.sync.get(["smtpServer", "api"]).then(({ smtpServer: s, api: a }) => {
  smtpServer = s || ""; api = a && a.provider && a.key ? a : null;
  setMode();
});

const PROVIDER_NAME = { hunter: "Hunter.io", zerobounce: "ZeroBounce" };
const PROVIDER_HELP = {
  "": "Without this, company emails can only show MAYBE.",
  zerobounce: 'Sign up free at <a href="https://www.zerobounce.net" target="_blank">zerobounce.net</a> with your work email, then copy your key from the <b>API</b> page.',
  hunter: 'Sign up free at <a href="https://hunter.io" target="_blank">hunter.io</a>, then copy your key from <b>API → API keys</b>.',
  server: "Only if you can run server.js somewhere with port 25 open.",
};
const opts = () => ({ smtpServer: api ? "" : smtpServer, api });
function setMode() {
  $("#mode").textContent = api ? "Mailbox check: ON (" + PROVIDER_NAME[api.provider] + ")"
    : smtpServer ? "Mailbox check: ON (your server " + smtpServer + ")"
    : "Mailbox check: OFF. Click ⚙ to turn it on and get ✅ SENDABLE results.";
}
function providerUI() {
  const v = $("#provider").value;
  $("#providerHelp").innerHTML = PROVIDER_HELP[v];
  $("#apiKey").hidden = !(v === "hunter" || v === "zerobounce");
  $("#smtpUrl").hidden = v !== "server";
  $("#smtpTest").hidden = !v;
}
let lastTab = "single";
function showPanel(id) {
  document.querySelectorAll(".panel").forEach((x) => x.classList.toggle("active", x.id === id));
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.dataset.tab === id));
  $("#settings").classList.toggle("on", id === "settingsPanel");
}
$("#settings").onclick = (e) => {
  e.preventDefault();
  if ($("#settingsPanel").classList.contains("active")) return showPanel(lastTab);
  lastTab = document.querySelector(".tab.active")?.dataset.tab || "single";
  $("#smtpUrl").value = smtpServer;
  $("#provider").value = api ? api.provider : smtpServer ? "server" : "";
  $("#apiKey").value = api ? api.key : "";
  providerUI(); $("#smtpStatus").textContent = "";
  chrome.storage.local.get("senderEmail").then(({ senderEmail }) => { $("#senderEmail").value = senderEmail || ""; });
  showSender(sender);
  showPanel("settingsPanel");
};
$("#settingsBack").onclick = () => showPanel(lastTab);

$("#provider").onchange = () => { providerUI(); $("#smtpStatus").textContent = ""; };
function readSettings() {
  const v = $("#provider").value, key = $("#apiKey").value.trim();
  return { v, key, url: $("#smtpUrl").value.trim().replace(/\/$/, "") };
}
$("#smtpSave").onclick = async () => {
  const { v, key, url } = readSettings();
  if ((v === "hunter" || v === "zerobounce") && !key) { $("#smtpStatus").textContent = "Paste your API key first."; return; }
  api = v === "hunter" || v === "zerobounce" ? { provider: v, key } : null;
  smtpServer = v === "server" ? url : "";
  await chrome.storage.sync.set({ api, smtpServer });
  setMode();
  $("#smtpStatus").textContent = v ? "Saved ✓ Mailbox check is ON." : "Saved ✓ Mailbox check is OFF.";
  if (api) $("#smtpTest").click();
};
$("#smtpTest").onclick = async () => {
  const { v, key, url } = readSettings();
  $("#smtpStatus").textContent = "Testing…";
  if (v === "hunter" || v === "zerobounce") {
    if (!key) { $("#smtpStatus").textContent = "Paste your API key first."; return; }
    const c = await EmailVerifier.credits({ provider: v, key });
    $("#smtpStatus").textContent = (c.ok ? "✅ Works: " : "❌ ") + c.msg;
    return;
  }
  if (!url) { $("#smtpStatus").textContent = "Enter the server address first."; return; }
  try {
    const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 10000);
    const j = await (await fetch(url + "/health", { signal: ctrl.signal })).json(); clearTimeout(t);
    $("#smtpStatus").textContent = j.ok ? (j.port25 ? "✅ Connected, port 25 open." : "⚠️ Connected, but port 25 is BLOCKED on that machine.") : "Unexpected reply";
  } catch { $("#smtpStatus").textContent = "❌ Could not reach the server."; }
};

function showSender(s) {
  const out = $("#senderStatus");
  if (!s) { out.textContent = ""; return; }
  out.innerHTML = s.free ? "✅ " + esc(s.note) : s.ok
    ? `✅ <b>${esc(s.domain)}</b> looks good: SPF, DKIM (${esc(s.dkimSelectors.join(", "))}) and DMARC found.`
    : `⚠️ <b>${esc(s.domain)}</b> problems:<ul>${s.problems.map((p) => `<li>${esc(p)}</li>`).join("")}</ul>Ask whoever manages your email (Microsoft 365 / Google Workspace admin) to set these up.`;
}
$("#senderCheck").onclick = async () => {
  const v = $("#senderEmail").value.trim();
  if (!v) { $("#senderStatus").textContent = "Enter your email address."; return; }
  $("#senderStatus").textContent = "Checking…";
  sender = await EmailInsights.checkSender(v);
  await chrome.storage.local.set({ sender, senderEmail: v });
  showSender(sender);
};

document.querySelectorAll(".tab").forEach((t) => t.onclick = () => showPanel(t.dataset.tab));

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const yn = (v, good = true) => v === undefined ? "—" : (v === good ? "✅" : "❌");

$("#singleForm").onsubmit = async (e) => {
  e.preventDefault();
  const email = $("#email").value.trim(); if (!email) return;
  const btn = e.target.querySelector("button"); btn.disabled = true; btn.textContent = "Checking…";
  const r = await EmailVerifier.verify(email, opts());
  btn.textContent = "Analyzing…";
  await EmailInsights.analyze([r], { sender });
  btn.disabled = false; btn.textContent = "Verify";
  $("#singleResult").innerHTML = card(r);
  const s = document.querySelector(".sugg");
  if (s) s.onclick = () => { $("#email").value = s.dataset.s; $("#singleForm").requestSubmit(); };
};

function explainHtml(r) {
  const x = r.explain; if (!x) return "";
  return `<div class="verdict ${r.state}">${esc(x.verdict)}</div>
    <div class="sect">Why</div><ul class="why">${x.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
    <div class="sect">What to do</div><ul class="todo">${x.todo.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>`;
}

function card(r) {
  const x = r.explain;
  return `
    <div class="answer ${x.answer}">
      <div class="big">${x.answer === "yes" ? "✅" : x.answer === "no" ? "❌" : "⚠️"} ${x.label}</div>
      <div class="line">${esc(x.line)}</div>
    </div>
    ${r.suggestion ? `<div class="hint">Did you mean <span class="sugg" data-s="${esc(r.suggestion)}">${esc(r.suggestion)}</span>?</div>` : ""}
    <details class="more"><summary>More details</summary>
      <div class="sect">Why</div><ul class="why">${x.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
      <div class="sect">What to do</div><ul class="todo">${x.todo.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
    </details>`;
}

$("#file").onchange = async (e) => {
  const f = e.target.files[0]; if (!f) return;
  $("#bulkInput").value = await f.text();
};

$("#bulkGo").onclick = async () => {
  const emails = EmailVerifier.extractEmails($("#bulkInput").value);
  if (!emails.length) { $("#progress").textContent = "No emails found."; return; }
  $("#bulkGo").disabled = true; $("#export").hidden = true;
  bulkResults = []; let done = 0;
  const table = $("#bulkTable");
  table.innerHTML = ""; $("#summary").innerHTML = "";
  const queue = [...emails];
  const worker = async () => {
    while (queue.length) {
      const e = queue.shift();
      const r = await EmailVerifier.verify(e, opts());
      bulkResults.push(r); done++;
      $("#progress").textContent = `Checked ${done} / ${emails.length}`;
    }
  };
  await Promise.all(Array.from({ length: Math.min(api || smtpServer ? 3 : 6, emails.length) }, worker));
  $("#progress").textContent = "Analyzing domains and name patterns…";
  await EmailInsights.analyze(bulkResults, { sender });
  bulkResults.sort((a, b) => emails.indexOf(a.email) - emails.indexOf(b.email));
  table.innerHTML = "";
  bulkResults.forEach((r) => table.insertAdjacentHTML("beforeend",
    `<tr><td><div class="bemail">${esc(r.email)}</div><div class="bline">${esc(r.explain.line)}</div></td>
     <td class="bans"><span class="pill ${r.explain.answer}">${r.explain.label}</span></td></tr>`));
  renderSummary();
  $("#progress").textContent = "";
  $("#bulkGo").disabled = false; $("#export").hidden = false;
};

function renderSummary() {
  const n = { yes: 0, maybe: 0, no: 0 };
  bulkResults.forEach((r) => n[r.explain.answer]++);
  $("#summary").innerHTML = `<span class="pill yes">SENDABLE: ${n.yes}</span><span class="pill maybe">MAYBE: ${n.maybe}</span><span class="pill no">NOT SENDABLE: ${n.no}</span>`;
}

$("#export").onclick = () => {
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["email", "sendable", "reason", "verdict", "why", "what_to_do", "state", "score", "reason", "suggestion", "provider", "domain_registered", "name_format", "disposable", "role", "free", "mx", "smtp", "catch_all"]];
  bulkResults.forEach((r) => rows.push([r.email, r.explain?.label, r.explain?.line, r.explain?.verdict, (r.explain?.why || []).join(" | "), (r.explain?.todo || []).join(" | "),
    r.state, r.score, r.reason, r.suggestion || "", r.domainInfo?.provider?.name || "", r.domainInfo?.registered || "", r.name?.pattern || "",
    !!r.checks.disposable, !!r.checks.role, !!r.checks.free, r.mx.join(" "), r.checks.smtp || "", r.checks.catchAll ?? ""]));
  const blob = new Blob([rows.map((r) => r.map(q).join(",")).join("\n")], { type: "text/csv" });
  const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "verified-emails.csv"; a.click();
};

$("#bounceGo").onclick = () => {
  const b = EmailVerifier.classifyBounce($("#bounceInput").value);
  const emails = EmailVerifier.extractEmails($("#bounceInput").value);
  $("#bounceResult").innerHTML = `<div class="card">
    <div class="reason"><b>${esc(b.title)}</b>${b.code ? ` <span class="mx">(code ${esc(b.code)})</span>` : ""}</div>
    <div>${esc(b.advice)}</div>
    ${emails.length ? `<div class="mx">Addresses in bounce: ${esc(emails.join(", "))}</div>` : ""}
  </div>`;
};
