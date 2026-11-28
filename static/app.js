/* SheShield front end. Talks to Express + TypeScript backend endpoints. */

// ====== PASTE YOUR SEPOLIA CONTRACT ADDRESS BETWEEN THE QUOTES ======
var ANCHOR_CONTRACT = "0xe3Ae90d99E429e3b7B577cD91B4eAB2EF990f7DF";
// =====================================================================
var SEPOLIA_CHAIN = "0xaa36a7";
var ANCHOR_SELECTOR = "0x921ee94f"; // anchor(string)
var MAX_IMAGE_BYTES = 8 * 1024 * 1024;
var MAX_AUDIO_BYTES = 12 * 1024 * 1024;

var $ = function (s, r) { return (r || document).querySelector(s); };
var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

function esc(s) {
  return String(s === null || s === undefined ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}
function ic(name, cls) { return '<svg class="ic ' + (cls || "") + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>'; }
function shortHash(h) { return h && h.length > 20 ? h.slice(0, 10) + "…" + h.slice(-8) : (h || ""); }
function fmtDate(iso) {
  var d = new Date(iso);
  if (isNaN(d)) return iso || "";
  return d.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
function fmtSize(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }

/* ---------- Severity vocabulary ---------- */
var SEV = {
  none:   { label: "No patterns found", pill: "p-none" },
  low:    { label: "Low concern", pill: "p-low" },
  medium: { label: "Concerning", pill: "p-medium" },
  high:   { label: "High risk", pill: "p-high" }
};
function sevOf(s) { return SEV[s] ? s : "none"; }
function sevPill(s) { s = sevOf(s); return '<span class="pill ' + SEV[s].pill + '">' + SEV[s].label + "</span>"; }
var CATEGORY = {
  blackmail: "Blackmail or sextortion",
  threat: "Threat of violence",
  stalking: "Stalking or obsessive contact",
  sexual_harassment: "Sexual harassment",
  coercion: "Coercive or manipulative control",
  abuse: "Abusive language"
};

/* ---------- State (PIN session token kept strictly in JS memory) ---------- */
var state = {
  loaded: false,
  items: [],
  verify: null,
  verifiedAt: null,
  anchor: null,
  latestHash: null,
  chain: { status: "unchecked" },
  wallet: { account: null, chainId: null },
  image: null,
  audio: null,
  file: null,
  audioFile: null,
  analysis: null,
  analysisStale: false,
  pendingFile: null,
  reportTs: null,
  authToken: null,
  authUser: null,
  resetChallenge: null,
  session: {
    vaultId: "default",
    label: "Quick Vault",
    isPinProtected: false,
    optInCommunity: false,
    directory: [],
    trustedContact: null,
    trustedContacts: [],
    user: null,
    alerts: [],
    nciiStatus: { protected_count: 0 }
  },
  harasserIntel: null,
  impact: null,
  disguised: false,
  recorder: null,
  recordChunks: [],
  recordTimer: null,
  recordStartedAt: 0,
  speechRec: null,
  speechFinal: ""
};

function authHeaders(extra) {
  var h = Object.assign({}, extra || {});
  if (state.authToken) h["Authorization"] = "Bearer " + state.authToken;
  return h;
}

/* ---------- API ---------- */
async function api(path, method, body) {
  var opts = { method: method || "GET", headers: authHeaders() };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  var res;
  try { res = await fetch(path, opts); }
  catch (e) { showOffline(true); var oe = new Error("Can't reach the SheShield server. Make sure it is running, then try again."); oe.offline = true; throw oe; }
  if (!state.refreshing) showOffline(false);
  if (!res.ok) {
    var detail = "";
    try { detail = (await res.json()).detail || ""; } catch (e) {}
    throw new Error(detail || ("The server returned an error (" + res.status + ")."));
  }
  return res.json();
}

function showOffline(on) {
  var el = $("#offline");
  if (on) {
    el.innerHTML = ic("alert", "ic-sm") + "<span><b>Server not reachable.</b> Start the server with <span class='mono'>npm run dev</span> and refresh this page.</span>";
  }
  el.hidden = !on;
}

/* ---------- Toasts & dialog ---------- */
function toast(msg, type, action) {
  var t = document.createElement("div");
  t.className = "toast t-" + (type || "info");
  var icon = type === "error" ? "alert" : type === "warn" ? "alert" : type === "success" ? "check" : "info";
  t.innerHTML = ic(icon, "ic-sm") + "<span>" + esc(msg) + "</span>";
  if (action) {
    var b = document.createElement("button");
    b.className = "t-act"; b.type = "button"; b.textContent = action.label;
    b.onclick = function () { action.run(); close(); };
    t.appendChild(b);
  }
  $("#toasts").appendChild(t);
  var timer = setTimeout(close, type === "error" ? 8000 : 5000);
  function close() { clearTimeout(timer); t.classList.add("out"); setTimeout(function () { t.remove(); }, 220); }
}

function confirmDialog(o) {
  return new Promise(function (resolve) {
    var dlg = $("#dlg");
    $("#dlgTitle").textContent = o.title;
    $("#dlgBody").innerHTML = o.html;
    var ok = $("#dlgOk"), cancel = $("#dlgCancel");
    ok.textContent = o.confirm || "Confirm";
    ok.className = "btn " + (o.danger ? "btn-danger" : "btn-primary");
    var result = false;
    function done() { ok.onclick = cancel.onclick = null; dlg.onclose = null; resolve(result); }
    ok.onclick = function () { result = true; dlg.close(); };
    cancel.onclick = function () { dlg.close(); };
    dlg.onclose = done;
    dlg.showModal();
    cancel.focus();
  });
}

function setBusy(btn, busy, label) {
  if (!btn) return;
  if (busy) { btn.dataset.label = btn.innerHTML; btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>' + esc(label); }
  else { btn.disabled = false; if (btn.dataset.label) btn.innerHTML = btn.dataset.label; }
}

function copyText(text) {
  var done = function () { toast("Copied to clipboard", "success"); };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { toast("Could not copy. Select the text and copy it manually.", "warn"); });
  else toast("Copying is not available in this browser. Select the text and copy it manually.", "warn");
}
document.addEventListener("click", function (e) {
  var b = e.target.closest("[data-copy]");
  if (b) copyText(b.getAttribute("data-copy"));
});

/* ---------- Router ---------- */
var ROUTES = ["overview", "scan", "vault", "proof", "reports", "impact", "help"];
function getRequestedAuthPage() {
  var h = (location.hash || "").replace(/^#\/?/, "").split("?")[0].toLowerCase();
  if (h === "signup" || (!h && location.pathname === "/signup")) return "signup";
  return "login";
}
function route() {
  if (!state.authUser) {
    var authPage = getRequestedAuthPage();
    document.body.classList.add("auth-mode");
    $$("[data-view]").forEach(function (v) { v.hidden = true; });
    if ($("#view-signup")) $("#view-signup").hidden = authPage !== "signup";
    if ($("#view-login")) $("#view-login").hidden = authPage !== "login";
    if (!state.disguised) {
      document.title = authPage === "signup" ? "Sign Up – SheShield" : "Login – SheShield";
    }
    var desiredHash = "#/" + authPage;
    if (location.hash !== desiredHash) {
      history.replaceState(null, "", desiredHash);
    }
    if (authPage === "signup" && $("#suFormError")) $("#suFormError").hidden = true;
    if (authPage === "login" && $("#liError")) $("#liError").hidden = true;
    window.scrollTo(0, 0);
    return;
  }

  document.body.classList.remove("auth-mode");
  if ($("#view-signup")) $("#view-signup").hidden = true;
  if ($("#view-login")) $("#view-login").hidden = true;

  var r = (location.hash.replace(/^#\/?/, "") || "overview");
  if (r === "login" || r === "signup" || ROUTES.indexOf(r) < 0) {
    r = "overview";
    if (location.hash !== "#/overview") history.replaceState(null, "", "#/overview");
  }
  $$("[data-view]").forEach(function (v) { v.hidden = v.dataset.view !== r; });
  $$("[data-route]").forEach(function (a) {
    if (a.dataset.route === r) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  var titles = {
    overview: "Overview",
    scan: "Check a message",
    vault: "Evidence vault",
    proof: "Blockchain proof",
    reports: "Reports",
    impact: "Impact metrics",
    help: "Get help"
  };
  if (!state.disguised) document.title = titles[r] + " – SheShield";
  window.scrollTo(0, 0);
  if (r === "scan" && state.pendingFile) { var f = state.pendingFile; state.pendingFile = null; setFile(f); }
  if (r === "reports") renderReportState();
  if (r === "scan") renderResult();
  if (r === "impact") loadImpact();
  if (r === "vault" || r === "proof" || r === "overview" || r === "reports" || r === "help") refreshData();
}
window.addEventListener("hashchange", route);

/* ---------- Data loading ---------- */
async function refreshData() {
  if (!state.authUser) return;
  state.refreshing = true;
  try {
    var settled = await Promise.allSettled([
      api("/vault"),
      api("/vault/verify"),
      api("/anchor"),
      api("/vault/latest-hash"),
      api("/vault/session"),
      api("/harasser-intelligence")
    ]);
    var coreBad = settled.slice(0, 5).filter(function (x) { return x.status === "rejected"; })[0];
    if (coreBad) throw coreBad.reason;
    showOffline(false);
    state.items = Array.isArray(settled[0].value) ? settled[0].value : [];
    state.verify = settled[1].value;
    state.verifiedAt = new Date();
    state.anchor = settled[2].value.anchor;
    state.latestHash = settled[3].value.hash;
    state.session = settled[4].value || state.session;
    state.harasserIntel = settled[5].status === "fulfilled" ? settled[5].value : null;
    if (state.session && state.session.user) {
      state.authUser = state.session.user;
    }
    state.loaded = true;
  } catch (e) {
    state.loadError = e.message;
    state.loaded = true;
    if (e.offline) showOffline(true);
  }
  state.refreshing = false;
  renderAll();
}

function renderAll() {
  renderSessionChrome();
  renderOverview();
  renderHarasserIntelligence();
  renderVault();
  renderProof();
  renderReportState();
  renderTrustedContactPanel();
}

function renderSessionChrome() {
  var s = state.session || {};
  var u = state.authUser || s.user || null;
  if ($("#sideUserBox")) {
    if (u) {
      $("#sideUserBox").hidden = false;
      if ($("#sideUserName")) $("#sideUserName").textContent = u.fullName || "";
      if ($("#sideUserMeta")) $("#sideUserMeta").textContent = (u.profession || "") + (u.maskedMobile ? " · " + u.maskedMobile : "");
    } else {
      $("#sideUserBox").hidden = true;
    }
  }
  if ($("#btnSideLogout")) $("#btnSideLogout").hidden = !u;
  if ($("#sideVaultLabel")) {
    $("#sideVaultLabel").textContent = s.isPinProtected ? (s.label + " (PIN)") : (s.label || "Quick Vault (Encrypted)");
  }
  if ($("#vaultSessionDesc")) {
    $("#vaultSessionDesc").textContent = s.isPinProtected
      ? 'Active private vault: "' + s.label + '". Content is encrypted with your PIN-derived AES-256-GCM key.'
      : "Using your encrypted personal vault (AES-256-GCM). You can also add a PIN-locked compartment for shared devices.";
  }
  if ($("#btnLockVault")) $("#btnLockVault").hidden = !s.isPinProtected;
  if ($("#chkOptIn")) $("#chkOptIn").checked = !!s.optInCommunity;
  if ($("#chkOvOptIn")) $("#chkOvOptIn").checked = !!s.optInCommunity;
  if ($("#nciiCountPill") && s.nciiStatus) {
    var cnt = s.nciiStatus.protected_count || 0;
    $("#nciiCountPill").textContent = cnt + " hash" + (cnt === 1 ? "" : "es") + " protected";
  }
}

function renderHarasserIntelligence() {
  var body = $("#ovHarasserIntelBody");
  var alertBanner = $("#ovRepeatAlert");
  if (!body) return;

  var hi = state.harasserIntel;
  if (!state.loaded) {
    body.innerHTML = '<div class="panel panel-pad"><div class="skel skel-line"></div><div class="skel skel-line" style="width:65%"></div></div>';
    if (alertBanner) alertBanner.hidden = true;
    return;
  }
  if (!hi) {
    body.innerHTML = '<div class="panel panel-pad"><p class="muted small">Save evidence containing phone numbers, UPI IDs, handles, or emails to track repeated identifiers.</p></div>';
    if (alertBanner) alertBanner.hidden = true;
    return;
  }

  var sum = hi.summary || { total_repeated: 0, total_tracked: 0, by_kind: { phone: 0, upi: 0, handle: 0, email: 0 } };
  var repeated = hi.repeated_identifiers || [];
  var kindFilter = $("#hiKindFilter") ? $("#hiKindFilter").value : "all";
  var shown = repeated.filter(function (it) { return kindFilter === "all" || it.kind === kindFilter; });

  if (alertBanner) {
    if (sum.total_repeated > 0) {
      alertBanner.hidden = false;
      alertBanner.innerHTML = ic("alert", "ic-sm") +
        "<span><b>Repeated Identifier Warning:</b> " + sum.total_repeated +
        " identifier" + (sum.total_repeated === 1 ? "" : "s") +
        " appeared across multiple reports (" +
        (hi.opt_in_community ? "your vault + anonymous cross-user matching" : "your vault") +
        ").</span>";
    } else {
      alertBanner.hidden = true;
    }
  }

  var html = '<div class="hi-kpis">' +
    '<div class="panel hi-kpi"><div class="lbl">Repeated phone numbers</div><div class="val">' + (sum.by_kind.phone || 0) + '</div></div>' +
    '<div class="panel hi-kpi"><div class="lbl">Repeated UPI IDs</div><div class="val">' + (sum.by_kind.upi || 0) + '</div></div>' +
    '<div class="panel hi-kpi"><div class="lbl">Repeated handles</div><div class="val">' + (sum.by_kind.handle || 0) + '</div></div>' +
    '<div class="panel hi-kpi"><div class="lbl">Repeated emails</div><div class="val">' + (sum.by_kind.email || 0) + '</div></div>' +
  '</div>';

  if (!shown.length) {
    var emptyMsg = sum.total_repeated === 0
      ? (sum.total_tracked > 0
          ? sum.total_tracked + " unique identifier" + (sum.total_tracked === 1 ? "" : "s") + " tracked in your vault so far, each appearing in 1 report. Any identifier seen in 2 or more reports will be highlighted here."
          : "No repeated phone numbers, UPI IDs, social handles, or emails detected yet. When an identifier appears in multiple reports, it will be highlighted here.")
      : "No repeated identifiers match the selected type filter.";
    html += '<div class="panel panel-pad"><p class="muted small">' + esc(emptyMsg) + '</p></div>';
    body.innerHTML = html;
    return;
  }

  html += '<div class="hi-list">' + shown.map(function (item) {
    var tierCls = item.frequency_tier === "high" ? "is-high" : "is-repeat";
    var badgeCls = item.frequency_tier === "high" ? "is-high" : "";
    var ownRefs = (item.own_record_refs || []).map(function (ref) {
      return '<a class="hi-ref-chip" href="#/vault" title="View saved evidence record #' + esc(ref.id) + '">Record #' + esc(ref.id) + " (" + esc(SEV[sevOf(ref.severity)].label) + ")</a>";
    }).join("");
    var extNote = item.external_reports_count > 0
      ? '<span class="pill p-info">+' + esc(item.external_reports_count) + " anonymous cross-user report" + (item.external_reports_count === 1 ? "" : "s") + " (details private)</span>"
      : "";

    return '<article class="panel hi-card ' + tierCls + '">' +
      '<div class="hi-card-top">' +
        '<div class="hi-id-title">' +
          '<span class="tag">' + esc(item.kind_label) + '</span>' +
          '<b>' + esc(item.kind_label) + ':</b> <span class="mono">' + esc(item.value) + '</span>' +
        '</div>' +
        '<span class="hi-status-badge ' + badgeCls + '">' + ic("alert", "ic-sm") + esc(item.status) + '</span>' +
      '</div>' +
      (item.signal ? '<p class="small" style="margin-top:8px;color:#991B1B;font-weight:600">' + esc(item.signal) + '</p>' : '') +
      '<div class="hi-meta-grid">' +
        '<div><span class="lbl">Reports Found</span><b>' + esc(item.total_reports) + '</b> <span class="small muted">(' + esc(item.own_reports_count) + ' in your vault' + (item.external_reports_count ? ', ' + esc(item.external_reports_count) + ' opted-in' : '') + ')</span></div>' +
        '<div><span class="lbl">First Seen</span><span>' + esc(item.first_seen_at ? fmtDate(item.first_seen_at) : "Unavailable") + '</span></div>' +
        '<div><span class="lbl">Last Reported</span><span>' + esc(item.last_reported_at ? fmtDate(item.last_reported_at) : "Unavailable") + '</span></div>' +
      '</div>' +
      '<div class="hi-refs"><span class="muted">Report references:</span>' + (ownRefs || '<span class="muted">None in your vault</span>') + extNote + '</div>' +
    '</article>';
  }).join("") + '</div>';

  body.innerHTML = html;
}

/* ---------- Helpers over vault data ---------- */
function parseContent(raw) {
  var lines = String(raw || "").split("\n"), sha = null, audioSha = null, ids = null, keep = [];
  lines.forEach(function (l) {
    var m;
    if ((m = l.match(/^\[screenshot sha256: ([0-9a-fA-F]{64})\]$/))) sha = m[1];
    else if ((m = l.match(/^\[voice-note sha256: ([0-9a-fA-F]{64})\]$/))) audioSha = m[1];
    else if ((m = l.match(/^\[identifiers: (.*)\]$/))) ids = m[1];
    else keep.push(l);
  });
  return { text: keep.join("\n").trim(), sha: sha, audioSha: audioSha, ids: ids };
}
function anchorIndex() {
  if (!state.anchor) return -1;
  for (var i = 0; i < state.items.length; i++) if (state.items[i].hash === state.anchor.vault_hash) return i;
  return -1;
}
function integrityView() {
  var v = state.verify;
  if (!state.items.length) return { tone: "neutral", label: "Nothing to check", sub: "No evidence saved yet" };
  if (!v) return { tone: "neutral", label: "Not checked", sub: "" };
  if (v.ok) return { tone: "none", label: "Intact", sub: v.items_checked + " record" + (v.items_checked === 1 ? "" : "s") + " checked " + timeAgo(state.verifiedAt) };
  return { tone: "high", label: "Tampering detected", sub: "Record #" + v.tampered_at_id + " does not match what was saved" };
}
function timeAgo(d) {
  if (!d) return "";
  var s = Math.round((Date.now() - d.getTime()) / 1000);
  return s < 10 ? "just now" : s < 60 ? s + " seconds ago" : Math.round(s / 60) + " min ago";
}

/* ======================= OVERVIEW ======================= */
function renderOverview() {
  var stats = $("#ovStats"), recent = $("#ovRecent");
  if (!stats) return;
  if (!state.loaded) {
    stats.innerHTML = '<div class="skel skel-line"></div><div class="skel skel-line" style="width:70%"></div><div class="skel skel-line"></div>';
    recent.innerHTML = '<div class="panel panel-pad"><div class="skel skel-line"></div><div class="skel skel-line" style="width:60%"></div></div>';
    return;
  }
  if (state.loadError && !state.items.length) {
    stats.innerHTML = '<div class="note err">' + ic("alert", "ic-sm") + "<span>" + esc(state.loadError) + "</span></div>";
    recent.innerHTML = "";
    return;
  }
  var items = state.items, n = items.length, iv = integrityView();
  var counts = { none: 0, low: 0, medium: 0, high: 0 };
  items.forEach(function (i) { counts[sevOf(i.severity)]++; });
  var html = "";
  if (!n) {
    html = '<p class="muted">Nothing saved yet. When you save a message to the vault it will show up here.</p>';
  } else {
    html += '<div class="sevbar" role="img" aria-label="Evidence by severity">';
    ["high", "medium", "low", "none"].forEach(function (k) { if (counts[k]) html += '<i class="s-' + k + '" style="width:' + (counts[k] / n * 100) + '%"></i>'; });
    html += "</div><div class='sev-legend'>";
    ["high", "medium", "low", "none"].forEach(function (k) { if (counts[k]) html += '<span class="l-' + k + '">' + counts[k] + " " + SEV[k].label.toLowerCase() + "</span>"; });
    html += "</div>";
  }
  var anchorTxt;
  if (!state.anchor) anchorTxt = '<span class="pill p-neutral">Not anchored</span>';
  else if (state.chain.status === "confirmed") anchorTxt = '<span class="pill p-none">Verified on-chain</span>';
  else anchorTxt = '<span class="pill p-info">Submitted, unchecked</span>';
  html += '<dl class="kv" style="margin:0">' +
    '<div><dt>Active vault</dt><dd>' + esc(state.session.label || "Quick Vault") + "</dd></div>" +
    '<div><dt>Evidence saved</dt><dd>' + n + "</dd></div>" +
    '<div><dt>Vault integrity</dt><dd><span class="pill p-' + (iv.tone === "neutral" ? "neutral" : iv.tone) + '">' + iv.label + "</span></dd></div>" +
    '<div><dt>Blockchain anchor</dt><dd>' + anchorTxt + "</dd></div></dl>";
  stats.innerHTML = html;

  if (!n) {
    recent.innerHTML = '<div class="panel empty"><div class="ic-wrap">' + ic("vault", "ic-lg") + "</div><h3>Your vault is empty</h3>" +
      "<p>Check a message, screenshot, or voice note, then save it. Saved evidence is AES-256-GCM encrypted and hash-chained.</p>" +
      '<a class="btn btn-primary" href="#/scan">Check a message</a></div>';
    return;
  }
  recent.innerHTML = '<ol class="chain">' + items.slice().reverse().slice(0, 3).map(function (it, idx, arr) {
    return entryHTML(it, { compact: true, last: idx === arr.length - 1 });
  }).join("") + "</ol>";
}

if ($("#btnOvAlert")) {
  $("#btnOvAlert").onclick = function () { triggerTrustedAlert(state.latestHash || "", "high", this); };
}

/* ======================= SCAN ======================= */
function setMode(mode) {
  var img = mode === "img", txt = mode === "txt", aud = mode === "audio";
  $("#tabImg").setAttribute("aria-selected", img);
  $("#tabTxt").setAttribute("aria-selected", txt);
  $("#tabAudio").setAttribute("aria-selected", aud);
  $("#paneImg").hidden = !img;
  $("#paneAudio").hidden = !aud;
  var hasText = $("#msg").value.trim().length > 0;
  $("#textWrap").hidden = txt ? false : !hasText;
  $("#msgHint").textContent = txt ? "English, Hinglish, Hindi, Kanglish or Kannada" : "Fix any reading mistakes before analyzing";
  if (txt) $("#msg").focus();
}
$("#tabImg").onclick = function () { setMode("img"); };
$("#tabTxt").onclick = function () { setMode("txt"); };
$("#tabAudio").onclick = function () { setMode("audio"); };

function setFile(f) {
  if (!f) return;
  if (!/^image\//.test(f.type)) { toast("That file is not an image. Choose a PNG or JPG screenshot.", "error"); return; }
  if (f.size > MAX_IMAGE_BYTES) { toast("That image is " + fmtSize(f.size) + ". The limit is 8 MB.", "error"); return; }
  state.file = f; state.image = null; state.audio = null;
  if ($("#previewImg").dataset.url) URL.revokeObjectURL($("#previewImg").dataset.url);
  var url = URL.createObjectURL(f);
  $("#previewImg").src = url; $("#previewImg").dataset.url = url;
  $("#previewName").textContent = f.name || "Pasted image";
  $("#previewSize").textContent = fmtSize(f.size);
  $("#previewBox").hidden = false; $("#dropzone").hidden = true;
  setMode("img");
}
function clearImage() {
  state.file = null; state.image = null;
  $("#file").value = "";
  $("#previewBox").hidden = true; $("#dropzone").hidden = false;
  $("#ocrNote").hidden = true;
  if (state.analysis && state.analysis.fromImage) { state.analysis = null; }
  renderResult();
}

async function computeFileSha256(file) {
  try {
    if (!window.crypto || !window.crypto.subtle || !file || typeof file.arrayBuffer !== "function") return "";
    var buf = await file.arrayBuffer();
    var digest = await window.crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(digest)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  } catch (e) {
    return "";
  }
}

function pickRecorderFormat() {
  var candidates = [
    { mime: "audio/webm;codecs=opus", clean: "audio/webm", ext: "webm" },
    { mime: "audio/webm", clean: "audio/webm", ext: "webm" },
    { mime: "audio/mp4;codecs=mp4a.40.2", clean: "audio/mp4", ext: "m4a" },
    { mime: "audio/mp4", clean: "audio/mp4", ext: "m4a" },
    { mime: "audio/ogg;codecs=opus", clean: "audio/ogg", ext: "ogg" },
    { mime: "audio/ogg", clean: "audio/ogg", ext: "ogg" }
  ];
  if (typeof MediaRecorder !== "undefined" && typeof MediaRecorder.isTypeSupported === "function") {
    for (var i = 0; i < candidates.length; i++) {
      if (MediaRecorder.isTypeSupported(candidates[i].mime)) return candidates[i];
    }
  }
  return { mime: "", clean: "audio/webm", ext: "webm" };
}

function stopLiveSpeech() {
  if (state.speechRec) {
    try { state.speechRec.onresult = null; state.speechRec.onerror = null; state.speechRec.onend = null; state.speechRec.stop(); } catch (e) {}
    state.speechRec = null;
  }
  if ($("#liveDictationNote")) $("#liveDictationNote").hidden = true;
}

function stopRecordingTimer() {
  if (state.recordTimer) {
    clearInterval(state.recordTimer);
    state.recordTimer = null;
  }
}

function fmtRecTime(ms) {
  var s = Math.max(0, Math.floor(ms / 1000));
  var m = Math.floor(s / 60);
  var r = s % 60;
  return m + ":" + (r < 10 ? "0" : "") + r;
}

function setAudioFile(f, opts) {
  if (!f) return;
  opts = opts || {};
  var rawType = (f.type || "").split(";")[0].trim().toLowerCase();
  var isAudioType = /^(audio\/|video\/webm|application\/ogg)/.test(rawType);
  var isAudioExt = /\.(mp3|wav|m4a|ogg|webm|aac|flac|opus)$/i.test(f.name || "");
  if (!isAudioType && !isAudioExt) {
    toast("Please choose an audio file (MP3, WAV, M4A, OGG, AAC, FLAC, or WebM).", "error"); return;
  }
  if (f.size === 0) {
    toast("This audio file is empty. Please record or upload a valid voice note.", "error"); return;
  }
  if (f.size > MAX_AUDIO_BYTES) { toast("Audio is " + fmtSize(f.size) + ". Max limit is 12 MB.", "error"); return; }

  state.audioFile = f;
  state.image = null;
  state.file = null;
  var currentFile = f;
  state.audio = { sha: "", identifiers: {}, links: [] };
  computeFileSha256(f).then(function (sha) {
    if (state.audioFile === currentFile && state.audio && !state.audio.sha && sha) {
      state.audio.sha = sha;
    }
  });

  var player = $("#audioPlayer");
  try { player.pause(); } catch (e) {}
  if (player.dataset.url) URL.revokeObjectURL(player.dataset.url);
  var url = URL.createObjectURL(f);
  player.src = url;
  player.dataset.url = url;
  try { player.load(); } catch (e) {}

  $("#audioName").textContent = f.name || "Recorded voice note";
  $("#audioSize").textContent = fmtSize(f.size);
  $("#audioPreviewBox").hidden = false;
  $("#audioDropzone").hidden = true;
  if (!opts.keepMsg && state.analysis && !state.analysis.fromAudio) {
    state.analysis = null;
    $("#btnSave").disabled = true;
    renderResult();
  }
  setMode("audio");
}

function clearAudio() {
  if (state.recorder && state.recorder.state === "recording") {
    try { state.recorder.onstop = null; state.recorder.stop(); } catch (e) {}
    if (state.recorder.stream) {
      state.recorder.stream.getTracks().forEach(function (t) { t.stop(); });
    }
    state.recorder = null;
  }
  stopLiveSpeech();
  stopRecordingTimer();
  if ($("#btnRecord")) $("#btnRecord").innerHTML = ic("mic", "ic-sm") + "Record voice note";
  if ($("#recordStatus")) $("#recordStatus").textContent = "";

  var player = $("#audioPlayer");
  if (player) {
    try { player.pause(); } catch (e) {}
    if (player.dataset.url) {
      URL.revokeObjectURL(player.dataset.url);
      delete player.dataset.url;
    }
    player.removeAttribute("src");
    try { player.load(); } catch (e) {}
  }

  state.audioFile = null; state.audio = null;
  if ($("#audioFile")) $("#audioFile").value = "";
  if ($("#audioPreviewBox")) $("#audioPreviewBox").hidden = true;
  if ($("#audioDropzone")) $("#audioDropzone").hidden = false;
  if ($("#ocrNote")) $("#ocrNote").hidden = true;
  if (state.analysis && state.analysis.fromAudio) { state.analysis = null; }
  if ($("#btnSave")) $("#btnSave").disabled = true;
  renderResult();
}

function wireDrop(el, onFile) {
  if (!el) return;
  ["dragenter", "dragover"].forEach(function (ev) { el.addEventListener(ev, function (e) { e.preventDefault(); el.classList.add("is-over"); }); });
  ["dragleave", "drop"].forEach(function (ev) { el.addEventListener(ev, function (e) { e.preventDefault(); el.classList.remove("is-over"); }); });
  el.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files[0]; if (f) onFile(f); });
}
wireDrop($("#dropzone"), setFile);
$("#dropzone").onclick = function () { $("#file").click(); };
$("#dropzone").onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#file").click(); } };
$("#file").onchange = function () { setFile(this.files[0]); this.value = ""; };
$("#btnClear").onclick = clearImage;

wireDrop($("#audioDropzone"), setAudioFile);
$("#audioDropzone").onclick = function () { $("#audioFile").click(); };
$("#audioDropzone").onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#audioFile").click(); } };
$("#audioFile").onchange = function () { setAudioFile(this.files[0]); this.value = ""; };
$("#btnClearAudio").onclick = clearAudio;

wireDrop($("#overviewDrop"), function (f) { state.pendingFile = f; location.hash = "#/scan"; });
$("#overviewFile").onchange = function () { if (this.files[0]) { state.pendingFile = this.files[0]; this.value = ""; location.hash = "#/scan"; } };
$("#overviewDrop").onkeydown = function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#overviewFile").click(); } };

document.addEventListener("paste", function (e) {
  if (location.hash !== "#/scan" || !e.clipboardData) return;
  var files = e.clipboardData.files;
  if (files && files[0] && /^image\//.test(files[0].type)) { e.preventDefault(); setFile(files[0]); }
});

$("#msg").addEventListener("input", function () {
  if (state.analysis) { state.analysisStale = true; $("#btnSave").disabled = true; renderResult(); }
});

/* Browser voice recording + optional live SpeechRecognition dictation */
$("#btnRecord").onclick = async function () {
  var btn = this;
  if (state.recorder && state.recorder.state === "recording") {
    stopLiveSpeech();
    stopRecordingTimer();
    try { if (typeof state.recorder.requestData === "function") state.recorder.requestData(); } catch (e) {}
    state.recorder.stop();
    btn.innerHTML = ic("mic", "ic-sm") + "Record voice note";
    $("#recordStatus").textContent = "Finishing recording…";
    return;
  }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
    toast("Microphone recording is not supported in this browser. Upload an audio file instead.", "warn");
    return;
  }
  try {
    var stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    } catch (cErr) {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    }

    var fmt = pickRecorderFormat();
    state.recordChunks = [];
    state.speechFinal = "";
    var mrOptions = fmt.mime ? { mimeType: fmt.mime } : undefined;
    var mr = mrOptions ? new MediaRecorder(stream, mrOptions) : new MediaRecorder(stream);
    state.recorder = mr;

    // Optional real-time browser speech capture while recording
    var SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SpeechRec) {
      try {
        var rec = new SpeechRec();
        rec.continuous = true;
        rec.interimResults = true;
        rec.lang = ($("#voiceLang") && $("#voiceLang").value) || "en-IN";
        rec.onresult = function (event) {
          var finalPart = "";
          var interimPart = "";
          for (var i = 0; i < event.results.length; i++) {
            var resItem = event.results[i];
            if (resItem.isFinal) finalPart += (finalPart ? " " : "") + resItem[0].transcript;
            else interimPart += (interimPart ? " " : "") + resItem[0].transcript;
          }
          state.speechFinal = finalPart.trim();
          var combined = (state.speechFinal + (interimPart ? " " + interimPart.trim() : "")).trim();
          if (combined) {
            $("#msg").value = combined;
            $("#textWrap").hidden = false;
            $("#ocrNote").hidden = false;
            if ($("#liveDictationText")) $("#liveDictationText").textContent = "Live transcript: " + combined;
          }
        };
        rec.onerror = function () {
          // Non-fatal: MediaRecorder still captures audio cleanly for server transcription.
        };
        rec.onend = function () {
          if (state.recorder && state.recorder.state === "recording" && state.speechRec === rec) {
            try { rec.start(); } catch (e) {}
          }
        };
        rec.start();
        state.speechRec = rec;
        if ($("#liveDictationNote")) {
          $("#liveDictationNote").hidden = false;
          $("#liveDictationText").textContent = "Listening (" + rec.lang + ")… speak clearly into your microphone.";
        }
      } catch (srErr) {
        state.speechRec = null;
      }
    }

    mr.ondataavailable = function (ev) { if (ev.data && ev.data.size > 0) state.recordChunks.push(ev.data); };
    mr.onstop = function () {
      stopLiveSpeech();
      stopRecordingTimer();
      stream.getTracks().forEach(function (t) { t.stop(); });
      state.recorder = null;

      var rawMime = (mr.mimeType || fmt.clean || "audio/webm").split(";")[0].trim().toLowerCase();
      if (rawMime === "video/webm") rawMime = "audio/webm";
      var ext = rawMime.indexOf("mp4") >= 0 ? "m4a" : rawMime.indexOf("ogg") >= 0 ? "ogg" : (fmt.ext || "webm");

      var blob = new Blob(state.recordChunks, { type: rawMime || "audio/webm" });
      if (!blob.size) {
        $("#recordStatus").textContent = "";
        toast("No audio was captured. Please check your microphone and try recording again.", "warn");
        return;
      }

      var file = new File([blob], "voice_note_" + Date.now() + "." + ext, { type: blob.type });
      var hasLiveTranscript = Boolean(state.speechFinal || $("#msg").value.trim());
      setAudioFile(file, { keepMsg: hasLiveTranscript });
      if (hasLiveTranscript) {
        $("#textWrap").hidden = false;
        $("#ocrNote").hidden = false;
        $("#recordStatus").textContent = "Recorded with live transcript. Click Analyze message or Transcribe & analyze.";
        toast("Voice note recorded. Review the transcript and click Analyze message.", "success");
      } else {
        $("#recordStatus").textContent = "Recording ready (" + fmtSize(file.size) + "). Click Transcribe & analyze.";
        toast("Voice note recorded. Click Transcribe & analyze.", "success");
      }
    };

    mr.start(250);
    state.recordStartedAt = Date.now();
    btn.innerHTML = '<span class="spinner"></span>Stop recording';
    $("#recordStatus").textContent = "Recording 0:00… click Stop recording to finish.";
    stopRecordingTimer();
    state.recordTimer = setInterval(function () {
      if (!state.recorder || state.recorder.state !== "recording") { stopRecordingTimer(); return; }
      $("#recordStatus").textContent = "Recording " + fmtRecTime(Date.now() - state.recordStartedAt) + "… click Stop recording to finish.";
    }, 500);
  } catch (e) {
    stopLiveSpeech();
    stopRecordingTimer();
    var msg = "Could not access microphone.";
    if (e && (e.name === "NotAllowedError" || e.name === "PermissionDeniedError")) {
      msg = "Microphone permission was denied. Allow microphone access in browser settings or upload an audio file instead.";
    } else if (e && (e.name === "NotFoundError" || e.name === "DevicesNotFoundError")) {
      msg = "No microphone was found on this device. Upload an audio file instead.";
    } else if (e && e.message) {
      msg = "Could not access microphone: " + e.message;
    }
    $("#recordStatus").textContent = "";
    toast(msg, "error");
  }
};

$("#btnRead").onclick = async function () {
  if (!state.file) return;
  var btn = this;
  setBusy(btn, true, "Reading…");
  state.analysis = null; renderResult(true);
  try {
    var fd = new FormData(); fd.append("file", state.file);
    var res;
    try { res = await fetch("/analyze-image", { method: "POST", headers: authHeaders(), body: fd }); }
    catch (e) { showOffline(true); throw new Error("Can't reach the SheShield server."); }
    if (!res.ok) {
      var detail = ""; try { detail = (await res.json()).detail || ""; } catch (e) {}
      throw new Error(detail || "The server returned an error (" + res.status + ").");
    }
    var r = await res.json();
    state.image = { sha: r.image_sha256, identifiers: r.identifiers || {}, links: r.identifier_links || [] };
    $("#msg").value = r.text || "";
    $("#textWrap").hidden = false;
    $("#ocrNote").hidden = !r.text;
    if (!r.text) {
      state.analysis = { empty: true, sha: r.image_sha256, fromImage: true };
      toast("No text could be read from this image.", "warn");
    } else {
      state.analysis = Object.assign({ fromImage: true }, r.analysis);
      state.analysisStale = false;
      $("#btnSave").disabled = false;
      toast("Screenshot read and analyzed.", "success");
      notifyRepeatedLinks(r.identifier_links);
    }
  } catch (e) {
    state.analysis = { error: e.message };
    toast(e.message, "error");
  } finally { setBusy(btn, false); renderResult(); revealResult(); }
};

$("#btnTranscribe").onclick = async function () {
  if (!state.audioFile) return;
  var btn = this;
  setBusy(btn, true, "Transcribing…");
  state.analysis = null; renderResult(true);
  try {
    var fd = new FormData(); fd.append("file", state.audioFile);
    var res;
    try { res = await fetch("/analyze-audio", { method: "POST", headers: authHeaders(), body: fd }); }
    catch (e) { showOffline(true); throw new Error("Can't reach the SheShield server."); }
    if (!res.ok) {
      var detail = ""; try { detail = (await res.json()).detail || ""; } catch (e) {}
      throw new Error(detail || "Voice transcription failed (" + res.status + ").");
    }
    var r = await res.json();
    state.audio = { sha: r.audio_sha256, identifiers: r.identifiers || {}, links: r.identifier_links || [] };
    if (r.text) {
      $("#msg").value = r.text;
      $("#textWrap").hidden = false;
      $("#ocrNote").hidden = false;
      state.analysis = Object.assign({ fromAudio: true }, r.analysis);
      state.analysisStale = false;
      $("#btnSave").disabled = false;
      toast("Voice note transcribed and analyzed.", "success");
      notifyRepeatedLinks(r.identifier_links);
    } else {
      state.analysis = { error: "No speech was detected in this audio clip." };
    }
  } catch (e) {
    state.analysis = { error: e.message };
    toast(e.message, "error");
  } finally { setBusy(btn, false); renderResult(); revealResult(); }
};

function notifyRepeatedLinks(links) {
  var flagged = (links || []).filter(function (l) { return l.flagged && l.signal; });
  if (flagged.length) {
    toast("Repeat identifier detected: " + flagged[0].signal, "warn");
  }
}

$("#btnAnalyze").onclick = async function () {
  var text = $("#msg").value.trim();
  if (!text) { toast("Add a message first: paste text, screenshot, or voice note.", "warn"); $("#msg").focus(); return; }
  var btn = this;
  setBusy(btn, true, "Analyzing…");
  renderResult(true);
  try {
    var r = await api("/analyze", "POST", { text: text });
    if (state.image) {
      state.image.identifiers = r.identifiers || state.image.identifiers;
      state.image.links = r.identifier_links || [];
    } else if (state.audio) {
      state.audio.identifiers = r.identifiers || state.audio.identifiers;
      state.audio.links = r.identifier_links || [];
    }
    state.analysis = Object.assign({ fromImage: !!state.image, fromAudio: !!state.audio }, r);
    state.analysisStale = false;
    $("#btnSave").disabled = false;
    notifyRepeatedLinks(r.identifier_links);
  } catch (e) {
    state.analysis = { error: e.message };
    toast(e.message, "error");
  } finally { setBusy(btn, false); renderResult(); revealResult(); }
};

async function saveCurrentToVault(skipConfirm) {
  var text = $("#msg").value.trim();
  if (!text) return null;
  var withImg = !!state.image;
  var withAud = !!state.audio;
  if (!skipConfirm) {
    var ok = await confirmDialog({
      title: "Save to encrypted vault?",
      html: "<p>This adds an AES-256-GCM encrypted, hash-chained record to your vault.</p>" +
        "<ul><li>Message text, severity score, and legal categories</li><li>The current UTC timestamp</li>" +
        (withImg ? "<li>The screenshot's SHA-256 fingerprint and extracted identifiers</li>" : "") +
        (withAud ? "<li>The voice note's SHA-256 fingerprint and transcript</li>" : "") +
        "</ul><p class='small muted'>Original images and audio files are never stored.</p>",
      confirm: "Save to vault"
    });
    if (!ok) return null;
  }
  var r = (withImg || withAud)
    ? await api("/vault/image", "POST", {
        text: text,
        image_sha256: withImg ? state.image.sha : "",
        audio_sha256: withAud ? state.audio.sha : "",
        identifiers: (withImg ? state.image.identifiers : state.audio.identifiers) || {}
      })
    : await api("/vault", "POST", { text: text });
  await refreshData();
  return r;
}

$("#btnSave").onclick = async function () {
  var btn = this; setBusy(btn, true, "Saving…");
  try {
    var r = await saveCurrentToVault(false);
    if (r) toast("Saved to encrypted vault as record #" + r.id + ".", "success", { label: "View", run: function () { location.hash = "#/vault"; } });
  } catch (e) { toast("Could not save: " + e.message, "error"); }
  finally { setBusy(btn, false); $("#btnSave").disabled = !state.analysis || state.analysisStale; }
};

function revealResult() { if (window.innerWidth < 1100) { var r = $("#resultPanel"); if (r) r.scrollIntoView({ behavior: "smooth", block: "start" }); } }

function recommendations(sev) {
  var save = "Save this message to the encrypted evidence vault before you do anything else.";
  var map = {
    high: [save, "Do not reply, pay, or negotiate. Do not delete the chat.", "Report it: call <b>1930</b> or file at <b>cybercrime.gov.in</b>. If you feel unsafe right now, call <b>112</b>.", "Send a zero-content alert to your trusted contact."],
    medium: [save, "Avoid replying, and keep the original chat.", "Consider reporting it at <b>cybercrime.gov.in</b> or calling <b>1930</b>.", "Block the sender only after the evidence is saved."],
    low: ["Keep the chat. Save this message if the behaviour continues.", "Block or mute the sender after saving.", "If it escalates, report it at <b>cybercrime.gov.in</b>."],
    none: ["No known harassment patterns matched. That does not mean the message is safe.", "If it still feels threatening or coercive, trust your instinct and save it anyway.", "Never share money, OTPs or private photos with someone you do not trust."]
  };
  return map[sev];
}

function renderResult(loading) {
  var p = $("#resultPanel"), a = state.analysis;
  if (loading) {
    p.innerHTML = '<h2 style="margin-bottom:14px">Analyzing…</h2><div class="skel skel-line" style="height:46px"></div><div class="skel skel-line" style="width:80%"></div><div class="skel skel-line" style="width:60%"></div><div class="skel skel-line"></div>';
    return;
  }
  if (!a) {
    p.innerHTML = '<div class="result-empty"><div class="ic-wrap">' + ic("scan", "ic-lg") + "</div><h3>Your result will appear here</h3>" +
      "<p>Add a screenshot, paste a message, or upload a voice note. Nothing is saved until you decide to save it.</p></div>";
    return;
  }
  if (a.error) {
    p.innerHTML = '<div class="note err">' + ic("alert", "ic-sm") + "<span><b>This did not work.</b> " + esc(a.error) + "</span></div>";
    return;
  }
  if (a.empty) {
    p.innerHTML = '<div class="empty"><div class="ic-wrap">' + ic("image", "ic-lg") + "</div><h3>No text found in this image</h3>" +
      "<p>Try a clearer, larger screenshot, or switch to Type or paste and enter the message yourself.</p>" +
      '<p class="small">Image fingerprint (SHA-256)<br><span class="mono">' + esc(a.sha) + "</span></p>" +
      '<button class="btn btn-secondary" id="goTxt" type="button">Type the message instead</button></div>';
    $("#goTxt").onclick = function () { setMode("txt"); };
    return;
  }

  var sev = sevOf(a.severity), score = Number(a.score) || 0;
  var lead = {
    none: "Our checks found no known harassment patterns in this text.",
    low: "A few signs of unwanted or abusive behaviour were found.",
    medium: "This message shows patterns commonly linked to harassment or coercion.",
    high: "This message shows serious patterns such as threats, extortion, or blackmail."
  }[sev];
  var markIcon = sev === "none" ? "check" : "alert";
  var html = "";

  if (state.analysisStale) {
    html += '<div class="note warn" style="margin-bottom:16px">' + ic("alert", "ic-sm") + "<span>You changed the text. Analyze again to update this result.</span></div>";
  }

  // Sextortion Emergency Mode
  if (a.sextortion_emergency) {
    html += '<div class="emergency-card">' +
      '<h3>' + ic("shield", "ic-sm") + 'Sextortion Emergency Mode</h3>' +
      '<p class="small">Take a breath. You are not alone and you have clear options right now:</p>' +
      '<div class="emergency-grid">' +
        '<div class="emergency-step"><b>1. Do not pay</b>Paying rarely stops demands and funds further extortion.</div>' +
        '<div class="emergency-step"><b>2. Do not delete</b>Keep messages, UPI IDs, profile links, and timestamps.</div>' +
        '<div class="emergency-step"><b>3. Preserve &amp; block NCII</b>Save to your encrypted vault and protect private photo hashes locally without uploading them.</div>' +
        '<div class="emergency-step"><b>4. Report &amp; alert</b>File at cybercrime.gov.in, call 1930, or alert a trusted contact with one tap.</div>' +
      '</div>' +
      '<div class="btn-row">' +
        '<a class="btn btn-danger btn-sm" href="https://cybercrime.gov.in" target="_blank" rel="noopener">File at cybercrime.gov.in' + ic("external", "ic-sm") + '</a>' +
        '<a class="btn btn-secondary btn-sm" href="tel:1930">' + ic("phone", "ic-sm") + 'Call 1930</a>' +
        '<button class="btn btn-secondary btn-sm" id="btnEmgAlert" type="button">' + ic("send", "ic-sm") + 'Alert trusted contact</button>' +
        '<button class="btn btn-ghost btn-sm" id="btnEmgNcii" type="button">' + ic("shield", "ic-sm") + 'StopNCII hash protection</button>' +
      '</div>' +
    '</div>';
  }

  html += '<div class="verdict v-' + sev + '"><div class="mark">' + ic(markIcon, "ic-lg") + "</div><div><h2>" + SEV[sev].label +
    (a.language ? ' <span class="tag" style="vertical-align:middle;margin-left:6px">' + esc(a.language) + "</span>" : "") +
    "</h2><p>" + lead + "</p></div></div>";

  html += '<div class="meter"><div class="meter-top"><span>Risk score</span><span><b>' + score + "</b> / 100</span></div>" +
    '<div class="meter-track" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + score + '" aria-label="Risk score"><div class="meter-fill f-' + sev + '" style="width:' + score + '%"></div></div>' +
    '<div class="meter-scale"><span>Low below 40</span><span>Concerning 40 to 69</span><span>High 70+</span></div></div>';

  // Why this was flagged (Rule-based findings + matched phrases)
  var findings = a.findings || [];
  html += '<div class="evidence-block"><header><h3>Why this was flagged</h3><span class="tag t-risk">Explainability</span></header>';
  if (findings.length) {
    html += '<ul class="found-list">' + findings.map(function (f) {
      var cat = f && f.category ? (CATEGORY[f.category] || f.category) : "Flagged";
      var why = f && f.reason ? f.reason : "";
      var phrases = (f && f.matched_phrases) || [];
      return "<li><b>" + esc(cat) + "</b><span>" + esc(why) + "</span>" +
        (phrases.length ? '<div class="match-chips">' + phrases.map(function (ph) { return '<span class="match-chip">"' + esc(ph) + '"</span>'; }).join("") + "</div>" : "") +
        "</li>";
    }).join("") + "</ul>";
  } else {
    html += '<p class="muted">No rule-based patterns matched.</p>';
  }
  html += "</div>";

  // Language model estimate + n-gram signals
  if (a.ml_probability !== undefined) {
    var pct = Math.round(a.ml_probability * 100);
    var grams = a.top_ngrams || [];
    html += '<div class="evidence-block"><header><h3>Language model estimate</h3><span class="tag t-uncertain">Hinglish / Kanglish / EN</span></header>' +
      '<div class="uncertain-box"><b>' + pct + '%</b> estimated likelihood of harassment or coercion.' +
      (grams.length ? '<div class="match-chips" style="margin-top:8px"><span class="small muted">Top signals:</span>' + grams.map(function (g) { return '<span class="match-chip">' + esc(g) + "</span>"; }).join("") + "</div>" : "") +
      '<br><span class="muted small">Trained across English, Hinglish, and Kanglish threats, extortion, and coercive manipulation.</span></div></div>';
  }

  // Detected identifiers + Harasser linking
  var activeIds = a.identifiers || (state.image && state.image.identifiers) || (state.audio && state.audio.identifiers);
  var activeLinks = a.identifier_links || (state.image && state.image.links) || (state.audio && state.audio.links) || [];
  html += identifiersHTML(activeIds, activeLinks);

  // One-tap legal pathway
  if (a.legal_pathway) {
    var lp = a.legal_pathway;
    html += '<div class="evidence-block"><header><h3>One-tap legal pathway (India)</h3><span class="tag t-detected">IT Act &amp; BNS / IPC</span></header>';
    html += '<p class="small" style="margin-bottom:10px">' + esc(lp.complaint_summary) + "</p>";
    if (lp.provisions && lp.provisions.length) {
      html += '<div class="legal-list">' + lp.provisions.map(function (pr) {
        return '<div class="legal-item"><span class="code">' + esc(pr.code) + "</span><b>" + esc(pr.title) + "</b><p>" + esc(pr.explanation) + "</p></div>";
      }).join("") + "</div>";
    }
    html += '<div class="btn-row" style="margin-top:14px">' +
      '<button class="btn btn-primary btn-sm" id="btnOneTapPdf" type="button">' + ic("file", "ic-sm") + 'Save &amp; build pre-filled PDF complaint</button>' +
      '<a class="btn btn-secondary btn-sm" href="https://cybercrime.gov.in" target="_blank" rel="noopener">cybercrime.gov.in' + ic("external", "ic-sm") + "</a>" +
      '<a class="btn btn-secondary btn-sm" href="tel:1930">' + ic("phone", "ic-sm") + "1930</a>" +
      (sev === "high" ? '<button class="btn btn-secondary btn-sm" id="btnResAlert" type="button">' + ic("send", "ic-sm") + 'Trusted alert</button>' : "") +
      "</div></div>";
  }

  // Next steps
  html += '<div class="evidence-block"><header><h3>What you can do</h3></header><ol class="actions">' +
    recommendations(sev).map(function (r) { return "<li>" + r + "</li>"; }).join("") + "</ol>" +
    '<div class="btn-row" style="margin-top:18px"><a class="btn btn-secondary btn-sm" href="#/help">See reporting steps &amp; trusted contact</a></div></div>';

  p.innerHTML = html;

  if ($("#btnOneTapPdf")) {
    $("#btnOneTapPdf").onclick = async function () {
      var btn = this; setBusy(btn, true, "Preparing complaint…");
      try {
        await saveCurrentToVault(true);
        location.hash = "#/reports";
        setTimeout(function () { if ($("#btnPreview")) $("#btnPreview").click(); }, 150);
      } catch (e) { toast("Could not prepare report: " + e.message, "error"); }
      finally { setBusy(btn, false); }
    };
  }
  if ($("#btnEmgAlert")) {
    $("#btnEmgAlert").onclick = function () { triggerTrustedAlert((state.image && state.image.sha) || (state.audio && state.audio.sha) || state.latestHash || "", sev, this); };
  }
  if ($("#btnResAlert")) {
    $("#btnResAlert").onclick = function () { triggerTrustedAlert((state.image && state.image.sha) || (state.audio && state.audio.sha) || state.latestHash || "", sev, this); };
  }
  if ($("#btnEmgNcii")) {
    $("#btnEmgNcii").onclick = function () {
      location.hash = "#/vault";
      setTimeout(function () { var el = $("#nciiPanel"); if (el) el.scrollIntoView({ behavior: "smooth" }); }, 150);
    };
  }
}

function linkBadgeFor(links, kind, val) {
  if (!links || !links.length) return "";
  var norm = String(val || "").trim().toLowerCase();
  var found = links.find(function (l) { return l.kind === kind && l.value.toLowerCase() === norm; });
  if (!found || !found.signal) return "";
  return '<span class="ring-badge ' + (found.flagged ? "" : "warn") + '">' + ic("link", "ic-sm") + esc(found.signal) + "</span>";
}

function identifiersHTML(ids, links) {
  ids = ids || {};
  var rows = "";
  (ids.phones || []).forEach(function (ph) {
    rows += '<div class="detected-row"><span class="k">Phone</span><span class="v">' + esc(ph.display || ph.number) +
      "<small>" + (ph.valid ? "" : "Format looks invalid. ") + (ph.region ? "Region: " + esc(ph.region) : "") + "</small>" +
      linkBadgeFor(links, "phone", ph.number) + "</span></div>";
  });
  [["Email", "email", ids.emails], ["UPI ID", "upi", ids.upi_ids], ["Link", "url", ids.urls], ["Handle", "handle", ids.handles]].forEach(function (o) {
    (o[2] || []).forEach(function (v) {
      rows += '<div class="detected-row"><span class="k">' + o[0] + '</span><span class="v">' + esc(v) +
        linkBadgeFor(links, o[1], v) + "</span></div>";
    });
  });
  var h = '<div class="evidence-block"><header><h3>Identifiers &amp; harasser linking</h3><span class="tag t-detected">Detected</span></header>';
  var flaggedLinks = (links || []).filter(function (l) { return l.flagged && l.signal; });
  if (flaggedLinks.length) {
    h += '<div class="note warn" style="margin-bottom:12px">' + ic("alert", "ic-sm") +
      "<span><b>Repeated Identifier Detected:</b> " + flaggedLinks.map(function (fl) { return esc(fl.signal); }).join(" ") +
      ' <a href="#/overview">View Harasser Intelligence</a></span></div>';
  }
  if (!rows) {
    h += '<p class="muted">No phone numbers, UPI IDs, emails, links, or handles were detected in this message.</p>';
  } else {
    h += rows + '<div class="note" style="margin-top:12px">' + ic("info", "ic-sm") +
      "<span>Repeated identifiers indicate reported associations, not verified criminal activity.</span></div>";
  }
  return h + "</div>";
}

/* ======================= VAULT ======================= */
function itemStatus(it) {
  var v = state.verify;
  if (!v) return { cls: "n-idle", icon: "clock", label: "Not checked", pill: "p-neutral" };
  if (v.ok) return { cls: "n-ok", icon: "check", label: "Unchanged", pill: "p-none" };
  if (it.id < v.tampered_at_id) return { cls: "n-ok", icon: "check", label: "Unchanged", pill: "p-none" };
  if (it.id === v.tampered_at_id) return { cls: "n-bad", icon: "x", label: "Modified after saving", pill: "p-high" };
  return { cls: "n-idle", icon: "clock", label: "Not checked (chain broken above)", pill: "p-neutral" };
}

function entryHTML(it, opts) {
  opts = opts || {};
  var c = parseContent(it.content), st = itemStatus(it);
  var idx = state.items.findIndex(function (x) { return x.id === it.id; });
  var prev = idx > 0 ? state.items[idx - 1] : null;
  var ai = anchorIndex();
  var anchored = ai >= 0 && idx <= ai;
  var broken = state.verify && !state.verify.ok && it.id === state.verify.tampered_at_id;
  var flaggedLinks = (it.links || []).filter(function (l) { return l.flagged && l.signal; });

  var h = '<li class="link' + (broken ? " is-broken" : "") + '"><span class="node ' + st.cls + '" title="' + esc(st.label) + '">' + ic(st.icon) + "</span>";
  h += '<article class="panel entry"><div class="entry-top"><span class="id">Record #' + esc(it.id) + "</span>" + sevPill(it.severity) +
    (it.language ? '<span class="tag">' + esc(it.language) + "</span>" : "") +
    '<time datetime="' + esc(it.created_at) + '" title="' + esc(it.created_at) + '">' + esc(fmtDate(it.created_at)) + "</time></div>";
  h += '<p class="snippet">' + esc(c.text) + "</p>";
  h += '<div class="chips"><span class="pill ' + st.pill + '">' + esc(st.label) + "</span>";
  if (c.sha) h += '<span class="pill p-neutral pill-ic">' + ic("image", "ic-sm") + "&nbsp;Screenshot fingerprint</span>";
  if (c.audioSha) h += '<span class="pill p-neutral pill-ic">' + ic("mic", "ic-sm") + "&nbsp;Voice-note fingerprint</span>";
  if (anchored) h += state.chain.status === "confirmed"
    ? '<span class="pill p-none pill-ic">' + ic("chain", "ic-sm") + "&nbsp;Anchored, verified on-chain</span>"
    : '<span class="pill p-info pill-ic">' + ic("chain", "ic-sm") + "&nbsp;Included in anchor, unchecked</span>";
  flaggedLinks.forEach(function (fl) {
    h += '<span class="ring-badge">' + ic("link", "ic-sm") + esc(fl.signal) + "</span>";
  });
  h += "</div>";
  if (!opts.compact) {
    h += "<details><summary>" + ic("chevron", "ic-sm") + "Details and hashes</summary>";
    h += '<div class="full">' + esc(c.text) + "</div><dl class='facts'>";
    h += "<div><dt>Saved at (UTC)</dt><dd>" + esc(it.created_at) + "</dd></div>";
    h += "<div><dt>Risk score</dt><dd>" + esc(it.score) + " / 100</dd></div>";
    if (c.sha) h += "<div><dt>Screenshot SHA-256</dt><dd class='hash-line'><span class='mono'>" + esc(c.sha) + "</span><button class='copy' data-copy='" + esc(c.sha) + "' aria-label='Copy screenshot fingerprint'>" + ic("copy", "ic-sm") + "</button></dd></div>";
    if (c.audioSha) h += "<div><dt>Voice-note SHA-256</dt><dd class='hash-line'><span class='mono'>" + esc(c.audioSha) + "</span><button class='copy' data-copy='" + esc(c.audioSha) + "' aria-label='Copy audio fingerprint'>" + ic("copy", "ic-sm") + "</button></dd></div>";
    if (c.ids) h += "<div><dt>Details found</dt><dd class='mono'>" + esc(c.ids) + "</dd></div>";
    h += "<div><dt>Record hash</dt><dd class='hash-line'><span class='mono'>" + esc(it.hash) + "</span><button class='copy' data-copy='" + esc(it.hash) + "' aria-label='Copy record hash'>" + ic("copy", "ic-sm") + "</button></dd></div>";
    h += "<div><dt>Linked to</dt><dd class='mono'>" + (prev ? "Record #" + esc(prev.id) + " · " + esc(prev.hash) : "Start of chain (no earlier record)") + "</dd></div>";
    h += "</dl></details>";
  }
  return h + "</article></li>";
}

function renderVault() {
  var top = $("#vaultTop"), list = $("#vaultList");
  if (!top) return;
  if (!state.loaded) {
    top.innerHTML = '<div><div class="skel skel-line"></div></div><div><div class="skel skel-line"></div></div><div><div class="skel skel-line"></div></div>';
    list.innerHTML = '<div class="panel panel-pad"><div class="skel skel-line"></div><div class="skel skel-line" style="width:70%"></div></div>';
    return;
  }
  var iv = integrityView(), n = state.items.length;
  var anchorLbl, anchorSub;
  if (!state.anchor) { anchorLbl = "Not anchored"; anchorSub = "Publish a fingerprint on the Blockchain proof page"; }
  else if (anchorIndex() < 0) { anchorLbl = "Anchor not in vault"; anchorSub = "Stored anchor does not match any saved record"; }
  else {
    var behind = n - 1 - anchorIndex();
    anchorLbl = behind === 0 ? "Covers all evidence" : behind + " newer item" + (behind === 1 ? "" : "s") + " not covered";
    anchorSub = state.chain.status === "confirmed" ? "Verified on Sepolia" : "Transaction recorded, not yet checked on-chain";
  }
  top.innerHTML =
    '<div><div class="lbl">Records saved</div><div class="big">' + n + '</div><div class="sub">' + (n ? "Latest: " + esc(fmtDate(state.items[n - 1].created_at)) : "Nothing saved yet") + "</div></div>" +
    '<div><div class="lbl">Integrity check</div><div class="big" style="color:' + (iv.tone === "high" ? "var(--high)" : iv.tone === "none" ? "var(--none)" : "inherit") + '">' + iv.label + '</div><div class="sub">' + esc(iv.sub) + "</div></div>" +
    '<div><div class="lbl">Blockchain anchor</div><div class="big" style="font-size:1.25rem;padding-top:6px">' + anchorLbl + '</div><div class="sub">' + anchorSub + "</div></div>";

  var banner = $("#tamperBanner");
  if (banner) banner.remove();
  if (state.verify && !state.verify.ok) {
    top.insertAdjacentHTML("beforebegin", '<div id="tamperBanner" class="note err" style="margin-bottom:18px">' + ic("alert", "ic-sm") +
      "<span><b>Tampering detected.</b> Record #" + esc(state.verify.tampered_at_id) + " no longer matches the hash it was saved with.</span></div>");
  }

  if (state.loadError && !n) { list.innerHTML = '<div class="note err">' + ic("alert", "ic-sm") + "<span>" + esc(state.loadError) + "</span></div>"; return; }
  if (!n) {
    list.innerHTML = '<div class="panel empty"><div class="ic-wrap">' + ic("vault", "ic-lg") + "</div><h3>No evidence saved yet</h3>" +
      "<p>Check a message and choose Save to vault. Each saved item is encrypted, timestamped, and chained.</p>" +
      '<a class="btn btn-primary" href="#/scan">Check a message</a></div>';
    return;
  }
  var f = $("#sevFilter").value;
  var shown = state.items.slice().reverse().filter(function (i) { return f === "all" || sevOf(i.severity) === f; });
  if (!shown.length) { list.innerHTML = '<div class="panel empty"><h3>No records match this filter</h3><p>Choose All severities to see everything.</p></div>'; return; }
  list.innerHTML = '<ol class="chain">' + shown.map(function (it) { return entryHTML(it); }).join("") + "</ol>" +
    (f === "all" ? '<p class="muted small" style="margin:18px 0 0 52px">Start of chain. Newest records are at the top, and each one is linked to the record below it.</p>' : "");
}
$("#sevFilter").onchange = renderVault;
$("#btnVerify").onclick = async function () {
  var btn = this; setBusy(btn, true, "Verifying…");
  try {
    state.verify = await api("/vault/verify"); state.verifiedAt = new Date();
    renderAll();
    if (!state.items.length) toast("Nothing to verify yet.", "warn");
    else if (state.verify.ok) toast("Vault intact. " + state.verify.items_checked + " records verified.", "success");
    else toast("Tampering detected at record #" + state.verify.tampered_at_id + ".", "error");
  } catch (e) { toast("Could not verify: " + e.message, "error"); }
  finally { setBusy(btn, false); }
};

async function handleCommunityOptInToggle(checkboxEl) {
  var desired = !!checkboxEl.checked;
  if (desired) {
    var ok = await confirmDialog({
      title: "Enable anonymous cross-user matching?",
      html: "<p>With your consent, SheShield compares <b>only keyed cryptographic hashes (HMAC-SHA-256)</b> of phone numbers, UPI IDs, social handles, and emails across participating users.</p>" +
        "<ul><li><b>Never shared:</b> your identity, personal details, raw messages, screenshots, or voice notes</li>" +
        "<li><b>Strict privacy:</b> other users can only see aggregate repeat counts, never your report contents</li>" +
        "<li><b>Disclaimer:</b> repeated identifiers indicate reported associations, not verified criminal activity</li></ul>",
      confirm: "I consent & enable"
    });
    if (!ok) {
      checkboxEl.checked = false;
      renderSessionChrome();
      return;
    }
  }
  try {
    var res = await api("/vault/community-opt-in", "POST", {
      optIn: desired,
      consentAccepted: desired
    });
    state.session.optInCommunity = res.optInCommunity;
    toast(res.optInCommunity ? "Opted in to anonymous cross-user identifier matching." : "Cross-user identifier matching turned off.", "success");
    await refreshData();
  } catch (e) {
    checkboxEl.checked = !desired;
    renderSessionChrome();
    toast(e.message, "error");
  }
}

if ($("#chkOptIn")) {
  $("#chkOptIn").onchange = function () { handleCommunityOptInToggle(this); };
}
if ($("#chkOvOptIn")) {
  $("#chkOvOptIn").onchange = function () { handleCommunityOptInToggle(this); };
}
if ($("#hiKindFilter")) {
  $("#hiKindFilter").onchange = renderHarasserIntelligence;
}

/* ---------- StopNCII-style Local Hash-Matching ---------- */
var nciiMode = "register";
async function computeLocalImageHashes(file) {
  var buf = await file.arrayBuffer();
  var digest = await crypto.subtle.digest("SHA-256", buf);
  var sha256 = Array.from(new Uint8Array(digest)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");

  // Perceptual 64-bit dHash (9x8 grayscale difference) computed 100% locally in browser
  var dhash = await new Promise(function (resolve, reject) {
    var img = new Image();
    var url = URL.createObjectURL(file);
    img.onload = function () {
      try {
        var canvas = document.createElement("canvas");
        canvas.width = 9; canvas.height = 8;
        var ctx = canvas.getContext("2d");
        ctx.drawImage(img, 0, 0, 9, 8);
        var px = ctx.getImageData(0, 0, 9, 8).data;
        var bits = "";
        for (var y = 0; y < 8; y++) {
          for (var x = 0; x < 8; x++) {
            var i1 = (y * 9 + x) * 4;
            var i2 = (y * 9 + x + 1) * 4;
            var g1 = 0.299 * px[i1] + 0.587 * px[i1 + 1] + 0.114 * px[i1 + 2];
            var g2 = 0.299 * px[i2] + 0.587 * px[i2 + 1] + 0.114 * px[i2 + 2];
            bits += g1 > g2 ? "1" : "0";
          }
        }
        var hex = "";
        for (var k = 0; k < 64; k += 4) {
          hex += parseInt(bits.slice(k, k + 4), 2).toString(16);
        }
        URL.revokeObjectURL(url);
        resolve(hex);
      } catch (err) { URL.revokeObjectURL(url); reject(err); }
    };
    img.onerror = function () { URL.revokeObjectURL(url); reject(new Error("Could not read image locally.")); };
    img.src = url;
  });

  return { sha256: sha256, dhash: dhash };
}

if ($("#btnNciiRegister")) {
  $("#btnNciiRegister").onclick = function () { nciiMode = "register"; $("#nciiFile").click(); };
}
if ($("#btnNciiCheck")) {
  $("#btnNciiCheck").onclick = function () { nciiMode = "check"; $("#nciiFile").click(); };
}
if ($("#nciiFile")) {
  $("#nciiFile").onchange = async function () {
    var f = this.files[0];
    this.value = "";
    if (!f) return;
    var box = $("#nciiResult");
    box.hidden = false;
    box.innerHTML = '<div class="note info"><span class="spinner"></span><span>Computing local perceptual + SHA-256 hash in your browser (image is never uploaded)…</span></div>';
    try {
      var hashes = await computeLocalImageHashes(f);
      if (nciiMode === "register") {
        var r = await api("/ncii/register", "POST", hashes);
        box.innerHTML = '<div class="note ok">' + ic("shield", "ic-sm") +
          '<span><b>Protected locally (StopNCII-style).</b> Only hashes left your browser.<br>' +
          '<span class="mono">SHA-256: ' + esc(shortHash(hashes.sha256)) + ' · Perceptual dHash: ' + esc(hashes.dhash) + '</span></span></div>';
        toast(r.already_protected ? "This image hash is already protected." : "Private image hash added to StopNCII protection list.", "success");
        await refreshData();
      } else {
        var c = await api("/ncii/check", "POST", hashes);
        box.innerHTML = c.matched
          ? '<div class="note warn">' + ic("shield", "ic-sm") + '<span><b>Match found (' + esc(c.match_type) + ', distance ' + esc(c.distance) + ').</b> This image matches a protected StopNCII hash and would be blocked from spreading.</span></div>'
          : '<div class="note">' + ic("info", "ic-sm") + '<span>No match in the local StopNCII hash registry.</span></div>';
      }
    } catch (e) {
      box.innerHTML = '<div class="note err">' + ic("alert", "ic-sm") + "<span>" + esc(e.message) + "</span></div>";
    }
  };
}

/* ---------- PIN Vault, Disguised Mode & Panic Wipe ---------- */
async function openPinVaultModal() {
  var dir = (state.session && state.session.directory) || [];
  var optionsHtml = dir.length
    ? '<label class="field small" style="margin-top:8px">Existing PIN vaults</label><select class="input" id="dlgVaultSelect" style="width:100%">' +
      dir.map(function (v) { return '<option value="' + esc(v.vaultId) + '">' + esc(v.label) + " (" + v.count + " records)</option>"; }).join("") + "</select>"
    : '<p class="small muted">No PIN vaults created yet on this server.</p>';

  var ok = await confirmDialog({
    title: "Private PIN Vault",
    html: '<p class="small">Create a new PIN-encrypted vault or unlock an existing one. Your PIN derives the AES-256-GCM encryption key and never leaves in plaintext.</p>' +
      '<div class="seg" style="margin:6px 0"><button type="button" id="dlgModeNew" aria-selected="true">Create new</button>' +
      (dir.length ? '<button type="button" id="dlgModeUnlock" aria-selected="false">Unlock existing</button>' : "") + "</div>" +
      '<div id="dlgNewFields">' +
        '<label class="field small">Vault name</label><input class="input-line" id="dlgVLabel" type="text" placeholder="e.g. Personal Safe">' +
        '<label class="field small" style="margin-top:8px">4–8 digit PIN</label><input class="input-line" id="dlgVPin" type="password" inputmode="numeric" maxlength="8" placeholder="••••">' +
      "</div>" +
      '<div id="dlgUnlockFields" hidden>' + optionsHtml +
        '<label class="field small" style="margin-top:8px">Enter PIN</label><input class="input-line" id="dlgUPin" type="password" inputmode="numeric" maxlength="8" placeholder="••••">' +
      "</div>",
    confirm: "Continue"
  });
  // Handled via inline mode check before dialog closes
  void ok;
}

function wirePinDialog() {
  var openFn = function () {
    var dlg = $("#dlg");
    var dir = (state.session && state.session.directory) || [];
    var mode = "new";
    $("#dlgTitle").textContent = "Private PIN Vault";
    $("#dlgBody").innerHTML =
      '<p class="small">Create a PIN-encrypted vault to isolate your records on a shared device, or unlock an existing vault.</p>' +
      '<div class="seg" style="margin:6px 0"><button type="button" id="dlgModeNew" aria-selected="true">Create new</button>' +
      (dir.length ? '<button type="button" id="dlgModeUnlock" aria-selected="false">Unlock existing</button>' : "") + "</div>" +
      '<div id="dlgNewFields">' +
        '<label class="field small" for="dlgVLabel">Vault label</label><input class="input-line" id="dlgVLabel" type="text" placeholder="e.g. Personal Safe">' +
        '<label class="field small" for="dlgVPin" style="margin-top:8px">4–8 digit PIN</label><input class="input-line" id="dlgVPin" type="password" inputmode="numeric" maxlength="8" placeholder="••••">' +
      "</div>" +
      '<div id="dlgUnlockFields" hidden>' +
        (dir.length ? '<label class="field small" for="dlgVaultSelect">Select vault</label><select class="input" id="dlgVaultSelect" style="width:100%">' +
          dir.map(function (v) { return '<option value="' + esc(v.vaultId) + '">' + esc(v.label) + " (" + v.count + " records)</option>"; }).join("") + "</select>" : "") +
        '<label class="field small" for="dlgUPin" style="margin-top:8px">Enter PIN</label><input class="input-line" id="dlgUPin" type="password" inputmode="numeric" maxlength="8" placeholder="••••">' +
      "</div>";

    var okBtn = $("#dlgOk"), cancelBtn = $("#dlgCancel");
    okBtn.textContent = "Create & open";
    okBtn.className = "btn btn-primary";

    $("#dlgModeNew").onclick = function () {
      mode = "new";
      $("#dlgModeNew").setAttribute("aria-selected", "true");
      if ($("#dlgModeUnlock")) $("#dlgModeUnlock").setAttribute("aria-selected", "false");
      $("#dlgNewFields").hidden = false;
      $("#dlgUnlockFields").hidden = true;
      okBtn.textContent = "Create & open";
    };
    if ($("#dlgModeUnlock")) {
      $("#dlgModeUnlock").onclick = function () {
        mode = "unlock";
        $("#dlgModeNew").setAttribute("aria-selected", "false");
        $("#dlgModeUnlock").setAttribute("aria-selected", "true");
        $("#dlgNewFields").hidden = true;
        $("#dlgUnlockFields").hidden = false;
        okBtn.textContent = "Unlock vault";
      };
    }

    okBtn.onclick = async function () {
      try {
        if (mode === "new") {
          var res = await api("/vault/create-pin", "POST", {
            label: $("#dlgVLabel").value,
            pin: $("#dlgVPin").value
          });
          state.authToken = res.token;
          toast('Private PIN vault "' + res.label + '" created and unlocked.', "success");
        } else {
          var resU = await api("/vault/unlock", "POST", {
            vaultId: $("#dlgVaultSelect").value,
            pin: $("#dlgUPin").value
          });
          state.authToken = resU.token;
          toast('Unlocked "' + resU.label + '".', "success");
        }
        dlg.close();
        await refreshData();
      } catch (e) {
        toast(e.message, "error");
      }
    };
    cancelBtn.onclick = function () { dlg.close(); };
    dlg.showModal();
  };

  if ($("#btnSidePin")) $("#btnSidePin").onclick = openFn;
  if ($("#btnManagePin")) $("#btnManagePin").onclick = openFn;
}
wirePinDialog();
void openPinVaultModal;

if ($("#btnLockVault")) {
  $("#btnLockVault").onclick = async function () {
    try {
      await api("/vault/lock", "POST", {});
      state.authToken = null;
      toast("Private PIN vault locked. Switched to Quick Vault.", "info");
      await refreshData();
    } catch (e) { toast(e.message, "error"); }
  };
}

function enterDisguiseMode() {
  state.disguised = true;
  $("#disguiseScreen").hidden = false;
  document.title = "NotePad Lite — Study Notes";
}
function exitDisguiseMode() {
  state.disguised = false;
  $("#disguiseScreen").hidden = true;
  route();
}
if ($("#btnSideDisguise")) $("#btnSideDisguise").onclick = enterDisguiseMode;
if ($("#btnDisguiseVault")) $("#btnDisguiseVault").onclick = enterDisguiseMode;
if ($("#btnTopDisguise")) $("#btnTopDisguise").onclick = enterDisguiseMode;
if ($("#btnUndisguise")) $("#btnUndisguise").onclick = exitDisguiseMode;

async function doPanicWipe() {
  var ok = await confirmDialog({
    title: "Panic wipe this vault?",
    html: "<p>This immediately erases all records, anchors, and trusted contact settings in your active vault and switches to disguised Study Notes mode.</p><p class='small muted'>This cannot be undone.</p>",
    confirm: "Wipe now",
    danger: true
  });
  if (!ok) return;
  try {
    await api("/vault/panic-wipe", "POST", {});
    state.authToken = null;
    state.authUser = null;
    state.resetChallenge = null;
    state.items = [];
    state.analysis = null;
    state.image = null;
    state.audio = null;
    $("#msg").value = "";
    clearImage();
    clearAudio();
    enterDisguiseMode();
    toast("Vault wiped.", "info");
  } catch (e) { toast("Wipe failed: " + e.message, "error"); }
}
if ($("#btnSidePanic")) $("#btnSidePanic").onclick = doPanicWipe;
if ($("#btnPanicVault")) $("#btnPanicVault").onclick = doPanicWipe;

/* ======================= TRUSTED CONTACT ALERTS ======================= */
function renderTrustedContactPanel() {
  var regList = (state.session && state.session.trustedContacts) || (state.authUser && state.authUser.trustedContacts) || [];
  var regEl = $("#trustedContactRegistered");
  var manualWrap = $("#trustedContactManualWrap");
  var regActions = $("#trustedContactRegisteredActions");

  if (regEl && manualWrap && regActions) {
    if (regList.length >= 2) {
      regEl.hidden = false;
      manualWrap.hidden = true;
      regActions.hidden = false;
      regEl.innerHTML = '<div class="security-grid">' + regList.map(function (c, i) {
        var phone = c.phone || c.maskedPhone || "";
        return '<div class="panel panel-pad" style="padding:14px 16px;background:var(--sand)">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px">' +
            '<b style="font-size:0.95rem">Trusted Contact ' + (i + 1) + ': ' + esc(c.name) + '</b>' +
            '<span class="tag">' + esc(c.relationship || "Trusted") + '</span>' +
          '</div>' +
          '<div class="small muted mono">' + esc(phone) + '</div>' +
        '</div>';
      }).join("") + '</div>';
    } else {
      regEl.hidden = true;
      manualWrap.hidden = false;
      regActions.hidden = true;
      var tc = (state.session && state.session.trustedContact) || null;
      if ($("#tcName") && tc) {
        if (!$("#tcName").value) $("#tcName").value = tc.name || "";
        if (!$("#tcPhone").value) $("#tcPhone").value = tc.phone || "";
        if (!$("#tcEmail").value) $("#tcEmail").value = tc.email || "";
      }
    }
  }

  var hist = $("#tcAlertHistory");
  if (!hist) return;
  var alerts = (state.session && state.session.alerts) || [];
  if (!alerts.length) { hist.innerHTML = ""; return; }
  hist.innerHTML = '<div class="legal-list">' + alerts.slice(0, 3).map(function (al) {
    return '<div class="legal-item"><span class="code">' + esc(al.severity.toUpperCase()) + "</span><b>Sent to " + esc(al.recipient_name) + " (" + esc(al.recipient_masked) + ")</b>" +
      '<p class="small">' + esc(al.share_text) + "</p>" +
      '<div class="btn-row" style="margin-top:6px"><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(al.share_text) + '">' + ic("copy", "ic-sm") + "Copy alert message</button></div></div>";
  }).join("") + "</div>";
}

async function triggerTrustedAlert(evidenceHash, severity, btn) {
  setBusy(btn, true, "Sending…");
  try {
    var r = await api("/alerts/send", "POST", {
      evidence_hash: evidenceHash || state.latestHash || "",
      severity: severity || "high"
    });
    var rc = r.receipt;
    toast("Zero-content alert sent to " + rc.recipient_name + " (hash only).", "success");
    await refreshData();
  } catch (e) { toast(e.message, "error"); }
  finally { setBusy(btn, false); }
}

if ($("#btnSaveTc")) {
  $("#btnSaveTc").onclick = async function () {
    var btn = this; setBusy(btn, true, "Saving…");
    try {
      await api("/vault/trusted-contact", "POST", {
        name: $("#tcName").value,
        phone: $("#tcPhone").value,
        email: $("#tcEmail").value
      });
      toast("Trusted contact saved to your vault.", "success");
      await refreshData();
    } catch (e) { toast(e.message, "error"); }
    finally { setBusy(btn, false); }
  };
}
if ($("#btnSendTcAlert")) {
  $("#btnSendTcAlert").onclick = function () {
    triggerTrustedAlert(state.latestHash || "", "high", this);
  };
}
if ($("#btnSendRegisteredAlert")) {
  $("#btnSendRegisteredAlert").onclick = function () {
    triggerTrustedAlert(state.latestHash || "", "high", this);
  };
}

/* ======================= IMPACT METRICS FOR JUDGES ======================= */
async function loadImpact() {
  var body = $("#impactBody");
  if (!body) return;
  body.innerHTML = '<div class="panel panel-pad"><div class="skel skel-line"></div><div class="skel skel-line" style="width:65%"></div></div>';
  try {
    var m = await api("/impact");
    state.impact = m;
    renderImpact(m);
  } catch (e) {
    body.innerHTML = '<div class="note err">' + ic("alert", "ic-sm") + "<span>" + esc(e.message) + "</span></div>";
  }
}

function renderImpact(m) {
  var body = $("#impactBody");
  if (!body || !m) return;

  function barsHTML(obj, labels) {
    var entries = Object.entries(obj || {});
    var maxVal = Math.max(1, entries.reduce(function (acc, kv) { return Math.max(acc, kv[1]); }, 0));
    return '<div class="bar-list">' + entries.map(function (kv) {
      var lbl = (labels && labels[kv[0]]) || kv[0];
      var pct = Math.round((kv[1] / maxVal) * 100);
      return '<div class="bar-row"><div class="bar-head"><span>' + esc(lbl) + "</span><b>" + kv[1] + '</b></div>' +
        '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div></div>';
    }).join("") + "</div>";
  }

  var integ = m.integrity || { verified_items: 0, intact_items: 0, tampered_items: 0, intact_percentage: 100 };
  body.innerHTML =
    '<div class="impact-kpis">' +
      '<div class="panel kpi-card"><div class="lbl">Messages analyzed</div><div class="val">' + m.total_analyzed + '</div><div class="sub">' + m.total_images_ocr + " OCR · " + m.total_audio_transcribed + " voice notes</div></div>" +
      '<div class="panel kpi-card"><div class="lbl">Evidence verified intact</div><div class="val" style="color:var(--none)">' + integ.intact_percentage + '%</div><div class="sub">' + integ.intact_items + " of " + integ.verified_items + " records untampered</div></div>" +
      '<div class="panel kpi-card"><div class="lbl">Harasser links flagged</div><div class="val">' + m.harasser_rings_detected + '</div><div class="sub">Repeat IDs across entries/reports</div></div>' +
      '<div class="panel kpi-card"><div class="lbl">Safety &amp; NCII protections</div><div class="val">' + (m.stopncii_protected_hashes + m.trusted_alerts_sent) + '</div><div class="sub">' + m.stopncii_protected_hashes + " StopNCII hashes · " + m.trusted_alerts_sent + " alerts</div></div>" +
    "</div>" +
    '<div class="grid-2" style="margin-top:22px">' +
      '<div class="panel panel-pad"><h2>Detections by threat type</h2><p class="small muted">Anonymized category counts across analyzed messages</p>' + barsHTML(m.by_threat_type, CATEGORY) + "</div>" +
      '<div class="panel panel-pad"><h2>Detections by language</h2><p class="small muted">English, Hinglish / Hindi, Kanglish / Kannada, and mixed</p>' + barsHTML(m.by_language) +
        '<hr class="rule"><dl class="kv"><div><dt>Encrypted PIN vaults</dt><dd>' + m.active_pin_vaults + "</dd></div>" +
        '<div><dt>Sepolia blockchain anchors</dt><dd>' + m.blockchain_anchors + "</dd></div></dl></div>" +
    "</div>";
}

if ($("#btnRefreshImpact")) $("#btnRefreshImpact").onclick = loadImpact;

/* ======================= BLOCKCHAIN ======================= */
function wordHex(n) { return n.toString(16).padStart(64, "0"); }
function encodeAnchor(str) {
  var bytes = new TextEncoder().encode(str), hex = "";
  for (var i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  var padded = hex;
  while (padded.length % 64 !== 0) padded += "0";
  return ANCHOR_SELECTOR + wordHex(32) + wordHex(bytes.length) + padded;
}
function contractOK() { return /^0x[0-9a-fA-F]{40}$/.test(ANCHOR_CONTRACT); }
function etherscanTx(h) { return "https://sepolia.etherscan.io/tx/" + h; }
function shortAddr(a) { return a ? a.slice(0, 6) + "…" + a.slice(-4) : ""; }

function renderProof() {
  var st = $("#proofStatus"), steps = $("#proofSteps"), box = $("#proofAnchor");
  if (!st) return;
  if (!state.loaded) { st.innerHTML = '<div class="panel-pad"><div class="skel skel-line"></div><div class="skel skel-line" style="width:60%"></div></div>'; return; }
  var a = state.anchor, c = state.chain, ai = anchorIndex(), n = state.items.length;
  var s = { cls: "", icon: "chain", title: "", text: "" };
  if (!a) {
    s = { cls: "", icon: "chain", title: "Not anchored yet", text: n ? "Your vault has not been published to a blockchain. Anchoring is optional but adds an independent, public timestamp." : "Save some evidence first. Then you can anchor its fingerprint." };
  } else if (c.status === "confirmed") {
    s = { cls: "s-ok", icon: "check", title: "Verified on Sepolia", text: "Your wallet read this transaction from the blockchain. It succeeded, went to the SheShield contract, and contains exactly the vault hash recorded below." };
  } else if (c.status === "pending") {
    s = { cls: "s-info", icon: "clock", title: "Waiting for confirmation", text: "The network has seen this transaction but it is not in a block yet. Check again in a minute." };
  } else if (c.status === "mismatch") {
    s = { cls: "s-bad", icon: "alert", title: "Transaction does not match", text: "The transaction exists, but its contract or data differs from what SheShield recorded." };
  } else if (c.status === "failed") {
    s = { cls: "s-bad", icon: "x", title: "Transaction failed", text: "The transaction reverted. Anchor again." };
  } else if (c.status === "notfound") {
    s = { cls: "s-warn", icon: "alert", title: "Transaction not found", text: "Your wallet's network has no record of this transaction." };
  } else if (c.status === "wrongnet") {
    s = { cls: "s-warn", icon: "alert", title: "Wallet is on another network", text: "Switch your wallet to Sepolia test network, then check again." };
  } else if (c.status === "nowallet") {
    s = { cls: "s-warn", icon: "wallet", title: "Wallet needed to check", text: "A browser wallet such as MetaMask is needed to read the blockchain from here." };
  } else if (c.status === "checking") {
    s = { cls: "s-info", icon: "clock", title: "Checking the blockchain…", text: "Reading the transaction through your wallet." };
  } else {
    s = { cls: "s-info", icon: "info", title: "Submitted, not yet verified", text: "SheShield saved the transaction reference. Choose Check on blockchain to verify it." };
  }
  var coverage = "";
  if (a) {
    if (ai < 0) coverage = '<div class="note warn" style="margin-top:12px">' + ic("alert", "ic-sm") + "<span>The anchored hash does not match any record in this vault.</span></div>";
    else if (ai === n - 1) coverage = '<div class="note ok" style="margin-top:12px">' + ic("check", "ic-sm") + "<span>The anchored hash matches your latest vault record. All " + n + " record" + (n === 1 ? "" : "s") + " are covered.</span></div>";
    else coverage = '<div class="note warn" style="margin-top:12px">' + ic("alert", "ic-sm") + "<span>" + (n - 1 - ai) + " record(s) were added after the last anchor. Anchor again to cover them.</span></div>";
  }
  st.innerHTML = '<div class="status-hero ' + s.cls + '"><div class="mark">' + ic(s.icon, "ic-lg") + "</div><div><h2>" + s.title + "</h2><p>" + s.text + "</p>" +
    (a ? "<div class='btn-row' style='margin-top:14px'><button class='btn btn-primary btn-sm' id='btnCheckChain' type='button'" + (c.status === "checking" ? " disabled" : "") + ">Check on blockchain</button>" +
      "<a class='btn btn-secondary btn-sm' target='_blank' rel='noopener' href='" + esc(etherscanTx(a.tx_hash)) + "'>View on Etherscan" + ic("external", "ic-sm") + "</a></div>" : "") +
    coverage + "</div></div>";
  if ($("#btnCheckChain")) $("#btnCheckChain").onclick = verifyOnChain;

  var connected = !!state.wallet.account;
  steps.innerHTML =
    '<div class="' + (n ? "done" : "") + '"><span class="n">1</span><h3>Evidence saved</h3><p>' + (n ? n + " record" + (n === 1 ? "" : "s") + " ready." : "Save at least one item to the vault.") + "</p></div>" +
    '<div class="' + (connected ? "done" : "") + '"><span class="n">2</span><h3>Connect a wallet</h3><p>' + (connected ? "Connected as " + esc(shortAddr(state.wallet.account)) + "." : "A wallet such as MetaMask signs the transaction.") + "</p></div>" +
    '<div class="' + (a ? "done" : "") + '"><span class="n">3</span><h3>Publish the fingerprint</h3><p>' + (a ? "Transaction reference saved." : "Confirm once in your wallet. Test coins only.") + "</p></div>";

  var h = "<h2 style='margin-bottom:6px'>Anchor your vault</h2>";
  h += "<p class='muted' style='margin-bottom:14px'>Fingerprint of your latest evidence record:</p>";
  if (state.latestHash) h += "<div class='hash-line' style='margin-bottom:16px'><span class='mono'>" + esc(state.latestHash) + "</span><button class='copy' data-copy='" + esc(state.latestHash) + "' aria-label='Copy hash'>" + ic("copy", "ic-sm") + "</button></div>";
  else h += "<div class='note' style='margin-bottom:16px'>" + ic("info", "ic-sm") + "<span>No evidence saved yet. <a href='#/scan'>Check a message</a> and save it first.</span></div>";
  if (!window.ethereum) h += "<div class='note warn' style='margin-bottom:14px'>" + ic("wallet", "ic-sm") + "<span>No wallet found in this browser. Install MetaMask to anchor on Sepolia.</span></div>";
  h += "<div class='btn-row'>";
  if (window.ethereum && !connected) h += "<button class='btn btn-secondary' id='btnConnect' type='button'>" + ic("wallet", "ic-sm") + "Connect wallet</button>";
  h += "<button class='btn btn-primary' id='btnAnchor' type='button'" + (state.latestHash && contractOK() && window.ethereum ? "" : " disabled") + ">" + ic("chain", "ic-sm") + (a ? "Anchor latest hash again" : "Anchor latest hash") + "</button></div>";
  if (connected) h += "<p class='small muted' style='margin-top:12px'>Wallet " + esc(shortAddr(state.wallet.account)) + " · " + (state.wallet.chainId === SEPOLIA_CHAIN ? "Sepolia test network" : "Not on Sepolia") + "</p>";
  if (a) {
    h += "<hr class='rule'><dl class='facts' style='margin-top:0'>" +
      "<div><dt>Anchored hash</dt><dd class='hash-line'><span class='mono'>" + esc(a.vault_hash) + "</span></dd></div>" +
      "<div><dt>Transaction</dt><dd class='hash-line'><a class='mono' target='_blank' rel='noopener' href='" + esc(etherscanTx(a.tx_hash)) + "'>" + esc(a.tx_hash) + "</a></dd></div>" +
      "<div><dt>Submitted</dt><dd>" + esc(fmtDate(a.created_at)) + "</dd></div>" +
      (c.status === "confirmed" && c.block ? "<div><dt>Block</dt><dd>" + esc(c.block) + "</dd></div>" : "") + "</dl>";
  }
  box.innerHTML = h;
  if ($("#btnConnect")) $("#btnConnect").onclick = connectWallet;
  if ($("#btnAnchor")) $("#btnAnchor").onclick = doAnchor;
}

async function connectWallet() {
  try {
    var accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    state.wallet.account = accounts[0];
    state.wallet.chainId = await window.ethereum.request({ method: "eth_chainId" });
    toast("Wallet connected.", "success");
  } catch (e) { toast(walletError(e, "Wallet connection was cancelled."), "warn"); }
  renderProof();
}
function walletError(e, fallback) {
  if (e && e.code === 4001) return "You declined the request in your wallet. Nothing was sent.";
  return (e && e.message) || fallback;
}
if (window.ethereum && window.ethereum.on) {
  window.ethereum.on("accountsChanged", function (a) { state.wallet.account = a[0] || null; renderProof(); });
  window.ethereum.on("chainChanged", function (c) { state.wallet.chainId = c; state.chain = { status: "unchecked" }; renderProof(); });
}

async function doAnchor() {
  if (!contractOK()) { toast("Contract address is not set in static/app.js.", "error"); return; }
  if (!window.ethereum) { toast("No wallet found.", "error"); return; }
  var btn = $("#btnAnchor");
  try {
    var latest = await api("/vault/latest-hash");
    if (!latest.hash) { toast("Save some evidence to the vault first.", "warn"); return; }
    var ok = await confirmDialog({
      title: "Publish this fingerprint?",
      html: "<p>Your wallet will ask you to confirm one transaction on the <b>Sepolia test network</b>.</p>" +
        "<ul><li>Published: only the 64-character hash <span class='mono'>" + esc(shortHash(latest.hash)) + "</span></li>" +
        "<li>Not published: message text, names, images or phone numbers</li></ul>",
      confirm: "Open wallet"
    });
    if (!ok) return;
    setBusy(btn, true, "Waiting for wallet…");
    var accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    state.wallet.account = accounts[0];
    try {
      await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId: SEPOLIA_CHAIN }] });
    } catch (e) { throw new Error("Please switch your wallet to Sepolia test network."); }
    state.wallet.chainId = SEPOLIA_CHAIN;
    var tx = await window.ethereum.request({
      method: "eth_sendTransaction",
      params: [{ from: accounts[0], to: ANCHOR_CONTRACT, data: encodeAnchor(latest.hash) }]
    });
    await api("/anchor", "POST", { tx_hash: tx, vault_hash: latest.hash });
    state.chain = { status: "unchecked" };
    toast("Transaction submitted.", "success");
    await refreshData();
  } catch (e) {
    toast(walletError(e, "Anchoring was cancelled."), e && e.code === 4001 ? "warn" : "error");
    setBusy(btn, false);
  }
}

async function verifyOnChain() {
  var a = state.anchor;
  if (!a) return;
  if (!window.ethereum) { state.chain = { status: "nowallet" }; renderProof(); return; }
  state.chain = { status: "checking" }; renderProof();
  try {
    var chainId = await window.ethereum.request({ method: "eth_chainId" });
    state.wallet.chainId = chainId;
    if (chainId !== SEPOLIA_CHAIN) { state.chain = { status: "wrongnet" }; renderAll(); return; }
    var tx = await window.ethereum.request({ method: "eth_getTransactionByHash", params: [a.tx_hash] });
    if (!tx) { state.chain = { status: "notfound" }; renderAll(); return; }
    if (!tx.blockNumber) { state.chain = { status: "pending" }; renderAll(); return; }
    var rc = await window.ethereum.request({ method: "eth_getTransactionReceipt", params: [a.tx_hash] });
    if (!rc) { state.chain = { status: "pending" }; renderAll(); return; }
    if (rc.status !== "0x1") { state.chain = { status: "failed" }; renderAll(); return; }
    var sameTo = contractOK() && tx.to && tx.to.toLowerCase() === ANCHOR_CONTRACT.toLowerCase();
    var sameData = (tx.input || tx.data || "").toLowerCase() === encodeAnchor(a.vault_hash).toLowerCase();
    state.chain = (sameTo && sameData) ? { status: "confirmed", block: parseInt(rc.blockNumber, 16) } : { status: "mismatch" };
    renderAll();
    if (state.chain.status === "confirmed") toast("Verified on Sepolia.", "success");
  } catch (e) {
    state.chain = { status: "unchecked" }; renderAll();
    toast("Could not read the blockchain: " + walletError(e, "unknown error"), "error");
  }
}

/* ======================= REPORTS ======================= */
function renderReportState() {
  var el = $("#reportState");
  if (!el) return;
  if (!state.loaded) { el.innerHTML = '<div class="skel skel-line"></div>'; return; }
  var n = state.items.length, iv = integrityView(), h = "";
  h += '<dl class="kv" style="margin:0"><div><dt>Evidence items</dt><dd>' + n + "</dd></div>" +
    '<div><dt>Vault integrity</dt><dd><span class="pill p-' + (iv.tone === "neutral" ? "neutral" : iv.tone) + '">' + iv.label + "</span></dd></div>" +
    "<div><dt>Blockchain reference</dt><dd>" + (state.anchor ? "Included" : "None") + "</dd></div></dl>";
  if (!n) h += '<div class="note warn" style="margin-top:14px">' + ic("alert", "ic-sm") + "<span>Your vault is empty, so the report will say that no evidence has been saved. <a href='#/scan'>Check a message</a> first.</span></div>";
  if (state.verify && !state.verify.ok) h += '<div class="note err" style="margin-top:14px">' + ic("alert", "ic-sm") + "<span>The report will state that record #" + esc(state.verify.tampered_at_id) + " failed the integrity check.</span></div>";
  el.innerHTML = h;
}
$("#btnPreview").onclick = async function () {
  var btn = this, frame = $("#pdfFrame");
  setBusy(btn, true, "Building report…");
  frame.innerHTML = '<div class="pdf-placeholder"><div><span class="spinner" style="margin-bottom:12px"></span><p class="small">Building your report…</p></div></div>';
  try {
    var res = await fetch("/report", { headers: authHeaders() });
    if (!res.ok) throw new Error("The server could not build the report (" + res.status + ").");
    var blob = await res.blob();
    if (state.reportUrl) URL.revokeObjectURL(state.reportUrl);
    state.reportUrl = URL.createObjectURL(blob);
    frame.innerHTML = '<iframe title="Report preview" src="' + state.reportUrl + '"></iframe>';
  } catch (e) {
    var msg = e instanceof TypeError ? "Can't reach the SheShield server." : e.message;
    frame.innerHTML = '<div class="pdf-placeholder"><div class="note err" style="text-align:left">' + ic("alert", "ic-sm") + "<span>" + esc(msg) + "</span></div></div>";
    toast("Could not build the report. " + msg, "error");
  } finally { setBusy(btn, false); }
};
$("#btnDownload").onclick = async function () {
  var btn = this;
  setBusy(btn, true, "Preparing…");
  try {
    var res = await fetch("/report", { headers: authHeaders() });
    if (!res.ok) throw new Error("The server could not build the report (" + res.status + ").");
    var blob = await res.blob();
    var url = URL.createObjectURL(blob), a = document.createElement("a");
    a.href = url; a.download = "SheShield_Complaint_Report.pdf";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
    toast("Report downloaded.", "success");
  } catch (e) {
    toast("Could not download the report.", "error");
  } finally { setBusy(btn, false); }
};

/* ======================= SIGN UP, PASSWORD LOGIN & FORGOT PASSWORD ======================= */
var AUTH_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function normalizeMobileClient(raw) {
  var cleaned = String(raw || "").trim().replace(/[\s\-().]/g, "");
  if (!cleaned) return null;
  if (/^[6-9]\d{9}$/.test(cleaned)) return "+91" + cleaned;
  if (/^91[6-9]\d{9}$/.test(cleaned)) return "+" + cleaned;
  if (/^\+[1-9]\d{7,14}$/.test(cleaned)) return cleaned;
  if (/^[0-9]{10,15}$/.test(cleaned)) return "+" + cleaned;
  return null;
}

function setFieldErr(fieldId, msg) {
  var el = $("#" + fieldId);
  var errEl = $("#err-" + fieldId);
  if (errEl) errEl.textContent = msg || "";
  if (el) {
    var wrap = el.closest(".auth-input-wrap");
    if (wrap) {
      if (msg) wrap.classList.add("is-invalid");
      else wrap.classList.remove("is-invalid");
    }
  }
}

function clearFormErrors(fieldIds, bannerEl) {
  fieldIds.forEach(function (id) { setFieldErr(id, ""); });
  if (bannerEl) { bannerEl.hidden = true; bannerEl.textContent = ""; }
}

function resetPasswordVisibility(root) {
  $$(".auth-pw-toggle", root || document).forEach(function (btn) {
    var input = $("#" + btn.getAttribute("data-pw-toggle"));
    if (input) input.type = "password";
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute("aria-label", "Show password");
    var useEl = btn.querySelector("use");
    if (useEl) useEl.setAttribute("href", "#i-eye");
  });
}

document.addEventListener("click", function (e) {
  var btn = e.target.closest("[data-pw-toggle]");
  if (!btn) return;
  var input = $("#" + btn.getAttribute("data-pw-toggle"));
  if (!input) return;
  var show = input.type === "password";
  input.type = show ? "text" : "password";
  btn.setAttribute("aria-pressed", show ? "true" : "false");
  btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
  var useEl = btn.querySelector("use");
  if (useEl) useEl.setAttribute("href", show ? "#i-eye-off" : "#i-eye");
});

function showLoginView(keepNotice) {
  state.resetChallenge = null;
  if ($("#loginHeading")) $("#loginHeading").textContent = "Sign in to SheShield";
  if ($("#loginSubheading")) $("#loginSubheading").textContent = "Enter your registered email address or mobile number and password.";
  if ($("#loginForm")) $("#loginForm").hidden = false;
  if ($("#forgotPasswordPane")) $("#forgotPasswordPane").hidden = true;
  if ($("#forgotRequestForm")) $("#forgotRequestForm").hidden = false;
  if ($("#forgotResetForm")) $("#forgotResetForm").hidden = true;
  if ($("#fpCode")) $("#fpCode").value = "";
  if ($("#fpNewPassword")) $("#fpNewPassword").value = "";
  if ($("#fpConfirmPassword")) $("#fpConfirmPassword").value = "";
  if ($("#fpPreviewBox")) { $("#fpPreviewBox").hidden = true; $("#fpPreviewBox").textContent = ""; }
  if ($("#fpInfo")) $("#fpInfo").textContent = "";
  if ($("#liError")) { $("#liError").hidden = true; $("#liError").textContent = ""; }
  if (!keepNotice && $("#liNotice")) { $("#liNotice").hidden = true; $("#liNotice").textContent = ""; }
  clearFormErrors(["liIdentifier", "liPassword", "fpIdentifier", "fpCode", "fpNewPassword", "fpConfirmPassword"]);
  resetPasswordVisibility($("#view-login"));
}

function showForgotPasswordStep1() {
  state.resetChallenge = null;
  if ($("#loginHeading")) $("#loginHeading").textContent = "Reset your password";
  if ($("#loginSubheading")) $("#loginSubheading").textContent = "Verify your registered email address or mobile number to set a new password.";
  if ($("#loginForm")) $("#loginForm").hidden = true;
  if ($("#forgotPasswordPane")) $("#forgotPasswordPane").hidden = false;
  if ($("#forgotRequestForm")) $("#forgotRequestForm").hidden = false;
  if ($("#forgotResetForm")) $("#forgotResetForm").hidden = true;
  if ($("#liError")) { $("#liError").hidden = true; $("#liError").textContent = ""; }
  if ($("#liNotice")) { $("#liNotice").hidden = true; $("#liNotice").textContent = ""; }
  clearFormErrors(["fpIdentifier", "fpCode", "fpNewPassword", "fpConfirmPassword"]);
  if ($("#fpIdentifier")) {
    $("#fpIdentifier").value = $("#liIdentifier") ? $("#liIdentifier").value.trim() : "";
    $("#fpIdentifier").focus();
  }
}

function showForgotPasswordStep2(res, identifier) {
  state.resetChallenge = {
    challengeId: res.challengeId,
    identifier: identifier,
    channel: res.channel,
    maskedDestination: res.maskedDestination
  };
  if ($("#forgotRequestForm")) $("#forgotRequestForm").hidden = true;
  if ($("#forgotResetForm")) $("#forgotResetForm").hidden = false;
  if ($("#liError")) { $("#liError").hidden = true; $("#liError").textContent = ""; }
  if ($("#fpInfo")) {
    $("#fpInfo").textContent = "A 6-digit verification code was sent to your registered " +
      (res.channel === "email" ? "email" : "mobile") + " (" + res.maskedDestination + ").";
  }
  if ($("#fpPreviewBox")) {
    if (res.previewCode) {
      $("#fpPreviewBox").hidden = false;
      $("#fpPreviewBox").innerHTML = "Demo verification code for " + esc(res.maskedDestination) + ": <strong class='mono'>" + esc(res.previewCode) + "</strong> (expires in 10 min)";
    } else {
      $("#fpPreviewBox").hidden = true;
    }
  }
  if ($("#fpCode")) {
    $("#fpCode").value = "";
    $("#fpCode").focus();
  }
}

var SIGNUP_FIELD_IDS = [
  "suFullName", "suMobile", "suEmail", "suProfession",
  "suPassword", "suConfirmPassword",
  "suTc1Name", "suTc1Rel", "suTc1Mobile",
  "suTc2Name", "suTc2Rel", "suTc2Mobile",
  "suConsent"
];

SIGNUP_FIELD_IDS.forEach(function (id) {
  var el = $("#" + id);
  if (!el) return;
  el.addEventListener(el.tagName === "SELECT" || el.type === "checkbox" ? "change" : "input", function () {
    setFieldErr(id, "");
    if ($("#suFormError")) $("#suFormError").hidden = true;
  });
});

["liIdentifier", "liPassword", "fpIdentifier", "fpCode", "fpNewPassword", "fpConfirmPassword"].forEach(function (id) {
  var el = $("#" + id);
  if (!el) return;
  el.addEventListener("input", function () {
    setFieldErr(id, "");
    if ($("#liError")) $("#liError").hidden = true;
  });
});

if ($("#signupForm")) {
  $("#signupForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    var errBox = $("#suFormError");
    clearFormErrors(SIGNUP_FIELD_IDS, errBox);

    var fullName = $("#suFullName").value.trim();
    var mobileRaw = $("#suMobile").value.trim();
    var email = $("#suEmail").value.trim().toLowerCase();
    var profession = $("#suProfession").value;
    var password = $("#suPassword").value;
    var confirmPassword = $("#suConfirmPassword").value;

    var tc1Name = $("#suTc1Name").value.trim();
    var tc1Rel = $("#suTc1Rel").value;
    var tc1MobRaw = $("#suTc1Mobile").value.trim();

    var tc2Name = $("#suTc2Name").value.trim();
    var tc2Rel = $("#suTc2Rel").value;
    var tc2MobRaw = $("#suTc2Mobile").value.trim();

    var consent = $("#suConsent").checked;

    var normMobile = normalizeMobileClient(mobileRaw);
    var normTc1 = normalizeMobileClient(tc1MobRaw);
    var normTc2 = normalizeMobileClient(tc2MobRaw);

    var firstInvalid = null;
    function fail(id, msg) {
      setFieldErr(id, msg);
      if (!firstInvalid) firstInvalid = $("#" + id);
    }

    if (fullName.length < 2 || fullName.length > 80) fail("suFullName", "Enter your full name (2 to 80 characters).");
    if (!normMobile) fail("suMobile", "Enter a valid 10-digit mobile number or international format.");
    if (!AUTH_EMAIL_RE.test(email)) fail("suEmail", "Enter a valid email address.");
    if (!profession) fail("suProfession", "Select your profession.");

    if (!password || password.length < 8) fail("suPassword", "Password must be at least 8 characters long.");
    if (!confirmPassword) fail("suConfirmPassword", "Please confirm your password.");
    else if (password !== confirmPassword) fail("suConfirmPassword", "Passwords do not match.");

    if (tc1Name.length < 2 || tc1Name.length > 80) fail("suTc1Name", "Enter Trusted Contact 1's full name.");
    if (!tc1Rel) fail("suTc1Rel", "Select relationship.");
    if (!normTc1) fail("suTc1Mobile", "Enter a valid mobile number.");
    else if (normMobile && normTc1 === normMobile) fail("suTc1Mobile", "Must differ from your own mobile number.");

    if (tc2Name.length < 2 || tc2Name.length > 80) fail("suTc2Name", "Enter Trusted Contact 2's full name.");
    if (!tc2Rel) fail("suTc2Rel", "Select relationship.");
    if (!normTc2) fail("suTc2Mobile", "Enter a valid mobile number.");
    else if (normMobile && normTc2 === normMobile) fail("suTc2Mobile", "Must differ from your own mobile number.");
    else if (normTc1 && normTc2 === normTc1) fail("suTc2Mobile", "Must differ from Trusted Contact 1's mobile number.");

    if (!consent) fail("suConsent", "Please give consent to store your details securely before creating your account.");

    if (firstInvalid) {
      firstInvalid.focus();
      return;
    }

    var btn = $("#btnCreateAccount");
    setBusy(btn, true, "Creating account…");
    try {
      await api("/auth/signup", "POST", {
        fullName: fullName,
        mobile: mobileRaw,
        email: email,
        profession: profession,
        password: password,
        confirmPassword: confirmPassword,
        trustedContacts: [
          { fullName: tc1Name, relationship: tc1Rel, mobile: tc1MobRaw },
          { fullName: tc2Name, relationship: tc2Rel, mobile: tc2MobRaw }
        ],
        consent: true
      });
      $("#signupForm").reset();
      resetPasswordVisibility($("#view-signup"));
      clearFormErrors(SIGNUP_FIELD_IDS, errBox);
      showLoginView(false);
      if ($("#liIdentifier")) $("#liIdentifier").value = "";
      if ($("#liPassword")) $("#liPassword").value = "";
      if ($("#liNotice")) {
        $("#liNotice").hidden = false;
        $("#liNotice").textContent = "Account created successfully! Enter your registered email address or mobile number and password to log in.";
      }
      toast("Account created. Please log in.", "success");
      location.hash = "#/login";
    } catch (err) {
      if (errBox) {
        errBox.hidden = false;
        errBox.textContent = err.message || "Could not create account.";
      }
      toast(err.message || "Could not create account.", "error");
    } finally {
      setBusy(btn, false);
    }
  });
}

if ($("#loginForm")) {
  $("#loginForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    var identifier = $("#liIdentifier").value.trim();
    var password = $("#liPassword").value;
    clearFormErrors(["liIdentifier", "liPassword"], $("#liError"));
    if ($("#liNotice")) $("#liNotice").hidden = true;

    var firstInvalid = null;
    if (!identifier) {
      setFieldErr("liIdentifier", "Enter your registered email address or mobile number.");
      firstInvalid = $("#liIdentifier");
    } else {
      var isEmail = identifier.indexOf("@") >= 0;
      if (isEmail ? !AUTH_EMAIL_RE.test(identifier.toLowerCase()) : !normalizeMobileClient(identifier)) {
        setFieldErr("liIdentifier", "Enter a valid email address or mobile number.");
        firstInvalid = $("#liIdentifier");
      }
    }
    if (!password) {
      setFieldErr("liPassword", "Enter your password.");
      if (!firstInvalid) firstInvalid = $("#liPassword");
    }
    if (firstInvalid) {
      firstInvalid.focus();
      return;
    }

    var btn = $("#btnLoginSubmit");
    setBusy(btn, true, "Signing in…");
    try {
      var res = await api("/auth/login", "POST", {
        identifier: identifier,
        password: password
      });
      state.authToken = res.token;
      state.authUser = res.user;
      $("#loginForm").reset();
      showLoginView(false);
      toast("Welcome back, " + (res.user && res.user.fullName ? res.user.fullName : "User") + ".", "success");
      location.hash = "#/overview";
      route();
    } catch (err) {
      if ($("#liError")) {
        $("#liError").hidden = false;
        $("#liError").textContent = err.message || "Invalid email/mobile number or password.";
      }
    } finally {
      setBusy(btn, false);
    }
  });
}

if ($("#linkForgotPassword")) {
  $("#linkForgotPassword").addEventListener("click", function (e) {
    e.preventDefault();
    showForgotPasswordStep1();
  });
}
if ($("#btnBackToLogin1")) {
  $("#btnBackToLogin1").addEventListener("click", function () { showLoginView(false); });
}
if ($("#btnBackToLogin2")) {
  $("#btnBackToLogin2").addEventListener("click", function () { showLoginView(false); });
}

if ($("#forgotRequestForm")) {
  $("#forgotRequestForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    var identifier = $("#fpIdentifier").value.trim();
    clearFormErrors(["fpIdentifier"], $("#liError"));

    if (!identifier) {
      setFieldErr("fpIdentifier", "Enter your registered email address or mobile number.");
      $("#fpIdentifier").focus();
      return;
    }
    var isEmail = identifier.indexOf("@") >= 0;
    if (isEmail ? !AUTH_EMAIL_RE.test(identifier.toLowerCase()) : !normalizeMobileClient(identifier)) {
      setFieldErr("fpIdentifier", "Enter a valid email address or mobile number.");
      $("#fpIdentifier").focus();
      return;
    }

    var btn = $("#btnFpSendCode");
    setBusy(btn, true, "Sending code…");
    try {
      var res = await api("/auth/forgot-password/request", "POST", { identifier: identifier });
      showForgotPasswordStep2(res, identifier);
      toast("Verification code sent to " + res.maskedDestination + ".", "success");
    } catch (err) {
      if ($("#liError")) {
        $("#liError").hidden = false;
        $("#liError").textContent = err.message || "Could not start password reset.";
      }
    } finally {
      setBusy(btn, false);
    }
  });
}

if ($("#btnFpResend")) {
  $("#btnFpResend").addEventListener("click", async function () {
    if (!state.resetChallenge || !state.resetChallenge.identifier) return;
    var btn = this;
    btn.disabled = true;
    try {
      var res = await api("/auth/forgot-password/request", "POST", {
        identifier: state.resetChallenge.identifier
      });
      showForgotPasswordStep2(res, state.resetChallenge.identifier);
      toast("A new verification code has been sent.", "info");
    } catch (err) {
      if ($("#liError")) {
        $("#liError").hidden = false;
        $("#liError").textContent = err.message || "Could not resend code.";
      }
    } finally {
      btn.disabled = false;
    }
  });
}

if ($("#forgotResetForm")) {
  $("#forgotResetForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    if (!state.resetChallenge) {
      showForgotPasswordStep1();
      return;
    }
    var code = $("#fpCode").value.trim();
    var newPassword = $("#fpNewPassword").value;
    var confirmPassword = $("#fpConfirmPassword").value;
    clearFormErrors(["fpCode", "fpNewPassword", "fpConfirmPassword"], $("#liError"));

    var firstInvalid = null;
    if (!/^\d{6}$/.test(code)) {
      setFieldErr("fpCode", "Enter the 6-digit verification code.");
      firstInvalid = $("#fpCode");
    }
    if (!newPassword || newPassword.length < 8) {
      setFieldErr("fpNewPassword", "New password must be at least 8 characters long.");
      if (!firstInvalid) firstInvalid = $("#fpNewPassword");
    }
    if (!confirmPassword) {
      setFieldErr("fpConfirmPassword", "Please confirm your new password.");
      if (!firstInvalid) firstInvalid = $("#fpConfirmPassword");
    } else if (newPassword !== confirmPassword) {
      setFieldErr("fpConfirmPassword", "Passwords do not match.");
      if (!firstInvalid) firstInvalid = $("#fpConfirmPassword");
    }
    if (firstInvalid) {
      firstInvalid.focus();
      return;
    }

    var btn = $("#btnFpReset");
    setBusy(btn, true, "Updating password…");
    try {
      await api("/auth/forgot-password/reset", "POST", {
        challengeId: state.resetChallenge.challengeId,
        code: code,
        newPassword: newPassword,
        confirmPassword: confirmPassword
      });
      showLoginView(false);
      if ($("#liPassword")) $("#liPassword").value = "";
      if ($("#liNotice")) {
        $("#liNotice").hidden = false;
        $("#liNotice").textContent = "Password updated successfully! You can now log in with your new password.";
      }
      toast("Password reset successful.", "success");
    } catch (err) {
      if ($("#liError")) {
        $("#liError").hidden = false;
        $("#liError").textContent = err.message || "Could not reset password.";
      }
    } finally {
      setBusy(btn, false);
    }
  });
}

if ($("#btnSideLogout")) {
  $("#btnSideLogout").addEventListener("click", async function () {
    try { await api("/auth/logout", "POST", {}); } catch (e) {}
    state.authToken = null;
    state.authUser = null;
    state.items = [];
    state.verify = null;
    state.anchor = null;
    state.latestHash = null;
    state.harasserIntel = null;
    state.loaded = false;
    showLoginView(false);
    if ($("#liIdentifier")) $("#liIdentifier").value = "";
    if ($("#liPassword")) $("#liPassword").value = "";
    toast("Signed out securely.", "info");
    location.hash = "#/login";
    route();
  });
}

/* ---------- Boot ---------- */
setMode("img");
renderResult();
renderAll();
route();


