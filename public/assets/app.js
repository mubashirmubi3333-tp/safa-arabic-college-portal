/* ==========================================================================
   Safa Arabic College Portal — Application Logic (ES Module)
   Fixes:
   - Restored Admin Panel & Admin Attendance access
   - Unicode / Malayalam-safe deterministic keys + optional Admission No
   - Salted SHA-256 PIN hashing (backward-compatible with legacy hashes)
   - Staff Invite Code enforcement + Admin staff approval/revocation
   - Fixed Leave (L) count, confirmation message, and XSS in summary
   - Bulk Daily Roll-Call + Leave Requests + CSV Export
   - Pre-fill guards on Timetable, Syllabus & Fees editors
   - Structured Timetable Grid, Study Materials, Fee Tracker, Internal Marks
   - Live Team Leaderboard, Winners & Program maxParticipants enforcement
   - Role-scoped Firebase listeners (privacy-safe for students)
   - Full English / Malayalam toggle, Toasts, PWA & Foreground Alerts
   ========================================================================== */

import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-app.js";
import {
  getDatabase,
  ref,
  set,
  get,
  push,
  onValue,
  update
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-database.js";
import {
  getAuth,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-auth.js";

/* --------------------------------------------------------------------------
   1. Firebase Configuration (unchanged — connects to existing database)
   -------------------------------------------------------------------------- */
const firebaseConfig = {
  apiKey: "AIzaSyCS5-9imYaMe2j2GNPnT22Up8jlwPH6x7Q",
  authDomain: "safa-arabic-edu-hub.firebaseapp.com",
  databaseURL: "https://safa-arabic-edu-hub-default-rtdb.asia-southeast1.firebasedatabase.app",
  projectId: "safa-arabic-edu-hub",
  storageBucket: "safa-arabic-edu-hub.firebasestorage.app",
  messagingSenderId: "53881480878",
  appId: "1:53881480878:web:936c23fc5ae63200bcef3f",
  measurementId: "G-WVWWFRC3CN"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getDatabase(app);

/* --------------------------------------------------------------------------
   2. Core Helpers
   -------------------------------------------------------------------------- */
const $ = (id) => document.getElementById(id);
const DEFAULT_LOGO_SRC = "./assets/logo.jpg";
const DEFAULT_TEAMS = [
  { id: "ar_raad", name: "Team Ar-Raad", mlName: "ടീം അർറാദ്", cls: "" },
  { id: "al_barq", name: "Team Al-Barq", mlName: "ടീം അൽ ബർഖ്", cls: "barq" }
];
const TT_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const TT_PERIODS = 6;
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const BATCHES = ["F1", "F2", "F3"];

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[ch]));
}

function safeUrl(url) {
  const val = String(url || "").trim();
  if (/^https?:\/\//i.test(val)) return val;
  return "";
}

function pad2(n) {
  return String(n).padStart(2, "0");
}

function dateKey(y, m, d) {
  return `${y}-${pad2(m + 1)}-${pad2(d)}`;
}

function todayDateStr() {
  const n = new Date();
  return dateKey(n.getFullYear(), n.getMonth(), n.getDate());
}

function formatShortTime(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    if (!Number.isNaN(d.getTime())) {
      return d.toLocaleString("en-IN", { dateStyle: "medium", timeStyle: "short" });
    }
  } catch { /* ignore */ }
  return String(iso);
}

function setMsg(id, text, type = "") {
  const el = $(id);
  if (!el) return;
  el.textContent = text;
  el.className = "status-msg" + (type ? " " + type : "");
}

function toast(message, type = "") {
  const host = $("toastHost");
  if (!host) return;
  const el = document.createElement("div");
  el.className = "toast" + (type ? " " + type : "");
  el.textContent = message;
  host.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3400);
}

function legacyKeySafe(str) {
  return String(str || "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "_")
    .replace(/[^a-z0-9_-]/g, "_");
}

function isPureAscii(str) {
  return /^[\x20-\x7E]+$/.test(String(str || ""));
}

/* UTF-8 safe pure-JS SHA-256 fallback (for non-HTTPS local preview) */
function sha256Fallback(str) {
  const utf8 = unescape(encodeURIComponent(String(str)));
  function rightRotate(value, amount) { return (value >>> amount) | (value << (32 - amount)); }
  const maxWord = Math.pow(2, 32);
  const words = [];
  const asciiBitLength = utf8.length * 8;
  const hash = [];
  const k = [];
  let primeCounter = 0;
  const isComposite = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
      hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  let s = utf8 + "\x80";
  while ((s.length % 64) - 56) s += "\x00";
  for (let i = 0; i < s.length; i++) {
    const j = s.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  let h = hash.slice(0);
  for (let j = 0; j < words.length;) {
    const w = words.slice(j, (j += 16));
    const oldHash = h.slice(0);
    for (let i = 0; i < 64; i++) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const a = h[0];
      const e = h[4];
      const temp1 = h[7]
        + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
        + ((e & h[5]) ^ ((~e) & h[6]))
        + k[i]
        + (w[i] = i < 16 ? w[i] : (
          w[i - 16]
          + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
          + w[i - 7]
          + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
        ) | 0);
      const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
        + ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
      h = [(temp1 + temp2) | 0].concat(h);
      h[4] = (h[4] + temp1) | 0;
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] + oldHash[i]) | 0;
  }
  let result = "";
  for (let i = 0; i < 8; i++) {
    for (let j = 3; j + 1; j--) {
      const b = (h[i] >> (j * 8)) & 255;
      result += (b < 16 ? "0" : "") + b.toString(16);
    }
  }
  return result;
}

async function sha256Hex(str) {
  if (window.crypto && window.crypto.subtle) {
    const enc = new TextEncoder().encode(String(str));
    const buf = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256Fallback(str);
}

function randomSaltHex(byteLen = 8) {
  const bytes = new Uint8Array(byteLen);
  if (window.crypto && window.crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < byteLen; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function createSaltedHash(secret) {
  const salt = randomSaltHex(8);
  const digest = await sha256Hex(`${salt}:${secret}`);
  return `s1:${salt}:${digest}`;
}

async function verifySecretHash(secret, stored) {
  if (!stored) return { ok: false, legacy: false };
  const s = String(stored);
  if (s.startsWith("s1:")) {
    const parts = s.split(":");
    if (parts.length !== 3) return { ok: false, legacy: false };
    const digest = await sha256Hex(`${parts[1]}:${secret}`);
    return { ok: digest === parts[2], legacy: false };
  }
  // Legacy unsalted SHA-256 compatibility
  const digest = await sha256Hex(secret);
  return { ok: digest === s, legacy: true };
}

/* Unicode/Malayalam-safe deterministic key generator */
async function makeEntityKey(prefix, rawName, admissionNo = "") {
  const adm = String(admissionNo || "").trim();
  if (adm) {
    const admKey = isPureAscii(adm)
      ? legacyKeySafe(adm)
      : `u_${(await sha256Hex(adm.toLowerCase())).slice(0, 12)}`;
    return `adm_${admKey}`;
  }
  const cleanName = String(rawName || "").trim().toLowerCase().replace(/\s+/g, " ");
  const cleanPrefix = legacyKeySafe(prefix || "u");
  if (isPureAscii(cleanName)) {
    // Matches existing ASCII records seamlessly
    return legacyKeySafe(`${cleanPrefix}_${cleanName}`);
  }
  // Collision-free key for Malayalam / Arabic / Unicode names
  const digest = await sha256Hex(`${cleanPrefix}|${cleanName}`);
  return `${cleanPrefix}_u_${digest.slice(0, 12)}`;
}

/* --------------------------------------------------------------------------
   3. Global State
   -------------------------------------------------------------------------- */
let currentSession = null;
try {
  currentSession = JSON.parse(localStorage.getItem("safa_session") || "null");
} catch {
  currentSession = null;
}

let uiLangML = localStorage.getItem("safa_lang") === "ml";
let listenersBound = false;
let activeTabId = "noticesTab";
let activeAdmId = "adm_notices";
let activeTtBatch = "F1";
let stuCalYear = new Date().getFullYear();
let stuCalMonth = new Date().getMonth();
let admCalYear = new Date().getFullYear();
let admCalMonth = new Date().getMonth();

// Cached Firebase snapshots
let cachedHolidays = {};
let cachedAttCal = {};
let cachedAttendanceAll = {};
let cachedStudentsAll = {};
let cachedNoticesAll = [];
let noticesInitialLoaded = false;
let cachedLeaveRequests = {};
let cachedTimetableGrid = {};
let cachedMaterials = {};
let cachedFeeRecords = {};
let cachedInternalMarks = {};
let cachedPrograms = {};
let cachedTeams = {};
let cachedTeamPoints = {};
let cachedStaffAccounts = {};

// Roll-call draft state for current date & batch
let rcDraft = {};

// Dirty flags for admin textareas so remote snapshots never overwrite typing
const dirtyEditors = new Set();

/* --------------------------------------------------------------------------
   4. Splash Screen (plays once per session + Skip)
   -------------------------------------------------------------------------- */
(function initSplash() {
  const sp = $("welcomeSplash");
  const skipBtn = $("splashSkipBtn");
  if (!sp) return;
  const dismiss = (instant = false) => {
    sp.classList.add("done");
    try { sessionStorage.setItem("safa_splash_seen", "1"); } catch { /* ignore */ }
    if (instant) sp.style.display = "none";
    else setTimeout(() => { sp.style.display = "none"; }, 480);
  };
  if (skipBtn) skipBtn.onclick = (e) => { e.stopPropagation(); dismiss(false); };
  sp.onclick = () => dismiss(false);
  const seen = (() => {
    try { return sessionStorage.getItem("safa_splash_seen") === "1"; } catch { return true; }
  })();
  if (seen) {
    dismiss(true);
  } else {
    sp.style.display = "flex";
    sp.classList.remove("done");
    setTimeout(() => dismiss(false), 3600);
  }
})();

/* --------------------------------------------------------------------------
   5. Language Toggle (English <-> Malayalam across entire UI)
   -------------------------------------------------------------------------- */
function applyLanguage() {
  document.documentElement.lang = uiLangML ? "ml" : "en";
  document.querySelectorAll("[data-en][data-ml]").forEach((el) => {
    el.textContent = uiLangML ? el.dataset.ml : el.dataset.en;
  });
  const navBtn = $("navLangBtn");
  if (navBtn) navBtn.textContent = uiLangML ? "English" : "മലയാളം";
  const hdrBtn = $("headerLangBtn");
  if (hdrBtn) hdrBtn.textContent = uiLangML ? "EN" : "മ";
  try { localStorage.setItem("safa_lang", uiLangML ? "ml" : "en"); } catch { /* ignore */ }
}

function toggleLanguage() {
  uiLangML = !uiLangML;
  applyLanguage();
}

if ($("navLangBtn")) $("navLangBtn").onclick = toggleLanguage;
if ($("headerLangBtn")) $("headerLangBtn").onclick = toggleLanguage;
applyLanguage();

/* --------------------------------------------------------------------------
   6. PWA Service Worker & Install Banner
   -------------------------------------------------------------------------- */
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => { /* ignore */ });
  });
}

let deferredInstallPrompt = null;
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  deferredInstallPrompt = e;
  if (sessionStorage.getItem("safa_install_dismissed") !== "1" && $("installBanner")) {
    $("installBanner").classList.remove("hidden");
  }
});

if ($("installAppBtn")) {
  $("installAppBtn").onclick = async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    const res = await deferredInstallPrompt.userChoice;
    if (res && res.outcome === "accepted") toast("App installed!", "ok");
    deferredInstallPrompt = null;
    if ($("installBanner")) $("installBanner").classList.add("hidden");
  };
}

if ($("installDismissBtn")) {
  $("installDismissBtn").onclick = () => {
    sessionStorage.setItem("safa_install_dismissed", "1");
    if ($("installBanner")) $("installBanner").classList.add("hidden");
  };
}

/* --------------------------------------------------------------------------
   7. Notifications (Foreground Browser Alerts + Permission UI)
   -------------------------------------------------------------------------- */
function syncHeaderNotifIcon() {
  const btn = $("headerNotifBtn");
  const dot = $("headerNotifDot");
  if (!btn || !("Notification" in window)) return;
  if (Notification.permission === "granted") {
    btn.classList.add("active");
    btn.title = "Notifications Enabled";
    if (dot) dot.classList.add("show");
  } else {
    btn.classList.remove("active");
    btn.title = "Enable Notifications";
    if (dot) dot.classList.remove("show");
  }
}

function updateNotifUI() {
  const statusEl = $("notifStatus");
  const btnPortal = $("notifBtnPortal");
  if (!statusEl || !btnPortal) return;
  if (!("Notification" in window)) {
    statusEl.textContent = "Alerts: Not supported";
    btnPortal.classList.add("hidden");
    return;
  }
  const perm = Notification.permission;
  statusEl.textContent = `Alerts: ${perm}`;
  btnPortal.classList.toggle("hidden", perm !== "default");
  syncHeaderNotifIcon();
}

async function requestNotifPermission() {
  if (!("Notification" in window)) {
    toast("ഈ ബ്രൗസറിൽ Notification സപ്പോർട്ട് ഇല്ല.", "err");
    return;
  }
  const perm = await Notification.requestPermission();
  updateNotifUI();
  if (perm === "granted") {
    toast("Notification അനുമതി ലഭിച്ചു! പോർട്ടൽ തുറക്കുമ്പോൾ പുതിയ നോട്ടീസ് അലർട്ട് ലഭിക്കും.", "ok");
  } else if (perm === "denied") {
    toast("Notification blocked — browser settings-ൽ അനുവദിക്കുക.", "err");
  }
}

function fireForegroundNotification(title, body) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  try {
    if (navigator.serviceWorker && navigator.serviceWorker.controller) {
      navigator.serviceWorker.ready.then((reg) => {
        reg.showNotification(title, {
          body: String(body || "").slice(0, 140),
          icon: "./assets/logo.jpg",
          badge: "./assets/logo.jpg"
        });
      });
    } else {
      new Notification(title, { body: String(body || "").slice(0, 140), icon: "./assets/logo.jpg" });
    }
  } catch { /* ignore */ }
}

if ($("headerNotifBtn")) $("headerNotifBtn").onclick = requestNotifPermission;
if ($("notifBtnPortal")) $("notifBtnPortal").onclick = requestNotifPermission;
syncHeaderNotifIcon();

/* --------------------------------------------------------------------------
   8. Role Login View Switcher
   -------------------------------------------------------------------------- */
function showRoleLogin(role) {
  const map = { student: "studentPageView", teacher: "teacherPageView", admin: "adminPageView" };
  Object.entries(map).forEach(([r, id]) => {
    const el = $(id);
    if (el) el.classList.toggle("hidden", r !== role);
  });
  const pillMap = { student: "roleLinkStudent", teacher: "roleLinkTeacher", admin: "roleLinkAdmin" };
  Object.entries(pillMap).forEach(([r, id]) => {
    const el = $(id);
    if (el) el.classList.toggle("active", r === role);
  });
  setMsg("loginMsg", "");
}

function syncTeacherBatchVisibility() {
  const isCT = $("teacherRoleSelect") && $("teacherRoleSelect").value === "Class Teacher";
  if ($("teacherBatchField")) $("teacherBatchField").classList.toggle("hidden", !isCT);
  if (!isCT && $("teacherBatchSelect")) $("teacherBatchSelect").value = "";
}
if ($("teacherRoleSelect")) $("teacherRoleSelect").onchange = syncTeacherBatchVisibility;
syncTeacherBatchVisibility();

showRoleLogin(window.APP_ROLE || "student");

/* --------------------------------------------------------------------------
   9. Navigation & Tabs (Fixed .active class sync + full TAB_ORDER!)
   -------------------------------------------------------------------------- */
const TAB_ORDER = [
  "noticesTab",
  "attendanceTab",
  "timetableTab",
  "resultsTab",
  "syllabusTab",
  "feesTab",
  "arabicDayTab",
  "adminTab"
];
const ADM_ORDER = [
  "adm_notices",
  "adm_programs",
  "adm_results",
  "adm_tabs",
  "adm_settings",
  "adm_logs"
];

const LIQUID_TABS = ["noticesTab", "attendanceTab", "timetableTab", "resultsTab", "arabicDayTab"];

function syncLiquidNav(tabId) {
  const nav = $("liquidBottomNav");
  if (!nav) return;
  const idx = LIQUID_TABS.indexOf(tabId);
  if (idx > -1) {
    nav.style.setProperty("--active-idx", String(idx));
    nav.classList.remove("no-bubble");
  } else {
    nav.classList.add("no-bubble");
  }
}

function activateTab(tabId) {
  if (tabId === "adminTab" && !(currentSession && currentSession.isAdmin)) {
    tabId = "noticesTab";
  }
  activeTabId = tabId;
  document.querySelectorAll(".tab-btn[data-tab]").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== tabId);
  });
  syncLiquidNav(tabId);
  if (tabId === "adminTab") activateAdminSubTab(activeAdmId);
  document.body.classList.remove("menu-open");
}

function activateAdminSubTab(subId) {
  activeAdmId = subId;
  document.querySelectorAll("#adminSubTabs .adm-subtab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.adm === subId);
  });
  document.querySelectorAll(".adm-sec-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== subId);
  });
  const activeBtn = document.querySelector(`#adminSubTabs .adm-subtab-btn[data-adm="${subId}"]`);
  if (activeBtn) activeBtn.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
}

document.querySelectorAll("#adminSubTabs .adm-subtab-btn").forEach((btn) => {
  btn.onclick = () => activateAdminSubTab(btn.dataset.adm);
});

document.addEventListener("click", (e) => {
  const btn = e.target.closest(".tab-btn[data-tab]");
  if (!btn) return;
  activateTab(btn.dataset.tab);
});

// Staff attendance sub-tabs
function activateAttView(viewId) {
  document.querySelectorAll("[data-attview]").forEach((b) => {
    b.classList.toggle("active", b.dataset.attview === viewId);
  });
  document.querySelectorAll(".att-subpanel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== viewId);
  });
  if (viewId === "att_calendar") renderAdminCalendar();
  if (viewId === "att_rollcall") renderRollCallList();
  if (viewId === "att_summary") renderStaffAttSummary();
}
document.querySelectorAll("[data-attview]").forEach((btn) => {
  btn.onclick = () => activateAttView(btn.dataset.attview);
});

// Timetable batch pills
document.querySelectorAll("[data-ttbatch]").forEach((btn) => {
  btn.onclick = () => {
    activeTtBatch = btn.dataset.ttbatch;
    document.querySelectorAll("[data-ttbatch]").forEach((b) => {
      b.classList.toggle("active", b.dataset.ttbatch === activeTtBatch);
    });
    renderTimetableGrid();
  };
});

// Drawer menu controls
if ($("bottomMenuBtn")) $("bottomMenuBtn").onclick = () => document.body.classList.toggle("menu-open");
if ($("navOverlay")) $("navOverlay").onclick = () => document.body.classList.remove("menu-open");

// Search bar filter
function applyPortalSearch() {
  const q = ($("portalSearchInput")?.value || "").trim().toLowerCase();
  const filterEls = (selector) => {
    document.querySelectorAll(selector).forEach((el) => {
      el.style.display = !q || el.textContent.toLowerCase().includes(q) ? "" : "none";
    });
  };
  filterEls("#noticesList .notice-item");
  filterEls("#programsList .prog-card");
  filterEls("#teamsSpace .team-card");
  filterEls("#materialsList .material-card");
  filterEls("#allFeeRecordsList .list-row");
  document.querySelectorAll("#staffAttSummaryTable tbody tr, #adminLogsWrap tbody tr").forEach((tr) => {
    tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? "" : "none";
  });
}
if ($("portalSearchInput")) $("portalSearchInput").oninput = applyPortalSearch;
if ($("portalSearchClear")) {
  $("portalSearchClear").onclick = () => {
    $("portalSearchInput").value = "";
    applyPortalSearch();
  };
}

// Swipe left/right navigation (ignores inputs, tables, textareas)
let touchStartX = 0;
let touchStartY = 0;
const portalEl = $("portalSection");
if (portalEl) {
  portalEl.addEventListener("touchstart", (e) => {
    if (!e.touches || !e.touches.length) return;
    if (e.target.closest("input, textarea, select, .table-wrap, .adm-subtabs")) {
      touchStartX = 0;
      return;
    }
    touchStartX = e.touches[0].clientX;
    touchStartY = e.touches[0].clientY;
  }, { passive: true });
  portalEl.addEventListener("touchend", (e) => {
    if (!touchStartX || !e.changedTouches || !e.changedTouches.length) return;
    const dx = e.changedTouches[0].clientX - touchStartX;
    const dy = e.changedTouches[0].clientY - touchStartY;
    touchStartX = 0;
    if (Math.abs(dx) < 80 || Math.abs(dx) < Math.abs(dy) * 1.5) return;
    if (activeTabId === "adminTab") {
      const idx = ADM_ORDER.indexOf(activeAdmId);
      if (dx < 0 && idx < ADM_ORDER.length - 1) activateAdminSubTab(ADM_ORDER[idx + 1]);
      else if (dx > 0 && idx > 0) activateAdminSubTab(ADM_ORDER[idx - 1]);
      return;
    }
    const visibleTabs = TAB_ORDER.filter((id) => {
      if (id === "adminTab") return Boolean(currentSession && currentSession.isAdmin);
      return Boolean($(id));
    });
    const idx = visibleTabs.indexOf(activeTabId);
    if (dx < 0 && idx > -1 && idx < visibleTabs.length - 1) activateTab(visibleTabs[idx + 1]);
    else if (dx > 0 && idx > 0) activateTab(visibleTabs[idx - 1]);
  }, { passive: true });
}

/* --------------------------------------------------------------------------
   10. Permissions Helper
   -------------------------------------------------------------------------- */
function attRights() {
  const sess = currentSession || {};
  if (sess.isAdmin) return { canMark: true, holiday: true, lockBatch: false, batch: "" };
  if (sess.isTeacher && sess.role === "Principal") {
    return { canMark: true, holiday: true, lockBatch: false, batch: "" };
  }
  if (sess.isTeacher && sess.role === "Class Teacher" && sess.teacherBatch) {
    return { canMark: true, holiday: false, lockBatch: true, batch: sess.teacherBatch };
  }
  return { canMark: false, holiday: false, lockBatch: false, batch: "" };
}

function isStaffOrAdmin() {
  return Boolean(currentSession && (currentSession.isAdmin || currentSession.isTeacher));
}

function isAdmin() {
  return Boolean(currentSession && currentSession.isAdmin);
}

/* --------------------------------------------------------------------------
   11. Show Portal
   -------------------------------------------------------------------------- */
function showPortal(session) {
  currentSession = session;
  localStorage.setItem("safa_session", JSON.stringify(session));

  $("loginSection").classList.add("hidden");
  $("portalSection").classList.remove("hidden");
  $("logoutBtn").classList.remove("hidden");
  document.body.classList.add("in-portal");

  const badgeEl = $("userBadge");
  badgeEl.className = "badge" + (session.isAdmin ? " admin" : (session.isTeacher ? " teacher" : ""));
  badgeEl.textContent = session.isAdmin ? "ADMIN" : (session.isTeacher ? (session.role || "TEACHER").toUpperCase() : session.batch);
  $("userDisplay").textContent = session.name;
  $("userAdmDisplay").textContent = session.admissionNo ? `(${session.admissionNo})` : "";

  if ($("navName")) $("navName").textContent = session.name || "";
  if ($("navRole")) {
    $("navRole").textContent = session.isAdmin
      ? "Administrator"
      : (session.isTeacher
        ? `${session.role || "Teacher"}${session.teacherBatch ? " • " + session.teacherBatch : ""}`
        : `Student • ${session.batch}`);
  }
  if ($("navAvatar")) $("navAvatar").textContent = (session.name || "?").trim().charAt(0).toUpperCase();

  // Fix: Properly show Admin Panel button for Admin!
  if ($("adminTabBtn")) $("adminTabBtn").classList.toggle("hidden", !session.isAdmin);

  // Admin / Staff visible panels
  const staff = isStaffOrAdmin();
  const adm = isAdmin();
  if ($("teacherNoticeBox")) $("teacherNoticeBox").classList.toggle("hidden", !staff);
  if ($("noticeComposerHint")) {
    $("noticeComposerHint").textContent = adm
      ? "Admin notices publish immediately to selected batch."
      : "Your notice will be sent to Admin for approval before students see it.";
  }
  if ($("teacherPostNoticeBtn")) {
    $("teacherPostNoticeBtn").textContent = adm ? "Publish Notice" : "Send for Approval";
  }

  // Attendance view split
  if ($("staffAttTools")) $("staffAttTools").classList.toggle("hidden", !staff);
  if ($("studentAttView")) $("studentAttView").classList.toggle("hidden", staff);
  if ($("exportAttCsvBtn")) $("exportAttCsvBtn").classList.toggle("hidden", !staff);
  if ($("manualOverrideBox")) $("manualOverrideBox").classList.toggle("hidden", !adm);

  // Timetable, Syllabus, Fees, Marks, Programs admin controls
  if ($("timetableAdminBox")) $("timetableAdminBox").classList.toggle("hidden", !adm);
  if ($("ttAdminActions")) $("ttAdminActions").classList.toggle("hidden", !adm);
  if ($("syllabusTabAdminBox")) $("syllabusTabAdminBox").classList.toggle("hidden", !adm);
  if ($("matAdminBox")) $("matAdminBox").classList.toggle("hidden", !staff);
  if ($("feesTabAdminBox")) $("feesTabAdminBox").classList.toggle("hidden", !adm);
  if ($("feeAdminBox")) $("feeAdminBox").classList.toggle("hidden", !adm);
  if ($("myFeeStatusBox")) $("myFeeStatusBox").classList.toggle("hidden", staff);
  if ($("marksAdminBox")) $("marksAdminBox").classList.toggle("hidden", !staff);
  if ($("arabicGroupAdminBox")) $("arabicGroupAdminBox").classList.toggle("hidden", !adm);

  // Lock batch for Class Teachers
  const rt = attRights();
  if ($("rcDate") && !$("rcDate").value) $("rcDate").value = todayDateStr();
  if ($("rcBatch")) {
    if (rt.lockBatch) $("rcBatch").value = rt.batch;
    $("rcBatch").disabled = rt.lockBatch;
  }
  if ($("attBatch")) {
    if (rt.lockBatch) $("attBatch").value = rt.batch;
    $("attBatch").disabled = rt.lockBatch;
  }
  if ($("calMarkMode")) {
    $("calMarkMode").classList.toggle("hidden", !rt.canMark);
  }
  if ($("rcAllPresentBtn")) $("rcAllPresentBtn").classList.toggle("hidden", !rt.canMark);
  if ($("rcSaveAllBtn")) $("rcSaveAllBtn").classList.toggle("hidden", !rt.canMark);

  // Default batch for students
  if (!staff && session.batch) {
    activeTtBatch = session.batch;
    document.querySelectorAll("[data-ttbatch]").forEach((b) => {
      b.classList.toggle("active", b.dataset.ttbatch === activeTtBatch);
    });
    if ($("matFilterBatch")) $("matFilterBatch").value = session.batch;
  }

  updateNotifUI();
  activateTab("noticesTab");
  applyLanguage();

  if (!listenersBound) {
    bindListeners();
    listenersBound = true;
  }
}

/* --------------------------------------------------------------------------
   12. Authentication Handlers
   -------------------------------------------------------------------------- */
$("saveLoginBtn").onclick = async () => {
  const name = $("loginName").value.trim();
  const admissionNo = ($("loginAdmNo")?.value || "").trim();
  const batch = $("loginBatch").value;
  const pin = $("loginPin").value.trim();

  if (!name || !batch || !/^\d{4}$/.test(pin)) {
    setMsg("loginMsg", "പേര്, ബാച്ച് (F1 / F2 / F3), 4-അക്ക PIN എന്നിവ കൃത്യമായി നൽകുക.", "err");
    return;
  }

  $("saveLoginBtn").disabled = true;
  setMsg("loginMsg", "പരിശോധിക്കുന്നു...");
  try {
    const userKey = await makeEntityKey(batch, name, admissionNo);
    const userRef = ref(db, `students/${userKey}`);
    const snap = await get(userRef);

    if (snap.exists()) {
      const data = snap.val();
      if (data.resetApproved) {
        const newHash = await createSaltedHash(pin);
        await update(userRef, {
          name,
          batch,
          admissionNo: admissionNo || data.admissionNo || "",
          pinHash: newHash,
          resetApproved: false,
          loginCount: (data.loginCount || 0) + 1,
          lastLogin: new Date().toISOString()
        });
      } else {
        const check = await verifySecretHash(pin, data.pinHash);
        if (!check.ok) {
          setMsg("loginMsg", "PIN തെറ്റാണ്. മറന്നുപോയാൽ Forgot PIN വഴി Reset Request അയക്കുക.", "err");
          $("saveLoginBtn").disabled = false;
          return;
        }
        const updates = {
          loginCount: (data.loginCount || 0) + 1,
          lastLogin: new Date().toISOString()
        };
        // Silently upgrade legacy unsalted hash to salted hash
        if (check.legacy) updates.pinHash = await createSaltedHash(pin);
        await update(userRef, updates);
      }
    } else {
      const pinHash = await createSaltedHash(pin);
      await set(userRef, {
        name,
        batch,
        admissionNo,
        pinHash,
        loginCount: 1,
        createdAt: new Date().toISOString(),
        lastLogin: new Date().toISOString(),
        resetApproved: false
      });
    }

    try {
      await set(ref(db, `studentDirectory/${userKey}`), {
        name,
        batch,
        admissionNo: admissionNo || ""
      });
    } catch { /* ignore directory sync error */ }

    try {
      await push(ref(db, "loginLogs"), { name, batch, userKey, time: new Date().toISOString() });
    } catch { /* ignore log error */ }

    setMsg("loginMsg", "ലോഗിൻ വിജയകരം!", "ok");
    toast(`സ്വാഗതം, ${name}!`, "ok");
    showPortal({ name, batch, admissionNo, userKey, isAdmin: false, isTeacher: false });
  } catch (err) {
    setMsg("loginMsg", "കണക്ഷൻ / Firebase പിശക്: " + (err?.message || "വീണ്ടും ശ്രമിക്കുക."), "err");
  } finally {
    $("saveLoginBtn").disabled = false;
  }
};

$("teacherLoginBtn").onclick = async () => {
  const tName = $("teacherNameInput").value.trim();
  const tCode = $("teacherCodeInput").value.trim();
  const inviteCode = ($("teacherInviteInput")?.value || "").trim();
  const tRole = $("teacherRoleSelect")?.value || "Teacher";
  const roleLabel = tRole === "Principal" ? "PRINCIPAL" : (tRole === "Class Teacher" ? "CLASS TEACHER" : "TEACHER");
  const tBatch = tRole === "Class Teacher" ? ($("teacherBatchSelect")?.value || "") : "";

  if (!tName) {
    setMsg("loginMsg", "അധ്യാപകന്റെ പേര് നൽകുക.", "err");
    return;
  }
  if (tRole === "Class Teacher" && !tBatch) {
    setMsg("loginMsg", "ക്ലാസ് ടീച്ചർ ആണെങ്കിൽ ബാച്ച് (F1 / F2 / F3) തിരഞ്ഞെടുക്കുക.", "err");
    return;
  }
  if (!tCode || tCode.length < 4) {
    setMsg("loginMsg", "സ്വന്തം കോഡ് (കുറഞ്ഞത് 4 അക്ഷരം) നിർബന്ധം.", "err");
    return;
  }

  $("teacherLoginBtn").disabled = true;
  setMsg("loginMsg", "പരിശോധിക്കുന്നു...");
  try {
    const staffKey = await makeEntityKey(tRole, tName);
    const staffRef = ref(db, `staffAccounts/${staffKey}`);
    const snap = await get(staffRef);

    if (snap.exists()) {
      const data = snap.val();
      if (data.approved === false) {
        setMsg("loginMsg", "ഈ അക്കൗണ്ട് അഡ്മിൻ താൽക്കാലികമായി നിർത്തിവച്ചിരിക്കുന്നു.", "err");
        return;
      }
      const check = await verifySecretHash(tCode, data.pinHash);
      if (!check.ok) {
        setMsg("loginMsg", "ഈ പേരിൽ നേരത്തെ സെറ്റ് ചെയ്ത കോഡ് തെറ്റാണ്.", "err");
        return;
      }
      const updates = {
        name: tName,
        role: tRole,
        teacherBatch: tBatch || data.teacherBatch || "",
        lastLogin: new Date().toISOString()
      };
      if (check.legacy) updates.pinHash = await createSaltedHash(tCode);
      await update(staffRef, updates);
    } else {
      // Security Fix: Require Admin-configured Staff Invite Code for NEW staff signups!
      const [hashSnap, legacySnap] = await Promise.all([
        get(ref(db, "settings/staffCodeHash")),
        get(ref(db, "settings/staffCode"))
      ]);
      const storedHash = hashSnap.val();
      const storedPlain = legacySnap.val();

      if (storedHash) {
        const res = await verifySecretHash(inviteCode, storedHash);
        if (!inviteCode || !res.ok) {
          setMsg("loginMsg", "കോളേജ് സ്റ്റാഫ് കോഡ് തെറ്റാണ്! അഡ്മിനോട് Staff Code ചോദിക്കുക.", "err");
          return;
        }
      } else if (storedPlain) {
        if (!inviteCode || inviteCode !== String(storedPlain).trim()) {
          setMsg("loginMsg", "കോളേജ് സ്റ്റാഫ് കോഡ് തെറ്റാണ്! അഡ്മിനോട് Staff Code ചോദിക്കുക.", "err");
          return;
        }
      } else {
        setMsg(
          "loginMsg",
          "പുതിയ അധ്യാപക സൈൻ അപ്പിന് ആദ്യം അഡ്മിൻ Admin Panel → Staff & Logo-ൽ Staff Invite Code സെറ്റ് ചെയ്യണം.",
          "err"
        );
        return;
      }

      const pinHash = await createSaltedHash(tCode);
      await set(staffRef, {
        name: tName,
        role: tRole,
        teacherBatch: tBatch,
        pinHash,
        approved: true,
        createdAt: new Date().toISOString(),
        lastLogin: new Date().toISOString()
      });
    }

    try {
      await push(ref(db, "loginLogs"), { name: tName, batch: roleLabel, time: new Date().toISOString() });
    } catch { /* ignore */ }

    toast(`സ്വാഗതം, ${tName}!`, "ok");
    showPortal({
      name: tName,
      batch: roleLabel,
      role: tRole,
      teacherBatch: tBatch,
      staffKey,
      isAdmin: false,
      isTeacher: true
    });
  } catch (err) {
    setMsg("loginMsg", "കണക്ഷൻ / Firebase പിശക്: " + (err?.message || "വീണ്ടും ശ്രമിക്കുക."), "err");
  } finally {
    $("teacherLoginBtn").disabled = false;
  }
};

$("adminLoginBtn").onclick = async () => {
  const email = $("adminEmailInput").value.trim();
  const password = $("adminCodeInput").value;
  if (!email || !password) {
    setMsg("loginMsg", "Admin Email-ഉം Password-ഉം നൽകുക.", "err");
    return;
  }
  $("adminLoginBtn").disabled = true;
  setMsg("loginMsg", "പരിശോധിക്കുന്നു...");
  try {
    await signInWithEmailAndPassword(auth, email, password);
  } catch (err) {
    setMsg("loginMsg", "ലോഗിൻ പിശക്: " + ((err && err.code) || (err && err.message) || "unknown"), "err");
    $("adminLoginBtn").disabled = false;
    return;
  }
  $("adminCodeInput").value = "";
  try {
    await push(ref(db, "loginLogs"), { name: "Admin", batch: "ADMIN", time: new Date().toISOString() });
  } catch { /* ignore */ }
  $("adminLoginBtn").disabled = false;
  toast("Admin login successful!", "ok");
  showPortal({ name: "Admin", batch: "ADMIN", email, isAdmin: true, isTeacher: false });
};

$("forgotPinBtn").onclick = () => $("resetBox").classList.toggle("hidden");

$("sendResetBtn").onclick = async () => {
  const name = $("resetName").value.trim();
  const admissionNo = ($("resetAdmNo")?.value || "").trim();
  const batch = $("resetBatch").value;
  if (!name) {
    setMsg("loginMsg", "Reset Request അയക്കാൻ പേര് നൽകുക.", "err");
    return;
  }
  try {
    const stuKey = await makeEntityKey(batch, name, admissionNo);
    const snap = await get(ref(db, `students/${stuKey}`));
    if (!snap.exists()) {
      setMsg("loginMsg", "ഈ പേരിൽ / നമ്പറിൽ അക്കൗണ്ട് കണ്ടെത്താനായില്ല. Spelling / Batch പരിശോധിക്കുക.", "err");
      return;
    }
    await push(ref(db, "resetRequests"), {
      name,
      admissionNo,
      batch,
      stuKey,
      time: new Date().toISOString()
    });
    setMsg("loginMsg", "Reset Request അയച്ചു. അഡ്മിൻ അനുവദിച്ച ശേഷം പുതിയ PIN സെറ്റ് ചെയ്യാം.", "ok");
    $("resetName").value = "";
    if ($("resetAdmNo")) $("resetAdmNo").value = "";
    $("resetBox").classList.add("hidden");
  } catch (err) {
    setMsg("loginMsg", "Reset Request അയക്കാനായില്ല: " + (err?.message || ""), "err");
  }
};

$("logoutBtn").onclick = async () => {
  localStorage.removeItem("safa_session");
  try { await signOut(auth); } catch { /* ignore */ }
  location.reload();
};

/* --------------------------------------------------------------------------
   13. Calendar & Attendance Rendering
   -------------------------------------------------------------------------- */
function renderCalendarGrid(gridEl, titleEl, year, month, stuMarks, holidays, onDayClick) {
  if (!gridEl || !titleEl) return;
  const today = new Date();
  titleEl.textContent = `${MONTHS[month]} ${year}`;
  gridEl.innerHTML = "";

  DOW.forEach((d) => {
    const el = document.createElement("div");
    el.className = "cal-dow";
    el.textContent = d;
    gridEl.appendChild(el);
  });

  const firstDay = new Date(year, month, 1).getDay();
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  for (let i = 0; i < firstDay; i++) {
    const empty = document.createElement("div");
    empty.className = "cal-day empty";
    gridEl.appendChild(empty);
  }

  for (let d = 1; d <= daysInMonth; d++) {
    const dk = dateKey(year, month, d);
    const dow = new Date(year, month, d).getDay();
    const cell = document.createElement("div");
    cell.className = "cal-day" + (onDayClick ? " interactive" : "");
    if (dow === 0) cell.classList.add("sunday");
    if (year === today.getFullYear() && month === today.getMonth() && d === today.getDate()) {
      cell.classList.add("today");
    }

    const hol = holidays && holidays[dk];
    const mark = stuMarks && stuMarks[dk];
    let tag = "";
    if (hol) {
      cell.classList.add("holiday");
      tag = "H";
      if (hol.note) cell.title = hol.note;
    } else if (mark === "P") {
      cell.classList.add("present");
      tag = "P";
    } else if (mark === "A") {
      cell.classList.add("absent");
      tag = "A";
    } else if (mark === "L") {
      cell.classList.add("leave");
      tag = "L";
    } else if (mark === "HD") {
      cell.classList.add("half");
      tag = "½";
    }

    const num = document.createElement("div");
    num.textContent = String(d);
    cell.appendChild(num);
    if (tag) {
      const t = document.createElement("div");
      t.className = "cal-tag";
      t.textContent = tag;
      cell.appendChild(t);
    }
    if (onDayClick) cell.onclick = () => onDayClick(dk, d);
    gridEl.appendChild(cell);
  }
}

function computeAttendanceStats(marks, holidays) {
  let p = 0;
  let a = 0;
  let hd = 0;
  let l = 0;
  Object.entries(marks || {}).forEach(([dk, val]) => {
    if (holidays && holidays[dk]) return;
    if (val === "P") p++;
    else if (val === "A") a++;
    else if (val === "HD") hd++;
    else if (val === "L") l++;
  });
  const present = p + hd * 0.5;
  const total = p + a + hd; // Leave (L) is tracked separately so approved leave doesn't silently break %
  const absent = a + hd * 0.5;
  const pct = total > 0 ? (present / total) * 100 : 0;
  // Exact classes needed to recover to 75%
  const needed = pct < 75 && total > 0 ? Math.max(0, Math.ceil(3 * total - 4 * present)) : 0;
  return { p, a, hd, l, present, absent, total, pct, needed };
}

async function resolveStudentKeyForUI(batch, name) {
  const cleanName = String(name || "").trim();
  if (!cleanName) return "";
  // Search loaded students first (handles admissionNo keys & Malayalam keys!)
  const lower = cleanName.toLowerCase();
  for (const [k, v] of Object.entries(cachedStudentsAll)) {
    if (v && v.batch === batch && String(v.name || "").trim().toLowerCase() === lower) {
      return k;
    }
  }
  return await makeEntityKey(batch, cleanName);
}

function renderStudentAttendance(myMarks, mySummary) {
  const box = $("attendanceBox");
  const holNotesEl = $("stuHolNotes");
  if (!box) return;

  const stats = computeAttendanceStats(myMarks, cachedHolidays);
  const useCal = stats.total > 0 || stats.l > 0;
  const present = useCal ? stats.present : (mySummary ? Number(mySummary.present || 0) : 0);
  const total = useCal ? stats.total : (mySummary ? Number(mySummary.total || 0) : 0);
  const leave = useCal ? stats.l : (mySummary ? Number(mySummary.leave || 0) : 0);
  const absent = useCal ? stats.absent : Math.max(0, total - present);

  if (total === 0 && leave === 0) {
    box.textContent = "അഡ്മിൻ / ക്ലാസ് ടീച്ചർ ഇതുവരെ അറ്റൻഡൻസ് ചേർത്തിട്ടില്ല. താഴെയുള്ള കലണ്ടറിൽ കോളേജ് അവധികൾ കാണാം.";
  } else {
    const pct = total > 0 ? (present / total) * 100 : 100;
    const low = total > 0 && pct < 75;
    box.innerHTML = `
      <div class="stat-grid">
        <div class="stat-box"><div class="stat-num">${total > 0 ? pct.toFixed(1) + "%" : "—"}</div><div class="muted small">Attendance</div></div>
        <div class="stat-box"><div class="stat-num" style="color:var(--ok);">${present}</div><div class="muted small">Present</div></div>
        <div class="stat-box"><div class="stat-num" style="color:var(--warn);">${absent}</div><div class="muted small">Absent</div></div>
        <div class="stat-box"><div class="stat-num" style="color:var(--leave);">${leave}</div><div class="muted small">Leave (L)</div></div>
        <div class="stat-box"><div class="stat-num">${total}</div><div class="muted small">Working Days</div></div>
      </div>
      ${low
        ? `<div class="alert-low">⚠️ ശ്രദ്ധിക്കുക: അറ്റൻഡൻസ് 75%-ൽ താഴെയാണ്! 75% ആകാൻ തുടർച്ചയായി <strong>${stats.needed}</strong> ക്ലാസുകളിൽ ഹാജരാകണം.</div>`
        : `<div class="alert-ok">✓ 75% ഹാജർ യോഗ്യത നിലനിർത്തുന്നു.</div>`}
    `;
  }

  renderCalendarGrid($("stuCalGrid"), $("stuCalTitle"), stuCalYear, stuCalMonth, myMarks || {}, cachedHolidays, null);

  if (holNotesEl) {
    const prefix = `${stuCalYear}-${pad2(stuCalMonth + 1)}-`;
    const notes = Object.entries(cachedHolidays || {})
      .filter(([dk, v]) => dk.startsWith(prefix) && v && v.note)
      .sort(([a], [b]) => a.localeCompare(b));
    holNotesEl.innerHTML = notes.map(([dk, v]) =>
      `<div class="hol-note"><strong>${escapeHtml(dk)}:</strong> ${escapeHtml(v.note)}</div>`
    ).join("");
  }
}

function refreshAttNameList() {
  const dl = $("attStuList");
  if (!dl) return;
  const rt = attRights();
  const batch = rt.lockBatch ? rt.batch : ($("attBatch")?.value || "");
  const names = Object.values(cachedStudentsAll)
    .filter((v) => v && (!batch || v.batch === batch) && v.name)
    .map((v) => String(v.name).trim())
    .sort((a, b) => a.localeCompare(b));
  const unique = Array.from(new Set(names));
  dl.innerHTML = unique.map((n) => `<option value="${escapeHtml(n)}"></option>`).join("");
}

async function recalcAndSaveAttendanceSummary(stuKey, stuName, batch) {
  const snap = await get(ref(db, `attendanceCalendar/${stuKey}`));
  const marks = snap.val() || {};
  const stats = computeAttendanceStats(marks, cachedHolidays);
  await set(ref(db, `attendance/${stuKey}`), {
    name: stuName,
    batch,
    present: stats.present,
    total: stats.total,
    leave: stats.l
  });
}

async function renderAdminCalendar() {
  if (!isStaffOrAdmin()) return;
  const rt = attRights();
  if ($("attBatch")) {
    if (rt.lockBatch) $("attBatch").value = rt.batch;
    $("attBatch").disabled = rt.lockBatch;
  }
  const batch = $("attBatch")?.value || "F1";
  const stuName = $("attStudentName")?.value.trim() || "";
  const stuKey = stuName ? await resolveStudentKeyForUI(batch, stuName) : "";
  const marks = stuKey ? (cachedAttCal[stuKey] || {}) : {};
  const sumEl = $("admDaySummary");

  if (sumEl) {
    if (!stuName) {
      sumEl.innerHTML = `<span class="muted">വിദ്യാർത്ഥിയുടെ പേര് തിരഞ്ഞെടുത്ത് കലണ്ടർ ലോഡ് ചെയ്യുക, അല്ലെങ്കിൽ College Holiday (H) മോഡ് തിരഞ്ഞെടുത്ത് അവധി രേഖപ്പെടുത്തുക.</span>`;
    } else {
      const fmt = (arr) => arr.length ? arr.map((d) => escapeHtml(d.slice(5))).join(", ") : "—";
      const g = { P: [], A: [], HD: [], L: [] };
      Object.keys(marks).sort().forEach((dk) => {
        if (g[marks[dk]]) g[marks[dk]].push(dk);
      });
      const hol = Object.keys(cachedHolidays || {}).sort();
      const total = g.P.length + g.A.length + g.HD.length + g.L.length;
      sumEl.innerHTML = `
        <strong>${escapeHtml(stuName)} (${escapeHtml(batch)}) — അടയാളപ്പെടുത്തിയത്: ${total} ദിവസം</strong><br />
        <span style="color:var(--ok);"><b>Present (P):</b> ${g.P.length} — ${fmt(g.P)}</span><br />
        <span style="color:var(--warn);"><b>Absent (A):</b> ${g.A.length} — ${fmt(g.A)}</span><br />
        <span style="color:var(--amber);"><b>Half-Day (½):</b> ${g.HD.length} — ${fmt(g.HD)}</span><br />
        <span style="color:var(--leave);"><b>Leave (L):</b> ${g.L.length} — ${fmt(g.L)}</span><br />
        <span style="color:#8b5e2a;"><b>College Holidays (H):</b> ${hol.length} — ${fmt(hol)}</span>
      `;
    }
  }

  renderCalendarGrid($("admCalGrid"), $("admCalTitle"), admCalYear, admCalMonth, marks, cachedHolidays, async (dk) => {
    const mode = $("calMarkMode").value;
    const rt2 = attRights();
    if (!rt2.canMark) {
      setMsg("admCalMsg", "അറ്റൻഡൻസ് അടയാളപ്പെടുത്താൻ ക്ലാസ് ടീച്ചർ / പ്രിൻസിപ്പാൾ / അഡ്മിൻ അനുമതി വേണം.", "err");
      return;
    }
    if (rt2.lockBatch && batch !== rt2.batch) {
      setMsg("admCalMsg", `നിങ്ങളുടെ ബാച്ച് (${rt2.batch}) മാത്രമേ അടയാളപ്പെടുത്താനാകൂ.`, "err");
      return;
    }
    if (mode === "H") {
      if (!rt2.holiday) {
        setMsg("admCalMsg", "കോളേജ് അവധി ഇടാൻ അഡ്മിനോ പ്രിൻസിപ്പാളിനോ മാത്രമേ അനുമതിയുള്ളൂ.", "err");
        return;
      }
      const note = $("calHolNote").value.trim() || "Holiday";
      await set(ref(db, `academicCalendar/${dk}`), { holiday: true, note });
      setMsg("admCalMsg", `${dk} അവധി ദിവസമായി (Holiday) അടയാളപ്പെടുത്തി.`, "ok");
      toast(`Holiday saved: ${dk}`, "ok");
      return;
    }
    if (!stuName) {
      setMsg("admCalMsg", "Present / Absent / Leave അടയാളപ്പെടുത്താൻ ആദ്യം Student Name നൽകുക.", "err");
      return;
    }
    if (mode === "C") {
      if (cachedHolidays[dk] && rt2.holiday) {
        await set(ref(db, `academicCalendar/${dk}`), null);
      }
      await set(ref(db, `attendanceCalendar/${stuKey}/${dk}`), null);
      setMsg("admCalMsg", `${dk} നീക്കം ചെയ്തു.`, "ok");
    } else {
      if (cachedHolidays[dk]) {
        setMsg("admCalMsg", `${dk} അവധി ദിവസമാണ്. മാറ്റണമെങ്കിൽ ആദ്യം Clear Date ഉപയോഗിക്കുക.`, "err");
        return;
      }
      await set(ref(db, `attendanceCalendar/${stuKey}/${dk}`), mode);
      const labelMap = { P: "Present (P)", A: "Absent (A)", HD: "Half-Day (½)", L: "Leave (L)" };
      setMsg("admCalMsg", `${stuName} (${batch}) — ${dk}: ${labelMap[mode] || mode} സേവ് ചെയ്തു.`, "ok");
    }
    await recalcAndSaveAttendanceSummary(stuKey, stuName, batch);
  });
}

/* Bulk Daily Roll-Call */
function getBatchStudents(batch) {
  return Object.entries(cachedStudentsAll)
    .filter(([, v]) => v && v.batch === batch && v.name)
    .sort((a, b) => String(a[1].name).localeCompare(String(b[1].name)));
}

function renderRollCallList() {
  if (!isStaffOrAdmin()) return;
  const listEl = $("rcList");
  const warnEl = $("rcHolidayWarn");
  if (!listEl) return;
  const rt = attRights();
  const batch = rt.lockBatch ? rt.batch : ($("rcBatch")?.value || "F1");
  const date = $("rcDate")?.value || todayDateStr();

  if (warnEl) {
    const hol = cachedHolidays[date];
    if (hol) {
      warnEl.textContent = `⚠️ ${date} കോളേജ് അവധി ദിവസമാണ് (${hol.note || "Holiday"}).`;
      warnEl.classList.remove("hidden");
    } else {
      warnEl.classList.add("hidden");
    }
  }

  const students = getBatchStudents(batch);
  if (!students.length) {
    listEl.innerHTML = `<div class="muted">${escapeHtml(batch)} ബാച്ചിൽ രജിസ്റ്റർ ചെയ്ത വിദ്യാർത്ഥികൾ ഇതുവരെ ഇല്ല.</div>`;
    return;
  }

  // Initialize draft from existing calendar marks
  const draftKey = `${batch}|${date}`;
  if (!rcDraft[draftKey]) rcDraft[draftKey] = {};
  students.forEach(([stuKey]) => {
    if (!rcDraft[draftKey][stuKey]) {
      rcDraft[draftKey][stuKey] = (cachedAttCal[stuKey] && cachedAttCal[stuKey][date]) || "";
    }
  });

  listEl.innerHTML = "";
  students.forEach(([stuKey, stu]) => {
    const row = document.createElement("div");
    row.className = "rollcall-row";
    const cur = rcDraft[draftKey][stuKey] || "";

    const left = document.createElement("div");
    left.innerHTML = `<strong>${escapeHtml(stu.name)}</strong>${stu.admissionNo ? ` <span class="muted small">(${escapeHtml(stu.admissionNo)})</span>` : ""}`;
    row.appendChild(left);

    const pills = document.createElement("div");
    pills.className = "rc-pills";
    ["P", "A", "HD", "L"].forEach((code) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "rc-pill" + (cur === code ? ` active-${code}` : "");
      btn.textContent = code === "HD" ? "½" : code;
      btn.disabled = !rt.canMark;
      btn.onclick = () => {
        rcDraft[draftKey][stuKey] = code;
        pills.querySelectorAll(".rc-pill").forEach((b) => {
          b.className = "rc-pill";
        });
        btn.classList.add(`active-${code}`);
      };
      pills.appendChild(btn);
    });
    row.appendChild(pills);
    listEl.appendChild(row);
  });
}

if ($("rcLoadBtn")) $("rcLoadBtn").onclick = renderRollCallList;
if ($("rcBatch")) $("rcBatch").onchange = renderRollCallList;
if ($("rcDate")) $("rcDate").onchange = renderRollCallList;

if ($("rcAllPresentBtn")) {
  $("rcAllPresentBtn").onclick = () => {
    const rt = attRights();
    if (!rt.canMark) return;
    const batch = rt.lockBatch ? rt.batch : ($("rcBatch")?.value || "F1");
    const date = $("rcDate")?.value || todayDateStr();
    const draftKey = `${batch}|${date}`;
    rcDraft[draftKey] = rcDraft[draftKey] || {};
    getBatchStudents(batch).forEach(([stuKey]) => {
      rcDraft[draftKey][stuKey] = "P";
    });
    renderRollCallList();
    toast(`All ${batch} students marked P (click Save to finish).`);
  };
}

if ($("rcSaveAllBtn")) {
  $("rcSaveAllBtn").onclick = async () => {
    const rt = attRights();
    if (!rt.canMark) return toast("No permission to mark attendance.", "err");
    const batch = rt.lockBatch ? rt.batch : ($("rcBatch")?.value || "F1");
    const date = $("rcDate")?.value || todayDateStr();
    if (cachedHolidays[date]) {
      setMsg("rcMsg", `${date} അവധി ദിവസമാണ്. ഹാജർ സേവ് ചെയ്യാൻ കഴിയില്ല.`, "err");
      return;
    }
    const students = getBatchStudents(batch);
    const draftKey = `${batch}|${date}`;
    const draft = rcDraft[draftKey] || {};
    const toSave = students.filter(([k]) => Boolean(draft[k]));
    if (!toSave.length) {
      setMsg("rcMsg", "ആദ്യം കുറഞ്ഞത് ഒരു വിദ്യാർത്ഥിയുടെയെങ്കിലും P/A/½/L തിരഞ്ഞെടുക്കുക.", "err");
      return;
    }

    $("rcSaveAllBtn").disabled = true;
    setMsg("rcMsg", "സേവ് ചെയ്യുന്നു...");
    try {
      const updates = {};
      toSave.forEach(([stuKey]) => {
        updates[`attendanceCalendar/${stuKey}/${date}`] = draft[stuKey];
      });
      await update(ref(db), updates);

      // Refresh cached marks locally & recalculate totals cleanly
      await Promise.all(
        toSave.map(([stuKey, stu]) => recalcAndSaveAttendanceSummary(stuKey, stu.name, batch))
      );
      setMsg("rcMsg", `${batch} — ${date}: ${toSave.length} വിദ്യാർത്ഥികളുടെ ഹാജർ സേവ് ചെയ്തു!`, "ok");
      toast(`Saved attendance for ${toSave.length} students!`, "ok");
    } catch (err) {
      setMsg("rcMsg", "സേവ് ചെയ്യാനായില്ല: " + (err?.message || ""), "err");
    } finally {
      $("rcSaveAllBtn").disabled = false;
    }
  };
}

function renderStaffAttSummary() {
  const wrap = $("staffAttSummaryTable");
  if (!wrap) return;
  const rt = attRights();
  const entries = Object.entries(cachedAttendanceAll || {})
    .filter(([, v]) => v && (!rt.lockBatch || v.batch === rt.batch))
    .sort((a, b) => String(a[1].batch || "").localeCompare(String(b[1].batch || "")) || String(a[1].name || "").localeCompare(String(b[1].name || "")));

  if (!entries.length) {
    wrap.innerHTML = `<div class="muted">ഇതുവരെ അറ്റൻഡൻസ് ചേർത്തിട്ടില്ല.</div>`;
    return;
  }

  wrap.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Student</th><th>Batch</th><th>Present</th><th>Leave</th><th>Working</th><th>%</th></tr>
        </thead>
        <tbody>
          ${entries.map(([k, v]) => {
            const pct = v.total > 0 ? ((Number(v.present) / Number(v.total)) * 100).toFixed(1) : "—";
            const low = v.total > 0 && Number(pct) < 75;
            return `<tr>
              <td>${escapeHtml(v.name || k)}</td>
              <td><span class="badge">${escapeHtml(v.batch || "")}</span></td>
              <td>${escapeHtml(v.present ?? 0)}</td>
              <td>${escapeHtml(v.leave ?? 0)}</td>
              <td>${escapeHtml(v.total ?? 0)}</td>
              <td><span class="badge ${low ? "warn" : "ok"}">${pct}${v.total > 0 ? "%" : ""}</span></td>
            </tr>`;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

// CSV Export
if ($("exportAttCsvBtn")) {
  $("exportAttCsvBtn").onclick = () => {
    const rt = attRights();
    const entries = Object.entries(cachedAttendanceAll || {})
      .filter(([, v]) => v && (!rt.lockBatch || v.batch === rt.batch))
      .sort((a, b) => String(a[1].batch || "").localeCompare(String(b[1].batch || "")));
    if (!entries.length) return toast("Export ചെയ്യാൻ അറ്റൻഡൻസ് ഡാറ്റ ഇല്ല.", "err");

    const rows = [["Name", "Batch", "Present", "Leave", "Working Days", "Percentage"]];
    entries.forEach(([, v]) => {
      const pct = v.total > 0 ? ((Number(v.present) / Number(v.total)) * 100).toFixed(1) : "0.0";
      rows.push([v.name || "", v.batch || "", v.present ?? 0, v.leave ?? 0, v.total ?? 0, `${pct}%`]);
    });
    const csv = rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",")).join("\n");
    const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Safa_Attendance_${rt.lockBatch ? rt.batch : "ALL"}_${todayDateStr()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast("CSV downloaded!", "ok");
  };
}

// Calendar Prev/Next buttons
$("stuCalPrev").onclick = () => {
  stuCalMonth--;
  if (stuCalMonth < 0) { stuCalMonth = 11; stuCalYear--; }
  renderMyAttendance();
};
$("stuCalNext").onclick = () => {
  stuCalMonth++;
  if (stuCalMonth > 11) { stuCalMonth = 0; stuCalYear++; }
  renderMyAttendance();
};
$("admCalPrev").onclick = () => {
  admCalMonth--;
  if (admCalMonth < 0) { admCalMonth = 11; admCalYear--; }
  renderAdminCalendar();
};
$("admCalNext").onclick = () => {
  admCalMonth++;
  if (admCalMonth > 11) { admCalMonth = 0; admCalYear++; }
  renderAdminCalendar();
};
$("loadStuCalBtn").onclick = () => {
  renderAdminCalendar();
  const nm = $("attStudentName").value.trim();
  setMsg("admCalMsg", nm ? `${nm}-ന്റെ കലണ്ടർ ലോഡ് ചെയ്തു.` : "Holiday അടയാളപ്പെടുത്താൻ തയ്യാറാണ്.", "ok");
};
$("attBatch").onchange = () => { refreshAttNameList(); renderAdminCalendar(); };
$("attStudentName").onchange = () => renderAdminCalendar();

/* Manual Totals Override (Admin) */
$("saveAttBtn").onclick = async () => {
  if (!isAdmin()) return toast("Admin only.", "err");
  const batch = $("attBatch").value;
  const name = $("attStudentName").value.trim();
  const present = Number($("attPresent").value);
  const total = Number($("attTotal").value);
  if (!name || !total || Number.isNaN(present) || present < 0 || present > total) {
    return toast("ശരിയായ പേരും Present / Total ദിവസങ്ങളും നൽകുക.", "err");
  }
  const stuKey = await resolveStudentKeyForUI(batch, name);
  const existingLeave = Number((cachedAttendanceAll[stuKey] && cachedAttendanceAll[stuKey].leave) || 0);
  await set(ref(db, `attendance/${stuKey}`), { name, batch, present, total, leave: existingLeave });
  toast("Manual attendance saved!", "ok");
};

/* --------------------------------------------------------------------------
   14. Leave Request System
   -------------------------------------------------------------------------- */
function enumerateDates(fromStr, toStr) {
  const out = [];
  const start = new Date(fromStr + "T00:00:00");
  const end = new Date(toStr + "T00:00:00");
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end < start) return out;
  const cur = new Date(start);
  let guard = 0;
  while (cur <= end && guard < 31) {
    out.push(dateKey(cur.getFullYear(), cur.getMonth(), cur.getDate()));
    cur.setDate(cur.getDate() + 1);
    guard++;
  }
  return out;
}

if ($("submitLeaveBtn")) {
  $("submitLeaveBtn").onclick = async () => {
    if (!currentSession || isStaffOrAdmin()) return;
    const fromDate = $("leaveFromDate").value;
    const toDate = $("leaveToDate").value || fromDate;
    const reason = $("leaveReasonInput").value.trim();
    if (!fromDate || !reason) {
      setMsg("leaveMsg", "തീയതിയും കാരണവും നിർബന്ധമായും നൽകുക.", "err");
      return;
    }
    const dates = enumerateDates(fromDate, toDate);
    if (!dates.length) {
      setMsg("leaveMsg", "ശരിയായ തീയതികൾ തിരഞ്ഞെടുക്കുക (Max 31 days).", "err");
      return;
    }
    const stuKey = currentSession.userKey || await makeEntityKey(currentSession.batch, currentSession.name, currentSession.admissionNo);
    await push(ref(db, "leaveRequests"), {
      stuKey,
      name: currentSession.name,
      batch: currentSession.batch,
      fromDate,
      toDate,
      reason,
      status: "pending",
      time: new Date().toISOString()
    });
    $("leaveReasonInput").value = "";
    setMsg("leaveMsg", "ലീവ് അപേക്ഷ സമർപ്പിച്ചു. ക്ലാസ് ടീച്ചർ / അഡ്മിൻ പരിശോധിക്കും.", "ok");
    toast("Leave request submitted!", "ok");
  };
}

function renderLeaveRequests() {
  const myWrap = $("myLeaveRequestsList");
  const staffWrap = $("staffLeaveList");
  const pill = $("leaveReqCountPill");
  const all = Object.entries(cachedLeaveRequests || {}).map(([id, v]) => ({ id, ...v })).reverse();

  if (myWrap && currentSession && !isStaffOrAdmin()) {
    const myKey = currentSession.userKey || "";
    const mine = all.filter((r) => r.stuKey === myKey || (r.name === currentSession.name && r.batch === currentSession.batch));
    myWrap.innerHTML = mine.length
      ? mine.slice(0, 10).map((r) => {
          const cls = r.status === "approved" ? "ok" : (r.status === "rejected" ? "warn" : "amber");
          return `<div class="list-row">
            <div>
              <strong>${escapeHtml(r.fromDate)}${r.toDate !== r.fromDate ? " → " + escapeHtml(r.toDate) : ""}</strong>
              <div class="muted small">${escapeHtml(r.reason)}</div>
            </div>
            <span class="badge ${cls}">${escapeHtml(r.status)}</span>
          </div>`;
        }).join("")
      : `<div class="muted small">No leave requests submitted yet.</div>`;
  }

  if (staffWrap && isStaffOrAdmin()) {
    const rt = attRights();
    const visible = all.filter((r) => !rt.lockBatch || r.batch === rt.batch);
    const pendingCount = visible.filter((r) => r.status === "pending").length;
    if (pill) {
      pill.textContent = String(pendingCount);
      pill.classList.toggle("hidden", pendingCount === 0);
    }
    staffWrap.innerHTML = visible.length
      ? visible.map((r) => {
          const cls = r.status === "approved" ? "ok" : (r.status === "rejected" ? "warn" : "amber");
          return `<div class="list-row">
            <div style="min-width:180px; flex:1;">
              <strong>${escapeHtml(r.name)} <span class="badge">${escapeHtml(r.batch)}</span></strong>
              <div class="muted small">${escapeHtml(r.fromDate)}${r.toDate !== r.fromDate ? " → " + escapeHtml(r.toDate) : ""} • ${escapeHtml(r.reason)}</div>
            </div>
            <div class="row-tight">
              <span class="badge ${cls}">${escapeHtml(r.status)}</span>
              ${r.status === "pending" && rt.canMark ? `
                <button type="button" class="secondary btn-sm" data-leave-act="approve" data-id="${escapeHtml(r.id)}">Approve</button>
                <button type="button" class="danger btn-sm" data-leave-act="reject" data-id="${escapeHtml(r.id)}">Reject</button>
              ` : ""}
            </div>
          </div>`;
        }).join("")
      : `<div class="muted">No leave requests yet.</div>`;
  }
}

if ($("staffLeaveList")) {
  $("staffLeaveList").onclick = async (e) => {
    const btn = e.target.closest("button[data-leave-act]");
    if (!btn) return;
    const rt = attRights();
    if (!rt.canMark) return;
    const id = btn.dataset.id;
    const req = cachedLeaveRequests[id];
    if (!req) return;
    const act = btn.dataset.leaveAct;

    if (act === "approve") {
      const dates = enumerateDates(req.fromDate, req.toDate || req.fromDate);
      const updates = {
        [`leaveRequests/${id}/status`]: "approved",
        [`leaveRequests/${id}/reviewedBy`]: currentSession.name,
        [`leaveRequests/${id}/reviewedAt`]: new Date().toISOString()
      };
      dates.forEach((dk) => {
        if (!cachedHolidays[dk]) {
          updates[`attendanceCalendar/${req.stuKey}/${dk}`] = "L";
        }
      });
      await update(ref(db), updates);
      await recalcAndSaveAttendanceSummary(req.stuKey, req.name, req.batch);
      toast(`Approved leave for ${req.name} (${dates.length} days marked L).`, "ok");
    } else if (act === "reject") {
      await update(ref(db, `leaveRequests/${id}`), {
        status: "rejected",
        reviewedBy: currentSession.name,
        reviewedAt: new Date().toISOString()
      });
      toast(`Rejected leave request.`, "ok");
    }
  };
}

/* --------------------------------------------------------------------------
   15. Notices View & Publishing
   -------------------------------------------------------------------------- */
function renderNoticesView() {
  const sess = currentSession || {};
  const staff = isStaffOrAdmin();
  const adm = isAdmin();

  const approved = cachedNoticesAll.filter((n) =>
    n.status !== "pending" && (staff || n.target === "All" || n.target === sess.batch)
  );
  if ($("noticeCountBadge")) $("noticeCountBadge").textContent = String(approved.length);

  if ($("noticesList")) {
    $("noticesList").innerHTML = approved.length
      ? approved.map((n) => `
          <div class="notice-item">
            <div class="row-tight" style="justify-content:space-between;">
              <div>
                <span class="badge">${escapeHtml(n.target)}</span>
                <strong style="margin-left:6px;">${escapeHtml(n.title)}</strong>
              </div>
              ${adm ? `<button type="button" class="danger btn-sm" data-act="delete-approved" data-id="${escapeHtml(n.id)}">Delete</button>` : ""}
            </div>
            <div class="muted small" style="margin-top:3px;">${escapeHtml(n.time || "")}${n.author ? " • " + escapeHtml(n.author) : ""}</div>
            <p style="margin:6px 0 0; white-space:pre-line;">${escapeHtml(n.body)}</p>
          </div>
        `).join("")
      : `<div class="muted">ഈ ബാച്ചിന് പുതിയ നോട്ടീസുകൾ ഇല്ല.</div>`;
  }

  const pendEl = $("pendingNoticesList");
  if (!pendEl) return;
  let pend = [];
  if (adm) pend = cachedNoticesAll.filter((n) => n.status === "pending");
  else if (sess.isTeacher) pend = cachedNoticesAll.filter((n) => n.status === "pending" && n.author === sess.name);

  pendEl.innerHTML = pend.length
    ? `<h4>${adm ? "അംഗീകാരം കാത്തിരിക്കുന്ന നോട്ടീസുകൾ" : "ഞാൻ അയച്ചത് (അഡ്മിൻ അംഗീകാരം കാത്ത്)"}</h4>` +
      pend.map((n) => `
        <div class="notice-item pending">
          <div class="row-tight">
            <span class="badge">${escapeHtml(n.target)}</span>
            <span class="badge amber">Pending</span>
            <strong>${escapeHtml(n.title)}</strong>
          </div>
          <div class="muted small" style="margin-top:3px;">${escapeHtml(n.time || "")}${n.author ? " • " + escapeHtml(n.author) : ""}</div>
          <p style="margin:6px 0 0; white-space:pre-line;">${escapeHtml(n.body)}</p>
          ${adm ? `
            <div class="row-tight" style="margin-top:8px;">
              <button type="button" class="secondary btn-sm" data-act="approve" data-id="${escapeHtml(n.id)}">Approve</button>
              <button type="button" class="outline btn-sm" data-act="edit" data-id="${escapeHtml(n.id)}">Edit</button>
              <button type="button" class="danger btn-sm" data-act="delete" data-id="${escapeHtml(n.id)}">Delete</button>
            </div>
          ` : ""}
        </div>
      `).join("")
    : "";
}

$("teacherPostNoticeBtn").onclick = async () => {
  const target = $("teacherNoticeTarget").value;
  const title = $("teacherNoticeTitle").value.trim();
  const body = $("teacherNoticeBody").value.trim();
  if (!title || !body) {
    setMsg("teacherNoticeMsg", "Title-ഉം വിവരങ്ങളും നൽകുക.", "err");
    return;
  }
  const adm = isAdmin();
  await push(ref(db, "notices"), {
    target,
    title,
    body,
    author: adm ? "Admin" : (currentSession?.name || "Teacher"),
    status: adm ? "approved" : "pending",
    time: new Date().toLocaleString("en-IN"),
    createdAt: new Date().toISOString()
  });
  $("teacherNoticeTitle").value = "";
  $("teacherNoticeBody").value = "";
  setMsg("teacherNoticeMsg", adm ? "നോട്ടീസ് പ്രസിദ്ധീകരിച്ചു!" : "അഡ്മിൻ അംഗീകാരത്തിന് അയച്ചു.", "ok");
  toast(adm ? "Notice published!" : "Sent for admin approval.", "ok");
};

$("postNoticeBtn").onclick = async () => {
  if (!isAdmin()) return;
  const title = $("noticeTitle").value.trim();
  const body = $("noticeBody").value.trim();
  if (!title || !body) return toast("Title-ഉം Details-ഉം നൽകുക.", "err");
  await push(ref(db, "notices"), {
    target: $("noticeTarget").value,
    title,
    body,
    author: "Admin",
    status: "approved",
    time: new Date().toLocaleString("en-IN"),
    createdAt: new Date().toISOString()
  });
  $("noticeTitle").value = "";
  $("noticeBody").value = "";
  toast("Notice published!", "ok");
};

$("noticesList").onclick = async (e) => {
  const btn = e.target.closest("button[data-act='delete-approved']");
  if (!btn || !isAdmin()) return;
  if (!confirm("ഈ നോട്ടീസ് ഒഴിവാക്കണോ?")) return;
  await set(ref(db, `notices/${btn.dataset.id}`), null);
  toast("Notice deleted.", "ok");
};

$("pendingNoticesList").onclick = async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn || !isAdmin()) return;
  const id = btn.dataset.id;
  const item = cachedNoticesAll.find((n) => n.id === id);
  if (!item) return;
  if (btn.dataset.act === "approve") {
    await update(ref(db, `notices/${id}`), { status: "approved", approvedAt: new Date().toLocaleString("en-IN") });
    toast("Notice approved & published!", "ok");
  } else if (btn.dataset.act === "edit") {
    const t = prompt("Title", item.title);
    if (t === null) return;
    const b = prompt("Details", item.body);
    if (b === null) return;
    await update(ref(db, `notices/${id}`), { title: t.trim(), body: b.trim() });
    toast("Notice updated.", "ok");
  } else if (btn.dataset.act === "delete") {
    if (!confirm("ഈ നോട്ടീസ് ഒഴിവാക്കണോ?")) return;
    await set(ref(db, `notices/${id}`), null);
    toast("Notice deleted.", "ok");
  }
};

/* --------------------------------------------------------------------------
   16. Structured Timetable Grid
   -------------------------------------------------------------------------- */
function renderTimetableGrid() {
  const wrap = $("ttGridWrap");
  if (!wrap) return;
  const adm = isAdmin();
  const data = (cachedTimetableGrid && cachedTimetableGrid[activeTtBatch]) || {};

  let html = `<table><thead><tr><th>Day</th>`;
  for (let p = 1; p <= TT_PERIODS; p++) html += `<th>Period ${p}</th>`;
  html += `</tr></thead><tbody>`;

  TT_DAYS.forEach((day) => {
    html += `<tr><td><strong>${day}</strong></td>`;
    for (let p = 1; p <= TT_PERIODS; p++) {
      const val = (data[day] && data[day][`p${p}`]) || "";
      if (adm) {
        html += `<td><input class="tt-cell-input" data-ttday="${day}" data-ttp="p${p}" value="${escapeHtml(val)}" placeholder="Subject" /></td>`;
      } else {
        html += `<td>${val ? escapeHtml(val) : `<span class="muted">—</span>`}</td>`;
      }
    }
    html += `</tr>`;
  });
  html += `</tbody></table>`;
  wrap.innerHTML = html;
  wrap.querySelectorAll(".tt-cell-input").forEach((inp) => {
    inp.addEventListener("input", () => dirtyEditors.add("ttGrid"));
  });
}

if ($("saveTtGridBtn")) {
  $("saveTtGridBtn").onclick = async () => {
    if (!isAdmin()) return;
    const payload = {};
    document.querySelectorAll("#ttGridWrap .tt-cell-input").forEach((inp) => {
      const day = inp.dataset.ttday;
      const p = inp.dataset.ttp;
      if (!payload[day]) payload[day] = {};
      payload[day][p] = inp.value.trim();
    });
    await set(ref(db, `settings/timetableGrid/${activeTtBatch}`), payload);
    dirtyEditors.delete("ttGrid");
    setMsg("ttGridMsg", `${activeTtBatch} ടൈംടേബിൾ സേവ് ചെയ്തു!`, "ok");
    toast(`${activeTtBatch} timetable saved!`, "ok");
  };
}

/* --------------------------------------------------------------------------
   17. Study Materials / Syllabus
   -------------------------------------------------------------------------- */
function renderMaterials() {
  const wrap = $("materialsList");
  if (!wrap) return;
  const filter = $("matFilterBatch")?.value || "ALL";
  const staff = isStaffOrAdmin();
  const entries = Object.entries(cachedMaterials || {})
    .filter(([, m]) => m && (filter === "ALL" || m.batch === "All" || m.batch === filter))
    .reverse();

  if (!entries.length) {
    wrap.innerHTML = `<div class="muted">ഈ ഫിൽറ്ററിൽ സ്റ്റഡി മെറ്റീരിയലുകൾ ഇതുവരെ ഇല്ല.</div>`;
    return;
  }

  wrap.innerHTML = entries.map(([id, m]) => {
    const link = safeUrl(m.link);
    return `<div class="material-card">
      <div style="flex:1; min-width:180px;">
        <div class="row-tight" style="margin-bottom:4px;">
          <span class="badge">${escapeHtml(m.batch || "All")}</span>
          <span class="badge cat">${escapeHtml(m.type || "Notes")}</span>
          ${m.semester ? `<span class="muted small">${escapeHtml(m.semester)}</span>` : ""}
        </div>
        <strong>${escapeHtml(m.title)}</strong>
        <div class="muted small">${escapeHtml(m.addedBy || "")} • ${escapeHtml(formatShortTime(m.createdAt))}</div>
      </div>
      <div class="row-tight">
        ${link ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;"><button type="button" class="secondary btn-sm">Open ↗</button></a>` : ""}
        ${staff ? `<button type="button" class="danger btn-sm" data-del-mat="${escapeHtml(id)}">Delete</button>` : ""}
      </div>
    </div>`;
  }).join("");
}

if ($("matFilterBatch")) $("matFilterBatch").onchange = renderMaterials;
if ($("addMaterialBtn")) {
  $("addMaterialBtn").onclick = async () => {
    if (!isStaffOrAdmin()) return;
    const title = $("matTitle").value.trim();
    const link = safeUrl($("matLink").value.trim());
    if (!title || !link) {
      setMsg("matMsg", "Title-ഉം https:// ലിങ്കും നൽകുക.", "err");
      return;
    }
    await push(ref(db, "materials"), {
      batch: $("matBatch").value,
      type: $("matType").value,
      title,
      semester: $("matSem").value.trim(),
      link,
      addedBy: currentSession.name,
      createdAt: new Date().toISOString()
    });
    $("matTitle").value = "";
    $("matSem").value = "";
    $("matLink").value = "";
    setMsg("matMsg", "മെറ്റീരിയൽ ചേർത്തു!", "ok");
    toast("Study material added!", "ok");
  };
}
if ($("materialsList")) {
  $("materialsList").onclick = async (e) => {
    const btn = e.target.closest("button[data-del-mat]");
    if (!btn || !isStaffOrAdmin()) return;
    if (!confirm("ഈ മെറ്റീരിയൽ ഒഴിവാക്കണോ?")) return;
    await set(ref(db, `materials/${btn.dataset.delMat}`), null);
    toast("Material deleted.", "ok");
  };
}

/* --------------------------------------------------------------------------
   18. Fees Tracker & 3D Thermal Billing Machine Receipt
   -------------------------------------------------------------------------- */
const DEFAULT_FEE_ITEMS = [
  { label: "Admission Fee", amount: "" },
  { label: "Semester / Tuition Fee", amount: "" },
  { label: "Exam Fee", amount: "" }
];

let feeBuilderItems = DEFAULT_FEE_ITEMS.map((it) => ({ ...it }));

function formatINR(num) {
  const n = Number(num || 0);
  if (Number.isNaN(n)) return "0";
  return n.toLocaleString("en-IN", { maximumFractionDigits: 2 });
}

function getBuilderTotal() {
  return feeBuilderItems.reduce((sum, it) => {
    const val = Number(it.amount);
    return sum + (val > 0 && !Number.isNaN(val) ? val : 0);
  }, 0);
}

function generateReceiptNo() {
  const year = new Date().getFullYear();
  const count = Object.keys(cachedFeeRecords || {}).length + 1;
  return `SAC-${year}-${String(count).padStart(3, "0")}`;
}

function syncFeePaidDefault() {
  const status = $("feeStatus")?.value || "Paid";
  const paidEl = $("feePaidAmount");
  if (!paidEl) return;
  const total = getBuilderTotal();
  if (status === "Paid") paidEl.value = total > 0 ? String(total) : "";
  else if (status === "Pending") paidEl.value = "0";
}

function renderFeeItemsBuilder() {
  const wrap = $("feeItemsBuilder");
  const totalEl = $("feeTotalCalc");
  if (!wrap) return;

  wrap.innerHTML = "";
  feeBuilderItems.forEach((it, idx) => {
    const row = document.createElement("div");
    row.className = "fee-item-edit-row";

    const lbl = document.createElement("input");
    lbl.type = "text";
    lbl.placeholder = "Fee Name (e.g. Admission Fee)";
    lbl.value = it.label;
    lbl.oninput = () => {
      feeBuilderItems[idx].label = lbl.value;
    };

    const amt = document.createElement("input");
    amt.type = "number";
    amt.min = "0";
    amt.step = "1";
    amt.placeholder = "₹ Amount";
    amt.value = it.amount;
    amt.oninput = () => {
      feeBuilderItems[idx].amount = amt.value;
      const tot = getBuilderTotal();
      if (totalEl) totalEl.textContent = `₹${formatINR(tot)}`;
      if ($("feeStatus")?.value === "Paid" && $("feePaidAmount")) {
        $("feePaidAmount").value = tot > 0 ? String(tot) : "";
      }
    };

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "danger btn-sm";
    rm.style.padding = "7px 0";
    rm.textContent = "×";
    rm.title = "Remove fee item";
    rm.onclick = () => {
      if (feeBuilderItems.length <= 1) {
        feeBuilderItems = [{ label: "", amount: "" }];
      } else {
        feeBuilderItems.splice(idx, 1);
      }
      renderFeeItemsBuilder();
    };

    row.appendChild(lbl);
    row.appendChild(amt);
    row.appendChild(rm);
    wrap.appendChild(row);
  });

  const total = getBuilderTotal();
  if (totalEl) totalEl.textContent = `₹${formatINR(total)}`;
}

function buildThermalReceiptHTML(rec, options = {}) {
  const isPreview = Boolean(options.isPreview);
  const logoSrc = $("headerLogoImg")?.getAttribute("src") || DEFAULT_LOGO_SRC;
  const status = rec.status || "Paid";
  const statusKey = status === "Paid" ? "paid" : (status === "Partial" ? "partial" : "pending");
  const statusLabel = status === "Paid"
    ? "PAYMENT SUCCESSFUL"
    : (status === "Partial" ? "PARTIAL PAYMENT" : "FEE PENDING");

  const items = Array.isArray(rec.items) && rec.items.length
    ? rec.items.filter((i) => i && i.label && Number(i.amount) > 0)
    : [{ label: "College Fee", amount: Number(rec.amount || 0) }];

  const total = rec.totalAmount !== undefined && rec.totalAmount !== ""
    ? Number(rec.totalAmount)
    : items.reduce((s, i) => s + Number(i.amount || 0), 0);

  const paid = rec.paidAmount !== undefined && rec.paidAmount !== ""
    ? Number(rec.paidAmount)
    : (status === "Paid" ? total : 0);

  const balance = Math.max(0, total - paid);
  const heroAmount = status === "Paid" ? paid : (status === "Partial" ? paid : total);
  const displayDate = rec.dueDate || todayDateStr();
  const method = rec.method || "UPI";
  const receiptNo = rec.receiptNo || "SAC-2026-001";

  return `
    <div class="printer-stage">
      ${isPreview ? `<div class="rcpt-test-ribbon">TEST PREVIEW — Not saved to database yet</div>` : ""}
      <div class="printer-body" aria-hidden="true">
        <div class="printer-slot-recess"></div>
      </div>
      <div class="printer-feed-mask">
        <div class="printer-paper">
          <div class="rcpt-top">
            <div>
              <div class="rcpt-status-label ${statusKey}">${escapeHtml(statusLabel)}</div>
              <div class="rcpt-hero-amount">₹${escapeHtml(formatINR(heroAmount))}</div>
              <div class="rcpt-submeta">${escapeHtml(displayDate)} • ${escapeHtml(method)} (${escapeHtml(status.toUpperCase())})</div>
            </div>
            <div class="rcpt-logo-ring">
              <img src="${escapeHtml(logoSrc)}" alt="Safa Arabic College" />
            </div>
          </div>

          <div class="rcpt-college-strip">
            <strong>SAFA ARABIC COLLEGE</strong>
            Affiliated to University of Calicut<br />
            Pookkattiri, Valanchery, Malappuram
          </div>

          <div class="rcpt-meta-grid">
            <div class="rcpt-kv"><span>Receipt No.</span><strong>${escapeHtml(receiptNo)}</strong></div>
            <div class="rcpt-kv"><span>Student Name</span><strong>${escapeHtml(rec.name || "Student")}</strong></div>
            <div class="rcpt-kv"><span>Batch</span><strong>${escapeHtml(rec.batch || "—")}</strong></div>
            ${rec.semester ? `<div class="rcpt-kv"><span>Semester</span><strong>${escapeHtml(rec.semester)}</strong></div>` : ""}
          </div>

          <div class="rcpt-items">
            ${items.map((it) => `
              <div class="rcpt-item-row">
                <span>${escapeHtml(it.label)}</span>
                <span>₹${escapeHtml(formatINR(it.amount))}</span>
              </div>
            `).join("")}
          </div>

          <div class="rcpt-totals">
            <div class="rcpt-total-row">
              <span>Total Fee</span>
              <span>₹${escapeHtml(formatINR(total))}</span>
            </div>
            ${status !== "Paid" ? `
              <div class="rcpt-total-row">
                <span>Paid</span>
                <span>₹${escapeHtml(formatINR(paid))}</span>
              </div>
            ` : ""}
            <div class="rcpt-grand-total ${status === "Paid" ? "" : "pending"}">
              <span>${status === "Paid" ? "TOTAL PAID" : "BALANCE DUE"}</span>
              <span>₹${escapeHtml(formatINR(status === "Paid" ? paid : balance))}</span>
            </div>
          </div>

          ${rec.note ? `<div style="margin-top:8px; font-size:11.5px; color:#554f40; text-align:center;">${escapeHtml(rec.note)}</div>` : ""}
          <div class="rcpt-footer-msg">
            THANK YOU • OFFICIAL FEE RECEIPT
          </div>
        </div>
      </div>

      <div class="rcpt-actions">
        <button type="button" class="outline btn-sm" data-rcpt-act="replay">↻ Replay Print</button>
        <button type="button" class="secondary btn-sm" data-rcpt-act="print">🖨️ Print / Save PDF</button>
        ${options.showClose ? `<button type="button" class="outline btn-sm" data-rcpt-act="close">✕ Close</button>` : ""}
      </div>
    </div>
  `;
}

function wireReceiptActionButtons(container) {
  if (!container) return;
  container.onclick = (e) => {
    const btn = e.target.closest("button[data-rcpt-act]");
    if (!btn) return;
    const act = btn.dataset.rcptAct;
    if (act === "replay") {
      const paper = container.querySelector(".printer-paper");
      if (paper) {
        paper.style.animation = "none";
        void paper.offsetWidth; // trigger reflow to restart print animation
        paper.style.animation = "";
      }
    } else if (act === "print") {
      window.print();
    } else if (act === "close") {
      container.classList.add("hidden");
      container.innerHTML = "";
    }
  };
}

function showAdminReceiptPreview(rec, isPreview = false) {
  const box = $("adminReceiptPreviewBox");
  if (!box) return;
  box.innerHTML = buildThermalReceiptHTML(rec, { isPreview, showClose: true });
  box.classList.remove("hidden");
  wireReceiptActionButtons(box);
  box.scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderFees() {
  const myBox = $("myFeeStatusBox");
  const allWrap = $("allFeeRecordsList");

  if (myBox && currentSession && !isStaffOrAdmin()) {
    const myKey = currentSession.userKey || "";
    const rec = cachedFeeRecords[myKey];
    if (!rec) {
      myBox.innerHTML = `<div class="notice-item">നിങ്ങളുടെ വ്യക്തിഗത ഫീസ് രസീത് ഇതുവരെ ചേർത്തിട്ടില്ല.</div>`;
    } else {
      myBox.innerHTML = buildThermalReceiptHTML(
        { name: currentSession.name, batch: currentSession.batch, ...rec },
        { isPreview: false, showClose: false }
      );
      wireReceiptActionButtons(myBox);
    }
  }

  if (allWrap && isAdmin()) {
    const entries = Object.entries(cachedFeeRecords || {});
    allWrap.innerHTML = entries.length
      ? entries.map(([k, r]) => {
          const cls = r.status === "Paid" ? "ok" : (r.status === "Partial" ? "amber" : "warn");
          const tot = r.totalAmount !== undefined && r.totalAmount !== "" ? r.totalAmount : (r.amount || 0);
          return `<div class="list-row">
            <div style="flex:1; min-width:170px;">
              <strong>${escapeHtml(r.name || k)}</strong> <span class="badge">${escapeHtml(r.batch || "")}</span>
              ${r.semester ? `<span class="muted small"> • ${escapeHtml(r.semester)}</span>` : ""}
              <div class="muted small">
                ₹${escapeHtml(formatINR(tot))}
                ${r.receiptNo ? " • " + escapeHtml(r.receiptNo) : ""}
                ${r.dueDate ? " • " + escapeHtml(r.dueDate) : ""}
              </div>
            </div>
            <div class="row-tight">
              <span class="badge ${cls}">${escapeHtml(r.status)}</span>
              <button type="button" class="outline btn-sm" data-view-fee="${escapeHtml(k)}">Receipt</button>
              <button type="button" class="secondary btn-sm" data-edit-fee="${escapeHtml(k)}">Edit</button>
              <button type="button" class="danger btn-sm" data-del-fee="${escapeHtml(k)}">Delete</button>
            </div>
          </div>`;
        }).join("")
      : `<div class="muted small">No individual fee records yet.</div>`;
  }
}

function collectFeeFormRecord() {
  const batch = $("feeBatch")?.value || "F1";
  const name = $("feeStuName")?.value.trim() || "Student Name";
  const semester = $("feeSemester")?.value || "Fourth Semester";
  const status = $("feeStatus")?.value || "Paid";
  const method = $("feeMethod")?.value || "UPI";
  const receiptNo = $("feeReceiptNo")?.value.trim() || generateReceiptNo();
  const dueDate = $("feeDueDate")?.value || todayDateStr();
  const note = $("feeNote")?.value.trim() || "";

  const items = feeBuilderItems
    .map((it) => ({ label: String(it.label || "").trim(), amount: Number(it.amount || 0) }))
    .filter((it) => it.label && it.amount > 0 && !Number.isNaN(it.amount));

  const totalAmount = items.reduce((s, it) => s + it.amount, 0);
  const rawPaid = $("feePaidAmount")?.value;
  let paidAmount = rawPaid !== "" && rawPaid !== undefined ? Number(rawPaid) : (status === "Paid" ? totalAmount : 0);
  if (Number.isNaN(paidAmount) || paidAmount < 0) paidAmount = 0;

  return {
    name,
    batch,
    semester,
    status,
    method,
    receiptNo,
    dueDate,
    note,
    items,
    totalAmount,
    paidAmount,
    amount: status === "Paid" ? String(paidAmount) : String(Math.max(0, totalAmount - paidAmount))
  };
}

function resetFeeForm() {
  if ($("feeStuName")) $("feeStuName").value = "";
  if ($("feeReceiptNo")) $("feeReceiptNo").value = "";
  if ($("feeDueDate")) $("feeDueDate").value = todayDateStr();
  if ($("feePaidAmount")) $("feePaidAmount").value = "";
  if ($("feeNote")) $("feeNote").value = "";
  if ($("feeStatus")) $("feeStatus").value = "Paid";
  feeBuilderItems = DEFAULT_FEE_ITEMS.map((it) => ({ ...it }));
  renderFeeItemsBuilder();
}

renderFeeItemsBuilder();
if ($("feeDueDate") && !$("feeDueDate").value) $("feeDueDate").value = todayDateStr();
if ($("addFeeItemRowBtn")) {
  $("addFeeItemRowBtn").onclick = () => {
    feeBuilderItems.push({ label: "", amount: "" });
    renderFeeItemsBuilder();
  };
}
if ($("feeStatus")) $("feeStatus").onchange = syncFeePaidDefault;
if ($("clearFeeFormBtn")) $("clearFeeFormBtn").onclick = resetFeeForm;

if ($("previewFeeReceiptBtn")) {
  $("previewFeeReceiptBtn").onclick = () => {
    const rec = collectFeeFormRecord();
    if (!rec.items.length) {
      rec.items = [
        { label: "Admission Fee", amount: 1500 },
        { label: "Semester / Tuition Fee", amount: 4000 },
        { label: "Exam Fee", amount: 1000 }
      ];
      rec.totalAmount = 6500;
      rec.paidAmount = rec.status === "Pending" ? 0 : (rec.status === "Partial" ? 3000 : 6500);
    }
    showAdminReceiptPreview(rec, true);
    toast("Test receipt printing! (Not saved to database)");
  };
}

if ($("saveFeeRecordBtn")) {
  $("saveFeeRecordBtn").onclick = async () => {
    if (!isAdmin()) {
      setMsg("feeRecordMsg", "ഫീസ് സേവ് ചെയ്യാൻ Admin ആയി ലോഗിൻ ചെയ്യണം.", "err");
      toast("Admin login required.", "err");
      return;
    }
    const rawName = $("feeStuName").value.trim();
    if (!rawName) {
      setMsg("feeRecordMsg", "മുകളിൽ Student Name നൽകുക.", "err");
      toast("Student Name നൽകുക.", "err");
      $("feeStuName")?.focus();
      return;
    }
    const rec = collectFeeFormRecord();
    if (!rec.items.length) {
      setMsg("feeRecordMsg", "കുറഞ്ഞത് ഒരു Fee Item-ഉം തുകയും (₹) നൽകുക.", "err");
      toast("കുറഞ്ഞത് ഒരു Fee Item-ഉം തുകയും നൽകുക.", "err");
      return;
    }
    const btn = $("saveFeeRecordBtn");
    btn.disabled = true;
    setMsg("feeRecordMsg", "സേവ് ചെയ്യുന്നു...");
    try {
      const stuKey = await resolveStudentKeyForUI(rec.batch, rawName);
      const payload = { ...rec, name: rawName, updatedAt: new Date().toISOString() };
      await set(ref(db, `feeRecords/${stuKey}`), payload);
      setMsg("feeRecordMsg", "ഫീസ് രസീത് സേവ് ചെയ്തു! താഴെ നിന്ന് എപ്പോൾ വേണമെങ്കിലും Edit / Delete ചെയ്യാം.", "ok");
      toast("Fee receipt saved!", "ok");
      showAdminReceiptPreview(payload, false);
      resetFeeForm();
    } catch (err) {
      const code = err?.code || "";
      const msg = code === "PERMISSION_DENIED" || String(err?.message || "").includes("permission_denied")
        ? "Firebase Rules Error (PERMISSION_DENIED): Firebase Console → Safa-Arabic-edu-hub → Realtime Database → Rules-ൽ പുതിയ feeRecords റൂൾ Publish ചെയ്തിട്ടുണ്ടോ എന്ന് ഉറപ്പാക്കുക."
        : ("സേവ് ചെയ്യാനായില്ല: " + (err?.message || "വീണ്ടും ശ്രമിക്കുക."));
      setMsg("feeRecordMsg", msg, "err");
      toast("Save failed: " + (code || "Check Firebase Rules"), "err");
    } finally {
      btn.disabled = false;
    }
  };
}

if ($("allFeeRecordsList")) {
  $("allFeeRecordsList").onclick = async (e) => {
    if (!isAdmin()) return;
    const viewBtn = e.target.closest("button[data-view-fee]");
    if (viewBtn) {
      const rec = cachedFeeRecords[viewBtn.dataset.viewFee];
      if (rec) showAdminReceiptPreview(rec, false);
      return;
    }
    const editBtn = e.target.closest("button[data-edit-fee]");
    if (editBtn) {
      const rec = cachedFeeRecords[editBtn.dataset.editFee];
      if (!rec) return;
      if ($("feeBatch")) $("feeBatch").value = rec.batch || "F1";
      if ($("feeStuName")) $("feeStuName").value = rec.name || "";
      if ($("feeSemester") && rec.semester) $("feeSemester").value = rec.semester;
      if ($("feeStatus")) $("feeStatus").value = rec.status || "Paid";
      if ($("feeMethod") && rec.method) $("feeMethod").value = rec.method;
      if ($("feeReceiptNo")) $("feeReceiptNo").value = rec.receiptNo || "";
      if ($("feeDueDate")) $("feeDueDate").value = rec.dueDate || todayDateStr();
      if ($("feePaidAmount")) $("feePaidAmount").value = rec.paidAmount !== undefined ? String(rec.paidAmount) : "";
      if ($("feeNote")) $("feeNote").value = rec.note || "";
      feeBuilderItems = Array.isArray(rec.items) && rec.items.length
        ? rec.items.map((it) => ({ label: it.label || "", amount: it.amount !== undefined ? String(it.amount) : "" }))
        : [{ label: "College Fee", amount: String(rec.totalAmount || rec.amount || "") }];
      renderFeeItemsBuilder();
      $("feeAdminBox")?.scrollIntoView({ behavior: "smooth", block: "start" });
      toast(`Loaded ${rec.name}'s fee record for editing.`);
      return;
    }
    const delBtn = e.target.closest("button[data-del-fee]");
    if (delBtn) {
      const rec = cachedFeeRecords[delBtn.dataset.delFee];
      if (!confirm(`Delete fee receipt for "${rec?.name || "this student"}"?`)) return;
      try {
        await set(ref(db, `feeRecords/${delBtn.dataset.delFee}`), null);
        toast("Fee record deleted.", "ok");
      } catch (err) {
        toast("Delete failed: " + (err?.message || "Permission denied"), "err");
      }
    }
  };
}

/* --------------------------------------------------------------------------
   19. Internal Marks
   -------------------------------------------------------------------------- */
function renderInternalMarks() {
  const wrap = $("internalMarksView");
  if (!wrap) return;
  const staff = isStaffOrAdmin();
  const myKey = currentSession?.userKey || "";

  const rows = [];
  Object.entries(cachedInternalMarks || {}).forEach(([stuKey, stuObj]) => {
    if (!staff && stuKey !== myKey) return;
    Object.entries(stuObj || {}).forEach(([id, m]) => {
      if (m && typeof m === "object") rows.push({ stuKey, id, ...m });
    });
  });

  if (!rows.length) {
    wrap.innerHTML = `<div class="muted">ഇതുവരെ ഇന്റേണൽ മാർക്കുകൾ ചേർത്തിട്ടില്ല.</div>`;
    return;
  }

  wrap.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>${staff ? "<th>Student</th><th>Batch</th>" : ""}<th>Semester</th><th>Subject</th><th>Mark</th>${staff ? "<th></th>" : ""}</tr>
        </thead>
        <tbody>
          ${rows.map((r) => `<tr>
            ${staff ? `<td>${escapeHtml(r.name || r.stuKey)}</td><td><span class="badge">${escapeHtml(r.batch || "")}</span></td>` : ""}
            <td>${escapeHtml(r.semester || "—")}</td>
            <td>${escapeHtml(r.subject || "")}</td>
            <td><strong>${escapeHtml(r.mark)} / ${escapeHtml(r.maxMark)}</strong></td>
            ${staff ? `<td><button type="button" class="danger btn-sm" data-del-mark="${escapeHtml(r.stuKey)}|${escapeHtml(r.id)}">×</button></td>` : ""}
          </tr>`).join("")}
        </tbody>
      </table>
    </div>
  `;
}

if ($("saveMarkBtn")) {
  $("saveMarkBtn").onclick = async () => {
    if (!isStaffOrAdmin()) return;
    const batch = $("markBatch").value;
    const name = $("markStuName").value.trim();
    const subject = $("markSubject").value.trim();
    const mark = Number($("markObtained").value);
    const maxMark = Number($("markMax").value);
    if (!name || !subject || Number.isNaN(mark) || !maxMark || mark < 0 || mark > maxMark) {
      return setMsg("markMsg", "പേര്, വിഷയം, ശരിയായ മാർക്ക് എന്നിവ നൽകുക.", "err");
    }
    const stuKey = await resolveStudentKeyForUI(batch, name);
    await push(ref(db, `internalMarks/${stuKey}`), {
      name,
      batch,
      semester: $("markSem").value.trim(),
      subject,
      mark,
      maxMark,
      addedBy: currentSession.name,
      updatedAt: new Date().toISOString()
    });
    $("markSubject").value = "";
    $("markObtained").value = "";
    setMsg("markMsg", "മാർക്ക് സേവ് ചെയ്തു!", "ok");
    toast("Internal mark saved!", "ok");
  };
}
if ($("internalMarksView")) {
  $("internalMarksView").onclick = async (e) => {
    const btn = e.target.closest("button[data-del-mark]");
    if (!btn || !isStaffOrAdmin()) return;
    const [stuKey, id] = btn.dataset.delMark.split("|");
    await set(ref(db, `internalMarks/${stuKey}/${id}`), null);
    toast("Mark deleted.", "ok");
  };
}

/* --------------------------------------------------------------------------
   20. Teams, Leaderboard & Programs (maxParticipants enforced + self-join!)
   -------------------------------------------------------------------------- */
function renderTeams() {
  const wrap = $("teamsSpace");
  if (!wrap) return;
  wrap.innerHTML = "";
  const myKey = currentSession && !isStaffOrAdmin() ? currentSession.userKey : "";
  const maxScore = Math.max(10, ...DEFAULT_TEAMS.map((t) => Number(cachedTeamPoints[t.id] || 0)));

  DEFAULT_TEAMS.forEach((tm) => {
    const membersObj = (cachedTeams[tm.id] && cachedTeams[tm.id].members) || {};
    const members = Object.entries(membersObj);
    const score = Number(cachedTeamPoints[tm.id] || 0);
    const pct = Math.min(100, Math.round((score / maxScore) * 100));
    const isMember = myKey && Boolean(membersObj[myKey]);

    const card = document.createElement("div");
    card.className = "team-card" + (tm.cls ? " " + tm.cls : "");
    card.innerHTML = `
      <div class="team-head">
        <div>
          <strong style="font-size:15px;">${escapeHtml(tm.name)}</strong>
          <div class="muted small">${escapeHtml(tm.mlName)}</div>
        </div>
        <div class="team-score">${score} <span class="muted small">pts</span></div>
      </div>
      <div class="score-bar-track"><div class="score-bar-fill" style="width:${pct}%"></div></div>
      <div class="row-tight" style="justify-content:space-between; margin-bottom:8px;">
        <span class="badge">${members.length} Members</span>
      </div>
    `;

    if (currentSession && !isStaffOrAdmin()) {
      const joinBtn = document.createElement("button");
      joinBtn.type = "button";
      joinBtn.className = isMember ? "secondary" : "";
      joinBtn.style.marginBottom = "8px";
      joinBtn.textContent = isMember ? "Joined ✓ (ഈ ടീമിലാണ്)" : `Join ${tm.name}`;
      joinBtn.disabled = Boolean(isMember);
      joinBtn.onclick = async () => {
        try {
          const updates = {};
          DEFAULT_TEAMS.forEach((other) => {
            if (other.id !== tm.id) updates[`teams/${other.id}/members/${myKey}`] = null;
          });
          updates[`teams/${tm.id}/members/${myKey}`] = {
            name: currentSession.name,
            batch: currentSession.batch,
            joinedAt: new Date().toISOString()
          };
          await update(ref(db), updates);
          setMsg("teamJoinMsg", `നിങ്ങൾ ${tm.name} ടീമിൽ അംഗമായി!`, "ok");
          toast(`Joined ${tm.name}!`, "ok");
        } catch (err) {
          setMsg("teamJoinMsg", "ടീമിൽ ചേരാനായില്ല: " + (err?.message || ""), "err");
        }
      };
      card.appendChild(joinBtn);
    }

    const list = document.createElement("div");
    list.className = "part-list";
    if (!members.length) {
      list.innerHTML = `<span class="muted small">അംഗങ്ങളെ ഇതുവരെ ചേർത്തിട്ടില്ല.</span>`;
    } else {
      members.forEach(([mKey, m]) => {
        const chip = document.createElement("span");
        chip.className = "part-chip";
        const txt = document.createElement("span");
        txt.textContent = m.batch ? `${m.name} (${m.batch})` : m.name;
        chip.appendChild(txt);
        if (isAdmin()) {
          const rm = document.createElement("button");
          rm.className = "part-del";
          rm.type = "button";
          rm.title = "Remove member";
          rm.textContent = "×";
          rm.onclick = async () => {
            await set(ref(db, `teams/${tm.id}/members/${mKey}`), null);
            toast("Member removed.", "ok");
          };
          chip.appendChild(rm);
        }
        list.appendChild(chip);
      });
    }
    card.appendChild(list);
    wrap.appendChild(card);
  });
}

function renderPrograms() {
  const entries = Object.entries(cachedPrograms || {});
  const listEl = $("programsList");
  const sumEl = $("programsSummary");
  const selEl = $("partProgSelect");
  const winSel = $("winProgSelect");

  let totalParticipants = 0;
  entries.forEach(([, p]) => {
    totalParticipants += Object.keys(p.participants || {}).length;
  });

  if (sumEl) {
    sumEl.innerHTML = `
      <div class="stat-box"><div class="stat-num">${entries.length}</div><div class="muted small">Programs</div></div>
      <div class="stat-box"><div class="stat-num">${totalParticipants}</div><div class="muted small">Total Participants</div></div>
    `;
  }

  [selEl, winSel].forEach((sel) => {
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = `<option value="">Select Program</option>` +
      entries.map(([id, p]) => `<option value="${escapeHtml(id)}">${escapeHtml(p.title)}</option>`).join("");
    if (prev && cachedPrograms[prev]) sel.value = prev;
  });

  if (!listEl) return;
  if (!entries.length) {
    listEl.innerHTML = `<div class="muted">ഇതുവരെ പ്രോഗ്രാമുകൾ ചേർത്തിട്ടില്ല. Admin Panel വഴി ചേർക്കാം.</div>`;
    return;
  }

  const myKey = currentSession && !isStaffOrAdmin() ? currentSession.userKey : "";
  listEl.innerHTML = "";
  entries.forEach(([pid, p]) => {
    const parts = Object.entries(p.participants || {});
    const max = Number(p.maxParticipants || 0);
    const isFull = max > 0 && parts.length >= max;
    const alreadyJoined = myKey && parts.some(([, pr]) => pr.stuKey === myKey || (pr.name === currentSession.name && pr.batch === currentSession.batch));

    const card = document.createElement("div");
    card.className = "prog-card";

    const head = document.createElement("div");
    head.className = "prog-head";
    head.innerHTML = `
      <div>
        <strong style="font-size:15px;">${escapeHtml(p.title)}</strong>
        <div class="prog-meta">
          <span class="badge cat">${escapeHtml(p.category || "General")}</span>
          <span class="badge ${isFull ? "warn" : ""}">${parts.length}${max ? " / " + max : ""} Participants</span>
          ${isFull ? `<span class="badge warn">FULL</span>` : ""}
          ${p.date ? `<span class="muted small">${escapeHtml(p.date)}</span>` : ""}
        </div>
      </div>
    `;

    const actions = document.createElement("div");
    actions.className = "row-tight";
    if (currentSession && !isStaffOrAdmin() && p.allowSelfJoin !== false) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = alreadyJoined ? "outline btn-sm" : "secondary btn-sm";
      btn.disabled = Boolean(alreadyJoined || isFull);
      btn.textContent = alreadyJoined ? "Registered ✓" : (isFull ? "Full" : "Register");
      btn.onclick = async () => {
        if (isFull) return toast("ഈ പ്രോഗ്രാം ഫുൾ ആണ്.", "err");
        await push(ref(db, `programs/${pid}/participants`), {
          name: currentSession.name,
          batch: currentSession.batch,
          stuKey: myKey
        });
        toast(`Registered for ${p.title}!`, "ok");
      };
      actions.appendChild(btn);
    }
    if (isAdmin()) {
      const delBtn = document.createElement("button");
      delBtn.className = "danger btn-sm";
      delBtn.type = "button";
      delBtn.textContent = "Delete";
      delBtn.onclick = async () => {
        if (!confirm(`"${p.title}" ഒഴിവാക്കണോ?`)) return;
        await set(ref(db, `programs/${pid}`), null);
        toast("Program deleted.", "ok");
      };
      actions.appendChild(delBtn);
    }
    head.appendChild(actions);
    card.appendChild(head);

    if (p.winner || p.runnerUp || p.third) {
      const wBox = document.createElement("div");
      wBox.className = "row-tight";
      wBox.style.marginTop = "8px";
      if (p.winner) wBox.innerHTML += `<span class="badge ok">🥇 1st: ${escapeHtml(p.winner)}</span>`;
      if (p.runnerUp) wBox.innerHTML += `<span class="badge amber">🥈 2nd: ${escapeHtml(p.runnerUp)}</span>`;
      if (p.third) wBox.innerHTML += `<span class="badge">🥉 3rd: ${escapeHtml(p.third)}</span>`;
      card.appendChild(wBox);
    }

    const pList = document.createElement("div");
    pList.className = "part-list";
    if (!parts.length) {
      pList.innerHTML = `<span class="muted small">മത്സരാർത്ഥികളെ ഇതുവരെ ചേർത്തിട്ടില്ല.</span>`;
    } else {
      parts.forEach(([partId, pr]) => {
        const chip = document.createElement("span");
        chip.className = "part-chip";
        const txt = document.createElement("span");
        txt.textContent = pr.batch ? `${pr.name} (${pr.batch})` : pr.name;
        chip.appendChild(txt);
        if (isAdmin()) {
          const rm = document.createElement("button");
          rm.className = "part-del";
          rm.type = "button";
          rm.title = "Remove participant";
          rm.textContent = "×";
          rm.onclick = async () => {
            await set(ref(db, `programs/${pid}/participants/${partId}`), null);
            toast("Participant removed.", "ok");
          };
          chip.appendChild(rm);
        }
        pList.appendChild(chip);
      });
    }
    card.appendChild(pList);
    listEl.appendChild(card);
  });
}

/* --------------------------------------------------------------------------
   21. Admin Settings & Editor Handlers
   -------------------------------------------------------------------------- */
function renderStaffAccountsAdmin() {
  const wrap = $("staffAccountsList");
  if (!wrap || !isAdmin()) return;
  const entries = Object.entries(cachedStaffAccounts || {});
  if (!entries.length) {
    wrap.innerHTML = `<div class="muted small">No teacher accounts registered yet.</div>`;
    return;
  }
  wrap.innerHTML = `<h4>Registered Staff Accounts</h4>` + entries.map(([k, s]) => {
    const active = s.approved !== false;
    return `<div class="list-row">
      <div>
        <strong>${escapeHtml(s.name)}</strong>
        <span class="badge teacher">${escapeHtml(s.role || "Teacher")}${s.teacherBatch ? " • " + escapeHtml(s.teacherBatch) : ""}</span>
        <span class="badge ${active ? "ok" : "warn"}">${active ? "Active" : "Blocked"}</span>
      </div>
      <div class="row-tight">
        <button type="button" class="${active ? "outline" : "secondary"} btn-sm" data-staff-toggle="${escapeHtml(k)}" data-next="${active ? "false" : "true"}">${active ? "Block" : "Allow"}</button>
        <button type="button" class="danger btn-sm" data-staff-del="${escapeHtml(k)}">Delete</button>
      </div>
    </div>`;
  }).join("");
}

if ($("staffAccountsList")) {
  $("staffAccountsList").onclick = async (e) => {
    if (!isAdmin()) return;
    const tog = e.target.closest("button[data-staff-toggle]");
    if (tog) {
      await update(ref(db, `staffAccounts/${tog.dataset.staffToggle}`), { approved: tog.dataset.next === "true" });
      toast("Staff access updated!", "ok");
      return;
    }
    const del = e.target.closest("button[data-staff-del]");
    if (del && confirm("Delete this staff account?")) {
      await set(ref(db, `staffAccounts/${del.dataset.staffDel}`), null);
      toast("Staff account deleted.", "ok");
    }
  };
}

// Mark dirty when admin edits textareas so live sync never overwrites typing
[["timetableInput", "timetable"], ["syllabusTabInput", "syllabus"], ["feesTabInput", "fees"]].forEach(([id, key]) => {
  const el = $(id);
  if (el) el.addEventListener("input", () => dirtyEditors.add(key));
});

$("saveTimetableBtn").onclick = async () => {
  if (!isAdmin()) return;
  await set(ref(db, "settings/timetable"), $("timetableInput").value.trim());
  dirtyEditors.delete("timetable");
  setMsg("timetableMsg", "സേവ് ചെയ്തു!", "ok");
  toast("Timetable notes saved!", "ok");
};

$("saveSyllabusBtn").onclick = async () => {
  if (!isAdmin()) return;
  await set(ref(db, "settings/syllabus"), $("syllabusTabInput").value.trim());
  dirtyEditors.delete("syllabus");
  setMsg("syllabusTabMsg", "സേവ് ചെയ്തു!", "ok");
  toast("Syllabus notes saved!", "ok");
};

$("saveFeesBtn").onclick = async () => {
  if (!isAdmin()) return;
  await set(ref(db, "settings/fees"), $("feesTabInput").value.trim());
  dirtyEditors.delete("fees");
  setMsg("feesTabMsg", "സേവ് ചെയ്തു!", "ok");
  toast("Fee info saved!", "ok");
};

$("createTabBtn").onclick = async () => {
  if (!isAdmin()) return;
  const title = $("newTabTitle").value.trim();
  if (!title) return toast("Tab Name നൽകുക.", "err");
  await push(ref(db, "customTabs"), {
    title,
    target: $("newTabTarget").value,
    body: $("newTabBody").value.trim(),
    link: $("newTabLink").value.trim(),
    createdAt: new Date().toISOString()
  });
  $("newTabTitle").value = "";
  $("newTabBody").value = "";
  $("newTabLink").value = "";
  toast(`"${title}" tab created!`, "ok");
};

$("saveResultMetaBtn").onclick = async () => {
  if (!isAdmin()) return;
  await set(ref(db, "resultsMeta"), {
    published: $("resPublished").value === "true",
    url: $("resPortalUrl").value.trim()
  });
  toast("Result status updated!", "ok");
};

$("saveSingleResultBtn").onclick = async () => {
  if (!isAdmin()) return;
  const reg = $("resRegAdmin").value.trim();
  const summary = $("resSummaryAdmin").value.trim();
  if (!reg || !summary) return toast("Register Number-ഉം Summary-ഉം നൽകുക.", "err");
  await set(ref(db, `results/${legacyKeySafe(reg)}`), { reg, summary });
  $("resRegAdmin").value = "";
  $("resSummaryAdmin").value = "";
  toast("Result saved!", "ok");
};

$("checkResultBtn").onclick = async () => {
  const reg = $("resultRegInput").value.trim();
  if (!reg) return;
  const snap = await get(ref(db, `results/${legacyKeySafe(reg)}`));
  $("resultOutput").innerHTML = snap.exists()
    ? `<div class="notice-item"><strong>${escapeHtml(reg)}:</strong> ${escapeHtml(snap.val().summary || "Published")}</div>`
    : `<div class="muted">ഈ രജിസ്റ്റർ നമ്പറിന്റെ വിശദാംശം ഇതുവരെ ചേർത്തിട്ടില്ല. Calicut University Portal വഴി പരിശോധിക്കുക.</div>`;
};

$("addProgramBtn").onclick = async () => {
  if (!isAdmin()) return;
  const title = $("progTitleInput").value.trim();
  if (!title) return toast("Program Name നൽകുക.", "err");
  const maxRaw = $("progMaxInput").value.trim();
  await push(ref(db, "programs"), {
    title,
    category: $("progCategoryInput").value,
    date: $("progDateInput").value.trim(),
    maxParticipants: maxRaw ? Number(maxRaw) : 0,
    allowSelfJoin: Boolean($("progSelfJoinInput")?.checked),
    createdAt: new Date().toISOString()
  });
  $("progTitleInput").value = "";
  $("progDateInput").value = "";
  $("progMaxInput").value = "";
  toast(`Program "${title}" added!`, "ok");
};

$("addParticipantBtn").onclick = async () => {
  if (!isAdmin()) return;
  const pid = $("partProgSelect").value;
  const name = $("partNameInput").value.trim();
  const batch = $("partBatchInput").value.trim();
  if (!pid || !name) return toast("Program-ഉം Participant Name-ഉം നൽകുക.", "err");
  const prog = cachedPrograms[pid];
  if (prog) {
    const count = Object.keys(prog.participants || {}).length;
    const max = Number(prog.maxParticipants || 0);
    if (max > 0 && count >= max) {
      return toast(`ഈ പ്രോഗ്രാമിന്റെ Max Limit (${max}) പൂർത്തിയായി!`, "err");
    }
  }
  await push(ref(db, `programs/${pid}/participants`), { name, batch });
  $("partNameInput").value = "";
  $("partBatchInput").value = "";
  toast(`${name} added to program!`, "ok");
};

if ($("saveWinnersBtn")) {
  $("saveWinnersBtn").onclick = async () => {
    if (!isAdmin()) return;
    const pid = $("winProgSelect").value;
    if (!pid) return toast("Select a program first.", "err");
    await update(ref(db, `programs/${pid}`), {
      winner: $("win1Input").value.trim(),
      runnerUp: $("win2Input").value.trim(),
      third: $("win3Input").value.trim()
    });
    $("win1Input").value = "";
    $("win2Input").value = "";
    $("win3Input").value = "";
    toast("Winners updated!", "ok");
  };
}

if ($("saveTeamScoreBtn")) {
  $("saveTeamScoreBtn").onclick = async () => {
    if (!isAdmin()) return;
    const teamId = $("teamScoreSelect").value;
    const pts = Number($("teamScoreInput").value);
    if (Number.isNaN(pts) || pts < 0) return toast("Enter valid points.", "err");
    await set(ref(db, `teamPoints/${teamId}`), pts);
    toast("Team score updated!", "ok");
  };
}

$("adminAddTeamMemberBtn").onclick = async () => {
  if (!isAdmin()) return;
  const teamId = $("adminTeamSelect").value;
  const name = $("adminTeamMemberName").value.trim();
  const batch = $("adminTeamMemberBatch").value.trim();
  if (!name) return toast("അംഗത്തിന്റെ പേര് നൽകുക.", "err");
  const mKey = await makeEntityKey(batch || "m", name);
  await set(ref(db, `teams/${teamId}/members/${mKey}`), {
    name,
    batch,
    joinedAt: new Date().toISOString()
  });
  $("adminTeamMemberName").value = "";
  $("adminTeamMemberBatch").value = "";
  toast(`${name} added to team!`, "ok");
};

$("saveStaffCodeBtn").onclick = async () => {
  if (!isAdmin()) return;
  const code = $("staffCodeInput").value.trim();
  if (!code || code.length < 4) return toast("കുറഞ്ഞത് 4 അക്ഷരമുള്ള Staff Code നൽകുക.", "err");
  const hash = await createSaltedHash(code);
  await update(ref(db, "settings"), {
    staffCodeHash: hash,
    staffCode: null // remove legacy plaintext code!
  });
  $("staffCodeInput").value = "";
  toast("Staff Invite Code securely saved (hashed)!", "ok");
};

$("saveLogoBtn").onclick = async () => {
  if (!isAdmin()) return;
  const url = safeUrl($("logoUrlInput").value.trim());
  if (!url) return toast("https:// ഉള്ള ശരിയായ ഇമേജ് URL നൽകുക.", "err");
  await set(ref(db, "settings/logoUrl"), url);
  toast("Logo updated!", "ok");
};

$("resetLogoBtn").onclick = async () => {
  if (!isAdmin()) return;
  await set(ref(db, "settings/logoUrl"), "");
  $("logoUrlInput").value = "";
  toast("Default Safa emblem restored!", "ok");
};

$("saveGroupLinkBtn").onclick = async () => {
  if (!isAdmin()) return;
  const url = safeUrl($("arabicGroupLink").value.trim());
  if (!url) return toast("https:// ഉള്ള ശരിയായ ലിങ്ക് നൽകുക.", "err");
  await set(ref(db, "arabicDay/groupLink"), url);
  toast("Group link saved!", "ok");
};

/* --------------------------------------------------------------------------
   22. Firebase Realtime Listeners (Role-Scoped for Student Privacy!)
   -------------------------------------------------------------------------- */
let myAttMarks = {};
let myAttSummary = null;

function renderMyAttendance() {
  if (!currentSession || isStaffOrAdmin()) return;
  renderStudentAttendance(myAttMarks, myAttSummary);
}

function bindListeners() {
  const staff = isStaffOrAdmin();
  const adm = isAdmin();

  // Logo (updates header, login, splash & favicons!)
  onValue(ref(db, "settings/logoUrl"), (snap) => {
    const src = safeUrl(snap.val()) || DEFAULT_LOGO_SRC;
    ["headerLogoImg", "loginLogoImg", "splashLogoImg"].forEach((id) => {
      if ($(id)) $(id).src = src;
    });
    if ($("faviconLink")) $("faviconLink").href = src;
    if ($("appleIconLink")) $("appleIconLink").href = src;
  });

  // Timetable, Syllabus & Fees notes (with dirty-editor guard!)
  onValue(ref(db, "settings/timetable"), (snap) => {
    const txt = snap.val() || "";
    if ($("timetableView")) $("timetableView").textContent = txt.trim() || "ടൈംടേബിൾ ഇതുവരെ ചേർത്തിട്ടില്ല.";
    if ($("timetableInput") && !dirtyEditors.has("timetable")) $("timetableInput").value = txt;
  });
  onValue(ref(db, "settings/syllabus"), (snap) => {
    const txt = snap.val() || "";
    if ($("syllabusTabView")) $("syllabusTabView").textContent = txt.trim() || "Not added yet.";
    if ($("syllabusTabInput") && !dirtyEditors.has("syllabus")) $("syllabusTabInput").value = txt;
  });
  onValue(ref(db, "settings/fees"), (snap) => {
    const txt = snap.val() || "";
    if ($("feesTabView")) $("feesTabView").textContent = txt.trim() || "Not added yet.";
    if ($("feesTabInput") && !dirtyEditors.has("fees")) $("feesTabInput").value = txt;
  });

  // Structured Timetable Grid
  onValue(ref(db, "settings/timetableGrid"), (snap) => {
    cachedTimetableGrid = snap.val() || {};
    if (!dirtyEditors.has("ttGrid")) renderTimetableGrid();
  });

  // Notices + foreground browser notification on newly published notice
  onValue(ref(db, "notices"), (snap) => {
    const prevIds = new Set(cachedNoticesAll.map((n) => n.id));
    const val = snap.val() || {};
    cachedNoticesAll = Object.entries(val).map(([id, n]) => ({ id, ...n })).reverse();
    if (noticesInitialLoaded) {
      const added = cachedNoticesAll.find(
        (n) => !prevIds.has(n.id) && n.status !== "pending" && (staff || n.target === "All" || n.target === currentSession.batch)
      );
      if (added) {
        fireForegroundNotification(`Safa College: ${added.title}`, added.body);
      }
    }
    noticesInitialLoaded = true;
    renderNoticesView();
  });

  // Academic holidays (needed by everyone)
  onValue(ref(db, "academicCalendar"), (snap) => {
    cachedHolidays = snap.val() || {};
    if (staff) {
      renderAdminCalendar();
      renderRollCallList();
    } else {
      renderMyAttendance();
    }
  });

  // Privacy-safe Attendance Listeners!
  if (staff) {
    if (adm) {
      onValue(ref(db, "students"), (snap) => {
        cachedStudentsAll = snap.val() || {};
        refreshAttNameList();
        renderRollCallList();
        // Auto-sync non-sensitive directory entries for teachers (no pinHash!)
        const dirUpdates = {};
        Object.entries(cachedStudentsAll).forEach(([k, s]) => {
          if (s && s.name && s.batch) {
            dirUpdates[`studentDirectory/${k}`] = {
              name: s.name,
              batch: s.batch,
              admissionNo: s.admissionNo || ""
            };
          }
        });
        if (Object.keys(dirUpdates).length) {
          update(ref(db), dirUpdates).catch(() => {});
        }
      });
    } else {
      // Teachers read only studentDirectory (no pinHash exposure!)
      onValue(ref(db, "studentDirectory"), (snap) => {
        cachedStudentsAll = snap.val() || {};
        refreshAttNameList();
        renderRollCallList();
      });
    }
    onValue(ref(db, "attendance"), (snap) => {
      cachedAttendanceAll = snap.val() || {};
      renderStaffAttSummary();
    });
    onValue(ref(db, "attendanceCalendar"), (snap) => {
      cachedAttCal = snap.val() || {};
      renderAdminCalendar();
      renderRollCallList();
    });
    onValue(ref(db, "internalMarks"), (snap) => {
      cachedInternalMarks = snap.val() || {};
      renderInternalMarks();
    });
    onValue(ref(db, "leaveRequests"), (snap) => {
      cachedLeaveRequests = snap.val() || {};
      renderLeaveRequests();
    });
  } else if (currentSession) {
    const myKey = currentSession.userKey;
    onValue(ref(db, `attendance/${myKey}`), (snap) => {
      myAttSummary = snap.val() || null;
      renderMyAttendance();
    });
    onValue(ref(db, `attendanceCalendar/${myKey}`), (snap) => {
      myAttMarks = snap.val() || {};
      renderMyAttendance();
    });
    onValue(ref(db, `internalMarks/${myKey}`), (snap) => {
      cachedInternalMarks = { [myKey]: snap.val() || {} };
      renderInternalMarks();
    });
    onValue(ref(db, `feeRecords/${myKey}`), (snap) => {
      const val = snap.val();
      cachedFeeRecords = val ? { [myKey]: val } : {};
      renderFees();
    });
    onValue(ref(db, "leaveRequests"), (snap) => {
      cachedLeaveRequests = snap.val() || {};
      renderLeaveRequests();
    });
  }

  // Study Materials
  onValue(ref(db, "materials"), (snap) => {
    cachedMaterials = snap.val() || {};
    renderMaterials();
  });

  // Admin full fee records
  if (adm) {
    onValue(ref(db, "feeRecords"), (snap) => {
      cachedFeeRecords = snap.val() || {};
      renderFees();
    });
  }

  // Custom Tabs (injected right inside sidebar!)
  onValue(ref(db, "customTabs"), (snap) => {
    const val = snap.val() || {};
    const entries = Object.entries(val);
    const btnWrap = $("customTabBtns");
    const panelWrap = $("customTabPanels");
    const admList = $("adminCustomTabsList");
    if (!btnWrap || !panelWrap) return;
    btnWrap.innerHTML = "";
    panelWrap.innerHTML = "";

    const visible = entries.filter(([, t]) =>
      staff || t.target === "All" || t.target === currentSession.batch
    );
    visible.forEach(([id, t]) => {
      const tabId = `ctab_${id}`;
      const btn = document.createElement("button");
      btn.className = "tab-btn";
      btn.type = "button";
      btn.dataset.tab = tabId;
      btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h16M4 18h10"/></svg><span>${escapeHtml(t.title || "Custom")}</span>`;
      btnWrap.appendChild(btn);

      const panel = document.createElement("div");
      panel.className = "card tab-panel hidden";
      panel.id = tabId;
      const link = safeUrl(t.link);
      panel.innerHTML = `
        <div class="card-head">
          <h3>${escapeHtml(t.title)}</h3>
          <span class="badge">${escapeHtml(t.target)}</span>
        </div>
        <p style="white-space:pre-line;">${escapeHtml(t.body || "")}</p>
        ${link ? `<p style="margin-top:10px;"><a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Open Link ↗</a></p>` : ""}
      `;
      panelWrap.appendChild(panel);
    });

    if (adm && admList) {
      admList.innerHTML = entries.length
        ? entries.map(([id, t]) => `
            <div class="list-row">
              <div><strong>${escapeHtml(t.title)}</strong> <span class="badge">${escapeHtml(t.target)}</span></div>
              <button type="button" class="danger btn-sm" data-del-ctab="${escapeHtml(id)}">Delete</button>
            </div>
          `).join("")
        : `<div class="muted small">No custom tabs yet.</div>`;
      admList.onclick = async (e) => {
        const b = e.target.closest("button[data-del-ctab]");
        if (!b) return;
        await set(ref(db, `customTabs/${b.dataset.delCtab}`), null);
        toast("Custom tab deleted.", "ok");
      };
    }
  });

  // Results Meta
  onValue(ref(db, "resultsMeta"), (snap) => {
    const meta = snap.val() || { published: false, url: "" };
    const link = safeUrl(meta.url);
    $("resultStatusBox").innerHTML = meta.published
      ? `<strong>Result Published ✓</strong>${link ? ` — <a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Open University Result Portal ↗</a>` : ""}`
      : `<strong>Not Published Yet</strong> — റിസൾട്ട് വരുമ്പോൾ ഇവിടെ അപ്‌ഡേറ്റ് ആകും.`;
    if ($("resPublished")) $("resPublished").value = meta.published ? "true" : "false";
    if ($("resPortalUrl") && !document.activeElement?.isSameNode($("resPortalUrl"))) {
      $("resPortalUrl").value = meta.url || "";
    }
  });

  // Teams & Points & Programs
  onValue(ref(db, "teams"), (snap) => {
    cachedTeams = snap.val() || {};
    renderTeams();
  });
  onValue(ref(db, "teamPoints"), (snap) => {
    cachedTeamPoints = snap.val() || {};
    renderTeams();
  });
  onValue(ref(db, "programs"), (snap) => {
    cachedPrograms = snap.val() || {};
    renderPrograms();
  });
  onValue(ref(db, "arabicDay/groupLink"), (snap) => {
    const link = safeUrl(snap.val());
    $("arabicGroupDisplay").innerHTML = link
      ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Open Program Group / Link ↗</a>`
      : `പ്രോഗ്രാം ഗ്രൂപ്പ് ലിങ്ക് ചേർത്തിട്ടില്ല (Optional).`;
  });

  // Admin-only Logs, Reset Requests & Staff Management
  if (adm) {
    onValue(ref(db, "loginLogs"), (snap) => {
      const logs = Object.values(snap.val() || {}).reverse();
      $("adminSummary").innerHTML = `<strong>Total Logins:</strong> ${logs.length}`;
      $("adminLogsWrap").innerHTML = logs.length
        ? `<table><thead><tr><th>Name</th><th>Role / Batch</th><th>Time</th></tr></thead><tbody>
            ${logs.slice(0, 60).map((l) => `
              <tr>
                <td>${escapeHtml(l.name)}</td>
                <td><span class="badge">${escapeHtml(l.batch)}</span></td>
                <td>${escapeHtml(formatShortTime(l.time))}</td>
              </tr>
            `).join("")}
          </tbody></table>`
        : `<div class="muted" style="padding:10px;">No login logs yet.</div>`;
    });

    onValue(ref(db, "resetRequests"), (rSnap) => {
      const reqs = Object.entries(rSnap.val() || {});
      const wrap = $("adminResetWrap");
      if (!reqs.length) {
        wrap.innerHTML = `<div class="muted">No pending PIN reset requests.</div>`;
        return;
      }
      wrap.innerHTML = "";
      reqs.forEach(([id, r]) => {
        const row = document.createElement("div");
        row.className = "list-row";
        const info = document.createElement("div");
        info.innerHTML = `<strong>${escapeHtml(r.name)}</strong> <span class="badge">${escapeHtml(r.batch)}</span>${r.admissionNo ? ` <span class="muted small">(${escapeHtml(r.admissionNo)})</span>` : ""}`;
        const btns = document.createElement("div");
        btns.className = "row-tight";
        const appBtn = document.createElement("button");
        appBtn.className = "secondary btn-sm";
        appBtn.type = "button";
        appBtn.textContent = "Approve Reset";
        appBtn.onclick = async () => {
          const targetKey = r.stuKey || await makeEntityKey(r.batch, r.name, r.admissionNo);
          const snap = await get(ref(db, `students/${targetKey}`));
          if (!snap.exists()) {
            toast("Student record not found. Deleting invalid request.", "err");
            await set(ref(db, `resetRequests/${id}`), null);
            return;
          }
          await update(ref(db, `students/${targetKey}`), { resetApproved: true });
          await set(ref(db, `resetRequests/${id}`), null);
          toast(`${r.name} can now set a new PIN.`, "ok");
        };
        const delBtn = document.createElement("button");
        delBtn.className = "outline btn-sm";
        delBtn.type = "button";
        delBtn.textContent = "Dismiss";
        delBtn.onclick = async () => set(ref(db, `resetRequests/${id}`), null);
        btns.appendChild(appBtn);
        btns.appendChild(delBtn);
        row.appendChild(info);
        row.appendChild(btns);
        wrap.appendChild(row);
      });
    });

    onValue(ref(db, "staffAccounts"), (snap) => {
      cachedStaffAccounts = snap.val() || {};
      renderStaffAccountsAdmin();
    });
  }
}

/* --------------------------------------------------------------------------
   23. Auto-Restore Session (Strictly validated for Admin via Firebase Auth)
   -------------------------------------------------------------------------- */
const sessionRole = currentSession
  ? (currentSession.isAdmin ? "admin" : (currentSession.isTeacher ? "teacher" : "student"))
  : null;

if (currentSession && currentSession.name && currentSession.batch && sessionRole === (window.APP_ROLE || "student")) {
  if (sessionRole === "admin") {
    const stop = onAuthStateChanged(auth, (user) => {
      stop();
      if (user) showPortal(currentSession);
      else localStorage.removeItem("safa_session");
    });
  } else {
    // Ensure legacy saved student sessions get userKey populated
    (async () => {
      if (!currentSession.userKey && !currentSession.isTeacher) {
        currentSession.userKey = await makeEntityKey(currentSession.batch, currentSession.name, currentSession.admissionNo);
      }
      showPortal(currentSession);
    })();
  }
}
