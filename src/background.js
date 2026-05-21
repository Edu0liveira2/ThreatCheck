"use strict";

const DEFAULT_REPORT = Object.freeze({
  tabId: null,
  url: "",
  title: "",
  rootDomain: "",
  requests: [],
  cookies: [],
  storage: [],
  indexedDB: [],
  fingerprints: [],
  hijacking: [],
  cookieSync: [],
  supercookies: [],
  score: {
    value: 100,
    level: "Baixo risco",
    penalties: []
  },
  updatedAt: null
});

const reports = new Map();
const tabUrls = new Map();
const requestIds = new Set();

const TRACKING_HINTS = [
  "adservice",
  "adsystem",
  "analytics",
  "beacon",
  "click",
  "doubleclick",
  "facebook",
  "fingerprint",
  "gtag",
  "hotjar",
  "metrics",
  "pixel",
  "segment",
  "stats",
  "tagmanager",
  "tracker",
  "tracking"
];

const SYNC_HINTS = [
  "sync",
  "match",
  "uid",
  "userid",
  "user_id",
  "partner",
  "redirect",
  "exchange",
  "visitor",
  "id="
];

function cloneDefaultReport(tabId = null) {
  return JSON.parse(JSON.stringify({ ...DEFAULT_REPORT, tabId }));
}

function normalizeHost(hostname) {
  return String(hostname || "").replace(/^\.+|\.+$/g, "").toLowerCase();
}

function hostnameFromUrl(url) {
  try {
    return normalizeHost(new URL(url).hostname);
  } catch (_error) {
    return "";
  }
}

function registrableDomain(hostname) {
  const host = normalizeHost(hostname);
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) {
    return host;
  }

  const secondLevelSuffixes = new Set([
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "edu.br",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp"
  ]);
  const lastTwo = parts.slice(-2).join(".");
  if (secondLevelSuffixes.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function sameSite(a, b) {
  return Boolean(a && b && registrableDomain(a) === registrableDomain(b));
}

function getReport(tabId) {
  if (!reports.has(tabId)) {
    reports.set(tabId, cloneDefaultReport(tabId));
  }
  return reports.get(tabId);
}

function touch(report) {
  report.updatedAt = new Date().toISOString();
  report.score = calculatePrivacyScore(report);
}

function uniquePush(list, item, keyFn) {
  const key = keyFn(item);
  if (!list.some((existing) => keyFn(existing) === key)) {
    list.push(item);
  }
}

function classifyRequest(details, report) {
  const requestHost = hostnameFromUrl(details.url);
  const pageHost = report.rootDomain || hostnameFromUrl(details.documentUrl || details.originUrl || report.url);
  const thirdParty = Boolean(requestHost && pageHost && !sameSite(requestHost, pageHost));
  return {
    id: details.requestId,
    url: details.url,
    domain: requestHost,
    type: details.type,
    method: details.method,
    thirdParty,
    timestamp: details.timeStamp
  };
}

function looksSuspiciousScript(item) {
  if (item.type !== "script" || !item.thirdParty) {
    return false;
  }
  const text = item.url.toLowerCase();
  return TRACKING_HINTS.some((hint) => text.includes(hint));
}

function looksLikeCookieSync(item) {
  if (!item.thirdParty) {
    return false;
  }
  const text = item.url.toLowerCase();
  return SYNC_HINTS.filter((hint) => text.includes(hint)).length >= 2;
}

function recordRequest(details) {
  if (details.tabId < 0 || requestIds.has(details.requestId)) {
    return;
  }

  requestIds.add(details.requestId);
  const report = getReport(details.tabId);
  const item = classifyRequest(details, report);
  uniquePush(report.requests, item, (entry) => `${entry.type}|${entry.url}`);

  if (looksSuspiciousScript(item)) {
    uniquePush(report.hijacking, {
      type: "script_externo_suspeito",
      severity: "medium",
      domain: item.domain,
      url: item.url,
      evidence: `Script de terceira parte com indicador de rastreamento (${item.type})`
    }, (entry) => `${entry.type}|${entry.url}`);
  }

  if (looksLikeCookieSync(item)) {
    uniquePush(report.cookieSync, {
      domain: item.domain,
      url: item.url,
      evidence: "URL de terceira parte contem padroes de troca de identificadores"
    }, (entry) => entry.url);
  }

  touch(report);
}

function isPersistentCookie(cookie) {
  return typeof cookie.expirationDate === "number";
}

function cookieKey(cookie) {
  return `${cookie.name}|${cookie.domain}|${cookie.path}|${cookie.persistent}`;
}

function classifyCookie(cookie, pageHost) {
  const cookieHost = normalizeHost(cookie.domain).replace(/^\./, "");
  const firstParty = Boolean(pageHost && sameSite(cookieHost, pageHost));
  return {
    name: cookie.name,
    domain: cookie.domain,
    path: cookie.path,
    firstParty,
    thirdParty: !firstParty,
    session: Boolean(cookie.session),
    persistent: isPersistentCookie(cookie),
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite: cookie.sameSite || "unspecified",
    size: `${cookie.name || ""}=${cookie.value || ""}`.length,
    expires: cookie.expirationDate ? new Date(cookie.expirationDate * 1000).toISOString() : null
  };
}

function parseSetCookie(headerValue, requestUrl, pageUrl) {
  const parts = String(headerValue || "").split(";").map((part) => part.trim());
  const [nameValue, ...attributes] = parts;
  const [name, ...valueParts] = nameValue.split("=");
  const attrs = new Map(attributes.map((attribute) => {
    const [key, ...value] = attribute.split("=");
    return [key.toLowerCase(), value.join("=")];
  }));
  const domain = attrs.get("domain") || hostnameFromUrl(requestUrl);
  const pageHost = hostnameFromUrl(pageUrl);
  const firstParty = Boolean(pageHost && sameSite(domain, pageHost));
  const persistent = attrs.has("expires") || attrs.has("max-age");

  return {
    name: name || "(sem nome)",
    domain,
    path: attrs.get("path") || "/",
    firstParty,
    thirdParty: !firstParty,
    session: !persistent,
    persistent,
    secure: attrs.has("secure"),
    httpOnly: attrs.has("httponly"),
    sameSite: attrs.get("samesite") || "unspecified",
    size: `${name || ""}=${valueParts.join("=")}`.length,
    expires: attrs.get("expires") || null
  };
}

function recordResponseHeaders(details) {
  if (details.tabId < 0 || !Array.isArray(details.responseHeaders)) {
    return;
  }
  const report = getReport(details.tabId);

  details.responseHeaders.forEach((header) => {
    const name = String(header.name || "").toLowerCase();
    if (name === "set-cookie") {
      uniquePush(report.cookies, parseSetCookie(header.value, details.url, report.url), cookieKey);
    }
    if (name === "etag") {
      uniquePush(report.supercookies, {
        type: "ETag",
        domain: hostnameFromUrl(details.url),
        evidence: `ETag observado em recurso ${details.type}`,
        url: details.url
      }, (item) => `${item.type}|${item.url}`);
    }
    if (name === "strict-transport-security") {
      uniquePush(report.supercookies, {
        type: "HSTS",
        domain: hostnameFromUrl(details.url),
        evidence: "Cabecalho Strict-Transport-Security observado",
        url: details.url
      }, (item) => `${item.type}|${item.domain}`);
    }
  });

  touch(report);
}

async function refreshCookies(tabId) {
  const report = getReport(tabId);
  if (!report.url) {
    return;
  }

  try {
    const cookies = await browser.cookies.getAll({ url: report.url });
    const pageHost = hostnameFromUrl(report.url);
    cookies.map((cookie) => classifyCookie(cookie, pageHost)).forEach((cookie) => {
      uniquePush(report.cookies, cookie, cookieKey);
    });
    touch(report);
  } catch (error) {
    uniquePush(report.hijacking, {
      type: "cookie_scan_error",
      severity: "low",
      evidence: `Falha ao ler cookies: ${error.message}`
    }, (entry) => `${entry.type}|${entry.evidence}`);
    touch(report);
  }
}

function recordNavigation(details) {
  if (details.frameId !== 0 || details.tabId < 0) {
    return;
  }

  const report = cloneDefaultReport(details.tabId);
  report.url = details.url;
  report.rootDomain = hostnameFromUrl(details.url);
  reports.set(details.tabId, report);
  tabUrls.set(details.tabId, details.url);
  touch(report);
  refreshCookies(details.tabId);
}

function recordCompletedNavigation(details) {
  if (details.frameId === 0 && details.tabId >= 0) {
    refreshCookies(details.tabId);
  }
}

function summarizeStorage(area, payload, sender) {
  const tabId = sender.tab && sender.tab.id;
  if (typeof tabId !== "number") {
    return;
  }
  const report = getReport(tabId);
  const sourceUrl = sender.url || report.url;
  const domain = hostnameFromUrl(sourceUrl);
  const listName = area === "indexedDB" ? "indexedDB" : "storage";
  const entries = Array.isArray(payload.entries) ? payload.entries : [];

  entries.forEach((entry) => {
    uniquePush(report[listName], {
      area,
      domain,
      key: String(entry.key || entry.name || ""),
      size: Number(entry.size || 0),
      action: entry.action || "snapshot",
      timestamp: Date.now()
    }, (item) => `${item.area}|${item.domain}|${item.key}`);
  });
  touch(report);
}

function recordFinding(message, sender) {
  const tabId = sender.tab && sender.tab.id;
  if (typeof tabId !== "number") {
    return;
  }
  const report = getReport(tabId);
  const finding = message.finding || {};
  const url = sender.url || report.url;

  if (message.kind === "fingerprint") {
    uniquePush(report.fingerprints, {
      api: finding.api,
      method: finding.method,
      domain: hostnameFromUrl(url),
      url,
      timestamp: finding.timestamp || Date.now()
    }, (entry) => `${entry.api}|${entry.method}|${entry.domain}`);
  }

  if (message.kind === "hijacking") {
    uniquePush(report.hijacking, {
      type: finding.type,
      severity: finding.severity || "medium",
      domain: hostnameFromUrl(url),
      url: finding.url || url,
      evidence: finding.evidence || "Evento suspeito observado no cliente"
    }, (entry) => `${entry.type}|${entry.url}|${entry.evidence}`);
  }

  if (message.kind === "storage") {
    summarizeStorage(finding.area, { entries: [finding] }, sender);
    return;
  }

  touch(report);
}

function calculatePrivacyScore(report) {
  const penalties = [];
  const thirdPartyDomains = new Set(report.requests.filter((item) => item.thirdParty).map((item) => item.domain));
  const thirdPartyCookies = report.cookies.filter((item) => item.thirdParty).length;
  const persistentCookies = report.cookies.filter((item) => item.persistent).length;
  const storageEntries = report.storage.length + report.indexedDB.length;

  function add(label, points) {
    if (points > 0) {
      penalties.push({ label, points });
    }
  }

  add("Dominios de terceira parte", Math.min(25, thirdPartyDomains.size * 3));
  add("Cookies de terceira parte", Math.min(15, thirdPartyCookies * 4));
  add("Cookies persistentes", Math.min(10, persistentCookies * 2));
  add("Web Storage e IndexedDB", Math.min(15, storageEntries * 2));
  add("Fingerprinting", Math.min(20, report.fingerprints.length * 7));
  add("Cookie syncing", Math.min(10, report.cookieSync.length * 5));
  add("Hijacking/hooking", Math.min(15, report.hijacking.length * 5));
  add("Supercookies", Math.min(10, report.supercookies.length * 5));

  const totalPenalty = Math.min(100, penalties.reduce((sum, item) => sum + item.points, 0));
  const value = Math.max(0, 100 - totalPenalty);
  let level = "Baixo risco";
  if (value < 50) {
    level = "Alto risco";
  } else if (value < 75) {
    level = "Risco moderado";
  }
  return { value, level, penalties };
}

function detectRedirect(details) {
  if (details.tabId < 0 || details.frameId !== 0) {
    return;
  }
  const previousUrl = tabUrls.get(details.tabId);
  const previousHost = hostnameFromUrl(previousUrl);
  const nextHost = hostnameFromUrl(details.url);
  if (previousHost && nextHost && !sameSite(previousHost, nextHost)) {
    const report = getReport(details.tabId);
    uniquePush(report.hijacking, {
      type: "redirecionamento_cross_site",
      severity: "medium",
      domain: nextHost,
      url: details.url,
      evidence: `Navegacao principal saiu de ${previousHost} para ${nextHost}`
    }, (entry) => `${entry.type}|${entry.url}`);
    touch(report);
  }
  tabUrls.set(details.tabId, details.url);
}

browser.webNavigation.onCommitted.addListener(recordNavigation);
browser.webNavigation.onHistoryStateUpdated.addListener(detectRedirect);
browser.webNavigation.onCompleted.addListener(recordCompletedNavigation);

browser.webRequest.onBeforeRequest.addListener(
  recordRequest,
  { urls: ["<all_urls>"] }
);

browser.webRequest.onHeadersReceived.addListener(
  recordResponseHeaders,
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

browser.runtime.onMessage.addListener((message, sender) => {
  if (!message || message.source !== "threatcheck") {
    return undefined;
  }

  if (message.type === "snapshot") {
    summarizeStorage("localStorage", { entries: message.localStorage || [] }, sender);
    summarizeStorage("sessionStorage", { entries: message.sessionStorage || [] }, sender);
    summarizeStorage("indexedDB", { entries: message.indexedDB || [] }, sender);
    return undefined;
  }

  if (message.type === "finding") {
    recordFinding(message, sender);
    return undefined;
  }

  if (message.type === "getReport") {
    const tabId = message.tabId;
    const report = getReport(tabId);
    report.score = calculatePrivacyScore(report);
    return Promise.resolve(report);
  }

  return undefined;
});

browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.title || changeInfo.url) {
    const report = getReport(tabId);
    report.title = tab.title || report.title;
    if (changeInfo.url) {
      report.url = changeInfo.url;
      report.rootDomain = hostnameFromUrl(changeInfo.url);
    }
    touch(report);
  }
});

browser.tabs.onRemoved.addListener((tabId) => {
  reports.delete(tabId);
  tabUrls.delete(tabId);
});
