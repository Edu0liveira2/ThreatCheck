"use strict";

function injectPageHooks() {
  const script = document.createElement("script");
  script.src = browser.runtime.getURL("src/injected.js");
  script.dataset.threatcheck = "true";
  (document.documentElement || document.head).appendChild(script);
  script.remove();
}

function sizeOf(value) {
  return new Blob([String(value || "")]).size;
}

function listStorage(storage) {
  const entries = [];
  try {
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index);
      entries.push({ key, size: sizeOf(storage.getItem(key)), action: "snapshot" });
    }
  } catch (_error) {
    return entries;
  }
  return entries;
}

async function listIndexedDB() {
  if (!("indexedDB" in window) || typeof indexedDB.databases !== "function") {
    return [];
  }

  try {
    const databases = await indexedDB.databases();
    return databases.map((database) => ({
      name: database.name || "(sem nome)",
      key: database.name || "(sem nome)",
      size: 0,
      action: "database_detected"
    }));
  } catch (_error) {
    return [];
  }
}

async function sendSnapshot() {
  const indexedDBEntries = await listIndexedDB();
  let localEntries = [];
  let sessionEntries = [];
  try {
    localEntries = listStorage(window.localStorage);
  } catch (_error) {
    localEntries = [];
  }
  try {
    sessionEntries = listStorage(window.sessionStorage);
  } catch (_error) {
    sessionEntries = [];
  }

  browser.runtime.sendMessage({
    source: "threatcheck",
    type: "snapshot",
    localStorage: localEntries,
    sessionStorage: sessionEntries,
    indexedDB: indexedDBEntries
  }).catch(() => {});
}

function observeExternalScripts() {
  const pageHost = location.hostname;
  const seen = new Set();

  function inspect(script) {
    if (!script || !script.src || seen.has(script.src)) {
      return;
    }
    seen.add(script.src);
    try {
      const host = new URL(script.src).hostname;
      if (host && host !== pageHost && !host.endsWith(`.${pageHost}`)) {
        browser.runtime.sendMessage({
          source: "threatcheck",
          type: "finding",
          kind: "hijacking",
          finding: {
            type: "script_externo",
            severity: "low",
            url: script.src,
            evidence: "Script externo inserido no DOM da pagina"
          }
        }).catch(() => {});
      }
    } catch (_error) {
      // Ignora URLs nao padronizadas.
    }
  }

  document.querySelectorAll("script[src]").forEach(inspect);
  const observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      mutation.addedNodes.forEach((node) => {
        if (node.nodeType !== Node.ELEMENT_NODE) {
          return;
        }
        if (node.matches && node.matches("script[src]")) {
          inspect(node);
        }
        if (node.querySelectorAll) {
          node.querySelectorAll("script[src]").forEach(inspect);
        }
      });
    });
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
}

window.addEventListener("message", (event) => {
  if (event.source !== window || !event.data || event.data.source !== "threatcheck-page") {
    return;
  }
  browser.runtime.sendMessage({
    source: "threatcheck",
    type: "finding",
    kind: event.data.kind,
    finding: event.data.finding
  }).catch(() => {});
});

injectPageHooks();
sendSnapshot();

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    observeExternalScripts();
    sendSnapshot();
  }, { once: true });
} else {
  observeExternalScripts();
}

window.addEventListener("load", () => {
  sendSnapshot();
}, { once: true });
