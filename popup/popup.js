"use strict";

const panels = document.querySelectorAll(".panel");
const tabs = document.querySelectorAll(".tab");

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function badge(label, kind = "") {
  return `<span class="badge ${kind}">${escapeHtml(label)}</span>`;
}

function countUnique(items, field) {
  return new Set(items.map((item) => item[field]).filter(Boolean)).size;
}

function renderTable(columns, rows) {
  if (!rows.length) {
    return '<div class="empty">Nenhum dado observado ate agora.</div>';
  }
  const head = columns.map((column) => `<th>${escapeHtml(column.label)}</th>`).join("");
  const body = rows.map((row) => {
    const cells = columns.map((column) => `<td>${column.render(row)}</td>`).join("");
    return `<tr>${cells}</tr>`;
  }).join("");
  return `<table class="table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function renderOverview(report) {
  const thirdParty = report.requests.filter((item) => item.thirdParty);
  const storageCount = report.storage.length + report.indexedDB.length;
  const threatCount = report.fingerprints.length + report.cookieSync.length + report.hijacking.length + report.supercookies.length;
  document.querySelector("#overview").innerHTML = `
    <div class="grid">
      <div class="metric"><strong>${countUnique(thirdParty, "domain")}</strong><span>dominios externos</span></div>
      <div class="metric"><strong>${report.cookies.length}</strong><span>cookies</span></div>
      <div class="metric"><strong>${storageCount}</strong><span>itens em storage</span></div>
      <div class="metric"><strong>${threatCount}</strong><span>eventos suspeitos</span></div>
    </div>
    <div class="card">
      <h2>Penalidades do Privacy Score</h2>
      ${report.score.penalties.length ? renderTable([
        { label: "Criterio", render: (row) => escapeHtml(row.label) },
        { label: "Pontos", render: (row) => escapeHtml(row.points) }
      ], report.score.penalties) : '<div class="empty">Nenhuma penalidade aplicada.</div>'}
    </div>
  `;
}

function renderNetwork(report) {
  const rows = report.requests
    .filter((item) => item.thirdParty)
    .sort((a, b) => a.domain.localeCompare(b.domain));
  document.querySelector("#network").innerHTML = `
    <div class="card">
      <h2>Conexoes de terceira parte</h2>
      ${renderTable([
        { label: "Dominio", render: (row) => escapeHtml(row.domain) },
        { label: "Recurso", render: (row) => escapeHtml(row.type) },
        { label: "Metodo", render: (row) => escapeHtml(row.method) },
        { label: "URL", render: (row) => escapeHtml(row.url) }
      ], rows)}
    </div>
  `;
}

function renderStorage(report) {
  const rows = [...report.storage, ...report.indexedDB];
  document.querySelector("#storage").innerHTML = `
    <div class="card">
      <h2>Web Storage e IndexedDB</h2>
      ${renderTable([
        { label: "Area", render: (row) => escapeHtml(row.area) },
        { label: "Dominio", render: (row) => escapeHtml(row.domain) },
        { label: "Chave", render: (row) => escapeHtml(row.key) },
        { label: "Tamanho", render: (row) => `${escapeHtml(row.size)} bytes` },
        { label: "Origem", render: (row) => escapeHtml(row.action) }
      ], rows)}
    </div>
  `;
}

function renderCookies(report) {
  document.querySelector("#cookies").innerHTML = `
    <div class="card">
      <h2>Cookies observados</h2>
      ${renderTable([
        { label: "Nome", render: (row) => escapeHtml(row.name) },
        { label: "Dominio", render: (row) => escapeHtml(row.domain) },
        { label: "Parte", render: (row) => row.firstParty ? badge("1a parte", "ok") : badge("3a parte", "warn") },
        { label: "Duracao", render: (row) => row.persistent ? badge("persistente", "warn") : badge("sessao", "ok") },
        { label: "Flags", render: (row) => `${row.secure ? "Secure " : ""}${row.httpOnly ? "HttpOnly " : ""}${escapeHtml(row.sameSite)}` },
        { label: "Tamanho", render: (row) => `${escapeHtml(row.size)} bytes` }
      ], report.cookies)}
    </div>
  `;
}

function renderThreats(report) {
  const findings = [
    ...report.fingerprints.map((item) => ({
      title: `Fingerprinting: ${item.api}.${item.method}`,
      text: item.domain,
      severity: "medium"
    })),
    ...report.cookieSync.map((item) => ({
      title: "Cookie syncing",
      text: item.url,
      severity: "medium"
    })),
    ...report.hijacking.map((item) => ({
      title: item.type,
      text: `${item.evidence} ${item.url || ""}`,
      severity: item.severity
    })),
    ...report.supercookies.map((item) => ({
      title: item.type,
      text: item.evidence,
      severity: "medium"
    }))
  ];

  document.querySelector("#threats").innerHTML = findings.length
    ? findings.map((finding) => `
      <article class="finding">
        <strong>${escapeHtml(finding.title)} ${badge(finding.severity || "medium", finding.severity === "low" ? "" : "warn")}</strong>
        <p class="muted">${escapeHtml(finding.text)}</p>
      </article>
    `).join("")
    : '<div class="empty">Nenhuma ameaca detectada ate agora.</div>';
}

function updateScore(report) {
  document.querySelector("#score-value").textContent = report.score.value;
  document.querySelector("#score-level").textContent = report.score.level;
  document.querySelector("#page-url").textContent = report.url || "Pagina atual";
}

function render(report) {
  updateScore(report);
  renderOverview(report);
  renderNetwork(report);
  renderStorage(report);
  renderCookies(report);
  renderThreats(report);
}

async function loadReport() {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  if (!tab) {
    return;
  }
  const report = await browser.runtime.sendMessage({
    source: "threatcheck",
    type: "getReport",
    tabId: tab.id
  });
  render(report);
}

tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((item) => item.classList.remove("active"));
    panels.forEach((item) => item.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById(tab.dataset.panel).classList.add("active");
  });
});

loadReport();
setInterval(loadReport, 1500);
