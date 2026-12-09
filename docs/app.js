/* NS8 CVE Check — Searchable Security Dashboard (zero-dependency vanilla JS) */
(function () {
  "use strict";

  const PAGE_SIZE = 50;
  const DETAIL_PAGE_SIZE = 100;
  const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
  const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4, NONE: 5 };

  const I18N = {
    de: {
      appsTitle: "NethServer 8 CVE-Übersicht",
      appsSubtitle: "Automatisierte Trivy-Container-Scans für alle offiziellen, NethForge- und Community-Apps.",
      cvesTitle: "CVE-Explorer",
      cvesSubtitle: "Alle gefundenen Schwachstellen über das gesamte NS8-Ökosystem hinweg.",
      imagesTitle: "Container-Images",
      imagesSubtitle: "Alle gescannten OCI-Images aus org.nethserver.images inkl. Basis-OS und betroffener Apps.",
      statsTitle: "Statistik & Weiterverarbeitung (JSON)",
      statsSubtitle: "Historischer Verlauf, Forge-Status und direkt weiterverarbeitbare JSON-Daten.",
      downloadJson: "JSON",
      downloadFullJson: "cve-report.json (Index)",
      downloadFullGz: "cve-report-full.json.gz (Komplett)",
      exportFiltered: "Gefilterte Ansicht als JSON",
      exportAppJson: "App-Report als JSON",
      kpiVariants: "Apps / Varianten",
      kpiCritical: "Mit CRITICAL",
      kpiHigh: "Mit HIGH",
      kpiKev: "CISA KEV aktiv",
      kpiClean: "Ohne CVEs",
      kpiImages: "Images gescannt",
      searchAppsPlaceholder: "Suche nach App, CVE-ID, Paket (z. B. openssl), Image, Forge…",
      searchCvesPlaceholder: "Suche nach CVE-ID, Titel, CWE, Paket oder betroffener App…",
      searchImagesPlaceholder: "Suche nach Image, Registry, Basis-OS, Digest oder App…",
      allKinds: "Alle Quellen",
      allForges: "Alle Forges",
      allSeverities: "Alle Schweregrade",
      sevCritical: "Nur CRITICAL",
      sevHighPlus: "HIGH & CRITICAL",
      sevMediumPlus: "MEDIUM & höher",
      sevClean: "Clean (0 CVEs)",
      sevIncomplete: "Unvollständig / Fehler",
      onlyFixable: "Nur fixbare CVEs",
      onlyKev: "Nur CISA KEV",
      onlyRootfull: "Nur Rootfull",
      sortRisk: "Sortierung: Risiko (KEV → Critical)",
      sortTotal: "Sortierung: Meiste CVEs",
      sortCvss: "Sortierung: Höchster CVSS",
      sortName: "Sortierung: Name (A–Z)",
      sortAppsCount: "Sortierung: Meiste betroffene Apps",
      resetFilters: "Filter zurücksetzen",
      colApp: "App / Variante",
      colForge: "Forge",
      colVersion: "Version",
      colImages: "Images",
      colVulns: "Schwachstellen",
      colFixable: "Fixbar",
      colCvss: "Max CVSS",
      colCve: "CVE-ID",
      colSeverity: "Severity",
      colTitle: "Beschreibung / Titel",
      colAffectedApps: "Betroffene Apps",
      colAffectedImages: "Images",
      colImageRef: "Container-Image",
      colOs: "Basis-OS",
      colStatus: "Status",
      colPackage: "Paket",
      colInstalled: "Installiert",
      colFixed: "Fix-Version",
      colTarget: "Image / Ziel",
      backToApps: "Zurück zur App-Übersicht",
      detailsImages: "Container-Images",
      detailsVulns: "Gefundene Schwachstellen",
      allAppImages: "Alle Images dieser App",
      noResultsTitle: "Keine Treffer für die aktuellen Filter",
      noResultsDesc: "Passe Suchbegriff oder Filter an, um Ergebnisse anzuzeigen.",
      noVulnsTitle: "Keine Schwachstellen gefunden",
      noVulnsDesc: "In den gescannten Images dieser App wurden keine passenden CVEs gemeldet.",
      loadErrorTitle: "CVE-Report konnte nicht geladen werden",
      loadErrorDesc: "Stelle sicher, dass docs/cve-report.json vorhanden ist (z. B. über einen lokalen Webserver statt file://).",
      retry: "Erneut versuchen",
      showingOf: (a, b, t) => `Zeige ${a}–${b} von ${t}`,
      prev: "Zurück",
      next: "Weiter",
      pendingBanner: (n) =>
        n === 1
          ? "Hinweis: 1 Container-Image wartet noch auf den initialen SBOM-Pull (Pull-Budget aktiv) und wird im nächsten Lauf automatisch ergänzt."
          : `Hinweis: ${n} Container-Images warten noch auf den initialen SBOM-Pull (Pull-Budget aktiv) und werden im nächsten Lauf automatisch ergänzt.`,
      cleanBadge: "Clean",
      pendingBadge: "Ausstehend",
      partialBadge: "Teilweise",
      errorBadge: "Fehler",
      noImagesBadge: "Keine Images",
      cachedBadge: "SBOM-Cache",
      freshBadge: "Neu gescannt",
      forgeHealth: "Forge-Status",
      trendHistory: "CVE-Verlauf (täglich)",
      jsonUsage: "JSON weiterverarbeiten (Beispiele)",
      scanInfo: (gen, ver) => `Stand: ${gen} · Trivy ${ver || "—"}`,
      viewApps: "Apps anzeigen",
    },
    en: {
      appsTitle: "NethServer 8 CVE Overview",
      appsSubtitle: "Automated Trivy container vulnerability scans across official, NethForge, and community apps.",
      cvesTitle: "CVE Explorer",
      cvesSubtitle: "Deduplicated vulnerabilities discovered across the entire NS8 app ecosystem.",
      imagesTitle: "Container Images",
      imagesSubtitle: "All scanned OCI images from org.nethserver.images with OS base and affected apps.",
      statsTitle: "Statistics & JSON Processing",
      statsSubtitle: "Historical trends, forge health, and machine-readable JSON integration.",
      downloadJson: "JSON",
      downloadFullJson: "cve-report.json (Index)",
      downloadFullGz: "cve-report-full.json.gz (Full Archive)",
      exportFiltered: "Export filtered JSON",
      exportAppJson: "Export app JSON",
      kpiVariants: "Apps / Variants",
      kpiCritical: "With CRITICAL",
      kpiHigh: "With HIGH",
      kpiKev: "CISA KEV active",
      kpiClean: "Clean (0 CVEs)",
      kpiImages: "Images scanned",
      searchAppsPlaceholder: "Search app, CVE ID, package (e.g. openssl), image, forge…",
      searchCvesPlaceholder: "Search CVE ID, title, CWE, package, or affected app…",
      searchImagesPlaceholder: "Search image, registry, OS base, digest, or app…",
      allKinds: "All tiers",
      allForges: "All forges",
      allSeverities: "All severities",
      sevCritical: "CRITICAL only",
      sevHighPlus: "HIGH & CRITICAL",
      sevMediumPlus: "MEDIUM & higher",
      sevClean: "Clean (0 CVEs)",
      sevIncomplete: "Incomplete / Error",
      onlyFixable: "Fixable only",
      onlyKev: "CISA KEV only",
      onlyRootfull: "Rootfull only",
      sortRisk: "Sort: Risk (KEV → Critical)",
      sortTotal: "Sort: Most CVEs",
      sortCvss: "Sort: Highest CVSS",
      sortName: "Sort: Name (A–Z)",
      sortAppsCount: "Sort: Most affected apps",
      resetFilters: "Reset filters",
      colApp: "App / Variant",
      colForge: "Forge",
      colVersion: "Version",
      colImages: "Images",
      colVulns: "Vulnerabilities",
      colFixable: "Fixable",
      colCvss: "Max CVSS",
      colCve: "CVE ID",
      colSeverity: "Severity",
      colTitle: "Title / Description",
      colAffectedApps: "Affected Apps",
      colAffectedImages: "Images",
      colImageRef: "Container Image",
      colOs: "Base OS",
      colStatus: "Status",
      colPackage: "Package",
      colInstalled: "Installed",
      colFixed: "Fixed Version",
      colTarget: "Image / Target",
      backToApps: "Back to App Overview",
      detailsImages: "Container Images",
      detailsVulns: "Detected Vulnerabilities",
      allAppImages: "All images of this app",
      noResultsTitle: "No matches for current filters",
      noResultsDesc: "Adjust your search query or filters to see results.",
      noVulnsTitle: "No vulnerabilities detected",
      noVulnsDesc: "No matching CVEs were reported in the scanned images for this app.",
      loadErrorTitle: "Could not load CVE report",
      loadErrorDesc: "Ensure docs/cve-report.json exists and is served over HTTP (not file://).",
      retry: "Retry",
      showingOf: (a, b, t) => `Showing ${a}–${b} of ${t}`,
      prev: "Previous",
      next: "Next",
      pendingBanner: (n) =>
        n === 1
          ? "Note: 1 container image is still waiting for initial SBOM pull (pull budget active) and will populate automatically on the next run."
          : `Note: ${n} container images are still waiting for initial SBOM pull (pull budget active) and will populate automatically on the next run.`,
      cleanBadge: "Clean",
      pendingBadge: "Pending",
      partialBadge: "Partial",
      errorBadge: "Error",
      noImagesBadge: "No images",
      cachedBadge: "SBOM cache",
      freshBadge: "Fresh scan",
      forgeHealth: "Forge Health",
      trendHistory: "Daily CVE Trend",
      jsonUsage: "Process JSON programmatically",
      scanInfo: (gen, ver) => `Updated: ${gen} · Trivy ${ver || "—"}`,
      viewApps: "View apps",
    },
  };

  const state = {
    lang: localStorage.getItem("ns8_cve_lang") || "de",
    report: null,
    stats: null,
    index: null,
    imageDetailsCache: new Map(),
    error: null,
    route: { tab: "apps", dev: null, moduleId: null },
    filters: {
      q: "",
      kind: "",
      forge: "",
      severity: "",
      fixableOnly: false,
      kevOnly: false,
      rootfullOnly: false,
      sort: "risk",
      page: 1,
      // App detail sub-filters
      detailImage: "",
      detailSeverity: "",
      detailFixable: false,
      detailQ: "",
      detailPage: 1,
      // CVE tab filters
      cveQ: "",
      cveSeverity: "",
      cveKevOnly: false,
      cveSort: "risk",
      cvePage: 1,
      // Images tab filters
      imgQ: "",
      imgRegistry: "",
      imgStatus: "",
      imgSort: "risk",
      imgPage: 1,
    },
  };

  const root = document.getElementById("app-root");
  const langSelect = document.getElementById("lang-select");
  const footerMeta = document.getElementById("footer-meta");

  function t(key) {
    const dict = I18N[state.lang] || I18N.de;
    return dict[key] !== undefined ? dict[key] : key;
  }

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(url) {
    if (!url || typeof url !== "string") return null;
    try {
      const parsed = new URL(url, window.location.href);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.href;
      }
    } catch (_) {}
    return null;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return iso;
      return d.toLocaleString(state.lang === "de" ? "de-DE" : "en-US", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_) {
      return iso;
    }
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString(state.lang === "de" ? "de-DE" : "en-US");
  }

  function downloadJsonObject(filename, obj) {
    const blob = new Blob([JSON.stringify(obj, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildSearchIndex(report) {
    const appsByImage = new Map();
    const appsByCve = new Map();
    const imagesByCve = new Map();
    const pkgsByCve = new Map();
    const appSearchText = new WeakMap();
    const appFixableCounts = new WeakMap();

    for (const [ref, img] of Object.entries(report.images || {})) {
      const cveList = img.cve_ids || Array.from(new Set((img.vulnerabilities || []).map((v) => v.cve_id)));
      const pkgList = img.packages || Array.from(new Set((img.vulnerabilities || []).map((v) => v.pkg_name)));
      for (const cid of cveList) {
        if (!imagesByCve.has(cid)) imagesByCve.set(cid, new Set());
        imagesByCve.get(cid).add(ref);
      }
      if (img.vulnerabilities && img.vulnerabilities.length > 0) {
        for (const v of img.vulnerabilities) {
          if (!pkgsByCve.has(v.cve_id)) pkgsByCve.set(v.cve_id, new Set());
          pkgsByCve.get(v.cve_id).add(v.pkg_name);
        }
      } else {
        for (const cid of cveList) {
          if (!pkgsByCve.has(cid)) pkgsByCve.set(cid, new Set());
          // Associate image os/registry summary when per-vuln list is lazy-loaded
          if (img.os) pkgsByCve.get(cid).add(img.os);
        }
      }
      img._pkgList = pkgList;
      img._cveList = cveList;
    }

    for (const app of report.apps || []) {
      const pkgs = new Set();
      const appCves = new Set(app.cve_ids || []);

      for (const ref of app.images || []) {
        if (!appsByImage.has(ref)) appsByImage.set(ref, []);
        appsByImage.get(ref).push(app);
        const img = report.images[ref];
        if (!img) continue;
        for (const p of img._pkgList || []) pkgs.add(p);
        for (const cid of img._cveList || []) appCves.add(cid);
      }

      for (const cveId of appCves) {
        if (!appsByCve.has(cveId)) appsByCve.set(cveId, []);
        appsByCve.get(cveId).push(app);
      }

      const hay = [
        app.id,
        app.module_id,
        app.name,
        app.developer,
        app.kind,
        app.scanned_version || "",
        (app.forges || []).join(" "),
        (app.categories || []).join(" "),
        (app.images || []).join(" "),
        Array.from(appCves).join(" "),
        Array.from(pkgs).join(" "),
      ]
        .join(" ")
        .toLowerCase();

      appSearchText.set(app, hay);
      appFixableCounts.set(app, { total: app.counts?.fixable || 0 });
    }

    return { appsByImage, appsByCve, imagesByCve, pkgsByCve, appSearchText, appFixableCounts };
  }

  function parseRoute() {
    const raw = (window.location.hash || "#/apps").replace(/^#/, "");
    const [pathPart, queryPart] = raw.split("?");
    const segments = pathPart.split("/").filter(Boolean);
    const params = new URLSearchParams(queryPart || "");

    if (segments[0] === "app" && segments.length >= 3) {
      state.route = {
        tab: "app",
        dev: decodeURIComponent(segments[1]),
        moduleId: decodeURIComponent(segments[2]),
      };
      state.filters.detailImage = params.get("img") || "";
      state.filters.detailSeverity = params.get("sev") || "";
      state.filters.detailQ = params.get("q") || "";
      state.filters.detailPage = 1;
      return;
    }

    const tab = ["apps", "cves", "images", "stats"].includes(segments[0]) ? segments[0] : "apps";
    state.route = { tab, dev: null, moduleId: null };

    if (tab === "apps" && queryPart) {
      if (params.has("q")) state.filters.q = params.get("q") || "";
      if (params.has("kind")) state.filters.kind = params.get("kind") || "";
      if (params.has("forge")) state.filters.forge = params.get("forge") || "";
      if (params.has("sev")) state.filters.severity = params.get("sev") || "";
      if (params.has("kev")) state.filters.kevOnly = params.get("kev") === "1";
      if (params.has("fixable")) state.filters.fixableOnly = params.get("fixable") === "1";
      state.filters.page = 1;
    }
  }

  function updateNavHighlight() {
    const active = state.route.tab === "app" ? "apps" : state.route.tab;
    document.querySelectorAll(".nav-tabs a").forEach((el) => {
      if (el.dataset.tab === active) {
        el.setAttribute("aria-current", "page");
      } else {
        el.removeAttribute("aria-current");
      }
    });
  }

  function severityBadge(sev, count) {
    const s = (sev || "UNKNOWN").toUpperCase();
    const cls = "badge-" + s.toLowerCase();
    const label = count !== undefined ? `${s[0]} ${fmtNum(count)}` : s;
    const title = count !== undefined ? `${s}: ${count}` : s;
    return `<span class="badge ${cls}" title="${esc(title)}">${esc(label)}</span>`;
  }

  function statusBadge(status) {
    switch (status) {
      case "scanned":
        return `<span class="badge badge-none">${esc(t("cleanBadge"))}</span>`;
      case "pending":
        return `<span class="badge badge-warn">${esc(t("pendingBadge"))}</span>`;
      case "partial":
        return `<span class="badge badge-warn">${esc(t("partialBadge"))}</span>`;
      case "no_images":
        return `<span class="badge badge-neutral">${esc(t("noImagesBadge"))}</span>`;
      default:
        return `<span class="badge badge-critical">${esc(t("errorBadge"))}</span>`;
    }
  }

  function renderVulnCluster(counts, status) {
    const parts = [];
    if (counts.kev > 0) {
      parts.push(`<span class="badge badge-kev" title="CISA Known Exploited Vulnerability">KEV ${fmtNum(counts.kev)}</span>`);
    }
    if (counts.CRITICAL > 0) parts.push(severityBadge("CRITICAL", counts.CRITICAL));
    if (counts.HIGH > 0) parts.push(severityBadge("HIGH", counts.HIGH));
    if (counts.MEDIUM > 0) parts.push(severityBadge("MEDIUM", counts.MEDIUM));
    if (counts.LOW > 0) parts.push(severityBadge("LOW", counts.LOW));
    if (counts.UNKNOWN > 0) parts.push(severityBadge("UNKNOWN", counts.UNKNOWN));

    if (parts.length === 0) {
      return statusBadge(status);
    }
    if (status === "partial") {
      parts.push(`<span class="badge badge-warn">${esc(t("partialBadge"))}</span>`);
    }
    return `<div class="sev-cluster">${parts.join("")}</div>`;
  }

  function getFilteredApps() {
    const f = state.filters;
    const tokens = f.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const list = (state.report.apps || []).filter((app) => {
      if (f.kind && app.kind !== f.kind) return false;
      if (f.forge && !(app.forges || []).includes(f.forge)) return false;
      if (f.kevOnly && !(app.counts && app.counts.kev > 0)) return false;
      if (f.rootfullOnly && !app.rootfull) return false;
      if (f.fixableOnly && !(app.counts && app.counts.fixable > 0)) return false;

      if (f.severity === "CRITICAL" && !(app.counts.CRITICAL > 0)) return false;
      if (f.severity === "HIGH+" && !(app.counts.CRITICAL > 0 || app.counts.HIGH > 0)) return false;
      if (f.severity === "MEDIUM+" && !(app.counts.CRITICAL > 0 || app.counts.HIGH > 0 || app.counts.MEDIUM > 0)) return false;
      if (f.severity === "CLEAN" && !(app.status === "scanned" && app.counts.total === 0)) return false;
      if (f.severity === "INCOMPLETE" && !["pending", "partial", "error"].includes(app.status)) return false;

      if (tokens.length > 0) {
        const hay = state.index.appSearchText.get(app) || "";
        for (const tok of tokens) {
          if (!hay.includes(tok)) return false;
        }
      }
      return true;
    });

    const sorted = list.slice();
    if (f.sort === "total") {
      sorted.sort((a, b) => b.counts.total - a.counts.total || b.counts.CRITICAL - a.counts.CRITICAL || a.name.localeCompare(b.name));
    } else if (f.sort === "cvss") {
      sorted.sort((a, b) => (b.max_cvss || -1) - (a.max_cvss || -1) || b.counts.CRITICAL - a.counts.CRITICAL || a.name.localeCompare(b.name));
    } else if (f.sort === "name") {
      sorted.sort((a, b) => a.name.localeCompare(b.name) || a.developer.localeCompare(b.developer));
    } else {
      sorted.sort(
        (a, b) =>
          b.counts.kev - a.counts.kev ||
          b.counts.CRITICAL - a.counts.CRITICAL ||
          b.counts.HIGH - a.counts.HIGH ||
          b.counts.MEDIUM - a.counts.MEDIUM ||
          b.counts.total - a.counts.total ||
          a.name.localeCompare(b.name)
      );
    }
    return sorted;
  }

  function renderPagination(total, page, onChangeAttr, pageSize = PAGE_SIZE) {
    if (total <= pageSize) return "";
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const start = (page - 1) * pageSize + 1;
    const end = Math.min(total, page * pageSize);
    return `
      <div class="pagination">
        <span>${esc(t("showingOf")(start, end, total))}</span>
        <div class="pagination-controls">
          <button type="button" class="btn btn-sm" ${onChangeAttr}="${page - 1}" ${page <= 1 ? "disabled" : ""}>${esc(t("prev"))}</button>
          <span class="mono">${page} / ${totalPages}</span>
          <button type="button" class="btn btn-sm" ${onChangeAttr}="${page + 1}" ${page >= totalPages ? "disabled" : ""}>${esc(t("next"))}</button>
        </div>
      </div>
    `;
  }

  function renderAppsView() {
    const s = state.report.summary;
    const f = state.filters;
    const filtered = getFilteredApps();
    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (f.page > totalPages) f.page = totalPages;
    const slice = filtered.slice((f.page - 1) * PAGE_SIZE, f.page * PAGE_SIZE);

    const forgeOptions = (state.report.forges || [])
      .filter((fg) => fg.app_count > 0)
      .map((fg) => `<option value="${esc(fg.id)}" ${f.forge === fg.id ? "selected" : ""}>${esc(fg.id)} (${fg.app_count})</option>`)
      .join("");

    const pendingBanner =
      s.images_pending > 0 ? `<div class="notice notice-warn" role="status">${esc(t("pendingBanner")(s.images_pending))}</div>` : "";

    const rowsHtml = slice.length
      ? slice
          .map((app) => {
            const href = `#/app/${encodeURIComponent(app.developer)}/${encodeURIComponent(app.module_id)}`;
            const logoUrl = safeUrl(app.logo);
            const logoHtml = logoUrl
              ? `<img class="app-logo" src="${esc(logoUrl)}" alt="" loading="lazy">`
              : `<span class="app-logo-placeholder" aria-hidden="true">${esc((app.name || "?")[0].toUpperCase())}</span>`;
            const scannedImgs = (app.images || []).filter((ref) => state.report.images[ref]?.status === "scanned").length;
            const kindCls = `badge-kind-${app.kind || "community"}`;
            return `
              <tr class="clickable-row" data-app-href="${esc(href)}">
                <td>
                  <div class="app-cell">
                    ${logoHtml}
                    <div>
                      <div class="app-title-line">
                        <a class="app-name-link" href="${esc(href)}">${esc(app.name)}</a>
                        <span class="badge ${esc(kindCls)}">${esc(app.kind)}</span>
                        ${app.rootfull ? `<span class="badge badge-warn">rootfull</span>` : ""}
                        ${app.archived ? `<span class="badge badge-neutral">archived</span>` : ""}
                      </div>
                      <div class="app-subline">
                        <span>${esc(app.developer)}</span>
                        <span class="mono">${esc(app.module_id)}</span>
                      </div>
                    </div>
                  </div>
                </td>
                <td class="hide-mobile"><span class="mono">${esc((app.forges || []).join(", "))}</span></td>
                <td class="mono">${esc(app.scanned_version || "—")}</td>
                <td class="num-cell hide-mobile">${scannedImgs}/${(app.images || []).length}</td>
                <td>${renderVulnCluster(app.counts, app.status)}</td>
                <td class="num-cell hide-mobile">${fmtNum(app.counts.fixable)}</td>
                <td class="num-cell mono">${app.max_cvss != null ? app.max_cvss.toFixed(1) : "—"}</td>
              </tr>
            `;
          })
          .join("")
      : "";

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>${esc(t("appsTitle"))}</h1>
          <p class="page-subtitle">${esc(t("appsSubtitle"))}</p>
        </div>
        <div class="scan-meta">
          <span>${esc(t("scanInfo")(fmtDate(state.report.generated_at), state.report.scanner?.version))}</span>
        </div>
      </div>

      ${pendingBanner}

      <section class="kpi-grid" aria-label="Zusammenfassung">
        <button type="button" class="kpi-card" data-kpi-reset="1" aria-pressed="${!f.severity && !f.kevOnly}">
          <span class="kpi-label">${esc(t("kpiVariants"))}</span>
          <span class="kpi-value">${fmtNum(s.variants_total)}</span>
          <span class="kpi-hint">${fmtNum(s.apps_total)} Apps · ${fmtNum(s.forges_total)} Forges</span>
        </button>
        <button type="button" class="kpi-card kpi-critical" data-kpi-sev="CRITICAL" aria-pressed="${f.severity === "CRITICAL"}">
          <span class="kpi-label">${esc(t("kpiCritical"))}</span>
          <span class="kpi-value">${fmtNum(s.apps_with_critical)}</span>
          <span class="kpi-hint">${fmtNum(s.severity_totals.CRITICAL)} Findings (${fmtNum(s.fixable_totals.CRITICAL)} fixbar)</span>
        </button>
        <button type="button" class="kpi-card kpi-high" data-kpi-sev="HIGH+" aria-pressed="${f.severity === "HIGH+"}">
          <span class="kpi-label">${esc(t("kpiHigh"))}</span>
          <span class="kpi-value">${fmtNum(s.apps_with_high)}</span>
          <span class="kpi-hint">${fmtNum(s.severity_totals.HIGH)} Findings (${fmtNum(s.fixable_totals.HIGH)} fixbar)</span>
        </button>
        <button type="button" class="kpi-card kpi-kev" data-kpi-kev="1" aria-pressed="${f.kevOnly}">
          <span class="kpi-label">${esc(t("kpiKev"))}</span>
          <span class="kpi-value">${fmtNum(s.apps_with_kev)}</span>
          <span class="kpi-hint">${fmtNum(s.unique_kev_cves)} CISA KEV CVEs</span>
        </button>
        <button type="button" class="kpi-card kpi-clean" data-kpi-sev="CLEAN" aria-pressed="${f.severity === "CLEAN"}">
          <span class="kpi-label">${esc(t("kpiClean"))}</span>
          <span class="kpi-value">${fmtNum(s.apps_clean)}</span>
          <span class="kpi-hint">0 CVEs</span>
        </button>
        <div class="kpi-card">
          <span class="kpi-label">${esc(t("kpiImages"))}</span>
          <span class="kpi-value">${fmtNum(s.images_scanned)} / ${fmtNum(s.images_total)}</span>
          <span class="kpi-hint">${fmtNum(s.unique_cves)} unique CVEs</span>
        </div>
      </section>

      <section class="toolbar" aria-label="Filter und Suche">
        <div class="toolbar-row">
          <div class="search-wrap">
            <svg class="search-icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.8 10.8L14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
            <label class="sr-only" for="apps-search">${esc(t("searchAppsPlaceholder"))}</label>
            <input id="apps-search" class="search-input" type="search" value="${esc(f.q)}" placeholder="${esc(t("searchAppsPlaceholder"))}" autocomplete="off" spellcheck="false">
            <span class="search-kbd" aria-hidden="true">/</span>
          </div>

          <label class="sr-only" for="filter-kind">${esc(t("allKinds"))}</label>
          <select id="filter-kind" class="select-control">
            <option value="">${esc(t("allKinds"))}</option>
            <option value="official" ${f.kind === "official" ? "selected" : ""}>Official</option>
            <option value="nethforge" ${f.kind === "nethforge" ? "selected" : ""}>NethForge</option>
            <option value="community" ${f.kind === "community" ? "selected" : ""}>Community</option>
          </select>

          <label class="sr-only" for="filter-forge">${esc(t("allForges"))}</label>
          <select id="filter-forge" class="select-control">
            <option value="">${esc(t("allForges"))}</option>
            ${forgeOptions}
          </select>

          <label class="sr-only" for="filter-sev">${esc(t("allSeverities"))}</label>
          <select id="filter-sev" class="select-control">
            <option value="">${esc(t("allSeverities"))}</option>
            <option value="CRITICAL" ${f.severity === "CRITICAL" ? "selected" : ""}>${esc(t("sevCritical"))}</option>
            <option value="HIGH+" ${f.severity === "HIGH+" ? "selected" : ""}>${esc(t("sevHighPlus"))}</option>
            <option value="MEDIUM+" ${f.severity === "MEDIUM+" ? "selected" : ""}>${esc(t("sevMediumPlus"))}</option>
            <option value="CLEAN" ${f.severity === "CLEAN" ? "selected" : ""}>${esc(t("sevClean"))}</option>
            <option value="INCOMPLETE" ${f.severity === "INCOMPLETE" ? "selected" : ""}>${esc(t("sevIncomplete"))}</option>
          </select>

          <label class="sr-only" for="filter-sort">Sortierung</label>
          <select id="filter-sort" class="select-control">
            <option value="risk" ${f.sort === "risk" ? "selected" : ""}>${esc(t("sortRisk"))}</option>
            <option value="total" ${f.sort === "total" ? "selected" : ""}>${esc(t("sortTotal"))}</option>
            <option value="cvss" ${f.sort === "cvss" ? "selected" : ""}>${esc(t("sortCvss"))}</option>
            <option value="name" ${f.sort === "name" ? "selected" : ""}>${esc(t("sortName"))}</option>
          </select>
        </div>

        <div class="toolbar-footer">
          <div class="pill-group">
            <button type="button" class="pill-toggle" id="toggle-fixable" aria-pressed="${f.fixableOnly}">${esc(t("onlyFixable"))}</button>
            <button type="button" class="pill-toggle" id="toggle-kev" aria-pressed="${f.kevOnly}">${esc(t("onlyKev"))}</button>
            <button type="button" class="pill-toggle" id="toggle-rootfull" aria-pressed="${f.rootfullOnly}">${esc(t("onlyRootfull"))}</button>
          </div>
          <div class="pill-group">
            <span class="mono">${fmtNum(filtered.length)} / ${fmtNum(s.variants_total)}</span>
            <button type="button" class="btn btn-sm" id="btn-export-filtered">${esc(t("exportFiltered"))}</button>
            <button type="button" class="btn btn-sm btn-subtle" id="btn-reset-filters">${esc(t("resetFilters"))}</button>
          </div>
        </div>
      </section>

      ${
        slice.length
          ? `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">${esc(t("colApp"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colForge"))}</th>
                <th scope="col">${esc(t("colVersion"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colImages"))}</th>
                <th scope="col">${esc(t("colVulns"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colFixable"))}</th>
                <th scope="col">${esc(t("colCvss"))}</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
        ${renderPagination(filtered.length, f.page, "data-apps-page")}
      `
          : `
        <div class="empty-state" role="status">
          <h2>${esc(t("noResultsTitle"))}</h2>
          <p>${esc(t("noResultsDesc"))}</p>
          <button type="button" class="btn btn-primary" id="btn-empty-reset">${esc(t("resetFilters"))}</button>
        </div>
      `
      }
    `;

    bindAppsEvents(filtered);
  }

  function bindAppsEvents(filteredApps) {
    const searchEl = document.getElementById("apps-search");
    if (searchEl) {
      searchEl.addEventListener("input", (e) => {
        state.filters.q = e.target.value;
        state.filters.page = 1;
        renderAppsView();
        const nextInput = document.getElementById("apps-search");
        if (nextInput) {
          nextInput.focus();
          nextInput.setSelectionRange(nextInput.value.length, nextInput.value.length);
        }
      });
    }

    const bindSelect = (id, key) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener("change", (e) => {
          state.filters[key] = e.target.value;
          state.filters.page = 1;
          renderAppsView();
        });
      }
    };
    bindSelect("filter-kind", "kind");
    bindSelect("filter-forge", "forge");
    bindSelect("filter-sev", "severity");
    bindSelect("filter-sort", "sort");

    const bindToggle = (id, key) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener("click", () => {
          state.filters[key] = !state.filters[key];
          state.filters.page = 1;
          renderAppsView();
        });
      }
    };
    bindToggle("toggle-fixable", "fixableOnly");
    bindToggle("toggle-kev", "kevOnly");
    bindToggle("toggle-rootfull", "rootfullOnly");

    const resetAll = () => {
      state.filters.q = "";
      state.filters.kind = "";
      state.filters.forge = "";
      state.filters.severity = "";
      state.filters.fixableOnly = false;
      state.filters.kevOnly = false;
      state.filters.rootfullOnly = false;
      state.filters.page = 1;
      renderAppsView();
    };
    document.getElementById("btn-reset-filters")?.addEventListener("click", resetAll);
    document.getElementById("btn-empty-reset")?.addEventListener("click", resetAll);

    document.getElementById("btn-export-filtered")?.addEventListener("click", () => {
      downloadJsonObject("ns8-cve-filtered-apps.json", {
        exported_at: new Date().toISOString(),
        report_generated_at: state.report.generated_at,
        filters: {
          q: state.filters.q,
          kind: state.filters.kind,
          forge: state.filters.forge,
          severity: state.filters.severity,
          fixableOnly: state.filters.fixableOnly,
          kevOnly: state.filters.kevOnly,
          rootfullOnly: state.filters.rootfullOnly,
        },
        count: filteredApps.length,
        apps: filteredApps,
      });
    });

    root.querySelectorAll("[data-kpi-sev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sev = btn.getAttribute("data-kpi-sev");
        state.filters.severity = state.filters.severity === sev ? "" : sev;
        state.filters.page = 1;
        renderAppsView();
      });
    });
    root.querySelectorAll("[data-kpi-kev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filters.kevOnly = !state.filters.kevOnly;
        state.filters.page = 1;
        renderAppsView();
      });
    });
    root.querySelectorAll("[data-kpi-reset]").forEach((btn) => {
      btn.addEventListener("click", resetAll);
    });

    root.querySelectorAll("tr[data-app-href]").forEach((row) => {
      row.addEventListener("click", (e) => {
        if (e.target.closest("a, button")) return;
        window.location.hash = row.getAttribute("data-app-href");
      });
    });

    root.querySelectorAll("[data-apps-page]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filters.page = Number(btn.getAttribute("data-apps-page"));
        renderAppsView();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  async function ensureImageDetails(imageRefs) {
    const missing = imageRefs.filter((ref) => {
      const img = state.report.images[ref];
      if (!img) return false;
      if (Array.isArray(img.vulnerabilities)) return false;
      if (state.imageDetailsCache.has(ref)) return false;
      return Boolean(img.detail_file);
    });
    if (missing.length === 0) return;

    await Promise.all(
      missing.map(async (ref) => {
        const img = state.report.images[ref];
        try {
          const res = await fetch(img.detail_file, { cache: "no-cache" });
          if (res.ok) {
            const payload = await res.json();
            state.imageDetailsCache.set(ref, payload);
          } else {
            state.imageDetailsCache.set(ref, { vulnerabilities: [] });
          }
        } catch (_) {
          state.imageDetailsCache.set(ref, { vulnerabilities: [] });
        }
      })
    );
  }

  function getImageVulnerabilities(ref) {
    const img = state.report.images[ref];
    if (!img) return [];
    if (Array.isArray(img.vulnerabilities)) return img.vulnerabilities;
    const cached = state.imageDetailsCache.get(ref);
    return cached?.vulnerabilities || null;
  }

  function renderAppDetailView() {
    const { dev, moduleId } = state.route;
    const app = (state.report.apps || []).find(
      (a) => a.developer.toLowerCase() === (dev || "").toLowerCase() && a.module_id.toLowerCase() === (moduleId || "").toLowerCase()
    );

    if (!app) {
      root.innerHTML = `
        <div class="empty-state">
          <h2>App nicht gefunden</h2>
          <p class="mono">${esc(dev)} / ${esc(moduleId)}</p>
          <a class="btn btn-primary" href="#/apps">${esc(t("backToApps"))}</a>
        </div>
      `;
      return;
    }

    const needsFetch = (app.images || []).some((ref) => {
      const img = state.report.images[ref];
      return img && img.detail_file && !Array.isArray(img.vulnerabilities) && !state.imageDetailsCache.has(ref);
    });

    if (needsFetch) {
      root.innerHTML = `
        <nav class="breadcrumb" aria-label="Breadcrumb">
          <a href="#/apps">← ${esc(t("backToApps"))}</a>
          <span>/</span>
          <strong>${esc(app.name)}</strong>
        </nav>
        <div class="loading-shell" role="status" aria-busy="true">
          <div class="skeleton skeleton-bar"></div>
          <div class="skeleton skeleton-table"></div>
        </div>
      `;
      ensureImageDetails(app.images || []).then(() => {
        if (state.route.tab === "app" && state.route.moduleId === moduleId && state.route.dev === dev) {
          renderAppDetailView();
        }
      });
      return;
    }

    const f = state.filters;
    const allFindings = [];
    for (const ref of app.images || []) {
      const vulns = getImageVulnerabilities(ref) || [];
      for (const v of vulns) {
        allFindings.push({ ...v, image_ref: ref, meta: state.report.cves[v.cve_id] || {} });
      }
    }

    const qTokens = f.detailQ.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const filteredFindings = allFindings.filter((item) => {
      if (f.detailImage && item.image_ref !== f.detailImage) return false;
      if (f.detailSeverity && item.severity !== f.detailSeverity) return false;
      if (f.detailFixable && !item.fixable) return false;
      if (qTokens.length > 0) {
        const hay = `${item.cve_id} ${item.pkg_name} ${item.installed_version} ${item.fixed_version || ""} ${item.image_ref} ${item.meta.title || ""}`.toLowerCase();
        for (const tok of qTokens) {
          if (!hay.includes(tok)) return false;
        }
      }
      return true;
    });

    filteredFindings.sort(
      (a, b) =>
        (b.kev ? 1 : 0) - (a.kev ? 1 : 0) ||
        (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99) ||
        (b.cvss_score || 0) - (a.cvss_score || 0) ||
        a.cve_id.localeCompare(b.cve_id)
    );

    const totalDetailPages = Math.max(1, Math.ceil(filteredFindings.length / DETAIL_PAGE_SIZE));
    if (f.detailPage > totalDetailPages) f.detailPage = totalDetailPages;
    const detailSlice = filteredFindings.slice((f.detailPage - 1) * DETAIL_PAGE_SIZE, f.detailPage * DETAIL_PAGE_SIZE);

    const codeUrl = safeUrl(app.code_url);
    const imagesHtml = (app.images || []).length
      ? (app.images || [])
          .map((ref) => {
            const img = state.report.images[ref];
            const isErr = img && img.status === "error";
            return `
              <div class="image-row ${isErr ? "image-row-error" : ""}">
                <div>
                  <div class="mono"><strong>${esc(ref)}</strong></div>
                  <div class="app-subline">
                    <span>${esc(img?.os || "OS unbekannt")}</span>
                    ${img?.digest ? `<span class="mono" title="${esc(img.digest)}">${esc(img.digest.slice(0, 19))}…</span>` : ""}
                    ${img?.status === "scanned" ? `<span class="badge badge-neutral">${esc(img.sbom_cached ? t("cachedBadge") : t("freshBadge"))}</span>` : ""}
                  </div>
                  ${img?.error ? `<div class="error-inline">${esc(img.error)}</div>` : ""}
                </div>
                <div>${img ? renderVulnCluster(img.counts, img.status) : statusBadge("pending")}</div>
              </div>
            `;
          })
          .join("")
      : `<p class="page-subtitle">${esc(t("noImagesBadge"))}</p>`;

    const imageOptions = (app.images || [])
      .map((ref) => `<option value="${esc(ref)}" ${f.detailImage === ref ? "selected" : ""}>${esc(ref)}</option>`)
      .join("");

    const vulnRows = detailSlice
      .map((v) => {
        const cveUrl = safeUrl(v.meta.primary_url) || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve_id)}`;
        return `
          <tr>
            <td class="mono">
              <a href="${esc(cveUrl)}" target="_blank" rel="noopener noreferrer">${esc(v.cve_id)}</a>
              ${v.kev ? `<div><span class="badge badge-kev">CISA KEV</span></div>` : ""}
            </td>
            <td>${severityBadge(v.severity)}</td>
            <td class="mono num-cell">${v.cvss_score != null ? v.cvss_score.toFixed(1) : "—"}</td>
            <td class="mono">${esc(v.pkg_name)}</td>
            <td class="mono">${esc(v.installed_version || "—")}</td>
            <td class="mono">${v.fixed_version ? `<span class="badge badge-none">${esc(v.fixed_version)}</span>` : "—"}</td>
            <td>
              <div class="mono" style="font-size:0.76rem">${esc(v.image_ref)}</div>
              <div class="app-subline">${esc(v.target)} (${esc(v.target_type)})</div>
            </td>
          </tr>
        `;
      })
      .join("");

    root.innerHTML = `
      <nav class="breadcrumb" aria-label="Breadcrumb">
        <a href="#/apps">← ${esc(t("backToApps"))}</a>
        <span>/</span>
        <span>${esc(app.developer)}</span>
        <span>/</span>
        <strong>${esc(app.name)}</strong>
      </nav>

      <section class="panel">
        <div class="page-header" style="margin-bottom:0.5rem">
          <div>
            <div class="app-title-line">
              <h1>${esc(app.name)}</h1>
              <span class="badge badge-kind-${esc(app.kind)}">${esc(app.kind)}</span>
              ${app.rootfull ? `<span class="badge badge-warn">rootfull</span>` : ""}
              ${app.archived ? `<span class="badge badge-neutral">archived</span>` : ""}
            </div>
            <p class="page-subtitle">${esc(app.description?.[state.lang] || app.description?.en || "")}</p>
          </div>
          <div class="pill-group">
            ${codeUrl ? `<a class="btn btn-sm" href="${esc(codeUrl)}" target="_blank" rel="noopener noreferrer">Code Repo ↗</a>` : ""}
            <button type="button" class="btn btn-primary btn-sm" id="btn-export-app">${esc(t("exportAppJson"))}</button>
          </div>
        </div>

        <dl class="meta-grid">
          <div class="meta-item"><dt>Module ID</dt><dd class="mono">${esc(app.module_id)}</dd></div>
          <div class="meta-item"><dt>Developer</dt><dd>${esc(app.developer)}</dd></div>
          <div class="meta-item"><dt>Version</dt><dd class="mono">${esc(app.scanned_version || "—")}</dd></div>
          <div class="meta-item"><dt>Forges</dt><dd class="mono">${esc((app.forges || []).join(", "))}</dd></div>
          <div class="meta-item"><dt>Max CVSS</dt><dd class="mono">${app.max_cvss != null ? app.max_cvss.toFixed(1) : "—"}</dd></div>
          <div class="meta-item"><dt>Status</dt><dd>${renderVulnCluster(app.counts, app.status)}</dd></div>
        </dl>
      </section>

      <section class="panel">
        <h2>${esc(t("detailsImages"))} (${(app.images || []).length})</h2>
        <div class="image-list">${imagesHtml}</div>
      </section>

      <section class="panel">
        <h2>${esc(t("detailsVulns"))} (${fmtNum(filteredFindings.length)} / ${fmtNum(allFindings.length)})</h2>
        <div class="toolbar-row" style="margin-bottom:0.75rem">
          <div class="search-wrap">
            <svg class="search-icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.8 10.8L14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
            <input id="detail-search" class="search-input" type="search" value="${esc(f.detailQ)}" placeholder="CVE-ID, Paket, Version…">
          </div>
          <select id="detail-image" class="select-control" aria-label="Image filtern">
            <option value="">${esc(t("allAppImages"))}</option>
            ${imageOptions}
          </select>
          <select id="detail-sev" class="select-control" aria-label="Severity filtern">
            <option value="">${esc(t("allSeverities"))}</option>
            ${SEVERITY_ORDER.map((sv) => `<option value="${sv}" ${f.detailSeverity === sv ? "selected" : ""}>${sv}</option>`).join("")}
          </select>
          <button type="button" class="pill-toggle" id="detail-fixable" aria-pressed="${f.detailFixable}">${esc(t("onlyFixable"))}</button>
        </div>

        ${
          detailSlice.length
            ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">${esc(t("colCve"))}</th>
                  <th scope="col">${esc(t("colSeverity"))}</th>
                  <th scope="col">CVSS</th>
                  <th scope="col">${esc(t("colPackage"))}</th>
                  <th scope="col">${esc(t("colInstalled"))}</th>
                  <th scope="col">${esc(t("colFixed"))}</th>
                  <th scope="col">${esc(t("colTarget"))}</th>
                </tr>
              </thead>
              <tbody>${vulnRows}</tbody>
            </table>
          </div>
          ${renderPagination(filteredFindings.length, f.detailPage, "data-detail-page", DETAIL_PAGE_SIZE)}
        `
            : `
          <div class="empty-state">
            <h2>${esc(t("noVulnsTitle"))}</h2>
            <p>${esc(t("noVulnsDesc"))}</p>
          </div>
        `
        }
      </section>
    `;

    document.getElementById("btn-export-app")?.addEventListener("click", () => {
      const imageDetails = {};
      for (const ref of app.images || []) {
        const meta = state.report.images[ref];
        if (!meta) continue;
        imageDetails[ref] = {
          ...meta,
          vulnerabilities: getImageVulnerabilities(ref) || [],
        };
      }
      downloadJsonObject(`ns8-cve-${app.developer}-${app.module_id}.json`, {
        exported_at: new Date().toISOString(),
        report_generated_at: state.report.generated_at,
        app,
        images: imageDetails,
      });
    });

    const dSearch = document.getElementById("detail-search");
    if (dSearch) {
      dSearch.addEventListener("input", (e) => {
        state.filters.detailQ = e.target.value;
        state.filters.detailPage = 1;
        renderAppDetailView();
        const next = document.getElementById("detail-search");
        if (next) {
          next.focus();
          next.setSelectionRange(next.value.length, next.value.length);
        }
      });
    }
    document.getElementById("detail-image")?.addEventListener("change", (e) => {
      state.filters.detailImage = e.target.value;
      state.filters.detailPage = 1;
      renderAppDetailView();
    });
    document.getElementById("detail-sev")?.addEventListener("change", (e) => {
      state.filters.detailSeverity = e.target.value;
      state.filters.detailPage = 1;
      renderAppDetailView();
    });
    document.getElementById("detail-fixable")?.addEventListener("click", () => {
      state.filters.detailFixable = !state.filters.detailFixable;
      state.filters.detailPage = 1;
      renderAppDetailView();
    });
    root.querySelectorAll("[data-detail-page]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filters.detailPage = Number(btn.getAttribute("data-detail-page"));
        renderAppDetailView();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  function renderCvesView() {
    const f = state.filters;
    const tokens = f.cveQ.trim().toLowerCase().split(/\s+/).filter(Boolean);

    const allCves = Object.values(state.report.cves || []).map((c) => {
      const apps = state.index.appsByCve.get(c.id) || [];
      const imgs = state.index.imagesByCve.get(c.id) || new Set();
      const pkgs = state.index.pkgsByCve.get(c.id) || new Set();
      return { ...c, affected_apps: apps.length, affected_images: imgs.size, packages: Array.from(pkgs), app_names: apps.map((a) => a.name) };
    });

    const filtered = allCves.filter((c) => {
      if (f.cveKevOnly && !c.kev) return false;
      if (f.cveSeverity && c.severity !== f.cveSeverity) return false;
      if (tokens.length > 0) {
        const hay = `${c.id} ${c.title || ""} ${c.description || ""} ${(c.cwe_ids || []).join(" ")} ${c.packages.join(" ")} ${c.app_names.join(" ")}`.toLowerCase();
        for (const tok of tokens) {
          if (!hay.includes(tok)) return false;
        }
      }
      return true;
    });

    if (f.cveSort === "apps") {
      filtered.sort((a, b) => b.affected_apps - a.affected_apps || (b.cvss_score || 0) - (a.cvss_score || 0));
    } else if (f.cveSort === "cvss") {
      filtered.sort((a, b) => (b.cvss_score || -1) - (a.cvss_score || -1) || b.affected_apps - a.affected_apps);
    } else {
      filtered.sort(
        (a, b) =>
          (b.kev ? 1 : 0) - (a.kev ? 1 : 0) ||
          (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99) ||
          b.affected_apps - a.affected_apps ||
          (b.cvss_score || 0) - (a.cvss_score || 0)
      );
    }

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (f.cvePage > totalPages) f.cvePage = totalPages;
    const slice = filtered.slice((f.cvePage - 1) * PAGE_SIZE, f.cvePage * PAGE_SIZE);

    const rows = slice
      .map((c) => {
        const url = safeUrl(c.primary_url) || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`;
        const filterHref = `#/apps?q=${encodeURIComponent(c.id)}`;
        return `
          <tr>
            <td class="mono">
              <a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a>
              ${c.kev ? `<div><span class="badge badge-kev">CISA KEV</span></div>` : ""}
            </td>
            <td>${severityBadge(c.severity)}</td>
            <td class="mono num-cell">${c.cvss_score != null ? c.cvss_score.toFixed(1) : "—"}</td>
            <td>
              <div>${esc(c.title || c.description || "—")}</div>
              <div class="app-subline mono">${esc(c.packages.slice(0, 6).join(", "))}${c.packages.length > 6 ? " …" : ""}</div>
            </td>
            <td class="num-cell"><a class="btn btn-sm btn-subtle" href="${esc(filterHref)}">${fmtNum(c.affected_apps)} ${c.affected_apps === 1 ? "App" : "Apps"}</a></td>
            <td class="num-cell hide-mobile">${fmtNum(c.affected_images)}</td>
          </tr>
        `;
      })
      .join("");

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>${esc(t("cvesTitle"))}</h1>
          <p class="page-subtitle">${esc(t("cvesSubtitle"))}</p>
        </div>
      </div>

      <section class="toolbar">
        <div class="toolbar-row">
          <div class="search-wrap">
            <svg class="search-icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.8 10.8L14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
            <input id="cve-search" class="search-input" type="search" value="${esc(f.cveQ)}" placeholder="${esc(t("searchCvesPlaceholder"))}">
          </div>
          <select id="cve-sev" class="select-control" aria-label="Severity">
            <option value="">${esc(t("allSeverities"))}</option>
            ${SEVERITY_ORDER.map((sv) => `<option value="${sv}" ${f.cveSeverity === sv ? "selected" : ""}>${sv}</option>`).join("")}
          </select>
          <select id="cve-sort" class="select-control" aria-label="Sortierung">
            <option value="risk" ${f.cveSort === "risk" ? "selected" : ""}>${esc(t("sortRisk"))}</option>
            <option value="apps" ${f.cveSort === "apps" ? "selected" : ""}>${esc(t("sortAppsCount"))}</option>
            <option value="cvss" ${f.cveSort === "cvss" ? "selected" : ""}>${esc(t("sortCvss"))}</option>
          </select>
          <button type="button" class="pill-toggle" id="cve-kev-only" aria-pressed="${f.cveKevOnly}">${esc(t("onlyKev"))}</button>
        </div>
        <div class="toolbar-footer">
          <span class="mono">${fmtNum(filtered.length)} / ${fmtNum(allCves.length)} CVEs</span>
        </div>
      </section>

      ${
        slice.length
          ? `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">${esc(t("colCve"))}</th>
                <th scope="col">${esc(t("colSeverity"))}</th>
                <th scope="col">CVSS</th>
                <th scope="col">${esc(t("colTitle"))}</th>
                <th scope="col">${esc(t("colAffectedApps"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colAffectedImages"))}</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
        ${renderPagination(filtered.length, f.cvePage, "data-cves-page")}
      `
          : `<div class="empty-state"><h2>${esc(t("noResultsTitle"))}</h2><p>${esc(t("noResultsDesc"))}</p></div>`
      }
    `;

    const cSearch = document.getElementById("cve-search");
    if (cSearch) {
      cSearch.addEventListener("input", (e) => {
        state.filters.cveQ = e.target.value;
        state.filters.cvePage = 1;
        renderCvesView();
        const next = document.getElementById("cve-search");
        if (next) {
          next.focus();
          next.setSelectionRange(next.value.length, next.value.length);
        }
      });
    }
    document.getElementById("cve-sev")?.addEventListener("change", (e) => {
      state.filters.cveSeverity = e.target.value;
      state.filters.cvePage = 1;
      renderCvesView();
    });
    document.getElementById("cve-sort")?.addEventListener("change", (e) => {
      state.filters.cveSort = e.target.value;
      state.filters.cvePage = 1;
      renderCvesView();
    });
    document.getElementById("cve-kev-only")?.addEventListener("click", () => {
      state.filters.cveKevOnly = !state.filters.cveKevOnly;
      state.filters.cvePage = 1;
      renderCvesView();
    });
    root.querySelectorAll("[data-cves-page]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filters.cvePage = Number(btn.getAttribute("data-cves-page"));
        renderCvesView();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  function renderImagesView() {
    const f = state.filters;
    const allImages = Object.values(state.report.images || []).map((img) => ({
      ...img,
      used_by: state.index.appsByImage.get(img.ref) || [],
    }));
    const registries = Array.from(new Set(allImages.map((i) => i.registry))).sort();
    const tokens = f.imgQ.trim().toLowerCase().split(/\s+/).filter(Boolean);

    const filtered = allImages.filter((img) => {
      if (f.imgRegistry && img.registry !== f.imgRegistry) return false;
      if (f.imgStatus && img.status !== f.imgStatus) return false;
      if (tokens.length > 0) {
        const hay = `${img.ref} ${img.registry} ${img.os || ""} ${img.digest || ""} ${img.used_by.map((a) => a.name).join(" ")}`.toLowerCase();
        for (const tok of tokens) {
          if (!hay.includes(tok)) return false;
        }
      }
      return true;
    });

    if (f.imgSort === "apps") {
      filtered.sort((a, b) => b.used_by.length - a.used_by.length || b.counts.CRITICAL - a.counts.CRITICAL);
    } else if (f.imgSort === "total") {
      filtered.sort((a, b) => b.counts.total - a.counts.total || a.ref.localeCompare(b.ref));
    } else {
      filtered.sort(
        (a, b) =>
          b.counts.kev - a.counts.kev ||
          b.counts.CRITICAL - a.counts.CRITICAL ||
          b.counts.HIGH - a.counts.HIGH ||
          b.counts.total - a.counts.total ||
          a.ref.localeCompare(b.ref)
      );
    }

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (f.imgPage > totalPages) f.imgPage = totalPages;
    const slice = filtered.slice((f.imgPage - 1) * PAGE_SIZE, f.imgPage * PAGE_SIZE);

    const rows = slice
      .map((img) => {
        const filterAppsHref = `#/apps?q=${encodeURIComponent(img.ref)}`;
        return `
          <tr>
            <td>
              <div class="mono">${esc(img.ref)}</div>
              <div class="app-subline">
                <span>${esc(img.registry)}</span>
                ${img.digest ? `<span class="mono">${esc(img.digest.slice(0, 19))}…</span>` : ""}
              </div>
              ${img.error ? `<div class="error-inline">${esc(img.error)}</div>` : ""}
            </td>
            <td class="hide-mobile mono">${esc(img.os || "—")}</td>
            <td>${renderVulnCluster(img.counts, img.status)}</td>
            <td class="num-cell hide-mobile">${fmtNum(img.counts.fixable)}</td>
            <td class="num-cell">
              <a class="btn btn-sm btn-subtle" href="${esc(filterAppsHref)}">${fmtNum(img.used_by.length)} ${img.used_by.length === 1 ? "App" : "Apps"}</a>
            </td>
          </tr>
        `;
      })
      .join("");

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>${esc(t("imagesTitle"))}</h1>
          <p class="page-subtitle">${esc(t("imagesSubtitle"))}</p>
        </div>
      </div>

      <section class="toolbar">
        <div class="toolbar-row">
          <div class="search-wrap">
            <svg class="search-icon" viewBox="0 0 16 16" width="15" height="15" aria-hidden="true"><circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10.8 10.8L14 14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
            <input id="img-search" class="search-input" type="search" value="${esc(f.imgQ)}" placeholder="${esc(t("searchImagesPlaceholder"))}">
          </div>
          <select id="img-reg" class="select-control" aria-label="Registry">
            <option value="">Alle Registries</option>
            ${registries.map((r) => `<option value="${esc(r)}" ${f.imgRegistry === r ? "selected" : ""}>${esc(r)}</option>`).join("")}
          </select>
          <select id="img-status" class="select-control" aria-label="Status">
            <option value="">Alle Status</option>
            <option value="scanned" ${f.imgStatus === "scanned" ? "selected" : ""}>scanned</option>
            <option value="pending" ${f.imgStatus === "pending" ? "selected" : ""}>pending</option>
            <option value="error" ${f.imgStatus === "error" ? "selected" : ""}>error</option>
          </select>
          <select id="img-sort" class="select-control" aria-label="Sortierung">
            <option value="risk" ${f.imgSort === "risk" ? "selected" : ""}>${esc(t("sortRisk"))}</option>
            <option value="apps" ${f.imgSort === "apps" ? "selected" : ""}>${esc(t("sortAppsCount"))}</option>
            <option value="total" ${f.imgSort === "total" ? "selected" : ""}>${esc(t("sortTotal"))}</option>
          </select>
        </div>
        <div class="toolbar-footer">
          <span class="mono">${fmtNum(filtered.length)} / ${fmtNum(allImages.length)} Images</span>
        </div>
      </section>

      ${
        slice.length
          ? `
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">${esc(t("colImageRef"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colOs"))}</th>
                <th scope="col">${esc(t("colVulns"))}</th>
                <th scope="col" class="hide-mobile">${esc(t("colFixable"))}</th>
                <th scope="col">${esc(t("colAffectedApps"))}</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
        ${renderPagination(filtered.length, f.imgPage, "data-imgs-page")}
      `
          : `<div class="empty-state"><h2>${esc(t("noResultsTitle"))}</h2><p>${esc(t("noResultsDesc"))}</p></div>`
      }
    `;

    const iSearch = document.getElementById("img-search");
    if (iSearch) {
      iSearch.addEventListener("input", (e) => {
        state.filters.imgQ = e.target.value;
        state.filters.imgPage = 1;
        renderImagesView();
        const next = document.getElementById("img-search");
        if (next) {
          next.focus();
          next.setSelectionRange(next.value.length, next.value.length);
        }
      });
    }
    document.getElementById("img-reg")?.addEventListener("change", (e) => {
      state.filters.imgRegistry = e.target.value;
      state.filters.imgPage = 1;
      renderImagesView();
    });
    document.getElementById("img-status")?.addEventListener("change", (e) => {
      state.filters.imgStatus = e.target.value;
      state.filters.imgPage = 1;
      renderImagesView();
    });
    document.getElementById("img-sort")?.addEventListener("change", (e) => {
      state.filters.imgSort = e.target.value;
      state.filters.imgPage = 1;
      renderImagesView();
    });
    root.querySelectorAll("[data-imgs-page]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filters.imgPage = Number(btn.getAttribute("data-imgs-page"));
        renderImagesView();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  function renderTrendSvg(history) {
    if (!history || history.length === 0) {
      return `<p class="page-subtitle">Noch keine historischen Datenpunkte vorhanden.</p>`;
    }
    const W = 720;
    const H = 200;
    const pad = { top: 16, right: 20, bottom: 28, left: 48 };
    const plotW = W - pad.left - pad.right;
    const plotH = H - pad.top - pad.bottom;

    const maxVal = Math.max(
      1,
      ...history.map((h) => Math.max(h.critical_total || 0, h.high_total || 0, h.unique_cves || 0))
    );

    const xAt = (i) => (history.length === 1 ? pad.left + plotW / 2 : pad.left + (i / (history.length - 1)) * plotW);
    const yAt = (v) => pad.top + plotH - (v / maxVal) * plotH;

    const makePath = (key) =>
      history.map((h, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(h[key] || 0).toFixed(1)}`).join(" ");

    const makeDots = (key, color) =>
      history
        .map((h, i) => {
          const cx = xAt(i).toFixed(1);
          const cy = yAt(h[key] || 0).toFixed(1);
          const label =
            history.length === 1
              ? `<text x="${(xAt(i) + 10).toFixed(1)}" y="${(yAt(h[key] || 0) + 4).toFixed(1)}" fill="${color}" font-size="11" font-family="ui-monospace,monospace">${fmtNum(h[key] || 0)}</text>`
              : "";
          return `<circle cx="${cx}" cy="${cy}" r="3.5" fill="${color}"><title>${esc(h.date)}: ${fmtNum(h[key] || 0)}</title></circle>${label}`;
        })
        .join("");

    const labels =
      history.length === 1
        ? `<text x="${xAt(0)}" y="${H - 6}" text-anchor="middle" fill="#768390" font-size="11">${esc(history[0].date)}</text>`
        : [0, history.length - 1]
            .map(
              (idx) =>
                `<text x="${xAt(idx)}" y="${H - 6}" text-anchor="${idx === 0 ? "start" : "end"}" fill="#768390" font-size="11">${esc(history[idx].date)}</text>`
            )
            .join("");

    return `
      <div class="chart-legend">
        <span><i class="legend-dot" style="background:#4cc2ff"></i>Unique CVEs</span>
        <span><i class="legend-dot" style="background:#ffa657"></i>HIGH Findings</span>
        <span><i class="legend-dot" style="background:#ff7b72"></i>CRITICAL Findings</span>
      </div>
      <div class="chart-box">
        <svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Historischer CVE-Verlauf">
          <line x1="${pad.left}" y1="${pad.top}" x2="${pad.left}" y2="${H - pad.bottom}" stroke="#2b3440"/>
          <line x1="${pad.left}" y1="${H - pad.bottom}" x2="${W - pad.right}" y2="${H - pad.bottom}" stroke="#2b3440"/>
          <text x="${pad.left - 8}" y="${pad.top + 4}" text-anchor="end" fill="#768390" font-size="11">${fmtNum(maxVal)}</text>
          <text x="${pad.left - 8}" y="${H - pad.bottom}" text-anchor="end" fill="#768390" font-size="11">0</text>
          <path d="${makePath("unique_cves")}" fill="none" stroke="#4cc2ff" stroke-width="2"/>
          <path d="${makePath("high_total")}" fill="none" stroke="#ffa657" stroke-width="2"/>
          <path d="${makePath("critical_total")}" fill="none" stroke="#ff7b72" stroke-width="2"/>
          ${makeDots("unique_cves", "#4cc2ff")}
          ${makeDots("high_total", "#ffa657")}
          ${makeDots("critical_total", "#ff7b72")}
          ${labels}
        </svg>
      </div>
    `;
  }

  function renderStatsView() {
    const forges = state.report.forges || [];
    const forgeRows = forges
      .map((fg) => {
        const apps = (state.report.apps || []).filter((a) => (a.forges || []).includes(fg.id));
        const withCrit = apps.filter((a) => a.counts.CRITICAL > 0).length;
        const withHigh = apps.filter((a) => a.counts.HIGH > 0).length;
        const clean = apps.filter((a) => a.status === "scanned" && a.counts.total === 0).length;
        const stCls =
          fg.repodata_status === "ok"
            ? "badge-none"
            : fg.repodata_status === "fallback"
            ? "badge-warn"
            : fg.repodata_status === "skipped"
            ? "badge-neutral"
            : "badge-critical";
        return `
          <tr>
            <td>
              <a href="#/apps?forge=${encodeURIComponent(fg.id)}"><strong>${esc(fg.id)}</strong></a>
              <div class="app-subline">${esc(fg.name)}</div>
            </td>
            <td><span class="badge badge-kind-${esc(fg.kind)}">${esc(fg.kind)}</span></td>
            <td><span class="badge ${stCls}">${esc(fg.repodata_status)}</span></td>
            <td class="num-cell">${fmtNum(fg.app_count)}</td>
            <td class="num-cell">${withCrit > 0 ? severityBadge("CRITICAL", withCrit) : "0"}</td>
            <td class="num-cell">${withHigh > 0 ? severityBadge("HIGH", withHigh) : "0"}</td>
            <td class="num-cell">${fmtNum(clean)}</td>
          </tr>
        `;
      })
      .join("");

    const jsonUrl = new URL("cve-report.json", window.location.href).href;
    const fullGzUrl = new URL("cve-report-full.json.gz", window.location.href).href;

    root.innerHTML = `
      <div class="page-header">
        <div>
          <h1>${esc(t("statsTitle"))}</h1>
          <p class="page-subtitle">${esc(t("statsSubtitle"))}</p>
        </div>
        <div class="pill-group">
          <a class="btn btn-primary" href="cve-report.json" download="ns8-cve-report.json">${esc(t("downloadFullJson"))}</a>
          <a class="btn" href="cve-report-full.json.gz" download="ns8-cve-report-full.json.gz">${esc(t("downloadFullGz"))}</a>
        </div>
      </div>

      <section class="panel">
        <h2>${esc(t("trendHistory"))}</h2>
        ${renderTrendSvg(state.stats?.history || [])}
      </section>

      <section class="panel">
        <h2>${esc(t("forgeHealth"))}</h2>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Forge</th>
                <th scope="col">Typ</th>
                <th scope="col">repodata.json</th>
                <th scope="col">Apps</th>
                <th scope="col">Mit CRITICAL</th>
                <th scope="col">Mit HIGH</th>
                <th scope="col">Clean</th>
              </tr>
            </thead>
            <tbody>${forgeRows}</tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <h2>${esc(t("jsonUsage"))}</h2>
        <p class="page-subtitle">Schema-Version <span class="mono">${esc(state.report.schema_version)}</span> · Index: <a class="mono" href="cve-report.json">${esc(jsonUrl)}</a> · Vollarchiv: <a class="mono" href="cve-report-full.json.gz">${esc(fullGzUrl)}</a></p>
        <div class="code-grid">
          <div>
            <strong>jq — Alle Apps mit CRITICAL CVEs (Index)</strong>
            <pre class="code-block">curl -sL ${esc(jsonUrl)} | \\
  jq '.apps[] | select(.counts.CRITICAL &gt; 0) | {id, developer, version: .scanned_version, critical: .counts.CRITICAL, kev: .counts.kev}'</pre>
          </div>
          <div>
            <strong>Python — Paket-Details aus Vollarchiv (.json.gz)</strong>
            <pre class="code-block">import gzip, json, urllib.request
with gzip.open(urllib.request.urlopen("${esc(fullGzUrl)}")) as f:
    data = json.load(f)
cve = "CVE-2026-143951"
affected = [a["id"] for a in data["apps"] if cve in a["cve_ids"]]
print(affected)</pre>
          </div>
        </div>
      </section>
    `;
  }

  function renderError(err) {
    root.innerHTML = `
      <div class="error-state" role="alert">
        <h2>${esc(t("loadErrorTitle"))}</h2>
        <p>${esc(t("loadErrorDesc"))}</p>
        <p class="mono" style="color:var(--sev-critical)">${esc(err?.message || String(err))}</p>
        <button type="button" class="btn btn-primary" id="btn-retry">${esc(t("retry"))}</button>
      </div>
    `;
    document.getElementById("btn-retry")?.addEventListener("click", loadData);
  }

  function render() {
    updateNavHighlight();
    document.documentElement.lang = state.lang;
    langSelect.value = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });

    if (state.error) {
      renderError(state.error);
      return;
    }
    if (!state.report) return;

    if (footerMeta) {
      footerMeta.innerHTML = `
        <span><a href="https://github.com/BLS-ISP/ns8-cveScan" target="_blank" rel="noopener noreferrer">BLS-ISP/ns8-cveScan</a> · Schema ${esc(state.report.schema_version)} · Quelle: <a href="https://github.com/NethServer/ns8-apps" target="_blank" rel="noopener noreferrer">NethServer/ns8-apps</a></span>
        <span class="mono">${esc(t("scanInfo")(fmtDate(state.report.generated_at), state.report.scanner?.version))}</span>
      `;
    }

    if (state.route.tab === "app") {
      renderAppDetailView();
    } else if (state.route.tab === "cves") {
      renderCvesView();
    } else if (state.route.tab === "images") {
      renderImagesView();
    } else if (state.route.tab === "stats") {
      renderStatsView();
    } else {
      renderAppsView();
    }
  }

  async function loadData() {
    state.error = null;
    try {
      const [reportRes, statsRes] = await Promise.all([
        fetch("cve-report.json", { cache: "no-cache" }),
        fetch("stats.json", { cache: "no-cache" }).catch(() => null),
      ]);
      if (!reportRes.ok) {
        throw new Error(`HTTP ${reportRes.status} (${reportRes.statusText})`);
      }
      state.report = await reportRes.json();
      state.index = buildSearchIndex(state.report);
      if (statsRes && statsRes.ok) {
        try {
          state.stats = await statsRes.json();
        } catch (_) {
          state.stats = null;
        }
      }
      parseRoute();
      render();
    } catch (err) {
      state.error = err;
      render();
    }
  }

  window.addEventListener("hashchange", () => {
    parseRoute();
    render();
  });

  langSelect.addEventListener("change", (e) => {
    state.lang = e.target.value;
    localStorage.setItem("ns8_cve_lang", state.lang);
    render();
  });

  // Global "/" shortcut to focus the active view's search box
  window.addEventListener("keydown", (e) => {
    if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      const input = root.querySelector('input[type="search"]');
      if (input) {
        e.preventDefault();
        input.focus();
      }
    }
  });

  loadData();
})();
