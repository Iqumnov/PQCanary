/**
 * PQCanary Browser Extension Popup Controller
 * Executes live website cryptographic audits using the 199 PQCanary rule catalog.
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

document.addEventListener("DOMContentLoaded", async () => {
  let activeTabUrl = "";
  let activeTabId = null;

  const siteHostnameEl = document.getElementById("site-hostname");
  const siteFullUrlEl = document.getElementById("site-full-url");
  const siteProtoBadgeEl = document.getElementById("site-protocol-badge");
  const gradeBadgeEl = document.getElementById("grade-badge");
  const gradeStatusEl = document.getElementById("grade-status");
  const gradeSummaryEl = document.getElementById("grade-summary");
  const metricCriticalEl = document.getElementById("metric-critical-count");
  const metricFindingsEl = document.getElementById("metric-findings-count");
  const metricScriptsEl = document.getElementById("metric-scripts-count");
  const findingsListEl = document.getElementById("findings-list");
  const findingsPillEl = document.getElementById("findings-pill");
  const btnScanSite = document.getElementById("btn-scan-site");
  const btnDeepScan = document.getElementById("btn-deep-scan");

  // Get active tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    activeTabUrl = tab.url;
    activeTabId = tab.id;

    try {
      const urlObj = new URL(tab.url);
      siteHostnameEl.textContent = urlObj.hostname || "Webpage";
      siteFullUrlEl.textContent = tab.url;

      if (urlObj.protocol === "https:") {
        siteProtoBadgeEl.textContent = "HTTPS";
        siteProtoBadgeEl.classList.remove("insecure");
      } else if (urlObj.protocol === "http:") {
        siteProtoBadgeEl.textContent = "HTTP (Insecure)";
        siteProtoBadgeEl.classList.add("insecure");
      } else {
        siteProtoBadgeEl.textContent = `${urlObj.protocol.replace(":", "").toUpperCase()} (Restricted)`;
        siteProtoBadgeEl.classList.remove("insecure");
      }
    } catch {
      siteHostnameEl.textContent = tab.title || "Active Page";
      siteFullUrlEl.textContent = tab.url;
    }

    // Auto-run scan on popup open
    runPageAudit();
  } else {
    siteHostnameEl.textContent = "No active webpage";
    siteFullUrlEl.textContent = "Open a website to audit post-quantum security.";
  }

  btnScanSite.addEventListener("click", () => {
    runPageAudit();
  });

  btnDeepScan.addEventListener("click", async () => {
    if (activeTabUrl) {
      let baseUrl = "http://localhost:3000";
      try {
        const stored = await chrome.storage.local.get(["pqcanaryServerUrl"]);
        if (stored && stored.pqcanaryServerUrl) {
          const candidateUrl = new URL(String(stored.pqcanaryServerUrl).replace(/\/+$/, ""));
          if (candidateUrl.protocol === "http:" || candidateUrl.protocol === "https:") {
            baseUrl = candidateUrl.origin;
          }
        }
      } catch {
        // Fallback to default local UI URL
      }
      const targetUrl = `${baseUrl}/?url=${encodeURIComponent(activeTabUrl)}`;
      chrome.tabs.create({ url: targetUrl });
    }
  });

  async function runPageAudit() {
    if (!activeTabId) return;

    btnScanSite.disabled = true;
    btnScanSite.querySelector("span").textContent = "Auditing...";
    findingsListEl.innerHTML = '<div class="pq-empty-state">Inspecting active DOM, scripts, and WebCrypto APIs...</div>';

    const isWebHttp = activeTabUrl.startsWith("https://") || activeTabUrl.startsWith("http://");
    if (!isWebHttp) {
      renderRestrictedPage(activeTabUrl);
      btnScanSite.disabled = false;
      btnScanSite.querySelector("span").textContent = "Audit Current Site";
      return;
    }

    let pageData = null;
    try {
      pageData = await chrome.tabs.sendMessage(activeTabId, { action: "getPageCryptoData" });
    } catch (e) {
      pageData = {
        url: activeTabUrl,
        isHttps: activeTabUrl.startsWith("https://"),
        scripts: [],
        webCryptoAlgos: [],
        librarySignatures: []
      };
    }

    const storedPrefs = await chrome.storage.local.get(["minSeverity"]).catch(() => ({}));
    const minSeverity = String(storedPrefs.minSeverity || "LOW").toUpperCase();
    const findings = executeRuleAudit(pageData, minSeverity);
    renderAuditResults(findings, pageData);

    btnScanSite.disabled = false;
    btnScanSite.querySelector("span").textContent = "Audit Current Site";
  }

  function renderRestrictedPage(tabUrl) {
    metricFindingsEl.textContent = "0";
    metricCriticalEl.textContent = "0";
    metricScriptsEl.textContent = "0";
    findingsPillEl.textContent = "0";
    gradeBadgeEl.textContent = "N/A";
    gradeBadgeEl.className = "pq-grade-circle";
    gradeStatusEl.textContent = "Restricted Browser Page";
    gradeSummaryEl.textContent = `Internal scheme (${tabUrl.split(":")[0]}:) blocks extension DOM & script inspection.`;
    findingsListEl.innerHTML = `
      <div class="pq-empty-state">
        <div style="color: #9ca3af; font-weight: 500;">Page Inspection Not Applicable</div>
        <div style="font-size: 0.68rem; color: #71717a; margin-top: 2px;">
          Navigate to an http:// or https:// website to audit post-quantum security.
        </div>
      </div>
    `;
  }

  function compileRuleRegex(rawPattern) {
    const flagSet = new Set();
    let stripped = rawPattern.replace(/\(\?([imsx-]+)\)/g, (_, spec) => {
      const pos = spec.split("-")[0];
      if (pos.includes("i")) flagSet.add("i");
      if (pos.includes("m")) flagSet.add("m");
      if (pos.includes("s")) flagSet.add("s");
      return "";
    });
    stripped = stripped.replace(/\(\?([imsx-]+):/g, (_, spec) => {
      const pos = spec.split("-")[0];
      if (pos.includes("i")) flagSet.add("i");
      if (pos.includes("m")) flagSet.add("m");
      if (pos.includes("s")) flagSet.add("s");
      return "(?:";
    });
    try {
      return new RegExp(stripped, Array.from(flagSet).join(""));
    } catch {
      return null;
    }
  }

  const SEVERITY_RANKS = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

  function executeRuleAudit(pageData, minSeverity = "LOW") {
    const minRank = SEVERITY_RANKS[String(minSeverity || "LOW").toUpperCase()] ?? 1;
    const findings = [];
    const seenRuleIds = new Set();

    // 1. Insecure Plaintext HTTP Check
    if (!pageData.isHttps && pageData.url.startsWith("http://")) {
      findings.push({
        id: "NET-HTTP-001",
        name: "Insecure Plaintext Transport",
        severity: "CRITICAL",
        quantum_risk: "Vulnerable",
        description: "Website communicates over unencrypted plaintext HTTP. All credentials, keys, and session cookies are fully subject to eavesdropping.",
        remediation: "Enforce HTTPS transport with TLS 1.3 and hybrid post-quantum key exchange (X25519MLKEM768)."
      });
      seenRuleIds.add("NET-HTTP-001");
    }

    // 2. Scan WebCrypto Runtime Usages
    if (pageData.webCryptoAlgos && pageData.webCryptoAlgos.length > 0) {
      for (const algo of pageData.webCryptoAlgos) {
        if (/rsa/i.test(algo)) {
          if (!seenRuleIds.has("ASYM-RSA-001")) {
            findings.push({
              id: "ASYM-RSA-001",
              name: "Classical RSA in WebCrypto API",
              severity: "CRITICAL",
              quantum_risk: "Vulnerable",
              description: `Active WebCrypto API invoked with algorithm "${algo}". RSA integer factorization is completely broken by Shor's quantum algorithm.`,
              remediation: "Migrate asymmetric cryptography to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA)."
            });
            seenRuleIds.add("ASYM-RSA-001");
          }
        }
        if (/ecdsa|ecdh|ed25519|x25519|curve25519|p-256|p-384|p-521/i.test(algo)) {
          if (!seenRuleIds.has("ASYM-ECC-001")) {
            findings.push({
              id: "ASYM-ECC-001",
              name: "Classical Elliptic Curve in WebCrypto API",
              severity: "CRITICAL",
              quantum_risk: "Vulnerable",
              description: `Active WebCrypto API invoked with elliptic curve algorithm "${algo}". Elliptic curve discrete logarithm is fully broken by Shor's quantum algorithm.`,
              remediation: "Upgrade key exchange to NIST FIPS 203 (ML-KEM-768) and digital signatures to NIST FIPS 204 (ML-DSA-65)."
            });
            seenRuleIds.add("ASYM-ECC-001");
          }
        }
        if (/sha-?1|md5/i.test(algo)) {
          if (!seenRuleIds.has("HASH-WEAK-WEBCRYPTO")) {
            findings.push({
              id: "HASH-WEAK-WEBCRYPTO",
              name: "Deprecated Hash Algorithm in WebCrypto API",
              severity: "HIGH",
              quantum_risk: "Vulnerable",
              description: `Active WebCrypto API invoked with broken hash "${algo}". SHA-1/MD5 are collision-broken classically.`,
              remediation: "Replace with SHA-256, SHA-384, or SHA-512."
            });
            seenRuleIds.add("HASH-WEAK-WEBCRYPTO");
          }
        }
        if (/pbkdf2/i.test(algo)) {
          if (!seenRuleIds.has("KDF-PBKDF2-WEBCRYPTO")) {
            findings.push({
              id: "KDF-PBKDF2-WEBCRYPTO",
              name: "PBKDF2 Password KDF Detected in WebCrypto",
              severity: "LOW",
              quantum_risk: "Partial",
              description: `Active WebCrypto API invoked "${algo}". Verify iteration count (>= 600,000 for SHA-256) or migrate to Argon2id.`,
              remediation: "Ensure OWASP-recommended PBKDF2 iteration counts or migrate password hashing to Argon2id."
            });
            seenRuleIds.add("KDF-PBKDF2-WEBCRYPTO");
          }
        }
        if (/aes-(?:gcm|cbc|ctr|kw)-128\b/i.test(algo)) {
          if (!seenRuleIds.has("SYM-AES128-WEBCRYPTO")) {
            findings.push({
              id: "SYM-AES128-WEBCRYPTO",
              name: "128-Bit AES Key in WebCrypto API",
              severity: "MEDIUM",
              quantum_risk: "Partial",
              description: `Active WebCrypto API invoked 128-bit symmetric cipher "${algo}". Grover's algorithm halves symmetric key security.`,
              remediation: "Upgrade symmetric encryption to AES-256-GCM for CNSA 2.0 / post-quantum 128-bit security margin."
            });
            seenRuleIds.add("SYM-AES128-WEBCRYPTO");
          }
        }
      }
    }

    // 3. Scan Library Signatures
    if (pageData.librarySignatures) {
      for (const sig of pageData.librarySignatures) {
        if (sig.includes("Classical RSA") && !seenRuleIds.has("LIB-RSA")) {
          findings.push({
            id: "LIB-RSA",
            name: "Classical JSEncrypt Library Loaded",
            severity: "HIGH",
            quantum_risk: "Vulnerable",
            description: "Website bundles JSEncrypt library for client-side RSA encryption.",
            remediation: "Replace client-side RSA encryption with lattice-based ML-KEM or Kyber."
          });
          seenRuleIds.add("LIB-RSA");
        }
        if (sig.includes("Elliptic") && !seenRuleIds.has("LIB-ELLIPTIC")) {
          findings.push({
            id: "LIB-ELLIPTIC",
            name: "Classical Elliptic Curve JS Library",
            severity: "HIGH",
            quantum_risk: "Vulnerable",
            description: "Website references the classical `elliptic` ECDSA/ECDH library, broken by Shor's algorithm.",
            remediation: "Transition signatures and key agreement to ML-DSA / ML-KEM hybrid suites."
          });
          seenRuleIds.add("LIB-ELLIPTIC");
        }
        if (sig.includes("Forge") && !seenRuleIds.has("LIB-FORGE")) {
          findings.push({
            id: "LIB-FORGE",
            name: "Classical Node Forge Crypto Library",
            severity: "HIGH",
            quantum_risk: "Vulnerable",
            description: "Website bundles `node-forge` for classical PKCS/RSA/TLS operations.",
            remediation: "Migrate asymmetric operations to post-quantum hybrid schemes."
          });
          seenRuleIds.add("LIB-FORGE");
        }
        if (sig.includes("CryptoJS") && !seenRuleIds.has("LIB-CRYPTOJS")) {
          findings.push({
            id: "LIB-CRYPTOJS",
            name: "Classical CryptoJS Symmetric/Hash Library",
            severity: "MEDIUM",
            quantum_risk: "Partial",
            description: "Website uses `CryptoJS`, where legacy hashes/128-bit modes face classical and Grover security reductions.",
            remediation: "Verify SHA-256+ and 256-bit AEAD usage via WebCrypto or PQC hybrid libraries."
          });
          seenRuleIds.add("LIB-CRYPTOJS");
        }
        if (sig.includes("SJCL") && !seenRuleIds.has("LIB-SJCL")) {
          findings.push({
            id: "LIB-SJCL",
            name: "Stanford JavaScript Crypto Library (SJCL)",
            severity: "MEDIUM",
            quantum_risk: "Partial",
            description: "Website loads SJCL, whose NIST ECC helpers are vulnerable to Shor's algorithm.",
            remediation: "Audit SJCL ECC routines and plan migration to FIPS 203/204 primitives."
          });
          seenRuleIds.add("LIB-SJCL");
        }
        if (sig.includes("Post-Quantum Safe") && !seenRuleIds.has("PQC-SAFE")) {
          findings.push({
            id: "PQC-SAFE",
            name: "Post-Quantum Cryptography Detected",
            severity: "INFO",
            quantum_risk: "Safe",
            description: `Website bundles post-quantum library: ${sig}.`,
            remediation: "NIST FIPS 203/204 compliant implementation verified."
          });
          seenRuleIds.add("PQC-SAFE");
        }
      }
    }

    // 4. Run Builtin Rules Against Inline Scripts & Page Content
    const rules = typeof BUILTIN_RULES !== "undefined" ? BUILTIN_RULES : [];
    const scriptTexts = [];

    if (pageData.scripts) {
      for (const s of pageData.scripts) {
        if (s.content) scriptTexts.push(s.content);
        if (s.src) scriptTexts.push(s.src);
      }
    }

    const combinedCode = scriptTexts.join("\n").substring(0, 200000);

    let ruleFindingsCount = 0;
    for (const rule of rules) {
      if (seenRuleIds.has(rule.id)) continue;
      const qrLower = (rule.quantum_risk || "").toLowerCase();
      const sevUpper = (rule.severity || "").toUpperCase();
      if (qrLower === "safe" && sevUpper !== "CRITICAL" && sevUpper !== "HIGH" && sevUpper !== "MEDIUM") continue;
      if ((SEVERITY_RANKS[sevUpper] ?? 0) < minRank) continue;
      const regex = compileRuleRegex(rule.regex_pattern);
      if (regex && (regex.test(combinedCode) || regex.test(pageData.url))) {
        findings.push({
          id: rule.id,
          name: rule.name,
          severity: rule.severity,
          quantum_risk: rule.quantum_risk,
          description: rule.description,
          remediation: rule.remediation
        });
        seenRuleIds.add(rule.id);
        ruleFindingsCount += 1;
        if (ruleFindingsCount >= 25) break; // Cap rule findings at 25 for popup performance
      }
    }

    return findings.filter(f => {
      const sev = (f.severity || "INFO").toUpperCase();
      return sev === "INFO" || (SEVERITY_RANKS[sev] ?? 0) >= minRank;
    });
  }

  function renderAuditResults(findings, pageData) {
    const vulnFindings = findings.filter(f => {
      const qr = (f.quantum_risk || "").toLowerCase();
      const sev = (f.severity || "").toUpperCase();
      return sev !== "INFO" && (qr !== "safe" || sev === "CRITICAL" || sev === "HIGH" || sev === "MEDIUM");
    });
    const totalCount = vulnFindings.length;
    const criticalCount = vulnFindings.filter(f => f.severity === "CRITICAL").length;
    const highCount = vulnFindings.filter(f => f.severity === "HIGH").length;
    const safeCount = findings.filter(f => (f.quantum_risk || "").toLowerCase() === "safe").length;

    metricFindingsEl.textContent = totalCount;
    metricCriticalEl.textContent = criticalCount;
    metricScriptsEl.textContent = (pageData.scripts && pageData.scripts.length) || "0";
    findingsPillEl.textContent = totalCount;

    // Determine Security Health Grade
    let grade = safeCount > 0 ? "A+" : "OK";
    let gradeClass = "grade-a";
    let statusText = safeCount > 0 ? "Post-Quantum Cryptography Detected" : "DOM & Client Scripts Clean";
    let summaryText = safeCount > 0
      ? "Page scripts reference FIPS 203/204 primitives. Use Deep Audit to verify live TLS 1.3 server key_share."
      : "No classical cryptography detected in inspected page scripts. Use Deep Audit for live TLS 1.3 key_share probing.";
    let badgeColor = safeCount > 0 ? "#10B981" : "#3B82F6";

    if (!pageData.isHttps) {
      grade = "F";
      gradeClass = "grade-f";
      statusText = "FAIL: Insecure Plaintext HTTP";
      summaryText = "Traffic is completely unencrypted. Subject to trivial MitM interception.";
      badgeColor = "#EF4444";
    } else if (criticalCount > 0) {
      grade = "F";
      gradeClass = "grade-f";
      statusText = "CRITICAL: Quantum-Vulnerable Cryptography";
      summaryText = `${criticalCount} critical cryptographic deficits found (RSA / ECC / broken cipher).`;
      badgeColor = "#EF4444";
    } else if (highCount > 0) {
      grade = "C";
      gradeClass = "grade-c";
      statusText = "WARNING: Quantum-Vulnerable Cryptography";
      summaryText = `${highCount} high-risk classical cryptographic findings require PQC migration.`;
      badgeColor = "#F97316";
    } else if (totalCount > 0) {
      grade = "B";
      gradeClass = "grade-b";
      statusText = "NOTICE: Classical Primitives Detected";
      summaryText = `${totalCount} medium/low cryptographic finding(s) require PQC review.`;
      badgeColor = "#F59E0B";
    }

    gradeBadgeEl.textContent = grade;
    gradeBadgeEl.className = `pq-grade-circle ${gradeClass}`;
    gradeStatusEl.textContent = statusText;
    gradeSummaryEl.textContent = summaryText;

    // Send badge update to background service worker
    chrome.runtime.sendMessage({
      action: "setBadgeGrade",
      tabId: activeTabId,
      grade: grade,
      color: badgeColor
    });

    // Report audit findings for PQMesh fleet synchronization
    chrome.runtime.sendMessage({
      action: "reportAuditFindings",
      url: activeTabUrl,
      grade: grade,
      findingsCount: totalCount,
      criticalCount: criticalCount,
      highCount: highCount,
      findings: findings.slice(0, 10)
    });

    // Render findings list
    if (findings.length === 0) {
      findingsListEl.innerHTML = `
        <div class="pq-empty-state">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#10B981" stroke-width="2" style="margin-bottom: 6px;">
            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
            <polyline points="22 4 12 14.01 9 11.01"/>
          </svg>
          <div style="color: #10B981; font-weight: 500;">No Vulnerable Client Scripts Detected</div>
          <div style="font-size: 0.68rem; color: #71717a; margin-top: 2px;">
            Client DOM scripts and WebCrypto calls appear clean. Use Deep Audit to verify live TLS 1.3 key_share.
          </div>
        </div>
      `;
    } else {
      const allowedSevs = new Set(["critical", "high", "medium", "low", "info"]);
      findingsListEl.innerHTML = findings.map(f => {
        const rawSev = (f.severity || "info").toLowerCase();
        const severityClass = `severity-${allowedSevs.has(rawSev) ? rawSev : "info"}`;
        return `
          <div class="pq-finding-card ${severityClass}">
            <div class="pq-finding-top">
              <span class="pq-finding-name">${escapeHtml(f.name)}</span>
              <span class="pq-severity-tag">${escapeHtml(f.severity)}</span>
            </div>
            <div class="pq-finding-desc">${escapeHtml(f.description)}</div>
            ${f.remediation ? `<div class="pq-finding-rem">&rarr; ${escapeHtml(f.remediation)}</div>` : ""}
          </div>
        `;
      }).join("");
    }
  }

  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
});
