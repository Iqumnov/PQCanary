/**
 * PQCanary Content Script
 * Extracts real-time cryptographic footprint, active scripts, and WebCrypto usages from the current webpage.
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

(function () {
  'use strict';

  const MAX_ALGOS = 256;
  const capturedWebCryptoAlgos = new Set();

  // Establish private MessageChannel port with MAIN world interceptor so untrusted pages
  // cannot inject spoofed window CustomEvents after handshake.
  try {
    const channel = new MessageChannel();
    channel.port1.onmessage = function (ev) {
      const msg = ev.data;
      if (
        msg &&
        msg.type === 'algo' &&
        typeof msg.value === 'string' &&
        msg.value.length > 0 &&
        msg.value.length <= 128 &&
        capturedWebCryptoAlgos.size < MAX_ALGOS
      ) {
        capturedWebCryptoAlgos.add(msg.value);
      }
    };
    window.postMessage(
      { __pqcanary_handshake__: 'CONNECT_PORT' },
      window.location.origin === 'null' ? '*' : window.location.origin,
      [channel.port2]
    );
  } catch {
    // Sandboxed iframe / restricted DOM guard
  }

  function collectPageCryptoData() {
    const scripts = [];
    const scriptElements = Array.from(document.querySelectorAll("script"));

    for (const el of scriptElements) {
      if (el.src) {
        scripts.push({ type: "external", src: el.src });
      } else if (el.textContent) {
        const contentSample = el.textContent.substring(0, 100000);
        scripts.push({ type: "inline", content: contentSample });
      }
    }

    // Inspect dynamic script and WASM resource loads via Performance API
    try {
      if (window.performance && typeof performance.getEntriesByType === "function") {
        const resources = performance.getEntriesByType("resource");
        for (const res of resources) {
          if (res.name && (res.initiatorType === "script" || res.name.endsWith(".js") || res.name.endsWith(".wasm"))) {
            if (!scripts.some(s => s.src === res.name)) {
              scripts.push({ type: "dynamic", src: res.name });
            }
          }
        }
      }
    } catch {
      // Performance API not permitted
    }

    // Inspect meta tags for security / CSP
    const metaTags = Array.from(document.querySelectorAll("meta")).map(m => ({
      name: m.getAttribute("name") || m.getAttribute("http-equiv") || "",
      content: m.getAttribute("content") || ""
    })).filter(m => m.name.toLowerCase().includes("security") || m.name.toLowerCase().includes("csp") || m.name.toLowerCase().includes("crypto"));

    // Inspect ONLY executable script URLs and inline script source (never page prose/HTML body!)
    const librarySignatures = [];
    const scriptCorpus = scripts
      .map(s => (s.src || "") + "\n" + (s.content || ""))
      .join("\n")
      .substring(0, 200000);

    if (/\bCryptoJS\b|crypto-js/i.test(scriptCorpus)) librarySignatures.push("CryptoJS (Classical Crypto)");
    if (/\bJSEncrypt\b|jsencrypt/i.test(scriptCorpus)) librarySignatures.push("JSEncrypt (Classical RSA)");
    if (/node-forge|forge\.pkcs|forge\.pki/i.test(scriptCorpus)) librarySignatures.push("Node Forge (Classical X.509/RSA)");
    if (/\bsjcl\b/i.test(scriptCorpus)) librarySignatures.push("SJCL (Stanford JavaScript Crypto)");
    if (/(?:require\(['"]elliptic['"]\)|elliptic(?:\.min)?\.js)/i.test(scriptCorpus)) librarySignatures.push("Elliptic (Classical ECC)");
    if (/\b(?:ml[-_]?kem|crystals[-_]?kyber|kyber(?:512|768|1024))\b/i.test(scriptCorpus)) librarySignatures.push("ML-KEM / Kyber (Post-Quantum Safe)");
    if (/\b(?:ml[-_]?dsa|crystals[-_]?dilithium|slh[-_]?dsa)\b/i.test(scriptCorpus)) librarySignatures.push("ML-DSA / SLH-DSA (Post-Quantum Safe)");

    return {
      url: window.location.href,
      origin: window.location.origin,
      protocol: window.location.protocol,
      hostname: window.location.hostname,
      title: document.title,
      isHttps: window.location.protocol === "https:",
      scriptCount: scripts.length,
      scripts: scripts,
      webCryptoAlgos: Array.from(capturedWebCryptoAlgos),
      librarySignatures: librarySignatures,
      metaTags: metaTags
    };
  }

  // Handle messages from extension popup and background worker
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request && request.action === "getPageCryptoData") {
      const data = collectPageCryptoData();
      sendResponse(data);
    }
    return true;
  });
})();
