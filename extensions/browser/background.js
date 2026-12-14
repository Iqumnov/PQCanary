/**
 * PQCanary Background Service Worker (Manifest V3)
 * Manages tab security lifecycle, icon badge states, and opt-in PQMesh fleet sync.
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

const DEFAULT_MESH_API_BASE = "http://localhost:8080";
let browserScansCount = 0;
let browserFindingsCount = 0;
let lastAuditedContext = "Active Browser Tab";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    pqcanaryServerUrl: "http://localhost:3000",
    pqcanaryMeshUrl: DEFAULT_MESH_API_BASE,
    enableMeshSync: false, // Privacy-first opt-in: never transmit browsing hostnames by default
    minSeverity: "LOW",
    autoScan: true
  });
});

async function getSettings() {
  try {
    const stored = await chrome.storage.local.get([
      "pqcanaryMeshUrl",
      "enableMeshSync",
      "minSeverity",
      "autoScan"
    ]);
    return {
      meshUrl: stored.pqcanaryMeshUrl || DEFAULT_MESH_API_BASE,
      enableMeshSync: Boolean(stored.enableMeshSync),
      minSeverity: String(stored.minSeverity || "LOW").toUpperCase(),
      autoScan: stored.autoScan !== false
    };
  } catch {
    return {
      meshUrl: DEFAULT_MESH_API_BASE,
      enableMeshSync: false,
      minSeverity: "LOW",
      autoScan: true
    };
  }
}

function validateMeshUrl(raw) {
  try {
    const parsed = new URL(String(raw || "").trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    const isLoopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname.toLowerCase());
    if (!isLoopback && parsed.protocol !== "https:") return null;
    return parsed.origin + parsed.pathname.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

// Update badge and evaluate crypto security when tab updates (honoring autoScan preference)
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url || !tab.url.startsWith("http")) {
    return;
  }
  const settings = await getSettings();
  if (!settings.autoScan) {
    return;
  }

  browserScansCount++;
  try {
    const parsedUrl = new URL(tab.url);
    if (tab.url.startsWith("http://")) {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#EF4444" });
      browserFindingsCount++;
      await broadcastMeshEvent(
        "Insecure Plaintext Transport Detected",
        `Unencrypted HTTP communication on '${parsedUrl.hostname}'. Immediate TLS upgrade required.`,
        "HIGH"
      );
      await registerWithPQMesh(`http://${parsedUrl.hostname} (Plaintext Insecure)`);
    } else {
      chrome.tabs.sendMessage(tabId, { action: "getPageCryptoData" }, async (response) => {
        if (chrome.runtime.lastError || !response) {
          chrome.action.setBadgeText({ tabId, text: "?" });
          chrome.action.setBadgeBackgroundColor({ tabId, color: "#6B7280" });
          await registerWithPQMesh(`${parsedUrl.origin} (Page Uninspected)`);
          return;
        }

        const hasClassical =
          (response.webCryptoAlgos &&
            response.webCryptoAlgos.some(a =>
              /\b(?:rsa|ecdsa|ecdh|ed25519|x25519|curve25519|p-256|p-384|p-521|md5|sha-?1|des|3des|rc4|aes-(?:gcm|cbc|ctr|kw)-128)\b/i.test(a)
            )) ||
          (response.librarySignatures &&
            response.librarySignatures.some(s => s.includes("Classical") || s.includes("SJCL")));
        const hasPqc =
          response.librarySignatures &&
          response.librarySignatures.some(s => s.includes("Post-Quantum Safe"));

        if (hasClassical) {
          chrome.action.setBadgeText({ tabId, text: "C" });
          chrome.action.setBadgeBackgroundColor({ tabId, color: "#F97316" });
          browserFindingsCount++;
          await registerWithPQMesh(`${parsedUrl.origin} (Classical Cryptography Found)`);
        } else if (hasPqc) {
          chrome.action.setBadgeText({ tabId, text: "A+" });
          chrome.action.setBadgeBackgroundColor({ tabId, color: "#10B981" });
          await registerWithPQMesh(`${parsedUrl.origin} (PQC Web Library Detected)`);
        } else {
          chrome.action.setBadgeText({ tabId, text: "TLS?" });
          chrome.action.setBadgeBackgroundColor({ tabId, color: "#3B82F6" });
          await registerWithPQMesh(`${parsedUrl.origin} (DOM Clean - TLS KEX Unprobed)`);
        }
      });
    }
  } catch {
    // Ignored
  }
});

// Message listener for background network tasks and opt-in fleet synchronization
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request) return false;
  if (request.action === "setBadgeGrade") {
    const { tabId, grade, color } = request;
    if (tabId) {
      chrome.action.setBadgeText({ tabId, text: String(grade || "").slice(0, 4) });
      chrome.action.setBadgeBackgroundColor({ tabId, color: color || "#10B981" });
    }
    sendResponse({ ok: true });
  } else if (request.action === "reportAuditFindings") {
    const { url, grade, findingsCount, criticalCount } = request;
    browserFindingsCount += (findingsCount || 0);
    (async () => {
      try {
        const hostname = new URL(url).hostname;
        if (criticalCount > 0) {
          await broadcastMeshEvent(
            "Quantum Deficits Identified on Target",
            `Audited '${hostname}': Found ${criticalCount} critical quantum vulnerabilities (Grade: ${grade}).`,
            "CRITICAL"
          );
        }
        await registerWithPQMesh(`${hostname} (Grade: ${grade}, ${findingsCount} issues)`);
      } catch {
        // Ignore URL parse error
      }
      sendResponse({ ok: true });
    })();
    return true;
  } else if (request.action === "reportPqcEndpoint") {
    const { url, kexGroup, cipherSuite } = request;
    (async () => {
      await broadcastMeshEvent(
        "Live Post-Quantum TLS Verified",
        `Target '${url}' negotiated ${kexGroup || "ML-KEM-768"} hybrid key exchange (${cipherSuite || "TLS 1.3"}).`,
        "INFO"
      );
      sendResponse({ ok: true });
    })();
    return true;
  }
  return false;
});

function getBrowserNodeId() {
  const idStr = chrome.runtime.id ? chrome.runtime.id.substring(0, 8) : "chrome";
  return `node-browser-${idStr}`;
}

async function registerWithPQMesh(contextUrl) {
  const settings = await getSettings();
  if (!settings.enableMeshSync) return;
  const meshBase = validateMeshUrl(settings.meshUrl);
  if (!meshBase) return;

  if (contextUrl) lastAuditedContext = contextUrl;
  const payload = {
    node_id: getBrowserNodeId(),
    medium: "browser",
    label: "Security Audit Browser Extension",
    version: "0.1.3",
    endpoint: `chrome-extension://${chrome.runtime.id}`,
    active_context: lastAuditedContext,
    findings_count: browserFindingsCount,
    scans_count: browserScansCount,
    patches_applied: 0,
  };

  try {
    await fetch(`${meshBase}/mesh/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch {
    // Non-blocking: mesh daemon might be offline or starting up
  }
}

async function broadcastMeshEvent(title, details, severity = "INFO") {
  const settings = await getSettings();
  if (!settings.enableMeshSync) return;
  const meshBase = validateMeshUrl(settings.meshUrl);
  if (!meshBase) return;

  const payload = {
    source_node_id: getBrowserNodeId(),
    source_medium: "browser",
    title,
    details,
    severity,
  };

  try {
    await fetch(`${meshBase}/mesh/event`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch {
    // Non-blocking
  }
}
