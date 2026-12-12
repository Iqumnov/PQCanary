/**
 * PQCanary Main World WebCrypto Interceptor
 * Injected at document_start in the MAIN world to monitor cryptographic API calls.
 * Establishes a dedicated MessageChannel bridge to the isolated content script.
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

(function () {
  'use strict';

  const FLAG_SYM = Symbol.for('__pqcanary_main_interceptor__');
  if (window[FLAG_SYM]) return;
  try {
    Object.defineProperty(window, FLAG_SYM, { value: true, configurable: false, enumerable: false, writable: false });
  } catch {
    window[FLAG_SYM] = true;
  }

  // Capture pristine built-ins before untrusted page scripts can tamper with them
  const origPostMessage = window.postMessage.bind(window);
  const origAddEventListener = window.addEventListener.bind(window);
  const origRemoveEventListener = window.removeEventListener.bind(window);
  const capturedAlgos = [];
  const capturedSet = new Set();
  const MAX_CAPTURED_ALGOS = 256;

  let bridgePort = null;

  function formatAlgorithm(algo) {
    if (!algo) return null;
    if (typeof algo === 'string') return algo.slice(0, 128);
    if (typeof algo === 'object') {
      const name = typeof algo.name === 'string' ? algo.name : 'Unknown';
      const mod = typeof algo.modulusLength === 'number' ? `-${algo.modulusLength}` : '';
      const len = typeof algo.length === 'number' ? `-${algo.length}` : '';
      const curve = typeof algo.namedCurve === 'string' ? `-${algo.namedCurve}` : '';
      let hash = '';
      if (algo.hash) {
        if (typeof algo.hash === 'string') {
          hash = `/${algo.hash}`;
        } else if (typeof algo.hash.name === 'string') {
          hash = `/${algo.hash.name}`;
        }
      }
      return `${name}${mod}${len}${curve}${hash}`.slice(0, 128);
    }
    return null;
  }

  function sendToBridge(formatted) {
    if (!bridgePort) return;
    try {
      bridgePort.postMessage({ type: 'algo', value: formatted });
    } catch {
      bridgePort = null;
    }
  }

  function recordAlgo(algo) {
    const formatted = formatAlgorithm(algo);
    if (!formatted || capturedSet.has(formatted) || capturedSet.size >= MAX_CAPTURED_ALGOS) {
      return;
    }
    capturedSet.add(formatted);
    capturedAlgos.push(formatted);
    sendToBridge(formatted);
  }

  // Accept a single private MessagePort transferred from the isolated content script
  function onHandshakeMessage(event) {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.__pqcanary_handshake__ !== 'CONNECT_PORT') return;
    if (!event.ports || event.ports.length === 0) return;
    if (bridgePort) return; // Lock to first legitimate content-script handshake

    bridgePort = event.ports[0];
    origRemoveEventListener('message', onHandshakeMessage, true);
    for (let i = 0; i < capturedAlgos.length; i++) {
      sendToBridge(capturedAlgos[i]);
    }
  }
  origAddEventListener('message', onHandshakeMessage, true);

  // Hook WebCrypto SubtleCrypto methods (including wrapKey/unwrapKey)
  try {
    if (window.crypto && window.crypto.subtle) {
      const subtle = window.crypto.subtle;

      const wrapSimple = (methodName, extractor) => {
        const orig = typeof subtle[methodName] === 'function' ? subtle[methodName].bind(subtle) : null;
        if (!orig) return;
        subtle[methodName] = function (...args) {
          try {
            extractor(args);
          } catch {
            // Never disrupt page execution
          }
          return orig(...args);
        };
      };

      wrapSimple('generateKey', (a) => recordAlgo(a[0]));
      wrapSimple('importKey', (a) => recordAlgo(a[2]));
      wrapSimple('deriveKey', (a) => { recordAlgo(a[0]); recordAlgo(a[2]); });
      wrapSimple('deriveBits', (a) => recordAlgo(a[0]));
      wrapSimple('encrypt', (a) => { recordAlgo(a[0]); if (a[1] && a[1].algorithm) recordAlgo(a[1].algorithm); });
      wrapSimple('decrypt', (a) => { recordAlgo(a[0]); if (a[1] && a[1].algorithm) recordAlgo(a[1].algorithm); });
      wrapSimple('sign', (a) => { recordAlgo(a[0]); if (a[1] && a[1].algorithm) recordAlgo(a[1].algorithm); });
      wrapSimple('verify', (a) => { recordAlgo(a[0]); if (a[1] && a[1].algorithm) recordAlgo(a[1].algorithm); });
      wrapSimple('digest', (a) => recordAlgo(a[0]));
      wrapSimple('wrapKey', (a) => {
        recordAlgo(a[3]);
        if (a[1] && a[1].algorithm) recordAlgo(a[1].algorithm);
        if (a[2] && a[2].algorithm) recordAlgo(a[2].algorithm);
      });
      wrapSimple('unwrapKey', (a) => {
        recordAlgo(a[3]);
        recordAlgo(a[4]);
        if (a[2] && a[2].algorithm) recordAlgo(a[2].algorithm);
      });
    }
  } catch {
    // Sandboxed or restricted execution context
  }

  // Silence unused binding lint while keeping reference for explicit bridge safety
  void origPostMessage;
})();
