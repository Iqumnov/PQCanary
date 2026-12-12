// Import the compiled Rust WebAssembly initialization function and WasmScanner exports.
import init, { WasmScanner } from "../../../core/pkg/pqcanary_core.js";

export type WorkerScanRequest =
  | string
  | { type: "scan_source"; source: string; fileName?: string }
  | { type: "scan_files"; files: { path: string; content: string }[] };

let wasmInitialized = false;

async function ensureWasmReady(): Promise<void> {
  if (!wasmInitialized) {
    await init();
    wasmInitialized = true;
  }
}

/// WebWorker running the compiled Rust WASM 199-rule scanner off the UI main thread
/// so large multi-file browser audits stay responsive without blocking rendering.
self.onmessage = async (event: MessageEvent<WorkerScanRequest>) => {
  try {
    await ensureWasmReady();

    const payload = event.data;
    if (typeof payload === "string") {
      const resultJson = WasmScanner.scan_source(payload, "snippet.txt");
      self.postMessage({ status: "success", data: JSON.parse(resultJson) });
      return;
    }

    if (payload && payload.type === "scan_source") {
      const resultJson = WasmScanner.scan_source(
        payload.source || "",
        payload.fileName || "snippet.txt"
      );
      self.postMessage({ status: "success", data: JSON.parse(resultJson) });
      return;
    }

    if (payload && payload.type === "scan_files" && Array.isArray(payload.files)) {
      const aggregated: unknown[] = [];
      for (const file of payload.files) {
        const resultJson = WasmScanner.scan_source(file.content || "", file.path || "unknown");
        const parsed = JSON.parse(resultJson);
        if (Array.isArray(parsed)) {
          aggregated.push(...parsed);
        }
      }
      self.postMessage({ status: "success", data: aggregated });
      return;
    }

    self.postMessage({ status: "error", error: "Unsupported scan worker message payload." });
  } catch (error) {
    self.postMessage({ status: "error", error: String(error) });
  }
};
