import { createSignal, For, Show, type Accessor, type JSX } from "solid-js";
import { CopyIconButton, copyOnCodeClick } from "../lib/copyUi";
import type {
  KerberosAuditReport,
  BinaryPatchResult,
  Pkcs11InterrogationReport,
  CbomDatalakePlan,
  PqcLatencyProfileReport,
  TranslationValidationReport,
  DynamicSymbolAuditReport,
  PqcAcmeEnrollmentPlan,
  QrngEntropyReport,
  FirmwareAttestationReport,
  KmipBatchOperationResult,
} from "../lib/tauri";

export interface EnginesHardwareAndFormalProps {
  isDarkMode: Accessor<boolean>;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCardBg: Accessor<string>;
  themeBorder: Accessor<string>;
  themeCloudyGlassStyle: () => JSX.CSSProperties;
  kerberosReport: Accessor<KerberosAuditReport | null>;
  binaryPatchReport: Accessor<BinaryPatchResult | null>;
  pkcs11Report: Accessor<Pkcs11InterrogationReport | null>;
  cbomDatalakePlan: Accessor<CbomDatalakePlan | null>;
  pqcLatencyReport: Accessor<PqcLatencyProfileReport | null>;
  translationReport: Accessor<TranslationValidationReport | null>;
  dynamicSymbolsReport: Accessor<DynamicSymbolAuditReport | null>;
  pqcAcmePlan: Accessor<PqcAcmeEnrollmentPlan | null>;
  qrngEntropyReport: Accessor<QrngEntropyReport | null>;
  cmvpFirmwareReport: Accessor<FirmwareAttestationReport | null>;
  kmipWireResult: Accessor<KmipBatchOperationResult | null>;
}

export function EnginesHardwareAndFormal(props: EnginesHardwareAndFormalProps) {
  const {
    isDarkMode,
    themeTextColor,
    themeSubTextColor,
    themeCardBg,
    themeBorder,
    themeCloudyGlassStyle,
    kerberosReport,
    binaryPatchReport,
    pkcs11Report,
    cbomDatalakePlan,
    pqcLatencyReport,
    translationReport,
    dynamicSymbolsReport,
    pqcAcmePlan,
    qrngEntropyReport,
    cmvpFirmwareReport,
    kmipWireResult,
  } = props;

  const [copiedKerberosConf, setCopiedKerberosConf] = createSignal<boolean>(false);
  const [copiedBinaryPatchShim, setCopiedBinaryPatchShim] = createSignal<boolean>(false);
  const [copiedPkcs11Json, setCopiedPkcs11Json] = createSignal<boolean>(false);
  const [copiedDatalakeSql, setCopiedDatalakeSql] = createSignal<boolean>(false);
  const [copiedLatencyJson, setCopiedLatencyJson] = createSignal<boolean>(false);
  const [copiedTranslationProof, setCopiedTranslationProof] = createSignal<boolean>(false);
  const [copiedDynamicSymbolsC, setCopiedDynamicSymbolsC] = createSignal<boolean>(false);
  const [copiedPqcAcmeCsr, setCopiedPqcAcmeCsr] = createSignal<boolean>(false);
  const [copiedQrngReportJson, setCopiedQrngReportJson] = createSignal<boolean>(false);
  const [copiedCmvpReportJson, setCopiedCmvpReportJson] = createSignal<boolean>(false);
  const [copiedKmipWireHex, setCopiedKmipWireHex] = createSignal<boolean>(false);

  return (
    <>
              {/* Engine 22: Enterprise Identity, Kerberos PKINIT & Windows Credential Guard Auditor */}
              <Show when={kerberosReport()}>
                <section style={{
                  ...themeCloudyGlassStyle(),
                  padding: "2rem 2.25rem",
                  "margin-top": "2rem",
                  "margin-bottom": "2rem",
                  animation: "pq-report-entrance 0.5s cubic-bezier(0.16, 1, 0.3, 1) both"
                }}>
                  <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "1.25rem", "flex-wrap": "wrap", gap: "1rem" }}>
                    <div>
                      <span style={{ "font-size": "0.725rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.1em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        RFC 4556 PKINIT Ticket-Granting-Token (TGT) & Active Directory Security
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Enterprise Identity, Kerberos PKINIT & Windows Credential Guard Auditor
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: kerberosReport()!.overall_identity_quantum_readiness.includes("CRITICAL") ? "rgba(239, 68, 68, 0.15)" : "rgba(245, 158, 11, 0.15)",
                        color: kerberosReport()!.overall_identity_quantum_readiness.includes("CRITICAL") ? (isDarkMode() ? "#ef4444" : "#dc2626") : (isDarkMode() ? "#f59e0b" : "#d97706")
                      }}>
                        {kerberosReport()!.overall_identity_quantum_readiness}
                      </span>

                      <CopyIconButton
                        text={() => kerberosReport()!.recommended_krb5_conf}
                        copied={copiedKerberosConf()}
                        onCopy={() => {
                          setCopiedKerberosConf(true);
                          setTimeout(() => setCopiedKerberosConf(false), 2000);
                        }}
                        label="Copy hardened krb5.conf"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1rem"
                  }}>
                    <div style={{ "margin-bottom": "1rem", "font-size": "0.8rem", color: themeTextColor() }}>
                      Target Realm: <strong>{kerberosReport()!.default_realm}</strong>
                    </div>

                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(220px, 1fr))", gap: "0.85rem", "margin-bottom": "1.25rem" }}>
                      <For each={kerberosReport()!.evaluated_enctypes}>
                        {(enc) => (
                          <div style={{
                            padding: "0.75rem 0.9rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ "font-size": "0.75rem", "font-weight": "600", color: enc.is_deprecated_des_or_rc4 ? "#ef4444" : "#10b981" }}>
                              {enc.enctype_name}
                            </div>
                            <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>
                              {enc.advisory}
                            </div>
                          </div>
                        )}
                      </For>
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, kerberosReport()!.recommended_krb5_conf, setCopiedKerberosConf)}
                      title="Click to copy hardened krb5.conf"
                      style={{
                        margin: 0,
                        padding: "0.85rem 1rem",
                        "border-radius": "8px",
                        background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.72rem",
                        "line-height": "1.45",
                        "max-height": "140px",
                        "overflow-y": "auto",
                        "white-space": "pre-wrap"
                      }}
                    >
                      {kerberosReport()!.recommended_krb5_conf}
                    </pre>
                  </div>
                </section>
              </Show>

              {/* Engine 23: Direct Binary IAT/GOT Import Table Post-Quantum Patcher */}
              <Show when={binaryPatchReport()}>
                <section style={{
                  ...themeCloudyGlassStyle(),
                  padding: "2rem 2.25rem",
                  "margin-top": "2rem",
                  "margin-bottom": "2rem",
                  animation: "pq-report-entrance 0.5s cubic-bezier(0.16, 1, 0.3, 1) both"
                }}>
                  <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "1.25rem", "flex-wrap": "wrap", gap: "1rem" }}>
                    <div>
                      <span style={{ "font-size": "0.725rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.1em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        Zero-Recompilation Safe PE64/ELF64 Import Table Rewriter
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Direct Binary IAT/GOT Import Table Post-Quantum Patcher
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: binaryPatchReport()!.is_successful ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: binaryPatchReport()!.is_successful ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {binaryPatchReport()!.is_successful ? "PATCH SUCCESSFUL" : "PATCH FAILED"}
                      </span>

                      <CopyIconButton
                        text={() => binaryPatchReport()!.companion_forwarder_c_source}
                        copied={copiedBinaryPatchShim()}
                        onCopy={() => {
                          setCopiedBinaryPatchShim(true);
                          setTimeout(() => setCopiedBinaryPatchShim(false), 2000);
                        }}
                        label="Copy companion C shim source"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Target Binary & Format</div>
                        <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>{binaryPatchReport()!.target_filename}</div>
                        <div style={{ "font-size": "0.7rem", color: "#38bdf8", "margin-top": "0.2rem" }}>{binaryPatchReport()!.format}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Patched Import Symbols</div>
                        <div style={{ "font-size": "1rem", "font-weight": "600", color: "#10b981" }}>{binaryPatchReport()!.patched_symbols_count} symbols redirected</div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.5rem" }}>
                      Patched Import Descriptors:
                    </div>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(260px, 1fr))", gap: "0.75rem", "margin-bottom": "1rem" }}>
                      <For each={binaryPatchReport()!.patched_symbols}>
                        {(sym) => (
                          <div style={{
                            padding: "0.75rem 0.9rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Offset: {sym.file_offset_hex} &bull; {sym.original_dll_or_so}</div>
                            <div style={{ "font-size": "0.78rem", "font-family": "'JetBrains Mono', monospace", color: "#ef4444", "margin-top": "0.2rem" }}>
                              {sym.original_symbol}
                            </div>
                            <div style={{ "font-size": "0.78rem", "font-family": "'JetBrains Mono', monospace", color: "#10b981", "margin-top": "0.15rem" }}>
                              -&gt; {sym.replacement_symbol} ({sym.replacement_dll_or_so})
                            </div>
                          </div>
                        )}
                      </For>
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, binaryPatchReport()!.companion_forwarder_c_source, setCopiedBinaryPatchShim)}
                      title="Click to copy companion C shim"
                      style={{
                        margin: 0,
                        padding: "0.85rem 1rem",
                        "border-radius": "8px",
                        background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.72rem",
                        "line-height": "1.45",
                        "max-height": "140px",
                        "overflow-y": "auto",
                        "white-space": "pre-wrap"
                      }}
                    >
                      {binaryPatchReport()!.companion_forwarder_c_source}
                    </pre>
                  </div>
                </section>
              </Show>

              {/* Engine 24: Live PKCS#11 / KMIP Physical HSM Interrogator */}
              <Show when={pkcs11Report()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(99, 102, 241, 0.15)",
                        color: isDarkMode() ? "#818cf8" : "#4f46e5"
                      }}>
                        ENGINE 24
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        Physical HSM PKCS#11 Interrogator
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: pkcs11Report()!.is_cnsa20_compliant ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: pkcs11Report()!.is_cnsa20_compliant ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {pkcs11Report()!.is_cnsa20_compliant ? "CNSA 2.0 HARDWARE ENFORCED" : "CLASSICAL / EMULATED"}
                      </span>
                      <CopyIconButton
                        text={() => JSON.stringify(pkcs11Report(), null, 2)}
                        copied={copiedPkcs11Json()}
                        onCopy={() => {
                          setCopiedPkcs11Json(true);
                          setTimeout(() => setCopiedPkcs11Json(false), 2000);
                        }}
                        label="Copy PKCS#11 interrogation JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    <div><strong>Driver:</strong> <code style={{ "font-family": "'JetBrains Mono', monospace" }}>{pkcs11Report()!.driver_module_path}</code> &bull; <strong>Vendor:</strong> {pkcs11Report()!.detected_vendor}</div>
                    <div><strong>Cryptoki Version:</strong> {pkcs11Report()!.cryptoki_version} &bull; <strong>Total Mechanisms:</strong> {pkcs11Report()!.total_mechanisms_discovered} (PQC: {pkcs11Report()!.post_quantum_mechanisms_count})</div>
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fill, minmax(min(100%, 260px), 1fr))", gap: "0.5rem" }}>
                    <For each={pkcs11Report()!.mechanisms}>
                      {(m) => (
                        <div style={{
                          padding: "0.6rem 0.75rem",
                          "border-radius": "6px",
                          background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                            <span style={{ "font-family": "'JetBrains Mono', monospace", "font-size": "0.75rem", "font-weight": "600", color: m.is_quantum_safe ? "#10b981" : "#ef4444" }}>
                              {m.mechanism_name}
                            </span>
                            <span style={{ "font-size": "0.65rem", color: themeSubTextColor() }}>
                              {m.is_hardware_enforced ? "Silicon HW" : "Software"}
                            </span>
                          </div>
                          <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>
                            Keys: {m.min_key_size_bits}-{m.max_key_size_bits} bits &bull; {m.flags_summary.join(", ")}
                          </div>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 25: Fleet-Wide Central CBOM Data Lake & Distributed Analytics */}
              <Show when={cbomDatalakePlan()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(14, 165, 233, 0.15)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7"
                      }}>
                        ENGINE 25
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        Fleet CBOM Data Lake &amp; Distributed Analytics
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <CopyIconButton
                        text={() => cbomDatalakePlan()!.postgresql_schema_ddl}
                        copied={copiedDatalakeSql()}
                        onCopy={() => {
                          setCopiedDatalakeSql(true);
                          setTimeout(() => setCopiedDatalakeSql(false), 2000);
                        }}
                        label="Copy CBOM Data Lake DDL"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    <strong>Target:</strong> {cbomDatalakePlan()!.target_platform} &bull; <strong>Assets Batched:</strong> {cbomDatalakePlan()!.total_assets_batched}
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 280px), 1fr))", gap: "0.75rem" }}>
                    <div>
                      <div style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.3rem" }}>
                        ClickHouse MergeTree Analytics DDL
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, cbomDatalakePlan()!.clickhouse_schema_ddl, setCopiedDatalakeSql)}
                        title="Click to copy ClickHouse DDL"
                        style={{
                          margin: 0,
                          padding: "0.75rem",
                          "border-radius": "6px",
                          background: isDarkMode() ? "rgba(0,0,0,0.4)" : "rgba(255,255,255,0.7)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                          color: isDarkMode() ? "#38bdf8" : "#0284c7",
                          "font-family": "'JetBrains Mono', monospace",
                          "font-size": "0.7rem",
                          "line-height": "1.4",
                          "max-height": "120px",
                          "overflow-y": "auto",
                          "white-space": "pre-wrap"
                        }}
                      >
                        {cbomDatalakePlan()!.clickhouse_schema_ddl}
                      </pre>
                    </div>

                    <div>
                      <div style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.3rem" }}>
                        Fleet Cryptographic Agility Score (CAS) Query
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, cbomDatalakePlan()!.fleet_cas_aggregation_sql)}
                        title="Click to copy CAS SQL query"
                        style={{
                          margin: 0,
                          padding: "0.75rem",
                          "border-radius": "6px",
                          background: isDarkMode() ? "rgba(0,0,0,0.4)" : "rgba(255,255,255,0.7)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                          color: isDarkMode() ? "#10b981" : "#059669",
                          "font-family": "'JetBrains Mono', monospace",
                          "font-size": "0.7rem",
                          "line-height": "1.4",
                          "max-height": "120px",
                          "overflow-y": "auto",
                          "white-space": "pre-wrap"
                        }}
                      >
                        {cbomDatalakePlan()!.fleet_cas_aggregation_sql}
                      </pre>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 26: Full In-Flight PQC TLS 1.3 / SSH Latency & Jitter Profiler */}
              <Show when={pqcLatencyReport()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(168, 85, 247, 0.15)",
                        color: isDarkMode() ? "#c084fc" : "#9333ea"
                      }}>
                        ENGINE 26
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        In-Flight PQC Network Latency &amp; Packet Profiler
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: pqcLatencyReport()!.sla_breach_detected ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)",
                        color: pqcLatencyReport()!.sla_breach_detected ? (isDarkMode() ? "#ef4444" : "#dc2626") : (isDarkMode() ? "#10b981" : "#059669")
                      }}>
                        {pqcLatencyReport()!.sla_breach_detected ? "SLA BREACH DETECTED" : "SLA COMPLIANT (<100ms P99)"}
                      </span>
                      <CopyIconButton
                        text={() => JSON.stringify(pqcLatencyReport(), null, 2)}
                        copied={copiedLatencyJson()}
                        onCopy={() => {
                          setCopiedLatencyJson(true);
                          setTimeout(() => setCopiedLatencyJson(false), 2000);
                        }}
                        label="Copy PQC latency profile JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    Target: <code style={{ "font-family": "'JetBrains Mono', monospace" }}>{pqcLatencyReport()!.target_endpoint}</code> &bull; Base RTT: {pqcLatencyReport()!.base_network_rtt_ms.toFixed(1)}ms &bull; Inflation: +{pqcLatencyReport()!.latency_inflation_percent.toFixed(1)}%
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(3, 1fr)", gap: "0.5rem", "text-align": "center" }}>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Classical X25519</div>
                      <div style={{ "font-size": "0.95rem", "font-weight": "700", color: "#10b981" }}>{pqcLatencyReport()!.classical_x25519_profile.median_p50_ms.toFixed(1)}ms</div>
                      <div style={{ "font-size": "0.65rem", color: themeSubTextColor() }}>P99: {pqcLatencyReport()!.classical_x25519_profile.p99_ms.toFixed(1)}ms</div>
                    </div>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Hybrid X25519MLKEM768</div>
                      <div style={{ "font-size": "0.95rem", "font-weight": "700", color: "#38bdf8" }}>{pqcLatencyReport()!.hybrid_x25519_mlkem768_profile.median_p50_ms.toFixed(1)}ms</div>
                      <div style={{ "font-size": "0.65rem", color: themeSubTextColor() }}>P99: {pqcLatencyReport()!.hybrid_x25519_mlkem768_profile.p99_ms.toFixed(1)}ms</div>
                    </div>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Pure ML-KEM-1024</div>
                      <div style={{ "font-size": "0.95rem", "font-weight": "700", color: "#c084fc" }}>{pqcLatencyReport()!.pure_mlkem1024_profile.median_p50_ms.toFixed(1)}ms</div>
                      <div style={{ "font-size": "0.65rem", color: themeSubTextColor() }}>P99: {pqcLatencyReport()!.pure_mlkem1024_profile.p99_ms.toFixed(1)}ms</div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 27: Formally Verified Binary Translation Equivalence */}
              <Show when={translationReport()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(245, 158, 11, 0.15)",
                        color: isDarkMode() ? "#fbbf24" : "#d97706"
                      }}>
                        ENGINE 27
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        Formally Verified Binary Translation Equivalence
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: translationReport()!.is_translation_valid ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: translationReport()!.is_translation_valid ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {translationReport()!.formal_verification_status.slice(0, 32)}
                      </span>
                      <CopyIconButton
                        text={() => translationReport()!.lean4_equivalence_theorem}
                        copied={copiedTranslationProof()}
                        onCopy={() => {
                          setCopiedTranslationProof(true);
                          setTimeout(() => setCopiedTranslationProof(false), 2000);
                        }}
                        label="Copy Lean 4 binary equivalence proof"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    <div><strong>Original:</strong> {translationReport()!.original_binary_name} &bull; <strong>Patched:</strong> {translationReport()!.patched_binary_name}</div>
                    <div><strong>Mutated Bytes:</strong> {translationReport()!.total_mutated_bytes} B &bull; <strong>.text Invariant:</strong> {translationReport()!.text_section_invariant ? "Preserved" : "Violated"} &bull; <strong>Entry Point:</strong> {translationReport()!.entry_point_invariant ? "Preserved" : "Violated"}</div>
                  </div>

                  <pre
                    class="pq-clickable-code"
                    onClick={(e) => copyOnCodeClick(e, translationReport()!.lean4_equivalence_theorem, setCopiedTranslationProof)}
                    title="Click to copy Lean 4 proof"
                    style={{
                      margin: 0,
                      padding: "0.85rem 1rem",
                      "border-radius": "8px",
                      background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                      border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                      color: isDarkMode() ? "#fbbf24" : "#b45309",
                      "font-family": "'JetBrains Mono', monospace",
                      "font-size": "0.72rem",
                      "line-height": "1.45",
                      "max-height": "140px",
                      "overflow-y": "auto",
                      "white-space": "pre-wrap"
                    }}
                  >
                    {translationReport()!.lean4_equivalence_theorem}
                  </pre>
                </section>
              </Show>

              {/* Engine 28: Dynamic Symbol Resolution AST Taint & Interceptor */}
              <Show when={dynamicSymbolsReport()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(239, 68, 68, 0.15)",
                        color: isDarkMode() ? "#f87171" : "#dc2626"
                      }}>
                        ENGINE 28
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        Dynamic Symbol Resolution AST Taint &amp; Interceptor
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: dynamicSymbolsReport()!.vulnerable_symbols_count > 0 ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)",
                        color: dynamicSymbolsReport()!.vulnerable_symbols_count > 0 ? (isDarkMode() ? "#ef4444" : "#dc2626") : (isDarkMode() ? "#10b981" : "#059669")
                      }}>
                        {dynamicSymbolsReport()!.vulnerable_symbols_count > 0 ? `${dynamicSymbolsReport()!.vulnerable_symbols_count} DYNAMIC SYMBOLS TAINTED` : "CLEAN"}
                      </span>
                      <CopyIconButton
                        text={() => dynamicSymbolsReport()!.generated_ld_preload_c_hook}
                        copied={copiedDynamicSymbolsC()}
                        onCopy={() => {
                          setCopiedDynamicSymbolsC(true);
                          setTimeout(() => setCopiedDynamicSymbolsC(false), 2000);
                        }}
                        label="Copy LD_PRELOAD C hook"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    Target: <code style={{ "font-family": "'JetBrains Mono', monospace" }}>{dynamicSymbolsReport()!.target_name}</code> &bull; POSIX dlsym calls: {dynamicSymbolsReport()!.posix_dlsym_count} &bull; Win32 GetProcAddress calls: {dynamicSymbolsReport()!.win32_getprocaddress_count}
                  </div>

                  <Show when={dynamicSymbolsReport()!.occurrences.length > 0}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(280px, 1fr))", gap: "0.6rem" }}>
                      <For each={dynamicSymbolsReport()!.occurrences}>
                        {(occ) => (
                          <div style={{
                            padding: "0.6rem 0.75rem",
                            "border-radius": "6px",
                            background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                              <span style={{ "font-family": "'JetBrains Mono', monospace", "font-size": "0.74rem", "font-weight": "600", color: "#ef4444" }}>
                                {occ.resolved_symbol}
                              </span>
                              <span style={{ "font-size": "0.65rem", color: themeSubTextColor() }}>
                                Line {occ.line_number} &bull; {occ.loader_api}
                              </span>
                            </div>
                            <div style={{ "font-size": "0.7rem", color: "#10b981", "margin-top": "0.2rem" }}>
                              Redirect -&gt; {occ.replacement_pqc_symbol} ({occ.library_target})
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>

                  <pre
                    class="pq-clickable-code"
                    onClick={(e) => copyOnCodeClick(e, dynamicSymbolsReport()!.generated_ld_preload_c_hook, setCopiedDynamicSymbolsC)}
                    title="Click to copy interceptor C hook"
                    style={{
                      margin: 0,
                      padding: "0.85rem 1rem",
                      "border-radius": "8px",
                      background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                      border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                      color: isDarkMode() ? "#38bdf8" : "#0284c7",
                      "font-family": "'JetBrains Mono', monospace",
                      "font-size": "0.72rem",
                      "line-height": "1.45",
                      "max-height": "140px",
                      "overflow-y": "auto",
                      "white-space": "pre-wrap"
                    }}
                  >
                    {dynamicSymbolsReport()!.generated_ld_preload_c_hook}
                  </pre>
                </section>
              </Show>

              {/* Engine 29: Automated Post-Quantum ACME RFC 8555 & EST RFC 7030 */}
              <Show when={pqcAcmePlan()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(16, 185, 129, 0.15)",
                        color: isDarkMode() ? "#34d399" : "#059669"
                      }}>
                        ENGINE 29
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        Post-Quantum ACME (RFC 8555) &amp; EST (RFC 7030) PKI Enrollment
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: "rgba(16, 185, 129, 0.15)",
                        color: isDarkMode() ? "#10b981" : "#059669"
                      }}>
                        {pqcAcmePlan()!.cnsa20_compliance_status}
                      </span>
                      <CopyIconButton
                        text={() => pqcAcmePlan()!.generated_pkcs10_csr_pem}
                        copied={copiedPqcAcmeCsr()}
                        onCopy={() => {
                          setCopiedPqcAcmeCsr(true);
                          setTimeout(() => setCopiedPqcAcmeCsr(false), 2000);
                        }}
                        label="Copy PKCS#10 CSR PEM"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    Domain: <code style={{ "font-family": "'JetBrains Mono', monospace" }}>{pqcAcmePlan()!.domain_name}</code> &bull; Primary PQC Algorithm: {pqcAcmePlan()!.primary_pqc_algorithm} &bull; Directory: {pqcAcmePlan()!.acme_directory_url}
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 280px), 1fr))", gap: "0.75rem" }}>
                    <div>
                      <div style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.3rem" }}>
                        Kubernetes cert-manager ClusterIssuer &amp; Certificate CRD
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, pqcAcmePlan()!.generated_k8s_cert_manager_crd)}
                        title="Click to copy cert-manager CRD"
                        style={{
                          margin: 0,
                          padding: "0.75rem",
                          "border-radius": "6px",
                          background: isDarkMode() ? "rgba(0,0,0,0.4)" : "rgba(255,255,255,0.7)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                          color: isDarkMode() ? "#34d399" : "#059669",
                          "font-family": "'JetBrains Mono', monospace",
                          "font-size": "0.7rem",
                          "line-height": "1.4",
                          "max-height": "130px",
                          "overflow-y": "auto",
                          "white-space": "pre-wrap"
                        }}
                      >
                        {pqcAcmePlan()!.generated_k8s_cert_manager_crd}
                      </pre>
                    </div>

                    <div>
                      <div style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.3rem" }}>
                        HashiCorp Vault Post-Quantum PKI Role HCL
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, pqcAcmePlan()!.generated_vault_acme_role_hcl)}
                        title="Click to copy Vault PKI Role HCL"
                        style={{
                          margin: 0,
                          padding: "0.75rem",
                          "border-radius": "6px",
                          background: isDarkMode() ? "rgba(0,0,0,0.4)" : "rgba(255,255,255,0.7)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                          color: isDarkMode() ? "#38bdf8" : "#0284c7",
                          "font-family": "'JetBrains Mono', monospace",
                          "font-size": "0.7rem",
                          "line-height": "1.4",
                          "max-height": "130px",
                          "overflow-y": "auto",
                          "white-space": "pre-wrap"
                        }}
                      >
                        {pqcAcmePlan()!.generated_vault_acme_role_hcl}
                      </pre>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 30: NIST SP 800-90B Physical Noise Source Entropy Evaluator */}
              <Show when={qrngEntropyReport()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(59, 130, 246, 0.15)",
                        color: isDarkMode() ? "#60a5fa" : "#2563eb"
                      }}>
                        ENGINE 30
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        NIST SP 800-90B &amp; AIS 31 Physical Noise Source Entropy Evaluator
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: qrngEntropyReport()!.is_fips203_seed_safe ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: qrngEntropyReport()!.is_fips203_seed_safe ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {qrngEntropyReport()!.is_fips203_seed_safe ? "FIPS 203 SEED RESILIENT" : "LOW ENTROPY SEED RISK"}
                      </span>
                      <CopyIconButton
                        text={() => JSON.stringify(qrngEntropyReport(), null, 2)}
                        copied={copiedQrngReportJson()}
                        onCopy={() => {
                          setCopiedQrngReportJson(true);
                          setTimeout(() => setCopiedQrngReportJson(false), 2000);
                        }}
                        label="Copy QRNG entropy report JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    Source: <strong>{qrngEntropyReport()!.source_name}</strong> &bull; Samples: {qrngEntropyReport()!.sample_size_bytes} bytes &bull; Composite Min-Entropy: <strong>{(qrngEntropyReport()!.composite_min_entropy_h_inf * 8.0).toFixed(4)} bits/byte</strong>
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "0.5rem" }}>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Most Common Value (MCV)</div>
                      <div style={{ "font-size": "0.85rem", "font-weight": "700", color: "#10b981" }}>{(qrngEntropyReport()!.mcv_min_entropy_per_bit * 8.0).toFixed(3)} bits</div>
                    </div>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Collision Estimator</div>
                      <div style={{ "font-size": "0.85rem", "font-weight": "700", color: "#38bdf8" }}>{(qrngEntropyReport()!.collision_min_entropy_per_bit * 8.0).toFixed(3)} bits</div>
                    </div>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Markov Matrix</div>
                      <div style={{ "font-size": "0.85rem", "font-weight": "700", color: "#a855f7" }}>{(qrngEntropyReport()!.markov_min_entropy_per_bit * 8.0).toFixed(3)} bits</div>
                    </div>
                    <div style={{ padding: "0.6rem", "border-radius": "6px", background: isDarkMode() ? "rgba(0,0,0,0.25)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Compression Rate</div>
                      <div style={{ "font-size": "0.85rem", "font-weight": "700", color: "#f59e0b" }}>{(qrngEntropyReport()!.compression_min_entropy_per_bit * 8.0).toFixed(3)} bits</div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 31: NIST CMVP FIPS 140-3 Hardware Module Attestation */}
              <Show when={cmvpFirmwareReport()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(234, 179, 8, 0.15)",
                        color: isDarkMode() ? "#facc15" : "#ca8a04"
                      }}>
                        ENGINE 31
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        NIST CMVP FIPS 140-3 Module &amp; Firmware Attestation
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: cmvpFirmwareReport()!.is_cmvp_validated ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                        color: cmvpFirmwareReport()!.is_cmvp_validated ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                      }}>
                        {cmvpFirmwareReport()!.is_cmvp_validated ? "CMVP VALIDATED" : "FIRMWARE UNVALIDATED"}
                      </span>
                      <CopyIconButton
                        text={() => JSON.stringify(cmvpFirmwareReport(), null, 2)}
                        copied={copiedCmvpReportJson()}
                        onCopy={() => {
                          setCopiedCmvpReportJson(true);
                          setTimeout(() => setCopiedCmvpReportJson(false), 2000);
                        }}
                        label="Copy CMVP firmware attestation JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <Show when={cmvpFirmwareReport()!.matched_certificate}>
                    <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                      <div>
                        Certificate: <strong>#{cmvpFirmwareReport()!.matched_certificate!.certificate_number}</strong> &bull; Module: <strong>{cmvpFirmwareReport()!.matched_certificate!.module_name}</strong> ({cmvpFirmwareReport()!.matched_certificate!.vendor_name})
                      </div>
                      <div>
                        Standard: <strong>{cmvpFirmwareReport()!.matched_certificate!.fips_standard}</strong> (Level {cmvpFirmwareReport()!.matched_certificate!.security_level}) &bull; Sunset Year: <strong>{cmvpFirmwareReport()!.matched_certificate!.classical_sunset_year}</strong> per NIST SP 800-131A
                      </div>
                      <div style={{ "margin-top": "0.3rem", color: "#10b981" }}>
                        Approved PQC: {cmvpFirmwareReport()!.matched_certificate!.approved_pqc_algorithms.join(", ")}
                      </div>
                    </div>
                  </Show>
                </section>
              </Show>

              {/* Engine 32: OASIS KMIP 2.1 / 3.0 Post-Quantum Wire Protocol */}
              <Show when={kmipWireResult()}>
                <section style={{
                  background: themeCardBg(),
                  border: themeBorder(),
                  "border-radius": "12px",
                  padding: "1.25rem",
                  "backdrop-filter": "blur(12px)",
                  display: "flex",
                  "flex-direction": "column",
                  gap: "0.85rem",
                  transition: "all 0.2s ease"
                }}>
                  <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.6rem" }}>
                      <span style={{
                        "font-size": "0.68rem",
                        "font-weight": "700",
                        padding: "0.2rem 0.55rem",
                        "border-radius": "4px",
                        background: "rgba(147, 51, 234, 0.15)",
                        color: isDarkMode() ? "#c084fc" : "#7e22ce"
                      }}>
                        ENGINE 32
                      </span>
                      <h3 style={{ margin: 0, "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                        OASIS KMIP 2.1 / 3.0 Post-Quantum Wire Protocol Engine
                      </h3>
                    </div>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.4rem" }}>
                      <span style={{
                        "font-size": "0.7rem",
                        "font-weight": "600",
                        padding: "0.2rem 0.5rem",
                        "border-radius": "4px",
                        background: kmipWireResult()!.cnsa20_compliant ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: kmipWireResult()!.cnsa20_compliant ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {kmipWireResult()!.cnsa20_compliant ? "CNSA 2.0 TTLV COMPLIANT" : "NON-COMPLIANT / CLASSICAL TTLV"}
                      </span>
                      <CopyIconButton
                        text={() => kmipWireResult()!.wire_frame_hex}
                        copied={copiedKmipWireHex()}
                        onCopy={() => {
                          setCopiedKmipWireHex(true);
                          setTimeout(() => setCopiedKmipWireHex(false), 2000);
                        }}
                        label="Copy KMIP TTLV wire frame hex"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>

                  <div style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                    Operation: <strong>{kmipWireResult()!.operation_name}</strong> &bull; Status: <strong>{kmipWireResult()!.result_status}</strong> &bull; Algorithm: <strong>{kmipWireResult()!.cryptographic_algorithm}</strong> ({kmipWireResult()!.cryptographic_length_bits} bits)
                  </div>

                  <div style={{ "font-size": "0.75rem", color: themeSubTextColor() }}>
                    Assigned Object UID: <code style={{ "font-family": "'JetBrains Mono', monospace", color: themeTextColor() }}>{kmipWireResult()!.unique_identifier}</code> ({kmipWireResult()!.wire_frame_bytes_count} wire bytes)
                  </div>

                  <pre
                    class="pq-clickable-code"
                    onClick={(e) => copyOnCodeClick(e, kmipWireResult()!.wire_frame_hex, setCopiedKmipWireHex)}
                    title="Click to copy TTLV wire frame hex"
                    style={{
                      margin: 0,
                      padding: "0.85rem 1rem",
                      "border-radius": "8px",
                      background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                      border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                      color: isDarkMode() ? "#c084fc" : "#7e22ce",
                      "font-family": "'JetBrains Mono', monospace",
                      "font-size": "0.72rem",
                      "line-height": "1.45",
                      "max-height": "100px",
                      "overflow-y": "auto",
                      "white-space": "pre-wrap",
                      "word-break": "break-all"
                    }}
                  >
                    {kmipWireResult()!.wire_frame_hex}
                  </pre>
                </section>
              </Show>
    </>
  );
}
