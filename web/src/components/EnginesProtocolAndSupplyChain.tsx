import { createSignal, For, Show, type Accessor, type JSX } from "solid-js";
import { CopyIconButton, copyOnCodeClick } from "../lib/copyUi";
import type {
  DowngradeSimulationReport,
  AcvpKatReport,
  CompositeCertReport,
  OtelBatchPayload,
  ConstantTimeReport,
  CbomAttestationEnvelope,
  HbsStateAuditReport,
  VpnAuditReport,
  DbEnvelopeMigrationPlan,
  WatchCycleDeltaReport,
} from "../lib/tauri";

export interface EnginesProtocolAndSupplyChainProps {
  isDarkMode: Accessor<boolean>;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCloudyGlassStyle: () => JSX.CSSProperties;
  downgradeReport: Accessor<DowngradeSimulationReport | null>;
  katReport: Accessor<AcvpKatReport | null>;
  compositeCertReport: Accessor<CompositeCertReport | null>;
  otelBatch: Accessor<OtelBatchPayload | null>;
  constantTimeReport: Accessor<ConstantTimeReport | null>;
  cbomAttestEnvelope: Accessor<CbomAttestationEnvelope | null>;
  hbsReport: Accessor<HbsStateAuditReport | null>;
  vpnReport: Accessor<VpnAuditReport | null>;
  dbEnvelopePlan: Accessor<DbEnvelopeMigrationPlan | null>;
  watchDeltaReport: Accessor<WatchCycleDeltaReport | null>;
}

export function EnginesProtocolAndSupplyChain(props: EnginesProtocolAndSupplyChainProps) {
  const {
    isDarkMode,
    themeTextColor,
    themeSubTextColor,
    themeCloudyGlassStyle,
    downgradeReport,
    katReport,
    compositeCertReport,
    otelBatch,
    constantTimeReport,
    cbomAttestEnvelope,
    hbsReport,
    vpnReport,
    dbEnvelopePlan,
    watchDeltaReport,
  } = props;

  const [copiedOtelJson, setCopiedOtelJson] = createSignal<boolean>(false);
  const [copiedAttestJson, setCopiedAttestJson] = createSignal<boolean>(false);
  const [copiedCosignCmd, setCopiedCosignCmd] = createSignal<boolean>(false);
  const [copiedKatJson, setCopiedKatJson] = createSignal<boolean>(false);
  const [copiedDowngradeJson, setCopiedDowngradeJson] = createSignal<boolean>(false);
  const [copiedCompositeCertJson, setCopiedCompositeCertJson] = createSignal<boolean>(false);
  const [copiedHbsJson, setCopiedHbsJson] = createSignal<boolean>(false);
  const [copiedVpnJson, setCopiedVpnJson] = createSignal<boolean>(false);
  const [copiedDbSql, setCopiedDbSql] = createSignal<boolean>(false);
  const [copiedDbPython, setCopiedDbPython] = createSignal<boolean>(false);

  return (
    <>
              {/* Engine 12: Active Quantum Downgrade Attack & Middlebox Tamper Simulator */}
              <Show when={downgradeReport()}>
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
                        Active Man-in-the-Middle Attack Simulation
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Active Post-Quantum Downgrade Attack & Middlebox Tamper Simulator
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: (downgradeReport()!.overall_quantum_downgrade_resilience.includes("OFFLINE") || downgradeReport()!.overall_quantum_downgrade_resilience.includes("UNPROBED"))
                          ? "rgba(245, 158, 11, 0.15)"
                          : downgradeReport()!.vulnerable_count === 0
                            ? "rgba(16, 185, 129, 0.15)"
                            : "rgba(239, 68, 68, 0.15)",
                        color: (downgradeReport()!.overall_quantum_downgrade_resilience.includes("OFFLINE") || downgradeReport()!.overall_quantum_downgrade_resilience.includes("UNPROBED"))
                          ? (isDarkMode() ? "#f59e0b" : "#d97706")
                          : downgradeReport()!.vulnerable_count === 0
                            ? (isDarkMode() ? "#10b981" : "#059669")
                            : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {downgradeReport()!.overall_quantum_downgrade_resilience.includes("UNPROBED")
                          ? "UNPROBED (DAEMON OFFLINE)"
                          : downgradeReport()!.overall_quantum_downgrade_resilience.includes("OFFLINE")
                            ? "STRICT POLICY MODELED (OFFLINE)"
                            : downgradeReport()!.vulnerable_count === 0
                              ? "CNSA 2.0 FAIL-CLOSED COMPLIANT"
                              : "DOWNGRADE ATTACK VULNERABLE"}
                      </span>

                      <CopyIconButton
                        text={() => JSON.stringify(downgradeReport(), null, 2)}
                        copied={copiedDowngradeJson()}
                        onCopy={() => {
                          setCopiedDowngradeJson(true);
                          setTimeout(() => setCopiedDowngradeJson(false), 2000);
                        }}
                        label="Copy downgrade simulation JSON"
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
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Target Address</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>{downgradeReport()!.target}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Total Vectors Simulated</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#38bdf8" }}>{downgradeReport()!.total_vectors_tested} Vectors</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Resilient Fail-Closed Trials</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#10b981" }}>{downgradeReport()!.resilient_count} / {downgradeReport()!.total_vectors_tested}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Vulnerable Downgrades</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: downgradeReport()!.vulnerable_count > 0 ? "#ef4444" : "#10b981" }}>
                          {downgradeReport()!.vulnerable_count} Detected
                        </div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.75rem" }}>
                      Active Interception & Tamper Trials:
                    </div>
                    <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                      <For each={downgradeReport()!.results}>
                        {(trial) => (
                          <div style={{
                            padding: "0.85rem 1rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.35rem" }}>
                              <span style={{ "font-size": "0.8rem", "font-weight": "600", color: themeTextColor() }}>
                                {trial.attack_vector}
                              </span>
                              <span style={{
                                padding: "0.2rem 0.5rem",
                                "border-radius": "4px",
                                "font-size": "0.68rem",
                                "font-weight": "600",
                                background: trial.verdict === "ResilientFailClosed" ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                                color: trial.verdict === "ResilientFailClosed" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                              }}>
                                {trial.verdict}
                              </span>
                            </div>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-bottom": "0.2rem" }}>
                              <strong style={{ color: themeTextColor() }}>Tamper:</strong> {trial.attempted_tamper}
                            </div>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-bottom": "0.2rem" }}>
                              <strong style={{ color: themeTextColor() }}>Response:</strong> {trial.server_response}
                            </div>
                            <div style={{ "font-size": "0.72rem", color: "#38bdf8" }}>
                              <strong style={{ color: themeTextColor() }}>Guidance:</strong> {trial.remediation_guidance}
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 13: NIST CAVP / ACVP Known-Answer-Test (KAT) Conformance Harness */}
              <Show when={katReport()}>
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
                        FIPS 203 / 204 Mathematical Validation
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        NIST CAVP / ACVP Known-Answer-Test (KAT) Conformance Harness
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: katReport()!.fips_status === "FIPS_CONFORMANT" ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: katReport()!.fips_status === "FIPS_CONFORMANT" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {katReport()!.fips_status}
                      </span>

                      <CopyIconButton
                        text={() => JSON.stringify(katReport(), null, 2)}
                        copied={copiedKatJson()}
                        onCopy={() => {
                          setCopiedKatJson(true);
                          setTimeout(() => setCopiedKatJson(false), 2000);
                        }}
                        label="Copy NIST ACVP KAT vectors JSON"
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
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Cryptographic Library</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>{katReport()!.library_identifier}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Vectors Evaluated</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#38bdf8" }}>{katReport()!.total_vectors_evaluated} Test Cases</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Conformant Passes</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#10b981" }}>{katReport()!.passed_count} Passed</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Discrepancies</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: katReport()!.failed_count > 0 ? "#ef4444" : "#10b981" }}>
                          {katReport()!.failed_count} Discrepancies
                        </div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.75rem" }}>
                      NIST CAVP / ACVP Vector Test Runs:
                    </div>
                    <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                      <For each={katReport()!.results}>
                        {(res) => (
                          <div style={{
                            padding: "0.85rem 1rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.35rem" }}>
                              <span style={{ "font-size": "0.8rem", "font-weight": "600", color: themeTextColor() }}>
                                {res.algorithm} - {res.test_type}
                              </span>
                              <span style={{
                                padding: "0.2rem 0.5rem",
                                "border-radius": "4px",
                                "font-size": "0.68rem",
                                "font-weight": "600",
                                background: res.passed ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                                color: res.passed ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                              }}>
                                {res.passed ? "PASS" : "FAIL"}
                              </span>
                            </div>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-bottom": "0.2rem" }}>
                              <strong style={{ color: themeTextColor() }}>Digest:</strong> <code style={{ "font-family": "'JetBrains Mono', monospace", color: "#38bdf8" }}>{res.computed_digest}</code>
                            </div>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>
                              {res.notes}
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 14: Hybrid & Dual-Key X.509 Composite Certificate Chain Validator */}
              <Show when={compositeCertReport()}>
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
                        RFC 10073 / 10082 Dual-Signature PKI Infrastructure
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Hybrid & Dual-Key X.509 Composite Certificate Chain Validator
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: compositeCertReport()!.overall_composite_readiness === "RFC_9758_COMPOSITE_CERTIFIED" ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                        color: compositeCertReport()!.overall_composite_readiness === "RFC_9758_COMPOSITE_CERTIFIED" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                      }}>
                        {compositeCertReport()!.overall_composite_readiness}
                      </span>

                      <CopyIconButton
                        text={() => JSON.stringify(compositeCertReport(), null, 2)}
                        copied={copiedCompositeCertJson()}
                        onCopy={() => {
                          setCopiedCompositeCertJson(true);
                          setTimeout(() => setCopiedCompositeCertJson(false), 2000);
                        }}
                        label="Copy composite X.509 certificate analysis JSON"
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
                    <For each={compositeCertReport()!.certificates}>
                      {(cert) => (
                        <div style={{ "margin-bottom": "1.25rem" }}>
                          <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "1rem", "margin-bottom": "1rem" }}>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Subject</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>{cert.subject}</div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Composite OID</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace" }}>{cert.composite_oid}</div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Dual Signature (RFC 10073)</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: cert.has_dual_signature ? "#10b981" : "#f59e0b" }}>
                                {cert.has_dual_signature ? "PRESENT (altSignatureValue)" : "SINGLE SIGNATURE"}
                              </div>
                            </div>
                          </div>

                          <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.5rem" }}>
                            Cryptographic Component Breakdown:
                          </div>
                          <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(220px, 1fr))", gap: "0.75rem", "margin-bottom": "1rem" }}>
                            <For each={cert.components}>
                              {(comp) => (
                                <div style={{
                                  padding: "0.75rem 0.9rem",
                                  "border-radius": "8px",
                                  background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                                  border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                                }}>
                                  <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>{comp.role}</div>
                                  <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor(), "margin-top": "0.15rem" }}>
                                    {comp.algorithm} ({comp.key_size_bits} bits)
                                  </div>
                                  <div style={{ "font-size": "0.7rem", color: "#38bdf8", "margin-top": "0.2rem" }}>
                                    {comp.fips_standard}
                                  </div>
                                </div>
                              )}
                            </For>
                          </div>
                        </div>
                      )}
                    </For>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.4rem" }}>
                      Migration & Chain Recommendations:
                    </div>
                    <For each={compositeCertReport()!.recommendations}>
                      {(rec) => (
                        <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>
                          - {rec}
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 15: OpenTelemetry (OTel) Cryptographic Semantic Conventions & SOC Streaming */}
              <Show when={otelBatch()}>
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
                        Real-Time Observability & SIEM / SOC Streaming
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        OpenTelemetry (OTel) Cryptographic Semantic Conventions & SOC Streaming
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: "rgba(56, 189, 248, 0.15)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7"
                      }}>
                        OTLP PAYLOAD PREVIEW (LOCAL)
                      </span>

                      <CopyIconButton
                        text={() => otelBatch()!.otlp_json}
                        copied={copiedOtelJson()}
                        onCopy={() => {
                          setCopiedOtelJson(true);
                          setTimeout(() => setCopiedOtelJson(false), 2000);
                        }}
                        label="Copy OpenTelemetry OTLP JSON batch"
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
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Collector Endpoint</div>
                        <div style={{ "font-size": "0.85rem", "font-weight": "600", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace" }}>{otelBatch()!.collector_endpoint}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Service Name</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>{otelBatch()!.service_name}</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Emitted Semantic Records</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#10b981" }}>{otelBatch()!.total_records} Records</div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.5rem" }}>
                      OpenTelemetry Cryptographic ResourceLogs Stream:
                    </div>
                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, otelBatch()!.otlp_json, setCopiedOtelJson)}
                      title="Click to copy OTLP JSON batch"
                      style={{
                        margin: 0,
                        padding: "1rem 1.15rem",
                        "border-radius": "10px",
                        background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#93c5fd" : "#1d4ed8",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.72rem",
                        "line-height": "1.45",
                        "max-height": "180px",
                        "overflow-y": "auto",
                        "white-space": "pre-wrap"
                      }}
                    >
                      {otelBatch()!.otlp_json}
                    </pre>
                  </div>
                </section>
              </Show>

              {/* Engine 16: Empirical Constant-Time Execution & Side-Channel Cache-Timing Verifier */}
              <Show when={constantTimeReport()}>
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
                        Microarchitectural Side-Channel Analysis
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Empirical Constant-Time Execution & Side-Channel Cache-Timing Verifier
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: constantTimeReport()!.overall_constant_time_status === "CONSTANT_TIME_VERIFIED_DUDECT_PASS"
                        ? "rgba(16, 185, 129, 0.15)"
                        : (constantTimeReport()!.overall_constant_time_status.includes("UNVERIFIED") || constantTimeReport()!.overall_constant_time_status.includes("INCONCLUSIVE"))
                          ? "rgba(245, 158, 11, 0.15)"
                          : "rgba(239, 68, 68, 0.15)",
                      color: constantTimeReport()!.overall_constant_time_status === "CONSTANT_TIME_VERIFIED_DUDECT_PASS"
                        ? (isDarkMode() ? "#10b981" : "#059669")
                        : (constantTimeReport()!.overall_constant_time_status.includes("UNVERIFIED") || constantTimeReport()!.overall_constant_time_status.includes("INCONCLUSIVE"))
                          ? (isDarkMode() ? "#f59e0b" : "#d97706")
                          : (isDarkMode() ? "#ef4444" : "#dc2626")
                    }}>
                      {constantTimeReport()!.overall_constant_time_status === "CONSTANT_TIME_VERIFIED_DUDECT_PASS"
                        ? "DUDECT VERIFIED (|t| < 4.5)"
                        : constantTimeReport()!.overall_constant_time_status.includes("UNVERIFIED")
                          ? "UNVERIFIED (REQUIRES NATIVE/WASM)"
                          : constantTimeReport()!.overall_constant_time_status.includes("INCONCLUSIVE")
                            ? "INCONCLUSIVE (MORE SAMPLES NEEDED)"
                            : "TIMING LEAKAGE DETECTED"}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1rem"
                  }}>
                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.75rem" }}>
                      Welch's Two-Sample t-Test Statistical Evaluations:
                    </div>
                    <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                      <For each={constantTimeReport()!.evaluations}>
                        {(ev) => (
                          <div style={{
                            padding: "0.85rem 1rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                              <span style={{ "font-size": "0.82rem", "font-weight": "600", color: themeTextColor(), "font-family": "'JetBrains Mono', monospace" }}>
                                {ev.routine_name}
                              </span>
                              <span style={{
                                padding: "0.2rem 0.5rem",
                                "border-radius": "4px",
                                "font-size": "0.68rem",
                                "font-weight": "600",
                                background: ev.verdict === "ConstantTimePass" ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                                color: ev.verdict === "ConstantTimePass" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                              }}>
                                {ev.verdict}
                              </span>
                            </div>

                            <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(160px, 1fr))", gap: "0.75rem", "margin-bottom": "0.5rem" }}>
                              <div>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Sample Traces</div>
                                <div style={{ "font-size": "0.82rem", "font-weight": "600", color: themeTextColor() }}>{ev.sample_count.toLocaleString()} executions</div>
                              </div>
                              <div>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>t-Statistic (Threshold |t| &lt; 4.5)</div>
                                <div style={{ "font-size": "0.82rem", "font-weight": "600", color: Math.abs(ev.t_statistic) < 4.5 ? "#10b981" : "#ef4444" }}>
                                  t = {ev.t_statistic.toFixed(2)} (max {ev.max_t_statistic.toFixed(2)})
                                </div>
                              </div>
                              <div>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>KyberSlash Resilience</div>
                                <div style={{ "font-size": "0.82rem", "font-weight": "600", color: "#38bdf8" }}>{ev.kyberslash_risk}</div>
                              </div>
                            </div>

                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>
                              {ev.remediation_guidance}
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 17: Cryptographic Supply Chain Provenance & Sigstore Attestation for CBOMs */}
              <Show when={cbomAttestEnvelope()}>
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
                        SLSA Provenance v1.0 & Sigstore Cosign Attestation
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Cryptographic Supply Chain Provenance & Sigstore Attestation for CBOMs
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: "rgba(245, 158, 11, 0.15)",
                      color: isDarkMode() ? "#fbbf24" : "#d97706"
                    }}>
                      DSSE ENVELOPE GENERATED (SIGN VIA COSIGN)
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(220px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>CBOM Artifact SHA-256</div>
                        <div style={{ "font-size": "0.75rem", "font-weight": "600", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace", "word-break": "break-all" }}>
                          {cbomAttestEnvelope()!.cbom_artifact_sha256}
                        </div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Predicate Standard</div>
                        <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>
                          {cbomAttestEnvelope()!.predicate_type}
                        </div>
                      </div>
                    </div>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.5rem" }}>
                      <span style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor() }}>
                        Sigstore Cosign Verification CLI:
                      </span>
                      <CopyIconButton
                        text={() => cbomAttestEnvelope()!.cosign_verification_command}
                        copied={copiedCosignCmd()}
                        onCopy={() => {
                          setCopiedCosignCmd(true);
                          setTimeout(() => setCopiedCosignCmd(false), 2000);
                        }}
                        label="Copy Cosign verification command"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, cbomAttestEnvelope()!.cosign_verification_command, setCopiedCosignCmd)}
                      title="Click to copy Cosign command"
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
                        "overflow-x": "auto",
                        "white-space": "pre",
                        "margin-bottom": "0.75rem"
                      }}
                    >
                      {cbomAttestEnvelope()!.cosign_verification_command}
                    </pre>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", padding: "0.5rem 0.75rem", "border-radius": "8px", "margin-bottom": "0.75rem", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}>
                      <span style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>DSSE Attestation Envelope (JSON)</span>
                      <CopyIconButton
                        text={() => cbomAttestEnvelope()!.dsse_envelope_json}
                        copied={copiedAttestJson()}
                        onCopy={() => {
                          setCopiedAttestJson(true);
                          setTimeout(() => setCopiedAttestJson(false), 2000);
                        }}
                        label="Copy DSSE attestation envelope JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <div style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>SLSA In-Toto Provenance Summary</div>
                      <div style={{ "font-size": "0.75rem", color: themeTextColor(), "margin-top": "0.15rem" }}>
                        {cbomAttestEnvelope()!.slsa_provenance_summary}
                      </div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 18: Stateful Hash-Based Signatures (HBS) State-Tracking & Snapshot-Safety Auditor */}
              <Show when={hbsReport()}>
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
                        RFC 8554 LMS/HSS & RFC 8391 XMSS State Tracking Engine
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Stateful Hash-Based Signatures (HBS) State-Tracking & Snapshot-Safety Auditor
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: hbsReport()!.overall_hbs_safety_status.includes("HARDWARE_GUARDED") ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: hbsReport()!.overall_hbs_safety_status.includes("HARDWARE_GUARDED") ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                      }}>
                        {hbsReport()!.overall_hbs_safety_status}
                      </span>

                      <CopyIconButton
                        text={() => JSON.stringify(hbsReport(), null, 2)}
                        copied={copiedHbsJson()}
                        onCopy={() => {
                          setCopiedHbsJson(true);
                          setTimeout(() => setCopiedHbsJson(false), 2000);
                        }}
                        label="Copy HBS state audit report JSON"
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
                    <For each={hbsReport()!.keys}>
                      {(k) => (
                        <div style={{ "margin-bottom": "1.25rem" }}>
                          <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem", "margin-bottom": "1rem" }}>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Tree Instance</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>{k.key_identifier}</div>
                              <div style={{ "font-size": "0.7rem", color: "#38bdf8", "margin-top": "0.2rem" }}>{k.algorithm_type}</div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>OTS Capacity & Consumption</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>
                                {k.signatures_used.toLocaleString()} / {k.total_leaf_signatures.toLocaleString()} used ({k.percent_exhausted.toFixed(1)}%)
                              </div>
                              <div style={{ "font-size": "0.7rem", color: k.signatures_remaining < 100 ? "#ef4444" : "#10b981", "margin-top": "0.2rem" }}>
                                {k.signatures_remaining.toLocaleString()} one-time signatures left
                              </div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Counter Storage</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: k.counter_storage.includes("Tpm") || k.counter_storage.includes("Hsm") ? "#10b981" : "#f59e0b" }}>
                                {k.counter_storage}
                              </div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Fork Hazard Severity</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: k.hazard_severity.includes("Catastrophic") ? "#ef4444" : k.hazard_severity.includes("Compliant") ? "#10b981" : "#f59e0b" }}>
                                {k.hazard_severity}
                              </div>
                            </div>
                          </div>

                          <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.4rem" }}>
                            Detected State Hazards & Hypervisor Exposure:
                          </div>
                          <For each={k.detected_hazards}>
                            {(hz) => (
                              <div style={{ "font-size": "0.74rem", color: isDarkMode() ? "#fca5a5" : "#b91c1c", "margin-bottom": "0.25rem" }}>
                                - {hz}
                              </div>
                            )}
                          </For>

                          <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-top": "0.85rem", "margin-bottom": "0.4rem" }}>
                            Remediation Steps:
                          </div>
                          <For each={k.remediation_steps}>
                            {(step) => (
                              <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>
                                - {step}
                              </div>
                            )}
                          </For>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 19: Post-Quantum VPN & Secure Tunnel Configuration Auditor */}
              <Show when={vpnReport()}>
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
                        WireGuard Rosenpass & strongSwan RFC 9370 Tunnel Auditor
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Post-Quantum VPN & Secure Tunnel Configuration Auditor
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: vpnReport()!.overall_vpn_readiness === "POST_QUANTUM_READY" ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                        color: vpnReport()!.overall_vpn_readiness === "POST_QUANTUM_READY" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                      }}>
                        {vpnReport()!.overall_vpn_readiness}
                      </span>

                      <CopyIconButton
                        text={() => JSON.stringify(vpnReport(), null, 2)}
                        copied={copiedVpnJson()}
                        onCopy={() => {
                          setCopiedVpnJson(true);
                          setTimeout(() => setCopiedVpnJson(false), 2000);
                        }}
                        label="Copy VPN configuration audit report JSON"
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
                    <For each={vpnReport()!.tunnels}>
                      {(tn) => (
                        <div style={{ "margin-bottom": "1.25rem" }}>
                          <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "1rem", "margin-bottom": "1rem" }}>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Tunnel Identifier & Protocol</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor() }}>{tn.tunnel_identifier}</div>
                              <div style={{ "font-size": "0.7rem", color: "#38bdf8", "margin-top": "0.2rem" }}>{tn.protocol}</div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Key Exchange Mechanism</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: tn.is_post_quantum_safe ? "#10b981" : "#f59e0b" }}>
                                {tn.key_exchange_mechanism}
                              </div>
                            </div>
                            <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Rosenpass Daemon & PSK</div>
                              <div style={{ "font-size": "0.85rem", "font-weight": "600", color: tn.rosenpass_daemon_active ? "#10b981" : tn.psk_configured ? "#38bdf8" : "#ef4444" }}>
                                {tn.rosenpass_daemon_active ? "ACTIVE (Classic McEliece)" : tn.psk_configured ? "PSK Configured" : "NO PSK / NO ROSENPASS"}
                              </div>
                            </div>
                          </div>

                          <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.5rem" }}>
                            <strong style={{ color: themeTextColor() }}>Remediation Guidance:</strong> {tn.remediation_guidance}
                          </div>
                        </div>
                      )}
                    </For>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.4rem" }}>
                      Security Recommendations:
                    </div>
                    <For each={vpnReport()!.recommendations}>
                      {(rec) => (
                        <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>
                          - {rec}
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 20: Database Column-Level Envelope Encryption & Field-Level Migration Planner */}
              <Show when={dbEnvelopePlan()}>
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
                        Zero-Downtime Field Re-encryption (JPA / Prisma / SQLAlchemy)
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Database Column-Level Envelope Encryption & Field-Level Migration Planner
                      </h2>
                    </div>

                    <div style={{ display: "flex", "align-items": "center", gap: "0.75rem" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: dbEnvelopePlan()!.classical_vulnerable_columns_count === 0 ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                        color: dbEnvelopePlan()!.classical_vulnerable_columns_count === 0 ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                      }}>
                        {dbEnvelopePlan()!.classical_vulnerable_columns_count === 0 ? "ALL COLUMNS QUANTUM-SAFE" : `${dbEnvelopePlan()!.classical_vulnerable_columns_count} VULNERABLE ASYMMETRIC KEKs`}
                      </span>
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
                      Estimated Migration Window: <strong>{dbEnvelopePlan()!.migration_timeline_hours.toFixed(2)} hours</strong> &bull; Columns Indexed: <strong>{dbEnvelopePlan()!.total_encrypted_columns}</strong>
                    </div>

                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 240px), 1fr))", gap: "0.85rem", "margin-bottom": "1.25rem" }}>
                      <For each={dbEnvelopePlan()!.columns}>
                        {(col) => (
                          <div style={{
                            padding: "0.75rem 0.9rem",
                            "border-radius": "8px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: isDarkMode() ? "1px solid rgba(255,255,255,0.04)" : "1px solid rgba(0,0,0,0.04)"
                          }}>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>{col.orm_framework} &bull; {col.table_or_collection}</div>
                            <div style={{ "font-size": "0.85rem", "font-weight": "600", color: themeTextColor(), "margin-top": "0.15rem" }}>
                              {col.column_or_field}
                            </div>
                            <div style={{ "font-size": "0.7rem", color: col.is_quantum_safe ? "#10b981" : "#ef4444", "margin-top": "0.2rem" }}>
                              KEK: {col.kek_wrap_algorithm}
                            </div>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.15rem" }}>
                              {col.encryption_type} ({col.estimated_record_count.toLocaleString()} rows)
                            </div>
                          </div>
                        )}
                      </For>
                    </div>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.45rem" }}>
                      <span style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor() }}>SQL Cursor Migration DDL:</span>
                      <CopyIconButton
                        text={() => dbEnvelopePlan()!.generated_sql_cursor_migration}
                        copied={copiedDbSql()}
                        onCopy={() => {
                          setCopiedDbSql(true);
                          setTimeout(() => setCopiedDbSql(false), 2000);
                        }}
                        label="Copy SQL DDL migration"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, dbEnvelopePlan()!.generated_sql_cursor_migration, setCopiedDbSql)}
                      title="Click to copy SQL DDL"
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
                        "white-space": "pre-wrap",
                        "margin-bottom": "0.75rem"
                      }}
                    >
                      {dbEnvelopePlan()!.generated_sql_cursor_migration}
                    </pre>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", padding: "0.5rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}>
                      <span style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>Python Batch Re-encryption Worker Script</span>
                      <CopyIconButton
                        text={() => dbEnvelopePlan()!.generated_python_worker_script}
                        copied={copiedDbPython()}
                        onCopy={() => {
                          setCopiedDbPython(true);
                          setTimeout(() => setCopiedDbPython(false), 2000);
                        }}
                        label="Copy Python batch worker script"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 21: Continuous Filesystem Watcher & Sub-Millisecond Incremental AST Daemon */}
              <Show when={watchDeltaReport()}>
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
                        Incremental Concrete Syntax Tree (CST) Delta Daemon
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Continuous Filesystem Watcher & Sub-Millisecond Incremental AST Daemon
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: watchDeltaReport()!.new_vulnerabilities_count === 0 ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                      color: watchDeltaReport()!.new_vulnerabilities_count === 0 ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                    }}>
                      {watchDeltaReport()!.new_vulnerabilities_count === 0 ? "ZERO NEW REGRESSIONS" : `${watchDeltaReport()!.new_vulnerabilities_count} NEW REGRESSIONS`}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Files Tracked</div>
                        <div style={{ "font-size": "1rem", "font-weight": "600", color: themeTextColor() }}>{watchDeltaReport()!.watched_files_count} files</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Dirty Files Analyzed</div>
                        <div style={{ "font-size": "1rem", "font-weight": "600", color: "#38bdf8" }}>{watchDeltaReport()!.dirty_files_detected.length} files</div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Resolved Crypto Debt</div>
                        <div style={{ "font-size": "1rem", "font-weight": "600", color: "#10b981" }}>{watchDeltaReport()!.resolved_vulnerabilities_count} debt resolved</div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.75rem", color: themeTextColor(), "margin-bottom": "0.5rem" }}>
                      <strong>Status:</strong> {watchDeltaReport()!.summary_message}
                    </div>

                    <Show when={watchDeltaReport()!.dirty_files_detected.length > 0}>
                      <div style={{ "font-size": "0.74rem", "font-weight": "600", color: themeSubTextColor(), "margin-top": "0.85rem", "margin-bottom": "0.35rem" }}>
                        Modified Files in Recent Cycle:
                      </div>
                      <For each={watchDeltaReport()!.dirty_files_detected}>
                        {(f) => (
                          <div style={{ "font-size": "0.72rem", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace", "margin-bottom": "0.2rem" }}>
                            &bull; {f}
                          </div>
                        )}
                      </For>
                    </Show>
                  </div>
                </section>
              </Show>

    </>
  );
}
