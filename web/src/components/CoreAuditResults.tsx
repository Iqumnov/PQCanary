import { createSignal, For, Show, type Accessor, type Setter, type JSX } from "solid-js";
import { CopyIconButton, copyOnCodeClick, copyToClipboardSafe } from "../lib/copyUi";
import { getRemediationTutorial, type SecurityGradeState } from "../lib/auditHelpers";
import type {
  ComprehensiveFinding,
  QrammScore,
  PolicyEvaluationReport,
  TlsProbeResult,
  SshProbeResult,
  HostCryptoAuditReport,
  QuantumSimulationReport,
  DecoherenceReport,
  BaselineComparisonReport,
  BinaryInspectionReport,
  HndlEvaluationReport,
  RuntimeProcessAuditReport,
  CloudKmsReport,
} from "../lib/tauri";

export interface CoreAuditResultsProps {
  isDarkMode: Accessor<boolean>;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCloudyGlassStyle: () => JSX.CSSProperties;
  themeSidebarCardStyle: () => JSX.CSSProperties;
  securityGrade: Accessor<SecurityGradeState>;
  auditTimestamp: Accessor<string | null>;
  scanDurationMs: Accessor<number | null>;
  scanResults: Accessor<ComprehensiveFinding[]>;
  isScanning: Accessor<boolean>;
  error: Accessor<string | null>;
  concolicResult: Accessor<string | null>;
  sandboxReport: Accessor<string | null>;
  cognitiveReport: Accessor<string | null>;
  thermoReport: Accessor<string | null>;
  patchDiff: Accessor<string | null>;
  leanProof: Accessor<string | null>;
  classificationRes: Accessor<string | null>;
  cbomJson: Accessor<string | null>;
  qpuQasmReport: Accessor<string | null>;
  bioPartsReport: Accessor<string | null>;
  relativityPulsarReport: Accessor<string | null>;
  qrammScore: Accessor<QrammScore | null>;
  cbomPolicyReport: Accessor<PolicyEvaluationReport | null>;
  tlsProbeResult: Accessor<TlsProbeResult | null>;
  sshProbeResult: Accessor<SshProbeResult | null>;
  hostAuditReport: Accessor<HostCryptoAuditReport | null>;
  qpuSimReport: Accessor<QuantumSimulationReport | null>;
  decoherenceReport: Accessor<DecoherenceReport | null>;
  baselineReport: Accessor<BaselineComparisonReport | null>;
  binaryReport: Accessor<BinaryInspectionReport | null>;
  hndlReport: Accessor<HndlEvaluationReport | null>;
  runtimeProcessReport: Accessor<RuntimeProcessAuditReport | null>;
  cloudKmsReport: Accessor<CloudKmsReport | null>;
  shelfLifeYears: Accessor<number>;
  setShelfLifeYears: Setter<number>;
  migrationYears: Accessor<number>;
  setMigrationYears: Setter<number>;
  crqcHorizonYears: Accessor<number>;
  setCrqcHorizonYears: Setter<number>;
  runHndlEvaluation: (shelf?: number, mig?: number, crqc?: number) => Promise<void>;
}

export function CoreAuditResults(props: CoreAuditResultsProps) {
  const {
    isDarkMode,
    themeTextColor,
    themeSubTextColor,
    themeCloudyGlassStyle,
    themeSidebarCardStyle,
    securityGrade,
    auditTimestamp,
    scanDurationMs,
    scanResults,
    isScanning,
    error,
    concolicResult,
    sandboxReport,
    cognitiveReport,
    thermoReport,
    patchDiff,
    leanProof,
    classificationRes,
    cbomJson,
    qpuQasmReport,
    bioPartsReport,
    relativityPulsarReport,
    qrammScore,
    cbomPolicyReport,
    tlsProbeResult,
    sshProbeResult,
    hostAuditReport,
    qpuSimReport,
    decoherenceReport,
    baselineReport,
    binaryReport,
    hndlReport,
    runtimeProcessReport,
    cloudKmsReport,
    shelfLifeYears,
    setShelfLifeYears,
    migrationYears,
    setMigrationYears,
    crqcHorizonYears,
    setCrqcHorizonYears,
    runHndlEvaluation,
  } = props;

  const [expandedTutorialIndex, setExpandedTutorialIndex] = createSignal<number | null>(null);
  const [activePlaybookTab, setActivePlaybookTab] = createSignal<number>(0);
  const [copiedPlaybookIndex, setCopiedPlaybookIndex] = createSignal<number | null>(null);

  const copyPlaybookConfig = (content: string, index: number) => {
    void copyToClipboardSafe(content).then((ok) => {
      if (ok) {
        setCopiedPlaybookIndex(index);
        setTimeout(() => setCopiedPlaybookIndex(null), 2000);
      }
    });
  };

  return (
    <>
              {/* Executive Security Health & Actionable Recommendations Card */}
              <section style={{
                ...themeCloudyGlassStyle(),
                padding: "clamp(1.25rem, 4vw, 2rem) clamp(1.1rem, 4vw, 2.25rem)",
                "margin-top": "2.5rem",
                "margin-bottom": "2rem",
                isolation: "isolate",
                contain: "paint",
                animation: "pq-report-entrance 0.5s cubic-bezier(0.16, 1, 0.3, 1) both"
              }}>
                <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "flex-wrap": "wrap", gap: "1rem", "margin-bottom": "1.5rem" }}>
                  <div>
                    <span style={{ "font-size": "0.725rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.1em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>Security Health Verdict</span>
                    <div style={{ display: "flex", "align-items": "center", gap: "1.25rem", "margin-top": "0.3rem" }}>
                      <span style={{
                        "font-size": "3.25rem",
                        "font-weight": "300",
                        "font-family": "'Syne', sans-serif",
                        color: securityGrade().color,
                        "line-height": "1"
                      }}>{securityGrade().grade}</span>
                      <div>
                        <h2 style={{ margin: 0, "font-size": "1.15rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>{securityGrade().status}</h2>
                        <span style={{ "font-size": "0.78rem", color: themeSubTextColor(), "font-weight": "300" }}>
                          {securityGrade().grade === "F"
                            ? "Critical Post-Quantum Security Vulnerabilities Detected"
                            : securityGrade().grade === "C"
                              ? "Quantum-Vulnerable Classical Cryptography Present"
                              : securityGrade().grade === "B"
                                ? "Post-Quantum Migration Recommendations Identified"
                                : securityGrade().grade === "A+"
                                  ? "NIST FIPS 203 / FIPS 204 Post-Quantum Compliant Cryptography Verified"
                                  : securityGrade().grade === "A-"
                                    ? "Minor Cryptographic Configuration Notices Identified"
                                    : securityGrade().grade === "N/A"
                                      ? "No Cryptographic Assets or Code Found to Audit"
                                      : "Zero Post-Quantum Security Vulnerabilities Detected"}
                        </span>
                      </div>
                    </div>
                  </div>
                  <div style={{ "text-align": "right", display: "flex", "flex-direction": "column", gap: "0.2rem" }}>
                    <Show
                      when={scanResults().length > 0}
                      fallback={
                        <Show
                          when={runtimeProcessReport() || hostAuditReport()}
                          fallback={
                            <span style={{ "font-size": "0.825rem", color: themeSubTextColor(), "font-weight": "300" }}>Total Diagnostics: <strong style={{ color: themeTextColor(), "font-weight": "500" }}>0</strong></span>
                          }
                        >
                          <span style={{ "font-size": "0.825rem", color: themeSubTextColor(), "font-weight": "300" }}>
                            Host Audit: <strong style={{ color: themeTextColor(), "font-weight": "500" }}>{runtimeProcessReport() ? `${runtimeProcessReport()!.total_processes_inspected} Processes Inspected` : "System Environment"}</strong>
                          </span>
                        </Show>
                      }
                    >
                      <span style={{ "font-size": "0.825rem", color: themeSubTextColor(), "font-weight": "300" }}>Total Diagnostics: <strong style={{ color: themeTextColor(), "font-weight": "500" }}>{scanResults().length}</strong></span>
                    </Show>
                    <Show when={scanDurationMs() !== null}>
                      <span style={{ "font-size": "0.75rem", color: "#10b981", "font-weight": "400" }}>Duration: {scanDurationMs()}ms</span>
                    </Show>
                    <Show when={auditTimestamp()}>
                      <span style={{ "font-size": "0.7rem", color: themeSubTextColor(), "font-weight": "300" }}>{auditTimestamp()}</span>
                    </Show>
                  </div>
                </div>

                <div style={{
                  "background-color": isDarkMode() ? "rgba(0, 0, 0, 0.45)" : "rgba(255, 255, 255, 0.45)",
                  padding: "1.1rem 1.3rem",
                  "border-radius": "18px",
                  border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                  "box-shadow": "inset 0 1px 2px rgba(0, 0, 0, 0.03)",
                  transition: "background-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), border-color 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
                }}>
                  <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#d97706", "font-weight": "500", "letter-spacing": "0.02em", "font-family": "'Space Grotesk', sans-serif" }}>Actionable Recommendations</h3>
                  <ul style={{ margin: 0, "padding-left": "1.1rem", color: themeTextColor(), "font-size": "0.85rem", "line-height": "1.6", "font-weight": "300" }}>
                    <For each={securityGrade().recommendations}>
                      {(rec) => <li style={{ "margin-bottom": "0.35rem" }}>{rec}</li>}
                    </For>
                  </ul>
                </div>
              </section>

              {/* QRAMM 5-Dimension Migration Readiness Scorecard */}
              <Show when={qrammScore()}>
                <section style={{
                  ...themeCloudyGlassStyle(),
                  padding: "1.75rem 2rem",
                  "margin-bottom": "2rem",
                  animation: "pq-report-entrance 0.5s cubic-bezier(0.16, 1, 0.3, 1) both"
                }}>
                  <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "1.25rem", "flex-wrap": "wrap", gap: "1rem" }}>
                    <div>
                      <span style={{ "font-size": "0.725rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.1em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        Standardized QRAMM Maturity Framework
                      </span>
                      <div style={{ display: "flex", "align-items": "center", gap: "1rem", "margin-top": "0.3rem" }}>
                        <span style={{
                          "font-size": "2.25rem",
                          "font-weight": "300",
                          "font-family": "'Syne', sans-serif",
                          color: qrammScore()!.posture_level === "QUANTUM_RESILIENT" ? "#10b981" : qrammScore()!.posture_level === "TRANSITIONING" ? "#f59e0b" : "#ef4444"
                        }}>
                          {qrammScore()!.readiness_score}%
                        </span>
                        <div>
                          <h3 style={{ margin: 0, "font-size": "1.05rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                            Quantum Migration Readiness Index
                          </h3>
                          <span style={{
                            display: "inline-block",
                            "margin-top": "0.2rem",
                            padding: "0.15rem 0.55rem",
                            "border-radius": "9999px",
                            "font-size": "0.7rem",
                            "font-weight": "600",
                            "font-family": "'Space Grotesk', sans-serif",
                            background: qrammScore()!.posture_level === "QUANTUM_RESILIENT" ? "rgba(16, 185, 129, 0.15)" : qrammScore()!.posture_level === "TRANSITIONING" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                            color: qrammScore()!.posture_level === "QUANTUM_RESILIENT" ? (isDarkMode() ? "#34d399" : "#047857") : qrammScore()!.posture_level === "TRANSITIONING" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#f87171" : "#b91c1c")
                          }}>
                            {qrammScore()!.posture_level.replace("_", " ")}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* 4 Quick Dimension Metric Pills */}
                    <div style={{ display: "flex", gap: "0.6rem", "flex-wrap": "wrap" }}>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.85rem", "text-align": "center", "min-width": "75px" }}>
                        <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#10b981", "font-family": "'Syne', sans-serif" }}>{qrammScore()!.safe_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "font-weight": "400" }}>PQC Safe</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.85rem", "text-align": "center", "min-width": "75px" }}>
                        <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#38bdf8", "font-family": "'Syne', sans-serif" }}>{qrammScore()!.hybrid_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "font-weight": "400" }}>Hybrid</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.85rem", "text-align": "center", "min-width": "75px" }}>
                        <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#fbbf24", "font-family": "'Syne', sans-serif" }}>{qrammScore()!.partial_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "font-weight": "400" }}>Partial</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.85rem", "text-align": "center", "min-width": "75px" }}>
                        <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#ef4444", "font-family": "'Syne', sans-serif" }}>{qrammScore()!.vulnerable_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "font-weight": "400" }}>Vulnerable</div>
                      </div>
                    </div>
                  </div>

                  {/* 5-Dimension Practice Breakdown Grid */}
                  <div style={{
                    display: "grid",
                    "grid-template-columns": "repeat(auto-fit, minmax(180px, 1fr))",
                    gap: "0.65rem",
                    "padding-top": "1rem",
                    "border-top": isDarkMode() ? "1px solid rgba(255, 255, 255, 0.08)" : "1px solid rgba(0, 0, 0, 0.08)"
                  }}>
                    <For each={Object.entries(qrammScore()!.practice_distribution)}>
                      {([practice, count]) => (
                        <div style={{ ...themeSidebarCardStyle(), padding: "0.65rem 0.85rem" }}>
                          <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "font-weight": "400" }}>{practice}</div>
                          <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor(), "margin-top": "0.15rem", "font-family": "'Space Grotesk', sans-serif" }}>
                            {count} {count === 1 ? "asset" : "assets"}
                          </div>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Diagnostic Results Grid */}
              <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 340px), 1fr))", gap: "1.5rem", animation: "pq-report-entrance 0.65s cubic-bezier(0.16, 1, 0.3, 1) both" }}>

                {/* Left Column: Security Findings, Remediation Patch, CBOM */}
                <section style={{ display: "flex", "flex-direction": "column", gap: "1.5rem" }}>
                  <div>
                    <h2 style={{ "font-size": "0.95rem", "margin-bottom": "0.85rem", "font-weight": "500", color: themeSubTextColor(), "letter-spacing": "0.04em", "font-family": "'Space Grotesk', sans-serif", "text-transform": "uppercase" }}>
                      Diagnostics ({scanResults().length})
                    </h2>

                    <Show when={scanResults().length === 0 && !isScanning() && !error()}>
                      <Show
                        when={hostAuditReport() || runtimeProcessReport()}
                        fallback={
                          <div style={{ ...themeCloudyGlassStyle(), padding: "1.25rem", color: "#10b981", "font-size": "0.85rem", "font-weight": "300" }}>
                            Zero post-quantum security findings or cryptographic deficits detected in code input.
                          </div>
                        }
                      >
                        <div style={{ ...themeCloudyGlassStyle(), padding: "1.25rem", color: themeSubTextColor(), "font-size": "0.85rem", "font-weight": "300" }}>
                          No static code findings (Host system audit active — see OS Cryptography and Runtime Inspection below).
                        </div>
                      </Show>
                    </Show>

                    <Show when={scanResults().length > 0}>
                      <div style={{ display: "flex", "flex-direction": "column", gap: "0.875rem" }}>
                        <For each={scanResults()}>
                          {(result) => {
                            const isCrit = result.severity === 'CRITICAL';
                            const isHigh = result.severity === 'HIGH';
                            const badgeBg = isCrit
                              ? (isDarkMode() ? "rgba(239, 68, 68, 0.2)" : "#fee2e2")
                              : isHigh
                                ? (isDarkMode() ? "rgba(249, 115, 22, 0.2)" : "#ffedd5")
                                : (isDarkMode() ? "rgba(245, 158, 11, 0.2)" : "#fef3c7");
                            const badgeColor = isCrit
                              ? (isDarkMode() ? "#f87171" : "#b91c1c")
                              : isHigh
                                ? (isDarkMode() ? "#fb923c" : "#c2410c")
                                : (isDarkMode() ? "#fbbf24" : "#b45309");

                            return (
                              <div style={{
                                ...themeCloudyGlassStyle(),
                                padding: "1.25rem 1.35rem"
                              }}>
                                <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.6rem" }}>
                                  <span style={{ color: themeTextColor(), "font-size": "0.9rem", "font-weight": "400" }}>{result.vulnerability_class}</span>
                                  <span style={{
                                    background: badgeBg,
                                    color: badgeColor,
                                    padding: "0.18rem 0.6rem",
                                    "border-radius": "9999px",
                                    "font-size": "0.7rem",
                                    "font-weight": "600",
                                    "font-family": "'Space Grotesk', sans-serif"
                                  }}>
                                    {result.severity}
                                  </span>
                                </div>

                                <p style={{ margin: "0 0 0.65rem 0", color: themeSubTextColor(), "font-size": "0.85rem", "line-height": "1.5", "font-weight": "300" }}>{result.description}</p>

                                <div style={{
                                  "font-size": "0.78rem",
                                  color: themeTextColor(),
                                  background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.45)",
                                  padding: "0.55rem 0.8rem",
                                  "border-radius": "12px",
                                  border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.5)" : "1px solid rgba(255, 255, 255, 0.5)",
                                  "font-weight": "300"
                                }}>
                                  <strong style={{ color: isDarkMode() ? "#fbbf24" : "#92400e", "font-weight": "600" }}>Remediation:</strong> {result.remediation}
                                </div>

                                {/* Interactive Step-by-Step Code Tutorial Toggle */}
                                {(() => {
                                  const index = scanResults().indexOf(result);
                                  const tutorial = getRemediationTutorial(result);
                                  const isExpanded = () => expandedTutorialIndex() === index;

                                  return (
                                    <div style={{ "margin-top": "0.65rem" }}>
                                      <button
                                        id={`btn-tutorial-toggle-${index}`}
                                        aria-expanded={isExpanded()}
                                        onClick={() => setExpandedTutorialIndex(isExpanded() ? null : index)}
                                        style={{
                                          background: "transparent",
                                          border: "none",
                                          outline: "none",
                                          padding: "0",
                                          color: isDarkMode() ? "#34d399" : "#047857",
                                          "font-size": "0.76rem",
                                          "font-weight": "500",
                                          cursor: "pointer",
                                          display: "flex",
                                          "align-items": "center",
                                          gap: "0.35rem",
                                          transition: "color 0.2s ease"
                                        }}
                                      >
                                        <svg
                                          width="14"
                                          height="14"
                                          viewBox="0 0 24 24"
                                          fill="none"
                                          stroke="currentColor"
                                          stroke-width="2"
                                          stroke-linecap="round"
                                          stroke-linejoin="round"
                                          style={{
                                            transform: isExpanded() ? "rotate(180deg)" : "rotate(0deg)",
                                            transition: "transform 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
                                          }}
                                        >
                                          <polyline points="6 9 12 15 18 9" />
                                        </svg>
                                        <span>{isExpanded() ? "Hide Code Fix Tutorial" : "View Step-by-Step Code Fix Tutorial"}</span>
                                      </button>

                                      {/* Smooth Sliding & Fading CSS Grid Accordion */}
                                      <div style={{
                                        display: "grid",
                                        "grid-template-rows": isExpanded() ? "1fr" : "0fr",
                                        transition: "grid-template-rows 0.35s cubic-bezier(0.16, 1, 0.3, 1)",
                                        overflow: "hidden"
                                      }}>
                                        <div style={{
                                          "min-height": 0,
                                          opacity: isExpanded() ? 1 : 0,
                                          transform: isExpanded() ? "translateY(0)" : "translateY(-8px)",
                                          transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.32s cubic-bezier(0.16, 1, 0.3, 1)"
                                        }}>
                                          <div style={{
                                            "margin-top": "0.85rem",
                                            "padding-top": "0.85rem",
                                            "border-top": isDarkMode() ? "1px solid rgba(255, 255, 255, 0.08)" : "1px solid rgba(255, 255, 255, 0.5)",
                                            display: "flex",
                                            "flex-direction": "column",
                                            gap: "0.75rem"
                                          }}>
                                            <h3 style={{ margin: 0, "font-size": "0.825rem", color: "#10b981", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                                              {tutorial.title}
                                            </h3>

                                            <div>
                                              <span style={{ "font-size": "0.7rem", color: "#ef4444", "font-weight": "500" }}>Before (Vulnerable Code):</span>
                                              <pre style={{
                                                margin: "0.25rem 0 0 0",
                                                padding: "0.6rem 0.8rem",
                                                background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.5)",
                                                "backdrop-filter": "blur(12px)",
                                                "-webkit-backdrop-filter": "blur(12px)",
                                                border: isDarkMode() ? "1px solid rgba(239, 68, 68, 0.2)" : "1px solid rgba(239, 68, 68, 0.25)",
                                                color: "#ef4444",
                                                "border-radius": "10px",
                                                "font-size": "0.72rem",
                                                "font-family": "monospace",
                                                "white-space": "pre-wrap"
                                              }}>
                                                {tutorial.beforeCode}
                                              </pre>
                                            </div>

                                            <div>
                                              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                                                <span style={{ "font-size": "0.7rem", color: "#10b981", "font-weight": "500" }}>After (Post-Quantum Compliant Fix):</span>
                                                <CopyIconButton
                                                  text={() => tutorial.afterCode}
                                                  label="Copy compliant fix snippet"
                                                  isDarkMode={isDarkMode()}
                                                />
                                              </div>
                                              <pre
                                                class="pq-clickable-code"
                                                onClick={(e) => copyOnCodeClick(e, tutorial.afterCode)}
                                                title="Click to copy code"
                                                style={{
                                                  margin: "0.25rem 0 0 0",
                                                  padding: "0.6rem 0.8rem",
                                                  background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.5)",
                                                  "backdrop-filter": "blur(12px)",
                                                  "-webkit-backdrop-filter": "blur(12px)",
                                                  border: isDarkMode() ? "1px solid rgba(16, 185, 129, 0.2)" : "1px solid rgba(16, 185, 129, 0.25)",
                                                  color: isDarkMode() ? "#34d399" : "#047857",
                                                  "border-radius": "10px",
                                                  "font-size": "0.72rem",
                                                  "font-family": "monospace",
                                                  "white-space": "pre-wrap"
                                                }}
                                              >
                                                {tutorial.afterCode}
                                              </pre>
                                            </div>

                                            <div>
                                              <span style={{ "font-size": "0.7rem", color: themeSubTextColor(), "font-weight": "500" }}>Migration Steps:</span>
                                              <ul style={{ margin: "0.25rem 0 0 0", "padding-left": "1.1rem", "font-size": "0.73rem", color: themeTextColor(), "line-height": "1.5", "font-weight": "300" }}>
                                                <For each={tutorial.steps}>
                                                  {(step) => <li>{step}</li>}
                                                </For>
                                              </ul>
                                            </div>
                                          </div>
                                        </div>
                                      </div>
                                    </div>
                                  );
                                })()}
                              </div>
                            );
                          }}
                        </For>
                      </div>
                    </Show>
                  </div>

                  {/* Autonomous Remediation Patch Output */}
                  <Show when={patchDiff() && patchDiff() !== "(no changes)"}>
                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                        <h2 style={{ "font-size": "0.9rem", margin: 0, "font-weight": "500", color: "#10b981", "font-family": "'Space Grotesk', sans-serif" }}>Automated Remediation Patch</h2>
                        <CopyIconButton text={() => patchDiff() || ""} label="Copy remediation patch" isDarkMode={isDarkMode()} />
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, patchDiff() || "")}
                        title="Click to copy patch"
                        style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#34d399" : "#047857", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.8rem", "font-weight": "300" }}
                      >
                        {patchDiff()}
                      </pre>
                    </div>
                  </Show>

                  {/* CBOM Document Output */}
                  <Show when={cbomJson()}>
                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                        <h2 style={{ "font-size": "0.9rem", margin: 0, "font-weight": "500", color: "#0d9488", "font-family": "'Space Grotesk', sans-serif" }}>OWASP CycloneDX 1.7 CBOM</h2>
                        <CopyIconButton text={() => cbomJson() || ""} label="Copy CycloneDX CBOM JSON" isDarkMode={isDarkMode()} />
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, cbomJson() || "")}
                        title="Click to copy CBOM JSON"
                        style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#2dd4bf" : "#0f766e", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.78rem", "max-height": "280px", "overflow-y": "auto", "font-weight": "300" }}
                      >
                        {cbomJson()}
                      </pre>
                    </div>
                  </Show>

                  {/* CBOM Policy Evaluation Scorecard (NIST SP 800-53 SC-13 & CNSA 2.0 Compliance) */}
                  <Show when={cbomPolicyReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#0d9488", "font-family": "'Space Grotesk', sans-serif", display: "flex", "align-items": "center", "justify-content": "space-between" }}>
                        <span>CBOM Policy Evaluation</span>
                        <span style={{
                          padding: "0.15rem 0.55rem",
                          "border-radius": "9999px",
                          "font-size": "0.7rem",
                          "font-weight": "600",
                          background: cbomPolicyReport()!.status === "PASSED" ? "rgba(16, 185, 129, 0.15)" : cbomPolicyReport()!.status === "WARNING" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                          color: cbomPolicyReport()!.status === "PASSED" ? (isDarkMode() ? "#34d399" : "#047857") : cbomPolicyReport()!.status === "WARNING" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#f87171" : "#b91c1c")
                        }}>
                          {cbomPolicyReport()!.status} ({cbomPolicyReport()!.compliance_rate_percent}%)
                        </span>
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem" }}>
                        <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-bottom": "0.6rem" }}>
                          Audited standard: <strong style={{ color: themeTextColor() }}>NIST SP 800-53 Rev 5 SC-13 & CNSA 2.0</strong>
                        </div>
                        <div style={{ display: "flex", gap: "1.2rem", "margin-bottom": "0.75rem", "font-size": "0.78rem" }}>
                          <span style={{ color: themeSubTextColor() }}>Total Assets: <strong style={{ color: themeTextColor() }}>{cbomPolicyReport()!.total_assets}</strong></span>
                          <span style={{ color: "#10b981" }}>Compliant: <strong>{cbomPolicyReport()!.compliant_assets}</strong></span>
                          <span style={{ color: "#ef4444" }}>Violations: <strong>{cbomPolicyReport()!.non_compliant_assets}</strong></span>
                        </div>
                        <Show when={cbomPolicyReport()!.violations.length > 0}>
                          <div style={{ display: "flex", "flex-direction": "column", gap: "0.45rem" }}>
                            <For each={cbomPolicyReport()!.violations.slice(0, 5)}>
                              {(v) => (
                                <div style={{ "font-size": "0.74rem", padding: "0.45rem 0.65rem", "border-radius": "8px", background: isDarkMode() ? "rgba(0,0,0,0.3)" : "rgba(255,255,255,0.4)" }}>
                                  <div style={{ color: isDarkMode() ? "#f87171" : "#b91c1c", "font-weight": "500" }}>{v.asset_name} ({v.bom_ref})</div>
                                  <div style={{ color: themeSubTextColor() }}>{v.reason} &bull; {v.location}</div>
                                </div>
                              )}
                            </For>
                          </div>
                        </Show>
                      </div>
                    </div>
                  </Show>

                  {/* Baseline Differential Comparison Card */}
                  <Show when={baselineReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#f97316", "font-family": "'Space Grotesk', sans-serif" }}>
                        Baseline Differential Regression Analysis
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem" }}>
                        <div style={{ display: "flex", gap: "1rem", "margin-bottom": "0.75rem", "font-size": "0.78rem", "flex-wrap": "wrap" }}>
                          <span style={{ color: "#ef4444" }}>New Regressions: <strong>+{baselineReport()!.new_count}</strong></span>
                          <span style={{ color: themeSubTextColor() }}>Existing Debt: <strong>{baselineReport()!.existing_count}</strong></span>
                          <span style={{ color: "#10b981" }}>Resolved: <strong>-{baselineReport()!.resolved_count}</strong></span>
                        </div>
                        <Show when={baselineReport()!.new_findings.length > 0}>
                          <div style={{ display: "flex", "flex-direction": "column", gap: "0.4rem" }}>
                            <For each={baselineReport()!.new_findings.slice(0, 5)}>
                              {(f) => (
                                <div style={{ "font-size": "0.74rem", padding: "0.45rem 0.65rem", "border-radius": "8px", background: "rgba(239, 68, 68, 0.12)", color: isDarkMode() ? "#f87171" : "#b91c1c" }}>
                                  <strong>REGRESSION:</strong> {f.vulnerability_class} &bull; {f.file_path}:{f.line_number}
                                </div>
                              )}
                            </For>
                          </div>
                        </Show>
                      </div>
                    </div>
                  </Show>
                </section>

                {/* Right Column: Mathematical & Formal Verification Engine Outputs */}
                <section style={{ display: "flex", "flex-direction": "column", gap: "1.5rem" }}>
                  <Show when={classificationRes()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#ec4899", "font-family": "'Space Grotesk', sans-serif" }}>NIST Algorithm Verdict</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", color: isDarkMode() ? "#f472b6" : "#be185d", "font-family": "monospace", "font-size": "0.83rem", "white-space": "pre-wrap", "word-break": "break-all", "font-weight": "300" }}>
                        {classificationRes()}
                      </div>
                    </div>
                  </Show>

                  <Show when={cognitiveReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#8b5cf6", "font-family": "'Space Grotesk', sans-serif" }}>Halstead Cognitive Security</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#a78bfa" : "#6d28d9", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.8rem", "font-weight": "300" }}>
                        {cognitiveReport()}
                      </div>
                    </div>
                  </Show>

                  <Show when={thermoReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#f59e0b", "font-family": "'Space Grotesk', sans-serif" }}>Landauer Thermodynamic Limit</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#fbbf24" : "#b45309", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.8rem", "font-weight": "300" }}>
                        {thermoReport()}
                      </div>
                    </div>
                  </Show>

                  <Show when={concolicResult()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#0284c7", "font-family": "'Space Grotesk', sans-serif" }}>Z3 Concolic Symbolic Execution</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#38bdf8" : "#0369a1", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.8rem", "font-weight": "300" }}>
                        {concolicResult()}
                      </div>
                    </div>
                  </Show>

                  <Show when={leanProof()}>
                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                        <h2 style={{ "font-size": "0.9rem", margin: 0, "font-weight": "500", color: "#10b981", "font-family": "'Space Grotesk', sans-serif" }}>Lean 4 Formal Proof</h2>
                        <CopyIconButton text={() => leanProof() || ""} label="Copy Lean 4 formal proof" isDarkMode={isDarkMode()} />
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, leanProof() || "")}
                        title="Click to copy Lean 4 proof"
                        style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#34d399" : "#047857", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.78rem", "max-height": "240px", "overflow-y": "auto", "font-weight": "300" }}
                      >
                        {leanProof()}
                      </pre>
                    </div>
                  </Show>

                  <Show when={sandboxReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#ef4444", "font-family": "'Space Grotesk', sans-serif" }}>Wasm Linear Memory Sandbox</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#f87171" : "#b91c1c", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.78rem", "max-height": "200px", "overflow-y": "auto", "font-weight": "300" }}>
                        {sandboxReport()}
                      </div>
                    </div>
                  </Show>

                  <Show when={qpuQasmReport()}>
                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                        <h2 style={{ "font-size": "0.9rem", margin: 0, "font-weight": "500", color: "#a855f7", "font-family": "'Space Grotesk', sans-serif" }}>OpenQASM 2.0 Quantum Circuit</h2>
                        <CopyIconButton text={() => qpuQasmReport() || ""} label="Copy OpenQASM 2.0 quantum circuit" isDarkMode={isDarkMode()} />
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, qpuQasmReport() || "")}
                        title="Click to copy OpenQASM 2.0 circuit"
                        style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#c084fc" : "#7e22ce", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.78rem", "max-height": "200px", "overflow-y": "auto", "font-weight": "300" }}
                      >
                        {qpuQasmReport()}
                      </pre>
                    </div>
                  </Show>

                  <Show when={bioPartsReport()}>
                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.5rem" }}>
                        <h2 style={{ "font-size": "0.9rem", margin: 0, "font-weight": "500", color: "#22c55e", "font-family": "'Space Grotesk', sans-serif" }}>In Vivo BioBrick Genetic Parts</h2>
                        <CopyIconButton text={() => bioPartsReport() || ""} label="Copy BioBrick genetic parts report" isDarkMode={isDarkMode()} />
                      </div>
                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, bioPartsReport() || "")}
                        title="Click to copy BioBrick genetic parts"
                        style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#4ade80" : "#15803d", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.78rem", "max-height": "200px", "overflow-y": "auto", "font-weight": "300" }}
                      >
                        {bioPartsReport()}
                      </pre>
                    </div>
                  </Show>

                  {/* Relativistic Light-Cone RTT & Cosmic Pulsar Radio Clock */}
                  <Show when={relativityPulsarReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#38bdf8", "font-family": "'Space Grotesk', sans-serif" }}>Relativistic Light-Cone & Pulsar Clock</h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", "font-family": "monospace", color: isDarkMode() ? "#38bdf8" : "#0284c7", "white-space": "pre-wrap", "word-break": "break-all", "font-size": "0.8rem", "font-weight": "300" }}>
                        {relativityPulsarReport()}
                      </div>
                    </div>
                  </Show>

                  {/* Live Network Endpoint Probe (TLS 1.3 / SSH PQC Key Exchange Handshake) */}
                  <Show when={tlsProbeResult() || sshProbeResult()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#38bdf8", "font-family": "'Space Grotesk', sans-serif", display: "flex", "align-items": "center", "justify-content": "space-between" }}>
                        <span>Live Network Endpoint Probe</span>
                        <span style={{
                          padding: "0.15rem 0.55rem",
                          "border-radius": "9999px",
                          "font-size": "0.7rem",
                          "font-weight": "600",
                          background: (tlsProbeResult()?.is_post_quantum_safe || sshProbeResult()?.is_post_quantum_safe) ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                          color: (tlsProbeResult()?.is_post_quantum_safe || sshProbeResult()?.is_post_quantum_safe) ? (isDarkMode() ? "#34d399" : "#047857") : (isDarkMode() ? "#f87171" : "#b91c1c")
                        }}>
                          {(tlsProbeResult()?.is_post_quantum_safe || sshProbeResult()?.is_post_quantum_safe) ? "PQC SECURE" : "CLASSICAL / VULNERABLE"}
                        </span>
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                        <Show when={tlsProbeResult()}>
                          <div>
                            <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.4rem" }}>
                              TLS Handshake: <strong style={{ color: themeTextColor() }}>{tlsProbeResult()!.host}:{tlsProbeResult()!.port}</strong> ({tlsProbeResult()!.tls_version}) &bull; RTT: {tlsProbeResult()!.rtt_ms}ms
                            </div>
                            <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(140px, 1fr))", gap: "0.5rem" }}>
                              <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.65rem", "border-radius": "8px" }}>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Key Exchange Group</div>
                                <div style={{ "font-size": "0.78rem", "font-weight": "500", color: tlsProbeResult()!.is_post_quantum_safe ? "#10b981" : "#ef4444", "margin-top": "0.15rem" }}>
                                  {tlsProbeResult()!.selected_group}
                                </div>
                              </div>
                              <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.65rem", "border-radius": "8px" }}>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Cipher Suite</div>
                                <div style={{ "font-size": "0.78rem", "font-weight": "500", color: themeTextColor(), "margin-top": "0.15rem", "font-family": "monospace" }}>
                                  {tlsProbeResult()!.cipher_suite}
                                </div>
                              </div>
                              <Show when={tlsProbeResult()!.certificate_trust_verified !== undefined && tlsProbeResult()!.certificate_trust_verified !== null}>
                                <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.65rem", "border-radius": "8px" }}>
                                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>WebPKI Trust Chain</div>
                                  <div style={{ "font-size": "0.78rem", "font-weight": "500", color: tlsProbeResult()!.certificate_trust_verified ? "#10b981" : "#ef4444", "margin-top": "0.15rem" }}>
                                    {tlsProbeResult()!.certificate_trust_verified ? "VERIFIED" : "UNTRUSTED / FAILED"}
                                  </div>
                                </div>
                              </Show>
                              <Show when={tlsProbeResult()!.trust_anchors_offered}>
                                <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.65rem", "border-radius": "8px" }}>
                                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>TLS Trust Anchors (0xCA34)</div>
                                  <div style={{ "font-size": "0.78rem", "font-weight": "500", color: "#38bdf8", "margin-top": "0.15rem" }}>
                                    OFFERED (MTC Ready)
                                  </div>
                                </div>
                              </Show>
                            </div>
                            <Show when={(tlsProbeResult()!.certificate_chain?.length || 0) > 0}>
                              <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.75rem", "border-radius": "8px", "margin-top": "0.5rem" }}>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-bottom": "0.35rem" }}>
                                  Presented X.509 Certificate Chain ({tlsProbeResult()!.certificate_chain!.length}):
                                </div>
                                <div style={{ display: "flex", "flex-direction": "column", gap: "0.3rem" }}>
                                  <For each={tlsProbeResult()!.certificate_chain}>
                                    {(cert) => (
                                      <div style={{ "font-size": "0.72rem", display: "flex", "flex-wrap": "wrap", "align-items": "center", "justify-content": "space-between", gap: "0.4rem", padding: "0.3rem 0.45rem", "border-radius": "6px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.03)" }}>
                                        <span style={{ color: themeTextColor(), "font-family": "monospace" }}>
                                          #{cert.position} {cert.subject}
                                        </span>
                                        <span style={{ display: "flex", "align-items": "center", gap: "0.35rem", "font-size": "0.68rem", color: themeSubTextColor() }}>
                                          <span>{cert.public_key_algorithm} ({cert.key_size_bits}-bit) / {cert.signature_algorithm}</span>
                                          <Show when={cert.is_expired}>
                                            <span style={{ color: "#ef4444", "font-weight": "600" }}>EXPIRED</span>
                                          </Show>
                                          <Show when={cert.is_weak_signature}>
                                            <span style={{ color: "#ef4444", "font-weight": "600" }}>WEAK SIG</span>
                                          </Show>
                                          <span style={{ color: cert.is_quantum_safe ? "#10b981" : "#f59e0b", "font-weight": "600" }}>
                                            {cert.is_quantum_safe ? "PQC AUTH" : "CLASSICAL AUTH"}
                                          </span>
                                        </span>
                                      </div>
                                    )}
                                  </For>
                                </div>
                              </div>
                            </Show>
                          </div>
                        </Show>
                        <Show when={sshProbeResult()}>
                          <div>
                            <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.4rem" }}>
                              SSH Transport Probe: <strong style={{ color: themeTextColor() }}>{sshProbeResult()!.host}:{sshProbeResult()!.port}</strong> &bull; Banner: <span style={{ "font-family": "monospace" }}>{sshProbeResult()!.server_banner}</span>
                            </div>
                            <div style={{ ...themeSidebarCardStyle(), padding: "0.55rem 0.75rem", "border-radius": "8px" }}>
                              <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Supported Key Exchange (KEX) Algorithms:</div>
                              <div style={{ display: "flex", "flex-wrap": "wrap", gap: "0.3rem" }}>
                                <For each={sshProbeResult()!.kex_algorithms}>
                                  {(kex) => {
                                    const isPqc = sshProbeResult()!.post_quantum_algorithms.includes(kex);
                                    return (
                                      <span style={{
                                        "font-size": "0.7rem",
                                        padding: "0.15rem 0.45rem",
                                        "border-radius": "4px",
                                        "font-family": "monospace",
                                        background: isPqc ? "rgba(16, 185, 129, 0.15)" : (isDarkMode() ? "rgba(255, 255, 255, 0.05)" : "rgba(0, 0, 0, 0.05)"),
                                        color: isPqc ? (isDarkMode() ? "#34d399" : "#047857") : themeSubTextColor(),
                                        "font-weight": isPqc ? "600" : "400"
                                      }}>
                                        {kex} {isPqc ? "(PQC)" : ""}
                                      </span>
                                    );
                                  }}
                                </For>
                              </div>
                            </div>
                          </div>
                        </Show>
                      </div>
                    </div>
                  </Show>

                  {/* Unitary Statevector Quantum Circuit Simulation */}
                  <Show when={qpuSimReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#c084fc", "font-family": "'Space Grotesk', sans-serif", display: "flex", "align-items": "center", "justify-content": "space-between" }}>
                        <span>Unitary Statevector Quantum Simulation</span>
                        <span style={{
                          padding: "0.15rem 0.55rem",
                          "border-radius": "9999px",
                          "font-size": "0.7rem",
                          "font-weight": "600",
                          background: "rgba(192, 132, 252, 0.15)",
                          color: isDarkMode() ? "#c084fc" : "#7e22ce"
                        }}>
                          {qpuSimReport()!.num_qubits} QUBITS &bull; 2^{qpuSimReport()!.num_qubits} HILBERT DIM
                        </span>
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem" }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.75rem" }}>
                          <span style={{ "font-size": "0.78rem", color: themeSubTextColor() }}>
                            Target State Amplification: <strong style={{ color: "#c084fc", "font-family": "monospace" }}>{qpuSimReport()!.dominant_state}</strong>
                          </span>
                          <span style={{ "font-size": "0.78rem", "font-weight": "600", color: "#10b981" }}>
                            P(Target) = {Math.round((qpuSimReport()!.probabilities[qpuSimReport()!.dominant_state.replace(/[^01]/g, "")] ?? 0) * 1000) / 10}%
                          </span>
                        </div>
                        <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fill, minmax(85px, 1fr))", gap: "0.45rem" }}>
                          <For each={Object.entries(qpuSimReport()!.measurement_counts)}>
                            {([state, shots]) => (
                              <div style={{
                                ...themeSidebarCardStyle(),
                                padding: "0.4rem 0.5rem",
                                "text-align": "center",
                                "border-radius": "6px",
                                border: state === qpuSimReport()!.dominant_state.replace(/[^01]/g, "") ? "1px solid rgba(192, 132, 252, 0.4)" : "none"
                              }}>
                                <div style={{ "font-family": "monospace", "font-size": "0.72rem", color: state === qpuSimReport()!.dominant_state.replace(/[^01]/g, "") ? "#c084fc" : themeTextColor(), "font-weight": "600" }}>
                                  |{state}⟩
                                </div>
                                <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.1rem" }}>
                                  {shots} hits
                                </div>
                              </div>
                            )}
                          </For>
                        </div>
                      </div>
                    </div>
                  </Show>

                  {/* Lindblad Master Equation Decoherence Simulation */}
                  <Show when={decoherenceReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#f59e0b", "font-family": "'Space Grotesk', sans-serif", display: "flex", "align-items": "center", "justify-content": "space-between" }}>
                        <span>Lindblad Master Equation Decoherence</span>
                        <span style={{
                          padding: "0.15rem 0.55rem",
                          "border-radius": "9999px",
                          "font-size": "0.7rem",
                          "font-weight": "600",
                          background: "rgba(245, 158, 11, 0.15)",
                          color: isDarkMode() ? "#fbbf24" : "#b45309"
                        }}>
                          T_coherence: {decoherenceReport()!.effective_coherence_time_us} &mu;s
                        </span>
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem" }}>
                        <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.75rem" }}>
                          Density matrix &rho;(t) open quantum system thermalization under environmental Markovian noise:
                        </div>
                        <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(130px, 1fr))", gap: "0.5rem" }}>
                          <div style={{ ...themeSidebarCardStyle(), padding: "0.5rem 0.7rem", "border-radius": "8px" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Relaxation T1</div>
                            <div style={{ "font-size": "0.9rem", "font-weight": "600", color: "#f59e0b", "font-family": "'Space Grotesk', sans-serif" }}>
                              {decoherenceReport()!.t1_us} &mu;s
                            </div>
                          </div>
                          <div style={{ ...themeSidebarCardStyle(), padding: "0.5rem 0.7rem", "border-radius": "8px" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Dephasing T2</div>
                            <div style={{ "font-size": "0.9rem", "font-weight": "600", color: "#38bdf8", "font-family": "'Space Grotesk', sans-serif" }}>
                              {decoherenceReport()!.t2_us} &mu;s
                            </div>
                          </div>
                          <div style={{ ...themeSidebarCardStyle(), padding: "0.5rem 0.7rem", "border-radius": "8px" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Fidelity Loss</div>
                            <div style={{ "font-size": "0.9rem", "font-weight": "600", color: decoherenceReport()!.fidelity_decay_percent > 30 ? "#ef4444" : "#10b981", "font-family": "'Space Grotesk', sans-serif" }}>
                              {decoherenceReport()!.fidelity_decay_percent}%
                            </div>
                          </div>
                          <div style={{ ...themeSidebarCardStyle(), padding: "0.5rem 0.7rem", "border-radius": "8px" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Purity Loss</div>
                            <div style={{ "font-size": "0.9rem", "font-weight": "600", color: "#8b5cf6", "font-family": "'Space Grotesk', sans-serif" }}>
                              {decoherenceReport()!.purity_loss_percent}%
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </Show>

                  {/* Host Operating System Cryptographic Environment */}
                  <Show when={hostAuditReport()}>
                    <div>
                      <h2 style={{ "font-size": "0.9rem", "margin-bottom": "0.5rem", "font-weight": "500", color: "#10b981", "font-family": "'Space Grotesk', sans-serif", display: "flex", "align-items": "center", "justify-content": "space-between" }}>
                        <span>Host OS Cryptographic Environment</span>
                        <span style={{
                          padding: "0.15rem 0.55rem",
                          "border-radius": "9999px",
                          "font-size": "0.7rem",
                          "font-weight": "600",
                          background: hostAuditReport()!.quantum_readiness_posture === "QUANTUM_RESILIENT" ? "rgba(16, 185, 129, 0.15)" : hostAuditReport()!.quantum_readiness_posture === "TRANSITIONING" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                          color: hostAuditReport()!.quantum_readiness_posture === "QUANTUM_RESILIENT" ? (isDarkMode() ? "#34d399" : "#047857") : hostAuditReport()!.quantum_readiness_posture === "TRANSITIONING" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#f87171" : "#b91c1c")
                        }}>
                          {hostAuditReport()!.quantum_readiness_posture.replace("_", " ")}
                        </span>
                      </h2>
                      <div style={{ ...themeCloudyGlassStyle(), padding: "1.1rem 1.2rem", display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.78rem" }}>
                          <span style={{ color: themeSubTextColor() }}>Operating System: <strong style={{ color: themeTextColor() }}>{hostAuditReport()!.os_name} ({hostAuditReport()!.arch})</strong></span>
                          <span style={{ color: hostAuditReport()!.openssl_pqc_ready ? "#10b981" : "#ef4444" }}>
                            OpenSSL: <strong>{hostAuditReport()!.openssl_detected ? (hostAuditReport()!.openssl_version || "Detected") : "Not found in PATH"}</strong>
                          </span>
                        </div>
                        <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>
                          System Trust Store: <code style={{ color: themeTextColor() }}>{hostAuditReport()!.trust_store_path}</code>
                        </div>
                        <div style={{ display: "flex", "flex-direction": "column", gap: "0.4rem" }}>
                          <For each={hostAuditReport()!.system_crypto_libraries}>
                            {(lib) => (
                              <div style={{
                                ...themeSidebarCardStyle(),
                                padding: "0.45rem 0.65rem",
                                "border-radius": "8px",
                                display: "flex",
                                "justify-content": "space-between",
                                "align-items": "center"
                              }}>
                                <div>
                                  <div style={{ "font-size": "0.75rem", "font-weight": "500", color: themeTextColor() }}>{lib.name}</div>
                                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>{lib.details} &bull; <span style={{ "font-family": "monospace" }}>{lib.path}</span></div>
                                </div>
                                <span style={{
                                  "font-size": "0.68rem",
                                  padding: "0.1rem 0.4rem",
                                  "border-radius": "4px",
                                  background: lib.detected ? "rgba(16, 185, 129, 0.15)" : "rgba(100, 116, 139, 0.15)",
                                  color: lib.detected ? (isDarkMode() ? "#34d399" : "#047857") : themeSubTextColor(),
                                  "font-weight": "500"
                                }}>
                                  {lib.detected ? "Active" : "Not Present"}
                                </span>
                              </div>
                            )}
                          </For>
                        </div>
                      </div>
                    </div>
                  </Show>
                </section>
              </div>

              {/* Cloud KMS & Infrastructure Quantum Auditor (AWS / Azure / GCP / Terraform) */}
              <Show when={cloudKmsReport()}>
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
                        Cloud Infrastructure & Key Management Auditor
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Enterprise Cloud KMS Quantum Posture
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.55rem", "flex-wrap": "wrap" }}>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: themeTextColor(), "font-family": "'Syne', sans-serif" }}>{cloudKmsReport()!.total_keys_inspected}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Keys Audited</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#10b981", "font-family": "'Syne', sans-serif" }}>{cloudKmsReport()!.cnsa_2_compliant_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>CNSA 2.0 Compliant</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: cloudKmsReport()!.vulnerable_count > 0 ? "#ef4444" : "#10b981", "font-family": "'Syne', sans-serif" }}>{cloudKmsReport()!.vulnerable_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Vulnerable Keys</div>
                      </div>
                    </div>
                  </div>

                  <div style={{ display: "flex", "flex-direction": "column", gap: "0.85rem" }}>
                    <For each={cloudKmsReport()!.keys}>
                      {(k) => (
                        <div style={{
                          ...themeSidebarCardStyle(),
                          padding: "1rem 1.2rem",
                          "border-radius": "10px",
                          border: k.quantum_risk === "VULNERABLE" ? "1px solid rgba(239, 68, 68, 0.3)" : "1px solid rgba(16, 185, 129, 0.25)"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start", "margin-bottom": "0.5rem", "flex-wrap": "wrap", gap: "0.5rem" }}>
                            <div>
                              <div style={{ display: "flex", "align-items": "center", gap: "0.5rem" }}>
                                <span style={{
                                  "font-size": "0.7rem",
                                  padding: "0.15rem 0.5rem",
                                  "border-radius": "4px",
                                  background: "rgba(56, 189, 248, 0.15)",
                                  color: "#38bdf8",
                                  "font-weight": "600"
                                }}>
                                  {k.provider}
                                </span>
                                <strong style={{ "font-size": "0.85rem", color: themeTextColor(), "font-family": "monospace" }}>{k.key_id}</strong>
                              </div>
                              <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-top": "0.25rem" }}>
                                Spec: <strong style={{ color: themeTextColor() }}>{k.key_spec}</strong> &bull; Usage: <strong>{k.key_usage}</strong>
                              </div>
                            </div>

                            <span style={{
                              "font-size": "0.72rem",
                              padding: "0.2rem 0.6rem",
                              "border-radius": "9999px",
                              "font-weight": "600",
                              background: k.quantum_risk === "SAFE" ? "rgba(16, 185, 129, 0.15)" : k.quantum_risk === "HYBRID" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                              color: k.quantum_risk === "SAFE" ? "#10b981" : k.quantum_risk === "HYBRID" ? "#f59e0b" : "#ef4444"
                            }}>
                              {k.quantum_risk}
                            </span>
                          </div>

                          <p style={{ "font-size": "0.78rem", color: themeTextColor(), margin: "0.4rem 0" }}>
                            {k.description}
                          </p>

                          <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-top": "0.35rem" }}>
                            <strong style={{ color: isDarkMode() ? "#38bdf8" : "#0284c7" }}>Recommendation:</strong> {k.recommendation}
                          </div>

                          <Show when={k.remediation_snippet}>
                            <div
                              class="pq-clickable-code"
                              onClick={(e) => copyOnCodeClick(e, k.remediation_snippet)}
                              title="Click to copy command"
                              style={{
                                "margin-top": "0.6rem",
                                background: isDarkMode() ? "rgba(0, 0, 0, 0.4)" : "rgba(241, 245, 249, 0.8)",
                                border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                                padding: "0.45rem 0.65rem 0.45rem 0.75rem",
                                "border-radius": "6px",
                                "font-family": "monospace",
                                "font-size": "0.72rem",
                                color: isDarkMode() ? "#34d399" : "#059669",
                                display: "flex",
                                "justify-content": "space-between",
                                "align-items": "center",
                                gap: "0.5rem"
                              }}
                            >
                              <span style={{ "word-break": "break-all" }}>{k.remediation_snippet}</span>
                              <CopyIconButton text={() => k.remediation_snippet} label="Copy KMS remediation command" isDarkMode={isDarkMode()} />
                            </div>
                          </Show>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Live Runtime Process Cryptography Auditor (SandboxAQ AQtive Guard Parity) */}
              <Show when={runtimeProcessReport()}>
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
                        Runtime Process Memory & Dynamic Library Auditor
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Active Memory Cryptography Inspection
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.55rem", "flex-wrap": "wrap" }}>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: themeTextColor(), "font-family": "'Syne', sans-serif" }}>{runtimeProcessReport()!.total_processes_inspected}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Processes Scanned</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#38bdf8", "font-family": "'Syne', sans-serif" }}>{runtimeProcessReport()!.crypto_active_processes_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Crypto Active</div>
                      </div>
                      <div style={{ ...themeSidebarCardStyle(), padding: "0.45rem 0.75rem", "text-align": "center" }}>
                        <div style={{ "font-size": "1.05rem", "font-weight": "600", color: runtimeProcessReport()!.quantum_vulnerable_processes_count > 0 ? "#ef4444" : "#10b981", "font-family": "'Syne', sans-serif" }}>{runtimeProcessReport()!.quantum_vulnerable_processes_count}</div>
                        <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Vulnerable</div>
                      </div>
                    </div>
                  </div>

                  <div style={{
                    padding: "0.85rem 1.15rem",
                    "border-radius": "12px",
                    background: isDarkMode() ? "rgba(0,0,0,0.3)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.25rem",
                    "font-size": "0.825rem",
                    color: themeTextColor(),
                    display: "flex",
                    "align-items": "center",
                    gap: "0.75rem"
                  }}>
                    <span style={{
                      padding: "0.2rem 0.6rem",
                      "border-radius": "9999px",
                      "font-size": "0.7rem",
                      "font-weight": "600",
                      "font-family": "'Space Grotesk', sans-serif",
                      background: runtimeProcessReport()!.quantum_vulnerable_processes_count > 0
                        ? "rgba(239, 68, 68, 0.15)"
                        : runtimeProcessReport()!.processes.some(p => p.runtime_posture === "TRANSITIONING")
                          ? "rgba(245, 158, 11, 0.15)"
                          : "rgba(16, 185, 129, 0.15)",
                      color: runtimeProcessReport()!.quantum_vulnerable_processes_count > 0
                        ? (isDarkMode() ? "#f87171" : "#b91c1c")
                        : runtimeProcessReport()!.processes.some(p => p.runtime_posture === "TRANSITIONING")
                          ? (isDarkMode() ? "#fbbf24" : "#b45309")
                          : (isDarkMode() ? "#34d399" : "#047857"),
                      "white-space": "nowrap"
                    }}>
                      {runtimeProcessReport()!.quantum_vulnerable_processes_count > 0
                        ? "RUNTIME VULNERABLE"
                        : runtimeProcessReport()!.processes.some(p => p.runtime_posture === "TRANSITIONING")
                          ? "RUNTIME TRANSITIONING"
                          : "RUNTIME RESILIENT"}
                    </span>
                    <span>{runtimeProcessReport()!.system_runtime_posture}</span>
                  </div>

                  <Show when={runtimeProcessReport()!.runtime_alerts.length > 0}>
                    <div style={{ "margin-bottom": "1.25rem", display: "flex", "flex-direction": "column", gap: "0.45rem" }}>
                      <For each={runtimeProcessReport()!.runtime_alerts}>
                        {(alert) => (
                          <div style={{
                            padding: "0.6rem 0.9rem",
                            "border-radius": "8px",
                            background: "rgba(239, 68, 68, 0.12)",
                            color: isDarkMode() ? "#fca5a5" : "#b91c1c",
                            "font-size": "0.78rem",
                            display: "flex",
                            "align-items": "center",
                            gap: "0.5rem"
                          }}>
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                              <line x1="12" y1="9" x2="12" y2="13" />
                              <line x1="12" y1="17" x2="12.01" y2="17" />
                            </svg>
                            <span>{alert}</span>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 280px), 1fr))", gap: "0.85rem" }}>
                    <For each={runtimeProcessReport()!.processes}>
                      {(proc) => (
                        <div style={{
                          ...themeSidebarCardStyle(),
                          padding: "1rem 1.15rem",
                          display: "flex",
                          "flex-direction": "column",
                          gap: "0.6rem"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start" }}>
                            <div>
                              <div style={{ display: "flex", "align-items": "center", gap: "0.5rem" }}>
                                <span style={{ "font-size": "0.7rem", color: themeSubTextColor(), "font-family": "monospace" }}>PID {proc.pid}</span>
                                <strong style={{ "font-size": "0.88rem", color: themeTextColor() }}>{proc.name}</strong>
                              </div>
                              <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-top": "0.15rem", "font-family": "monospace", overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap", "max-width": "220px" }}>
                                {proc.executable_path}
                              </div>
                            </div>
                            <span style={{
                              padding: "0.15rem 0.5rem",
                              "border-radius": "9999px",
                              "font-size": "0.68rem",
                              "font-weight": "600",
                              "font-family": "'Space Grotesk', sans-serif",
                              background: proc.runtime_posture === "QUANTUM_RESILIENT" ? "rgba(16, 185, 129, 0.15)" : proc.runtime_posture === "TRANSITIONING" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                              color: proc.runtime_posture === "QUANTUM_RESILIENT" ? (isDarkMode() ? "#34d399" : "#047857") : proc.runtime_posture === "TRANSITIONING" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#f87171" : "#b91c1c")
                            }}>
                              {proc.runtime_posture.replace("_", " ")}
                            </span>
                          </div>

                          <div>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Loaded Cryptographic Dynamic Libraries:</div>
                            <div style={{ display: "flex", "flex-wrap": "wrap", gap: "0.3rem" }}>
                              <For each={proc.loaded_crypto_modules}>
                                {(mod) => (
                                  <span style={{
                                    padding: "0.15rem 0.45rem",
                                    "border-radius": "4px",
                                    "font-size": "0.7rem",
                                    "font-family": "monospace",
                                    background: isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)",
                                    color: themeTextColor()
                                  }}>
                                    {mod}
                                  </span>
                                )}
                              </For>
                            </div>
                          </div>

                          <div style={{
                            "padding-top": "0.5rem",
                            "border-top": isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                            "font-size": "0.75rem",
                            color: isDarkMode() ? "#fbbf24" : "#b45309"
                          }}>
                            <strong>Recommendation:</strong> {proc.recommendation}
                          </div>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Compiled Native Binary Disassembler (SandboxAQ Parity) */}
              <Show when={binaryReport()}>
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
                        Machine Code Disassembly & Constant Inspection
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Binary Cryptographic Analysis: <span style={{ "font-family": "monospace", color: "#f59e0b" }}>{binaryReport()!.file_name}</span>
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.55rem", "align-items": "center", "flex-wrap": "wrap" }}>
                      <span style={{
                        padding: "0.25rem 0.65rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: "rgba(56, 189, 248, 0.15)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7"
                      }}>
                        {binaryReport()!.format}
                      </span>
                      <span style={{
                        padding: "0.25rem 0.65rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: "rgba(168, 85, 247, 0.15)",
                        color: isDarkMode() ? "#c084fc" : "#7e22ce"
                      }}>
                        {binaryReport()!.architecture}
                      </span>
                      <span style={{
                        padding: "0.25rem 0.65rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: binaryReport()!.quantum_risk === "QUANTUM_RESILIENT" ? "rgba(16, 185, 129, 0.15)" : binaryReport()!.quantum_risk === "HYBRID" ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                        color: binaryReport()!.quantum_risk === "QUANTUM_RESILIENT" ? (isDarkMode() ? "#34d399" : "#047857") : binaryReport()!.quantum_risk === "HYBRID" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#f87171" : "#b91c1c")
                      }}>
                        {binaryReport()!.quantum_risk} ({binaryReport()!.quantum_readiness_score}/100)
                      </span>
                    </div>
                  </div>

                  <div style={{
                    padding: "0.9rem 1.15rem",
                    "border-radius": "12px",
                    background: isDarkMode() ? "rgba(0,0,0,0.3)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem",
                    "font-size": "0.825rem",
                    color: themeTextColor(),
                    "line-height": "1.5"
                  }}>
                    {binaryReport()!.summary}
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 320px), 1fr))", gap: "1.25rem" }}>
                    {/* Imported Cryptographic Libraries (IAT) */}
                    <div style={{ ...themeSidebarCardStyle(), padding: "1.1rem 1.25rem" }}>
                      <h3 style={{ margin: "0 0 0.85rem 0", "font-size": "0.85rem", color: "#38bdf8", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        Import Address Table (IAT) Crypto Libraries ({binaryReport()!.imported_crypto_libraries.length})
                      </h3>
                      <div style={{ display: "flex", "flex-direction": "column", gap: "0.65rem" }}>
                        <For each={binaryReport()!.imported_crypto_libraries}>
                          {(lib) => (
                            <div style={{
                              padding: "0.75rem 0.9rem",
                              "border-radius": "8px",
                              background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)",
                              border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)"
                            }}>
                              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                                <strong style={{ "font-size": "0.825rem", color: themeTextColor(), "font-family": "monospace" }}>{lib.name}</strong>
                                <span style={{ "font-size": "0.68rem", color: isDarkMode() ? "#f87171" : "#b91c1c", "font-weight": "600" }}>{lib.quantum_risk}</span>
                              </div>
                              <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin": "0.25rem 0" }}>{lib.description}</div>
                              <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>
                                Functions: <span style={{ "font-family": "monospace", color: themeTextColor() }}>{lib.imported_functions.join(", ")}</span>
                              </div>
                            </div>
                          )}
                        </For>
                      </div>
                    </div>

                    {/* Disassembled Constant Tables */}
                    <div style={{ ...themeSidebarCardStyle(), padding: "1.1rem 1.25rem" }}>
                      <h3 style={{ margin: "0 0 0.85rem 0", "font-size": "0.85rem", color: "#f59e0b", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        Embedded Cryptographic Constants ({binaryReport()!.detected_crypto_constants.length})
                      </h3>
                      <div style={{ display: "flex", "flex-direction": "column", gap: "0.65rem" }}>
                        <For each={binaryReport()!.detected_crypto_constants}>
                          {(constant) => (
                            <div style={{
                              padding: "0.75rem 0.9rem",
                              "border-radius": "8px",
                              background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)",
                              border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)"
                            }}>
                              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                                <strong style={{ "font-size": "0.8rem", color: themeTextColor() }}>{constant.algorithm}</strong>
                                <span style={{ "font-size": "0.68rem", color: "#f59e0b", "font-family": "monospace" }}>Offset {constant.offset_hex}</span>
                              </div>
                              <div style={{ "font-size": "0.74rem", color: isDarkMode() ? "#fbbf24" : "#b45309", "margin": "0.2rem 0", "font-weight": "500" }}>{constant.constant_type}</div>
                              <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>{constant.description}</div>
                            </div>
                          )}
                        </For>
                      </div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Mosca's Theorem HNDL Risk Engine & Enterprise Migration Playbooks (IBM Quantum Safe Parity) */}
              <Show when={hndlReport()}>
                <section style={{
                  ...themeCloudyGlassStyle(),
                  padding: "2rem 2.25rem",
                  "margin-top": "2rem",
                  "margin-bottom": "2rem",
                  animation: "pq-report-entrance 0.5s cubic-bezier(0.16, 1, 0.3, 1) both"
                }}>
                  <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "1.5rem", "flex-wrap": "wrap", gap: "1rem" }}>
                    <div>
                      <span style={{ "font-size": "0.725rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.1em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                        Mosca's Theorem (X + Y &gt; Z) Risk Engine & Automated Playbooks
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Harvest Now, Decrypt Later (HNDL) Vulnerability Advisor
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.35rem 0.85rem",
                      "border-radius": "9999px",
                      "font-size": "0.78rem",
                      "font-weight": "600",
                      "font-family": "'Space Grotesk', sans-serif",
                      background: hndlReport()!.mosca_theorem_satisfied ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)",
                      color: hndlReport()!.mosca_theorem_satisfied ? (isDarkMode() ? "#f87171" : "#b91c1c") : (isDarkMode() ? "#34d399" : "#047857")
                    }}>
                      {hndlReport()!.mosca_theorem_satisfied ? "MOSCA THEOREM BREACHED" : "POST-QUANTUM COMPLIANT TIMELINE"}
                    </span>
                  </div>

                  {/* Interactive Mosca Equation Simulator Controls */}
                  <div style={{
                    padding: "1.25rem 1.5rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "1rem", "flex-wrap": "wrap", gap: "0.5rem" }}>
                      <div style={{ "font-size": "0.85rem", "font-weight": "500", color: themeTextColor() }}>
                        Interactive Parameters: <span style={{ "font-family": "'Space Grotesk', sans-serif", color: "#f59e0b" }}>X (Migration) + Y (Retention) &gt; Z (CRQC Horizon)</span>
                      </div>
                      <div style={{ "font-size": "0.825rem", color: themeSubTextColor() }}>
                        Estimated Year of Compromise: <strong style={{ color: hndlReport()!.mosca_theorem_satisfied ? "#ef4444" : "#10b981" }}>{hndlReport()!.estimated_year_of_compromise}</strong>
                      </div>
                    </div>

                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(240px, 1fr))", gap: "1.25rem" }}>
                      <div>
                        <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.78rem", "margin-bottom": "0.35rem" }}>
                          <span style={{ color: themeSubTextColor() }}>Migration Time (X)</span>
                          <strong style={{ color: themeTextColor() }}>{migrationYears()} years</strong>
                        </div>
                        <input
                          type="range"
                          min="1"
                          max="10"
                          step="0.5"
                          value={migrationYears()}
                          onInput={(e) => {
                            const val = parseFloat(e.currentTarget.value);
                            setMigrationYears(val);
                            runHndlEvaluation(shelfLifeYears(), val, crqcHorizonYears());
                          }}
                          style={{ width: "100%", "accent-color": "#f59e0b", cursor: "pointer" }}
                        />
                      </div>

                      <div>
                        <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.78rem", "margin-bottom": "0.35rem" }}>
                          <span style={{ color: themeSubTextColor() }}>Data Shelf-Life / Retention (Y)</span>
                          <strong style={{ color: themeTextColor() }}>{shelfLifeYears()} years</strong>
                        </div>
                        <input
                          type="range"
                          min="1"
                          max="30"
                          step="1"
                          value={shelfLifeYears()}
                          onInput={(e) => {
                            const val = parseFloat(e.currentTarget.value);
                            setShelfLifeYears(val);
                            runHndlEvaluation(val, migrationYears(), crqcHorizonYears());
                          }}
                          style={{ width: "100%", "accent-color": "#f59e0b", cursor: "pointer" }}
                        />
                      </div>

                      <div>
                        <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.78rem", "margin-bottom": "0.35rem" }}>
                          <span style={{ color: themeSubTextColor() }}>CRQC Quantum Computer Horizon (Z)</span>
                          <strong style={{ color: themeTextColor() }}>{crqcHorizonYears()} years</strong>
                        </div>
                        <input
                          type="range"
                          min="3"
                          max="15"
                          step="0.5"
                          value={crqcHorizonYears()}
                          onInput={(e) => {
                            const val = parseFloat(e.currentTarget.value);
                            setCrqcHorizonYears(val);
                            runHndlEvaluation(shelfLifeYears(), migrationYears(), val);
                          }}
                          style={{ width: "100%", "accent-color": "#38bdf8", cursor: "pointer" }}
                        />
                      </div>
                    </div>
                  </div>

                  {/* Regulatory Timeline Directives */}
                  <h3 style={{ margin: "0 0 0.85rem 0", "font-size": "0.85rem", color: themeSubTextColor(), "font-weight": "500", "text-transform": "uppercase", "letter-spacing": "0.05em", "font-family": "'Space Grotesk', sans-serif" }}>
                    Regulatory Migration Deadlines & Standards
                  </h3>
                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(260px, 1fr))", gap: "0.85rem", "margin-bottom": "1.75rem" }}>
                    <For each={hndlReport()!.regulatory_timelines}>
                      {(reg) => (
                        <div style={{ ...themeSidebarCardStyle(), padding: "1rem 1.15rem" }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start" }}>
                            <strong style={{ "font-size": "0.825rem", color: themeTextColor() }}>{reg.standard_name}</strong>
                            <span style={{ "font-size": "0.72rem", color: "#f59e0b", "font-weight": "600", "font-family": "'Space Grotesk', sans-serif" }}>{reg.deadline_year}</span>
                          </div>
                          <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin": "0.3rem 0" }}>{reg.authority}</div>
                          <div style={{ "font-size": "0.74rem", color: themeTextColor(), "margin-bottom": "0.4rem" }}>{reg.compliance_status}</div>
                          <div style={{ "font-size": "0.7rem", color: isDarkMode() ? "#34d399" : "#047857", "font-family": "monospace" }}>
                            Target: {reg.mandatory_algorithm}
                          </div>
                        </div>
                      )}
                    </For>
                  </div>

                  {/* Data Category Retention Risk Matrix */}
                  <h3 style={{ margin: "0 0 0.85rem 0", "font-size": "0.85rem", color: themeSubTextColor(), "font-weight": "500", "text-transform": "uppercase", "letter-spacing": "0.05em", "font-family": "'Space Grotesk', sans-serif" }}>
                    Industry Sector Data Shelf-Life Matrix
                  </h3>
                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(260px, 1fr))", gap: "0.85rem", "margin-bottom": "1.75rem" }}>
                    <For each={hndlReport()!.data_category_risks}>
                      {(cat) => (
                        <div style={{ ...themeSidebarCardStyle(), padding: "1rem 1.15rem" }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start" }}>
                            <strong style={{ "font-size": "0.825rem", color: themeTextColor() }}>{cat.category}</strong>
                            <span style={{
                              padding: "0.1rem 0.45rem",
                              "border-radius": "9999px",
                              "font-size": "0.65rem",
                              "font-weight": "600",
                              background: cat.hndl_urgency === "CRITICAL_IMMEDIATE" ? "rgba(239, 68, 68, 0.15)" : cat.hndl_urgency === "HIGH" ? "rgba(245, 158, 11, 0.15)" : "rgba(56, 189, 248, 0.15)",
                              color: cat.hndl_urgency === "CRITICAL_IMMEDIATE" ? (isDarkMode() ? "#f87171" : "#b91c1c") : cat.hndl_urgency === "HIGH" ? (isDarkMode() ? "#fbbf24" : "#b45309") : (isDarkMode() ? "#38bdf8" : "#0284c7")
                            }}>
                              {cat.hndl_urgency}
                            </span>
                          </div>
                          <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin": "0.3rem 0" }}>
                            Retention: <strong>{cat.retention_years} years</strong> &bull; Compromise Horizon: <strong style={{ color: "#ef4444" }}>{cat.compromise_year}</strong>
                          </div>
                          <div style={{ "font-size": "0.74rem", color: themeTextColor(), "margin-bottom": "0.4rem" }}>{cat.exposure_impact}</div>
                          <div style={{ "font-size": "0.72rem", color: isDarkMode() ? "#fbbf24" : "#b45309" }}>{cat.recommendation}</div>
                        </div>
                      )}
                    </For>
                  </div>

                  {/* Automated Enterprise Migration Playbooks */}
                  <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem", "flex-wrap": "wrap", gap: "0.5rem" }}>
                    <h3 style={{ margin: 0, "font-size": "0.85rem", color: themeSubTextColor(), "font-weight": "500", "text-transform": "uppercase", "letter-spacing": "0.05em", "font-family": "'Space Grotesk', sans-serif" }}>
                      Automated Enterprise PQC Migration Playbooks
                    </h3>
                    <div style={{ display: "flex", gap: "0.35rem" }}>
                      <For each={hndlReport()!.migration_playbooks}>
                        {(pb, idx) => (
                          <button
                            onClick={() => setActivePlaybookTab(idx())}
                            style={{
                              padding: "0.3rem 0.7rem",
                              "border-radius": "9999px",
                              "font-size": "0.72rem",
                              cursor: "pointer",
                              border: "none",
                              background: activePlaybookTab() === idx() ? "#f59e0b" : (isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)"),
                              color: activePlaybookTab() === idx() ? "#ffffff" : themeTextColor(),
                              "font-weight": activePlaybookTab() === idx() ? "600" : "400",
                              transition: "all 0.2s ease"
                            }}
                          >
                            {pb.target_technology.split(" ")[0]}
                          </button>
                        )}
                      </For>
                    </div>
                  </div>

                  {(() => {
                    const currentPlaybook = () => hndlReport()!.migration_playbooks[activePlaybookTab()] || hndlReport()!.migration_playbooks[0];
                    return (
                      <Show when={currentPlaybook()}>
                        <div style={{
                          ...themeSidebarCardStyle(),
                          padding: "1.25rem 1.4rem",
                          position: "relative"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.6rem" }}>
                            <div>
                              <strong style={{ "font-size": "0.88rem", color: themeTextColor() }}>{currentPlaybook().target_technology}</strong>
                              <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "font-family": "monospace", "margin-top": "0.15rem" }}>
                                Suggested Config File: {currentPlaybook().file_path_hint}
                              </div>
                            </div>
                            <CopyIconButton
                              text={() => currentPlaybook().configuration_content}
                              copied={copiedPlaybookIndex() === activePlaybookTab()}
                              onCopy={() => copyPlaybookConfig(currentPlaybook().configuration_content, activePlaybookTab())}
                              label="Copy playbook configuration"
                              isDarkMode={isDarkMode()}
                            />
                          </div>
                          <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.85rem" }}>
                            {currentPlaybook().description}
                          </div>
                          <pre
                            class="pq-clickable-code"
                            onClick={(e) =>
                              copyOnCodeClick(e, currentPlaybook().configuration_content, (v) =>
                                setCopiedPlaybookIndex(v ? activePlaybookTab() : null)
                              )
                            }
                            title="Click to copy configuration"
                            style={{
                              margin: 0,
                              padding: "1rem 1.15rem",
                              "border-radius": "10px",
                              background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                              border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                              color: isDarkMode() ? "#38bdf8" : "#0369a1",
                              "font-family": "'JetBrains Mono', monospace",
                              "font-size": "0.75rem",
                              "line-height": "1.5",
                              "white-space": "pre-wrap",
                              "overflow-x": "auto"
                            }}
                          >
                            {currentPlaybook().configuration_content}
                          </pre>
                        </div>
                      </Show>
                    );
                  })()}
                </section>
              </Show>
    </>
  );
}
