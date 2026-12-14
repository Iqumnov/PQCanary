import { createSignal, For, Show, type Accessor, type Setter, type JSX } from "solid-js";
import { CopyIconButton, copyOnCodeClick } from "../lib/copyUi";
import {
  analyzePqcMtu,
  generateK8sMeshRemediationClient,
  generateRuntimeShimClient,
  type MtuAnalysisResult,
  type AgilityReport,
  type MigrationRoadmap,
  type ReencryptPlaybook,
  type K8sMeshRemediation,
  type HsmAuditReport,
  type OscalComplianceReport,
  type TlsHandshakeAnalysis,
  type RuntimeShimPayload,
  type AutonomousPullRequest,
} from "../lib/tauri";

export interface EnginesThreatAndInfraProps {
  isDarkMode: Accessor<boolean>;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCloudyGlassStyle: () => JSX.CSSProperties;
  themeSidebarCardStyle: () => JSX.CSSProperties;
  themeSidebarFieldStyle: () => JSX.CSSProperties;
  mtuAlgorithm: Accessor<string>;
  setMtuAlgorithm: Setter<string>;
  mtuPacketSize: Accessor<number>;
  setMtuPacketSize: Setter<number>;
  mtuResult: Accessor<MtuAnalysisResult | null>;
  setMtuResult: Setter<MtuAnalysisResult | null>;
  shorAlgorithm: Accessor<string>;
  setShorAlgorithm: Setter<string>;
  shorErrorRate: Accessor<number>;
  setShorErrorRate: Setter<number>;
  shorTargetYear: Accessor<number>;
  setShorTargetYear: Setter<number>;
  agilityResult: Accessor<AgilityReport | null>;
  migrationRoadmap: Accessor<MigrationRoadmap | null>;
  reencryptPlaybook: Accessor<ReencryptPlaybook | null>;
  k8sPlatform: Accessor<string>;
  setK8sPlatform: Setter<string>;
  k8sRemediation: Accessor<K8sMeshRemediation | null>;
  setK8sRemediation: Setter<K8sMeshRemediation | null>;
  hsmAuditReport: Accessor<HsmAuditReport | null>;
  oscalReport: Accessor<OscalComplianceReport | null>;
  ebpfHandshakeAnalysis: Accessor<TlsHandshakeAnalysis | null>;
  ebpfCProbe: Accessor<string | null>;
  runtimeShimPayload: Accessor<RuntimeShimPayload | null>;
  setRuntimeShimPayload: Setter<RuntimeShimPayload | null>;
  runtimeShimMode: Accessor<"audit" | "enforce">;
  setRuntimeShimMode: Setter<"audit" | "enforce">;
  autonomousPr: Accessor<AutonomousPullRequest | null>;
}

export function EnginesThreatAndInfra(props: EnginesThreatAndInfraProps) {
  const {
    isDarkMode,
    themeTextColor,
    themeSubTextColor,
    themeCloudyGlassStyle,
    themeSidebarCardStyle,
    themeSidebarFieldStyle,
    mtuAlgorithm,
    setMtuAlgorithm,
    mtuPacketSize,
    setMtuPacketSize,
    mtuResult,
    setMtuResult,
    shorAlgorithm,
    setShorAlgorithm,
    shorErrorRate,
    setShorErrorRate,
    shorTargetYear,
    setShorTargetYear,
    agilityResult,
    migrationRoadmap,
    reencryptPlaybook,
    k8sPlatform,
    setK8sPlatform,
    k8sRemediation,
    setK8sRemediation,
    hsmAuditReport,
    oscalReport,
    ebpfHandshakeAnalysis,
    ebpfCProbe,
    runtimeShimPayload,
    setRuntimeShimPayload,
    runtimeShimMode,
    setRuntimeShimMode,
    autonomousPr,
  } = props;

  const [reencryptActivePhase, setReencryptActivePhase] = createSignal<1 | 2 | 3>(1);
  const [copiedPlaybookText, setCopiedPlaybookText] = createSignal<string | null>(null);
  const [copiedK8sYaml, setCopiedK8sYaml] = createSignal<boolean>(false);
  const [copiedEbpfProbe, setCopiedEbpfProbe] = createSignal<boolean>(false);
  const [copiedShimCode, setCopiedShimCode] = createSignal<boolean>(false);
  const [copiedPrDiff, setCopiedPrDiff] = createSignal<boolean>(false);
  const [copiedPrJson, setCopiedPrJson] = createSignal<boolean>(false);

  return (
    <>
              {/* Engine 1: Executive Shor vs. Lattice Threat Visualizer */}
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
                      Executive Threat Visualizer &bull; Quantum Complexity Dynamics
                    </span>
                    <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                      Shor Factoring vs. High-Dimensional Lattice Vector Noise
                    </h2>
                  </div>

                  <div style={{ display: "flex", gap: "0.55rem", "align-items": "center", "flex-wrap": "wrap" }}>
                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: "rgba(239, 68, 68, 0.15)",
                      color: isDarkMode() ? "#f87171" : "#b91c1c"
                    }}>
                      Shor Polynomial Collapse: O((log N)^3)
                    </span>
                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: "rgba(16, 185, 129, 0.15)",
                      color: isDarkMode() ? "#34d399" : "#047857"
                    }}>
                      LWE Quantum Sieve: 2^(0.292 beta) Hardness
                    </span>
                  </div>
                </div>

                {/* Interactive Simulation Controls */}
                <div style={{
                  padding: "1.25rem 1.4rem",
                  "border-radius": "14px",
                  background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                  border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                  "margin-bottom": "1.5rem"
                }}>
                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(240px, 1fr))", gap: "1.25rem" }}>
                    <div>
                      <label style={{ display: "block", "font-size": "0.76rem", color: themeSubTextColor(), "margin-bottom": "0.35rem" }}>
                        Target Classical Algorithm Under Threat
                      </label>
                      <select
                        value={shorAlgorithm()}
                        onChange={(e) => setShorAlgorithm(e.currentTarget.value)}
                        style={{ ...themeSidebarFieldStyle() }}
                      >
                        <option value="RSA-2048">RSA-2048 (Classical Factorization)</option>
                        <option value="RSA-4096">RSA-4096 (Classical Factorization)</option>
                        <option value="ECDSA-P256">ECDSA-P256 (Elliptic Curve Discrete Log)</option>
                        <option value="Ed25519">Ed25519 (Edwards Curve Discrete Log)</option>
                      </select>
                    </div>

                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.76rem", "margin-bottom": "0.35rem" }}>
                        <span style={{ color: themeSubTextColor() }}>Surface Code Physical Error Rate (p)</span>
                        <strong style={{ color: themeTextColor() }}>{(shorErrorRate() * 100).toFixed(2)}%</strong>
                      </div>
                      <input
                        type="range"
                        min="0.0001"
                        max="0.005"
                        step="0.0001"
                        value={shorErrorRate()}
                        onInput={(e) => setShorErrorRate(parseFloat(e.currentTarget.value))}
                        style={{ width: "100%", "accent-color": "#f59e0b", cursor: "pointer" }}
                      />
                    </div>

                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.76rem", "margin-bottom": "0.35rem" }}>
                        <span style={{ color: themeSubTextColor() }}>CRQC Availability Horizon</span>
                        <strong style={{ color: "#38bdf8" }}>Year {shorTargetYear()}</strong>
                      </div>
                      <input
                        type="range"
                        min="2027"
                        max="2038"
                        step="1"
                        value={shorTargetYear()}
                        onInput={(e) => setShorTargetYear(parseInt(e.currentTarget.value))}
                        style={{ width: "100%", "accent-color": "#38bdf8", cursor: "pointer" }}
                      />
                    </div>
                  </div>
                </div>

                {/* Analytical Complexity Comparison Cards */}
                {(() => {
                  const alg = shorAlgorithm();
                  const p = shorErrorRate();
                  let logicalQubits = 4098;
                  let factorHours = 8.2;
                  let classicalBits = 112;
                  if (alg === "RSA-2048") { logicalQubits = 4098; factorHours = 8.2; classicalBits = 112; }
                  else if (alg === "RSA-4096") { logicalQubits = 8194; factorHours = 64.8; classicalBits = 128; }
                  else if (alg === "ECDSA-P256" || alg === "Ed25519") { logicalQubits = 2330; factorHours = 1.4; classicalBits = 128; }

                  const threshold = 0.01;
                  const ratio = Math.max(1.2, threshold / Math.max(0.00005, p));
                  const d = Math.max(9, Math.ceil(12 / Math.log10(ratio)));
                  const physicalQubits = 2 * (d * d) * logicalQubits;

                  return (
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 300px), 1fr))", gap: "1.25rem" }}>
                      {/* Classical Algorithm Breakdown */}
                      <div style={{
                        ...themeSidebarCardStyle(),
                        padding: "1.25rem 1.4rem",
                        border: "1px solid rgba(239, 68, 68, 0.3)"
                      }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem" }}>
                          <span style={{ "font-size": "0.78rem", "font-weight": "600", color: "#ef4444" }}>
                            {alg} &bull; VULNERABLE TO SHOR
                          </span>
                          <span style={{ "font-size": "0.7rem", padding: "0.15rem 0.5rem", "border-radius": "9999px", background: "rgba(239,68,68,0.15)", color: "#ef4444", "font-weight": "600" }}>
                            0 BITS PQC SECURITY
                          </span>
                        </div>

                        <div style={{ display: "grid", "grid-template-columns": "1fr 1fr", gap: "0.75rem", "margin-bottom": "1rem" }}>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Logical Qubits (2n + O(log n))</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: themeTextColor() }}>{logicalQubits.toLocaleString()}</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Surface Code Distance (d)</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#f59e0b" }}>d = {d}</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Physical Qubits Required</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#ef4444" }}>{(physicalQubits / 1000000).toFixed(2)}M Qubits</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Factoring Execution Time</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#ef4444" }}>~{factorHours} Hours</div>
                          </div>
                        </div>

                        <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "line-height": "1.5" }}>
                          Shor period-finding algorithm computes the modular order r = ord_N(a) in polynomial time O((log N)^3) on a fault-tolerant quantum computer, collapsing {alg}'s {classicalBits}-bit classical security completely to zero.
                        </div>
                      </div>

                      {/* Post-Quantum Lattice Security Breakdown */}
                      <div style={{
                        ...themeSidebarCardStyle(),
                        padding: "1.25rem 1.4rem",
                        border: "1px solid rgba(16, 185, 129, 0.3)"
                      }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem" }}>
                          <span style={{ "font-size": "0.78rem", "font-weight": "600", color: "#10b981" }}>
                            ML-KEM-768 &bull; NIST FIPS 203 LATTICE
                          </span>
                          <span style={{ "font-size": "0.7rem", padding: "0.15rem 0.5rem", "border-radius": "9999px", background: "rgba(16,185,129,0.15)", color: "#10b981", "font-weight": "600" }}>
                            192 BITS PQC SECURITY
                          </span>
                        </div>

                        <div style={{ display: "grid", "grid-template-columns": "1fr 1fr", gap: "0.75rem", "margin-bottom": "1rem" }}>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Module Dimension (k x k)</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: themeTextColor() }}>k = 3 (n = 768)</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>BKZ Block Size (beta)</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#10b981" }}>beta = 625</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Quantum Sieve Cost</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#10b981" }}>&gt; 2^182 Ops</div>
                          </div>
                          <div style={{ padding: "0.6rem 0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                            <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Quantum Hardness</div>
                            <div style={{ "font-size": "1.05rem", "font-weight": "600", color: "#10b981" }}>Immune to Shor</div>
                          </div>
                        </div>

                        <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "line-height": "1.5" }}>
                          Learning With Errors (Module-LWE) relies on the hardness of high-dimensional Shortest Vector Problems (SVP) in Euclidean lattices. No known quantum algorithm can achieve polynomial period extraction over unstructured lattices.
                        </div>
                      </div>
                    </div>
                  );
                })()}
              </section>

              {/* Engine 2: PQC Network MTU & Packet Fragmentation Risk Analyzer */}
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
                      Transport Layer & Middlebox Observability
                    </span>
                    <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                      PQC Network MTU & Packet Fragmentation Risk Analyzer
                    </h2>
                  </div>

                  <span style={{
                    padding: "0.3rem 0.75rem",
                    "border-radius": "9999px",
                    "font-size": "0.72rem",
                    "font-weight": "600",
                    background: "rgba(56, 189, 248, 0.15)",
                    color: isDarkMode() ? "#38bdf8" : "#0284c7"
                  }}>
                    RFC 8879 / NIST FIPS 203 Wire Analysis
                  </span>
                </div>

                {/* MTU Analyzer Controls */}
                <div style={{
                  padding: "1.25rem 1.4rem",
                  "border-radius": "14px",
                  background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                  border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                  "margin-bottom": "1.5rem"
                }}>
                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(260px, 1fr))", gap: "1.25rem" }}>
                    <div>
                      <label style={{ display: "block", "font-size": "0.76rem", color: themeSubTextColor(), "margin-bottom": "0.35rem" }}>
                        Cryptographic Scheme & Parameter Set
                      </label>
                      <select
                        value={mtuAlgorithm()}
                        onChange={(e) => {
                          const alg = e.currentTarget.value;
                          setMtuAlgorithm(alg);
                          analyzePqcMtu(alg, mtuPacketSize()).then(res => setMtuResult(res)).catch(() => {});
                        }}
                        style={{ ...themeSidebarFieldStyle() }}
                      >
                        <option value="ML-KEM-512">ML-KEM-512 (NIST FIPS 203 - Category 1)</option>
                        <option value="ML-KEM-768">ML-KEM-768 (NIST FIPS 203 - Category 3)</option>
                        <option value="ML-KEM-1024">ML-KEM-1024 (NIST FIPS 203 - Category 5)</option>
                        <option value="X25519-MLKEM768">X25519-MLKEM768 (IETF Hybrid 0x11ec)</option>
                        <option value="ML-DSA-44">ML-DSA-44 (NIST FIPS 204 Signature)</option>
                        <option value="ML-DSA-65">ML-DSA-65 (NIST FIPS 204 Signature)</option>
                        <option value="ML-DSA-87">ML-DSA-87 (NIST FIPS 204 Signature)</option>
                        <option value="SLH-DSA-128s">SLH-DSA-128s (NIST FIPS 205 Stateless Hash)</option>
                        <option value="RSA-2048">RSA-2048 (Classical Benchmark)</option>
                        <option value="X25519">X25519 (Classical Benchmark)</option>
                      </select>
                    </div>

                    <div>
                      <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.76rem", "margin-bottom": "0.35rem" }}>
                        <span style={{ color: themeSubTextColor() }}>Path Maximum Transmission Unit (MTU)</span>
                        <strong style={{ color: themeTextColor() }}>{mtuPacketSize()} bytes</strong>
                      </div>
                      <input
                        type="range"
                        min="1280"
                        max="9000"
                        step="10"
                        value={mtuPacketSize()}
                        onInput={(e) => {
                          const val = parseInt(e.currentTarget.value);
                          setMtuPacketSize(val);
                          analyzePqcMtu(mtuAlgorithm(), val).then(res => setMtuResult(res)).catch(() => {});
                        }}
                        style={{ width: "100%", "accent-color": "#f59e0b", cursor: "pointer" }}
                      />
                      <div style={{ display: "flex", "justify-content": "space-between", "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>
                        <span>1280 (IPv6 min)</span>
                        <span>1500 (Ethernet Standard)</span>
                        <span>9000 (Jumbo VPC)</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* MTU Risk Metric Cards */}
                {(() => {
                  const alg = mtuAlgorithm();
                  const mtu = mtuPacketSize();
                  const liveMtu = mtuResult();
                  let pkBytes = 1184;
                  let ctBytes = 1088;
                  if (alg === "ML-KEM-512") { pkBytes = 800; ctBytes = 768; }
                  else if (alg === "ML-KEM-768") { pkBytes = 1184; ctBytes = 1088; }
                  else if (alg === "ML-KEM-1024") { pkBytes = 1568; ctBytes = 1568; }
                  else if (alg === "X25519-MLKEM768") { pkBytes = 1216; ctBytes = 1120; }
                  else if (alg === "ML-DSA-44") { pkBytes = 1312; ctBytes = 2420; }
                  else if (alg === "ML-DSA-65") { pkBytes = 1952; ctBytes = 3309; }
                  else if (alg === "ML-DSA-87") { pkBytes = 2592; ctBytes = 4627; }
                  else if (alg === "SLH-DSA-128s") { pkBytes = 32; ctBytes = 7856; }
                  else if (alg === "RSA-2048") { pkBytes = 256; ctBytes = 256; }
                  else if (alg === "X25519") { pkBytes = 32; ctBytes = 32; }

                  const matchesLive = liveMtu && liveMtu.mtu_bytes === mtu && liveMtu.algorithm === alg;
                  const mss = matchesLive ? liveMtu.max_segment_size_bytes : Math.max(64, mtu - 40);
                  const totalWire = matchesLive ? liveMtu.full_handshake_payload_bytes : (pkBytes + ctBytes + 1200);
                  const packetCount = matchesLive ? liveMtu.packets_required : Math.max(1, Math.ceil(totalWire / mss));
                  const dropProbNum = matchesLive
                    ? liveMtu.middlebox_drop_probability_percent
                    : (packetCount > 1 ? Math.min(95, (packetCount - 1) * 1.8) : 0.2);
                  const dropProb = dropProbNum.toFixed(1);
                  const latencyMs = matchesLive
                    ? ((Math.max(1, liveMtu.latency_multiplier) - 1) * 4.2).toFixed(1)
                    : (packetCount > 1 ? ((packetCount - 1) * 4.2).toFixed(1) : "0.0");

                  return (
                    <div>
                      <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(160px, 1fr))", gap: "0.85rem", "margin-bottom": "1.25rem" }}>
                        <div style={{ ...themeSidebarCardStyle(), padding: "0.85rem 1rem", "text-align": "center" }}>
                          <div style={{ "font-size": "1.1rem", "font-weight": "600", color: themeTextColor() }}>{totalWire} B</div>
                          <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Combined Wire Size</div>
                        </div>
                        <div style={{ ...themeSidebarCardStyle(), padding: "0.85rem 1rem", "text-align": "center" }}>
                          <div style={{ "font-size": "1.1rem", "font-weight": "600", color: packetCount > 2 ? "#ef4444" : packetCount > 1 ? "#f59e0b" : "#10b981" }}>{packetCount} TCP Packet{packetCount > 1 ? "s" : ""}</div>
                          <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>MSS Segments</div>
                        </div>
                        <div style={{ ...themeSidebarCardStyle(), padding: "0.85rem 1rem", "text-align": "center" }}>
                          <div style={{ "font-size": "1.1rem", "font-weight": "600", color: parseFloat(dropProb) > 3 ? "#ef4444" : "#10b981" }}>{dropProb}%</div>
                          <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Middlebox Drop Risk</div>
                        </div>
                        <div style={{ ...themeSidebarCardStyle(), padding: "0.85rem 1rem", "text-align": "center" }}>
                          <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#38bdf8" }}>+{latencyMs} ms</div>
                          <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Latency Overhead</div>
                        </div>
                      </div>

                      {/* Visual Packet Segmentation Diagram */}
                      <div style={{
                        padding: "1rem 1.25rem",
                        "border-radius": "10px",
                        background: isDarkMode() ? "rgba(0,0,0,0.3)" : "rgba(255,255,255,0.5)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)"
                      }}>
                        <div style={{ "font-size": "0.74rem", "font-weight": "500", color: themeTextColor(), "margin-bottom": "0.6rem" }}>
                          Packet Segmentation Sequence (MTU: {mtu} bytes &bull; MSS: {mss} bytes):
                        </div>
                        <div style={{ display: "flex", gap: "0.5rem", "flex-wrap": "wrap" }}>
                          <For each={Array.from({ length: packetCount })}>
                            {(_, idx) => {
                              const isLast = idx() === packetCount - 1;
                              const segBytes = isLast ? Math.max(1, totalWire - (idx() * mss)) : mss;
                              return (
                                <div style={{
                                  padding: "0.5rem 0.85rem",
                                  "border-radius": "6px",
                                  background: idx() === 0 ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                                  border: idx() === 0 ? "1px solid rgba(16, 185, 129, 0.3)" : "1px solid rgba(245, 158, 11, 0.3)",
                                  "font-size": "0.72rem",
                                  display: "flex",
                                  "flex-direction": "column",
                                  gap: "0.2rem"
                                }}>
                                  <strong style={{ color: idx() === 0 ? "#10b981" : "#f59e0b" }}>Segment #{idx() + 1}</strong>
                                  <span style={{ color: themeSubTextColor(), "font-family": "monospace" }}>{segBytes} bytes</span>
                                </div>
                              );
                            }}
                          </For>
                        </div>
                        <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-top": "0.65rem" }}>
                          {packetCount > 1
                            ? "Multi-packet handshake detected: requires TCP reassembly across middleboxes. Consider enabling RFC 8879 certificate compression (brotli/zlib) to reduce packet count."
                            : "Single-packet handshake: fits cleanly within standard MSS without middlebox fragmentation risk."}
                        </div>
                      </div>
                    </div>
                  );
                })()}
              </section>

              {/* Engine 3: Topological Migration DAG Roadmap Card */}
              <Show when={migrationRoadmap()}>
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
                        Topological Dependency Engine &bull; {migrationRoadmap()!.regulatory_framework}
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Migration Roadmap: <span style={{ color: "#f59e0b" }}>{migrationRoadmap()!.project_name}</span>
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.55rem", "align-items": "center", "flex-wrap": "wrap" }}>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: "rgba(16, 185, 129, 0.15)",
                        color: isDarkMode() ? "#34d399" : "#047857"
                      }}>
                        {migrationRoadmap()!.total_tasks} Dependent Tasks
                      </span>
                      <span style={{
                        padding: "0.3rem 0.75rem",
                        "border-radius": "9999px",
                        "font-size": "0.72rem",
                        "font-weight": "600",
                        background: "rgba(56, 189, 248, 0.15)",
                        color: isDarkMode() ? "#38bdf8" : "#0284c7"
                      }}>
                        {migrationRoadmap()!.estimated_total_duration_months} Months Timeline
                      </span>
                    </div>
                  </div>

                  {/* 5-Phase Sequence Overview */}
                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "0.75rem", "margin-bottom": "1.5rem" }}>
                    <For each={migrationRoadmap()!.phases}>
                      {(phase) => (
                        <div style={{
                          ...themeSidebarCardStyle(),
                          padding: "0.85rem 1rem",
                          border: "1px solid rgba(245, 158, 11, 0.25)"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.3rem" }}>
                            <span style={{ "font-size": "0.68rem", "font-weight": "600", color: "#f59e0b" }}>PHASE {phase.phase_number}</span>
                            <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Target {phase.deadline_year}</span>
                          </div>
                          <div style={{ "font-size": "0.82rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.25rem" }}>{phase.title}</div>
                          <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>{phase.objective}</div>
                        </div>
                      )}
                    </For>
                  </div>

                  {/* Tasks Dependency DAG Table */}
                  <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                    <For each={migrationRoadmap()!.tasks}>
                      {(task) => (
                        <div style={{
                          ...themeSidebarCardStyle(),
                          padding: "1rem 1.25rem",
                          border: task.priority === "CRITICAL" ? "1px solid rgba(239, 68, 68, 0.3)" : "1px solid rgba(255, 255, 255, 0.06)"
                        }}>
                          <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start", "margin-bottom": "0.45rem", "flex-wrap": "wrap", gap: "0.5rem" }}>
                            <div>
                              <div style={{ display: "flex", "align-items": "center", gap: "0.5rem" }}>
                                <span style={{ "font-size": "0.7rem", color: themeSubTextColor(), "font-family": "monospace" }}>{task.task_id}</span>
                                <strong style={{ "font-size": "0.88rem", color: themeTextColor() }}>{task.title}</strong>
                                <span style={{
                                  "font-size": "0.68rem",
                                  padding: "0.15rem 0.5rem",
                                  "border-radius": "9999px",
                                  background: task.priority === "CRITICAL" ? "rgba(239,68,68,0.15)" : "rgba(245,158,11,0.15)",
                                  color: task.priority === "CRITICAL" ? "#ef4444" : "#f59e0b",
                                  "font-weight": "600"
                                }}>
                                  {task.priority}
                                </span>
                              </div>
                              <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>
                                Architectural Layer: <strong style={{ color: themeTextColor() }}>{task.layer}</strong> &bull; Target Standard: <strong style={{ color: "#38bdf8" }}>{task.recommended_pqc_target}</strong>
                              </div>
                            </div>

                            <div style={{ "text-align": "right" }}>
                              <span style={{ "font-size": "0.75rem", "font-weight": "600", color: "#f59e0b" }}>{task.regulatory_deadline}</span>
                              <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Duration: {task.estimated_duration_months} mo</div>
                            </div>
                          </div>

                          <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-bottom": "0.45rem" }}>
                            Dependencies: <strong style={{ color: task.depends_on.length > 0 ? "#f59e0b" : "#10b981" }}>{task.depends_on.length > 0 ? task.depends_on.join(", ") : "Root Task (No Predecessors)"}</strong>
                          </div>

                          <div style={{ display: "flex", "flex-wrap": "wrap", gap: "0.35rem" }}>
                            <For each={task.migration_steps}>
                              {(step) => (
                                <span style={{
                                  padding: "0.2rem 0.55rem",
                                  "border-radius": "4px",
                                  "font-size": "0.7rem",
                                  background: isDarkMode() ? "rgba(255,255,255,0.04)" : "rgba(0,0,0,0.03)",
                                  color: themeTextColor()
                                }}>
                                  &bull; {step}
                                </span>
                              )}
                            </For>
                          </div>
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 4: NIST CSWP 39 Cryptographic Agility Score (CAS) */}
              <Show when={agilityResult()}>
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
                        Architectural Decoupling &bull; NIST CSWP 39 Guidance
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Cryptographic Agility Score (CAS)
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.35rem 0.85rem",
                      "border-radius": "9999px",
                      "font-size": "0.78rem",
                      "font-weight": "600",
                      background: agilityResult()!.agility_score >= 80 ? "rgba(16, 185, 129, 0.15)" : agilityResult()!.agility_score >= 50 ? "rgba(245, 158, 11, 0.15)" : "rgba(239, 68, 68, 0.15)",
                      color: agilityResult()!.agility_score >= 80 ? "#10b981" : agilityResult()!.agility_score >= 50 ? "#f59e0b" : "#ef4444"
                    }}>
                      {agilityResult()!.agility_level} ({agilityResult()!.agility_score}/100 CAS)
                    </span>
                  </div>

                  <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(280px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                    <div style={{ ...themeSidebarCardStyle(), padding: "1rem 1.15rem" }}>
                      <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Decoupled Factory Providers</div>
                      <div style={{ "font-size": "1.25rem", "font-weight": "600", color: "#10b981" }}>{agilityResult()!.agile_abstractions}</div>
                      <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>Dynamic crypto factories and abstractions</div>
                    </div>
                    <div style={{ ...themeSidebarCardStyle(), padding: "1rem 1.15rem" }}>
                      <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Hardcoded Primitive Calls</div>
                      <div style={{ "font-size": "1.25rem", "font-weight": "600", color: agilityResult()!.hardcoded_calls > 0 ? "#ef4444" : "#10b981" }}>{agilityResult()!.hardcoded_calls}</div>
                      <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>Static cipher instantiations lacking abstraction</div>
                    </div>
                    <div style={{ ...themeSidebarCardStyle(), padding: "1rem 1.15rem" }}>
                      <div style={{ "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Config-Driven Cipher Ratio</div>
                      <div style={{ "font-size": "1.25rem", "font-weight": "600", color: "#38bdf8" }}>{agilityResult()!.agility_score}%</div>
                      <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.2rem" }}>Externalized cryptographic configuration</div>
                    </div>
                  </div>

                  {/* Agility Recommendations */}
                  <div style={{
                    padding: "1rem 1.25rem",
                    "border-radius": "10px",
                    background: isDarkMode() ? "rgba(0,0,0,0.3)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)"
                  }}>
                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.45rem" }}>
                      NIST CSWP 39 Agility Remediation Guidelines:
                    </div>
                    <div style={{ display: "flex", "flex-direction": "column", gap: "0.35rem" }}>
                      <For each={agilityResult()!.migration_guidance}>
                        {(rec) => (
                          <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), display: "flex", "align-items": "center", gap: "0.4rem" }}>
                            <span style={{ color: "#f59e0b" }}>&bull;</span>
                            <span>{rec}</span>
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 5: Zero-Downtime Data-at-Rest Re-encryption Playbook */}
              <Show when={reencryptPlaybook()}>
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
                        Storage Migration &bull; Zero-Downtime Envelope Re-wrapping
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Cloud KMS Data-at-Rest Re-encryption Playbook
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.35rem" }}>
                      <button
                        onClick={() => setReencryptActivePhase(1)}
                        style={{
                          padding: "0.3rem 0.7rem",
                          "border-radius": "9999px",
                          "font-size": "0.72rem",
                          cursor: "pointer",
                          border: "none",
                          background: reencryptActivePhase() === 1 ? "#f59e0b" : (isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)"),
                          color: reencryptActivePhase() === 1 ? "#ffffff" : themeTextColor(),
                          "font-weight": reencryptActivePhase() === 1 ? "600" : "400"
                        }}
                      >
                        Phase 1 (Terraform)
                      </button>
                      <button
                        onClick={() => setReencryptActivePhase(2)}
                        style={{
                          padding: "0.3rem 0.7rem",
                          "border-radius": "9999px",
                          "font-size": "0.72rem",
                          cursor: "pointer",
                          border: "none",
                          background: reencryptActivePhase() === 2 ? "#f59e0b" : (isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)"),
                          color: reencryptActivePhase() === 2 ? "#ffffff" : themeTextColor(),
                          "font-weight": reencryptActivePhase() === 2 ? "600" : "400"
                        }}
                      >
                        Phase 2 (Python Worker)
                      </button>
                      <button
                        onClick={() => setReencryptActivePhase(3)}
                        style={{
                          padding: "0.3rem 0.7rem",
                          "border-radius": "9999px",
                          "font-size": "0.72rem",
                          cursor: "pointer",
                          border: "none",
                          background: reencryptActivePhase() === 3 ? "#f59e0b" : (isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)"),
                          color: reencryptActivePhase() === 3 ? "#ffffff" : themeTextColor(),
                          "font-weight": reencryptActivePhase() === 3 ? "600" : "400"
                        }}
                      >
                        Phase 3 (Cutover)
                      </button>
                    </div>
                  </div>

                  <div style={{
                    ...themeSidebarCardStyle(),
                    padding: "1.25rem 1.4rem",
                    position: "relative"
                  }}>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.6rem" }}>
                      <div>
                        <strong style={{ "font-size": "0.88rem", color: themeTextColor() }}>
                          {reencryptActivePhase() === 1 ? "Phase 1: Dual-Key KMS Infrastructure (Terraform HCL)" : reencryptActivePhase() === 2 ? "Phase 2: Online Cursor Batch Re-encryption Worker (Python 3)" : "Phase 3: Classical KEK Decommissioning & Audit (Terraform HCL)"}
                        </strong>
                        <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-top": "0.15rem" }}>
                          Target Resource: {reencryptPlaybook()!.target_resource} &bull; Provider: {reencryptPlaybook()!.cloud_provider}
                        </div>
                      </div>

                      <CopyIconButton
                        text={() =>
                          reencryptActivePhase() === 1
                            ? reencryptPlaybook()!.phase1_dual_wrap_terraform
                            : reencryptActivePhase() === 2
                              ? reencryptPlaybook()!.phase2_batch_worker_script
                              : reencryptPlaybook()!.phase3_cutover_terraform
                        }
                        copied={copiedPlaybookText() === `phase-${reencryptActivePhase()}`}
                        onCopy={() => {
                          setCopiedPlaybookText(`phase-${reencryptActivePhase()}`);
                          setTimeout(() => setCopiedPlaybookText(null), 2000);
                        }}
                        label="Copy re-encryption script"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => {
                        const content =
                          reencryptActivePhase() === 1
                            ? reencryptPlaybook()!.phase1_dual_wrap_terraform
                            : reencryptActivePhase() === 2
                              ? reencryptPlaybook()!.phase2_batch_worker_script
                              : reencryptPlaybook()!.phase3_cutover_terraform;
                        copyOnCodeClick(e, content, (v) =>
                          setCopiedPlaybookText(v ? `phase-${reencryptActivePhase()}` : null)
                        );
                      }}
                      title="Click to copy script"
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
                      {reencryptActivePhase() === 1
                        ? reencryptPlaybook()!.phase1_dual_wrap_terraform
                        : reencryptActivePhase() === 2
                          ? reencryptPlaybook()!.phase2_batch_worker_script
                          : reencryptPlaybook()!.phase3_cutover_terraform}
                    </pre>

                    <div style={{ "margin-top": "0.85rem", display: "flex", "flex-direction": "column", gap: "0.25rem" }}>
                      <For each={reencryptPlaybook()!.execution_instructions}>
                        {(instruction, idx) => (
                          <div style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>
                            <strong style={{ color: "#f59e0b" }}>{idx() + 1}.</strong> {instruction}
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 6: Kubernetes Service Mesh & Ingress Auto-Remediation */}
              <Show when={k8sRemediation()}>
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
                        Cloud-Native Cluster Orchestration
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Kubernetes Service Mesh & Ingress PQC Auto-Remediation
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: "rgba(16, 185, 129, 0.15)",
                      color: isDarkMode() ? "#10b981" : "#059669"
                    }}>
                      Zero-Downtime Gateway Injector
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem", "flex-wrap": "wrap", gap: "0.75rem" }}>
                      <div style={{ display: "flex", gap: "0.5rem" }}>
                        {(["istio", "traefik", "nginx", "gateway"] as const).map((plat) => (
                          <button
                            type="button"
                            onClick={() => {
                              setK8sPlatform(plat);
                              setK8sRemediation(generateK8sMeshRemediationClient(plat, "pqc-hybrid-tls-enforce", "istio-system", "X25519MLKEM768"));
                            }}
                            style={{
                              padding: "0.35rem 0.85rem",
                              "border-radius": "6px",
                              "font-size": "0.74rem",
                              "font-weight": "600",
                              cursor: "pointer",
                              border: k8sPlatform() === plat ? "1px solid #10b981" : isDarkMode() ? "1px solid rgba(255,255,255,0.1)" : "1px solid rgba(0,0,0,0.1)",
                              background: k8sPlatform() === plat ? "rgba(16, 185, 129, 0.2)" : "transparent",
                              color: k8sPlatform() === plat ? (isDarkMode() ? "#10b981" : "#059669") : themeTextColor(),
                              transition: "all 0.2s ease"
                            }}
                          >
                            {plat.toUpperCase()}
                          </button>
                        ))}
                      </div>

                      <CopyIconButton
                        text={() => k8sRemediation() ? k8sRemediation()!.manifest_yaml : ""}
                        copied={copiedK8sYaml()}
                        onCopy={() => {
                          setCopiedK8sYaml(true);
                          setTimeout(() => setCopiedK8sYaml(false), 2000);
                        }}
                        label="Copy Kubernetes YAML manifest"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) =>
                        k8sRemediation() &&
                        copyOnCodeClick(e, k8sRemediation()!.manifest_yaml, setCopiedK8sYaml)
                      }
                      title="Click to copy YAML manifest"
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
                      {k8sRemediation()!.manifest_yaml}
                    </pre>

                    <div style={{ "margin-top": "0.85rem", display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 260px), 1fr))", gap: "0.75rem" }}>
                      <div
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, k8sRemediation()!.apply_command)}
                        title="Click to copy apply command"
                        style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}
                      >
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.2rem" }}>
                          <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Apply Command</span>
                          <CopyIconButton text={() => k8sRemediation()!.apply_command} label="Copy apply command" isDarkMode={isDarkMode()} size={13} style={{ width: "24px", height: "24px" }} />
                        </div>
                        <code style={{ "font-size": "0.74rem", color: isDarkMode() ? "#a7f3d0" : "#047857" }}>{k8sRemediation()!.apply_command}</code>
                      </div>
                      <div
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, k8sRemediation()!.verification_probe_command)}
                        title="Click to copy verification command"
                        style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}
                      >
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.2rem" }}>
                          <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Wire Verification</span>
                          <CopyIconButton text={() => k8sRemediation()!.verification_probe_command} label="Copy verification command" isDarkMode={isDarkMode()} size={13} style={{ width: "24px", height: "24px" }} />
                        </div>
                        <code style={{ "font-size": "0.74rem", color: isDarkMode() ? "#38bdf8" : "#0284c7" }}>{k8sRemediation()!.verification_probe_command}</code>
                      </div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 7: Hardware Security Module (HSM) PKCS#11 & KMIP Audit */}
              <Show when={hsmAuditReport()}>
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
                        Physical Cryptographic Boundary
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Hardware Security Module (HSM) PKCS#11 v3.2 & KMIP Audit
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: hsmAuditReport()!.overall_quantum_readiness === "FIPS_203_COMPLIANT" ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                      color: hsmAuditReport()!.overall_quantum_readiness === "FIPS_203_COMPLIANT" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                    }}>
                      {hsmAuditReport()!.overall_quantum_readiness}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(200px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Model & Provider</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                          {hsmAuditReport()!.slots[0]
                            ? `${hsmAuditReport()!.slots[0].manufacturer} (${hsmAuditReport()!.slots[0].model})`
                            : hsmAuditReport()!.hsm_provider}
                        </div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>FIPS Assurance</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: "#38bdf8" }}>
                          {hsmAuditReport()!.slots[0]?.fips_assurance_level ?? hsmAuditReport()!.overall_quantum_readiness}
                        </div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Hardware Replacement</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: hsmAuditReport()!.hardware_upgrade_required ? "#ef4444" : "#10b981" }}>
                          {hsmAuditReport()!.hardware_upgrade_required ? "UPGRADE REQUIRED" : "COMPLIANT"}
                        </div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.5rem" }}>
                      Hardware Migration Milestones:
                    </div>
                    <For each={hsmAuditReport()!.migration_steps}>
                      {(step) => (
                        <div style={{ "font-size": "0.74rem", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>
                          {step}
                        </div>
                      )}
                    </For>
                  </div>
                </section>
              </Show>

              {/* Engine 8: Regulatory Compliance Matrix & OSCAL Exporter */}
              <Show when={oscalReport()}>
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
                        Statutory & Governance Compliance
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Regulatory Compliance Matrix & NIST OSCAL Exporter
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: oscalReport()!.overall_audit_verdict === "PASSED" ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.15)",
                      color: oscalReport()!.overall_audit_verdict === "PASSED" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                    }}>
                      Verdict: {oscalReport()!.overall_audit_verdict}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(280px, 1fr))", gap: "1rem" }}>
                      <For each={oscalReport()!.assessed_controls}>
                        {(ctrl) => (
                          <div style={{
                            padding: "0.85rem 1rem",
                            "border-radius": "10px",
                            background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)",
                            border: ctrl.status === "SATISFIED"
                              ? "1px solid rgba(16, 185, 129, 0.25)"
                              : "1px solid rgba(239, 68, 68, 0.25)"
                          }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.35rem" }}>
                              <span style={{ "font-size": "0.8rem", "font-weight": "700", color: "#38bdf8" }}>{ctrl.control_id}</span>
                              <span style={{
                                "font-size": "0.68rem",
                                "font-weight": "600",
                                padding: "0.15rem 0.5rem",
                                "border-radius": "9999px",
                                background: ctrl.status === "SATISFIED" ? "rgba(16, 185, 129, 0.2)" : "rgba(239, 68, 68, 0.2)",
                                color: ctrl.status === "SATISFIED" ? "#10b981" : "#ef4444"
                              }}>
                                {ctrl.status}
                              </span>
                            </div>
                            <div style={{ "font-size": "0.78rem", "font-weight": "600", color: themeTextColor(), "margin-bottom": "0.25rem" }}>
                              {ctrl.title}
                            </div>
                            <div style={{ "font-size": "0.72rem", color: themeSubTextColor(), "margin-bottom": "0.4rem" }}>
                              {ctrl.framework}
                            </div>
                            <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "line-height": "1.4" }}>
                              {ctrl.remediation_guidance}
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 9: Passive eBPF Linux Kernel Handshake Sniffer & Wire Telemetry */}
              <Show when={ebpfHandshakeAnalysis()}>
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
                        Zero-Overhead Wire Telemetry
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Passive eBPF Linux Kernel Handshake Sniffer & Wire Telemetry
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: ebpfHandshakeAnalysis()!.is_quantum_safe ? "rgba(16, 185, 129, 0.15)" : "rgba(239, 68, 68, 0.15)",
                      color: ebpfHandshakeAnalysis()!.is_quantum_safe ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#ef4444" : "#dc2626")
                    }}>
                      {ebpfHandshakeAnalysis()!.is_quantum_safe ? "POST-QUANTUM WIRE NEGOTIATED" : "CLASSICAL WIRE VULNERABLE"}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(220px, 1fr))", gap: "1rem", "margin-bottom": "1.25rem" }}>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Frame Direction & SNI</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor() }}>
                          {ebpfHandshakeAnalysis()!.direction} ({ebpfHandshakeAnalysis()!.sni_host || "Direct IP"})
                        </div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Endpoints</div>
                        <div style={{ "font-size": "0.85rem", "font-weight": "600", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace" }}>
                          {ebpfHandshakeAnalysis()!.source_address} -&gt; {ebpfHandshakeAnalysis()!.destination_address}
                        </div>
                      </div>
                      <div style={{ padding: "0.75rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.02)" }}>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Negotiated Named Group</div>
                        <div style={{ "font-size": "0.95rem", "font-weight": "600", color: ebpfHandshakeAnalysis()!.is_quantum_safe ? "#10b981" : "#f59e0b" }}>
                          {ebpfHandshakeAnalysis()!.selected_group ? ebpfHandshakeAnalysis()!.selected_group!.name : "None / Unparsed"}
                        </div>
                      </div>
                    </div>

                    <div style={{ "font-size": "0.78rem", color: themeSubTextColor(), "margin-bottom": "1rem", "line-height": "1.5" }}>
                      <strong>Wire Analysis Verdict:</strong> {ebpfHandshakeAnalysis()!.risk_summary}
                    </div>

                    <Show when={ebpfCProbe()}>
                      <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.5rem" }}>
                        <span style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor() }}>
                          Kernel TC / XDP Socket Filter C Source:
                        </span>
                        <CopyIconButton
                          text={() => ebpfCProbe() || ""}
                          copied={copiedEbpfProbe()}
                          onCopy={() => {
                            setCopiedEbpfProbe(true);
                            setTimeout(() => setCopiedEbpfProbe(false), 2000);
                          }}
                          label="Copy eBPF C source"
                          isDarkMode={isDarkMode()}
                        />
                      </div>

                      <pre
                        class="pq-clickable-code"
                        onClick={(e) => ebpfCProbe() && copyOnCodeClick(e, ebpfCProbe()!, setCopiedEbpfProbe)}
                        title="Click to copy eBPF C source"
                        style={{
                          margin: 0,
                          padding: "1rem 1.15rem",
                          "border-radius": "10px",
                          background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                          border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                          color: isDarkMode() ? "#38bdf8" : "#0369a1",
                          "font-family": "'JetBrains Mono', monospace",
                          "font-size": "0.72rem",
                          "line-height": "1.45",
                          "max-height": "220px",
                          "overflow-y": "auto",
                          "white-space": "pre-wrap"
                        }}
                      >
                        {ebpfCProbe()}
                      </pre>
                    </Show>
                  </div>
                </section>
              </Show>

              {/* Engine 10: Dynamic Runtime Cryptographic Interceptor & LD_PRELOAD Shim */}
              <Show when={runtimeShimPayload()}>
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
                        Closed-Source Binary Interception
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Dynamic Runtime Cryptographic Interceptor & LD_PRELOAD Shim
                      </h2>
                    </div>

                    <div style={{ display: "flex", gap: "0.5rem", "align-items": "center" }}>
                      <button
                        type="button"
                        onClick={() => {
                          const newMode = runtimeShimMode() === "enforce" ? "audit" : "enforce";
                          setRuntimeShimMode(newMode);
                          setRuntimeShimPayload(generateRuntimeShimClient(newMode, "/var/log/pqcanary_runtime.log", "X25519MLKEM768:X25519"));
                        }}
                        style={{
                          padding: "0.3rem 0.75rem",
                          "border-radius": "6px",
                          "font-size": "0.72rem",
                          "font-weight": "600",
                          cursor: "pointer",
                          border: runtimeShimMode() === "enforce" ? "1px solid #10b981" : "1px solid #f59e0b",
                          background: runtimeShimMode() === "enforce" ? "rgba(16, 185, 129, 0.2)" : "rgba(245, 158, 11, 0.2)",
                          color: runtimeShimMode() === "enforce" ? (isDarkMode() ? "#10b981" : "#059669") : (isDarkMode() ? "#f59e0b" : "#d97706")
                        }}
                      >
                        Mode: {runtimeShimMode().toUpperCase()}
                      </button>
                    </div>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.75rem" }}>
                      <span style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor() }}>
                        Dynamic Interception C Source (libpqcanary_shim.c):
                      </span>
                      <CopyIconButton
                        text={() => runtimeShimPayload()!.c_source}
                        copied={copiedShimCode()}
                        onCopy={() => {
                          setCopiedShimCode(true);
                          setTimeout(() => setCopiedShimCode(false), 2000);
                        }}
                        label="Copy C shim source"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, runtimeShimPayload()!.c_source, setCopiedShimCode)}
                      title="Click to copy C shim source"
                      style={{
                        margin: 0,
                        padding: "1rem 1.15rem",
                        "border-radius": "10px",
                        background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#38bdf8" : "#0369a1",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.72rem",
                        "line-height": "1.45",
                        "max-height": "220px",
                        "overflow-y": "auto",
                        "white-space": "pre-wrap"
                      }}
                    >
                      {runtimeShimPayload()!.c_source}
                    </pre>

                    <div style={{ "margin-top": "0.85rem", display: "grid", "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 260px), 1fr))", gap: "0.75rem" }}>
                      <div
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, "gcc -fPIC -shared -O2 -o libpqcanary_shim.so libpqcanary_shim.c -ldl")}
                        title="Click to copy compilation command"
                        style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}
                      >
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.2rem" }}>
                          <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Compilation Command</span>
                          <CopyIconButton text={() => "gcc -fPIC -shared -O2 -o libpqcanary_shim.so libpqcanary_shim.c -ldl"} label="Copy compilation command" isDarkMode={isDarkMode()} size={13} style={{ width: "24px", height: "24px" }} />
                        </div>
                        <code style={{ "font-size": "0.74rem", color: isDarkMode() ? "#a7f3d0" : "#047857" }}>
                          gcc -fPIC -shared -O2 -o libpqcanary_shim.so libpqcanary_shim.c -ldl
                        </code>
                      </div>
                      <div
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, "LD_PRELOAD=./libpqcanary_shim.so ./legacy_application")}
                        title="Click to copy LD_PRELOAD command"
                        style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}
                      >
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.2rem" }}>
                          <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Execution with Interceptor</span>
                          <CopyIconButton text={() => "LD_PRELOAD=./libpqcanary_shim.so ./legacy_application"} label="Copy execution command" isDarkMode={isDarkMode()} size={13} style={{ width: "24px", height: "24px" }} />
                        </div>
                        <code style={{ "font-size": "0.74rem", color: isDarkMode() ? "#38bdf8" : "#0284c7" }}>
                          LD_PRELOAD=./libpqcanary_shim.so ./legacy_application
                        </code>
                      </div>
                    </div>
                  </div>
                </section>
              </Show>

              {/* Engine 11: Continuous Autonomous GitHub/GitLab Remediation Bot Daemon */}
              <Show when={autonomousPr()}>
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
                        Autonomous DevSecOps Synthesizer
                      </span>
                      <h2 style={{ margin: "0.25rem 0 0 0", "font-size": "1.25rem", color: themeTextColor(), "font-weight": "400", "letter-spacing": "-0.01em" }}>
                        Continuous Autonomous GitHub/GitLab Remediation Bot Daemon
                      </h2>
                    </div>

                    <span style={{
                      padding: "0.3rem 0.75rem",
                      "border-radius": "9999px",
                      "font-size": "0.72rem",
                      "font-weight": "600",
                      background: autonomousPr()!.quality_gate_passed
                        ? "rgba(16, 185, 129, 0.15)"
                        : autonomousPr()!.lean4_formal_proof.includes("Client JS fallback")
                          ? "rgba(245, 158, 11, 0.15)"
                          : "rgba(239, 68, 68, 0.15)",
                      color: autonomousPr()!.quality_gate_passed
                        ? (isDarkMode() ? "#10b981" : "#059669")
                        : autonomousPr()!.lean4_formal_proof.includes("Client JS fallback")
                          ? (isDarkMode() ? "#f59e0b" : "#d97706")
                          : (isDarkMode() ? "#ef4444" : "#dc2626")
                    }}>
                      {autonomousPr()!.quality_gate_passed
                        ? "FORMALLY VERIFIED (LEAN 4)"
                        : autonomousPr()!.lean4_formal_proof.includes("Client JS fallback")
                          ? "PREVIEW (CLIENT FALLBACK)"
                          : "AUDIT FAILED"}
                    </span>
                  </div>

                  <div style={{
                    padding: "1.25rem 1.4rem",
                    "border-radius": "14px",
                    background: isDarkMode() ? "rgba(0,0,0,0.35)" : "rgba(255,255,255,0.45)",
                    border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.06)",
                    "margin-bottom": "1.5rem"
                  }}>
                    <div style={{ "margin-bottom": "1rem" }}>
                      <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>Synthesized Pull Request</div>
                      <div style={{ "font-size": "0.95rem", "font-weight": "600", color: themeTextColor(), "margin-top": "0.15rem" }}>
                        {autonomousPr()!.title}
                      </div>
                      <div style={{ "font-size": "0.75rem", color: "#38bdf8", "margin-top": "0.25rem", "font-family": "'JetBrains Mono', monospace" }}>
                        {autonomousPr()!.head_branch} -&gt; {autonomousPr()!.base_branch}
                      </div>
                    </div>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.5rem" }}>
                      <span style={{ "font-size": "0.75rem", "font-weight": "600", color: themeTextColor() }}>
                        NIST FIPS 203/204 Unified Diff Patch:
                      </span>
                      <CopyIconButton
                        text={() => autonomousPr()!.patch_diff}
                        copied={copiedPrDiff()}
                        onCopy={() => {
                          setCopiedPrDiff(true);
                          setTimeout(() => setCopiedPrDiff(false), 2000);
                        }}
                        label="Copy unified diff patch"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, autonomousPr()!.patch_diff, setCopiedPrDiff)}
                      title="Click to copy diff patch"
                      style={{
                        margin: 0,
                        padding: "1rem 1.15rem",
                        "border-radius": "10px",
                        background: isDarkMode() ? "rgba(0,0,0,0.45)" : "rgba(255,255,255,0.7)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#a7f3d0" : "#047857",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.72rem",
                        "line-height": "1.45",
                        "max-height": "180px",
                        "overflow-y": "auto",
                        "white-space": "pre-wrap",
                        "margin-bottom": "0.75rem"
                      }}
                    >
                      {autonomousPr()!.patch_diff}
                    </pre>

                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", padding: "0.5rem 0.75rem", "border-radius": "8px", "margin-bottom": "0.75rem", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}>
                      <span style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>GitHub Pull Request API Payload (JSON)</span>
                      <CopyIconButton
                        text={() => autonomousPr()!.github_api_payload_json}
                        copied={copiedPrJson()}
                        onCopy={() => {
                          setCopiedPrJson(true);
                          setTimeout(() => setCopiedPrJson(false), 2000);
                        }}
                        label="Copy GitHub API payload JSON"
                        isDarkMode={isDarkMode()}
                      />
                    </div>

                    <div style={{ padding: "0.6rem 0.8rem", "border-radius": "8px", background: isDarkMode() ? "rgba(255,255,255,0.02)" : "rgba(0,0,0,0.02)" }}>
                      <div style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Lean 4 HoTT Formal Mathematical Verification Proof</div>
                      <code style={{ "font-size": "0.72rem", color: "#38bdf8", "font-family": "'JetBrains Mono', monospace" }}>
                        {autonomousPr()!.lean4_formal_proof}
                      </code>
                    </div>
                  </div>
                </section>
              </Show>

    </>
  );
}
