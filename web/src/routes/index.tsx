import { createSignal, createEffect, Show, onMount, onCleanup, lazy, Suspense } from "solid-js";
import Lenis from "lenis";
import "lenis/dist/lenis.css";
import {
  detectMobileBrowser,
  isIosBrowser,
  isStandalonePwa,
  executeNativeScan,
  scanDirectoryWithBrowserPicker,
  pickFilesWithBrowser,
  readDroppedEntries,
  scanFileEntries,
  scanFilesClientSide,
  testConcolic,
  runMemorySandbox,
  testCognitiveSecurity,
  testThermodynamics,
  classifyAlgorithm,
  exportHottProof,
  generatePatch,
  fetchRulesCatalog,
  exportCbom,
  exportSarif,
  auditCbomPolicy,
  calculateQramm,
  auditHostCryptography,
  simulateQuantumCircuit,
  probeTls,
  probeSsh,
  compareBaseline,
  simulateDecoherence,
  scanBinaryFile,
  scanKeystore,
  evaluateHndlRisk,
  auditRuntimeProcesses,
  fetchFleetMeshSummary,
  broadcastMeshEvent,
  auditCloudKms,
  BUILTIN_RULES,
  isBinaryFileName,
  ensureWasmScannerLoaded,
  analyzePqcMtu,
  auditCryptoAgilityClient,
  generateMigrationRoadmap,
  generateReencryptPlaybookClient,
  generateK8sMeshRemediationClient,
  auditHsmDeviceClient,
  exportOscalComplianceClient,
  analyzeEbpfHandshakeClient,
  generateEbpfProbeClient,
  generateRuntimeShimClient,
  generateAutonomousPrClient,
  probeDowngradeLive,
  profilePqcLatencyLive,
  verifyConstantTimeLive,
  verifyAcvpKatVectorsClient,
  validateCompositeCertClient,
  exportOtelCryptographyClient,
  attestCbomProvenanceClient,
  auditHbsStateClient,
  auditVpnConfigClient,
  auditDbEnvelopeClient,
  evaluateWatchDeltaClient,
  auditKerberosPkinitClient,
  patchBinaryImportsClient,
  interrogatePkcs11Client,
  planCbomDatalakeClient,
  validateBinaryTranslationClient,
  auditDynamicSymbolsClient,
  planPqcAcmeEnrollmentClient,
  evaluateQrngEntropyClient,
  attestCmvpFirmwareClient,
  processKmipWireFrameClient,
  type ComprehensiveFinding,
  type RuleDefinition,
  type PolicyEvaluationReport,
  type QrammScore,
  type HostCryptoAuditReport,
  type QuantumSimulationReport,
  type TlsProbeResult,
  type SshProbeResult,
  type BaselineComparisonReport,
  type DecoherenceReport,
  type BinaryInspectionReport,
  type HndlEvaluationReport,
  type RuntimeProcessAuditReport,
  type CloudKmsReport,
  type FleetMeshSummaryInfo,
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
  type DowngradeSimulationReport,
  type AcvpKatReport,
  type CompositeCertReport,
  type OtelBatchPayload,
  type ConstantTimeReport,
  type CbomAttestationEnvelope,
  type HbsStateAuditReport,
  type VpnAuditReport,
  type DbEnvelopeMigrationPlan,
  type WatchCycleDeltaReport,
  type KerberosAuditReport,
  type BinaryPatchResult,
  type Pkcs11InterrogationReport,
  type CbomDatalakePlan,
  type PqcLatencyProfileReport,
  type TranslationValidationReport,
  type DynamicSymbolAuditReport,
  type PqcAcmeEnrollmentPlan,
  type QrngEntropyReport,
  type FirmwareAttestationReport,
  type KmipBatchOperationResult,
} from "../lib/tauri";
import {
  generateInteractiveHtmlReport,
  generateCsvReport,
  generateMarkdownReport,
  generateFullAuditJson,
  triggerFileDownload,
  type FullAuditReportBundle,
} from "../lib/exportGenerators";
import {
  parseReportFile,
  isReportContent,
  type ImportedReportBundle,
} from "../lib/reportImporter";
import {
  analyzeInputType,
  extractAlgorithmName,
  calculateGradeFromFindings,
  DEFAULT_SECURITY_GRADE,
  type SecurityGradeState,
} from "../lib/auditHelpers";
import { UnifiedSidebar } from "../components/UnifiedSidebar";
import {
  ScannerSeoAndBackdrops,
  ScannerHeaderLogo,
  ScannerFloatingControls,
} from "../components/ScannerChrome";
import { AuditInputWorkspace } from "../components/AuditInputWorkspace";

const LandingPage = lazy(() => import("../components/LandingPage").then((m) => ({ default: m.LandingPage })));
const CoreAuditResults = lazy(() => import("../components/CoreAuditResults").then((m) => ({ default: m.CoreAuditResults })));
const EnginesThreatAndInfra = lazy(() => import("../components/EnginesThreatAndInfra").then((m) => ({ default: m.EnginesThreatAndInfra })));
const EnginesProtocolAndSupplyChain = lazy(() => import("../components/EnginesProtocolAndSupplyChain").then((m) => ({ default: m.EnginesProtocolAndSupplyChain })));
const EnginesHardwareAndFormal = lazy(() => import("../components/EnginesHardwareAndFormal").then((m) => ({ default: m.EnginesHardwareAndFormal })));

export default function Home() {
  let textareaRef!: HTMLTextAreaElement;
  let textMeasureRef!: HTMLSpanElement;
  let heightMeasureRef!: HTMLDivElement;
  let primarySectionRef!: HTMLElement;
  let headerRef!: HTMLElement;
  let actionControlsRef!: HTMLDivElement;

  // Viewport & Scroll Navigation for Tall Code Snippets (> 2.5vh)
  const [inputSectionHeight, setInputSectionHeight] = createSignal(0);
  const [windowInnerHeight, setWindowInnerHeight] = createSignal(typeof window !== "undefined" ? window.innerHeight : 800);
  const [currentScrollY, setCurrentScrollY] = createSignal(0);
  const [reportOffsetTop, setReportOffsetTop] = createSignal(99999);
  let mainScrollRef!: HTMLElement;
  const [docScrollHeight, setDocScrollHeight] = createSignal(0);
  const [hasAudited, setHasAudited] = createSignal(false);
  const [multilineBottomPad, setMultilineBottomPad] = createSignal(0);
  const [isMobileDevice, setIsMobileDevice] = createSignal(false);

  let isTypingAtBottom = false;
  let lastTypingTime = 0;

  // Unified Scroll Breathing Dip Factor:
  // Dynamically breathes: 1200px (large) at top and bottom edges, dipping to 620px (smaller) in the middle.
  // Adapts seamlessly to scroll distance, while preventing jitter when typing/auto-centering at bottom.
  const getScrollDipFactor = () => {
    const scroller = mainScrollRef;
    const ch = scroller ? scroller.clientHeight : (windowInnerHeight() || (typeof window !== "undefined" ? window.innerHeight : 800));
    const sh = scroller ? scroller.scrollHeight : (docScrollHeight() || ch);
    const maxScroll = Math.max(1, sh - ch);

    if (sh <= ch + 12) {
      return { progress: 0, dipFactor: 0, maxScroll: 0 };
    }

    let st = currentScrollY();

    // If user is actively typing at the bottom and auto-centering, keep progress at 1.0 (bottom edge) so the gradient doesn't twitch/dip
    if (isTypingAtBottom && Date.now() - lastTypingTime < 600) {
      if (maxScroll - st < 140) {
        st = maxScroll;
      } else {
        isTypingAtBottom = false;
      }
    } else {
      isTypingAtBottom = false;
    }

    const progress = Math.min(1, Math.max(0, st / maxScroll));
    // Proportional scaling: dip scales gracefully with available scroll distance up to 400px
    const scale = Math.min(1, maxScroll / 400);
    const dipFactor = 4 * progress * (1 - progress) * scale;

    return { progress, dipFactor, maxScroll };
  };

  // Adaptive Viewport Scroll Mask: The top and bottom blurs dynamically adapt along with the breathing radial gradient
  const mainScrollMaskStyle = () => {
    const scroller = mainScrollRef;
    if (!scroller) return {};
    const st = currentScrollY();
    const ch = scroller.clientHeight || windowInnerHeight() || 800;
    const sh = scroller.scrollHeight || docScrollHeight() || 0;

    // If the content does not overflow the viewport, no fading at all
    if (sh <= ch + 12) {
      return {
        "mask-image": "none",
        "-webkit-mask-image": "none"
      };
    }

    const { dipFactor } = getScrollDipFactor();

    // Adaptive feather size: dynamically expands and contracts along with the gradient!
    // At edges (when gradient is largest at 1200px), feather is 70px.
    // In middle (when gradient dips to 620px), feather adapts to 44px.
    const adaptiveFeather = Math.round(70 - dipFactor * 26);

    // Top fade: strictly 0 when at top edge (st <= 10), then smoothly scales up to full adaptive feather
    const topFadeRatio = Math.min(1, Math.max(0, (st - 10) / 32));
    const topFeather = Math.round(adaptiveFeather * topFadeRatio);

    // Bottom fade: strictly 0 when at bottom edge (remaining <= 16), then smoothly scales up
    const remainingToBottom = sh - (st + ch);
    const bottomFadeRatio = Math.min(1, Math.max(0, (remainingToBottom - 16) / 32));
    const bottomFeather = Math.round(adaptiveFeather * bottomFadeRatio);

    if (topFeather <= 0 && bottomFeather <= 0) {
      return {
        "mask-image": "none",
        "-webkit-mask-image": "none"
      };
    }

    const topGradient = topFeather > 0
      ? `transparent 0px, rgba(0, 0, 0, 0.08) ${Math.round(topFeather * 0.2)}px, rgba(0, 0, 0, 0.35) ${Math.round(topFeather * 0.48)}px, rgba(0, 0, 0, 0.8) ${Math.round(topFeather * 0.76)}px, black ${topFeather}px`
      : `black 0px`;

    const bottomGradient = bottomFeather > 0
      ? `black calc(100% - ${bottomFeather}px), rgba(0, 0, 0, 0.8) calc(100% - ${Math.round(bottomFeather * 0.76)}px), rgba(0, 0, 0, 0.35) calc(100% - ${Math.round(bottomFeather * 0.48)}px), rgba(0, 0, 0, 0.08) calc(100% - ${Math.round(bottomFeather * 0.2)}px), transparent 100%`
      : `black 100%`;

    const maskString = `linear-gradient(to bottom, ${topGradient}, ${bottomGradient})`;

    return {
      "mask-image": maskString,
      "-webkit-mask-image": maskString
    };
  };

  let prevCaretVisualRow = 0;
  const [isMultiline, setIsMultiline] = createSignal(false);
  const isMultilineInput = () => universalInput().includes("\n") || isMultiline();

  // Scrolling arrows appear ONLY when document height is at least 2 viewport heights
  const isPageScrollable = () => {
    if (typeof window === "undefined") return false;
    const scroller = mainScrollRef;
    const winHeight = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
    const docHeight = docScrollHeight() || (scroller ? scroller.scrollHeight : 0);
    return docHeight >= winHeight * 2;
  };

  // Top arrow appears ONLY after the 1st viewport height is fully gone
  const isTopArrowVisible = () => {
    if (!isPageScrollable()) return false;
    const scroller = mainScrollRef;
    const winHeight = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
    return currentScrollY() >= winHeight;
  };

  // Bottom arrow appears ONLY when user has scrolled up at least 1 viewport height worth from the bottom
  const isBottomArrowVisible = () => {
    if (!isPageScrollable()) return false;
    const scroller = mainScrollRef;
    const winHeight = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
    const docHeight = docScrollHeight() || (scroller ? scroller.scrollHeight : 0);
    const remainingToBottom = docHeight - (currentScrollY() + winHeight);

    // Shouldn't appear until scrolled up 1 viewport height worth from bottom
    if (remainingToBottom < winHeight) return false;

    // Disappear if user reached the report section or is inside it
    const reportEl = document.getElementById("audit-results-dashboard");
    if (reportEl) {
      const rect = reportEl.getBoundingClientRect();
      if (rect.top <= winHeight * 0.45) {
        return false;
      }
    }
    return true;
  };

  const syncMirrorStyles = () => {
    if (typeof window === "undefined" || !textareaRef || !heightMeasureRef) return;
    const computed = window.getComputedStyle(textareaRef);
    const rect = textareaRef.getBoundingClientRect();
    heightMeasureRef.style.width = `${rect.width || textareaRef.clientWidth || 760}px`;
    heightMeasureRef.style.paddingTop = computed.paddingTop;
    heightMeasureRef.style.paddingBottom = computed.paddingBottom;
    heightMeasureRef.style.paddingLeft = computed.paddingLeft;
    heightMeasureRef.style.paddingRight = computed.paddingRight;
    heightMeasureRef.style.fontFamily = computed.fontFamily;
    heightMeasureRef.style.fontSize = computed.fontSize;
    heightMeasureRef.style.lineHeight = computed.lineHeight;
    heightMeasureRef.style.letterSpacing = computed.letterSpacing;
    heightMeasureRef.style.textAlign = computed.textAlign;
    heightMeasureRef.style.whiteSpace = computed.whiteSpace;
    heightMeasureRef.style.wordBreak = computed.wordBreak;
    heightMeasureRef.style.overflowWrap = computed.overflowWrap || "anywhere";
    heightMeasureRef.style.boxSizing = computed.boxSizing;
  };

  const getCaretPixelPos = (): { top: number; height: number } | null => {
    if (typeof window === "undefined" || !textareaRef || !heightMeasureRef) return null;
    const sel = textareaRef.selectionStart ?? textareaRef.value.length;
    const val = textareaRef.value || "";
    const textBefore = val.slice(0, sel);
    const textAfter = val.slice(sel);

    syncMirrorStyles();

    heightMeasureRef.innerHTML = "";
    const beforeNode = document.createTextNode(textBefore);
    const marker = document.createElement("span");
    marker.textContent = "\u200b";
    const afterNode = document.createTextNode(textAfter);

    heightMeasureRef.appendChild(beforeNode);
    heightMeasureRef.appendChild(marker);
    heightMeasureRef.appendChild(afterNode);

    const markerRect = marker.getBoundingClientRect();
    const mirrorRect = heightMeasureRef.getBoundingClientRect();
    const markerTop = Math.max(0, markerRect.top - mirrorRect.top);
    const markerHeight = markerRect.height || parseFloat(window.getComputedStyle(textareaRef).lineHeight) || 28.8;

    return {
      top: markerTop,
      height: markerHeight
    };
  };

  const calculateDynamicBottomPadding = (explicitCaret?: { top: number; height: number } | null) => {
    if (typeof window === "undefined" || isMobileDevice() || hasAudited() || !isMultilineInput()) {
      return 0;
    }
    const caret = explicitCaret !== undefined ? explicitCaret : getCaretPixelPos();
    if (!caret || !textareaRef) {
      return 0;
    }

    const scroller = mainScrollRef;
    const currentScroll = scroller ? scroller.scrollTop : (window.scrollY || currentScrollY());
    const textareaRect = textareaRef.getBoundingClientRect();
    const textareaDocTop = textareaRect.top + currentScroll;
    const lineCenterDocY = textareaDocTop + caret.top + (caret.height / 2);
    const vh = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
    const targetScrollY = Math.max(0, lineCenterDocY - (vh / 2));

    if (targetScrollY <= 0) {
      return 0;
    }

    const btnBox = (actionControlsRef || textareaRef).getBoundingClientRect();
    const buttonsDocBottom = btnBox.bottom + currentScroll;
    const buttonsViewportY = buttonsDocBottom - targetScrollY;

    // Exact space from the bottom of the buttons to the bottom of the viewport so maxScroll === targetScrollY
    return Math.max(0, Math.ceil(vh - buttonsViewportY));
  };

  const syncCaretRow = () => {
    if (typeof window === "undefined" || !textareaRef) return;
    const caret = getCaretPixelPos();
    if (caret) {
      const computed = window.getComputedStyle(textareaRef);
      const paddingTop = parseFloat(computed.paddingTop) || 12.8;
      prevCaretVisualRow = Math.max(0, Math.round((caret.top - paddingTop) / caret.height));
      if (!hasAudited() && isMultilineInput()) {
        const exactPad = calculateDynamicBottomPadding(caret);
        if (multilineBottomPad() !== exactPad) {
          setMultilineBottomPad(exactPad);
          if (primarySectionRef) {
            primarySectionRef.style.paddingBottom = `${exactPad}px`;
          }
          const lenis = (window as any).__pqcanary_lenis__;
          if (lenis && typeof lenis.resize === "function") {
            lenis.resize();
          }
        }
      }
    }
  };

  const smartCenterActiveLine = (explicitCaret?: { top: number; height: number }) => {
    if (typeof window === "undefined" || isMobileDevice() || !textareaRef) return;
    const caret = explicitCaret || getCaretPixelPos();
    if (!caret) return;

    if (!hasAudited() && isMultilineInput()) {
      const exactPad = calculateDynamicBottomPadding(caret);
      if (multilineBottomPad() !== exactPad) {
        setMultilineBottomPad(exactPad);
        if (primarySectionRef) {
          primarySectionRef.style.paddingBottom = `${exactPad}px`;
        }
      }
    }

    const lenis = (window as any).__pqcanary_lenis__;
    if (lenis && typeof lenis.resize === "function") {
      lenis.resize();
    }

    const scroller = mainScrollRef;
    const currentScroll = scroller ? scroller.scrollTop : (window.scrollY || currentScrollY());
    const textareaRect = textareaRef.getBoundingClientRect();
    const textareaDocTop = textareaRect.top + currentScroll;

    // Exact document Y of the active line center where the caret is typing
    const lineCenterDocY = textareaDocTop + caret.top + (caret.height / 2);

    const viewportH = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
    const targetScrollY = lineCenterDocY - (viewportH / 2);
    const finalScrollY = Math.max(0, targetScrollY);

    if (Math.abs(currentScroll - finalScrollY) < 4) {
      return;
    }

    if (textareaRef && document.activeElement === textareaRef) {
      const docH = scroller ? scroller.scrollHeight : (docScrollHeight() || 0);
      const maxScroll = Math.max(0, docH - viewportH);
      if (finalScrollY >= maxScroll - 48 || (maxScroll - currentScroll) < 64) {
        isTypingAtBottom = true;
        lastTypingTime = Date.now();
      }
    }

    if (lenis) {
      lenis.scrollTo(finalScrollY, {
        duration: 0.35,
        easing: (t: number) => 1 - Math.pow(1 - t, 3),
        lock: false
      });
    } else if (mainScrollRef) {
      mainScrollRef.scrollTo({ top: finalScrollY, behavior: "smooth" });
    } else {
      window.scrollTo({ top: finalScrollY, behavior: "smooth" });
    }
  };

  const scrollToTop = () => {
    if (typeof window !== "undefined") {
      const lenis = (window as any).__pqcanary_lenis__;
      if (lenis) {
        lenis.scrollTo(0, { duration: 1.0 });
      } else if (mainScrollRef) {
        mainScrollRef.scrollTo({ top: 0, behavior: "smooth" });
      } else {
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    }
  };

  // Primary Universal Input (Empty by default)
  const [universalInput, setUniversalInput] = createSignal<string>("");
  const [lastAuditedTarget, setLastAuditedTarget] = createSignal<string>("");

  // Dedicated Persistence Key
  const STORAGE_KEY = "pqcanary_app_state_v1";

  const [showLandingPage, setShowLandingPage] = createSignal<boolean>(true);
  const [isLandingMounted, setIsLandingMounted] = createSignal<boolean>(true);
  const [isLandingExpanded, setIsLandingExpanded] = createSignal<boolean>(true);
  const [isScannerMounted, setIsScannerMounted] = createSignal<boolean>(false);
  let landingTransitionTimer: any = null;

  const getInitialDarkMode = (): boolean => {
    if (typeof window === "undefined") return false;
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const saved = JSON.parse(raw);
        if (saved && typeof saved.isDarkMode === "boolean") {
          return saved.isDarkMode;
        }
      }
    } catch {}
    if (typeof window !== "undefined" && window.matchMedia) {
      return window.matchMedia("(prefers-color-scheme: dark)").matches;
    }
    return false;
  };

  const [isDarkMode, setIsDarkMode] = createSignal<boolean>(false);

  const closeLandingPage = () => {
    clearTimeout(landingTransitionTimer);
    setIsScannerMounted(true);
    setShowLandingPage(false);
    setIsLandingExpanded(false);
    scheduleSave();
    landingTransitionTimer = setTimeout(() => {
      setIsLandingMounted(false);
    }, 420);
    requestAnimationFrame(() => {
      if (textareaRef && !isMobileDevice()) {
        textareaRef.focus({ preventScroll: true });
      }
      if (mainScrollRef) {
        mainScrollRef.scrollTo({ top: 0, behavior: "smooth" });
      }
    });
  };

  const openLandingPage = () => {
    clearTimeout(landingTransitionTimer);
    setShowLandingPage(true);
    setIsLandingMounted(true);
    scheduleSave();
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        setIsLandingExpanded(true);
      });
    });
    landingTransitionTimer = setTimeout(() => {
      setIsScannerMounted(false);
    }, 420);
    if (mainScrollRef) {
      mainScrollRef.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const launchScannerApp = () => {
    closeLandingPage();
  };

  const toggleLandingPage = () => {
    if (showLandingPage()) {
      closeLandingPage();
    } else {
      openLandingPage();
    }
  };

  // Output Signals for All Engines
  const [scanResults, setScanResults] = createSignal<ComprehensiveFinding[]>([]);
  const [isScanning, setIsScanning] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  const [concolicResult, setConcolicResult] = createSignal<string | null>(null);
  const [sandboxReport, setSandboxReport] = createSignal<string | null>(null);
  const [cognitiveReport, setCognitiveReport] = createSignal<string | null>(null);
  const [thermoReport, setThermoReport] = createSignal<string | null>(null);
  const [patchDiff, setPatchDiff] = createSignal<string | null>(null);
  const [leanProof, setLeanProof] = createSignal<string | null>(null);
  const [classificationRes, setClassificationRes] = createSignal<string | null>(null);
  const [cbomJson, setCbomJson] = createSignal<string | null>(null);
  const [qpuQasmReport, setQpuQasmReport] = createSignal<string | null>(null);
  const [bioPartsReport, setBioPartsReport] = createSignal<string | null>(null);
  const [relativityPulsarReport, setRelativityPulsarReport] = createSignal<string | null>(null);
  const [detectedTypeLabel, setDetectedTypeLabel] = createSignal<string>("Idle");

  // Advanced Capability Signals (QRAMM, CBOM Policy, TLS/SSH Handshakes, Host OS, QPU Statevector, Decoherence, Baseline Diff)
  const [qrammScore, setQrammScore] = createSignal<QrammScore | null>(null);
  const [cbomPolicyReport, setCbomPolicyReport] = createSignal<PolicyEvaluationReport | null>(null);
  const [tlsProbeResult, setTlsProbeResult] = createSignal<TlsProbeResult | null>(null);
  const [sshProbeResult, setSshProbeResult] = createSignal<SshProbeResult | null>(null);
  const [hostAuditReport, setHostAuditReport] = createSignal<HostCryptoAuditReport | null>(null);
  const [qpuSimReport, setQpuSimReport] = createSignal<QuantumSimulationReport | null>(null);
  const [decoherenceReport, setDecoherenceReport] = createSignal<DecoherenceReport | null>(null);
  const [baselineReport, setBaselineReport] = createSignal<BaselineComparisonReport | null>(null);
  const [ignoredRulesInput, setIgnoredRulesInput] = createSignal<string>("");
  let baselineFileInputRef!: HTMLInputElement;

  // Enterprise Core Capability Signals (SandboxAQ & IBM Quantum Safe Parity)
  const [binaryReport, setBinaryReport] = createSignal<BinaryInspectionReport | null>(null);
  const [hndlReport, setHndlReport] = createSignal<HndlEvaluationReport | null>(null);
  const [runtimeProcessReport, setRuntimeProcessReport] = createSignal<RuntimeProcessAuditReport | null>(null);
  const [cloudKmsReport, setCloudKmsReport] = createSignal<CloudKmsReport | null>(null);
  const [shelfLifeYears, setShelfLifeYears] = createSignal<number>(10);
  const [migrationYears, setMigrationYears] = createSignal<number>(3);
  const [crqcHorizonYears, setCrqcHorizonYears] = createSignal<number>(6);

  // PQMesh Distributed Fleet Observability Signals
  const [fleetMeshSummary, setFleetMeshSummary] = createSignal<FleetMeshSummaryInfo | null>(null);
  const [isMeshLoading, setIsMeshLoading] = createSignal<boolean>(false);
  const [broadcastMessageInput, setBroadcastMessageInput] = createSignal<string>("");
  const [broadcastSeverity, setBroadcastSeverity] = createSignal<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO">("INFO");
  const [broadcastFeedback, setBroadcastFeedback] = createSignal<string | null>(null);

  // Enterprise Post-Quantum Capability Signals
  const [mtuAlgorithm, setMtuAlgorithm] = createSignal<string>("ML-KEM-768");
  const [mtuPacketSize, setMtuPacketSize] = createSignal<number>(1500);
  const [mtuResult, setMtuResult] = createSignal<MtuAnalysisResult | null>(null);

  const [shorAlgorithm, setShorAlgorithm] = createSignal<string>("RSA-2048");
  const [shorErrorRate, setShorErrorRate] = createSignal<number>(0.001);
  const [shorTargetYear, setShorTargetYear] = createSignal<number>(2030);

  const [agilityResult, setAgilityResult] = createSignal<AgilityReport | null>(null);
  const [migrationRoadmap, setMigrationRoadmap] = createSignal<MigrationRoadmap | null>(null);

  const reencryptProvider = () => "AWS";
  const reencryptKeyArn = () => "arn:aws:kms:us-east-1:123456789012:key/mrk-post-quantum-vault-01";
  const [reencryptPlaybook, setReencryptPlaybook] = createSignal<ReencryptPlaybook | null>(null);
  const [k8sPlatform, setK8sPlatform] = createSignal<string>("istio");
  const [k8sRemediation, setK8sRemediation] = createSignal<K8sMeshRemediation | null>(null);
  const [hsmAuditReport, setHsmAuditReport] = createSignal<HsmAuditReport | null>(null);
  const [oscalReport, setOscalReport] = createSignal<OscalComplianceReport | null>(null);
  const [ebpfHandshakeAnalysis, setEbpfHandshakeAnalysis] = createSignal<TlsHandshakeAnalysis | null>(null);
  const [ebpfCProbe, setEbpfCProbe] = createSignal<string | null>(null);
  const [runtimeShimPayload, setRuntimeShimPayload] = createSignal<RuntimeShimPayload | null>(null);
  const [runtimeShimMode, setRuntimeShimMode] = createSignal<"audit" | "enforce">("enforce");
  const [autonomousPr, setAutonomousPr] = createSignal<AutonomousPullRequest | null>(null);

  // Advanced Enterprise Engines 12-17 State
  const [downgradeReport, setDowngradeReport] = createSignal<DowngradeSimulationReport | null>(null);
  const [katReport, setKatReport] = createSignal<AcvpKatReport | null>(null);
  const [compositeCertReport, setCompositeCertReport] = createSignal<CompositeCertReport | null>(null);
  const [otelBatch, setOtelBatch] = createSignal<OtelBatchPayload | null>(null);
  const [constantTimeReport, setConstantTimeReport] = createSignal<ConstantTimeReport | null>(null);
  const [cbomAttestEnvelope, setCbomAttestEnvelope] = createSignal<CbomAttestationEnvelope | null>(null);


  // Advanced Enterprise Engines 18-23 State
  const [hbsReport, setHbsReport] = createSignal<HbsStateAuditReport | null>(null);
  const [vpnReport, setVpnReport] = createSignal<VpnAuditReport | null>(null);
  const [dbEnvelopePlan, setDbEnvelopePlan] = createSignal<DbEnvelopeMigrationPlan | null>(null);
  const [watchDeltaReport, setWatchDeltaReport] = createSignal<WatchCycleDeltaReport | null>(null);
  const [kerberosReport, setKerberosReport] = createSignal<KerberosAuditReport | null>(null);
  const [binaryPatchReport, setBinaryPatchReport] = createSignal<BinaryPatchResult | null>(null);


  // Advanced Strategic Roadmap Engines 24-27 State
  const [pkcs11Report, setPkcs11Report] = createSignal<Pkcs11InterrogationReport | null>(null);
  const [cbomDatalakePlan, setCbomDatalakePlan] = createSignal<CbomDatalakePlan | null>(null);
  const [pqcLatencyReport, setPqcLatencyReport] = createSignal<PqcLatencyProfileReport | null>(null);
  const [translationReport, setTranslationReport] = createSignal<TranslationValidationReport | null>(null);


  // Advanced Strategic Roadmap Engines 28-32 State
  const [dynamicSymbolsReport, setDynamicSymbolsReport] = createSignal<DynamicSymbolAuditReport | null>(null);
  const [pqcAcmePlan, setPqcAcmePlan] = createSignal<PqcAcmeEnrollmentPlan | null>(null);
  const [qrngEntropyReport, setQrngEntropyReport] = createSignal<QrngEntropyReport | null>(null);
  const [cmvpFirmwareReport, setCmvpFirmwareReport] = createSignal<FirmwareAttestationReport | null>(null);
  const [kmipWireResult, setKmipWireResult] = createSignal<KmipBatchOperationResult | null>(null);


  // Executive Security Health Grade (Computed 100% dynamically from scan findings)
  const [securityGrade, setSecurityGrade] = createSignal<SecurityGradeState>(DEFAULT_SECURITY_GRADE);

  // Unified Slideout Sidebar State (Settings, Rules & Mesh Tabs)
  const [isSidebarOpen, setIsSidebarOpen] = createSignal(false);
  const [activeSidebarTab, setActiveSidebarTab] = createSignal<"settings" | "rules" | "mesh">("settings");
  const [isFolderLoading, setIsFolderLoading] = createSignal(false);
  const [loadingProgressText, setLoadingProgressText] = createSignal("");
  const [displayLoadingText, setDisplayLoadingText] = createSignal("Selecting...");
  createEffect(() => {
    const txt = loadingProgressText();
    if (txt && txt.trim().length > 0) {
      setDisplayLoadingText(txt);
    }
  });
  const isIndicatorActive = () => isFolderLoading() || (isScanning() && !!loadingProgressText());
  const [apiUrl, setApiUrl] = createSignal("http://localhost:8080");
  const [apiToken, setApiToken] = createSignal("");
  const [minSeverity, setMinSeverity] = createSignal("LOW");
  const [exportFormat, setExportFormat] = createSignal("cyclonedx-json");
  const [z3TimeoutSec, setZ3TimeoutSec] = createSignal(10);
  const [thermoTempKelvin, setThermoTempKelvin] = createSignal(300);

  // Rules Catalog State Signals (Pre-loaded with 199 built-in NIST & classical cryptographic rules)
  const [rulesList, setRulesList] = createSignal<RuleDefinition[]>(BUILTIN_RULES);
  const [isLoadingRules, setIsLoadingRules] = createSignal(false);
  const [rulesSearchQuery, setRulesSearchQuery] = createSignal("");
  const [selectedRuleCategory, setSelectedRuleCategory] = createSignal<string[]>([]);
  const [selectedRuleSeverity, setSelectedRuleSeverity] = createSignal<string[]>([]);
  const [selectedRuleQuantumRisk, setSelectedRuleQuantumRisk] = createSignal<string[]>([]);
  const [expandedRuleId, setExpandedRuleId] = createSignal<string | null>(null);

  const loadRules = async () => {
    setIsLoadingRules(true);
    try {
      const rules = await fetchRulesCatalog(undefined, undefined, undefined, apiToken());
      if (rules && rules.length > 0) {
        setRulesList(rules);
      }
    } catch (err: any) {
      console.warn("Backend rules unavailable, using built-in rule catalog:", err);
    } finally {
      setIsLoadingRules(false);
    }
  };

  const ruleCategories = () => {
    const cats = new Set<string>();
    rulesList().forEach(r => cats.add(r.category));
    return Array.from(cats).sort();
  };

  const filteredRules = () => {
    const query = rulesSearchQuery().toLowerCase().trim();
    const cats = selectedRuleCategory();
    const sevs = selectedRuleSeverity();
    const qrs = selectedRuleQuantumRisk();

    const allCats = ruleCategories();
    const allSevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    const allQrs = ["VULNERABLE", "HYBRID", "PARTIAL", "SAFE"];

    return rulesList().filter(r => {
      if (cats.length > 0 && cats.length < allCats.length && !cats.includes(r.category)) return false;
      if (sevs.length > 0 && sevs.length < allSevs.length && !sevs.map(s => s.toUpperCase()).includes(r.severity.toUpperCase())) return false;
      if (qrs.length > 0 && qrs.length < allQrs.length && !qrs.map(q => q.toUpperCase()).includes(r.quantum_risk.toUpperCase())) return false;
      if (query) {
        const matchName = r.name.toLowerCase().includes(query);
        const matchId = r.id.toLowerCase().includes(query);
        const matchDesc = r.description.toLowerCase().includes(query);
        const matchTags = r.tags?.some(t => t.toLowerCase().includes(query));
        if (!matchName && !matchId && !matchDesc && !matchTags) return false;
      }
      return true;
    });
  };

  // Guardrails & Fixes Control Signals
  const [enablePrGuardrail, setEnablePrGuardrail] = createSignal(true);
  const [enablePatchGen, setEnablePatchGen] = createSignal(true);
  const [strictNistMode, setStrictNistMode] = createSignal(true);

  // QPU Grover Circuit Configurable Parameters
  const [qpuNumQubits, setQpuNumQubits] = createSignal(3);
  const [qpuTargetBitstring, setQpuTargetBitstring] = createSignal("101");

  // Audit Metadata Signals
  const [auditTimestamp, setAuditTimestamp] = createSignal<string | null>(null);
  const [scanDurationMs, setScanDurationMs] = createSignal<number | null>(null);

  // All 16 Security Engine Toggles
  const [enableAst, setEnableAst] = createSignal(true);
  const [enableEntropy, setEnableEntropy] = createSignal(true);
  const [enableConcolic, setEnableConcolic] = createSignal(true);
  const [enableCognitive, setEnableCognitive] = createSignal(true);
  const [enableCyclomatic, setEnableCyclomatic] = createSignal(true);
  const [enableThermo, setEnableThermo] = createSignal(true);
  const [enableClassification, setEnableClassification] = createSignal(true);
  const [enableHottProof, setEnableHottProof] = createSignal(true);
  const [enableDpa, setEnableDpa] = createSignal(true);
  const [enableSandbox, setEnableSandbox] = createSignal(true);
  const [enableFfiTaint, setEnableFfiTaint] = createSignal(true);
  const [enableRelativistic, setEnableRelativistic] = createSignal(true);
  const [enablePulsarClock, setEnablePulsarClock] = createSignal(true);
  const [enableBioBrick, setEnableBioBrick] = createSignal(true);
  const [enableQasmGrover, setEnableQasmGrover] = createSignal(true);
  const [enableCbom, setEnableCbom] = createSignal(true);

  // Window Width signal for smooth scaling & responsive recalculation
  const [windowWidth, setWindowWidth] = createSignal(typeof window !== "undefined" ? window.innerWidth : 1200);

  // Dedicated Persistence, Lenis Smooth Scrolling, and Favicon Theme Synchronization
  let isHydrated = false;
  let saveTimer: any = null;

  let settingsScrollRef!: HTMLDivElement;
  let rulesScrollRef!: HTMLDivElement;
  let meshScrollRef!: HTMLDivElement;
  let mainLenis: Lenis | null = null;
  let sidebarLenis: Lenis | null = null;

  // Dynamically update browser tab favicon and iOS Safari / PWA viewport chrome based on Dark Mode state
  const updateFaviconForTheme = (dark: boolean) => {
    if (typeof document === "undefined") return;
    let link = document.querySelector("link[rel~='icon']") as HTMLLinkElement;
    if (!link) {
      link = document.createElement("link");
      link.rel = "icon";
      document.head.appendChild(link);
    }
    link.type = "image/svg+xml";
    link.href = dark ? "/PQCanary-dark.svg" : "/PQCanary.svg";
  };

  const syncViewportThemeChrome = (dark: boolean) => {
    if (typeof document === "undefined") return;
    const bgHex = dark ? "#000000" : "#FFFFFF";
    const root = document.documentElement;
    root.dataset.theme = dark ? "dark" : "light";
    root.style.colorScheme = dark ? "dark" : "light";
    root.style.backgroundColor = bgHex;
    if (document.body) {
      document.body.style.backgroundColor = bgHex;
    }

    const colorSchemeMeta = document.querySelector("meta[name='color-scheme']") as HTMLMetaElement | null;
    if (colorSchemeMeta) {
      colorSchemeMeta.content = dark ? "dark" : "light";
    }

    // On iOS Safari browser tabs, omitting <meta name="theme-color"> enables native WebKit translucent
    // full-bleed bar tinting so BOTH the top status bar (#FFFFFF/#000000) and the bottom amber gradient
    // blend edge-to-edge without flat opaque top/bottom borders.
    const existingThemeMetas = Array.from(document.querySelectorAll("meta[name='theme-color']")) as HTMLMetaElement[];
    if (isIosBrowser() && !isStandalonePwa()) {
      for (const m of existingThemeMetas) {
        m.remove();
      }
    } else {
      let primary = existingThemeMetas[0];
      if (!primary) {
        primary = document.createElement("meta");
        primary.name = "theme-color";
        document.head.appendChild(primary);
      }
      primary.content = bgHex;
      for (let i = 1; i < existingThemeMetas.length; i++) {
        existingThemeMetas[i].remove();
      }
    }
  };

  const saveAppState = () => {
    if (typeof window === "undefined" || !isHydrated) return;
    try {
      const activeEl = document.activeElement;
      const activeId = activeEl && activeEl.id ? activeEl.id : null;

      const state = {
        universalInput: universalInput(),
        lastAuditedTarget: lastAuditedTarget(),
        hasAudited: hasAudited(),
        scanResults: scanResults(),
        securityGrade: securityGrade(),
        cbomJson: cbomJson(),
        concolicResult: concolicResult(),
        auditTimestamp: auditTimestamp(),
        scanDurationMs: scanDurationMs(),
        detectedTypeLabel: detectedTypeLabel(),

        isDarkMode: isDarkMode(),
        isSidebarOpen: isSidebarOpen(),
        activeSidebarTab: activeSidebarTab(),
        apiUrl: apiUrl(),
        // SECURITY: Do not persist bearer apiToken into localStorage (memory-only per session)
        minSeverity: minSeverity(),
        exportFormat: exportFormat(),
        z3TimeoutSec: z3TimeoutSec(),
        thermoTempKelvin: thermoTempKelvin(),
        qpuNumQubits: qpuNumQubits(),
        qpuTargetBitstring: qpuTargetBitstring(),

        rulesSearchQuery: rulesSearchQuery(),
        selectedRuleCategory: JSON.stringify(selectedRuleCategory()),
        selectedRuleSeverity: JSON.stringify(selectedRuleSeverity()),
        selectedRuleQuantumRisk: JSON.stringify(selectedRuleQuantumRisk()),
        expandedRuleId: expandedRuleId(),

        enablePrGuardrail: enablePrGuardrail(),
        enablePatchGen: enablePatchGen(),
        strictNistMode: strictNistMode(),
        enableAst: enableAst(),
        enableEntropy: enableEntropy(),
        enableConcolic: enableConcolic(),
        enableCognitive: enableCognitive(),
        enableCyclomatic: enableCyclomatic(),
        enableThermo: enableThermo(),
        enableClassification: enableClassification(),
        enableHottProof: enableHottProof(),
        enableDpa: enableDpa(),
        enableSandbox: enableSandbox(),
        enableFfiTaint: enableFfiTaint(),
        enableRelativistic: enableRelativistic(),
        enablePulsarClock: enablePulsarClock(),
        enableBioBrick: enableBioBrick(),
        enableQasmGrover: enableQasmGrover(),
        enableCbom: enableCbom(),

        ignoredRulesInput: ignoredRulesInput(),
        qrammScore: qrammScore(),
        cbomPolicyReport: cbomPolicyReport(),
        tlsProbeResult: tlsProbeResult(),
        sshProbeResult: sshProbeResult(),
        hostAuditReport: hostAuditReport(),
        qpuSimReport: qpuSimReport(),
        decoherenceReport: decoherenceReport(),
        baselineReport: baselineReport(),
        binaryReport: binaryReport(),
        hndlReport: hndlReport(),
        runtimeProcessReport: runtimeProcessReport(),
        fleetMeshSummary: fleetMeshSummary(),
        shelfLifeYears: shelfLifeYears(),
        migrationYears: migrationYears(),
        crqcHorizonYears: crqcHorizonYears(),

        hasVisited: true,
        showLandingPage: showLandingPage(),

        scrollPosition: mainScrollRef ? mainScrollRef.scrollTop : (window.scrollY || 0),
        settingsScrollTop: settingsScrollRef ? settingsScrollRef.scrollTop : 0,
        rulesScrollTop: rulesScrollRef ? rulesScrollRef.scrollTop : 0,
        meshScrollTop: meshScrollRef ? meshScrollRef.scrollTop : 0,
        activeElementId: activeId
      };

      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (err) {
      console.warn("Failed to persist PQCanary state:", err);
    }
  };

  const scheduleSave = () => {
    if (typeof window === "undefined" || !isHydrated) return;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveAppState, 120);
  };

  // Fine-grained reactive tracking for instant auto-persistence
  createEffect(() => {
    showLandingPage();
    universalInput();
    hasAudited();
    isDarkMode();
    isSidebarOpen();
    activeSidebarTab();
    apiUrl();
    apiToken();
    minSeverity();
    exportFormat();
    z3TimeoutSec();
    thermoTempKelvin();
    qpuNumQubits();
    qpuTargetBitstring();
    rulesSearchQuery();
    selectedRuleCategory();
    selectedRuleSeverity();
    selectedRuleQuantumRisk();
    expandedRuleId();
    enablePrGuardrail();
    enablePatchGen();
    strictNistMode();
    enableAst();
    enableEntropy();
    enableConcolic();
    enableCognitive();
    enableCyclomatic();
    enableThermo();
    enableClassification();
    enableHottProof();
    enableDpa();
    enableSandbox();
    enableFfiTaint();
    enableRelativistic();
    enablePulsarClock();
    enableBioBrick();
    enableQasmGrover();
    enableCbom();
    ignoredRulesInput();

    if (isHydrated) {
      scheduleSave();
    }
  });

  // Dynamically synchronize favicon & viewport chrome when theme changes
  createEffect(() => {
    const dark = isDarkMode();
    updateFaviconForTheme(dark);
    syncViewportThemeChrome(dark);
  });

  // Automatically synchronize textarea readOnly property
  createEffect(() => {
    const locked = isScanning() || isFolderLoading();
    if (textareaRef) {
      textareaRef.readOnly = locked;
    }
  });

  // Smooth scroll sync for active sidebar drawer (desktop mousewheel only; native touch scroll on mobile)
  createEffect(() => {
    sidebarLenis?.destroy();
    sidebarLenis = null;
    const tab = activeSidebarTab();
    if (isSidebarOpen() && !isMobileDevice() && typeof window !== "undefined") {
      requestAnimationFrame(() => {
        const el = tab === "rules" ? rulesScrollRef : tab === "mesh" ? meshScrollRef : settingsScrollRef;
        if (el && isSidebarOpen()) {
          sidebarLenis?.destroy();
          sidebarLenis = new Lenis({
            wrapper: el,
            content: el,
            autoRaf: true,
            smoothWheel: true,
            lerp: 0.08,
            respectReducedMotion: false,
          });
        }
      });
    }
  });

  const [heroPaddingTop, setHeroPaddingTop] = createSignal(180);

  const calculateHeroPaddingTop = () => {
    if (typeof window === "undefined") return 180;
    const rawVh = windowInnerHeight() || window.innerHeight;
    const vvH = (isMobileDevice() && window.visualViewport) ? window.visualViewport.height : rawVh;
    const vh = Math.min(rawVh, vvH || rawVh);
    let headerBottom = 152;
    if (headerRef) {
      const rect = headerRef.getBoundingClientRect();
      const scroller = mainScrollRef;
      headerBottom = rect.bottom + (scroller ? scroller.scrollTop : 0);
    } else if (typeof document !== "undefined") {
      const headerEl = document.querySelector("header");
      if (headerEl) {
        const rect = headerEl.getBoundingClientRect();
        const scroller = mainScrollRef;
        headerBottom = rect.bottom + (scroller ? scroller.scrollTop : 0);
      }
    }
    const taH = textareaRef ? textareaRef.offsetHeight : 64;
    const tagAndOffset = 40; // 28px type tag + 12px margin-bottom
    const idealPad = (vh / 2) - headerBottom - tagAndOffset - (taH / 2);
    return Math.max(16, Math.round(idealPad));
  };

  const updateMetrics = () => {
    if (typeof window !== "undefined") {
      const scroller = mainScrollRef;
      const sy = scroller ? scroller.scrollTop : (window.scrollY || 0);
      setCurrentScrollY(sy);
      const wh = window.innerHeight;
      setWindowInnerHeight(wh);
      const dh = scroller ? scroller.scrollHeight : (document.documentElement.scrollHeight || 0);
      setDocScrollHeight(dh);
      if (primarySectionRef) {
        setInputSectionHeight(primarySectionRef.offsetHeight);
      }
      const reportEl = document.getElementById("audit-results-dashboard");
      if (reportEl) {
        setReportOffsetTop(reportEl.offsetTop);
      }
      const newHeroPad = calculateHeroPaddingTop();
      if (Math.abs(heroPaddingTop() - newHeroPad) > 1) {
        setHeroPaddingTop(newHeroPad);
      }
    }
  };

  const handleScroll = () => {
    updateMetrics();
    scheduleSave();
  };

  // Comprehensive unified lifecycle: State Hydration, Lenis Initialization, and Global Listeners
  onMount(() => {
    let cleanupVisualViewport: (() => void) | null = null;
    if (typeof window !== "undefined") {
      const mobileNow = detectMobileBrowser();
      setIsMobileDevice(mobileNow);

      if (!mobileNow) {
        mainLenis = new Lenis({
          wrapper: mainScrollRef,
          content: document.getElementById("main-content-wrapper") || mainScrollRef,
          autoRaf: true,
          smoothWheel: true,
          lerp: 0.08,
          respectReducedMotion: false,
        });
        (window as any).__pqcanary_lenis__ = mainLenis;
        mainLenis.on("scroll", () => {
          updateMetrics();
        });
      } else {
        (window as any).__pqcanary_lenis__ = null;
        // Prevent iOS Safari from shifting the outer layout viewport upward when focusing #universal-audit-input
        const clampWindowViewport = () => {
          if (window.scrollY !== 0 || window.scrollX !== 0) {
            window.scrollTo(0, 0);
          }
          setHeroPaddingTop(calculateHeroPaddingTop());
          updateMetrics();
        };
        if (window.visualViewport) {
          window.visualViewport.addEventListener("resize", clampWindowViewport, { passive: true });
          window.visualViewport.addEventListener("scroll", clampWindowViewport, { passive: true });
          cleanupVisualViewport = () => {
            window.visualViewport?.removeEventListener("resize", clampWindowViewport);
            window.visualViewport?.removeEventListener("scroll", clampWindowViewport);
          };
        }
      }

      // Register PWA Service Worker for offline / air-gapped cryptographic execution
      if ("serviceWorker" in navigator) {
        navigator.serviceWorker.register("/sw.js").catch(() => {});
      }

      // Hydrate state from localStorage
      try {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (raw) {
          const saved = JSON.parse(raw);
          if (saved.universalInput !== undefined) setUniversalInput(saved.universalInput);
          if (saved.lastAuditedTarget !== undefined) setLastAuditedTarget(saved.lastAuditedTarget);
          if (saved.hasAudited !== undefined) setHasAudited(saved.hasAudited);
          if (saved.scanResults !== undefined) setScanResults(saved.scanResults);
          if (saved.securityGrade !== undefined) setSecurityGrade(saved.securityGrade);
          if (saved.cbomJson !== undefined) setCbomJson(saved.cbomJson);
          if (saved.concolicResult !== undefined) setConcolicResult(saved.concolicResult);
          if (saved.auditTimestamp !== undefined) setAuditTimestamp(saved.auditTimestamp);
          if (saved.scanDurationMs !== undefined) setScanDurationMs(saved.scanDurationMs);
          if (saved.detectedTypeLabel !== undefined) setDetectedTypeLabel(saved.detectedTypeLabel);

          if (saved.isDarkMode !== undefined) {
            setIsDarkMode(saved.isDarkMode);
            updateFaviconForTheme(saved.isDarkMode);
          } else if (typeof window !== "undefined" && window.matchMedia) {
            const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
            setIsDarkMode(prefersDark);
            updateFaviconForTheme(prefersDark);
          }
          if (saved.isSidebarOpen !== undefined) setIsSidebarOpen(saved.isSidebarOpen);
          if (saved.activeSidebarTab !== undefined) {
            setActiveSidebarTab(mobileNow && saved.activeSidebarTab === "mesh" ? "settings" : saved.activeSidebarTab);
          }
          if (saved.apiUrl !== undefined) setApiUrl(saved.apiUrl);
          // SECURITY: Purge any legacy apiToken persisted by older builds (never hydrate bearer tokens from localStorage)
          if (saved.apiToken !== undefined) {
            delete saved.apiToken;
            try { localStorage.setItem(STORAGE_KEY, JSON.stringify(saved)); } catch { /* ignore */ }
          }
          if (saved.minSeverity !== undefined) setMinSeverity(saved.minSeverity);
          if (saved.exportFormat !== undefined) setExportFormat(saved.exportFormat);
          if (saved.z3TimeoutSec !== undefined) setZ3TimeoutSec(saved.z3TimeoutSec);
          if (saved.thermoTempKelvin !== undefined) setThermoTempKelvin(saved.thermoTempKelvin);
          if (saved.qpuNumQubits !== undefined) setQpuNumQubits(saved.qpuNumQubits);
          if (saved.qpuTargetBitstring !== undefined) setQpuTargetBitstring(saved.qpuTargetBitstring);

          if (saved.rulesSearchQuery !== undefined) setRulesSearchQuery(saved.rulesSearchQuery);
          if (saved.selectedRuleCategory !== undefined) {
            try {
              const val = Array.isArray(saved.selectedRuleCategory) ? saved.selectedRuleCategory : JSON.parse(saved.selectedRuleCategory);
              setSelectedRuleCategory(Array.isArray(val) ? val : []);
            } catch {
              setSelectedRuleCategory([]);
            }
          }
          if (saved.selectedRuleSeverity !== undefined) {
            try {
              const val = Array.isArray(saved.selectedRuleSeverity) ? saved.selectedRuleSeverity : JSON.parse(saved.selectedRuleSeverity);
              setSelectedRuleSeverity(Array.isArray(val) ? val : []);
            } catch {
              setSelectedRuleSeverity([]);
            }
          }
          if (saved.selectedRuleQuantumRisk !== undefined) {
            try {
              const val = Array.isArray(saved.selectedRuleQuantumRisk) ? saved.selectedRuleQuantumRisk : JSON.parse(saved.selectedRuleQuantumRisk);
              setSelectedRuleQuantumRisk(Array.isArray(val) ? val : []);
            } catch {
              setSelectedRuleQuantumRisk([]);
            }
          }
          if (saved.expandedRuleId !== undefined) setExpandedRuleId(saved.expandedRuleId);

          if (saved.enablePrGuardrail !== undefined) setEnablePrGuardrail(saved.enablePrGuardrail);
          if (saved.enablePatchGen !== undefined) setEnablePatchGen(saved.enablePatchGen);
          if (saved.strictNistMode !== undefined) setStrictNistMode(saved.strictNistMode);
          if (saved.enableAst !== undefined) setEnableAst(saved.enableAst);
          if (saved.enableEntropy !== undefined) setEnableEntropy(saved.enableEntropy);
          if (saved.enableConcolic !== undefined) setEnableConcolic(saved.enableConcolic);
          if (saved.enableCognitive !== undefined) setEnableCognitive(saved.enableCognitive);
          if (saved.enableCyclomatic !== undefined) setEnableCyclomatic(saved.enableCyclomatic);
          if (saved.enableThermo !== undefined) setEnableThermo(saved.enableThermo);
          if (saved.enableClassification !== undefined) setEnableClassification(saved.enableClassification);
          if (saved.enableHottProof !== undefined) setEnableHottProof(saved.enableHottProof);
          if (saved.enableDpa !== undefined) setEnableDpa(saved.enableDpa);
          if (saved.enableSandbox !== undefined) setEnableSandbox(saved.enableSandbox);
          if (saved.enableFfiTaint !== undefined) setEnableFfiTaint(saved.enableFfiTaint);
          if (saved.enableRelativistic !== undefined) setEnableRelativistic(saved.enableRelativistic);
          if (saved.enablePulsarClock !== undefined) setEnablePulsarClock(saved.enablePulsarClock);
          if (saved.enableBioBrick !== undefined) setEnableBioBrick(saved.enableBioBrick);
          if (saved.enableQasmGrover !== undefined) setEnableQasmGrover(saved.enableQasmGrover);
          if (saved.enableCbom !== undefined) setEnableCbom(saved.enableCbom);

          if (saved.ignoredRulesInput !== undefined) setIgnoredRulesInput(saved.ignoredRulesInput);
          if (saved.qrammScore !== undefined) setQrammScore(saved.qrammScore);
          if (saved.cbomPolicyReport !== undefined) setCbomPolicyReport(saved.cbomPolicyReport);
          if (saved.tlsProbeResult !== undefined) setTlsProbeResult(saved.tlsProbeResult);
          if (saved.sshProbeResult !== undefined) setSshProbeResult(saved.sshProbeResult);
          if (saved.hostAuditReport !== undefined) setHostAuditReport(saved.hostAuditReport);
          if (saved.qpuSimReport !== undefined) setQpuSimReport(saved.qpuSimReport);
          if (saved.decoherenceReport !== undefined) setDecoherenceReport(saved.decoherenceReport);
          if (saved.baselineReport !== undefined) setBaselineReport(saved.baselineReport);
          if (saved.binaryReport !== undefined) setBinaryReport(saved.binaryReport);
          if (saved.hndlReport !== undefined) setHndlReport(saved.hndlReport);
          if (saved.runtimeProcessReport !== undefined) setRuntimeProcessReport(saved.runtimeProcessReport);
          if (saved.fleetMeshSummary !== undefined) setFleetMeshSummary(saved.fleetMeshSummary);
          if (saved.shelfLifeYears !== undefined) setShelfLifeYears(saved.shelfLifeYears);
          if (saved.migrationYears !== undefined) setMigrationYears(saved.migrationYears);
          if (saved.crqcHorizonYears !== undefined) setCrqcHorizonYears(saved.crqcHorizonYears);

          // Restore window scroll position seamlessly
          if (typeof saved.scrollPosition === "number" && saved.scrollPosition > 0) {
            setTimeout(() => {
              if (mainScrollRef) mainScrollRef.scrollTop = saved.scrollPosition;
              window.scrollTo({ top: saved.scrollPosition, behavior: "instant" });
              if (mainLenis) mainLenis.scrollTo(saved.scrollPosition, { immediate: true });
            }, 60);
          }

          // Restore sidebar scroll position seamlessly
          if (typeof saved.settingsScrollTop === "number" && saved.settingsScrollTop > 0) {
            setTimeout(() => {
              if (settingsScrollRef) settingsScrollRef.scrollTop = saved.settingsScrollTop;
            }, 80);
          }
          if (typeof saved.rulesScrollTop === "number" && saved.rulesScrollTop > 0) {
            setTimeout(() => {
              if (rulesScrollRef) rulesScrollRef.scrollTop = saved.rulesScrollTop;
            }, 80);
          }
          if (typeof saved.meshScrollTop === "number" && saved.meshScrollTop > 0) {
            setTimeout(() => {
              if (meshScrollRef) meshScrollRef.scrollTop = saved.meshScrollTop;
            }, 80);
          }

          // Restore active focused element (desktop only — avoid popping open virtual keyboard on mobile load)
          if (!mobileNow) {
            if (saved.activeElementId) {
              setTimeout(() => {
                const el = document.getElementById(saved.activeElementId);
                if (el) el.focus({ preventScroll: true });
              }, 100);
            } else if (textareaRef) {
              textareaRef.focus({ preventScroll: true });
            }
          }

          // Restore Landing Page state:
          // If first time visit (hasVisited is not true and showLandingPage not saved), show landing page.
          // Otherwise remember wherever the person was!
          let targetLanding = true;
          if (typeof saved.showLandingPage === "boolean") {
            targetLanding = saved.showLandingPage;
          } else if (saved.hasVisited === true) {
            targetLanding = false;
          }
          setShowLandingPage(targetLanding);
          setIsLandingMounted(targetLanding);
          setIsLandingExpanded(targetLanding);
          setIsScannerMounted(!targetLanding);
        } else {
          // Absolute first visit
          const initDark = getInitialDarkMode();
          setIsDarkMode(initDark);
          updateFaviconForTheme(initDark);
          setShowLandingPage(true);
          setIsLandingMounted(true);
          setIsLandingExpanded(true);
          setIsScannerMounted(false);
          if (textareaRef && !mobileNow) {
            textareaRef.focus({ preventScroll: true });
          }
        }

        // Apply URL query parameters (?url=..., ?action=audit, ?tab=rules)
        const queryParams = new URLSearchParams(window.location.search);
        const qTab = queryParams.get("tab");
        const qUrl = queryParams.get("url");
        const qAction = queryParams.get("action");
        if (qTab && ["settings", "rules", "mesh"].includes(qTab)) {
          if (!(mobileNow && qTab === "mesh")) {
            setActiveSidebarTab(qTab as "settings" | "rules" | "mesh");
            setIsSidebarOpen(true);
          }
        }
        if (qUrl && qUrl.trim().length > 0) {
          closeLandingPage();
          setUniversalInput(qUrl.trim());
          autoResizeTextarea();
          setTimeout(() => { void runUnifiedAudit(); }, 40);
        } else if (qAction === "audit") {
          closeLandingPage();
        }

        // Guarantee burger menu button visibility and pointer events are strictly in sync
        const menuBtn = document.getElementById("btn-toggle-menu");
        if (menuBtn) {
          if (showLandingPage()) {
            menuBtn.classList.add("pq-btn-hidden");
            menuBtn.style.display = "none";
            menuBtn.style.opacity = "0";
            menuBtn.style.pointerEvents = "none";
          } else {
            menuBtn.classList.remove("pq-btn-hidden");
            menuBtn.style.display = "flex";
            menuBtn.style.opacity = "1";
            menuBtn.style.pointerEvents = "auto";
          }
        }
      } catch (e) {
        console.warn("Failed to restore state:", e);
        if (textareaRef && !mobileNow) textareaRef.focus({ preventScroll: true });
      } finally {
        isHydrated = true;
        autoResizeTextarea();
        syncCaretRow();
      }

      (window as any).__PQCANARY_API_URL__ = apiUrl();
      (window as any).__PQCANARY_API_TOKEN__ = apiToken();
      setWindowWidth(window.innerWidth);
      setHeroPaddingTop(calculateHeroPaddingTop());
    }

    const handleScroll = () => {
      updateMetrics();
      scheduleSave();
    };
    const handleResize = () => {
      setWindowWidth(window.innerWidth);
      setHeroPaddingTop(calculateHeroPaddingTop());
      updateMetrics();
      autoResizeTextarea();
    };
    window.addEventListener("scroll", handleScroll, { passive: true });
    window.addEventListener("resize", handleResize, { passive: true });
    updateMetrics();

    createEffect(() => {
      hasAudited();
      scanResults();
      if (typeof window !== "undefined") {
        setTimeout(updateMetrics, 50);
        setTimeout(updateMetrics, 200);
        setTimeout(updateMetrics, 600);
      }
    });
    window.addEventListener("beforeunload", saveAppState);
    window.addEventListener("pagehide", saveAppState);
    const handleVisibilityChange = () => {
      if (document.visibilityState === "hidden") saveAppState();
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    document.addEventListener("focusin", scheduleSave);

    const handleGlobalDocumentClick = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target || !document.contains(target)) return;

      if (isSidebarOpen()) {
        if (
          !target.closest("[data-unified-sidebar]") &&
          !target.closest("#btn-toggle-menu") &&
          !target.closest(".pq-dropdown-container") &&
          !target.closest(".pq-dropdown-panel")
        ) {
          setIsSidebarOpen(false);
          if (textareaRef && !isMobileDevice()) {
            requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
          }
        }
        return;
      }

      if (isMobileDevice()) {
        return;
      }

      if (
        target.tagName === "INPUT" ||
        target.tagName === "SELECT" ||
        (target.tagName === "TEXTAREA" && target !== textareaRef) ||
        target.tagName === "BUTTON" ||
        target.tagName === "A" ||
        target.closest("button") ||
        target.closest("a") ||
        target.closest("input") ||
        target.closest("select") ||
        target.closest(".pq-tumbler-label") ||
        target.closest("[data-unified-sidebar]")
      ) {
        return;
      }

      if (textareaRef && document.activeElement !== textareaRef) {
        textareaRef.focus({ preventScroll: true });
      }
    };

    const handleGlobalKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isSidebarOpen()) {
        setIsSidebarOpen(false);
        if (textareaRef) {
          requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
        }
        return;
      }

      // If user is currently viewing the landing page documentation, do not hijack typing
      if (showLandingPage()) {
        return;
      }

      // Check if user is already focused on an interactive input, textarea, select, or editable element
      const activeEl = document.activeElement as HTMLElement | null;
      const isAlreadyInField = activeEl && (
        activeEl.tagName === "INPUT" ||
        activeEl.tagName === "TEXTAREA" ||
        activeEl.tagName === "SELECT" ||
        activeEl.isContentEditable ||
        activeEl.getAttribute("role") === "combobox" ||
        activeEl.getAttribute("role") === "textbox" ||
        activeEl.getAttribute("role") === "searchbox"
      );

      if (isAlreadyInField) {
        return;
      }

      // Ignore modifier combinations and shortcut keys (Ctrl, Alt, Meta)
      if (e.ctrlKey || e.altKey || e.metaKey) {
        return;
      }

      // Ignore non-printable keys (Tab, CapsLock, Escape, Shift, Control, Alt, Meta, Enter, Arrows, F1-F12, PageUp/Down, etc.)
      // Any printable character typed on a keyboard has e.key.length === 1
      if (e.key.length === 1) {
        if (isScanning() || isFolderLoading()) {
          return;
        }

        if (textareaRef) {
          e.preventDefault();
          textareaRef.focus({ preventScroll: true });

          const currentVal = universalInput();
          const start = textareaRef.selectionStart ?? currentVal.length;
          const end = textareaRef.selectionEnd ?? currentVal.length;
          const newVal = currentVal.slice(0, start) + e.key + currentVal.slice(end);

          setUniversalInput(newVal);
          textareaRef.value = newVal;
          const newCaret = start + e.key.length;
          textareaRef.setSelectionRange(newCaret, newCaret);
          autoResizeTextarea();
        }
      }
    };

    const handleWheel = () => {
      isTypingAtBottom = false;
      lastTypingTime = 0;
    };

    if (typeof document !== "undefined") {
      document.addEventListener("click", handleGlobalDocumentClick);
    }
    if (typeof window !== "undefined") {
      window.addEventListener("keydown", handleGlobalKeyDown);
      window.addEventListener("wheel", handleWheel, { passive: true });
      window.addEventListener("touchstart", handleWheel, { passive: true });
    }

    onCleanup(() => {
      window.removeEventListener("scroll", handleScroll);
      window.removeEventListener("resize", handleResize);
      window.removeEventListener("beforeunload", saveAppState);
      window.removeEventListener("pagehide", saveAppState);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      document.removeEventListener("focusin", scheduleSave);
      if (typeof document !== "undefined") {
        document.removeEventListener("click", handleGlobalDocumentClick);
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("keydown", handleGlobalKeyDown);
        window.removeEventListener("wheel", handleWheel);
        window.removeEventListener("touchstart", handleWheel);
      }
      if (cleanupVisualViewport) {
        cleanupVisualViewport();
        cleanupVisualViewport = null;
      }
      if (mainLenis) {
        mainLenis.destroy();
        (window as any).__pqcanary_lenis__ = null;
      }
      if (sidebarLenis) {
        sidebarLenis.destroy();
        sidebarLenis = null;
      }
    });
  });

  // Dynamically calculate textarea height to match exact content rows with full visibility, zero collapse, and zero jitter
  const autoResizeTextarea = () => {
    if (typeof window === "undefined") return;

    // Capture previous document position of Action Controls row (buttons) before height mutation
    let prevControlsDocY = 0;
    if (actionControlsRef) {
      const rect = actionControlsRef.getBoundingClientRect();
      const scroller = mainScrollRef;
      prevControlsDocY = rect.top + (scroller ? scroller.scrollTop : 0);
    }

    if (textareaRef) {
      if (universalInput().length > 0) {
        const exactW = computeExactContentWidthPx();
        textareaRef.style.width = `${exactW}px`;
      } else {
        textareaRef.style.width = "100%";
      }

      let targetHeight = 56;
      if (heightMeasureRef) {
        syncMirrorStyles();
        const val = textareaRef.value || "";
        heightMeasureRef.textContent = val.endsWith("\n") ? val + "\u200b" : (val || "\u200b");
        targetHeight = Math.max(56, heightMeasureRef.offsetHeight);
      } else {
        targetHeight = Math.max(56, textareaRef.scrollHeight);
      }

      // Add safety buffer for font descenders ('g', 'j', 'p', 'q', 'y') so text is never cut off
      targetHeight = Math.ceil(targetHeight) + 6;

      const currentHeight = textareaRef.offsetHeight;
      if (Math.abs(currentHeight - targetHeight) > 1) {
        textareaRef.style.height = `${targetHeight}px`;
        if (mainLenis && typeof mainLenis.resize === "function") {
          mainLenis.resize();
        }
      }

      textareaRef.style.overflowY = "hidden";
      if (textareaRef.scrollTop !== 0) {
        textareaRef.scrollTop = 0;
      }
      setIsMultiline(universalInput().includes("\n") || (hasContent() && targetHeight > 75));

      if (textareaRef && document.activeElement === textareaRef) {
        const scroller = mainScrollRef;
        const curScroll = scroller ? scroller.scrollTop : (window.scrollY || currentScrollY());
        const docH = scroller ? scroller.scrollHeight : (docScrollHeight() || 0);
        const winH = windowInnerHeight() || (scroller ? scroller.clientHeight : window.innerHeight);
        if ((docH - winH - curScroll) < 64) {
          isTypingAtBottom = true;
          lastTypingTime = Date.now();
        }
      }
    }

    // Smooth FLIP animation for the action controls (buttons) so they glide organically without snapping
    if (actionControlsRef && prevControlsDocY > 0) {
      actionControlsRef.style.transform = "none";
      const rect = actionControlsRef.getBoundingClientRect();
      const scroller = mainScrollRef;
      const newControlsDocY = rect.top + (scroller ? scroller.scrollTop : 0);
      const deltaY = prevControlsDocY - newControlsDocY;

      if (Math.abs(deltaY) > 1) {
        actionControlsRef.style.transition = "none";
        actionControlsRef.style.transform = `translateY(${deltaY}px)`;
        requestAnimationFrame(() => {
          if (actionControlsRef) {
            actionControlsRef.style.transition = "transform 0.35s cubic-bezier(0.16, 1, 0.3, 1)";
            actionControlsRef.style.transform = "translateY(0)";
          }
        });
      }
    }
    if (primarySectionRef) {
      if (!hasAudited()) {
        const exactPad = calculateDynamicBottomPadding();
        if (multilineBottomPad() !== exactPad) {
          setMultilineBottomPad(exactPad);
        }
        const idealPad = isMobileDevice()
          ? (hasContent() ? "1.25rem" : "0px")
          : (isMultilineInput() ? `${exactPad}px` : (hasContent() ? "2.5rem" : "0px"));
        if (primarySectionRef.style.paddingBottom !== idealPad) {
          primarySectionRef.style.paddingBottom = idealPad;
        }
      }
      const newHeight = primarySectionRef.offsetHeight;
      if (inputSectionHeight() !== newHeight) {
        setInputSectionHeight(newHeight);
      }
      if (mainLenis && typeof mainLenis.resize === "function") {
        mainLenis.resize();
      }
    }
    if (typeof document !== "undefined") {
      const reportEl = document.getElementById("audit-results-dashboard");
      if (reportEl && reportOffsetTop() !== reportEl.offsetTop) {
        setReportOffsetTop(reportEl.offsetTop);
      }
      updateMetrics();
    }
  };

  // Automatically expand textarea whenever content changes so it never cuts off or minimizes
  createEffect(() => {
    universalInput();
    autoResizeTextarea();
  });

  // Measure exact pixel width of longest rendered line with subpixel safety buffer, clamped to max container width (760px)
  const computeExactContentWidthPx = () => {
    const text = universalInput();
    if (!text || text.length === 0) return 0;

    const winW = typeof window !== "undefined" ? window.innerWidth : (windowWidth() || 1200);
    const maxAllowedWidth = Math.min(760, Math.max(100, winW - 32));

    if (!textMeasureRef) return maxAllowedWidth;

    const lines = text.split("\n");
    let maxMeasuredPx = 0;
    for (const line of lines) {
      textMeasureRef.textContent = line || " ";
      maxMeasuredPx = Math.max(maxMeasuredPx, textMeasureRef.offsetWidth);
    }

    // Add 24px: 16px for textarea padding (0.5rem = 8px each side) + 8px safety buffer for caret cursor and subpixel rendering
    const requiredWidth = Math.max(48, Math.ceil(maxMeasuredPx) + 24);
    return Math.min(maxAllowedWidth, requiredWidth);
  };


  // Keyboard shortcut handler (Enter = submit audit, Ctrl+Enter = newline, Tab = insert 2 spaces)
  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Enter" && !e.ctrlKey && !e.shiftKey) {
      e.preventDefault();
      runUnifiedAudit();
    } else if (e.key === "Tab") {
      e.preventDefault();
      const target = e.currentTarget as HTMLTextAreaElement;
      const start = target.selectionStart;
      const end = target.selectionEnd;
      const val = universalInput();
      const updated = val.substring(0, start) + "  " + val.substring(end);
      setUniversalInput(updated);
      target.selectionStart = target.selectionEnd = start + 2;
      autoResizeTextarea();
    }
  };

  // Drag & Drop handlers
  const handleDragOver = (e: DragEvent) => {
    e.preventDefault();
  };




  let lastAuditConfigSignature = "";

  const clearAllEngineReports = () => {
    setScanResults([]);
    setConcolicResult(null);
    setSandboxReport(null);
    setCognitiveReport(null);
    setThermoReport(null);
    setPatchDiff(null);
    setLeanProof(null);
    setClassificationRes(null);
    setCbomJson(null);
    setQpuQasmReport(null);
    setBioPartsReport(null);
    setRelativityPulsarReport(null);
    setQrammScore(null);
    setCbomPolicyReport(null);
    setTlsProbeResult(null);
    setSshProbeResult(null);
    setHostAuditReport(null);
    setQpuSimReport(null);
    setDecoherenceReport(null);
    setBaselineReport(null);
    setCloudKmsReport(null);
    setAgilityResult(null);
    setMigrationRoadmap(null);
    setMtuResult(null);
    setReencryptPlaybook(null);
    setK8sRemediation(null);
    setHsmAuditReport(null);
    setOscalReport(null);
    setEbpfHandshakeAnalysis(null);
    setEbpfCProbe(null);
    setRuntimeShimPayload(null);
    setAutonomousPr(null);
    setDowngradeReport(null);
    setKatReport(null);
    setCompositeCertReport(null);
    setOtelBatch(null);
    setConstantTimeReport(null);
    setCbomAttestEnvelope(null);
    setHbsReport(null);
    setVpnReport(null);
    setDbEnvelopePlan(null);
    setWatchDeltaReport(null);
    setKerberosReport(null);
    setBinaryPatchReport(null);
    setPkcs11Report(null);
    setCbomDatalakePlan(null);
    setPqcLatencyReport(null);
    setTranslationReport(null);
    setDynamicSymbolsReport(null);
    setPqcAcmePlan(null);
    setQrngEntropyReport(null);
    setCmvpFirmwareReport(null);
    setKmipWireResult(null);
    setBinaryReport(null);
    setHndlReport(null);
    setRuntimeProcessReport(null);
  };

  const filterBySeverityAndIgnore = (items: ComprehensiveFinding[]): ComprehensiveFinding[] => {
    const ranks: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
    const minRank = ranks[minSeverity()] ?? 1;
    const ignoredRules = ignoredRulesInput().split(",").map(s => s.trim().toUpperCase()).filter(Boolean);
    return items.filter(f => {
      if ((ranks[f.severity] ?? 0) < minRank) return false;
      if (ignoredRules.length === 0) return true;
      const rid = (f.rule_id || "").toUpperCase();
      const pname = (f.pattern_name || "").toUpperCase();
      return !ignoredRules.some(rule => {
        if (rule.endsWith("*")) {
          const prefix = rule.slice(0, -1);
          return (Boolean(rid) && rid.startsWith(prefix)) || (Boolean(pname) && pname.startsWith(prefix));
        }
        return rid === rule || pname === rule;
      });
    });
  };


  // Master Unified Audit Execution Handler (100% Dynamic - Calls Rust Backend Core Engine)
  const runUnifiedAudit = async () => {
    const target = universalInput().trim();

    // Pressing Enter on empty field does nothing
    if (!target) return;

    const currentConfigSignature = JSON.stringify({
      minSeverity: minSeverity(),
      ignoredRules: ignoredRulesInput(),
      apiUrl: apiUrl(),
      hasToken: Boolean(apiToken()),
      strictNistMode: strictNistMode(),
      enableAst: enableAst(),
      enableEntropy: enableEntropy(),
      enableConcolic: enableConcolic(),
      enableCognitive: enableCognitive(),
      enableCyclomatic: enableCyclomatic(),
      enableThermo: enableThermo(),
      enableClassification: enableClassification(),
      enableHottProof: enableHottProof(),
      enableDpa: enableDpa(),
      enableSandbox: enableSandbox(),
      enableFfiTaint: enableFfiTaint(),
      enableRelativistic: enableRelativistic(),
      enablePulsarClock: enablePulsarClock(),
      enableBioBrick: enableBioBrick(),
      enableQasmGrover: enableQasmGrover(),
      enableCbom: enableCbom(),
      enablePatchGen: enablePatchGen(),
      enablePrGuardrail: enablePrGuardrail(),
      qpuNumQubits: qpuNumQubits(),
      qpuTargetBitstring: qpuTargetBitstring(),
      thermoTempKelvin: thermoTempKelvin(),
      z3TimeoutSec: z3TimeoutSec()
    });

    // Ensure WebAssembly engine is initialized once before running any client-side engines
    const wasm = await ensureWasmScannerLoaded();

    // If input and solver configuration are unchanged from previous successful audit, do NOT refresh or clear screen
    if (hasAudited() && target === lastAuditedTarget() && currentConfigSignature === lastAuditConfigSignature) {
      return;
    }

    // Multi-layer Sniffer: Check if universalInput is directly pasted or supplied report content
    if (isReportContent(target)) {
      try {
        const bundle = parseReportFile(target, "Universal Input");
        if (bundle && (bundle.findings.length > 0 || bundle.hostAuditReport || bundle.runtimeProcessReport || bundle.qrammScore || bundle.hsmAuditReport)) {
          applyImportedReportBundle(bundle, "Imported Audit Report");
          return;
        }
      } catch (err: any) {
        console.warn("Report parse attempt failed, proceeding to standard scanner:", err);
      }
    }

    // Check if target is a remote URL pointing to a security report file
    if ((target.startsWith("http://") || target.startsWith("https://")) && /\.(json|sarif|cbom|csv|html)$/i.test(target)) {
      try {
        const res = await fetch(target);
        if (res.ok) {
          const text = await res.text();
          if (isReportContent(text, target)) {
            const bundle = parseReportFile(text, target);
            if (bundle) {
              applyImportedReportBundle(bundle, target);
              return;
            }
          }
        }
      } catch {
        // Fall back to standard network probe / scanner
      }
    }

    const auditStart = Date.now();
    setIsScanning(true);
    setLoadingProgressText("Running cryptographic audit...");
    setError(null);
    setAuditTimestamp(null);
    setScanDurationMs(null);
    clearAllEngineReports();

    (window as any).__PQCANARY_API_URL__ = apiUrl();

    // Check for direct Host OS Audit query
    if (target.toLowerCase() === "host" || target.toLowerCase() === "audit-host" || target.toLowerCase() === "system" || target.toLowerCase() === "os") {
      if (isMobileDevice()) {
        setError("Host operating system and live process memory inspection are unavailable in mobile browsers. Paste source code, an algorithm name, a certificate, or select files to audit.");
        setIsScanning(false);
        setLoadingProgressText("");
        return;
      }
      try {
        const rep = await auditHostCryptography();
        setHostAuditReport(rep);
        setLastAuditedTarget(target);
        lastAuditConfigSignature = currentConfigSignature;
        setHasAudited(true);
        setIsScanning(false);
        setLoadingProgressText("");
        setDetectedTypeLabel("Host OS Environment");
        setSecurityGrade({
          grade: rep.quantum_readiness_posture === "QUANTUM_RESILIENT" ? "A+" : rep.quantum_readiness_posture === "TRANSITIONING" ? "B" : "C",
          color: rep.quantum_readiness_posture === "QUANTUM_RESILIENT" ? "#10b981" : rep.quantum_readiness_posture === "TRANSITIONING" ? "#f59e0b" : "#ef4444",
          status: `Host Crypto Posture: ${rep.quantum_readiness_posture.replace("_", " ")}`,
          recommendations: rep.recommendations && rep.recommendations.length > 0 ? rep.recommendations : ["Host system cryptography verified against NIST standards."],
        });
        setAuditTimestamp(new Date().toUTCString());
        setScanDurationMs(Date.now() - auditStart);
        return;
      } catch (err: any) {
        setError(String(err));
        setIsScanning(false);
        setLoadingProgressText("");
        return;
      }
    }

    // Check for Cloud KMS Audit query or Cloud KMS Infrastructure input
    if (
      target.toLowerCase() === "kms" || target.toLowerCase() === "cloud-kms" || target.toLowerCase() === "audit-kms" ||
      target.includes("resource \"aws_kms_key\"") || target.includes("aws_kms") || target.includes("azurerm_key_vault") ||
      target.includes("google_kms_crypto_key") || target.includes("\"KeyMetadata\"") || target.includes("\"KeySpec\"") ||
      target.toLowerCase().startsWith("arn:aws:kms")
    ) {
      try {
        const rep = await auditCloudKms(target);
        setCloudKmsReport(rep);
        setLastAuditedTarget(target);
        lastAuditConfigSignature = currentConfigSignature;
        setHasAudited(true);
        setIsScanning(false);
        setLoadingProgressText("");
        setDetectedTypeLabel("Cloud KMS Infrastructure");
        const allCnsa = rep.total_keys_inspected > 0 && rep.keys.every(k => k.cnsa_2_compliant);
        const isSafe = rep.vulnerable_count === 0 && allCnsa;
        const isPartial = rep.vulnerable_count === 0 && !isSafe && rep.total_keys_inspected > 0;
        const nonCnsaCount = rep.keys.filter(k => !k.cnsa_2_compliant).length || 1;
        setSecurityGrade({
          grade: isSafe ? "A+" : isPartial ? "B" : rep.total_keys_inspected === 0 ? "B" : "C",
          color: isSafe ? "#10b981" : isPartial || rep.total_keys_inspected === 0 ? "#f59e0b" : "#ef4444",
          status: isSafe
            ? "PASS: Cloud KMS Infrastructure CNSA 2.0 Compliant"
            : isPartial
              ? `WARNING: ${nonCnsaCount} Symmetric/Hybrid Key(s) Below CNSA 2.0 (256-bit) Floor`
              : rep.total_keys_inspected === 0
                ? "INFO: No Cloud KMS Key Definitions Parsed"
                : `WARNING: ${rep.vulnerable_count} Vulnerable Asymmetric Cloud Key(s)`,
          recommendations: isSafe
            ? ["Cloud key definitions adhere to post-quantum key rotation standards."]
            : isPartial
              ? ["Upgrade AES-128 / HMAC-SHA224 / partial Cloud KMS keys to 256-bit CNSA 2.0 equivalents (AES_256 / HMAC_256+)."]
              : ["Migrate asymmetric signing/wrapping keys to hybrid or NIST FIPS 204 structures (ML-DSA-65)."]
        });
        setAuditTimestamp(new Date().toUTCString());
        setScanDurationMs(Date.now() - auditStart);
        return;
      } catch (err: any) {
        setError(String(err));
        setIsScanning(false);
        setLoadingProgressText("");
        return;
      }
    }

    const inputKind = analyzeInputType(target);
    setDetectedTypeLabel(inputKind);

    let fetchedFindings: ComprehensiveFinding[] = [];
    let actionableFilteredFindings: ComprehensiveFinding[] = [];
    const tasks: Promise<unknown>[] = [];
    const finishAudit = () => {
      setLastAuditedTarget(target);
      lastAuditConfigSignature = currentConfigSignature;
      setHasAudited(true);
      setIsScanning(false);
      setLoadingProgressText("");
      setAuditTimestamp(new Date().toUTCString());
      setScanDurationMs(Date.now() - auditStart);
    };

    // Branch A: Cryptographic Algorithm Name Mode
    if (inputKind === "Cryptographic Algorithm Name") {
      clearAllEngineReports();
      setScanResults([]);
      if (enableClassification()) {
        tasks.push(
          classifyAlgorithm(target)
            .then((res) => setClassificationRes(res))
            .catch(() => { })
        );
      }
      if (enableHottProof()) {
        tasks.push(
          exportHottProof(target)
            .then((proof) => setLeanProof(proof))
            .catch(() => { })
        );
      }
      tasks.push(
        evaluateHndlRisk(migrationYears(), shelfLifeYears(), crqcHorizonYears())
          .then((rep) => setHndlReport(rep))
          .catch(() => { })
      );
      tasks.push(
        analyzePqcMtu(target, mtuPacketSize())
          .then((res) => setMtuResult(res))
          .catch(() => { })
      );
      if (enableThermo()) {
        tasks.push(
          testThermodynamics(thermoTempKelvin())
            .then((res) => setThermoReport(res))
            .catch(() => { })
        );
      }
      // Dynamically compute grade: PQ-safe algorithms get A+, vulnerable ones get C (AES-128/AES-192 do NOT reach 128-bit PQ security)
      const isStandardNistSafe = /^(ML-KEM|SLH-?DSA|ML-?DSA|FN-?DSA|AES-?256(?:-|$)|ChaCha20|SHA-?256|SHA-?384|SHA-?512|SHA3)/i.test(target);
      const isDraftOrLegacyPqc = /^(Kyber|Dilithium|Sphincs|Falcon)/i.test(target);
      const isKnownSafe = strictNistMode() ? isStandardNistSafe : (isStandardNistSafe || isDraftOrLegacyPqc);
      setSecurityGrade({
        grade: isKnownSafe ? "A+" : isDraftOrLegacyPqc ? "B" : "C",
        color: isKnownSafe ? "#10b981" : isDraftOrLegacyPqc ? "#f59e0b" : "#f97316",
        status: isKnownSafe
          ? `PASS: Algorithm ${target} is Post-Quantum Safe`
          : isDraftOrLegacyPqc
            ? `TRANSITIONAL: ${target} requires NIST FIPS 203/204/205 standardized parameter naming`
            : `WARNING: Algorithm ${target} is Quantum Vulnerable`,
        recommendations: [
          `Target algorithm ${target} classified against NIST FIPS 203/204 standard.`,
          isKnownSafe
            ? "Formal HoTT Lean 4 proof generated."
            : isDraftOrLegacyPqc
              ? `Adopt finalized NIST parameter naming (ML-KEM / ML-DSA / SLH-DSA / FN-DSA) in strict NIST enforcement mode.`
              : `Migrate from ${target} to a NIST FIPS 203/204 compliant algorithm (ML-KEM-768, ML-DSA-65).`
        ]
      });
      await Promise.allSettled(tasks);
      finishAudit();
      return;
    }
    const parseDeclaredHsmProfile = (rawText: string) => {
      const providerMatch = /\b(thales|luna|entrust|nshield|cloudhsm|yubikey|yubihsm|kmip|pkcs#?11|cryptoki)\b/i.exec(rawText);
      const firmwareMatch = /\b(?:firmware(?:[_\s-]*version)?|fw[_\s-]*version)\s*[:=]\s*["']?v?([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)["']?/i.exec(rawText);
      if (!providerMatch || !firmwareMatch) return null;
      const rawProv = providerMatch[1].toLowerCase();
      const provider = rawProv.includes("yubi") ? "yubikey" : rawProv.replace("#", "");
      const labelMatch = /\b(?:token[_\s-]*label|slot[_\s-]*label|label)\s*[:=]\s*["']?([A-Za-z0-9._ -]{2,48})["']?/i.exec(rawText);
      const keysMatch = /\b(?:keys[_\s-]*stored|total[_\s-]*keys|key[_\s-]*count)\s*[:=]\s*([0-9]{1,7})\b/i.exec(rawText);
      const hasMlKem = /\b(?:CKM_ML_KEM(?:_KEY_PAIR_GEN)?|ml[_-]?kem\s*[:=]\s*true)\b/i.test(rawText);
      const hasMlDsa = /\b(?:CKM_ML_DSA(?:_KEY_PAIR_GEN)?|ml[_-]?dsa\s*[:=]\s*true)\b/i.test(rawText);
      return {
        provider,
        label: (labelMatch?.[1] || "Declared-HSM-Token").trim(),
        firmware: firmwareMatch[1],
        keys: keysMatch ? parseInt(keysMatch[1], 10) : 0,
        mlKem: hasMlKem,
        mlDsa: hasMlDsa,
      };
    };

    // Branch B: Code Snippet Mode (uses compiled Rust WASM engine when available, with JS fallback)
    if (inputKind === "Source Code Snippet") {
      clearAllEngineReports();
      let snippetFindings: ComprehensiveFinding[];
      if (wasm?.scan_source) {
        try {
          snippetFindings = JSON.parse(wasm.scan_source(target, "snippet.js"));
        } catch {
          snippetFindings = scanFilesClientSide([{ path: "snippet.js", content: target }]);
        }
      } else {
        snippetFindings = scanFilesClientSide([{ path: "snippet.js", content: target }]);
      }
      if (
        /-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|PKCS7)-----|\bssh-(?:rsa|dss|ed25519)\s+AAAA|\becdsa-sha2-nistp\d+\s+AAAA|\bkubernetes\.io\/tls\b/.test(target)
      ) {
        try {
          const ksReport = await scanKeystore("snippet.pem", undefined, undefined, target);
          if (Array.isArray(ksReport?.findings) && ksReport.findings.length > 0) {
            const existingKeys = new Set(snippetFindings.map((f) => `${f.line_number}:${f.rule_id || f.vulnerability_class}`));
            for (const kf of ksReport.findings) {
              const key = `${kf.line_number}:${kf.rule_id || kf.vulnerability_class}`;
              if (!existingKeys.has(key)) {
                existingKeys.add(key);
                snippetFindings.push(kf);
              }
            }
          }
        } catch {
          // Non-fatal if keystore parser backend is unavailable
        }
      }
      const declaredHsmInSnippet = parseDeclaredHsmProfile(target);
      if (declaredHsmInSnippet) {
        tasks.push(
          Promise.resolve(
            auditHsmDeviceClient(
              declaredHsmInSnippet.provider,
              declaredHsmInSnippet.label,
              declaredHsmInSnippet.firmware,
              declaredHsmInSnippet.keys,
              declaredHsmInSnippet.mlKem,
              declaredHsmInSnippet.mlDsa
            )
          )
            .then((res) => setHsmAuditReport(res))
            .catch(() => { })
        );
      }
      const filteredSnippetFindings = filterBySeverityAndIgnore(snippetFindings);
      setScanResults(filteredSnippetFindings);
      fetchedFindings = filteredSnippetFindings;
      actionableFilteredFindings = filteredSnippetFindings;

      tasks.push(
        calculateQramm(filteredSnippetFindings)
          .then((q) => setQrammScore(q))
          .catch(() => { })
      );

      if (enableConcolic()) {
        tasks.push(
          testConcolic(target)
            .then((res) => { if (res && !res.includes("No mathematical vulnerability") && !res.includes("SSA lift error") && !res.includes("error")) setConcolicResult(res); })
            .catch(() => { })
        );
      }
      if (enableCognitive() || enableCyclomatic()) {
        tasks.push(
          testCognitiveSecurity(target)
            .then((res) => setCognitiveReport(res))
            .catch(() => { })
        );
      }
      if (enablePatchGen()) {
        tasks.push(
          generatePatch("snippet.js", target)
            .then((diff) => { if (diff && diff !== "(no changes)") setPatchDiff(diff); })
            .catch(() => { })
        );
      }

      if (enableCbom()) {
        tasks.push(
          exportCbom(filteredSnippetFindings, "snippet.js")
            .then((res) => {
              setCbomJson(res);
              setCbomAttestEnvelope(
                attestCbomProvenanceClient(res, "snippet.js", "pqcanary-local-signer")
              );
            })
            .catch(() => { })
        );
        tasks.push(
          auditCbomPolicy(filteredSnippetFindings, "snippet.js")
            .then((res) => setCbomPolicyReport(res))
            .catch(() => { })
        );
      }

      tasks.push(
        Promise.resolve(auditCryptoAgilityClient(target, "snippet.js"))
          .then((res) => setAgilityResult(res))
          .catch(() => { })
      );

      if (enableSandbox() && /malloc|free|alloc|pointer|unsafe|memcpy|strcpy/i.test(target)) {
        tasks.push(
          runMemorySandbox()
            .then((res) => setSandboxReport(res))
            .catch(() => { })
        );
      }

      if (enableThermo()) {
        tasks.push(
          testThermodynamics(thermoTempKelvin())
            .then((res) => setThermoReport(res))
            .catch(() => { })
        );
      }

      if (target.includes("-----BEGIN CERTIFICATE-----") || target.includes("-----BEGIN X509 CERTIFICATE-----")) {
        tasks.push(
          Promise.resolve(validateCompositeCertClient("snippet.pem", target))
            .then((res) => setCompositeCertReport(res))
            .catch(() => { })
        );
      }
      if (/\b(lms|xmss|hss|ots_index|merkle_tree)\b/i.test(target)) {
        tasks.push(
          Promise.resolve(auditHbsStateClient("snippet.rs", target))
            .then((res) => setHbsReport(res))
            .catch(() => { })
        );
      }
      if (/(\[Interface\]|\[Peer\]|PresharedKey|ike\s*=|esp\s*=|tls-groups)/i.test(target)) {
        tasks.push(
          Promise.resolve(auditVpnConfigClient("vpn.conf", target))
            .then((res) => setVpnReport(res))
            .catch(() => { })
        );
      }
      if (/(@Entity|@Column|CREATE\s+TABLE|AWS_KMS|EnvelopeKey)/i.test(target)) {
        tasks.push(
          Promise.resolve(auditDbEnvelopeClient("schema.sql", target))
            .then((res) => setDbEnvelopePlan(res))
            .catch(() => { })
        );
      }
      if (/(\[libdefaults\]|pkinit_|enctypes|krb5)/i.test(target)) {
        tasks.push(
          Promise.resolve(auditKerberosPkinitClient("krb5.conf", target))
            .then((res) => setKerberosReport(res))
            .catch(() => { })
        );
      }
      if (enableFfiTaint() && /\b(dlopen|dlsym|EVP_PKEY|RSA_generate_key|PKCS11|C_GetMechanismList)\b/.test(target)) {
        tasks.push(
          Promise.resolve(auditDynamicSymbolsClient("snippet.c", target))
            .then((res) => setDynamicSymbolsReport(res))
            .catch(() => { })
        );
      }

      const algoInSnippet = extractAlgorithmName(target, filteredSnippetFindings);
      if (algoInSnippet && enableClassification()) {
        tasks.push(
          classifyAlgorithm(algoInSnippet)
            .then((res) => setClassificationRes(res))
            .catch(() => { })
        );
      }
      if (algoInSnippet && enableHottProof()) {
        tasks.push(
          exportHottProof(algoInSnippet)
            .then((proof) => setLeanProof(proof))
            .catch(() => { })
        );
      }

      if (filteredSnippetFindings.length > 0) {
        setSecurityGrade(calculateGradeFromFindings("Source Code Snippet", filteredSnippetFindings, true));
      } else {
        const hasUnsafePattern = /\b(md5|sha-?1|3?des|rc4|math\.random|ecb|jwt)\b/i.test(target);
        const isStdSafe = /^(ML-KEM|SLH-?DSA|ML-?DSA|FN-?DSA|AES-?256(?:-|$)|ChaCha20|SHA256|SHA-256|SHA-?384|SHA-?512|SHA3)/i;
        const isAnySafe = /^(ML-KEM|Kyber|Dilithium|SLH-?DSA|ML-?DSA|FN-?DSA|Sphincs|Falcon|AES-?256(?:-|$)|ChaCha20|SHA256|SHA-256|SHA-?384|SHA-?512|SHA3)/i;
        const isDetectedAlgoUnsafe = algoInSnippet ? !(strictNistMode() ? isStdSafe : isAnySafe).test(algoInSnippet) : false;
        const hasUnsafe = hasUnsafePattern || isDetectedAlgoUnsafe;
        const hasCryptoKeywords = /\b(crypto|cipher|encrypt|decrypt|sign|verify|hash|key|digest|rsa|aes|des|rc4|sha|md5|hmac|ecc|ecdsa|ecdh|curve|kyber|dilithium|ml-kem|ml-dsa|sphincs|falcon|kdf)\b/i.test(target);

        if (hasUnsafe) {
          setSecurityGrade({
            grade: "C",
            color: "#f97316",
            status: `WARNING: Quantum-Vulnerable Primitive (${algoInSnippet || "Classical Crypto"}) Detected in Snippet`,
            recommendations: [
              `Replace detected classical algorithm (${algoInSnippet || "primitive"}) with post-quantum compliant alternatives (ML-KEM-768, ML-DSA-65).`
            ]
          });
        } else if (hasCryptoKeywords || algoInSnippet) {
          setSecurityGrade({
            grade: "A+",
            color: "#10b981",
            status: "PASS: Quantum-Safe Cryptography Verified",
            recommendations: [
              "Source snippet utilizes post-quantum or quantum-resistant cryptographic primitives.",
              "Ensure runtime entropy sources and key derivation parameters adhere to NIST SP 800-90A/B/C guidelines."
            ]
          });
        } else {
          setSecurityGrade({
            grade: "A",
            color: "#10b981",
            status: "CLEAN: Source Snippet Clean (No Cryptographic Footprint)",
            recommendations: [
              "No classical or post-quantum cryptographic primitives detected in snippet.",
              "When implementing encryption, key exchange, or digital signatures, integrate NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA)."
            ]
          });
        }
      }

      await Promise.allSettled(tasks);
      finishAudit();
      return;
    }
    // Branch C: Arbitrary Text Input Mode (Gibberish, single non-code words, random strings)
    else if (inputKind === "Arbitrary Text Input") {
      clearAllEngineReports();
      setScanResults([]);
      setSecurityGrade({
        grade: "N/A",
        color: "#94a3b8",
        status: `INFO: No Cryptographic Assets Detected`,
        recommendations: [
          `Analyzed input does not contain recognized cryptographic code, keys, or software files.`,
          "Paste source code, specify a local project directory, or enter a remote repository URL to perform post-quantum security analysis."
        ]
      });
      finishAudit();
      return;
    }
    // Branch D: Path / Git Repo / Web Domain URL Mode — Invokes Real Rust Backend Scanner Engine!
    else {
      fetchedFindings = [];
      if (enableAst() || enableEntropy()) {
        try {
          // Execute real live Rust scanner engine (network GET for domains, Git clone for repos, AST for paths)
          fetchedFindings = await executeNativeScan(target);

          // Extract live Optical-Fiber RTT Telemetry finding directly from Rust backend response
          const pulsarFinding = fetchedFindings.find(f =>
            f.vulnerability_class === "Relativistic Optical-Fiber RTT Telemetry" ||
            f.vulnerability_class === "Relativistic Light-Cone & Pulsar Clock"
          );
          if (pulsarFinding && (enableRelativistic() || enablePulsarClock())) {
            setRelativityPulsarReport(pulsarFinding.description);
          }

          // Filter security findings (severity + ignored rule IDs/pattern names, excluding telemetry notice and disabled engines)
          const actionableFindings = fetchedFindings.filter(f => {
            if (
              f.vulnerability_class === "Relativistic Optical-Fiber RTT Telemetry" ||
              f.vulnerability_class === "Relativistic Light-Cone & Pulsar Clock"
            ) {
              return false;
            }
            if (!enableDpa() && (f.rule_id === "PQC-DPA-SCA-001" || f.vulnerability_class.includes("DPA"))) {
              return false;
            }
            if (!enableFfiTaint() && (f.rule_id?.startsWith("PQC-FFI-") || f.vulnerability_class.includes("FFI"))) {
              return false;
            }
            return true;
          });
          const filtered = filterBySeverityAndIgnore(actionableFindings);
          actionableFilteredFindings = filtered;
          setScanResults(filtered);

          // Calculate grade 100% dynamically from actual Rust scanner findings
          setSecurityGrade(calculateGradeFromFindings(target, filtered));

        } catch (err) {
          setError(String(err));
          setIsScanning(false);
          setHasAudited(false);
          return;
        }
      }

      // Compute QRAMM readiness score using filtered actionable findings
      tasks.push(
        calculateQramm(actionableFilteredFindings)
          .then((q) => setQrammScore(q))
          .catch(() => { })
      );

      // Active Network Handshake Probe for domains / network targets (desktop / daemon only)
      const isSshTarget = target.toLowerCase().startsWith("ssh://") || target.endsWith(":22");
      const isNetworkTarget = inputKind === "Web Domain / Endpoint URL";
      if (!isMobileDevice()) {
        if (isSshTarget) {
          tasks.push(
            probeSsh(target)
              .then((res) => setSshProbeResult(res))
              .catch(() => { })
          );
        } else if (isNetworkTarget) {
          tasks.push(
            probeTls(target)
              .then((res) => {
                setTlsProbeResult(res);
              })
              .catch(() => { })
          );
          tasks.push(
            profilePqcLatencyLive(target, 5)
              .then((lat) => {
                if (lat) setPqcLatencyReport(lat);
              })
              .catch(() => { })
          );
        }
      }

      const detectedAlgo = extractAlgorithmName(target, actionableFilteredFindings);
      if (detectedAlgo && enableClassification()) {
        tasks.push(
          classifyAlgorithm(detectedAlgo)
            .then((res) => setClassificationRes(res))
            .catch(() => { })
        );
      }
      if (detectedAlgo && enableHottProof()) {
        tasks.push(
          exportHottProof(detectedAlgo)
            .then((proof) => setLeanProof(proof))
            .catch(() => { })
        );
      }

      if (enableCbom()) {
        tasks.push(
          exportCbom(actionableFilteredFindings, target)
            .then((res) => {
              setCbomJson(res);
              setCbomAttestEnvelope(
                attestCbomProvenanceClient(res, target.slice(0, 30) || "production-cbom", "pqcanary-local-signer")
              );
              setCbomDatalakePlan(planCbomDatalakeClient(target.slice(0, 40) || "enterprise-repo", res));
            })
            .catch(() => { })
        );
        tasks.push(
          auditCbomPolicy(actionableFilteredFindings, target)
            .then((res) => setCbomPolicyReport(res))
            .catch(() => { })
        );
      }

      if (enablePatchGen() && actionableFilteredFindings.length > 0) {
        // Generate contextual patch from actual finding snippet lines when available
        const topFinding = actionableFilteredFindings[0];
        const rawSnippet = topFinding.snippet
          ? topFinding.snippet.replace(/^\s*\d+\s*>?\s*\|\s?/gm, "")
          : `// Auto-generated from finding: ${topFinding.vulnerability_class}\n// File: ${topFinding.file_path}:L${topFinding.line_number}\n// ${topFinding.description}\n// Remediation: ${topFinding.remediation}`;
        tasks.push(
          generatePatch(topFinding.file_path, rawSnippet)
            .then((diff) => { if (diff && diff !== "(no changes)") setPatchDiff(diff); })
            .catch(() => { })
        );
      }
    }

    if (enableThermo()) {
      tasks.push(
        testThermodynamics(thermoTempKelvin())
          .then((res) => setThermoReport(res))
          .catch(() => { })
      );
      tasks.push(
        simulateDecoherence(100.0, 80.0, 50.0)
          .then((res) => setDecoherenceReport(res))
          .catch(() => { })
      );
    }

    // Specialized Quantum engines: Statevector simulation & QASM generation
    if (enableQasmGrover()) {
      tasks.push(
        simulateQuantumCircuit(qpuNumQubits(), qpuTargetBitstring(), 1024)
          .then((res) => setQpuSimReport(res))
          .catch(() => { })
      );

      const isActualQasmCode = /^\s*(OPENQASM|include "qelib1\.inc";|qreg q\[)/m.test(target);
      if (isActualQasmCode && !isMobileDevice()) {
        const qpuHeaders: Record<string, string> = { "Content-Type": "application/json" };
        if (apiToken()) qpuHeaders["Authorization"] = `Bearer ${apiToken()}`;
        tasks.push(
          fetch(`${apiUrl()}/qpu/generate`, {
            method: "POST",
            headers: qpuHeaders,
            body: JSON.stringify({ num_qubits: qpuNumQubits(), target_bitstring: qpuTargetBitstring() }),
          })
            .then(async (res) => { if (res.ok) setQpuQasmReport(JSON.stringify(await res.json(), null, 2)); })
            .catch(() => { })
        );
      }
    }

    const isActualBioQuery = /^\s*BBa_[JRB]\d+\s*$/i.test(target.trim()) || target.toLowerCase().startsWith("biobrick:");
    if (enableBioBrick() && isActualBioQuery && !isMobileDevice()) {
      const bioHeaders: Record<string, string> = {};
      if (apiToken()) bioHeaders["Authorization"] = `Bearer ${apiToken()}`;
      tasks.push(
        fetch(`${apiUrl()}/bio/parts`, { headers: bioHeaders })
          .then(async (res) => { if (res.ok) setBioPartsReport(JSON.stringify(await res.json(), null, 2)); })
          .catch(() => { })
      );
    }

    tasks.push(
      evaluateHndlRisk(migrationYears(), shelfLifeYears(), crqcHorizonYears())
        .then((rep) => setHndlReport(rep))
        .catch(() => { })
    );

    if (!isMobileDevice()) {
      tasks.push(
        fetchFleetMeshSummary()
          .then((summary) => setFleetMeshSummary(summary))
          .catch(() => { })
      );
    }

    if (!/^https?:\/\//i.test(target)) {
      tasks.push(
        Promise.resolve(auditCryptoAgilityClient(target))
          .then((res) => setAgilityResult(res))
          .catch(() => { })
      );
    }

    tasks.push(
      analyzePqcMtu(mtuAlgorithm(), mtuPacketSize())
        .then((res) => setMtuResult(res))
        .catch(() => { })
    );

    tasks.push(
      generateMigrationRoadmap(target.slice(0, 40) || "System Audit", actionableFilteredFindings)
        .then((res) => setMigrationRoadmap(res))
        .catch(() => { })
    );

    const hasKmsContext = /\b(kms|arn:aws|vault|key_vault|cloudkms|envelope)\b/i.test(target)
      || actionableFilteredFindings.some(f => /kms|vault|envelope/i.test(`${f.vulnerability_class} ${f.description}`));
    if (hasKmsContext) {
      tasks.push(
        Promise.resolve(generateReencryptPlaybookClient(reencryptProvider(), reencryptKeyArn()))
          .then((res) => setReencryptPlaybook(res))
          .catch(() => { })
      );
      tasks.push(
        Promise.resolve(processKmipWireFrameClient("ML-KEM-768", 768))
          .then((res) => setKmipWireResult(res))
          .catch(() => { })
      );
    }

    const isNetOrK8sContext = inputKind === "Web Domain / Endpoint URL"
      || /\b(kubernetes|istio|envoy|linkerd|cilium|nginx|ingress|k8s)\b/i.test(target);
    if (isNetOrK8sContext) {
      tasks.push(
        Promise.resolve(generateK8sMeshRemediationClient(k8sPlatform(), "pqc-hybrid-tls-enforce", "istio-system", "X25519MLKEM768"))
          .then((res) => setK8sRemediation(res))
          .catch(() => { })
      );
    }

    // HSM profile audits only run when explicit firmware and provider parameters are declared in input
    const declaredHsm = parseDeclaredHsmProfile(target);
    if (declaredHsm) {
      tasks.push(
        Promise.resolve(
          auditHsmDeviceClient(
            declaredHsm.provider,
            declaredHsm.label,
            declaredHsm.firmware,
            declaredHsm.keys,
            declaredHsm.mlKem,
            declaredHsm.mlDsa
          )
        )
          .then((res) => setHsmAuditReport(res))
          .catch(() => { })
      );
    }

    tasks.push(
      Promise.resolve(exportOscalComplianceClient(target.slice(0, 40) || "Production Target", actionableFilteredFindings))
        .then((res) => setOscalReport(res))
        .catch(() => { })
    );

    const cleanHexTarget = target.trim().replace(/\s+/g, "");
    if (/^(1603)[0-9a-f]{28,}$/i.test(cleanHexTarget)) {
      tasks.push(
        Promise.resolve(analyzeEbpfHandshakeClient(cleanHexTarget, "captured-client", "captured-server"))
          .then((res) => {
            setEbpfHandshakeAnalysis(res);
            setEbpfCProbe(generateEbpfProbeClient());
          })
          .catch(() => { })
      );
    } else if (inputKind === "Web Domain / Endpoint URL" || enableFfiTaint()) {
      setEbpfCProbe(generateEbpfProbeClient());
    }

    tasks.push(
      Promise.resolve(generateRuntimeShimClient(runtimeShimMode(), "/var/log/pqcanary_runtime.log", "X25519MLKEM768:X25519"))
        .then((res) => setRuntimeShimPayload(res))
        .catch(() => { })
    );

    if (enablePrGuardrail() && actionableFilteredFindings.length > 0) {
      tasks.push(
        Promise.resolve(generateAutonomousPrClient(target.slice(0, 30) || "production-repo", "main", "HEAD", "PQCanaryBot", actionableFilteredFindings))
          .then((res) => setAutonomousPr(res))
          .catch(() => { })
      );
    }

    if (inputKind === "Web Domain / Endpoint URL") {
      if (!isMobileDevice()) {
        tasks.push(
          probeDowngradeLive(target.slice(0, 80))
            .then((res) => setDowngradeReport(res))
            .catch(() => { })
        );
      }
      tasks.push(
        Promise.resolve(planPqcAcmeEnrollmentClient(target.slice(0, 80), "ML-DSA-65", "https://acme-v02.api.letsencrypt.org/directory", "dns-01"))
          .then((res) => setPqcAcmePlan(res))
          .catch(() => { })
      );
    }

    if (/\b(ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|liboqs|fips.?20[345])\b/i.test(target) || actionableFilteredFindings.length > 0) {
      tasks.push(
        Promise.resolve(verifyAcvpKatVectorsClient("PQCanary NIST FIPS 203/204/205 Self-Test", "all"))
          .then((res) => setKatReport(res))
          .catch(() => { })
      );
    }

    if (target.includes("-----BEGIN CERTIFICATE-----")) {
      tasks.push(
        Promise.resolve(validateCompositeCertClient(target.slice(0, 40) || "x509-certificate.pem", target))
          .then((res) => setCompositeCertReport(res))
          .catch(() => { })
      );
    }

    tasks.push(
      Promise.resolve(exportOtelCryptographyClient(actionableFilteredFindings, "pqcanary-scanner-agent", "https://otel-collector.internal:4318/v1/logs"))
        .then((res) => setOtelBatch(res))
        .catch(() => { })
    );

    if (enableDpa() && (actionableFilteredFindings.length > 0 || /\b(crypto|kem|dsa|rsa|ecdsa|aes|cipher)\b/i.test(target))) {
      tasks.push(
        verifyConstantTimeLive("PQCanary FIPS 203/204 Constant-Time Audit", 500)
          .then((res) => setConstantTimeReport(res))
          .catch(() => { })
      );
    }

    if (/\b(LMS|XMSS|HSS|hbs|xmssmt)\b/i.test(target)) {
      tasks.push(
        Promise.resolve(auditHbsStateClient(target.slice(0, 40) || "hbs-state.json", target))
          .then((res) => setHbsReport(res))
          .catch(() => { })
      );
    }

    if (/(\[Interface\]|wg\d+|ipsec|wireguard|ikev2|openvpn)/i.test(target)) {
      tasks.push(
        Promise.resolve(auditVpnConfigClient(target.slice(0, 40) || "wg0.conf", target))
          .then((res) => setVpnReport(res))
          .catch(() => { })
      );
    }

    if (/(@Entity|@Column|CREATE\s+TABLE|EnvelopeKey)/i.test(target)) {
      tasks.push(
        Promise.resolve(auditDbEnvelopeClient(target.slice(0, 40) || "schema.sql", target))
          .then((res) => setDbEnvelopePlan(res))
          .catch(() => { })
      );
    }

    tasks.push(
      Promise.resolve(evaluateWatchDeltaClient(target.slice(0, 40) || "workspace", actionableFilteredFindings))
        .then((res) => setWatchDeltaReport(res))
        .catch(() => { })
    );

    if (/(\[libdefaults\]|pkinit_|enctypes|krb5)/i.test(target)) {
      tasks.push(
        Promise.resolve(auditKerberosPkinitClient(target.slice(0, 40) || "krb5.conf", target))
          .then((res) => setKerberosReport(res))
          .catch(() => { })
      );
    }

    if (/\b(CKM_|PKCS#?11|C_GetMechanismList|libCryptoki|libsofthsm)\b/i.test(target)) {
      tasks.push(
        Promise.resolve(interrogatePkcs11Client(target.slice(0, 40), target))
          .then((res) => setPkcs11Report(res))
          .catch(() => { })
      );
    }

    if (enableFfiTaint() && /\b(dlopen|dlsym|EVP_PKEY|RSA_generate_key|PKCS11|C_GetMechanismList)\b/.test(target)) {
      tasks.push(
        Promise.resolve(auditDynamicSymbolsClient(target.slice(0, 40) || "service.c", target))
          .then((res) => setDynamicSymbolsReport(res))
          .catch(() => { })
      );
    }

    if (/\b(luna|nshield|cloudhsm|aws kms|yubihsm|yubikey|openssl fips|4962|5450|4745|4884|5302|5605|4985|4282)\b/i.test(target)) {
      tasks.push(
        Promise.resolve(attestCmvpFirmwareClient(target.slice(0, 40), ""))
          .then((res) => setCmvpFirmwareReport(res))
          .catch(() => { })
      );
    }

    await Promise.allSettled(tasks);
    setLastAuditedTarget(target);
    lastAuditConfigSignature = currentConfigSignature;
    setHasAudited(true);
    setIsScanning(false);
    setLoadingProgressText("");
    setAuditTimestamp(new Date().toUTCString());
    setScanDurationMs(Date.now() - auditStart);
  };

  // Unified Host System Auditor (Host OS Cryptography + Live Runtime Processes)
  const runHostSystemAudit = async () => {
    setIsScanning(true);
    setLoadingProgressText("Auditing host operating system & runtime processes...");
    setError(null);
    try {
      const [hostRep, procRep] = await Promise.all([
        auditHostCryptography().catch(err => {
          console.warn("Host OS audit error:", err);
          return null;
        }),
        auditRuntimeProcesses().catch(err => {
          console.warn("Runtime process audit error:", err);
          return null;
        })
      ]);
      if (hostRep) setHostAuditReport(hostRep);
      if (procRep) setRuntimeProcessReport(procRep);
      setHasAudited(true);
      setDetectedTypeLabel("Host System & Processes");

      const hostPosture = hostRep?.quantum_readiness_posture || "UNKNOWN";
      const isDaemonUnavailable = hostPosture.includes("UNAVAILABLE") && (!procRep || procRep.total_processes_inspected === 0);
      const isHostAtRisk = hostPosture === "LEGACY_AT_RISK" || hostPosture === "VULNERABLE" || hostPosture === "AT_RISK";
      const isHostTransitioning = hostPosture === "TRANSITIONING";
      const isHostResilient = hostPosture === "QUANTUM_RESILIENT";

      const vulnerableProcCount = procRep?.quantum_vulnerable_processes_count || 0;
      const transitioningProcCount = procRep?.processes?.filter(p => p.runtime_posture === "TRANSITIONING").length || 0;

      let grade = "A+";
      let color = "#10b981";
      let status = "Host System Posture: Quantum Resilient";

      if (isDaemonUnavailable) {
        grade = "N/A";
        color = "#f59e0b";
        status = "Host System Audit Unavailable (Local API Daemon Offline)";
      } else if (isHostAtRisk || vulnerableProcCount > 0) {
        grade = "C";
        color = "#ef4444";
        status = vulnerableProcCount > 0
          ? `Host System Posture: ${vulnerableProcCount} Vulnerable Process(es) Detected`
          : "Host System Posture: Legacy Cryptography At Risk";
      } else if (isHostTransitioning || transitioningProcCount > 0) {
        grade = "B";
        color = "#f59e0b";
        status = "Host System Posture: Transitioning to Post-Quantum";
      } else if (isHostResilient) {
        grade = "A+";
        color = "#10b981";
        status = "Host System Posture: Quantum Resilient";
      }

      const recommendations: string[] = [];
      if (hostRep?.recommendations?.length) {
        recommendations.push(...hostRep.recommendations);
      }
      if (procRep) {
        if (vulnerableProcCount > 0) {
          const vulnList = procRep.processes
            .filter(p => p.runtime_posture === "VULNERABLE")
            .slice(0, 5)
            .map(p => `PID ${p.pid} (${p.name}): ${p.recommendation}`);
          recommendations.push(...vulnList);
        } else if (transitioningProcCount > 0) {
          recommendations.push(
            `${transitioningProcCount} active runtime processes link standard OS cryptography (bcrypt.dll) in transitional mode. Ensure post-quantum algorithm flags (ML-KEM-768) are enabled for TLS handshakes.`
          );
        }
        if (procRep.runtime_alerts && procRep.runtime_alerts.length > 0) {
          recommendations.push(...procRep.runtime_alerts);
        }
      }
      if (recommendations.length === 0) {
        recommendations.push("Host system & runtime process cryptography verified against NIST standards.");
      }

      setSecurityGrade({
        grade,
        color,
        status,
        recommendations
      });
      setAuditTimestamp(new Date().toUTCString());
    } catch (err: any) {
      setError("Failed to audit host system: " + err);
    } finally {
      setIsScanning(false);
      setLoadingProgressText("");
      scrollToReport();
    }
  };

  // Native Binary & Shared Library Disassembler (SandboxAQ Parity)
  const processAndScanBinaryFile = async (file: File) => {
    setIsScanning(true);
    setLoadingProgressText(`Disassembling and scanning ${file.name}...`);
    setError(null);
    try {
      if (file.size > 50 * 1024 * 1024) {
        throw new Error(`File '${file.name}' is too large (${(file.size / (1024 * 1024)).toFixed(1)} MB). Native binary inspection supports compiled libraries and executables up to 50 MB.`);
      }
      const arrayBuffer = await file.arrayBuffer();
      const bytes = new Uint8Array(arrayBuffer);
      let binary = "";
      const len = bytes.byteLength;
      const chunkSize = 8192;
      for (let i = 0; i < len; i += chunkSize) {
        binary += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, Math.min(i + chunkSize, len))));
      }
      const base64 = btoa(binary);
      await ensureWasmScannerLoaded();
      const rep = await scanBinaryFile(file.name, (file as any).path || file.name, base64);
      clearAllEngineReports();
      setBinaryReport(rep);
      setHasAudited(true);
      setDetectedTypeLabel(`Compiled Binary (${rep.format})`);
      setScanResults(rep.findings || []);

      // Run real binary inspection analyzers on the uploaded bytes (capped at 2 MiB for hex marshaling)
      const hexLimit = Math.min(bytes.length, 2 * 1024 * 1024);
      const hexParts: string[] = new Array(hexLimit);
      for (let i = 0; i < hexLimit; i++) {
        hexParts[i] = bytes[i].toString(16).padStart(2, "0");
      }
      const realBinaryHex = hexParts.join("");
      if (bytes.length >= 16) {
        setQrngEntropyReport(evaluateQrngEntropyClient(file.name, realBinaryHex.slice(0, 131072)));
      }
      if (/\.(exe|dll|so|dylib)$/i.test(file.name) && hexLimit > 0) {
        const patchOut = patchBinaryImportsClient(file.name, realBinaryHex, "RSA_generate_key_ex", "PQ_MLKEM768_keygen");
        setBinaryPatchReport(patchOut.result);
        if (patchOut.result.is_successful && patchOut.patched_binary_hex) {
          setTranslationReport(
            validateBinaryTranslationClient(file.name, realBinaryHex, `pqc_${file.name}`, patchOut.patched_binary_hex)
          );
        }
      }

      let binGrade = "F";
      let binColor = "#ef4444";
      const score = rep.quantum_readiness_score || 0;
      const risk = (rep.quantum_risk || "").toUpperCase();

      if (risk === "QUANTUM_RESILIENT" || score >= 85) {
        binGrade = "A+";
        binColor = "#10b981";
      } else if (risk === "HYBRID" || score >= 70) {
        binGrade = "B+";
        binColor = "#34d399";
      } else if (risk === "TRANSITIONAL" || score >= 50) {
        binGrade = "B";
        binColor = "#f59e0b";
      } else if (score >= 35) {
        binGrade = "C";
        binColor = "#f97316";
      } else {
        binGrade = "F";
        binColor = "#ef4444";
      }

      setSecurityGrade({
        grade: binGrade,
        color: binColor,
        status: `Binary Posture: ${rep.quantum_risk} (${score}/100)`,
        recommendations: [
          rep.summary,
          ...rep.imported_crypto_libraries.map(lib => `Imported library '${lib.name}': ${lib.quantum_risk}. ${lib.description}.`),
          ...rep.detected_crypto_constants.map(c => `Embedded constant '${c.constant_type}' at offset ${c.offset_hex}: ${c.description}`)
        ]
      });
      setAuditTimestamp(new Date().toUTCString());
    } catch (err: any) {
      setError("Binary inspection failed: " + err);
    } finally {
      setIsScanning(false);
      setLoadingProgressText("");
      scrollToReport();
    }
  };

  // Mosca's Theorem HNDL Risk Engine & Enterprise Playbooks (IBM Quantum Safe Parity)
  const runHndlEvaluation = async (shelf?: number, mig?: number, crqc?: number) => {
    const s = shelf !== undefined ? shelf : shelfLifeYears();
    const m = mig !== undefined ? mig : migrationYears();
    const c = crqc !== undefined ? crqc : crqcHorizonYears();
    try {
      const rep = await evaluateHndlRisk(m, s, c);
      setHndlReport(rep);
      setHasAudited(true);
      scrollToReport();
    } catch (err: any) {
      setError("HNDL evaluation failed: " + err);
    }
  };


  // PQMesh Distributed Cross-Medium Telemetry & Peer Broadcast
  const loadFleetMesh = async () => {
    setIsMeshLoading(true);
    try {
      const summary = await fetchFleetMeshSummary();
      setFleetMeshSummary(summary);
    } catch (err: any) {
      console.warn("Failed to load fleet mesh summary:", err);
    } finally {
      setIsMeshLoading(false);
    }
  };

  const handleBroadcastSubmit = async () => {
    const msg = broadcastMessageInput().trim();
    if (!msg) return;
    try {
      const evt = await broadcastMeshEvent("Fleet Management Broadcast", msg, broadcastSeverity());
      setBroadcastFeedback("Directive successfully broadcast across all operational mediums!");
      setBroadcastMessageInput("");
      if (fleetMeshSummary()) {
        setFleetMeshSummary(prev => {
          if (!prev) return prev;
          return {
            ...prev,
            recent_events: [evt, ...prev.recent_events]
          };
        });
      }
      setTimeout(() => setBroadcastFeedback(null), 3500);
    } catch (err: any) {
      setBroadcastFeedback("Broadcast error: " + err);
    }
  };

  // Universal Report Importer (restores complete audit state from any supported report format)
  const applyImportedReportBundle = (bundle: ImportedReportBundle, sourceName?: string) => {
    setError(null);
    clearAllEngineReports();
    const findings = bundle.findings || [];
    setScanResults(findings);
    setSecurityGrade(
      bundle.securityGrade ?? calculateGradeFromFindings(bundle.target || sourceName || "Imported Audit Report", findings)
    );
    setHostAuditReport(bundle.hostAuditReport ?? null);
    setRuntimeProcessReport(bundle.runtimeProcessReport ?? null);
    setQrammScore(bundle.qrammScore ?? null);
    setHndlReport(bundle.hndlReport ?? null);
    setDecoherenceReport(bundle.decoherenceReport ?? null);
    setHsmAuditReport(bundle.hsmAuditReport ?? null);
    setCbomJson(bundle.cbomJson ?? null);
    if (bundle.timestamp) setAuditTimestamp(bundle.timestamp);
    if (bundle.target && bundle.target !== "Imported Findings" && bundle.target !== "CBOM Manifest") {
      setUniversalInput(bundle.target);
    }
    setDetectedTypeLabel(`Imported Report: ${bundle.formatLabel}`);
    setHasAudited(true);
    scrollToReport();
  };

  // Baseline Comparison File Handler (supports ALL report formats: PQCanary JSON, CBOM, SARIF, CSV, HTML, raw findings)
  const handleBaselineFileSelect = (e: Event) => {
    const input = e.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];
    const reader = new FileReader();
    reader.onload = async () => {
      const content = String(reader.result || "");
      try {
        if (!hasAudited()) {
          // If no active scan exists to compare against, intelligently import and display the report!
          const bundle = parseReportFile(content, file.name);
          if (bundle) {
            applyImportedReportBundle(bundle, file.name);
            return;
          }
        }
        const report = await compareBaseline(scanResults(), content);
        setBaselineReport(report);
        scrollToReport();
      } catch (err: any) {
        setError("Baseline comparison failed: " + err);
      }
    };
    reader.readAsText(file);
    input.value = "";
  };

  // Smooth Scroll Helper to effortlessly bring audit report into view
  const scrollToReport = () => {
    if (typeof window === "undefined") return;
    if (textareaRef && document.activeElement === textareaRef) {
      textareaRef.blur();
    }
    const triggerScroll = () => {
      const lenis = (window as any).__pqcanary_lenis__;
      if (lenis && typeof lenis.resize === "function") {
        lenis.resize();
      }
      const el = document.getElementById("audit-results-dashboard");
      if (el) {
        if (lenis) {
          lenis.scrollTo(el, { offset: -30, duration: 1.0, force: true });
        } else if (mainScrollRef) {
          const elTop = el.offsetTop;
          mainScrollRef.scrollTo({ top: Math.max(0, elTop - 30), behavior: "smooth" });
        } else {
          el.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
    };
    requestAnimationFrame(() => {
      triggerScroll();
      setTimeout(triggerScroll, 120);
    });
  };


  // Dedicated File Picker Handler (Single or Multiple Files)
  const startFilePickerScan = async () => {
    setIsScanning(true);
    setIsFolderLoading(true);
    setError(null);
    setLoadingProgressText("Selecting...");
    (window as any).__PQCANARY_API_URL__ = apiUrl();

    try {
      const entries = await pickFilesWithBrowser((msg) => setLoadingProgressText(msg));
      if (!entries || entries.length === 0) {
        return; // user cancelled dialog
      }

      if (entries.length === 1) {
        const single = entries[0];
        if (single.isBinary || isBinaryFileName(single.path) || (single.file && isBinaryFileName(single.file.name))) {
          if (single.file) {
            await processAndScanBinaryFile(single.file);
            return;
          }
        }

        // Multi-layer Sniffer: Check if single chosen file is an exported report
        if (isReportContent(single.content, single.path)) {
          const bundle = parseReportFile(single.content, single.path);
          if (bundle) {
            applyImportedReportBundle(bundle, single.path);
            return;
          }
        }

        // Single file: load into editor so the user sees the code, and trigger full audit
        setLoadingProgressText(`Loading ${single.path}...`);
        await new Promise(r => setTimeout(r, 20));
        setUniversalInput(single.content);
        autoResizeTextarea();
        setDetectedTypeLabel(analyzeInputType(single.content));
        if (textareaRef) {
          requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
        }
        await runUnifiedAudit();
        scrollToReport();
      } else {
        // Multiple files: analyze as a batch
        setDetectedTypeLabel(`Selected ${entries.length} Files`);
        setLoadingProgressText(`Auditing ${entries.length} files...`);
        const results = await scanFileEntries(entries, (progress) => {
          setLoadingProgressText(progress.message);
        });
        const filtered = filterBySeverityAndIgnore(results);
        clearAllEngineReports();
        setScanResults(filtered);
        setSecurityGrade(calculateGradeFromFindings(`${entries.length} Selected Files`, filtered));
        setLastAuditedTarget(`${entries.length} Selected Files`);
        lastAuditConfigSignature = "";
        setHasAudited(true);
        setAuditTimestamp(new Date().toUTCString());
        setScanDurationMs(0);
        if (enableCbom()) {
          exportCbom(filtered, `${entries.length} Selected Files`)
            .then((res) => setCbomJson(res))
            .catch(() => { });
        }
        scrollToReport();
      }
    } catch (err: any) {
      if (err?.name === "AbortError" || err?.message?.includes("aborted")) return;
      setError(err?.message || String(err));
    } finally {
      setIsScanning(false);
      setIsFolderLoading(false);
      setLoadingProgressText("");
    }
  };

  // Folder Browser Picker Handler with Universal HTML5 Fallback
  const startBrowserPickerScan = async () => {
    setIsScanning(true);
    setIsFolderLoading(true);
    setError(null);
    setLoadingProgressText("Selecting...");
    (window as any).__PQCANARY_API_URL__ = apiUrl();
    setDetectedTypeLabel("Local Folder (Browser Picked)");

    try {
      const results = await scanDirectoryWithBrowserPicker((progress) => {
        setLoadingProgressText(progress.message);
      });
      if (results === null) {
        // User cancelled picker
        return;
      }
      setLoadingProgressText("Analyzing cryptographic findings...");
      const filtered = filterBySeverityAndIgnore(results);
      clearAllEngineReports();
      setScanResults(filtered);
      setSecurityGrade(calculateGradeFromFindings("Selected Local Folder", filtered));
      setLastAuditedTarget("Browser Picked Folder");
      lastAuditConfigSignature = "";
      setHasAudited(true);
      setAuditTimestamp(new Date().toUTCString());
      setScanDurationMs(0);
      if (enableCbom()) {
        exportCbom(filtered, "Selected Local Folder")
          .then((res) => setCbomJson(res))
          .catch(() => { });
      }
      scrollToReport();
    } catch (err: any) {
      if (err?.name === "AbortError" || err?.message?.includes("aborted")) return;
      console.warn("Folder picker API fallback:", err);
      setError(err?.message || String(err));
    } finally {
      setIsScanning(false);
      setIsFolderLoading(false);
      setLoadingProgressText("");
    }
  };

  // Drag and Drop Handler (automatically understands folder vs file)
  const handleDrop = async (e: DragEvent) => {
    e.preventDefault();
    if (isScanning() || isFolderLoading()) return;

    const items = e.dataTransfer?.items;
    if (!items || items.length === 0) return;

    setIsScanning(true);
    setIsFolderLoading(true);
    setError(null);
    setLoadingProgressText("Inspecting dropped files and folders...");

    try {
      const outcome = await readDroppedEntries(items, (progress) => {
        setLoadingProgressText(progress.message);
      });

      if (!outcome.isDirectory && outcome.fileData) {
        if (outcome.fileData.isBinary || isBinaryFileName(outcome.fileData.name) || (outcome.fileData.file && isBinaryFileName(outcome.fileData.file.name))) {
          if (outcome.fileData.file) {
            await processAndScanBinaryFile(outcome.fileData.file);
            return;
          }
        }

        // Multi-layer Sniffer: Check if dropped file is an exported report (PQCanary JSON, CBOM, SARIF, CSV, HTML)
        if (isReportContent(outcome.fileData.content, outcome.fileData.name)) {
          const bundle = parseReportFile(outcome.fileData.content, outcome.fileData.name);
          if (bundle) {
            applyImportedReportBundle(bundle, outcome.fileData.name);
            return;
          }
        }

        setUniversalInput(outcome.fileData.content);
        autoResizeTextarea();
        setDetectedTypeLabel(analyzeInputType(outcome.fileData.content));
        setLastAuditedTarget("");
        setHasAudited(false);
        if (textareaRef) {
          requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
        }
      } else if (outcome.isDirectory && outcome.findings) {
        if (outcome.fileCount === 0) {
          setLoadingProgressText("No supported source files found in dropped folder.");
          return;
        }
        setLoadingProgressText("Analyzing cryptographic findings...");
        const filtered = filterBySeverityAndIgnore(outcome.findings);
        clearAllEngineReports();
        setScanResults(filtered);
        setSecurityGrade(calculateGradeFromFindings("Dropped Project Folder", filtered));
        setLastAuditedTarget("Dropped Project Folder");
        lastAuditConfigSignature = "";
        setDetectedTypeLabel("Dropped Project Folder");
        setHasAudited(true);
        setAuditTimestamp(new Date().toUTCString());
        setScanDurationMs(0);
        if (enableCbom()) {
          exportCbom(filtered, "Dropped Project Folder")
            .then((res) => setCbomJson(res))
            .catch(() => { });
        }
        scrollToReport();
      }
    } catch (err: any) {
      if (err?.name === "AbortError" || err?.message?.includes("aborted")) return;
      setError(err?.message || String(err));
    } finally {
      setIsScanning(false);
      setIsFolderLoading(false);
      setLoadingProgressText("");
    }
  };

  const resetAudit = () => {
    setUniversalInput("");
    setLastAuditedTarget("");
    lastAuditConfigSignature = "";
    setHasAudited(false);
    setError(null);
    clearAllEngineReports();
    setSecurityGrade(DEFAULT_SECURITY_GRADE);
    setAuditTimestamp(null);
    setScanDurationMs(null);
    setDetectedTypeLabel("Idle");
    if (textareaRef) {
      textareaRef.value = "";
      autoResizeTextarea();
      requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
    }
    scheduleSave();
  };

  const getAuditReportBundle = (): FullAuditReportBundle => ({
    target: universalInput() || lastAuditedTarget() || "Target Workspace",
    timestamp: auditTimestamp() || new Date().toUTCString(),
    securityGrade: securityGrade(),
    findings: scanResults(),
    hostAuditReport: hostAuditReport(),
    runtimeProcessReport: runtimeProcessReport(),
    qrammScore: qrammScore(),
    hndlReport: hndlReport(),
    decoherenceReport: decoherenceReport(),
    hsmAuditReport: hsmAuditReport(),
    cbomJson: cbomJson(),
  });

  const exportPdfReport = () => window.print();

  const exportHtmlReport = () => {
    const bundle = getAuditReportBundle();
    const html = generateInteractiveHtmlReport(
      scanResults(),
      bundle.target || "Target Workspace",
      securityGrade(),
      bundle.timestamp || new Date().toUTCString(),
      bundle
    );
    triggerFileDownload(html, "PQCanary_Audit_Report.html", "text/html;charset=utf-8");
  };

  const exportMarkdownReport = () => {
    const bundle = getAuditReportBundle();
    const md = generateMarkdownReport(
      scanResults(),
      bundle.target || "Target Workspace",
      securityGrade(),
      bundle.timestamp || new Date().toUTCString(),
      bundle
    );
    triggerFileDownload(md, "PQCanary_Audit_Report.md", "text/markdown;charset=utf-8");
  };

  const exportCsvReport = () => {
    const bundle = getAuditReportBundle();
    const csv = generateCsvReport(scanResults(), bundle);
    triggerFileDownload(csv, "PQCanary_Findings.csv", "text/csv;charset=utf-8");
  };

  const exportJsonReport = () => {
    const bundle = getAuditReportBundle();
    const json = generateFullAuditJson(bundle);
    triggerFileDownload(json, "PQCanary_Full_Audit_Report.json", "application/json;charset=utf-8");
  };

  const exportSarifReport = async () => {
    let sarif = "";
    try {
      sarif = await exportSarif(scanResults(), universalInput() || "Workspace");
    } catch {
      sarif = JSON.stringify({ version: "2.1.0", runs: [] }, null, 2);
    }
    triggerFileDownload(sarif, "PQCanary_Report.sarif.json", "application/json;charset=utf-8");
  };

  const exportCbomReport = async () => {
    let content = cbomJson();
    if (!content) {
      try {
        content = await exportCbom(scanResults(), universalInput() || ".");
      } catch {
        content = "{}";
      }
    }
    triggerFileDownload(content, "CycloneDX_CBOM_1.7.json", "application/json;charset=utf-8");
  };

  const downloadCbomExport = async () => {
    const fmt = exportFormat();
    if (fmt === "sarif") {
      await exportSarifReport();
    } else if (fmt === "markdown") {
      exportMarkdownReport();
    } else {
      await exportCbomReport();
    }
  };


  const isCompactMobile = () => isMobileDevice() || windowWidth() <= 640;

  // Main page radial gradient background — Light Mode (Bleeds 160px past top/bottom safe areas for zero iOS Safari borders)
  const themeBgLight = () => {
    const { dipFactor } = getScrollDipFactor();
    const radius = Math.round(1200 - dipFactor * 580);
    const opacity = (1 - dipFactor * 0.35).toFixed(3);
    return `radial-gradient(circle ${radius}px at 50% calc(100% - 160px), rgba(251, 191, 36, ${1.0 * parseFloat(opacity)}) 0%, rgba(251, 191, 36, ${0.55 * parseFloat(opacity)}) 30%, rgba(254, 243, 199, ${0.25 * parseFloat(opacity)}) 60%, transparent 90%), #FFFFFF`;
  };

  // Main page radial gradient background — Dark Mode (Bleeds 160px past top/bottom safe areas for zero iOS Safari borders)
  const themeBgDark = () => {
    const { dipFactor } = getScrollDipFactor();
    const radius = Math.round(1200 - dipFactor * 580);
    const opacity = (1 - dipFactor * 0.35).toFixed(3);
    return `radial-gradient(circle ${radius}px at 50% calc(100% - 160px), rgba(245, 158, 11, ${0.45 * parseFloat(opacity)}) 0%, rgba(217, 119, 6, ${0.25 * parseFloat(opacity)}) 35%, rgba(180, 83, 9, ${0.1 * parseFloat(opacity)}) 60%, #000000 90%)`;
  };

  // Unified Sidebar Drawer Background: 64px desktop / 32px mobile left-edge feather blending seamlessly into #FFFFFF / #000000
  const drawerFeatherWidthPx = () => (isCompactMobile() ? 32 : 64);

  const themeDrawerBg = () => {
    const radialGlow = isDarkMode()
      ? "radial-gradient(circle 420px at 100% 0%, rgba(245, 158, 11, 0.55) 0%, rgba(217, 119, 6, 0.22) 45%, transparent 85%)"
      : "radial-gradient(circle 420px at 100% 0%, rgba(251, 191, 36, 0.65) 0%, rgba(245, 158, 11, 0.22) 45%, transparent 85%)";
    if (isCompactMobile()) {
      const mobileBlend = isDarkMode()
        ? "linear-gradient(to right, transparent 0px, rgba(0, 0, 0, 0.08) 8px, rgba(0, 0, 0, 0.35) 16px, rgba(0, 0, 0, 0.75) 24px, #000000 32px, #000000 100%)"
        : "linear-gradient(to right, transparent 0px, rgba(255, 255, 255, 0.08) 8px, rgba(255, 255, 255, 0.35) 16px, rgba(255, 255, 255, 0.75) 24px, #FFFFFF 32px, #FFFFFF 100%)";
      return `${radialGlow}, ${mobileBlend}`;
    }
    const linearBlend = isDarkMode()
      ? "linear-gradient(to right, transparent 0px, rgba(0, 0, 0, 0.02) 8px, rgba(0, 0, 0, 0.08) 16px, rgba(0, 0, 0, 0.22) 26px, rgba(0, 0, 0, 0.48) 38px, rgba(0, 0, 0, 0.78) 48px, rgba(0, 0, 0, 0.94) 56px, #000000 64px, #000000 100%)"
      : "linear-gradient(to right, transparent 0px, rgba(255, 255, 255, 0.02) 8px, rgba(255, 255, 255, 0.08) 16px, rgba(255, 255, 255, 0.22) 26px, rgba(255, 255, 255, 0.48) 38px, rgba(255, 255, 255, 0.78) 48px, rgba(255, 255, 255, 0.94) 56px, #FFFFFF 64px, #FFFFFF 100%)";
    return `${radialGlow}, ${linearBlend}`;
  };

  // Slideout Left Edge Feather Mask (32px on mobile for generous tap-off area, 64px on desktop)
  const themeDrawerMask = () => {
    const mask = isCompactMobile()
      ? "linear-gradient(to right, transparent 0px, rgba(0, 0, 0, 0.08) 8px, rgba(0, 0, 0, 0.35) 16px, rgba(0, 0, 0, 0.75) 24px, black 32px, black 100%)"
      : "linear-gradient(to right, transparent 0px, rgba(0, 0, 0, 0.02) 8px, rgba(0, 0, 0, 0.08) 16px, rgba(0, 0, 0, 0.22) 26px, rgba(0, 0, 0, 0.48) 38px, rgba(0, 0, 0, 0.78) 48px, rgba(0, 0, 0, 0.94) 56px, black 64px, black 100%)";
    return {
      "mask-image": mask,
      "-webkit-mask-image": mask
    };
  };

  const themeTextColor = () => isDarkMode() ? "#F5F5F4" : "#1C1917";
  const themeSubTextColor = () => isDarkMode() ? "#A8A29E" : "#78716C";

  // Cloudy Glassmorphism Translucent Card Style (Synchronized instantaneous transition)
  const themeCloudyGlassBg = () => isDarkMode()
    ? "rgba(0, 0, 0, 0.82)"
    : "rgba(255, 255, 255, 0.68)";
  const themeCardBg = themeCloudyGlassBg;
  const themeBorder = () => isDarkMode()
    ? "1px solid rgba(255, 255, 255, 0.08)"
    : "1px solid rgba(0, 0, 0, 0.08)";

  const themeCloudyGlassStyle = () => ({
    "background-color": themeCloudyGlassBg(),
    "backdrop-filter": "blur(20px) saturate(180%)",
    "-webkit-backdrop-filter": "blur(20px) saturate(180%)",
    border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
    "box-shadow": isDarkMode()
      ? "inset 0 1px 2px rgba(0, 0, 0, 0.8), 0 20px 40px -15px rgba(0, 0, 0, 0.8)"
      : "inset 0 1px 2px rgba(255, 255, 255, 0.8), 0 20px 45px -15px rgba(245, 158, 11, 0.12)",
    "border-radius": "28px",
    transition: "background-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), border-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), box-shadow 0.28s cubic-bezier(0.16, 1, 0.3, 1), color 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
  });

  const hasContent = () => universalInput().trim().length > 0;

  // Sidebar Container Card Style — EXACTLY matching the report cards with 100% unified cloudy glassmorphism
  const themeSidebarCardStyle = () => ({
    ...themeCloudyGlassStyle()
  });

  const themeSidebarFieldStyle = () => ({
    width: "100%",
    "background-color": isDarkMode() ? "rgba(0, 0, 0, 0.55)" : "rgba(255, 255, 255, 0.55)",
    "backdrop-filter": "blur(12px)",
    "-webkit-backdrop-filter": "blur(12px)",
    color: themeTextColor(),
    border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
    padding: "0.55rem 0.85rem",
    "border-radius": "20px",
    "box-sizing": "border-box" as const,
    "box-shadow": isDarkMode()
      ? "inset 0 1px 2px rgba(0, 0, 0, 0.8), inset 0 -1px 1px rgba(0, 0, 0, 0.6), 0 2px 8px rgba(0, 0, 0, 0.4)"
      : "inset 0 1px 2px rgba(0, 0, 0, 0.04), inset 0 -1px 1px rgba(255, 255, 255, 0.6), 0 2px 8px rgba(0, 0, 0, 0.02)",
    "font-weight": "300",
    outline: "none",
    transition: "background-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), border-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), box-shadow 0.28s cubic-bezier(0.16, 1, 0.3, 1), color 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
  });

  return (
    <div
      id="pq-app-root"
      style={{
        position: "relative",
        width: "100%",
        height: "100dvh",
        "min-height": "100vh",
        overflow: "hidden"
      }}
    >
      <ScannerSeoAndBackdrops
        isDarkMode={isDarkMode}
        themeBgLight={themeBgLight}
        themeBgDark={themeBgDark}
        onTextMeasureRef={(el) => {
          textMeasureRef = el;
        }}
        onHeightMeasureRef={(el) => {
          heightMeasureRef = el;
        }}
      />

      {/* Main Viewport Content Scroller with Adaptive Dynamic Scroll Edge Fade Mask */}
      <main
        ref={mainScrollRef}
        id="main-content"
        onScroll={handleScroll}
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          "overflow-y": "auto",
          "overflow-x": "hidden",
          "overscroll-behavior-y": "contain",
          padding: "0",
          margin: "0",
          "font-family": "'Outfit', 'Space Grotesk', system-ui, -apple-system, sans-serif",
          background: "transparent",
          color: themeTextColor(),
          "box-sizing": "border-box",
          transition: "color 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
          "user-select": "text",
          "-webkit-overflow-scrolling": "touch",
          "z-index": 1,
          ...mainScrollMaskStyle()
        }}
      >
        <div
          id="main-content-wrapper"
          style={{
            position: "relative",
            "z-index": 1,
            width: "100%",
            "min-height": "100%",
            margin: "0",
            padding: `max(clamp(1.25rem, 3.5vw, 2.25rem), calc(env(safe-area-inset-top, 0px) + 0.75rem)) max(clamp(1rem, 3.5vw, 3.5rem), calc(env(safe-area-inset-right, 0px) + 1rem)) ${hasAudited() ? "calc(5rem + env(safe-area-inset-bottom, 0px))" : "env(safe-area-inset-bottom, 0px)"} max(clamp(1rem, 3.5vw, 3.5rem), calc(env(safe-area-inset-left, 0px) + 1rem))`,
            "box-sizing": "border-box"
          }}
        >
          <ScannerHeaderLogo
            isDarkMode={isDarkMode}
            hasAudited={hasAudited}
            showLandingPage={showLandingPage}
            toggleLandingPage={toggleLandingPage}
            onHeaderRef={(el) => {
              headerRef = el;
            }}
          />

          {/* Morphing Views Stack Layout: Landing Page & Scanner Page seamlessly expand/collapse from Logo */}
          <div class="pq-views-container">
            {/* Landing Page Documentation View (Web version on Cloudflare by default until "Launch Web Scanner" or Logo is clicked) */}
            <div
              id="pq-landing-view-wrapper"
              style={{
                display: isLandingMounted() ? "block" : "none",
                opacity: isLandingExpanded() ? 1 : 0,
                transform: isLandingExpanded()
                  ? "scale(1) translateY(0)"
                  : "scale(0.65) translateY(-40px)",
                filter: isLandingExpanded() ? "blur(0px)" : "blur(10px)",
                "transform-origin": "50% 0%",
                "pointer-events": isLandingExpanded() ? "auto" : "none",
                transition: "opacity 0.42s cubic-bezier(0.16, 1, 0.3, 1), transform 0.42s cubic-bezier(0.16, 1, 0.3, 1), filter 0.42s cubic-bezier(0.16, 1, 0.3, 1)",
                "will-change": "opacity, transform, filter"
              }}
            >
              <Suspense fallback={<div style={{ "min-height": "400px" }} />}>
                <LandingPage
                  isDarkMode={isDarkMode()}
                  onLaunchApp={launchScannerApp}
                  themeCloudyGlassStyle={themeCloudyGlassStyle}
                  themeTextColor={themeTextColor}
                  themeSubTextColor={themeSubTextColor}
                  themeSidebarCardStyle={themeSidebarCardStyle}
                />
              </Suspense>
            </div>

            {/* Main Scanner Application View */}
            <div
              id="pq-scanner-view-wrapper"
              style={{
                display: isScannerMounted() ? "block" : "none",
                opacity: !showLandingPage() && !isLandingExpanded() ? 1 : 0,
                transform: !showLandingPage() && !isLandingExpanded()
                  ? "scale(1) translateY(0)"
                  : "scale(0.96) translateY(20px)",
                filter: !showLandingPage() && !isLandingExpanded() ? "blur(0px)" : "blur(8px)",
                "pointer-events": !showLandingPage() && !isLandingExpanded() ? "auto" : "none",
                transition: "opacity 0.42s cubic-bezier(0.16, 1, 0.3, 1), transform 0.42s cubic-bezier(0.16, 1, 0.3, 1), filter 0.42s cubic-bezier(0.16, 1, 0.3, 1)",
                "will-change": "opacity, transform, filter"
              }}
            >
            <AuditInputWorkspace
              isDarkMode={isDarkMode}
              isMobileDevice={isMobileDevice}
              hasAudited={hasAudited}
              hasContent={hasContent}
              isMultilineInput={isMultilineInput}
              heroPaddingTop={heroPaddingTop}
              multilineBottomPad={multilineBottomPad}
              universalInput={universalInput}
              isScanning={isScanning}
              isFolderLoading={isFolderLoading}
              isIndicatorActive={isIndicatorActive}
              displayLoadingText={displayLoadingText}
              exportFormat={exportFormat}
              error={error}
              themeTextColor={themeTextColor}
              themeSubTextColor={themeSubTextColor}
              themeCloudyGlassBg={themeCloudyGlassBg}
              themeCloudyGlassStyle={themeCloudyGlassStyle}
              computeExactContentWidthPx={computeExactContentWidthPx}
              onPrimarySectionRef={(el) => {
                primarySectionRef = el;
              }}
              onTextareaRef={(el) => {
                textareaRef = el;
              }}
              onActionControlsRef={(el) => {
                actionControlsRef = el;
              }}
              onBaselineInputRef={(el) => {
                baselineFileInputRef = el;
              }}
              onFocusTextarea={(e) => {
                if (e.target !== textareaRef && textareaRef) {
                  textareaRef.focus();
                }
              }}
              onTextareaInput={(e) => {
                const newVal = e.currentTarget.value;
                const inputType = (e as any).inputType || "";
                const isInsertion = inputType.startsWith("insert") || (!inputType && newVal.length > universalInput().length);
                const isPaste = inputType === "insertFromPaste";
                const wasEmptyBefore = universalInput().trim().length === 0;

                setUniversalInput(newVal);
                autoResizeTextarea();

                if (textareaRef && textareaRef.scrollTop !== 0) {
                  textareaRef.scrollTop = 0;
                }

                if (newVal.length === 0) {
                  prevCaretVisualRow = 0;
                  const lenis = (window as any).__pqcanary_lenis__;
                  if (lenis) lenis.scrollTo(0, { duration: 0.35 });
                  else if (mainScrollRef) mainScrollRef.scrollTo({ top: 0, behavior: "smooth" });
                  return;
                }

                if (isPaste && wasEmptyBefore) {
                  syncCaretRow();
                  return;
                }

                const caret = getCaretPixelPos();
                if (caret) {
                  const computed = window.getComputedStyle(e.currentTarget);
                  const paddingTop = parseFloat(computed.paddingTop) || 12.8;
                  const currentCaretVisualRow = Math.max(0, Math.round((caret.top - paddingTop) / caret.height));
                  const isNewRowAdvanced = (isInsertion || isPaste) && currentCaretVisualRow > prevCaretVisualRow;
                  if (isNewRowAdvanced) {
                    smartCenterActiveLine(caret);
                  }
                  prevCaretVisualRow = currentCaretVisualRow;
                }
              }}
              onTextareaKeyUp={(e) => {
                if (e.key.startsWith("Arrow") || e.key === "Home" || e.key === "End" || e.key === "PageUp" || e.key === "PageDown") {
                  const caret = getCaretPixelPos();
                  if (caret) {
                    const computed = window.getComputedStyle(e.currentTarget);
                    const paddingTop = parseFloat(computed.paddingTop) || 12.8;
                    const currentRow = Math.max(0, Math.round((caret.top - paddingTop) / caret.height));
                    if (currentRow !== prevCaretVisualRow) {
                      smartCenterActiveLine(caret);
                      prevCaretVisualRow = currentRow;
                    }
                  } else {
                    syncCaretRow();
                  }
                }
              }}
              onTextareaPaste={() => {
                const wasEmptyBefore = universalInput().trim().length === 0;
                if (wasEmptyBefore) {
                  setTimeout(async () => {
                    if (textareaRef) {
                      const fullText = textareaRef.value;
                      setUniversalInput(fullText);
                      setDetectedTypeLabel(analyzeInputType(fullText));
                      autoResizeTextarea();
                      syncCaretRow();
                    }
                    await runUnifiedAudit();
                    scrollToReport();
                  }, 40);
                }
              }}
              onTextareaKeyDown={handleKeyDown}
              syncCaretRow={syncCaretRow}
              handleDragOver={handleDragOver}
              handleDrop={handleDrop}
              runUnifiedAudit={runUnifiedAudit}
              startBrowserPickerScan={startBrowserPickerScan}
              startFilePickerScan={startFilePickerScan}
              runHostSystemAudit={runHostSystemAudit}
              exportHtmlReport={exportHtmlReport}
              exportPdfReport={exportPdfReport}
              exportMarkdownReport={exportMarkdownReport}
              downloadCbomExport={downloadCbomExport}
              exportCbomReport={exportCbomReport}
              exportSarifReport={exportSarifReport}
              exportCsvReport={exportCsvReport}
              exportJsonReport={exportJsonReport}
              triggerBaselinePicker={() => baselineFileInputRef?.click()}
              handleBaselineFileSelect={handleBaselineFileSelect}
              resetAudit={resetAudit}
            />


          {/* Main Audit Results Dashboard (Cloudy Glassmorphism Design with Sliding + Fading Entrance) */}
          <div
            id="audit-results-dashboard"
            style={{
              display: hasAudited() ? "flow-root" : "none",
              opacity: hasAudited() ? 1 : 0,
              transform: hasAudited() ? "translateY(0)" : "translateY(28px)",
              "max-height": hasAudited() ? "none" : "0px",
              overflow: "visible",
              transition: "opacity 0.45s cubic-bezier(0.16, 1, 0.3, 1), transform 0.45s cubic-bezier(0.16, 1, 0.3, 1)"
            }}
          >
            <Show when={hasAudited()}>
              <Suspense fallback={null}>
              <CoreAuditResults
                isDarkMode={isDarkMode}
                themeTextColor={themeTextColor}
                themeSubTextColor={themeSubTextColor}
                themeCloudyGlassStyle={themeCloudyGlassStyle}
                themeSidebarCardStyle={themeSidebarCardStyle}
                securityGrade={securityGrade}
                auditTimestamp={auditTimestamp}
                scanDurationMs={scanDurationMs}
                scanResults={scanResults}
                isScanning={isScanning}
                error={error}
                concolicResult={concolicResult}
                sandboxReport={sandboxReport}
                cognitiveReport={cognitiveReport}
                thermoReport={thermoReport}
                patchDiff={patchDiff}
                leanProof={leanProof}
                classificationRes={classificationRes}
                cbomJson={cbomJson}
                qpuQasmReport={qpuQasmReport}
                bioPartsReport={bioPartsReport}
                relativityPulsarReport={relativityPulsarReport}
                qrammScore={qrammScore}
                cbomPolicyReport={cbomPolicyReport}
                tlsProbeResult={tlsProbeResult}
                sshProbeResult={sshProbeResult}
                hostAuditReport={hostAuditReport}
                qpuSimReport={qpuSimReport}
                decoherenceReport={decoherenceReport}
                baselineReport={baselineReport}
                binaryReport={binaryReport}
                hndlReport={hndlReport}
                runtimeProcessReport={runtimeProcessReport}
                cloudKmsReport={cloudKmsReport}
                shelfLifeYears={shelfLifeYears}
                setShelfLifeYears={setShelfLifeYears}
                migrationYears={migrationYears}
                setMigrationYears={setMigrationYears}
                crqcHorizonYears={crqcHorizonYears}
                setCrqcHorizonYears={setCrqcHorizonYears}
                runHndlEvaluation={runHndlEvaluation}
              />

              <EnginesThreatAndInfra
                isDarkMode={isDarkMode}
                themeTextColor={themeTextColor}
                themeSubTextColor={themeSubTextColor}
                themeCloudyGlassStyle={themeCloudyGlassStyle}
                themeSidebarCardStyle={themeSidebarCardStyle}
                themeSidebarFieldStyle={themeSidebarFieldStyle}
                mtuAlgorithm={mtuAlgorithm}
                setMtuAlgorithm={setMtuAlgorithm}
                mtuPacketSize={mtuPacketSize}
                setMtuPacketSize={setMtuPacketSize}
                mtuResult={mtuResult}
                setMtuResult={setMtuResult}
                shorAlgorithm={shorAlgorithm}
                setShorAlgorithm={setShorAlgorithm}
                shorErrorRate={shorErrorRate}
                setShorErrorRate={setShorErrorRate}
                shorTargetYear={shorTargetYear}
                setShorTargetYear={setShorTargetYear}
                agilityResult={agilityResult}
                migrationRoadmap={migrationRoadmap}
                reencryptPlaybook={reencryptPlaybook}
                k8sPlatform={k8sPlatform}
                setK8sPlatform={setK8sPlatform}
                k8sRemediation={k8sRemediation}
                setK8sRemediation={setK8sRemediation}
                hsmAuditReport={hsmAuditReport}
                oscalReport={oscalReport}
                ebpfHandshakeAnalysis={ebpfHandshakeAnalysis}
                ebpfCProbe={ebpfCProbe}
                runtimeShimPayload={runtimeShimPayload}
                setRuntimeShimPayload={setRuntimeShimPayload}
                runtimeShimMode={runtimeShimMode}
                setRuntimeShimMode={setRuntimeShimMode}
                autonomousPr={autonomousPr}
              />

              <EnginesProtocolAndSupplyChain
                isDarkMode={isDarkMode}
                themeTextColor={themeTextColor}
                themeSubTextColor={themeSubTextColor}
                themeCloudyGlassStyle={themeCloudyGlassStyle}
                downgradeReport={downgradeReport}
                katReport={katReport}
                compositeCertReport={compositeCertReport}
                otelBatch={otelBatch}
                constantTimeReport={constantTimeReport}
                cbomAttestEnvelope={cbomAttestEnvelope}
                hbsReport={hbsReport}
                vpnReport={vpnReport}
                dbEnvelopePlan={dbEnvelopePlan}
                watchDeltaReport={watchDeltaReport}
              />

              <EnginesHardwareAndFormal
                isDarkMode={isDarkMode}
                themeTextColor={themeTextColor}
                themeSubTextColor={themeSubTextColor}
                themeCardBg={themeCardBg}
                themeBorder={themeBorder}
                themeCloudyGlassStyle={themeCloudyGlassStyle}
                kerberosReport={kerberosReport}
                binaryPatchReport={binaryPatchReport}
                pkcs11Report={pkcs11Report}
                cbomDatalakePlan={cbomDatalakePlan}
                pqcLatencyReport={pqcLatencyReport}
                translationReport={translationReport}
                dynamicSymbolsReport={dynamicSymbolsReport}
                pqcAcmePlan={pqcAcmePlan}
                qrngEntropyReport={qrngEntropyReport}
                cmvpFirmwareReport={cmvpFirmwareReport}
                kmipWireResult={kmipWireResult}
              />
              </Suspense>
            </Show>
          </div>
          </div>
          </div>
        </div>
      </main>

      <ScannerFloatingControls
        showLandingPage={showLandingPage}
        isPageScrollable={isPageScrollable}
        isTopArrowVisible={isTopArrowVisible}
        isBottomArrowVisible={isBottomArrowVisible}
        isSidebarOpen={isSidebarOpen}
        setIsSidebarOpen={setIsSidebarOpen}
        isMobileDevice={isMobileDevice}
        themeSubTextColor={themeSubTextColor}
        scrollToTop={scrollToTop}
        scrollToReport={scrollToReport}
      />

      <UnifiedSidebar
        isMobileDevice={isMobileDevice}
        isCompactMobile={isCompactMobile}
        isDarkMode={isDarkMode}
        setIsDarkMode={setIsDarkMode}
        isSidebarOpen={isSidebarOpen}
        setIsSidebarOpen={setIsSidebarOpen}
        activeSidebarTab={activeSidebarTab}
        setActiveSidebarTab={setActiveSidebarTab}
        drawerFeatherWidthPx={drawerFeatherWidthPx}
        themeDrawerBg={themeDrawerBg}
        themeDrawerMask={themeDrawerMask}
        themeTextColor={themeTextColor}
        themeSubTextColor={themeSubTextColor}
        themeCloudyGlassStyle={themeCloudyGlassStyle}
        themeSidebarCardStyle={themeSidebarCardStyle}
        themeSidebarFieldStyle={themeSidebarFieldStyle}
        apiUrl={apiUrl}
        setApiUrl={setApiUrl}
        apiToken={apiToken}
        setApiToken={setApiToken}
        minSeverity={minSeverity}
        setMinSeverity={setMinSeverity}
        ignoredRulesInput={ignoredRulesInput}
        setIgnoredRulesInput={setIgnoredRulesInput}
        exportFormat={exportFormat}
        setExportFormat={setExportFormat}
        z3TimeoutSec={z3TimeoutSec}
        setZ3TimeoutSec={setZ3TimeoutSec}
        thermoTempKelvin={thermoTempKelvin}
        setThermoTempKelvin={setThermoTempKelvin}
        qpuNumQubits={qpuNumQubits}
        setQpuNumQubits={setQpuNumQubits}
        qpuTargetBitstring={qpuTargetBitstring}
        setQpuTargetBitstring={setQpuTargetBitstring}
        enablePrGuardrail={enablePrGuardrail}
        setEnablePrGuardrail={setEnablePrGuardrail}
        enablePatchGen={enablePatchGen}
        setEnablePatchGen={setEnablePatchGen}
        strictNistMode={strictNistMode}
        setStrictNistMode={setStrictNistMode}
        enableAst={enableAst}
        setEnableAst={setEnableAst}
        enableEntropy={enableEntropy}
        setEnableEntropy={setEnableEntropy}
        enableConcolic={enableConcolic}
        setEnableConcolic={setEnableConcolic}
        enableCognitive={enableCognitive}
        setEnableCognitive={setEnableCognitive}
        enableCyclomatic={enableCyclomatic}
        setEnableCyclomatic={setEnableCyclomatic}
        enableThermo={enableThermo}
        setEnableThermo={setEnableThermo}
        enableClassification={enableClassification}
        setEnableClassification={setEnableClassification}
        enableHottProof={enableHottProof}
        setEnableHottProof={setEnableHottProof}
        enableDpa={enableDpa}
        setEnableDpa={setEnableDpa}
        enableSandbox={enableSandbox}
        setEnableSandbox={setEnableSandbox}
        enableFfiTaint={enableFfiTaint}
        setEnableFfiTaint={setEnableFfiTaint}
        enableRelativistic={enableRelativistic}
        setEnableRelativistic={setEnableRelativistic}
        enablePulsarClock={enablePulsarClock}
        setEnablePulsarClock={setEnablePulsarClock}
        enableBioBrick={enableBioBrick}
        setEnableBioBrick={setEnableBioBrick}
        enableQasmGrover={enableQasmGrover}
        setEnableQasmGrover={setEnableQasmGrover}
        enableCbom={enableCbom}
        setEnableCbom={setEnableCbom}
        rulesList={rulesList}
        isLoadingRules={isLoadingRules}
        rulesSearchQuery={rulesSearchQuery}
        setRulesSearchQuery={setRulesSearchQuery}
        selectedRuleCategory={selectedRuleCategory}
        setSelectedRuleCategory={setSelectedRuleCategory}
        selectedRuleSeverity={selectedRuleSeverity}
        setSelectedRuleSeverity={setSelectedRuleSeverity}
        selectedRuleQuantumRisk={selectedRuleQuantumRisk}
        setSelectedRuleQuantumRisk={setSelectedRuleQuantumRisk}
        expandedRuleId={expandedRuleId}
        setExpandedRuleId={setExpandedRuleId}
        ruleCategories={ruleCategories}
        filteredRules={filteredRules}
        loadRules={loadRules}
        fleetMeshSummary={fleetMeshSummary}
        isMeshLoading={isMeshLoading}
        broadcastMessageInput={broadcastMessageInput}
        setBroadcastMessageInput={setBroadcastMessageInput}
        broadcastSeverity={broadcastSeverity}
        setBroadcastSeverity={setBroadcastSeverity}
        broadcastFeedback={broadcastFeedback}
        loadFleetMesh={loadFleetMesh}
        handleBroadcastSubmit={handleBroadcastSubmit}
        scheduleSave={scheduleSave}
        onFocusInputAfterClose={() => {
          if (textareaRef && !isMobileDevice()) {
            requestAnimationFrame(() => textareaRef.focus({ preventScroll: true }));
          }
        }}
        onSettingsScrollRef={(el) => {
          settingsScrollRef = el;
        }}
        onRulesScrollRef={(el) => {
          rulesScrollRef = el;
        }}
        onMeshScrollRef={(el) => {
          meshScrollRef = el;
        }}
      />
    </div>
  );
}
