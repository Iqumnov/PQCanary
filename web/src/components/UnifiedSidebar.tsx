import { createSignal, For, Show, type Accessor, type Setter, type JSX } from "solid-js";
import { CopyIconButton, copyOnCodeClick } from "./CopyUi";
import { ToggleSwitch, SingleSelect, MultiSelect } from "./FormControls";
import type { RuleDefinition, FleetMeshSummaryInfo } from "../lib/tauri";

export interface UnifiedSidebarProps {
  isMobileDevice: Accessor<boolean>;
  isCompactMobile: Accessor<boolean>;
  isDarkMode: Accessor<boolean>;
  setIsDarkMode: Setter<boolean>;
  isSidebarOpen: Accessor<boolean>;
  setIsSidebarOpen: Setter<boolean>;
  activeSidebarTab: Accessor<"settings" | "rules" | "mesh">;
  setActiveSidebarTab: Setter<"settings" | "rules" | "mesh">;
  drawerFeatherWidthPx: Accessor<number>;
  themeDrawerBg: Accessor<string>;
  themeDrawerMask: () => JSX.CSSProperties;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCloudyGlassStyle: () => JSX.CSSProperties;
  themeSidebarCardStyle: () => JSX.CSSProperties;
  themeSidebarFieldStyle: () => JSX.CSSProperties;
  apiUrl: Accessor<string>;
  setApiUrl: Setter<string>;
  apiToken: Accessor<string>;
  setApiToken: Setter<string>;
  minSeverity: Accessor<string>;
  setMinSeverity: Setter<string>;
  ignoredRulesInput: Accessor<string>;
  setIgnoredRulesInput: Setter<string>;
  exportFormat: Accessor<string>;
  setExportFormat: Setter<string>;
  z3TimeoutSec: Accessor<number>;
  setZ3TimeoutSec: Setter<number>;
  thermoTempKelvin: Accessor<number>;
  setThermoTempKelvin: Setter<number>;
  qpuNumQubits: Accessor<number>;
  setQpuNumQubits: Setter<number>;
  qpuTargetBitstring: Accessor<string>;
  setQpuTargetBitstring: Setter<string>;
  enablePrGuardrail: Accessor<boolean>;
  setEnablePrGuardrail: Setter<boolean>;
  enablePatchGen: Accessor<boolean>;
  setEnablePatchGen: Setter<boolean>;
  strictNistMode: Accessor<boolean>;
  setStrictNistMode: Setter<boolean>;
  enableAst: Accessor<boolean>;
  setEnableAst: Setter<boolean>;
  enableEntropy: Accessor<boolean>;
  setEnableEntropy: Setter<boolean>;
  enableConcolic: Accessor<boolean>;
  setEnableConcolic: Setter<boolean>;
  enableCognitive: Accessor<boolean>;
  setEnableCognitive: Setter<boolean>;
  enableCyclomatic: Accessor<boolean>;
  setEnableCyclomatic: Setter<boolean>;
  enableThermo: Accessor<boolean>;
  setEnableThermo: Setter<boolean>;
  enableClassification: Accessor<boolean>;
  setEnableClassification: Setter<boolean>;
  enableHottProof: Accessor<boolean>;
  setEnableHottProof: Setter<boolean>;
  enableDpa: Accessor<boolean>;
  setEnableDpa: Setter<boolean>;
  enableSandbox: Accessor<boolean>;
  setEnableSandbox: Setter<boolean>;
  enableFfiTaint: Accessor<boolean>;
  setEnableFfiTaint: Setter<boolean>;
  enableRelativistic: Accessor<boolean>;
  setEnableRelativistic: Setter<boolean>;
  enablePulsarClock: Accessor<boolean>;
  setEnablePulsarClock: Setter<boolean>;
  enableBioBrick: Accessor<boolean>;
  setEnableBioBrick: Setter<boolean>;
  enableQasmGrover: Accessor<boolean>;
  setEnableQasmGrover: Setter<boolean>;
  enableCbom: Accessor<boolean>;
  setEnableCbom: Setter<boolean>;
  rulesList: Accessor<RuleDefinition[]>;
  isLoadingRules: Accessor<boolean>;
  rulesSearchQuery: Accessor<string>;
  setRulesSearchQuery: Setter<string>;
  selectedRuleCategory: Accessor<string[]>;
  setSelectedRuleCategory: Setter<string[]>;
  selectedRuleSeverity: Accessor<string[]>;
  setSelectedRuleSeverity: Setter<string[]>;
  selectedRuleQuantumRisk: Accessor<string[]>;
  setSelectedRuleQuantumRisk: Setter<string[]>;
  expandedRuleId: Accessor<string | null>;
  setExpandedRuleId: Setter<string | null>;
  ruleCategories: Accessor<string[]>;
  filteredRules: Accessor<RuleDefinition[]>;
  loadRules: () => Promise<void>;
  fleetMeshSummary: Accessor<FleetMeshSummaryInfo | null>;
  isMeshLoading: Accessor<boolean>;
  broadcastMessageInput: Accessor<string>;
  setBroadcastMessageInput: Setter<string>;
  broadcastSeverity: Accessor<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO">;
  setBroadcastSeverity: Setter<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO">;
  broadcastFeedback: Accessor<string | null>;
  loadFleetMesh: () => Promise<void>;
  handleBroadcastSubmit: () => Promise<void>;
  scheduleSave: () => void;
  onFocusInputAfterClose: () => void;
  onSettingsScrollRef: (el: HTMLDivElement) => void;
  onRulesScrollRef: (el: HTMLDivElement) => void;
  onMeshScrollRef: (el: HTMLDivElement) => void;
}

export function UnifiedSidebar(props: UnifiedSidebarProps) {
  const {
    isMobileDevice,
    isCompactMobile,
    isDarkMode,
    setIsDarkMode,
    isSidebarOpen,
    setIsSidebarOpen,
    activeSidebarTab,
    setActiveSidebarTab,
    drawerFeatherWidthPx,
    themeDrawerBg,
    themeDrawerMask,
    themeTextColor,
    themeSubTextColor,
    themeCloudyGlassStyle,
    themeSidebarCardStyle,
    themeSidebarFieldStyle,
    apiUrl,
    setApiUrl,
    apiToken,
    setApiToken,
    minSeverity,
    setMinSeverity,
    ignoredRulesInput,
    setIgnoredRulesInput,
    exportFormat,
    setExportFormat,
    z3TimeoutSec,
    setZ3TimeoutSec,
    thermoTempKelvin,
    setThermoTempKelvin,
    qpuNumQubits,
    setQpuNumQubits,
    qpuTargetBitstring,
    setQpuTargetBitstring,
    enablePrGuardrail,
    setEnablePrGuardrail,
    enablePatchGen,
    setEnablePatchGen,
    strictNistMode,
    setStrictNistMode,
    enableAst,
    setEnableAst,
    enableEntropy,
    setEnableEntropy,
    enableConcolic,
    setEnableConcolic,
    enableCognitive,
    setEnableCognitive,
    enableCyclomatic,
    setEnableCyclomatic,
    enableThermo,
    setEnableThermo,
    enableClassification,
    setEnableClassification,
    enableHottProof,
    setEnableHottProof,
    enableDpa,
    setEnableDpa,
    enableSandbox,
    setEnableSandbox,
    enableFfiTaint,
    setEnableFfiTaint,
    enableRelativistic,
    setEnableRelativistic,
    enablePulsarClock,
    setEnablePulsarClock,
    enableBioBrick,
    setEnableBioBrick,
    enableQasmGrover,
    setEnableQasmGrover,
    enableCbom,
    setEnableCbom,
    rulesList,
    isLoadingRules,
    rulesSearchQuery,
    setRulesSearchQuery,
    selectedRuleCategory,
    setSelectedRuleCategory,
    selectedRuleSeverity,
    setSelectedRuleSeverity,
    selectedRuleQuantumRisk,
    setSelectedRuleQuantumRisk,
    expandedRuleId,
    setExpandedRuleId,
    ruleCategories,
    filteredRules,
    loadRules,
    fleetMeshSummary,
    isMeshLoading,
    broadcastMessageInput,
    setBroadcastMessageInput,
    broadcastSeverity,
    setBroadcastSeverity,
    broadcastFeedback,
    loadFleetMesh,
    handleBroadcastSubmit,
    scheduleSave,
    onFocusInputAfterClose,
  } = props;

  const [copiedPreCommitHook, setCopiedPreCommitHook] = createSignal<boolean>(false);
  const [copiedHookInstallCmd, setCopiedHookInstallCmd] = createSignal<boolean>(false);

  return (
    <>
      {/* Invisible Click-Outside Backdrop for Unified Sidebar (100% Transparent — Zero Darkening of the Website) */}
      <div
        id="sidebar-backdrop"
        onClick={() => {
          setIsSidebarOpen(false);
          onFocusInputAfterClose();
        }}
        style={{
          position: "fixed",
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: "transparent",
          "z-index": 999,
          opacity: isSidebarOpen() ? 1 : 0,
          "pointer-events": isSidebarOpen() ? "auto" : "none",
          visibility: isSidebarOpen() ? "visible" : "hidden",
          transition: "opacity 0.35s cubic-bezier(0.16, 1, 0.3, 1), visibility 0.35s"
        }}
      />

      {/* Unified Slideout Sidebar (Settings & Rules Tabs) — Smooth Fade and Slide In */}
      <div
        id="sidebar-slideout-drawer"
        data-unified-sidebar="true"
        onClick={(e) => {
          const rect = e.currentTarget.getBoundingClientRect();
          const localX = e.clientX - rect.left;
          const targetEl = e.target as HTMLElement | null;
          const clickedInteractive = targetEl && targetEl.closest("button, a, input, select, textarea, label, [id^='rule-item-'], .pq-dropdown-container, .pq-dropdown-panel");
          // Close sidebar if user clicks the feathered left gradient zone or directly on the drawer's non-card gradient backdrop
          if (!clickedInteractive && (e.target === e.currentTarget || localX <= drawerFeatherWidthPx() + 6)) {
            setIsSidebarOpen(false);
            onFocusInputAfterClose();
          }
        }}
        style={{
          position: "fixed",
          top: 0,
          right: 0,
          bottom: 0,
          width: isCompactMobile()
            ? "min(84vw, 360px)"
            : (activeSidebarTab() === "rules" || activeSidebarTab() === "mesh" ? "640px" : "490px"),
          "max-width": isCompactMobile() ? "84vw" : "94vw",
          background: themeDrawerBg(),
          "background-color": isDarkMode() ? "#000000" : "#FFFFFF",
          color: themeTextColor(),
          border: "none",
          "box-shadow": "none",
          "backdrop-filter": "blur(32px)",
          "-webkit-backdrop-filter": "blur(32px)",
          ...themeDrawerMask(),
          "z-index": 1000,
          transform: isSidebarOpen() ? "translateX(0)" : "translateX(36px)",
          opacity: isSidebarOpen() ? 1 : 0,
          "pointer-events": isSidebarOpen() ? "auto" : "none",
          visibility: isSidebarOpen() ? "visible" : "hidden",
          transition: "transform 0.35s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.35s cubic-bezier(0.16, 1, 0.3, 1), width 0.3s cubic-bezier(0.16, 1, 0.3, 1), background-color 0.28s cubic-bezier(0.16, 1, 0.3, 1), visibility 0.35s",
          padding: isCompactMobile()
            ? "max(1.25rem, calc(env(safe-area-inset-top, 0px) + 0.75rem)) 1rem 0 2.25rem"
            : "clamp(1.25rem, 3.5vw, 2.25rem) clamp(1rem, 3.5vw, 3.5rem) 0 3.5rem",
          "box-sizing": "border-box",
          display: "flex",
          "flex-direction": "column",
          overflow: "hidden"
        }}
      >
        {/* Dedicated Left Feathered Gradient Click-Off Hitbox so clicking on the visible gradient feather ALWAYS closes the sidebar */}
        <div
          id="sidebar-feather-dismiss"
          aria-hidden="true"
          onClick={(e) => {
            e.stopPropagation();
            setIsSidebarOpen(false);
            onFocusInputAfterClose();
          }}
          style={{
            position: "absolute",
            top: 0,
            left: 0,
            bottom: 0,
            width: `${drawerFeatherWidthPx()}px`,
            "z-index": 25,
            background: "transparent"
          }}
        />
        {/* Accessible Semantic h2 for 100% WCAG Heading Structure */}
        <h2 style={{ position: "absolute", width: "1px", height: "1px", padding: "0", margin: "-1px", overflow: "hidden", clip: "rect(0, 0, 0, 0)", "white-space": "nowrap", border: "0" }}>
          Settings, Rules and Fleet Mesh Catalog
        </h2>

        {/* Header Tab Bar — Smooth animated orange underscore */}
        <div style={{
          position: "relative",
          "z-index": 1,
          display: "flex",
          "align-items": "center",
          "justify-content": "space-between",
          "margin-bottom": "1.25rem",
          "padding-bottom": "0.35rem",
          "flex-shrink": 0
        }}>
          <div style={{ display: "flex", gap: isCompactMobile() ? "1.35rem" : "2rem", position: "relative" }}>
            {/* Settings Tab Button */}
            <button
              id="tab-btn-settings"
              class={`pq-tab-btn ${activeSidebarTab() === "settings" ? "is-active" : ""}`}
              onClick={() => setActiveSidebarTab("settings")}
              style={{
                "font-weight": activeSidebarTab() === "settings" ? "600" : "400",
                color: activeSidebarTab() === "settings" ? (isDarkMode() ? "#FFFFFF" : "#1C1917") : themeSubTextColor()
              }}
            >
              <span>Settings</span>
              <span
                class="pq-tab-indicator"
                style={{
                  position: "absolute",
                  bottom: "-0.45rem",
                  left: 0,
                  right: 0,
                  height: "2.5px",
                  background: "#F59E0B",
                  "border-radius": "9999px",
                  opacity: activeSidebarTab() === "settings" ? 1 : 0,
                  transform: activeSidebarTab() === "settings" ? "scaleX(1)" : "scaleX(0.2)",
                  "transform-origin": "center",
                  transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
                }}
              />
            </button>

            {/* Rules Tab Button */}
            <button
              id="tab-btn-rules"
              class={`pq-tab-btn ${activeSidebarTab() === "rules" ? "is-active" : ""}`}
              onClick={() => {
                setActiveSidebarTab("rules");
                if (rulesList().length === 0) loadRules();
              }}
              style={{
                "font-weight": activeSidebarTab() === "rules" ? "600" : "400",
                color: activeSidebarTab() === "rules" ? (isDarkMode() ? "#FFFFFF" : "#1C1917") : themeSubTextColor()
              }}
            >
              <span>Rules</span>
              <span
                class="pq-tab-badge"
                style={{
                  "font-size": "0.78rem",
                  "font-family": "'Space Grotesk', sans-serif",
                  "font-weight": "500",
                  padding: "0.15rem 0.5rem",
                  "border-radius": "9999px",
                  background: activeSidebarTab() === "rules" ? "rgba(245, 158, 11, 0.18)" : (isDarkMode() ? "rgba(255, 255, 255, 0.08)" : "rgba(0, 0, 0, 0.06)"),
                  color: activeSidebarTab() === "rules" ? "#F59E0B" : themeSubTextColor()
                }}
              >
                {rulesList().length}
              </span>
              <span
                class="pq-tab-indicator"
                style={{
                  position: "absolute",
                  bottom: "-0.45rem",
                  left: 0,
                  right: 0,
                  height: "2.5px",
                  background: "#F59E0B",
                  "border-radius": "9999px",
                  opacity: activeSidebarTab() === "rules" ? 1 : 0,
                  transform: activeSidebarTab() === "rules" ? "scaleX(1)" : "scaleX(0.2)",
                  "transform-origin": "center",
                  transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
                }}
              />
            </button>

            {/* Fleet Mesh Tab Button (Desktop / Local Daemon only — unavailable on mobile web) */}
            <Show when={!isMobileDevice()}>
              <button
                id="tab-btn-mesh"
                class={`pq-tab-btn pq-desktop-only-control ${activeSidebarTab() === "mesh" ? "is-active" : ""}`}
                onClick={() => {
                  setActiveSidebarTab("mesh");
                  if (!fleetMeshSummary()) loadFleetMesh();
                }}
                style={{
                  "font-weight": activeSidebarTab() === "mesh" ? "600" : "400",
                  color: activeSidebarTab() === "mesh" ? (isDarkMode() ? "#FFFFFF" : "#1C1917") : themeSubTextColor()
                }}
              >
                <span>Mesh</span>
                <span
                  class="pq-tab-badge"
                  style={{
                    "font-size": "0.78rem",
                    "font-family": "'Space Grotesk', sans-serif",
                    "font-weight": "500",
                    padding: "0.15rem 0.5rem",
                    "border-radius": "9999px",
                    background: activeSidebarTab() === "mesh" ? "rgba(245, 158, 11, 0.18)" : (isDarkMode() ? "rgba(255, 255, 255, 0.08)" : "rgba(0, 0, 0, 0.06)"),
                    color: activeSidebarTab() === "mesh" ? "#F59E0B" : themeSubTextColor()
                  }}
                >
                  {fleetMeshSummary() ? fleetMeshSummary()!.active_nodes.length : 0}
                </span>
                <span
                  class="pq-tab-indicator"
                  style={{
                    position: "absolute",
                    bottom: "-0.45rem",
                    left: 0,
                    right: 0,
                    height: "2.5px",
                    background: "#F59E0B",
                    "border-radius": "9999px",
                    opacity: activeSidebarTab() === "mesh" ? 1 : 0,
                    transform: activeSidebarTab() === "mesh" ? "scaleX(1)" : "scaleX(0.2)",
                    "transform-origin": "center",
                    transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.28s cubic-bezier(0.16, 1, 0.3, 1)"
                  }}
                />
              </button>
            </Show>
          </div>
        </div>

        {/* Tab 1: Settings Content */}
        <Show when={activeSidebarTab() === "settings"}>
          <div
            ref={(el) => props.onSettingsScrollRef(el)}
            id="sidebar-settings-scroll"
            class="pq-scroll-fade-mask"
            data-lenis-prevent="true"
            onScroll={scheduleSave}
            style={{
              position: "relative",
              "z-index": 1,
              flex: 1,
              "overflow-y": "auto",
              display: "flex",
              "flex-direction": "column",
              gap: "1.25rem",
              margin: isCompactMobile() ? "0 -0.45rem" : "0 -1.75rem",
              padding: isCompactMobile()
                ? "0.75rem 0.45rem calc(3.5rem + env(safe-area-inset-bottom, 0px)) 0.45rem"
                : "0.75rem 1.75rem 3.5rem 1.75rem"
            }}
          >
            {/* Dark Mode Toggle */}
            <div style={{ ...themeSidebarCardStyle(), padding: "0.85rem 1rem" }}>
              <ToggleSwitch label="Dark Mode Theme" checked={isDarkMode()} onChange={setIsDarkMode} textColor={themeTextColor()} />
            </div>

            {/* Server Connection Settings (Desktop / Local Daemon only — unavailable on mobile web) */}
            <Show when={!isMobileDevice()}>
              <div class="pq-desktop-only-control" style={{ ...themeSidebarCardStyle(), padding: "1rem" }}>
                <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#b45309", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>API Server Connection</h3>
                <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                  <div>
                    <label for="input-api-url" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>REST API Endpoint URL</label>
                    <input
                      id="input-api-url"
                      type="text"
                      value={apiUrl()}
                      onInput={(e) => {
                        setApiUrl(e.currentTarget.value);
                        if (typeof window !== "undefined") {
                          (window as any).__PQCANARY_API_URL__ = e.currentTarget.value;
                        }
                      }}
                      style={{ ...themeSidebarFieldStyle() }}
                    />
                  </div>
                  <div>
                    <label for="input-api-token" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>Bearer Auth Token (Optional)</label>
                    <input
                      id="input-api-token"
                      type="password"
                      value={apiToken()}
                      onInput={(e) => {
                        setApiToken(e.currentTarget.value);
                        if (typeof window !== "undefined") {
                          (window as any).__PQCANARY_API_TOKEN__ = e.currentTarget.value;
                        }
                      }}
                      placeholder="PQCANARY_API_TOKEN"
                      style={{ ...themeSidebarFieldStyle() }}
                    />
                  </div>
                </div>
              </div>
            </Show>

            {/* Guardrails & Remediation Fixes */}
            <div style={{ ...themeSidebarCardStyle(), padding: "1rem" }}>
              <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#ef4444", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>Guardrails & Remediation Fixes</h3>
              <div style={{ display: "flex", "flex-direction": "column", gap: "0.25rem" }}>
                <ToggleSwitch label="Real-Time Dangerous PR & Commit Guardrail" checked={enablePrGuardrail()} onChange={setEnablePrGuardrail} textColor={themeTextColor()} />
                <ToggleSwitch label="Automated Cryptographic Patch Generation" checked={enablePatchGen()} onChange={setEnablePatchGen} textColor={themeTextColor()} />
                <ToggleSwitch label="Strict NIST FIPS 203/204 Enforcement" checked={strictNistMode()} onChange={setStrictNistMode} textColor={themeTextColor()} />
              </div>
            </div>

            {/* Filtering & Export Options */}
            <div style={{ ...themeSidebarCardStyle(), position: "relative", "z-index": 60, padding: "1rem" }}>
              <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#10b981", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>Filtering & Standards</h3>
              <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                <div>
                  <label for="select-min-severity" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.35rem", "font-weight": "300" }}>Reporting Severity Floor</label>
                  <SingleSelect
                    id="select-min-severity"
                    ariaLabel="Reporting Severity Floor"
                    value={minSeverity()}
                    onChange={setMinSeverity}
                    options={[
                      { value: "CRITICAL", label: "CRITICAL only" },
                      { value: "HIGH", label: "HIGH and above" },
                      { value: "MEDIUM", label: "MEDIUM and above" },
                      { value: "LOW", label: "LOW and above (Default)" },
                      { value: "INFO", label: "All findings (INFO)" },
                    ]}
                    isDarkMode={isDarkMode()}
                    textColor={themeTextColor()}
                    subTextColor={themeSubTextColor()}
                  />
                </div>
                <div>
                  <label for="select-export-format" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.35rem", "font-weight": "300" }}>CBOM Export Standard</label>
                  <SingleSelect
                    id="select-export-format"
                    ariaLabel="CBOM Export Standard"
                    value={exportFormat()}
                    onChange={setExportFormat}
                    options={[
                      { value: "cyclonedx-json", label: "OWASP CycloneDX 1.7 JSON" },
                      { value: "markdown", label: "Markdown Table Report" },
                      { value: "sarif", label: "SARIF v2.1.0 (GitHub Security)" },
                    ]}
                    isDarkMode={isDarkMode()}
                    textColor={themeTextColor()}
                    subTextColor={themeSubTextColor()}
                  />
                </div>
                <div>
                  <label for="input-ignored-rules" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>Suppressed Rule IDs (comma-separated)</label>
                  <input
                    id="input-ignored-rules"
                    type="text"
                    placeholder="e.g. RSA-1024, MD5-HASH"
                    value={ignoredRulesInput()}
                    onInput={(e) => setIgnoredRulesInput(e.currentTarget.value)}
                    style={{ ...themeSidebarFieldStyle() }}
                  />
                </div>
              </div>
            </div>

            {/* Security Sub-Engine Toggles (16 on Desktop/Daemon, 13 genuine in-browser WASM/JS engines on Mobile) */}
            <div style={{ ...themeSidebarCardStyle(), padding: "1rem" }}>
              <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#8b5cf6", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                {isMobileDevice() ? "In-Browser Engine Switches" : "All 16 Engine Switches"}
              </h3>
              <div style={{ display: "flex", "flex-direction": "column", gap: "0.25rem" }}>
                <ToggleSwitch label="1. Tree-sitter AST Parser Engine" checked={enableAst()} onChange={setEnableAst} textColor={themeTextColor()} />
                <ToggleSwitch label="2. Shannon Entropy Secret Engine" checked={enableEntropy()} onChange={setEnableEntropy} textColor={themeTextColor()} />
                <ToggleSwitch label="3. Z3 Concolic SMT Execution Engine" checked={enableConcolic()} onChange={setEnableConcolic} textColor={themeTextColor()} />
                <ToggleSwitch label="4. Halstead Cognitive Security Engine" checked={enableCognitive()} onChange={setEnableCognitive} textColor={themeTextColor()} />
                <ToggleSwitch label="5. McCabe Cyclomatic Complexity Engine" checked={enableCyclomatic()} onChange={setEnableCyclomatic} textColor={themeTextColor()} />
                <ToggleSwitch label="6. Landauer Thermodynamics Heat Limit" checked={enableThermo()} onChange={setEnableThermo} textColor={themeTextColor()} />
                <ToggleSwitch label="7. NIST PQC Classification Engine" checked={enableClassification()} onChange={setEnableClassification} textColor={themeTextColor()} />
                <ToggleSwitch label="8. HoTT Lean 4 Formal Proof Engine" checked={enableHottProof()} onChange={setEnableHottProof} textColor={themeTextColor()} />
                <ToggleSwitch label="9. Microarchitectural DPA Leakage Engine" checked={enableDpa()} onChange={setEnableDpa} textColor={themeTextColor()} />
                <ToggleSwitch label="10. Wasm Linear Memory Safety Engine" checked={enableSandbox()} onChange={setEnableSandbox} textColor={themeTextColor()} />
                <ToggleSwitch label="11. Native FFI Taint Tracker Engine" checked={enableFfiTaint()} onChange={setEnableFfiTaint} textColor={themeTextColor()} />
                <Show when={!isMobileDevice()}>
                  <div class="pq-desktop-only-control" style={{ display: "flex", "flex-direction": "column", gap: "0.25rem" }}>
                    <ToggleSwitch label="12. Relativistic Light-Cone RTT Engine" checked={enableRelativistic()} onChange={setEnableRelativistic} textColor={themeTextColor()} />
                    <ToggleSwitch label="13. Cosmic Pulsar Radio Clock Engine" checked={enablePulsarClock()} onChange={setEnablePulsarClock} textColor={themeTextColor()} />
                    <ToggleSwitch label="14. BioBrick Genetic Parts Engine" checked={enableBioBrick()} onChange={setEnableBioBrick} textColor={themeTextColor()} />
                  </div>
                </Show>
                <ToggleSwitch label={`${isMobileDevice() ? "12" : "15"}. OpenQASM Grover QPU Engine`} checked={enableQasmGrover()} onChange={setEnableQasmGrover} textColor={themeTextColor()} />
                <ToggleSwitch label={`${isMobileDevice() ? "13" : "16"}. OWASP CycloneDX 1.7 CBOM Engine`} checked={enableCbom()} onChange={setEnableCbom} textColor={themeTextColor()} />
              </div>
            </div>

            {/* Advanced Solver Settings */}
            <div style={{ ...themeSidebarCardStyle(), padding: "1rem" }}>
              <h3 style={{ margin: "0 0 0.6rem 0", "font-size": "0.825rem", color: "#d97706", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>Advanced Solver Settings</h3>
              <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                <Show when={!isMobileDevice()}>
                  <div class="pq-desktop-only-control">
                    <label for="input-z3-timeout" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>Z3 Timeout (seconds)</label>
                    <input id="input-z3-timeout" type="number" min="1" max="300" value={z3TimeoutSec()} onInput={(e) => { const n = parseInt(e.currentTarget.value, 10); if (Number.isFinite(n)) setZ3TimeoutSec(Math.min(300, Math.max(1, n))); }} style={{ ...themeSidebarFieldStyle() }} />
                  </div>
                </Show>
                <div>
                  <label for="input-thermo-temp" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>Operating Temp (Kelvin)</label>
                  <input id="input-thermo-temp" type="number" min="0.001" step="0.1" value={thermoTempKelvin()} onInput={(e) => { const n = parseFloat(e.currentTarget.value); if (Number.isFinite(n) && n > 0) setThermoTempKelvin(n); }} style={{ ...themeSidebarFieldStyle() }} />
                </div>
                <div>
                  <label for="input-qpu-qubits" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>QPU Grover Qubits</label>
                  <input id="input-qpu-qubits" type="number" min="1" max="12" value={qpuNumQubits()} onInput={(e) => { const n = parseInt(e.currentTarget.value, 10); if (Number.isFinite(n)) setQpuNumQubits(Math.min(12, Math.max(1, n))); }} style={{ ...themeSidebarFieldStyle() }} />
                </div>
                <div>
                  <label for="input-qpu-target-bitstring" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.25rem", "font-weight": "300" }}>QPU Target Bitstring</label>
                  <input id="input-qpu-target-bitstring" type="text" pattern="[01]+" value={qpuTargetBitstring()} onInput={(e) => { const bits = e.currentTarget.value.replace(/[^01]/g, ""); if (bits.length > 0) setQpuTargetBitstring(bits); }} style={{ ...themeSidebarFieldStyle() }} />
                </div>
              </div>
            </div>

            {/* Shift-Left Git Pre-Commit Hook Manager (Desktop CLI/Git only — hidden on mobile browsers) */}
            <Show when={!isMobileDevice()}>
              <div class="pq-desktop-only-control" style={{ ...themeSidebarCardStyle(), padding: "1rem" }}>
                <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "flex-wrap": "wrap", gap: "0.45rem 0.75rem", "margin-bottom": "0.65rem" }}>
                  <h3 style={{ margin: 0, "font-size": "0.825rem", color: "#10b981", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif", "line-height": "1.35" }}>
                    Shift-Left Git Pre-Commit Hook
                  </h3>
                  <span style={{ "font-size": "0.66rem", padding: "0.18rem 0.55rem", "border-radius": "9999px", background: "rgba(16, 185, 129, 0.15)", color: "#10b981", "font-weight": "600", "white-space": "nowrap", "flex-shrink": 0, "line-height": "1.2" }}>
                    Sub-15ms Incremental AST
                  </span>
                </div>

                <p style={{ "font-size": "0.74rem", color: themeSubTextColor(), margin: "0 0 0.75rem 0", "line-height": "1.4" }}>
                  Intercept and block quantum-vulnerable commits before they reach remote repositories. Scans only staged changes (git diff --cached) with zero CI wait overhead.
                </p>

                <div style={{ display: "flex", "flex-direction": "column", gap: "0.65rem" }}>
                  <div>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.3rem" }}>
                      <span style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>CLI Auto-Installer</span>
                      <CopyIconButton
                        text={() => "pqcanary hooks install"}
                        copied={copiedHookInstallCmd()}
                        onCopy={() => {
                          setCopiedHookInstallCmd(true);
                          setTimeout(() => setCopiedHookInstallCmd(false), 2000);
                        }}
                        label="Copy CLI hook install command"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                    <pre
                      class="pq-clickable-code"
                      onClick={(e) => copyOnCodeClick(e, "pqcanary hooks install", setCopiedHookInstallCmd)}
                      title="Click to copy command"
                      style={{
                        margin: 0,
                        padding: "0.55rem 0.75rem",
                        "border-radius": "8px",
                        background: isDarkMode() ? "rgba(0,0,0,0.4)" : "rgba(255,255,255,0.6)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.08)",
                        color: isDarkMode() ? "#34d399" : "#059669",
                        "font-family": "'JetBrains Mono', monospace",
                        "font-size": "0.74rem"
                      }}
                    >
                      pqcanary hooks install
                    </pre>
                  </div>

                  <div>
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.3rem" }}>
                      <span style={{ "font-size": "0.72rem", color: themeSubTextColor() }}>Direct .git/hooks/pre-commit Script</span>
                      <CopyIconButton
                        text={() => `#!/bin/sh\n# PQCanary Shift-Left Pre-Commit Hook\nif command -v pqcanary >/dev/null 2>&1; then\n  pqcanary hooks run\nelse\n  exit 0\nfi\n`}
                        copied={copiedPreCommitHook()}
                        onCopy={() => {
                          setCopiedPreCommitHook(true);
                          setTimeout(() => setCopiedPreCommitHook(false), 2000);
                        }}
                        label="Copy pre-commit hook script"
                        isDarkMode={isDarkMode()}
                      />
                    </div>
                    <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>
                      Uninstall anytime with:{" "}
                      <code
                        class="pq-clickable-code"
                        onClick={(e) => copyOnCodeClick(e, "pqcanary hooks uninstall")}
                        title="Click to copy command"
                        style={{ color: "#f59e0b", padding: "0.1rem 0.3rem", "border-radius": "4px" }}
                      >
                        pqcanary hooks uninstall
                      </code>
                    </div>
                  </div>
                </div>
              </div>
            </Show>
          </div>
        </Show>

        {/* Tab 2: Rules Catalog Content */}
        <Show when={activeSidebarTab() === "rules"}>
          <div
            ref={(el) => props.onRulesScrollRef(el)}
            id="sidebar-rules-scroll"
            class="pq-scroll-fade-mask"
            data-lenis-prevent="true"
            onScroll={scheduleSave}
            style={{
              position: "relative",
              "z-index": 1,
              flex: 1,
              "overflow-y": "auto",
              display: "flex",
              "flex-direction": "column",
              gap: "1.25rem",
              margin: isCompactMobile() ? "0 -0.45rem" : "0 -1.75rem",
              padding: isCompactMobile()
                ? "0.75rem 0.45rem calc(3.5rem + env(safe-area-inset-bottom, 0px)) 0.45rem"
                : "0.75rem 1.75rem 3.5rem 1.75rem"
            }}
          >
            {/* Search & Filter Controls Card (with 100% Cloudy Glassmorphism) */}
            <div style={{ ...themeSidebarCardStyle(), position: "relative", "z-index": 60, padding: "1rem", display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
              {/* Search Input with Search Icon and Clear X Button (inspired by artei-main /catalog) */}
              <div style={{ position: "relative" }}>
                <svg style={{ position: "absolute", left: "0.85rem", top: "50%", transform: "translateY(-50%)", color: themeSubTextColor(), "pointer-events": "none", "z-index": 2 }} width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="11" cy="11" r="8"></circle>
                  <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                </svg>
                <input
                  id="input-rules-search"
                  type="text"
                  aria-label="Search cryptographic rules"
                  placeholder="Search rule ID, name, CVE, description, tag..."
                  value={rulesSearchQuery()}
                  onInput={(e) => setRulesSearchQuery(e.currentTarget.value)}
                  style={{
                    ...themeSidebarFieldStyle(),
                    "padding-left": "2.35rem",
                    "padding-right": rulesSearchQuery().length > 0 ? "2.35rem" : "0.95rem",
                    "font-size": "0.825rem",
                    "border-radius": "20px",
                    "text-overflow": "ellipsis",
                    "white-space": "nowrap",
                    overflow: "hidden"
                  }}
                />
                <Show when={rulesSearchQuery().length > 0}>
                  <button
                    type="button"
                    onClick={() => setRulesSearchQuery("")}
                    title="Clear search"
                    aria-label="Clear search"
                    style={{
                      position: "absolute",
                      right: "0.75rem",
                      top: "50%",
                      transform: "translateY(-50%)",
                      background: "transparent",
                      border: "none",
                      color: themeSubTextColor(),
                      cursor: "pointer",
                      display: "flex",
                      "align-items": "center",
                      "justify-content": "center",
                      padding: "2px",
                      "border-radius": "50%",
                      transition: "transform 150ms ease, color 150ms ease"
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.transform = "translateY(-50%) scale(1.15)";
                      e.currentTarget.style.color = "#F59E0B";
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.transform = "translateY(-50%) scale(1)";
                      e.currentTarget.style.color = themeSubTextColor();
                    }}
                  >
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                      <line x1="18" y1="6" x2="6" y2="18"></line>
                      <line x1="6" y1="6" x2="18" y2="18"></line>
                    </svg>
                  </button>
                </Show>
              </div>

              {/* Filter Dropdowns — 3 Multi-Select Dropdowns */}
              <div style={{ display: "flex", gap: "0.5rem", "flex-wrap": "wrap" }}>
                <MultiSelect
                  id="select-rules-category"
                  ariaLabel="Filter rules by category"
                  selected={selectedRuleCategory()}
                  onChange={setSelectedRuleCategory}
                  options={ruleCategories()}
                  allLabel="All Categories"
                  isDarkMode={isDarkMode()}
                  textColor={themeTextColor()}
                  subTextColor={themeSubTextColor()}
                  flex="1"
                  minWidth="140px"
                />

                <MultiSelect
                  id="select-rules-severity"
                  ariaLabel="Filter rules by severity"
                  selected={selectedRuleSeverity()}
                  onChange={setSelectedRuleSeverity}
                  options={["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
                  allLabel="All Severities"
                  isDarkMode={isDarkMode()}
                  textColor={themeTextColor()}
                  subTextColor={themeSubTextColor()}
                  flex="1"
                  minWidth="120px"
                />

                <MultiSelect
                  id="select-rules-quantum-risk"
                  ariaLabel="Filter rules by quantum risk"
                  selected={selectedRuleQuantumRisk()}
                  onChange={setSelectedRuleQuantumRisk}
                  options={["VULNERABLE", "HYBRID", "PARTIAL", "SAFE"]}
                  allLabel="All Quantum Risk"
                  isDarkMode={isDarkMode()}
                  textColor={themeTextColor()}
                  subTextColor={themeSubTextColor()}
                  flex="1"
                  minWidth="130px"
                />
              </div>

              {/* Counts & Reset */}
              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "font-size": "0.725rem", color: themeSubTextColor() }}>
                <span>Showing {filteredRules().length} of {rulesList().length} rules</span>
                <button
                  id="btn-reset-rules-filter"
                  type="button"
                  onClick={() => {
                    setRulesSearchQuery("");
                    setSelectedRuleCategory([]);
                    setSelectedRuleSeverity([]);
                    setSelectedRuleQuantumRisk([]);
                  }}
                  style={{
                    background: "none",
                    border: "none",
                    color: "#f59e0b",
                    cursor: (rulesSearchQuery().length > 0 || selectedRuleCategory().length > 0 || selectedRuleSeverity().length > 0 || selectedRuleQuantumRisk().length > 0) ? "pointer" : "default",
                    "font-size": "0.725rem",
                    padding: 0,
                    display: "inline-block",
                    opacity: (rulesSearchQuery().length > 0 || selectedRuleCategory().length > 0 || selectedRuleSeverity().length > 0 || selectedRuleQuantumRisk().length > 0) ? 1 : 0,
                    visibility: (rulesSearchQuery().length > 0 || selectedRuleCategory().length > 0 || selectedRuleSeverity().length > 0 || selectedRuleQuantumRisk().length > 0) ? "visible" : "hidden",
                    "pointer-events": (rulesSearchQuery().length > 0 || selectedRuleCategory().length > 0 || selectedRuleSeverity().length > 0 || selectedRuleQuantumRisk().length > 0) ? "auto" : "none",
                    transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), visibility 0.28s"
                  }}
                >
                  Reset filters
                </button>
              </div>
            </div>
            <Show when={isLoadingRules()}>
              <div style={{ "text-align": "center", padding: "3rem 1rem", color: themeSubTextColor() }}>
                <span style={{ "font-size": "0.85rem" }}>Loading rule catalog from backend...</span>
              </div>
            </Show>

            <Show when={!isLoadingRules() && filteredRules().length === 0}>
              <div style={{ "text-align": "center", padding: "3rem 1rem", color: themeSubTextColor() }}>
                <span style={{ "font-size": "0.85rem" }}>No rules match your search criteria.</span>
              </div>
            </Show>

            <For each={filteredRules()}>
              {(rule) => {
                const isExpanded = () => expandedRuleId() === rule.id;
                const sevColor = () => {
                  switch (rule.severity.toUpperCase()) {
                    case "CRITICAL": return "#ef4444";
                    case "HIGH": return "#f97316";
                    case "MEDIUM": return "#f59e0b";
                    case "LOW": return "#10b981";
                    default: return "#6b7280";
                  }
                };
                const qrColor = () => {
                  switch (rule.quantum_risk.toUpperCase()) {
                    case "VULNERABLE": return "#ef4444";
                    case "PARTIAL": return "#f59e0b";
                    case "HYBRID": return "#8b5cf6";
                    case "SAFE": return "#10b981";
                    default: return "#6b7280";
                  }
                };

                return (
                  <div
                    id={`rule-item-${rule.id}`}
                    style={{
                      ...themeSidebarCardStyle(),
                      padding: "0.85rem 1rem",
                      cursor: "pointer",
                      transition: "all 0.25s cubic-bezier(0.16, 1, 0.3, 1)",
                      border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)"
                    }}
                    onClick={() => setExpandedRuleId(isExpanded() ? null : rule.id)}
                  >
                    {/* Top Row: Name and Badges */}
                    <div style={{ display: "flex", "align-items": "flex-start", "justify-content": "space-between", gap: "0.5rem" }}>
                      <div>
                        <div style={{ "font-size": "0.85rem", "font-weight": "500", color: themeTextColor() }}>
                          {rule.name}
                        </div>
                        <div style={{ "font-size": "0.72rem", color: "#f59e0b", "font-family": "monospace", "margin-top": "0.15rem" }}>
                          {rule.id}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: "0.35rem", "flex-shrink": "0" }}>
                        <span style={{ "font-size": "0.65rem", padding: "0.15rem 0.45rem", "border-radius": "9999px", background: `${sevColor()}22`, color: sevColor(), "font-weight": "600" }}>
                          {rule.severity}
                        </span>
                        <span style={{ "font-size": "0.65rem", padding: "0.15rem 0.45rem", "border-radius": "9999px", background: `${qrColor()}22`, color: qrColor(), "font-weight": "600" }}>
                          {rule.quantum_risk}
                        </span>
                      </div>
                    </div>

                    {/* Category Pill */}
                    <div style={{ "margin-top": "0.35rem" }}>
                      <span style={{ "font-size": "0.68rem", color: themeSubTextColor(), background: isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.04)", padding: "0.1rem 0.4rem", "border-radius": "4px", border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.05)" }}>
                        {rule.category}
                      </span>
                    </div>

                    {/* Description preview */}
                    <p style={{ margin: "0.45rem 0 0 0", "font-size": "0.76rem", color: themeSubTextColor(), "line-height": "1.35" }}>
                      {rule.description}
                    </p>

                    {/* Smooth Sliding & Fading Accordion for Rule Details */}
                    <div style={{
                      display: "grid",
                      "grid-template-rows": isExpanded() ? "1fr" : "0fr",
                      transition: "grid-template-rows 0.3s cubic-bezier(0.16, 1, 0.3, 1)",
                      overflow: "hidden"
                    }}>
                      <div style={{
                        "min-height": 0,
                        opacity: isExpanded() ? 1 : 0,
                        transform: isExpanded() ? "translateY(0)" : "translateY(-6px)",
                        transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.3s cubic-bezier(0.16, 1, 0.3, 1)"
                      }}>
                        <div style={{ "margin-top": "0.75rem", "padding-top": "0.75rem", "border-top": isDarkMode() ? "1px solid rgba(255, 255, 255, 0.08)" : "1px solid rgba(255, 255, 255, 0.5)", display: "flex", "flex-direction": "column", gap: "0.6rem" }}>
                          {/* Recommended Remediation Container with Glassmorphism */}
                          <div style={{
                            background: isDarkMode() ? "rgba(0, 0, 0, 0.38)" : "rgba(255, 255, 255, 0.5)",
                            "backdrop-filter": "blur(16px)",
                            "-webkit-backdrop-filter": "blur(16px)",
                            padding: "0.75rem 0.9rem",
                            "border-radius": "12px",
                            border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                            "box-shadow": "inset 0 1px 2px rgba(0, 0, 0, 0.03)"
                          }}>
                            <div style={{ "font-size": "0.7rem", "font-weight": "600", color: "#10b981", "margin-bottom": "0.2rem" }}>Recommended Remediation:</div>
                            <div style={{ "font-size": "0.74rem", color: themeTextColor(), "line-height": "1.35" }}>
                              {rule.remediation}
                            </div>
                          </div>

                          {/* Regex Detection Pattern Container with Glassmorphism */}
                          <div
                            class="pq-clickable-code"
                            onClick={(e) => copyOnCodeClick(e, rule.regex_pattern)}
                            title="Click to copy regex pattern"
                            style={{
                              background: isDarkMode() ? "rgba(0, 0, 0, 0.38)" : "rgba(255, 255, 255, 0.5)",
                              "backdrop-filter": "blur(16px)",
                              "-webkit-backdrop-filter": "blur(16px)",
                              padding: "0.65rem 0.85rem",
                              "border-radius": "12px",
                              border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                              "box-shadow": "inset 0 1px 2px rgba(0, 0, 0, 0.03)"
                            }}
                          >
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", gap: "0.5rem", "margin-bottom": "0.2rem" }}>
                              <span style={{ "font-size": "0.7rem", "font-weight": "600", color: "#0284c7" }}>Detection Pattern (Regex):</span>
                              <CopyIconButton text={() => rule.regex_pattern} label="Copy regex pattern" isDarkMode={isDarkMode()} size={13} style={{ width: "24px", height: "24px" }} />
                            </div>
                            <pre style={{ margin: 0, padding: 0, background: "transparent", border: "none", "font-size": "0.7rem", "font-family": "monospace", color: isDarkMode() ? "#38bdf8" : "#0284c7", "white-space": "pre-wrap", "word-break": "break-all" }}>
                              {rule.regex_pattern}
                            </pre>
                          </div>

                          <Show when={rule.tags && rule.tags.length > 0}>
                            <div>
                              <div style={{ "font-size": "0.7rem", "font-weight": "600", color: themeSubTextColor(), "margin-bottom": "0.25rem" }}>Tags:</div>
                              <div style={{ display: "flex", gap: "0.3rem", "flex-wrap": "wrap" }}>
                                <For each={rule.tags}>
                                  {(tag) => (
                                    <span style={{ "font-size": "0.65rem", padding: "0.15rem 0.45rem", "border-radius": "9999px", background: isDarkMode() ? "rgba(255,255,255,0.08)" : "rgba(0,0,0,0.06)", color: themeSubTextColor(), border: isDarkMode() ? "1px solid rgba(255,255,255,0.06)" : "1px solid rgba(0,0,0,0.05)" }}>
                                      #{tag}
                                    </span>
                                  )}
                                </For>
                              </div>
                            </div>
                          </Show>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>

        {/* Tab 3: PQMesh Distributed Fleet Observability Content (Desktop / Local Daemon only) */}
        <Show when={activeSidebarTab() === "mesh" && !isMobileDevice()}>
          <div
            ref={(el) => props.onMeshScrollRef(el)}
            id="sidebar-mesh-scroll"
            class="pq-scroll-fade-mask"
            data-lenis-prevent="true"
            onScroll={scheduleSave}
            style={{
              position: "relative",
              "z-index": 1,
              flex: 1,
              "overflow-y": "auto",
              display: "flex",
              "flex-direction": "column",
              gap: "1.25rem",
              margin: "0 -1.75rem",
              padding: "0.75rem 1.75rem 3.5rem 1.75rem"
            }}
          >
            {/* Mesh Overview & Quick Status Card */}
            <div style={{ ...themeSidebarCardStyle(), padding: "1.25rem" }}>
              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "flex-start", "margin-bottom": "0.85rem", gap: "0.75rem", "flex-wrap": "wrap" }}>
                <div>
                  <div style={{ display: "flex", "align-items": "center", gap: "0.45rem", "margin-bottom": "0.25rem" }}>
                    <span style={{ "font-size": "0.7rem", color: themeSubTextColor(), "text-transform": "uppercase", "letter-spacing": "0.08em", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                      PQMesh Fleet Observability
                    </span>
                    <span style={{
                      padding: "0.12rem 0.5rem",
                      "border-radius": "9999px",
                      "font-size": "0.65rem",
                      "font-weight": "600",
                      background: "rgba(245, 158, 11, 0.15)",
                      color: "#f59e0b"
                    }}>
                      Peer Bus
                    </span>
                  </div>
                  <h3 style={{ margin: 0, "font-size": "0.95rem", color: themeTextColor(), "font-weight": "500" }}>
                    Distributed Mesh Topology
                  </h3>
                  <p style={{ margin: "0.35rem 0 0 0", "font-size": "0.74rem", color: themeSubTextColor(), "line-height": "1.4" }}>
                    Real-time peer synchronization across Kubernetes DaemonSets, IDEs, Browser extensions, and autonomous agents.
                  </p>
                </div>

                <button
                  id="btn-refresh-mesh"
                  onClick={loadFleetMesh}
                  disabled={isMeshLoading()}
                  class="pq-export-btn"
                  style={{
                    ...themeCloudyGlassStyle(),
                    padding: "0.42rem 0.85rem",
                    "font-size": "0.72rem",
                    "border-radius": "9999px",
                    color: "#f59e0b",
                    cursor: isMeshLoading() ? "not-allowed" : "pointer",
                    display: "flex",
                    "align-items": "center",
                    gap: "0.4rem",
                    "font-weight": "500"
                  }}
                >
                  <svg class={isMeshLoading() ? "pq-spinner" : ""} width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <polyline points="23 4 23 10 17 10" />
                    <polyline points="1 20 1 14 7 14" />
                    <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
                  </svg>
                  {isMeshLoading() ? "Syncing..." : "Sync Mesh"}
                </button>
              </div>

              {/* Status Metric Pills */}
              <div style={{ display: "grid", "grid-template-columns": "repeat(3, 1fr)", gap: "0.65rem", "margin-top": "1rem" }}>
                <div style={{
                  background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.45)",
                  border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                  "border-radius": "12px",
                  padding: "0.65rem 0.75rem",
                  "text-align": "center"
                }}>
                  <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#10b981", "font-family": "'Syne', sans-serif" }}>
                    {fleetMeshSummary()?.total_nodes_online ?? 0}
                  </div>
                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.15rem" }}>Nodes Online</div>
                </div>

                <div style={{
                  background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.45)",
                  border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                  "border-radius": "12px",
                  padding: "0.65rem 0.75rem",
                  "text-align": "center"
                }}>
                  <div style={{ "font-size": "1.1rem", "font-weight": "600", color: "#38bdf8", "font-family": "'Syne', sans-serif" }}>
                    {fleetMeshSummary() ? `${fleetMeshSummary()!.fleet_health_score}%` : "—"}
                  </div>
                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.15rem" }}>Fleet Health</div>
                </div>

                <div style={{
                  background: isDarkMode() ? "rgba(0, 0, 0, 0.3)" : "rgba(255, 255, 255, 0.45)",
                  border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(255, 255, 255, 0.6)",
                  "border-radius": "12px",
                  padding: "0.65rem 0.75rem",
                  "text-align": "center"
                }}>
                  <div style={{
                    "font-size": "1.1rem",
                    "font-weight": "600",
                    color: (fleetMeshSummary()?.critical_findings_count ?? 0) > 0 ? "#ef4444" : "#10b981",
                    "font-family": "'Syne', sans-serif"
                  }}>
                    {fleetMeshSummary()?.total_fleet_findings ?? 0}
                  </div>
                  <div style={{ "font-size": "0.68rem", color: themeSubTextColor(), "margin-top": "0.15rem" }}>Fleet Findings</div>
                </div>
              </div>
            </div>

            {/* Connected Operational Mediums Card */}
            <div style={{ ...themeSidebarCardStyle(), padding: "1.25rem" }}>
              <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem" }}>
                <h4 style={{ margin: 0, "font-size": "0.825rem", color: themeTextColor(), "font-weight": "500", "font-family": "'Space Grotesk', sans-serif", "text-transform": "uppercase", "letter-spacing": "0.05em" }}>
                  Active Mediums ({fleetMeshSummary()?.active_nodes?.length ?? 0})
                </h4>
                <span style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>P2P Mesh</span>
              </div>

              <Show when={!fleetMeshSummary() && isMeshLoading()}>
                <div style={{ padding: "1.5rem", "text-align": "center", color: themeSubTextColor(), "font-size": "0.78rem" }}>
                  <div class="pq-spinner" style={{ width: "20px", height: "20px", "border-width": "2px", margin: "0 auto 0.5rem auto", "border-color": "#38bdf8", "border-top-color": "transparent" }} />
                  Connecting to PQMesh peer bus...
                </div>
              </Show>

              <Show when={fleetMeshSummary()}>
                <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                  <For each={fleetMeshSummary()!.active_nodes}>
                    {(node) => (
                      <div style={{
                        background: isDarkMode() ? "rgba(0, 0, 0, 0.28)" : "rgba(255, 255, 255, 0.5)",
                        border: isDarkMode() ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
                        "border-radius": "14px",
                        padding: "0.85rem 1rem",
                        display: "flex",
                        "flex-direction": "column",
                        gap: "0.45rem"
                      }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center" }}>
                          <div style={{ display: "flex", "align-items": "center", gap: "0.45rem" }}>
                            <span style={{
                              width: "7px",
                              height: "7px",
                              "border-radius": "50%",
                              background: node.status === "Online" ? "#10b981" : "#f59e0b",
                              "box-shadow": node.status === "Online" ? "0 0 6px rgba(16, 185, 129, 0.7)" : "none",
                              display: "inline-block"
                            }} />
                            <strong style={{ "font-size": "0.825rem", color: themeTextColor() }}>{node.medium}</strong>
                          </div>
                          <span style={{
                            padding: "0.1rem 0.45rem",
                            "border-radius": "4px",
                            "font-size": "0.66rem",
                            "font-family": "monospace",
                            background: isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.05)",
                            color: themeSubTextColor()
                          }}>
                            v{node.version}
                          </span>
                        </div>

                        <div style={{ "font-size": "0.76rem", color: isDarkMode() ? "#f3f4f6" : "#374151", "font-weight": "400" }}>
                          {node.label}
                        </div>

                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor() }}>
                          Context: <code style={{ color: "#f59e0b" }}>{node.active_context}</code>
                        </div>

                        <div style={{
                          display: "flex",
                          "justify-content": "space-between",
                          "align-items": "center",
                          "padding-top": "0.4rem",
                          "margin-top": "0.15rem",
                          "border-top": isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)",
                          "font-size": "0.7rem",
                          color: themeSubTextColor()
                        }}>
                          <span>Scans: <strong style={{ color: themeTextColor() }}>{node.scans_count}</strong></span>
                          <span>Findings: <strong style={{ color: node.findings_count > 0 ? "#ef4444" : "#10b981" }}>{node.findings_count}</strong></span>
                          <span>Patches: <strong style={{ color: "#34d399" }}>{node.patches_applied}</strong></span>
                        </div>
                      </div>
                    )}
                  </For>
                </div>
              </Show>
            </div>

            {/* Real-time Telemetry Event Log Card */}
            <Show when={fleetMeshSummary()}>
              <div style={{ ...themeSidebarCardStyle(), padding: "1.25rem" }}>
                <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.85rem" }}>
                  <h4 style={{ margin: 0, "font-size": "0.825rem", color: "#f59e0b", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                    Cross-Medium Telemetry ({fleetMeshSummary()!.recent_events.length})
                  </h4>
                  <span style={{ "font-size": "0.68rem", color: themeSubTextColor() }}>Live Peer Bus</span>
                </div>

                <div style={{ display: "flex", "flex-direction": "column", gap: "0.55rem", "max-height": "260px", "overflow-y": "auto" }}>
                  <For each={fleetMeshSummary()!.recent_events}>
                    {(evt) => (
                      <div style={{
                        padding: "0.6rem 0.8rem",
                        "border-radius": "10px",
                        background: isDarkMode() ? "rgba(0,0,0,0.28)" : "rgba(255,255,255,0.45)",
                        border: isDarkMode() ? "1px solid rgba(255,255,255,0.05)" : "1px solid rgba(0,0,0,0.05)"
                      }}>
                        <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.25rem" }}>
                          <span style={{
                            "font-size": "0.64rem",
                            padding: "0.1rem 0.4rem",
                            "border-radius": "9999px",
                            "font-weight": "600",
                            background: evt.severity === "CRITICAL" ? "rgba(239, 68, 68, 0.15)" : evt.severity === "HIGH" ? "rgba(245, 158, 11, 0.15)" : evt.severity === "MEDIUM" ? "rgba(56, 189, 248, 0.15)" : "rgba(16, 185, 129, 0.15)",
                            color: evt.severity === "CRITICAL" ? (isDarkMode() ? "#f87171" : "#b91c1c") : evt.severity === "HIGH" ? (isDarkMode() ? "#fbbf24" : "#b45309") : evt.severity === "MEDIUM" ? (isDarkMode() ? "#38bdf8" : "#0284c7") : (isDarkMode() ? "#34d399" : "#047857")
                          }}>
                            {evt.severity}
                          </span>
                          <span style={{ "font-size": "0.66rem", color: themeSubTextColor(), "font-family": "monospace" }}>
                            {evt.source_medium}
                          </span>
                        </div>
                        <div style={{ "font-size": "0.76rem", "font-weight": "500", color: themeTextColor() }}>
                          {evt.title}
                        </div>
                        <div style={{ "font-size": "0.7rem", color: themeSubTextColor(), "margin-top": "0.15rem", "line-height": "1.3" }}>
                          {evt.details}
                        </div>
                      </div>
                    )}
                  </For>
                </div>
              </div>
            </Show>

            {/* Broadcast Directive to Fleet Card */}
            <div style={{ ...themeSidebarCardStyle(), position: "relative", "z-index": 60, padding: "1.25rem" }}>
              <h4 style={{ margin: "0 0 0.35rem 0", "font-size": "0.825rem", color: "#f59e0b", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                Broadcast Directive to Active Fleet
              </h4>
              <p style={{ margin: "0 0 0.85rem 0", "font-size": "0.73rem", color: themeSubTextColor(), "line-height": "1.35" }}>
                Publish cryptographic mandates, trigger automated AST remediation across IDEs, or initiate policy re-evaluations across Kubernetes nodes.
              </p>

              <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                <div>
                  <label for="select-broadcast-severity" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.35rem", "font-weight": "300" }}>
                    Directive Severity
                  </label>
                  <SingleSelect
                    id="select-broadcast-severity"
                    ariaLabel="Directive Severity"
                    value={broadcastSeverity()}
                    onChange={(val) => setBroadcastSeverity(val as any)}
                    options={[
                      { value: "INFO", label: "INFO: Operational Sync Notification" },
                      { value: "MEDIUM", label: "MEDIUM: Cryptographic Migration Advisory" },
                      { value: "HIGH", label: "HIGH: Immediate Algorithm Deprecation Warning" },
                      { value: "CRITICAL", label: "CRITICAL: Emergency Fleet Key Rotation Mandate" }
                    ]}
                    isDarkMode={isDarkMode()}
                    textColor={themeTextColor()}
                    subTextColor={themeSubTextColor()}
                  />
                </div>

                <div>
                  <label for="input-broadcast-message" style={{ display: "block", "font-size": "0.75rem", color: themeSubTextColor(), "margin-bottom": "0.35rem", "font-weight": "300" }}>
                    Broadcast Payload / Mitigation Directive
                  </label>
                  <input
                    id="input-broadcast-message"
                    type="text"
                    placeholder="e.g. Mandate ML-KEM-768 for all TLS v1.3 handshakes"
                    value={broadcastMessageInput()}
                    onInput={(e) => setBroadcastMessageInput(e.currentTarget.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") handleBroadcastSubmit(); }}
                    style={{ ...themeSidebarFieldStyle() }}
                  />
                </div>

                <Show when={broadcastFeedback()}>
                  <div style={{
                    padding: "0.45rem 0.75rem",
                    "border-radius": "10px",
                    "font-size": "0.72rem",
                    background: broadcastFeedback()!.toLowerCase().includes("error") ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)",
                    color: broadcastFeedback()!.toLowerCase().includes("error") ? "#ef4444" : "#10b981",
                    border: broadcastFeedback()!.toLowerCase().includes("error") ? "1px solid rgba(239, 68, 68, 0.2)" : "1px solid rgba(16, 185, 129, 0.2)"
                  }}>
                    {broadcastFeedback()}
                  </div>
                </Show>

                <button
                  id="btn-broadcast-fleet"
                  onClick={handleBroadcastSubmit}
                  disabled={!broadcastMessageInput().trim()}
                  class="pq-export-btn"
                  style={{
                    width: "100%",
                    padding: "0.6rem 1.25rem",
                    "border-radius": "20px",
                    border: "none",
                    background: broadcastMessageInput().trim() ? "linear-gradient(135deg, #F59E0B 0%, #D97706 100%)" : (isDarkMode() ? "rgba(255,255,255,0.06)" : "rgba(0,0,0,0.06)"),
                    color: broadcastMessageInput().trim() ? "#ffffff" : themeSubTextColor(),
                    cursor: broadcastMessageInput().trim() ? "pointer" : "not-allowed",
                    "font-weight": "600",
                    "font-size": "0.78rem",
                    transition: "all 0.2s cubic-bezier(0.16, 1, 0.3, 1)",
                    "box-shadow": broadcastMessageInput().trim() ? "0 4px 14px rgba(245, 158, 11, 0.3)" : "none"
                  }}
                >
                  Publish Directive to Fleet Bus
                </button>
              </div>
            </div>
          </div>
        </Show>
      </div>
    </>
  );
}
