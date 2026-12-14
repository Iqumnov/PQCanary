import { Show, type Accessor } from "solid-js";
import { analyzeInputType } from "../lib/auditHelpers";

export interface AuditInputWorkspaceProps {
  isDarkMode: Accessor<boolean>;
  isMobileDevice: Accessor<boolean>;
  hasAudited: Accessor<boolean>;
  hasContent: Accessor<boolean>;
  isMultilineInput: Accessor<boolean>;
  heroPaddingTop: Accessor<number>;
  multilineBottomPad: Accessor<number>;
  universalInput: Accessor<string>;
  isScanning: Accessor<boolean>;
  isFolderLoading: Accessor<boolean>;
  isIndicatorActive: Accessor<boolean>;
  displayLoadingText: Accessor<string>;
  exportFormat: Accessor<string>;
  error: Accessor<string | null>;
  themeTextColor: Accessor<string>;
  themeSubTextColor: Accessor<string>;
  themeCloudyGlassBg: Accessor<string>;
  themeCloudyGlassStyle: Accessor<Record<string, any>>;
  computeExactContentWidthPx: () => number;
  onPrimarySectionRef: (el: HTMLElement) => void;
  onTextareaRef: (el: HTMLTextAreaElement) => void;
  onActionControlsRef: (el: HTMLDivElement) => void;
  onBaselineInputRef: (el: HTMLInputElement) => void;
  onFocusTextarea: (e: MouseEvent) => void;
  onTextareaInput: (e: InputEvent & { currentTarget: HTMLTextAreaElement; target: Element }) => void;
  onTextareaKeyUp: (e: KeyboardEvent & { currentTarget: HTMLTextAreaElement; target: Element }) => void;
  onTextareaPaste: () => void;
  onTextareaKeyDown: (e: KeyboardEvent) => void;
  syncCaretRow: () => void;
  handleDragOver: (e: DragEvent) => void;
  handleDrop: (e: DragEvent) => void;
  runUnifiedAudit: () => void;
  startBrowserPickerScan: () => void;
  startFilePickerScan: () => void;
  runHostSystemAudit: () => void;
  exportHtmlReport: () => void;
  exportPdfReport: () => void;
  exportMarkdownReport: () => void;
  downloadCbomExport: () => void;
  exportCbomReport: () => void;
  exportSarifReport: () => void;
  exportCsvReport: () => void;
  exportJsonReport: () => void;
  triggerBaselinePicker: () => void;
  handleBaselineFileSelect: (e: Event) => void;
  resetAudit: () => void;
}

export function AuditInputWorkspace(props: AuditInputWorkspaceProps) {
  return (
    <>
      <section
        ref={props.onPrimarySectionRef}
        id="primary-input-container"
        onDragOver={props.handleDragOver}
        onDrop={props.handleDrop}
        style={{
          background: "transparent",
          border: "none",
          padding: "0",
          margin: "0 auto",
          "max-width": "760px",
          width: "100%",
          display: "flex",
          "flex-direction": "column",
          "align-items": "center",
          "justify-content": "flex-start",
          "padding-top": (props.hasAudited() || props.isMultilineInput()) ? "clamp(1.5rem, 4vh, 2.5rem)" : `${props.heroPaddingTop()}px`,
          "padding-bottom": props.hasAudited()
            ? "0px"
            : (props.isMobileDevice()
                ? (props.hasContent() ? "1.25rem" : "0px")
                : (props.isMultilineInput() ? `${props.multilineBottomPad()}px` : (props.hasContent() ? "2.5rem" : "0px"))),
          "transition": "padding-top 0.35s cubic-bezier(0.16, 1, 0.3, 1), padding-bottom 0.35s cubic-bezier(0.16, 1, 0.3, 1)",
          "box-sizing": "border-box"
        }}
      >
        {/* Type Tag Container */}
        <div style={{
          "text-align": "center",
          "margin-bottom": "0.75rem",
          display: "flex",
          "justify-content": "center",
          "align-items": "center",
          width: "100%",
          height: "28px",
          opacity: props.hasContent() ? 1 : 0,
          transform: props.hasContent() ? "scale(1) translateY(0)" : "scale(0.92) translateY(-4px)",
          transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1), transform 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
          "pointer-events": props.hasContent() ? "auto" : "none"
        }}>
          <span style={{ "font-size": "0.75rem", color: "#b45309", background: "rgba(251, 191, 36, 0.15)", border: "none", padding: "0.2rem 0.65rem", "border-radius": "9999px", "font-weight": "400", "font-family": "'Space Grotesk', sans-serif" }}>
            {analyzeInputType(props.universalInput())}
          </span>
        </div>

        {/* Text Block Container */}
        <div
          onClick={props.onFocusTextarea}
          style={{
            position: "relative",
            width: "100%",
            "max-width": "100%",
            margin: "0 auto",
            display: "flex",
            "flex-direction": "column",
            "align-items": "center",
            "justify-content": "center",
            cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "text"
          }}
        >
          <label
            for="universal-audit-input"
            style={{ position: "absolute", width: "1px", height: "1px", padding: "0", margin: "-1px", overflow: "hidden", clip: "rect(0, 0, 0, 0)", "white-space": "nowrap", border: "0" }}
          >
            Universal Post-Quantum Cryptographic Audit Input
          </label>
          <textarea
            id="universal-audit-input"
            ref={props.onTextareaRef}
            aria-label="Universal Post-Quantum Cryptographic Audit Input"
            spellcheck={false}
            autocorrect="off"
            autocapitalize="off"
            data-gramm="false"
            data-enable-gramm="false"
            readOnly={(props.isScanning() || props.isFolderLoading()) ? true : undefined}
            value={props.universalInput()}
            onInput={props.onTextareaInput}
            onClick={props.syncCaretRow}
            onSelect={props.syncCaretRow}
            onFocus={props.syncCaretRow}
            onKeyUp={props.onTextareaKeyUp}
            onScroll={(e) => {
              if (e.currentTarget.scrollTop !== 0) {
                e.currentTarget.scrollTop = 0;
              }
            }}
            onPaste={props.onTextareaPaste}
            onKeyDown={props.onTextareaKeyDown}
            onBlur={() => {
              // Do not force-steal focus inside blur events to prevent browser scroll-into-view fighting
            }}
            style={{
              width: props.universalInput().length > 0 ? `${props.computeExactContentWidthPx()}px` : "100%",
              "max-width": "100%",
              margin: "0 auto",
              background: "transparent",
              color: props.themeTextColor(),
              border: "none",
              padding: "0.8rem 0.5rem",
              cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "text",
              "font-family": "'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'SF Mono', Consolas, monospace",
              "font-size": "clamp(1rem, 2.2vw, 1.25rem)",
              "font-weight": "300",
              "line-height": "1.6",
              "letter-spacing": "-0.01em",
              "text-align": props.universalInput().length > 0 ? "left" : "center",
              "text-align-last": props.universalInput().length > 0 ? "left" : "center",
              "white-space": "pre-wrap",
              "word-break": "break-word",
              "overflow-wrap": "anywhere",
              "tab-size": "2",
              "-moz-tab-size": "2",
              "box-sizing": "border-box",
              outline: "none",
              resize: "none",
              overflow: "hidden"
            }}
          />
        </div>

        {/* Action Controls Row with Fluid FLIP Geometry Transitions */}
        <div
          ref={props.onActionControlsRef}
          id="action-controls-row"
          style={{
            display: "flex",
            "flex-direction": "column",
            "align-items": "center",
            "justify-content": "center",
            width: "100%",
            "margin-top": "1.25rem",
            "will-change": "transform"
          }}
        >
          <div style={{
            display: "flex",
            "align-items": "center",
            "justify-content": "center",
            "min-height": "48px",
            width: "100%",
            position: "relative",
            "z-index": 2
          }}>
            {/* Launch Audit Button */}
            <div style={{
              display: "flex",
              "align-items": "center",
              "justify-content": "center",
              opacity: props.hasContent() ? 1 : 0,
              "max-width": props.hasContent() ? "260px" : "0px",
              transform: props.hasContent() ? "scale(1) translateX(0)" : "scale(0.9) translateX(-10px)",
              overflow: props.hasContent() ? "visible" : "hidden",
              padding: props.hasContent() ? "10px 0" : "0",
              "margin-right": props.hasContent() ? "0.75rem" : "0px",
              transition: "all 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
              "pointer-events": props.hasContent() ? "auto" : "none"
            }}>
              <button
                id="btn-launch-audit"
                onClick={(e) => { e.stopPropagation(); props.runUnifiedAudit(); }}
                disabled={props.isScanning() || props.isFolderLoading()}
                style={{
                  background: (props.isScanning() || props.isFolderLoading()) ? "rgba(245, 158, 11, 0.45)" : "linear-gradient(135deg, #F59E0B 0%, #D97706 100%)",
                  color: "#fff",
                  border: "none",
                  height: "44px",
                  padding: "0 2.25rem",
                  cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer",
                  "border-radius": "9999px",
                  "font-weight": "500",
                  "font-size": "0.92rem",
                  "letter-spacing": "-0.01em",
                  "white-space": "nowrap",
                  display: "flex",
                  "align-items": "center",
                  "justify-content": "center",
                  transition: "all 0.28s ease"
                }}
              >
                <Show when={props.isScanning() || props.isFolderLoading()}>
                  <svg class="pq-spinner" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style={{ "margin-right": "0.55rem" }}>
                    <path d="M21 12a9 9 0 1 1-6.219-8.56" />
                  </svg>
                </Show>
                <span>{props.isFolderLoading() ? "Loading..." : props.isScanning() ? "Auditing..." : "Launch Audit"}</span>
              </button>
            </div>

            {/* Folder, File, and Audit Action Buttons Row */}
            <div style={{ display: "inline-flex", "align-items": "center", gap: "0.25rem", "flex-wrap": "wrap", "justify-content": "center" }}>
              {/* 1. Folder Picker Button (Desktop only) */}
              <Show when={!props.isMobileDevice()}>
                <button
                  id="btn-folder-picker"
                  class="pq-desktop-only-control"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (!props.isScanning() && !props.isFolderLoading()) {
                      props.startBrowserPickerScan();
                    }
                  }}
                  disabled={props.isScanning() || props.isFolderLoading()}
                  title="Select Folder to Scan"
                  aria-label="Select Folder to Scan"
                  style={{
                    height: "44px",
                    width: "44px",
                    "flex-shrink": "0",
                    background: "transparent",
                    "background-color": "transparent",
                    border: "none",
                    outline: "none",
                    "box-shadow": "none",
                    "-webkit-tap-highlight-color": "transparent",
                    padding: "0",
                    cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer",
                    opacity: (props.isScanning() || props.isFolderLoading()) ? "0.35" : "1",
                    "pointer-events": (props.isScanning() || props.isFolderLoading()) ? "none" : "auto",
                    display: "flex",
                    "align-items": "center",
                    "justify-content": "center",
                    color: "#b45309",
                    "border-radius": "12px",
                    transition: "opacity 0.28s ease, transform 0.28s ease"
                  }}
                >
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
                  </svg>
                </button>
              </Show>

              {/* 2. File(s) Picker Button */}
              <button
                id="btn-file-picker"
                onClick={(e) => {
                  e.stopPropagation();
                  if (!props.isScanning() && !props.isFolderLoading()) {
                    props.startFilePickerScan();
                  }
                }}
                disabled={props.isScanning() || props.isFolderLoading()}
                title="Select File(s) to Scan (Code, Certificate, Report, or Native Binary)"
                aria-label="Select File or Files to Scan"
                style={{
                  height: "44px",
                  width: "44px",
                  "flex-shrink": "0",
                  background: "transparent",
                  "background-color": "transparent",
                  border: "none",
                  outline: "none",
                  "box-shadow": "none",
                  "-webkit-tap-highlight-color": "transparent",
                  padding: "0",
                  cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer",
                  opacity: (props.isScanning() || props.isFolderLoading()) ? "0.35" : "1",
                  "pointer-events": (props.isScanning() || props.isFolderLoading()) ? "none" : "auto",
                  display: "flex",
                  "align-items": "center",
                  "justify-content": "center",
                  color: "#b45309",
                  "border-radius": "12px",
                  transition: "opacity 0.28s ease, transform 0.28s ease"
                }}
              >
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                  <polyline points="14 2 14 8 20 8"></polyline>
                  <line x1="16" y1="13" x2="8" y2="13"></line>
                  <line x1="16" y1="17" x2="8" y2="17"></line>
                  <line x1="10" y1="9" x2="8" y2="9"></line>
                </svg>
              </button>

              {/* 3. Host System Auditor Button (Desktop / Local Daemon only) */}
              <Show when={!props.isMobileDevice()}>
                <button
                  id="btn-audit-system"
                  class="pq-desktop-only-control"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (!props.isScanning() && !props.isFolderLoading()) {
                      props.runHostSystemAudit();
                    }
                  }}
                  disabled={props.isScanning() || props.isFolderLoading()}
                  title="Audit Host System: Inspect Host OS Cryptography & Live Runtime Processes"
                  aria-label="Audit Host Operating System and Runtime Processes"
                  style={{
                    height: "44px",
                    width: "44px",
                    "flex-shrink": "0",
                    background: "transparent",
                    "background-color": "transparent",
                    border: "none",
                    outline: "none",
                    "box-shadow": "none",
                    "-webkit-tap-highlight-color": "transparent",
                    padding: "0",
                    cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer",
                    opacity: (props.isScanning() || props.isFolderLoading()) ? "0.35" : "1",
                    "pointer-events": (props.isScanning() || props.isFolderLoading()) ? "none" : "auto",
                    display: "flex",
                    "align-items": "center",
                    "justify-content": "center",
                    color: "#b45309",
                    "border-radius": "12px",
                    transition: "opacity 0.28s ease, transform 0.28s ease"
                  }}
                >
                  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="2" y="3" width="20" height="14" rx="2" />
                    <line x1="8" y1="21" x2="16" y2="21" />
                    <line x1="12" y1="17" x2="12" y2="21" />
                    <polyline points="7 10 10 13 13 8 17 11" />
                  </svg>
                </button>
              </Show>
            </div>
          </div>

          {/* Non-blocking Project Loading Status Indicator */}
          <div
            style={{
              position: "relative",
              width: "100%",
              display: props.isIndicatorActive() ? "flex" : "none",
              "justify-content": "center",
              height: props.isIndicatorActive() ? "48px" : "0px",
              overflow: "hidden",
              "margin-top": props.isIndicatorActive() ? "0.5rem" : "0px",
              transition: "height 0.36s cubic-bezier(0.16, 1, 0.3, 1), margin-top 0.36s cubic-bezier(0.16, 1, 0.3, 1)",
              "pointer-events": props.isIndicatorActive() ? "auto" : "none"
            }}
          >
            <div
              id="audit-loading-indicator"
              style={{
                position: "absolute",
                top: "14px",
                left: "50%",
                display: props.isIndicatorActive() ? "inline-flex" : "none",
                "align-items": "center",
                gap: "0.6rem",
                padding: "0.45rem 1.15rem",
                "background-color": props.themeCloudyGlassBg(),
                "backdrop-filter": "blur(20px) saturate(180%)",
                "-webkit-backdrop-filter": "blur(20px) saturate(180%)",
                border: props.isDarkMode() ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
                "box-shadow": props.isDarkMode()
                  ? "inset 0 1px 2px rgba(0, 0, 0, 0.8), 0 20px 40px -15px rgba(0, 0, 0, 0.8)"
                  : "inset 0 1px 2px rgba(255, 255, 255, 0.8), 0 20px 45px -15px rgba(245, 158, 11, 0.12)",
                "border-radius": "9999px",
                color: "#F59E0B",
                "font-size": "0.825rem",
                "font-weight": "400",
                "font-family": "'Space Grotesk', sans-serif",
                opacity: props.isIndicatorActive() ? 1 : 0,
                transform: props.isIndicatorActive()
                  ? "translateX(-50%) translateY(0) scale(1)"
                  : "translateX(-50%) translateY(-6px) scale(0.96)",
                transition: "opacity 0.36s cubic-bezier(0.4, 0, 0.2, 1), transform 0.36s cubic-bezier(0.16, 1, 0.3, 1), background-color 0.28s ease, border-color 0.28s ease, box-shadow 0.28s ease, color 0.28s ease",
                "will-change": "opacity, transform",
                "pointer-events": props.isIndicatorActive() ? "auto" : "none",
                "white-space": "nowrap",
                "z-index": 1
              }}
            >
              <svg class="pq-spinner" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#F59E0B" stroke-width="2.5">
                <path d="M21 12a9 9 0 1 1-6.219-8.56" />
              </svg>
              <span>{props.displayLoadingText()}</span>
            </div>
          </div>

          {/* Comprehensive Multi-Format Export & Control Row */}
          <div style={{
            display: "flex",
            gap: "0.45rem",
            "justify-content": "center",
            "align-items": "center",
            "flex-wrap": "wrap",
            opacity: props.hasAudited() ? 1 : 0,
            transform: props.hasAudited() ? "translateY(0)" : "translateY(10px)",
            "max-height": props.hasAudited() ? "360px" : "0px",
            padding: props.hasAudited() ? "4px 2px" : "0px",
            overflow: "hidden",
            transition: "all 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
            "pointer-events": props.hasAudited() ? "auto" : "none",
            "margin-top": props.hasAudited() ? "0.875rem" : "0px"
          }}>
            <button id="btn-export-html" class="pq-export-btn" onClick={props.exportHtmlReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#FBBF24" : "#B45309", cursor: "pointer", "font-weight": "400" }}>HTML Report</button>
            <button id="btn-export-pdf" class="pq-export-btn" onClick={props.exportPdfReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#F59E0B" : "#B45309", cursor: "pointer", "font-weight": "400" }}>PDF Report</button>
            <button id="btn-export-markdown" class="pq-export-btn" onClick={props.exportMarkdownReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.themeSubTextColor(), cursor: "pointer", "font-weight": "400" }}>Markdown</button>
            <button id="btn-export-default" class="pq-export-btn" onClick={props.downloadCbomExport} title="Export using selected CBOM Export Standard in Settings" style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#34D399" : "#047857", cursor: "pointer", "font-weight": "500" }}>Export Default ({props.exportFormat() === "sarif" ? "SARIF" : props.exportFormat() === "markdown" ? "MD" : "CBOM"})</button>
            <button id="btn-export-cbom" class="pq-export-btn" onClick={props.exportCbomReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#2DD4BF" : "#0F766E", cursor: "pointer", "font-weight": "400" }}>CycloneDX CBOM</button>
            <button id="btn-export-sarif" class="pq-export-btn" onClick={props.exportSarifReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#A78BFA" : "#6D28D9", cursor: "pointer", "font-weight": "400" }}>SARIF</button>
            <button id="btn-export-csv" class="pq-export-btn" onClick={props.exportCsvReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#38BDF8" : "#0369A1", cursor: "pointer", "font-weight": "400" }}>CSV</button>
            <button id="btn-export-json" class="pq-export-btn" onClick={props.exportJsonReport} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#94A3B8" : "#475569", cursor: "pointer", "font-weight": "400" }}>JSON</button>
            <button id="btn-export-baseline" class="pq-export-btn" onClick={props.triggerBaselinePicker} disabled={props.isScanning() || props.isFolderLoading()} title="Diff Findings Against Previous Audit (JSON, SARIF, CBOM, CSV, HTML)" style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#F59E0B" : "#B45309", cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer", opacity: (props.isScanning() || props.isFolderLoading()) ? 0.4 : 1, "font-weight": "400" }}>Compare Baseline</button>
            <input ref={props.onBaselineInputRef} type="file" accept=".json,.sarif,.cbom.json,.csv,.html" onChange={props.handleBaselineFileSelect} style={{ display: "none" }} />
            <button id="btn-reset-audit" class="pq-export-btn" onClick={props.resetAudit} disabled={props.isScanning() || props.isFolderLoading()} style={{ ...props.themeCloudyGlassStyle(), padding: "0.38rem 0.75rem", "font-size": "0.75rem", "border-radius": "9999px", color: props.isDarkMode() ? "#F87171" : "#DC2626", cursor: (props.isScanning() || props.isFolderLoading()) ? "not-allowed" : "pointer", opacity: (props.isScanning() || props.isFolderLoading()) ? 0.4 : 1, "font-weight": "400" }}>Reset Audit</button>
          </div>
        </div>
      </section>

      {/* Errors */}
      <div style={{
        display: props.error() ? "block" : "none",
        opacity: props.error() ? 1 : 0,
        "max-height": props.error() ? "200px" : "0px",
        overflow: "hidden",
        transition: "all 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
        "margin-top": props.error() ? "2rem" : "0px"
      }}>
        {props.error() && (
          <div style={{ ...props.themeCloudyGlassStyle(), color: "#ef4444", padding: "1rem 1.25rem" }}>
            <strong>Execution Error:</strong> {props.error()}
          </div>
        )}
      </div>
    </>
  );
}
