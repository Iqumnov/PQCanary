import { Show, createSignal, type JSX } from "solid-js";

/**
 * Reliable cross-browser & iOS Safari clipboard helper.
 * Uses Async Clipboard API first with a synchronous textarea fallback for WebKit edge cases.
 */
export async function copyToClipboardSafe(text: string): Promise<boolean> {
  if (typeof window === "undefined" || !text) return false;

  if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }

  if (typeof document !== "undefined") {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      ta.style.left = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Click-to-copy handler for <pre> and <code> command/snippet blocks.
 * Respects user drag-selection so selecting a substring does not overwrite the clipboard,
 * while a direct tap or click copies the entire command/snippet immediately.
 */
export function copyOnCodeClick(
  e: MouseEvent,
  text: string,
  onCopied?: (v: boolean) => void
): void {
  if (typeof window !== "undefined") {
    const sel = window.getSelection();
    if (sel && sel.toString().trim().length > 0) {
      return;
    }
  }
  e.stopPropagation();
  void copyToClipboardSafe(text).then((ok) => {
    if (ok && onCopied) {
      onCopied(true);
      setTimeout(() => onCopied(false), 2000);
    }
  });
}

export interface CopyIconButtonProps {
  text: () => string;
  copied?: boolean;
  onCopy?: () => void;
  label?: string;
  isDarkMode?: boolean;
  size?: number;
  style?: JSX.CSSProperties;
  class?: string;
}

/**
 * Minimalist icon-only Copy button used universally across PQCanary.
 * Renders a crisp two-sheet copy icon and transitions to an emerald checkmark when copied.
 */
export function CopyIconButton(props: CopyIconButtonProps) {
  const [localCopied, setLocalCopied] = createSignal(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  const isCopied = () => (props.copied !== undefined ? props.copied : localCopied());
  const iconSize = () => props.size ?? 14;

  const handleClick = (e: MouseEvent) => {
    e.stopPropagation();
    const payload = props.text();
    if (!payload) return;
    if (props.onCopy) {
      props.onCopy();
    }
    void copyToClipboardSafe(payload).then((ok) => {
      if (ok && props.copied === undefined) {
        setLocalCopied(true);
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => setLocalCopied(false), 2000);
      }
    });
  };

  return (
    <button
      type="button"
      class={props.class ? `pq-copy-icon-btn ${props.class}` : "pq-copy-icon-btn"}
      onClick={handleClick}
      title={isCopied() ? "Copied to clipboard" : (props.label || "Copy to clipboard")}
      aria-label={isCopied() ? "Copied to clipboard" : (props.label || "Copy to clipboard")}
      style={{
        display: "inline-flex",
        "align-items": "center",
        "justify-content": "center",
        width: "28px",
        height: "28px",
        padding: "0",
        "border-radius": "8px",
        cursor: "pointer",
        "flex-shrink": "0",
        outline: "none",
        "-webkit-tap-highlight-color": "transparent",
        border: isCopied()
          ? "1px solid rgba(16, 185, 129, 0.45)"
          : props.isDarkMode
            ? "1px solid rgba(255, 255, 255, 0.12)"
            : "1px solid rgba(0, 0, 0, 0.1)",
        background: isCopied()
          ? "rgba(16, 185, 129, 0.16)"
          : props.isDarkMode
            ? "rgba(255, 255, 255, 0.06)"
            : "rgba(0, 0, 0, 0.04)",
        color: isCopied()
          ? "#10b981"
          : props.isDarkMode
            ? "#d6d3d1"
            : "#57534e",
        transition: "transform 0.18s cubic-bezier(0.16, 1, 0.3, 1), background-color 0.2s ease, border-color 0.2s ease, color 0.2s ease",
        ...props.style,
      }}
    >
      <Show
        when={isCopied()}
        fallback={
          <svg
            width={iconSize()}
            height={iconSize()}
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
          </svg>
        }
      >
        <svg
          width={iconSize()}
          height={iconSize()}
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.5"
          stroke-linecap="round"
          stroke-linejoin="round"
        >
          <polyline points="20 6 9 17 4 12" />
        </svg>
      </Show>
    </button>
  );
}

export interface DocCodeBlockProps {
  code: string;
  color?: string;
  fontSize?: string;
  label?: string;
}

/**
 * Responsive, click-to-copy command/code block with an icon-only copy button
 * for standalone documentation routes (/docs/*).
 */
export function DocCodeBlock(props: DocCodeBlockProps) {
  const [copied, setCopied] = createSignal(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  const markCopied = (v: boolean) => {
    setCopied(v);
    if (v) {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div style={{ position: "relative", width: "100%", "max-width": "100%" }}>
      <CopyIconButton
        text={() => props.code}
        copied={copied()}
        onCopy={() => markCopied(true)}
        label={props.label || "Copy command"}
        isDarkMode={true}
        style={{
          position: "absolute",
          top: "0.65rem",
          right: "0.65rem",
          "z-index": 2,
        }}
      />
      <pre
        onClick={(e) => copyOnCodeClick(e, props.code, markCopied)}
        title="Click to copy command"
        style={{
          margin: 0,
          background: "#141210",
          padding: "1.15rem 3rem 1.15rem 1.15rem",
          "border-radius": "10px",
          border: copied()
            ? "1px solid rgba(16, 185, 129, 0.45)"
            : "1px solid rgba(255,255,255,0.1)",
          "max-width": "100%",
          "overflow-x": "auto",
          cursor: "pointer",
          "font-family": "'JetBrains Mono', monospace",
          color: props.color || "#FDE68A",
          "font-size": props.fontSize || "0.88rem",
          "line-height": "1.6",
          "-webkit-overflow-scrolling": "touch",
          transition: "border-color 0.2s ease",
        }}
      >
        {props.code}
      </pre>
    </div>
  );
}

