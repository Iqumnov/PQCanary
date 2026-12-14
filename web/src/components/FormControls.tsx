import { createSignal, createEffect, For, Show, onCleanup } from "solid-js";

// Single Unified Smooth Toggle Switch Component (SolidJS fine-grained reactive component with zero reflow & GPU-accelerated spring ease)
export function ToggleSwitch(props: {
  label: string;
  checked: boolean;
  onChange: (val: boolean) => void;
  textColor?: string;
  id?: string;
}) {
  const inputId = () => props.id || `toggle-${props.label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  return (
    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", padding: "0.35rem 0" }}>
      <label
        for={inputId()}
        style={{ "font-size": "0.825rem", color: props.textColor || "inherit", "font-weight": "300", cursor: "pointer", flex: 1, "margin-right": "1rem" }}
      >
        {props.label}
      </label>
      <label class="pq-tumbler-label" for={inputId()}>
        <input
          id={inputId()}
          class="pq-tumbler-input"
          type="checkbox"
          aria-label={props.label}
          checked={props.checked}
          onChange={(e) => props.onChange(e.currentTarget.checked)}
        />
        <span class="pq-tumbler-track">
          <span class="pq-tumbler-knob" />
        </span>
      </label>
    </div>
  );
}

interface SingleSelectOption {
  value: string;
  label: string;
  count?: number;
}

// Dropdown styling helpers for unified glassmorphic closed state and seamless solid open state
export const getDropdownBtnStyle = (open: boolean, isDarkMode: boolean, textColor?: string) => ({
  width: "100%",
  height: "36px",
  "background-color": open
    ? (isDarkMode ? "#000000" : "#ffffff")
    : (isDarkMode ? "rgba(0, 0, 0, 0.55)" : "rgba(255, 255, 255, 0.55)"),
  "backdrop-filter": open ? "none" : "blur(12px)",
  "-webkit-backdrop-filter": open ? "none" : "blur(12px)",
  color: textColor || (isDarkMode ? "#f5f5f4" : "#1c1917"),
  border: isDarkMode ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
  "border-bottom-color": open ? "transparent" : (isDarkMode ? "rgba(0, 0, 0, 0.65)" : "rgba(255, 255, 255, 0.65)"),
  padding: "0.52rem 2.2rem 0.52rem 0.85rem",
  "font-size": "0.78rem",
  "box-sizing": "border-box" as const,
  cursor: "pointer",
  outline: "none",
  display: "flex",
  "align-items": "center",
  "justify-content": "space-between",
  "text-align": "left" as const,
  "box-shadow": open
    ? (isDarkMode
      ? "inset 0 1px 2px rgba(0, 0, 0, 0.8), 0 1px 1px rgba(0, 0, 0, 0.4)"
      : "inset 0 1px 2px rgba(0, 0, 0, 0.04), inset 0 1px 2px rgba(255, 255, 255, 0.8), 0 2px 8px rgba(0, 0, 0, 0.02)")
    : (isDarkMode
      ? "inset 0 1px 2px rgba(0, 0, 0, 0.8), 0 1px 1px rgba(0, 0, 0, 0.4)"
      : "inset 0 1px 2px rgba(0, 0, 0, 0.04), inset 0 -1px 1px rgba(255, 255, 255, 0.6), 0 2px 8px rgba(0, 0, 0, 0.02)")
});

export const getDropdownPanelStyle = (open: boolean, isDarkMode: boolean) => ({
  position: "absolute" as const,
  top: "calc(100% - 1px)",
  left: "0",
  right: "0",
  "z-index": 10000,
  "background-color": isDarkMode ? "#000000" : "#ffffff",
  border: isDarkMode ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)",
  "border-top": "none",
  "border-radius": "0 0 20px 20px",
  "box-shadow": isDarkMode
    ? "inset 0 -1px 1px rgba(0, 0, 0, 0.8), 0 20px 40px -15px rgba(0, 0, 0, 0.8)"
    : "inset 0 -1px 1px rgba(255, 255, 255, 0.6), 0 20px 45px -15px rgba(245, 158, 11, 0.12)",
  "max-height": "190px",
  "overflow-y": "auto" as const,
  padding: "4px 0 8px 0",
  opacity: open ? 1 : 0,
  transform: open ? "translateY(0)" : "translateY(-6px)",
  visibility: open ? ("visible" as const) : ("hidden" as const),
  "pointer-events": open ? ("auto" as const) : ("none" as const),
  transition: "opacity 0.2s cubic-bezier(0.16, 1, 0.3, 1), transform 0.2s cubic-bezier(0.16, 1, 0.3, 1), visibility 0.2s, background-color 0.22s cubic-bezier(0.16, 1, 0.3, 1), border-color 0.22s cubic-bezier(0.16, 1, 0.3, 1)"
});

// Custom Morphing Glassmorphic SingleSelect Component (inspired by artei-main)
export function SingleSelect(props: {
  id?: string;
  value: string;
  onChange: (val: string) => void;
  options: (string | SingleSelectOption)[];
  placeholder?: string;
  ariaLabel?: string;
  isDarkMode: boolean;
  textColor?: string;
  subTextColor?: string;
  minWidth?: string;
  flex?: string;
}) {
  const [open, setOpen] = createSignal(false);
  let containerRef!: HTMLDivElement;

  const normalizedOptions = () =>
    props.options.map((opt) =>
      typeof opt === "string" ? { value: opt, label: opt } : opt
    );

  const selectedOption = () =>
    normalizedOptions().find((opt) => opt.value === props.value);

  const displayText = () => {
    const opt = selectedOption();
    if (opt) return opt.label;
    if (props.value) return props.value;
    return props.placeholder || "Select...";
  };

  createEffect(() => {
    if (open() && typeof document !== "undefined") {
      const handleClickOutside = (e: MouseEvent) => {
        if (containerRef && !containerRef.contains(e.target as Node)) {
          setOpen(false);
        }
      };
      const handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") setOpen(false);
      };
      document.addEventListener("mousedown", handleClickOutside);
      window.addEventListener("keydown", handleKeyDown);
      onCleanup(() => {
        document.removeEventListener("mousedown", handleClickOutside);
        window.removeEventListener("keydown", handleKeyDown);
      });
    }
  });

  const handleSelect = (e: MouseEvent, val: string) => {
    e.stopPropagation();
    props.onChange(val);
    setOpen(false);
  };

  return (
    <div
      ref={containerRef}
      class="pq-dropdown-container"
      onMouseDown={(e) => e.stopPropagation()}
      onClick={(e) => e.stopPropagation()}
      style={{
        position: "relative",
        "z-index": open() ? 9999 : 1,
        width: props.flex ? undefined : "100%",
        flex: props.flex,
        "min-width": props.minWidth || "120px",
        height: "36px"
      }}
    >
      <button
        id={props.id}
        type="button"
        role="combobox"
        aria-expanded={open()}
        aria-label={props.ariaLabel || props.placeholder || "Select option"}
        onClick={(e) => {
          e.stopPropagation();
          setOpen(!open());
        }}
        class={`pq-dropdown-btn ${open() ? "field-extension-open" : "field-extension-closed"}`}
        style={getDropdownBtnStyle(open(), props.isDarkMode, props.textColor)}
      >
        <span style={{ "white-space": "nowrap", overflow: "hidden", "text-overflow": "ellipsis", flex: 1, "margin-right": "0.5rem" }}>
          {displayText()}
        </span>
        <svg
          width="14"
          height="14"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.2"
          stroke-linecap="round"
          stroke-linejoin="round"
          style={{
            position: "absolute",
            right: "0.85rem",
            top: "50%",
            transform: open() ? "translateY(-50%) rotate(180deg)" : "translateY(-50%) rotate(0deg)",
            transition: "transform 250ms cubic-bezier(0.16, 1, 0.3, 1), color 200ms ease",
            color: open()
              ? (props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917"))
              : (props.subTextColor || (props.isDarkMode ? "#a8a29e" : "#78716c")),
            "pointer-events": "none"
          }}
        >
          <polyline points="6 9 12 15 18 9" />
        </svg>
      </button>

      <div
        class="pq-dropdown-panel"
        onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => e.stopPropagation()}
        style={getDropdownPanelStyle(open(), props.isDarkMode)}
      >
        <For each={normalizedOptions()}>
          {(opt) => {
            const isSelected = () => opt.value === props.value;
            return (
              <button
                type="button"
                class={isSelected() ? "pq-dropdown-option-btn is-selected" : "pq-dropdown-option-btn"}
                onClick={(e) => handleSelect(e, opt.value)}
                style={{
                  position: "relative",
                  display: "flex",
                  width: "100%",
                  cursor: "pointer",
                  "user-select": "none",
                  "-webkit-user-select": "none",
                  "align-items": "center",
                  padding: "0.42rem 0.85rem 0.42rem 2.15rem",
                  "font-size": "0.78rem",
                  color: props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917"),
                  background: "transparent",
                  border: "none",
                  outline: "none",
                  "text-align": "left"
                }}
              >
                <Show when={isSelected()}>
                  <span
                    style={{
                      position: "absolute",
                      left: "0.65rem",
                      top: "50%",
                      transform: "translateY(-50%)",
                      display: "flex",
                      "align-items": "center",
                      "justify-content": "center",
                      color: props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917")
                    }}
                  >
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                  </span>
                </Show>
                <div style={{ display: "flex", "align-items": "center", "justify-content": "space-between", width: "100%" }}>
                  <span class="pq-dropdown-option-label" style={{ overflow: "hidden", "text-overflow": "ellipsis", "white-space": "nowrap" }}>
                    {opt.label}
                  </span>
                  <Show when={opt.count !== undefined}>
                    <span class="pq-dropdown-option-count" style={{ "font-size": "0.72rem", color: props.subTextColor || "#a8a29e", "margin-left": "0.5rem" }}>
                      {opt.count}
                    </span>
                  </Show>
                </div>
              </button>
            );
          }}
        </For>
      </div>
    </div>
  );
}

// Multi-Select Dropdown for Rules filters — empty selection = ALL, no "ALL" option in list
export function MultiSelect(props: {
  id?: string;
  selected: string[];
  onChange: (vals: string[]) => void;
  options: string[];
  allLabel: string;
  ariaLabel?: string;
  isDarkMode: boolean;
  textColor?: string;
  subTextColor?: string;
  minWidth?: string;
  flex?: string;
}) {
  const [open, setOpen] = createSignal(false);
  let containerRef!: HTMLDivElement;

  const isAll = () =>
    props.selected.length === 0 ||
    (props.options.length > 0 && props.selected.length === props.options.length);

  const formatOptionLabel = (opt: string) => {
    if (opt === "CRITICAL") return "Critical";
    if (opt === "HIGH") return "High";
    if (opt === "MEDIUM") return "Medium";
    if (opt === "LOW") return "Low";
    if (opt === "INFO") return "Info";
    if (opt === "VULNERABLE") return "Vulnerable";
    if (opt === "HYBRID") return "Hybrid";
    if (opt === "PARTIAL") return "Partial";
    if (opt === "SAFE") return "Safe";
    return opt;
  };

  const displayText = () => {
    if (isAll()) return props.allLabel;
    if (props.selected.length === 1) return formatOptionLabel(props.selected[0]);
    return `${props.selected.length} selected`;
  };

  const toggleOption = (e: MouseEvent, val: string) => {
    e.stopPropagation();
    const cur = props.selected;
    if (cur.includes(val)) {
      props.onChange(cur.filter((v) => v !== val));
    } else {
      props.onChange([...cur, val]);
    }
  };

  createEffect(() => {
    if (open() && typeof document !== "undefined") {
      const handleClickOutside = (e: MouseEvent) => {
        if (containerRef && !containerRef.contains(e.target as Node)) {
          setOpen(false);
        }
      };
      const handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") setOpen(false);
      };
      document.addEventListener("mousedown", handleClickOutside);
      window.addEventListener("keydown", handleKeyDown);
      onCleanup(() => {
        document.removeEventListener("mousedown", handleClickOutside);
        window.removeEventListener("keydown", handleKeyDown);
      });
    }
  });

  return (
    <div
      ref={containerRef}
      class="pq-dropdown-container"
      onMouseDown={(e) => e.stopPropagation()}
      onClick={(e) => e.stopPropagation()}
      style={{
        position: "relative",
        "z-index": open() ? 9999 : 1,
        width: props.flex ? undefined : "100%",
        flex: props.flex,
        "min-width": props.minWidth || "120px",
        height: "36px"
      }}
    >
      <button
        id={props.id}
        type="button"
        role="combobox"
        aria-expanded={open()}
        aria-label={props.ariaLabel || props.allLabel || "Select options"}
        onClick={(e) => {
          e.stopPropagation();
          setOpen(!open());
        }}
        class={`pq-dropdown-btn ${open() ? "field-extension-open" : "field-extension-closed"}`}
        style={getDropdownBtnStyle(open(), props.isDarkMode, props.textColor)}
      >
        <span style={{ "white-space": "nowrap", overflow: "hidden", "text-overflow": "ellipsis", flex: 1, "margin-right": "0.5rem" }}>
          {displayText()}
        </span>
        <svg
          width="14"
          height="14"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.2"
          stroke-linecap="round"
          stroke-linejoin="round"
          style={{
            position: "absolute",
            right: "0.85rem",
            top: "50%",
            transform: open() ? "translateY(-50%) rotate(180deg)" : "translateY(-50%) rotate(0deg)",
            transition: "transform 250ms cubic-bezier(0.16, 1, 0.3, 1), color 200ms ease",
            color: open()
              ? (props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917"))
              : (props.subTextColor || (props.isDarkMode ? "#a8a29e" : "#78716c")),
            "pointer-events": "none"
          }}
        >
          <polyline points="6 9 12 15 18 9" />
        </svg>
      </button>

      <div
        class="pq-dropdown-panel"
        onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => e.stopPropagation()}
        style={getDropdownPanelStyle(open(), props.isDarkMode)}
      >
        <For each={props.options}>
          {(opt) => {
            const isChecked = () => props.selected.includes(opt);
            return (
              <button
                type="button"
                class={isChecked() ? "pq-dropdown-option-btn is-selected" : "pq-dropdown-option-btn"}
                onClick={(e) => toggleOption(e, opt)}
                style={{
                  position: "relative",
                  display: "flex",
                  width: "100%",
                  cursor: "pointer",
                  "user-select": "none",
                  "-webkit-user-select": "none",
                  "align-items": "center",
                  padding: "0.42rem 0.85rem 0.42rem 2.15rem",
                  "font-size": "0.78rem",
                  color: props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917"),
                  background: "transparent",
                  border: "none",
                  outline: "none",
                  "text-align": "left"
                }}
              >
                <Show when={isChecked()}>
                  <span
                    style={{
                      position: "absolute",
                      left: "0.65rem",
                      top: "50%",
                      transform: "translateY(-50%)",
                      display: "flex",
                      "align-items": "center",
                      "justify-content": "center",
                      color: props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917")
                    }}
                  >
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                  </span>
                </Show>
                <span
                  class="pq-dropdown-option-label"
                  style={{
                    overflow: "hidden",
                    "text-overflow": "ellipsis",
                    "white-space": "nowrap",
                    color: props.textColor || (props.isDarkMode ? "#f5f5f4" : "#1c1917")
                  }}
                >
                  {formatOptionLabel(opt)}
                </span>
              </button>
            );
          }}
        </For>
      </div>
    </div>
  );
}
