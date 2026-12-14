import { Title, Meta, Link } from "@solidjs/meta";
import { DocCodeBlock } from "../../components/CopyUi";

export default function InstallationDoc() {
  return (
    <div style={{ "min-height": "100dvh", width: "100%", "overflow-x": "hidden", background: "#0C0A09" }}>
    <main style={{ "max-width": "860px", margin: "0 auto", padding: "max(2.5rem, calc(env(safe-area-inset-top, 0px) + 1.5rem)) max(1.25rem, env(safe-area-inset-right, 0px)) max(3rem, calc(env(safe-area-inset-bottom, 0px) + 2rem)) max(1.25rem, env(safe-area-inset-left, 0px))", "font-family": "system-ui, -apple-system, sans-serif", color: "#F5F5F4", "line-height": "1.7" }}>
      <Title>Installation &amp; Standalone Binaries | PQCanary Documentation</Title>
      <Meta name="description" content="Install PQCanary across Linux (glibc & Void/Alpine musl), macOS, Windows, Cargo, and Docker. Zero external dependencies required." />
      <Meta property="og:type" content="article" />
      <Meta property="og:site_name" content="PQCanary" />
      <Meta property="og:url" content="https://pqcanary.iqumnov.com/docs/installation" />
      <Meta property="og:title" content="Installation &amp; Standalone Binaries | PQCanary Documentation" />
      <Meta property="og:description" content="Install PQCanary across Linux (glibc & Void/Alpine musl), macOS, Windows, Cargo, and Docker. Zero external dependencies required." />
      <Meta property="og:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta name="twitter:card" content="summary_large_image" />
      <Meta name="twitter:title" content="Installation &amp; Standalone Binaries | PQCanary Documentation" />
      <Meta name="twitter:description" content="Install PQCanary across Linux (glibc & Void/Alpine musl), macOS, Windows, Cargo, and Docker. Zero external dependencies required." />
      <Meta name="twitter:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Link rel="canonical" href="https://pqcanary.iqumnov.com/docs/installation" />
      <Link rel="icon" type="image/svg+xml" href="/PQCanary.svg" />

      <nav style={{ "margin-bottom": "2rem" }}>
        <a href="/docs" style={{ color: "#F59E0B", "text-decoration": "none", "font-size": "0.95rem", "font-weight": "500" }}>
          ← Back to Documentation
        </a>
      </nav>

      <header style={{ "margin-bottom": "2.5rem" }}>
        <h1 style={{ "font-size": "clamp(1.75rem, 6vw, 2.5rem)", "line-height": "1.2", "font-weight": "800", color: "#FFFFFF", "margin-bottom": "0.5rem" }}>
          Installation &amp; Pre-Compiled Binaries
        </h1>
        <p style={{ "font-size": "clamp(0.98rem, 3.2vw, 1.1rem)", color: "#A8A29E" }}>
          Get PQCanary running in seconds with universal binary installers, distribution packages, container images, or source compilation.
        </p>
      </header>

      {/* Architecture & Delivery Model */}
      <section style={{ "margin-bottom": "3rem", background: "rgba(255,255,255,0.02)", border: "1px solid rgba(255,255,255,0.08)", "border-radius": "12px", padding: "1.5rem" }}>
        <h2 style={{ "font-size": "1.4rem", color: "#F59E0B", "margin-bottom": "0.75rem" }}>
          Platform Architecture: Single Self-Contained Binary
        </h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "0.75rem", "font-size": "0.95rem" }}>
          PQCanary follows modern developer tool architecture: <strong>all 57 security commands and engines are compiled into a single, standalone executable (<code>pqcanary</code>) with zero dynamic runtime dependencies</strong>.
        </p>
        <ul style={{ color: "#A8A29E", "font-size": "0.9rem", "padding-left": "1.25rem", "line-height": "1.6" }}>
          <li><strong>No Fragmented Daemons:</strong> You do not need to install or configure separate database, scanner, or web services.</li>
          <li><strong>Activated On Demand:</strong> Run ad-hoc scans (<code>pqcanary scan .</code>), generate CBOMs (<code>pqcanary cbom .</code>), launch the background REST daemon (<code>pqcanary serve --port 8080</code>), or watch files (<code>pqcanary watch</code>).</li>
          <li><strong>Companion MCP Daemon:</strong> The installer also sets up <code>pqcanary-mcp</code>, the Model Context Protocol server for AI coding agents (Claude Desktop, Cursor, Smithery).</li>
        </ul>
      </section>

      {/* 1. Universal Shell Installer */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>1. Universal Shell Installer (Linux &amp; macOS)</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          The official shell installer automatically detects your operating system (<code>uname -s</code>), CPU architecture (<code>uname -m</code>), and C standard library (<code>glibc</code> vs <code>musl</code>), verifies the release SHA-256 checksum, installs both <code>pqcanary</code> and <code>pqcanary-mcp</code>, and confirms execution:
        </p>
        <DocCodeBlock
          code="curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh"
          color="#FDE68A"
          label="Copy shell installer command"
        />
        <h3 style={{ "font-size": "1.1rem", color: "#E7E5E4", "margin-top": "1rem", "margin-bottom": "0.5rem" }}>Custom Installer Flags (Environment Variables)</h3>
        <p style={{ color: "#A8A29E", "font-size": "0.9rem", "margin-bottom": "0.5rem" }}>
          For non-interactive CI/CD runners or restricted permission environments:
        </p>
        <DocCodeBlock
          code={`# Install to custom directory without sudo\ncurl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | PQCANARY_INSTALL_DIR="$HOME/bin" PQCANARY_NO_SUDO=1 sh\n\n# Pin a specific release version\ncurl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | PQCANARY_VERSION="v0.1.2" sh`}
          color="#D6D3D1"
          fontSize="0.85rem"
          label="Copy custom installer flags"
        />
      </section>

      {/* 2. Homebrew */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>2. Homebrew (macOS &amp; Linux)</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          Install via Homebrew on Apple Silicon (M1/M2/M3/M4), Intel Macs, or Linux:
        </p>
        <DocCodeBlock
          code={`# Install via the SHA-256-verified Homebrew formula attached to each GitHub Release\ncurl -LO https://github.com/Iqumnov/PQCanary/releases/download/v0.1.2/pqcanary.rb\nbrew install ./pqcanary.rb\n\n# Verify installation\npqcanary --version`}
          color="#60A5FA"
          label="Copy Homebrew commands"
        />
      </section>

      {/* 3. Arch Linux AUR */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>3. Arch Linux (AUR)</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          Arch Linux users can build and install via <code>makepkg</code> or an AUR helper:
        </p>
        <DocCodeBlock
          code={`cd packaging/arch-linux\nmakepkg -si`}
          color="#C084FC"
          label="Copy Arch Linux makepkg commands"
        />
      </section>

      {/* 4. Void Linux & Alpine Linux (Static musl) */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>4. Void Linux &amp; Alpine Linux (Static musl)</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          PQCanary officially provides 100% static musl binaries compiled against <code>x86_64-unknown-linux-musl</code> and <code>aarch64-unknown-linux-musl</code> with zero dynamic runtime dependencies:
        </p>
        <DocCodeBlock
          code={`# Direct static musl binary download with SHA-256 verification\ncurl -LO https://github.com/Iqumnov/PQCanary/releases/download/v0.1.2/pqcanary-v0.1.2-x86_64-unknown-linux-musl.tar.gz\ncurl -LO https://github.com/Iqumnov/PQCanary/releases/download/v0.1.2/SHA256SUMS.txt\nsha256sum -c --ignore-missing SHA256SUMS.txt\ntar -xzf pqcanary-v0.1.2-x86_64-unknown-linux-musl.tar.gz\nsudo install -m 755 pqcanary /usr/local/bin/`}
          color="#A7F3D0"
          label="Copy static musl installation commands"
        />
      </section>

      {/* 5. Docker Container */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>5. Docker Container</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          Run zero-installation containerized scans across any local directory:
        </p>
        <DocCodeBlock
          code={`# Pull and scan current directory read-only in Docker\ndocker run --rm -v "$(pwd):/workspace:ro" ghcr.io/iqumnov/pqcanary:0.1.2 scan /workspace`}
          color="#38BDF8"
          label="Copy Docker command"
        />
      </section>

      {/* 6. Cargo Source Compilation */}
      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "0.75rem" }}>6. Rust Cargo Package Manager</h2>
        <p style={{ color: "#D6D3D1", "margin-bottom": "1rem" }}>
          If you have a standard Rust toolchain (1.88.0+), install directly from source:
        </p>
        <DocCodeBlock
          code={`cargo install --git https://github.com/Iqumnov/PQCanary.git pqcanary-cli\ncargo install --git https://github.com/Iqumnov/PQCanary.git pqcanary-mcp`}
          color="#BAE6FD"
          label="Copy Cargo install commands"
        />
      </section>
    </main>
    </div>
  );
}

