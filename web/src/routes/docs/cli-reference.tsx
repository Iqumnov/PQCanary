import { Title, Meta, Link } from "@solidjs/meta";
import { DocCodeBlock } from "../../components/CopyUi";

const CLI_SYNOPSIS = `pqcanary scan [<PATH>] [--fail-on critical|high|medium|low|info|new|findings|none] [-f <FORMAT>] [-o <FILE>]
pqcanary cbom <PATH> [-o <FILE>]
pqcanary cbom-attest <CBOM_PATH> [--project <NAME>] [--signer <EMAIL>]
pqcanary probe <TARGET|CIDR> [--port <PORT>] [--starttls smtp|imap|pop3|postgres|ldap] [--concurrency <N>]
pqcanary probe-ssh <TARGET>
pqcanary keystore-scan <PATH> [-f text|json|sarif]
pqcanary ir-scan <PATH> [-f text|json|sarif]
pqcanary cloud-kms [<PATH>] [--live-vault <URL>] [--live-aws|--live-gcp|--live-azure]
pqcanary acvp [<LIBRARY>] [--algo kem|dsa|slh|all] [--vector-file <PATH>]
pqcanary downgrade <TARGET> [--offline] [--strict]
pqcanary constant-time [<ROUTINE>] [--samples <COUNT>] [--samples-file <FILE>]
pqcanary prove <ALGORITHM> [--verify] [-o <FILE>]
pqcanary dataflow [<PATH>] [-f text|json|markdown]
pqcanary telemetry-ingest <TRACE_JSONL> [--cbom <OUT.JSON>]
pqcanary mtc-verify <PROOF.JSON> [--consistency]
pqcanary serve [--host <IP>] [--port <PORT>]`;

export default function CliReferenceDoc() {
  return (
    <div style={{ "min-height": "100dvh", width: "100%", "overflow-x": "hidden", background: "#0C0A09" }}>
    <main style={{ "max-width": "860px", margin: "0 auto", padding: "max(2.5rem, calc(env(safe-area-inset-top, 0px) + 1.5rem)) max(1.25rem, env(safe-area-inset-right, 0px)) max(3rem, calc(env(safe-area-inset-bottom, 0px) + 2rem)) max(1.25rem, env(safe-area-inset-left, 0px))", "font-family": "system-ui, -apple-system, sans-serif", color: "#F5F5F4", "line-height": "1.7" }}>
      <Title>CLI Command Reference Manual | PQCanary Documentation</Title>
      <Meta name="description" content="Complete command-line interface (CLI) manual for PQCanary: subcommands, flags, options, exit codes, and environment variables." />
      <Meta property="og:type" content="article" />
      <Meta property="og:site_name" content="PQCanary" />
      <Meta property="og:url" content="https://pqcanary.iqumnov.com/docs/cli-reference" />
      <Meta property="og:title" content="CLI Command Reference Manual | PQCanary Documentation" />
      <Meta property="og:description" content="Complete command-line interface (CLI) manual for PQCanary: subcommands, flags, options, exit codes, and environment variables." />
      <Meta property="og:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta name="twitter:card" content="summary_large_image" />
      <Meta name="twitter:title" content="CLI Command Reference Manual | PQCanary Documentation" />
      <Meta name="twitter:description" content="Complete command-line interface (CLI) manual for PQCanary: subcommands, flags, options, exit codes, and environment variables." />
      <Meta name="twitter:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Link rel="canonical" href="https://pqcanary.iqumnov.com/docs/cli-reference" />
      <Link rel="icon" type="image/svg+xml" href="/PQCanary.svg" />

      <nav style={{ "margin-bottom": "2rem" }}>
        <a href="/docs" style={{ color: "#F59E0B", "text-decoration": "none", "font-size": "0.95rem", "font-weight": "500" }}>
          ← Back to Documentation
        </a>
      </nav>

      <header style={{ "margin-bottom": "2.5rem" }}>
        <h1 style={{ "font-size": "clamp(1.75rem, 6vw, 2.5rem)", "line-height": "1.2", "font-weight": "800", color: "#FFFFFF", "margin-bottom": "0.5rem" }}>
          CLI Command Reference Manual
        </h1>
        <p style={{ "font-size": "clamp(0.98rem, 3.2vw, 1.1rem)", color: "#A8A29E" }}>
          Complete parameters, subcommands, exit codes, and CI/CD integration options.
        </p>
      </header>

      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "1rem" }}>Core Commands Synopsis</h2>
        <DocCodeBlock
          code={CLI_SYNOPSIS}
          color="#FDE68A"
          label="Copy CLI command synopsis"
        />
      </section>

      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "1rem" }}>Exit Codes</h2>
        <ul style={{ color: "#D6D3D1", "padding-left": "1.25rem" }}>
          <li><code style={{ color: "#10B981" }}>0</code> — Clean execution (or all findings below the configured <code>--fail-on</code> gate).</li>
          <li><code style={{ color: "#EF4444" }}>1</code> — Quality gate breached (findings meet or exceed <code>--fail-on</code> / <code>--fail-on-new</code> / <code>--strict</code>).</li>
          <li><code style={{ color: "#F59E0B" }}>2</code> — CLI argument parse error or invalid configuration file.</li>
        </ul>
      </section>
    </main>
    </div>
  );
}

