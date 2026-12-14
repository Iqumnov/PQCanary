import { Title, Meta, Link } from "@solidjs/meta";
import { DocCodeBlock } from "../../components/CopyUi";

export default function Fips203Doc() {
  return (
    <div style={{ "min-height": "100dvh", width: "100%", "overflow-x": "hidden", background: "#0C0A09" }}>
    <main style={{ "max-width": "860px", margin: "0 auto", padding: "max(2.5rem, calc(env(safe-area-inset-top, 0px) + 1.5rem)) max(1.25rem, env(safe-area-inset-right, 0px)) max(3rem, calc(env(safe-area-inset-bottom, 0px) + 2rem)) max(1.25rem, env(safe-area-inset-left, 0px))", "font-family": "system-ui, -apple-system, sans-serif", color: "#F5F5F4", "line-height": "1.7" }}>
      <Title>NIST FIPS 203 (ML-KEM) Post-Quantum Cryptography Audit | PQCanary</Title>
      <Meta name="description" content="Technical audit guide for NIST FIPS 203 (Module-Lattice Key Encapsulation Mechanism / Kyber). Audit security categories, detect KyberSlash timing defects, and generate hybrid migration patches." />
      <Meta property="og:type" content="article" />
      <Meta property="og:site_name" content="PQCanary" />
      <Meta property="og:url" content="https://pqcanary.iqumnov.com/docs/fips-203" />
      <Meta property="og:title" content="NIST FIPS 203 (ML-KEM) Post-Quantum Cryptography Audit | PQCanary" />
      <Meta property="og:description" content="Technical audit guide for NIST FIPS 203 (ML-KEM). Audit security categories, detect KyberSlash timing defects, and generate hybrid migration patches." />
      <Meta property="og:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta name="twitter:card" content="summary_large_image" />
      <Meta name="twitter:title" content="NIST FIPS 203 (ML-KEM) Post-Quantum Cryptography Audit | PQCanary" />
      <Meta name="twitter:description" content="Technical audit guide for NIST FIPS 203 (ML-KEM). Audit security categories, detect KyberSlash timing defects, and generate hybrid migration patches." />
      <Meta name="twitter:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Link rel="canonical" href="https://pqcanary.iqumnov.com/docs/fips-203" />
      <Link rel="icon" type="image/svg+xml" href="/PQCanary.svg" />

      <nav style={{ "margin-bottom": "2rem" }}>
        <a href="/docs" style={{ color: "#F59E0B", "text-decoration": "none", "font-size": "0.95rem", "font-weight": "500" }}>
          ← Back to Documentation
        </a>
      </nav>

      <header style={{ "margin-bottom": "2.5rem" }}>
        <h1 style={{ "font-size": "clamp(1.75rem, 6vw, 2.5rem)", "line-height": "1.2", "font-weight": "800", color: "#FFFFFF", "margin-bottom": "0.5rem" }}>
          NIST FIPS 203: ML-KEM Audit Engine
        </h1>
        <p style={{ "font-size": "clamp(0.98rem, 3.2vw, 1.1rem)", color: "#A8A29E" }}>
          Automated cryptographic inspection, NTT polynomial overflow detection, and KyberSlash timing leakage prevention.
        </p>
      </header>

      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "1rem" }}>FIPS 203 Parameter Sets</h2>
        <div style={{ overflow: "auto", "margin-bottom": "1.5rem" }}>
          <table style={{ width: "100%", "border-collapse": "collapse", "font-size": "0.95rem", "text-align": "left" }}>
            <thead>
              <tr style={{ "border-bottom": "1px solid rgba(255,255,255,0.15)", color: "#F59E0B" }}>
                <th style={{ padding: "0.75rem" }}>Parameter Set</th>
                <th style={{ padding: "0.75rem" }}>Security Category</th>
                <th style={{ padding: "0.75rem" }}>Public Key (Bytes)</th>
                <th style={{ padding: "0.75rem" }}>Ciphertext (Bytes)</th>
                <th style={{ padding: "0.75rem" }}>NIST / NSA Mandate</th>
              </tr>
            </thead>
            <tbody>
              <tr style={{ "border-bottom": "1px solid rgba(255,255,255,0.06)" }}>
                <td style={{ padding: "0.75rem", "font-weight": "600" }}>ML-KEM-512</td>
                <td style={{ padding: "0.75rem" }}>Category 1 (AES-128)</td>
                <td style={{ padding: "0.75rem" }}>800</td>
                <td style={{ padding: "0.75rem" }}>768</td>
                <td style={{ padding: "0.75rem" }}>General Purpose</td>
              </tr>
              <tr style={{ "border-bottom": "1px solid rgba(255,255,255,0.06)" }}>
                <td style={{ padding: "0.75rem", "font-weight": "600" }}>ML-KEM-768</td>
                <td style={{ padding: "0.75rem" }}>Category 3 (AES-192 eq.)</td>
                <td style={{ padding: "0.75rem" }}>1184</td>
                <td style={{ padding: "0.75rem" }}>1088</td>
                <td style={{ padding: "0.75rem" }}>NIST Default Recommendation</td>
              </tr>
              <tr style={{ "border-bottom": "1px solid rgba(255,255,255,0.06)" }}>
                <td style={{ padding: "0.75rem", "font-weight": "600" }}>ML-KEM-1024</td>
                <td style={{ padding: "0.75rem" }}>Category 5 (AES-256 eq.)</td>
                <td style={{ padding: "0.75rem" }}>1568</td>
                <td style={{ padding: "0.75rem" }}>1568</td>
                <td style={{ padding: "0.75rem", color: "#10B981" }}>CNSA 2.0 Mandatory / Top Secret</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section style={{ "margin-bottom": "3rem" }}>
        <h2 style={{ "font-size": "1.6rem", color: "#FFFFFF", "margin-bottom": "1rem" }}>Auditing Codebases for FIPS 203 Readiness</h2>
        <DocCodeBlock
          code={`# Run a full codebase audit and inspect ML-KEM/FIPS 203 classification\npqcanary scan . -f markdown -o fips203-audit.md\npqcanary classify ML-KEM-768`}
          color="#FDE68A"
          label="Copy FIPS 203 audit commands"
        />
      </section>
    </main>
    </div>
  );
}

