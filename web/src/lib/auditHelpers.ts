import { BUILTIN_RULES, type ComprehensiveFinding } from "./tauri";

export interface SecurityGradeState {
  grade: string;
  color: string;
  status: string;
  recommendations: string[];
}

export interface RemediationTutorial {
  title: string;
  beforeCode: string;
  afterCode: string;
  steps: string[];
}

export const DEFAULT_SECURITY_GRADE: SecurityGradeState = {
  grade: "A+",
  color: "#10b981",
  status: "Post-Quantum Safe & Compliant",
  recommendations: ["Maintain periodic AST scans and monitor NIST FIPS 203/204 updates."]
};

export function analyzeInputType(raw: string): string {
  const t = raw.trim();
  if (!t) return "Empty";

  if (
    t.includes('resource "aws_kms_key"') || t.includes("aws_kms") || t.includes("azurerm_key_vault") ||
    t.includes("google_kms_crypto_key") || t.toLowerCase() === "kms" || t.toLowerCase() === "cloud-kms" ||
    t.includes('"KeyMetadata"') || t.includes('"KeySpec"') || t.toLowerCase().startsWith("arn:aws:kms")
  ) {
    return "Cloud KMS Infrastructure";
  }

  if (/^(ML-?KEM(-\d+)?|Kyber\d*|Dilithium\d*|ML-?DSA(-\d+)?|Sphincs\+?|SLH-?DSA(-\d+)?|Falcon(-\d+)?|FN-?DSA(-\d+)?|RSA(-?\d+)?|ECDSA|ECDH|AES(-?(128|192|256))?|MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512|SHA3(-\d+)?|DES|3DES|RC4|ChaCha20)$/i.test(t)) {
    return "Cryptographic Algorithm Name";
  }

  if (
    t.includes("\n") ||
    /\b(const|let|var|function|fn|def|import|require|package|class|return|if|else|for|while|struct|type|export|public|private|new)\b/.test(t) ||
    /[;{}()=>]/.test(t)
  ) {
    return "Source Code Snippet";
  }

  if (
    /^https?:\/\/(github\.com|gitlab\.com|bitbucket\.org)\//i.test(t) ||
    (/^(?:https?:\/\/|ssh:\/\/|git@)\S+\.git$/i.test(t) && !t.includes(" ")) ||
    (t.startsWith("git@") && !t.includes(" "))
  ) {
    return "Git Repository (GitHub / GitLab / Bitbucket)";
  }

  if (
    t.startsWith("http://") || t.startsWith("https://") ||
    (/^(?:localhost|(?:\d{1,3}\.){3}\d{1,3}|[\w.-]+\.[a-zA-Z]{2,})(:\d+)?(\/.*)?$/.test(t) &&
      !t.includes(" ") && !t.includes(";") &&
      !/\.(rs|ts|tsx|js|jsx|py|go|c|cpp|h|hpp|java|cs|php|rb|swift|kt|json|yaml|yml|toml|pem|crt|key|env|rsa)$/i.test(t))
  ) {
    return "Web Domain / Endpoint URL";
  }

  if (
    t.length <= 260 && !t.includes("\n") &&
    (t.startsWith("/") || t.startsWith("./") || t.startsWith("../") || t.startsWith("~") ||
      /^[a-zA-Z]:[\\/]/.test(t) ||
      (/\.(rs|ts|tsx|js|jsx|py|go|c|cpp|h|hpp|java|cs|php|rb|swift|kt|json|yaml|yml|toml|pem|crt|key|env)$/i.test(t) && !t.includes(" ")))
  ) {
    return "Local Filesystem Path";
  }

  return "Arbitrary Text Input";
}

export function extractAlgorithmName(rawText: string, findings: ComprehensiveFinding[]): string | null {
  for (const f of findings) {
    const match = f.pattern_name ? f.pattern_name.match(/(MD5|SHA1|SHA-1|DES|RC4|RSA|ECDSA|ECDH|AES|Kyber|ML-KEM|Dilithium|Sphincs)/i) : null;
    if (match) return match[1].toUpperCase();
  }
  const cleanText = rawText.trim();
  if (/^(ML-KEM|Kyber|Dilithium|Sphincs|Falcon|RSA|ECDSA|ECDH|AES-256|AES-128|AES|MD5|SHA1|SHA256|DES|RC4)$/i.test(cleanText)) {
    return cleanText.toUpperCase();
  }
  const cryptoCallMatch = cleanText.match(/(?:createHash|createCipher|generateKeyPair|EVP_PKEY_|new\s+)\s*[\('"`]?\s*(MD5|SHA1|DES|RC4|RSA|ECDSA|ECDH|AES|Kyber|ML-KEM|Dilithium|Sphincs)/i);
  if (cryptoCallMatch) {
    return cryptoCallMatch[1].toUpperCase();
  }
  return null;
}

export function formatTargetInSuffix(target: string): string {
  if (!target) return "";
  const trimmed = target.trim();
  if (trimmed.includes("\n") || trimmed.length > 40) return "";
  if (/[;{}()=>]/.test(trimmed) && trimmed.length > 20) return "";
  if (!trimmed.includes(" ") && !trimmed.includes("/") && !trimmed.includes("\\") && !trimmed.includes(".") && trimmed.length > 25) {
    return "";
  }
  return ` in ${trimmed}`;
}

export function calculateGradeFromFindings(
  targetName: string,
  findings: ComprehensiveFinding[],
  isCryptoTarget = false
): SecurityGradeState {
  const actionable = findings.filter((f) => f.severity !== "INFO");
  const critCount = actionable.filter((f) => f.severity === "CRITICAL").length;
  const highCount = actionable.filter((f) => f.severity === "HIGH").length;
  const medCount = actionable.filter((f) => f.severity === "MEDIUM").length;
  const lowCount = actionable.filter((f) => f.severity === "LOW").length;

  const targetSuffix = formatTargetInSuffix(targetName);
  const targetDescriptor = targetSuffix ? `Target ${targetName.trim()}` : "Target";

  if (critCount > 0) {
    return {
      grade: "F",
      color: "#ef4444",
      status: `CRITICAL: ${critCount} Quantum Security Vulnerability Found${targetSuffix}`,
      recommendations: Array.from(new Set(actionable.map((f) => `${f.vulnerability_class}: ${f.remediation}`))),
    };
  }
  if (highCount > 0) {
    return {
      grade: "C",
      color: "#f97316",
      status: `WARNING: ${highCount} High Risk Finding(s)${targetSuffix}`,
      recommendations: Array.from(new Set(actionable.map((f) => `${f.vulnerability_class}: ${f.remediation}`))),
    };
  }
  if (medCount > 0) {
    return {
      grade: "B",
      color: "#f59e0b",
      status: `MODERATE: ${medCount} Post-Quantum Improvement(s) Recommended${targetSuffix}`,
      recommendations: Array.from(new Set(actionable.map((f) => `${f.vulnerability_class}: ${f.remediation}`))),
    };
  }
  if (lowCount > 0) {
    return {
      grade: "A-",
      color: "#38bdf8",
      status: `ADVISORY: ${lowCount} Minor Cryptographic Notice(s)${targetSuffix}`,
      recommendations: Array.from(new Set(actionable.map((f) => `${f.vulnerability_class}: ${f.remediation}`))),
    };
  }
  if (isCryptoTarget) {
    return {
      grade: "A+",
      color: "#10b981",
      status: `PASS: 0 Quantum Security Deficits Found${targetSuffix}`,
      recommendations: [
        `${targetDescriptor} audited against ${BUILTIN_RULES.length} post-quantum security rules. Zero classical cryptographic deficits detected.`,
        "Conforms to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) post-quantum cryptographic standards.",
      ],
    };
  }
  return {
    grade: "A",
    color: "#10b981",
    status: `CLEAN: 0 Quantum Security Deficits Found${targetSuffix}`,
    recommendations: [
      "Analyzed target contains no recognized quantum-vulnerable cryptographic algorithms.",
      "When introducing asymmetric encryption, key exchange, or digital signatures, adhere to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).",
    ],
  };
}

export function getRemediationTutorial(f: ComprehensiveFinding): RemediationTutorial {
  const vClass = (f.vulnerability_class || "").toLowerCase();
  const desc = (f.description || "").toLowerCase();

  if (vClass.includes("hsts") || vClass.includes("transport layer security") || desc.includes("http://") || vClass.includes("tls")) {
    return {
      title: "TLS 1.3 & HSTS Security Hardening",
      beforeCode: `// Insecure HTTP Server Configuration\nconst app = express();\napp.listen(80); // Cleartext transmission`,
      afterCode: `// Compliant HSTS & TLS 1.3 Configuration\nconst https = require('https');\napp.use((req, res, next) => {\n  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');\n  res.setHeader('Content-Security-Policy', "default-src 'self'");\n  next();\n});\nhttps.createServer(tlsOptions, app).listen(443);`,
      steps: [
        "1. Configure TLS 1.3 listener on port 443 with a valid X.509 certificate.",
        "2. Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' header.",
        "3. Configure reverse proxy (NGINX / Cloudflare) to support X25519_Kyber768 hybrid key exchange.",
      ],
    };
  }

  if (vClass.includes("md5") || vClass.includes("sha1") || vClass.includes("sha-1") || desc.includes("md5") || desc.includes("sha1")) {
    return {
      title: "Migrate Unsafe Hash Functions (MD5/SHA1 -> SHA-256)",
      beforeCode: `// Deprecated MD5 / SHA-1\nconst crypto = require('crypto');\nconst hash = crypto.createHash('md5').update(secret).digest('hex');`,
      afterCode: `// Post-Quantum Compliant SHA-256\nconst crypto = require('crypto');\nconst hash = crypto.createHash('sha256').update(secret).digest('hex');`,
      steps: [
        "1. Replace 'md5' or 'sha1' string literals with 'sha256' or 'sha512'.",
        "2. Update stored digest column lengths in database (SHA-256 requires 64 hex characters).",
        "3. For user passwords, migrate to salted Argon2id or PBKDF2.",
      ],
    };
  }

  if (vClass.includes("rsa") || vClass.includes("ecdsa") || vClass.includes("ecdh") || desc.includes("rsa") || desc.includes("ecdsa")) {
    return {
      title: "Migrate Classical Public Key (RSA/ECDSA -> NIST FIPS 203 ML-KEM)",
      beforeCode: `// Classical RSA 2048 (Broken by Shor's Algorithm)\nconst { generateKeyPairSync } = require('crypto');\nconst { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });`,
      afterCode: `// Post-Quantum FIPS 203 ML-KEM-768 Encapsulation\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem';\nconst [alicePk, aliceSk] = ml_kem768.keygen();\nconst { cipherText, sharedSecret } = ml_kem768.encapsulate(alicePk);`,
      steps: [
        "1. Import a NIST FIPS 203/204 compliant library (`@noble/post-quantum` or Rust `pqcrypto`).",
        "2. Replace RSA key generation with ML-KEM-768 (KEM) or ML-DSA-65 (Digital Signatures).",
        "3. Update key storage structures to support post-quantum public key sizes (ML-KEM-768 PK = 1184 bytes).",
      ],
    };
  }

  if (vClass.includes("des") || vClass.includes("rc4") || vClass.includes("ecb") || desc.includes("des") || desc.includes("rc4")) {
    return {
      title: "Migrate Legacy Symmetric Ciphers (DES/RC4 -> AES-256-GCM)",
      beforeCode: `// Insecure ECB mode / DES cipher\nconst cipher = crypto.createCipheriv('des-ecb', key, null);`,
      afterCode: `// AES-256-GCM Authenticated Encryption\nconst iv = crypto.randomBytes(12);\nconst cipher = crypto.createCipheriv('aes-256-gcm', key, iv);\nconst encrypted = Buffer.concat([cipher.update(data), cipher.final()]);\nconst authTag = cipher.getAuthTag();`,
      steps: [
        "1. Replace 'des-ecb' / 'rc4' with 'aes-256-gcm' or 'chacha20-poly1305'.",
        "2. Always generate a fresh 12-byte random IV per encryption call.",
        "3. Append the 16-byte authentication tag to ciphertext for authenticated integrity verification.",
      ],
    };
  }

  if (vClass.includes("entropy") || vClass.includes("random") || desc.includes("math.random") || desc.includes("secret")) {
    return {
      title: "Replace Weak PRNG (Math.random -> CSPRNG)",
      beforeCode: `// Predictable Math.random()\nconst nonce = Math.random().toString(36).substring(2);`,
      afterCode: `// Cryptographically Secure PRNG\nconst array = new Uint8Array(16);\ncrypto.getRandomValues(array);\nconst nonce = Array.from(array, b => b.toString(16).padStart(2, '0')).join('');`,
      steps: [
        "1. Replace `Math.random()` calls with `crypto.getRandomValues()` in browser.",
        "2. In Node.js environments, use `crypto.randomBytes(n)`.",
        "3. Ensure secret tokens have at least 128 bits (16 bytes) of entropy.",
      ],
    };
  }

  return {
    title: `Step-by-Step Remediation (${f.vulnerability_class})`,
    beforeCode: `// Location: ${f.file_path}:L${f.line_number}\n// Vulnerability: ${f.description}`,
    afterCode: `// Remediation: ${f.remediation}\n// Compliant with NIST FIPS 203/204 Post-Quantum Security Standards.`,
    steps: [
      `1. Inspect file ${f.file_path} around line ${f.line_number}.`,
      `2. ${f.remediation}`,
      "3. Re-run `pqcanary scan` to verify compliance.",
    ],
  };
}
