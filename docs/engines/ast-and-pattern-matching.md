# AST Traversal and Pattern Matching Engine

This document specifies the concrete syntax tree (CST) traversal mechanisms, Tree-sitter parsers, 199-pattern catalog, suppression comment grammar, and Shannon entropy heuristics used by the PQCanary static analysis engine.

---

## 1. Engine Architecture

The AST and Pattern Matching Engine operates at the core of PQCanary's static analysis pipeline. It combines three complementary analysis techniques:
1. **Concrete Syntax Tree (CST) Traversal**: Compiled Tree-sitter grammar parsers for Rust, TypeScript, JavaScript, and Python extracting function calls, import statements, variable assignments, and cross-file constant propagation without lexical ambiguity.
2. **8-Language Cross-File Interprocedural CHA, Template & Andersen Points-To Dataflow Engine**: Tracks weak algorithm literals, weak key sizes, return values, and out-parameter/field mutations across 12-hop call graphs in Rust, TypeScript, JavaScript, Python, Go, Java, C, and C++. Supports multi-level virtual inheritance (`extends`, `implements`, C++ `public virtual`, Go structural interfaces, smart-pointer unwrapping for `unique_ptr`/`shared_ptr`/`Box`/`Arc`/`Optional`), C++/Java/Rust/TS template & generic monomorphization (including C++ non-type `template<int KeyBits>`, Java diamond `<>`, and Rust turbofish `::<T>()`), Andersen-style points-to aliasing (`&x`, `*ptr`, `**pp` with strong updates, object reference aliases, per-object field isolation, key/index-sensitive Map/Array tracking, and transitive out-parameter mutator summaries), Python keyword arguments, JS/TS object literals, and block-scoped value-specific rejection guards. Because PQCanary operates zero-build without invoking external compilers, it intentionally does not expand arbitrary C preprocessor `#include`/token-pasting macros across system headers, evaluate C++20 SFINAE/`constexpr` metaprogramming, or decompile third-party `.jar` bytecode outside the scanned tree.
3. **High-Precision Pattern Catalog**: 199 compiled regular expressions evaluated across all supported languages (including Go, Java, C/C++, Solidity, IaC, and config files) with streaming heuristics, Shannon entropy secret scoring, and logging-text false-positive suppression.

```
                           Source File Input
                                   |
                                   v
             +-------------------------------------------+
             |           Language Dispatcher             |
             +-------------------------------------------+
               /                 |                 \
              v                  v                  v
      Rust / TS / JS / Py   Go / Java / C / C++   Solidity / IaC / Certs
              |                  |                  |
              v                  |                  |
   +---------------------+       |                  |
   | Tree-Sitter CST     |       |                  |
   +---------------------+       |                  |
              \                  |                  |
               v                 v                  |
        +----------------------------------------+  |
        | 8-Language Cross-File CHA Dataflow     |  |
        +----------------------------------------+  |
                             |                     /
                             v                    v
        +------------------------------------------------+
        |       Pattern Matcher & Shannon Entropy        |
        |      (199 Rules across 25 Security Groups)     |
        +------------------------------------------------+
                               |
                               v
        +------------------------------------------------+
        |           Suppression & Filter Gate            |
        |  - // pqcanary:ignore rule-id                  |
        |  - Comment & Log/Help text filter              |
        |  - Finding Fingerprint & Deduplication         |
        +------------------------------------------------+
                               |
                               v
                        Verified Findings
```

---

## 2. Supported Languages and Analysis Depth

The engine combines compiled Tree-sitter CST parsers (with intra-file and cross-file constant propagation) with regex and domain-specific scanners:

| Language | File Extensions | Analysis Mode | Key Semantic Extractions |
| :--- | :--- | :--- | :--- |
| **Rust** | `.rs` | Compiled `tree-sitter-rust` CST + 8-lang CHA dataflow + 199 rules | FFI declarations (`extern "C"`), crypto APIs, constant propagation |
| **TypeScript** | `.ts`, `.tsx` | Compiled `tree-sitter-typescript` CST + 8-lang CHA dataflow + 199 rules | Node.js `crypto` calls, Web Crypto API, JWT sign/verify |
| **JavaScript** | `.js`, `.jsx`, `.mjs` | Compiled `tree-sitter-javascript` CST + 8-lang CHA dataflow + 199 rules | Browser crypto, dynamic imports, hardcoded tokens |
| **Python** | `.py` | Compiled `tree-sitter-python` CST + 8-lang CHA dataflow + 199 rules | `cryptography`, `hashlib` (incl. kwargs), `PyCryptodome`, `ssl` contexts |
| **Go** | `.go` | 8-lang CHA dataflow + 199-rule engine + manifest/config scanners | `crypto/tls`, `crypto/mlkem`, `crypto/rsa`, `crypto/ecdsa`, `golang.org/x/crypto` |
| **Java** | `.java` | 8-lang CHA dataflow + 199-rule engine + Maven/Gradle scanners | `java.security`, `javax.crypto`, BouncyCastle provider calls |
| **C / C++** | `.c`, `.cpp`, `.h`, `.hpp` | 8-lang CHA dataflow + 199-rule engine + FFI/dynamic-symbol scanners | OpenSSL EVP APIs, `dlsym`, manual bitshifts, buffer copy primitives |

---

## 3. Pattern Catalog Categories

The 199 detection rules are partitioned into 22+ distinct security domains:

| Category Name | Typical Rules & Vulnerability Classes | Default Severity | Quantum Risk |
| :--- | :--- | :--- | :--- |
| **Post-Quantum Cryptography** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Falcon (FIPS 206) | INFO | SAFE |
| **Hybrid Key Encapsulation** | X25519MLKEM768, SecP256r1MLKEM768, draft Kyber hybrids | INFO | HYBRID |
| **Asymmetric Public Key** | RSA-1024/2048/4096, Diffie-Hellman, DSA, ElGamal | CRITICAL / HIGH | VULNERABLE |
| **Elliptic Curve Cryptography** | ECDSA, ECDH, Ed25519, Secp256k1, NIST P-256/P-384 | HIGH | VULNERABLE |
| **Symmetric Ciphers** | DES, 3DES, RC4, Blowfish, AES-ECB, ChaCha20 | CRITICAL to LOW | SAFE / VULNERABLE |
| **Cryptographic Hash Functions** | MD5, SHA-1, RIPEMD160, SHA-256, SHA-3, BLAKE3 | HIGH to INFO | SAFE / VULNERABLE |
| **Key Derivation (KDF)** | PBKDF2 (low iteration count), scrypt, Argon2id, HKDF | MEDIUM / INFO | SAFE |
| **Certificates and Key Material** | Hardcoded private keys (PKCS#1, PKCS#8), self-signed certs | CRITICAL / HIGH | VULNERABLE |
| **Hardcoded Secrets** | AWS access keys, GitHub PATs, generic API tokens, high entropy | CRITICAL / HIGH | UNKNOWN |
| **JSON Web Tokens (JWT)** | `none` algorithm, weak HMAC-SHA256 secret, missing verification | CRITICAL / HIGH | VULNERABLE |
| **TLS and Transport Security** | SSL 2.0/3.0, TLS 1.0/1.1, insecure cipher suites, disabled verify | CRITICAL / HIGH | VULNERABLE |
| **Cloud Key Management (KMS)** | AWS KMS RSA keys, Azure KV RSA keys, GCP Cloud KMS RSA keys | HIGH | VULNERABLE |
| **Dependency Manifests** | Vulnerable npm, Cargo, pip, Go modules with known crypto CVEs | HIGH / MEDIUM | VULNERABLE |
| **Pseudo-Random Number Gen** | `Math.random()`, `rand()`, `random.random()`, unseeded PRNG | HIGH | VULNERABLE |
| **Smart Contracts (Solidity)** | `ecrecover` signature malleability, weak block timestamp entropy | HIGH | VULNERABLE |
| **SSH Transport & Config** | Classical SSH host keys (`ssh-rsa`, `ecdsa-sha2-nistp256`) | HIGH | VULNERABLE |
| **Middleware & Reverse Proxy** | Nginx, Envoy, Traefik TLS configs lacking PQC hybrid groups | MEDIUM | VULNERABLE |
| **Real-World Cryptographic CVEs** | Heartbleed, Logjam, DROWN, ROBOT, ROCA, CurveBall patterns | CRITICAL | VULNERABLE |
| **Quantum Vulnerability Research**| Stateful hash reuse (XMSS/LMS), Grover key-length bounds | HIGH | VULNERABLE |
| **Bleeding-Edge Research** | Fujisaki-Okamoto oracle attacks, psychic signatures, downchecks | HIGH | VULNERABLE |
| **Thermodynamic Side Channels** | Unmasked cryptographic operations, non-reversible gate logic | MEDIUM | PARTIAL |
| **Hardware & Timing Channels** | Non-constant-time comparisons (`memcmp`, `==` on signatures) | HIGH | VULNERABLE |

---

## 4. Shannon Entropy Secret Scoring

To detect previously undisclosed API keys and hardcoded private keys without relying exclusively on known regex prefixes, PQCanary calculates the Shannon entropy:

$$H(X) = - \sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$

Where $P(x_i)$ is the observed frequency of byte $x_i$ within candidate string $X$.
- High-entropy strings with length $\ge 24$ characters and Shannon entropy $H(X) > 4.65$ bits/char are flagged for inspection.
- Hexadecimal key literals ($32\text{--}256$ hex characters) in secret/key assignment contexts with $H(X) > 3.55$ bits/char are also flagged.
- Entropy matches undergo false-positive pruning to eliminate base64 image data, binary hashes, and hexadecimal UUID strings.

---

## 5. Inline Suppression Grammar

Developers can suppress false positives or accepted risks directly in source code using inline comments. The suppression applies to either the current line or the immediately following line:

### Syntax Variations

```
// Suppress by specific rule ID (use exact IDs from `pqcanary rules`)
// pqcanary:ignore RSA-001

// Suppress with rationale
// pqcanary:ignore RSA-001 -- legacy backwards compatibility test fixture

// Suppress by single-token category (run `pqcanary rules` to list exact categories)
# pqcanary:ignore category:Asymmetric

// Block comment suppression (C / C++ / Java / Rust)
/* pqcanary:ignore MD5-001 */

// HTML / XML comment suppression
<!-- pqcanary:ignore PQC-KEY-RSA-001 -->
```

### Automatic Context Filtering
The engine automatically ignores:
- Standard log statements (`console.log`, `logger.info`, `println!`).
- CLI usage, help texts, and manual strings (`--help`, `synopsis`, `@param`).
- Documentation files (`.md`, `.txt`, `.rst`, files located in `docs/`).
