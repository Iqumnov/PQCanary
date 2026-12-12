# Formal Verification Engine via Homotopy Type Theory (HoTT)

This document specifies the theoretical foundations, dependent type system, category-theoretic equivalences, and Lean 4 proof synthesis pipeline implemented by PQCanary's `HottProver` engine.

---

## 1. Theoretical Foundations

Traditional software testing verifies properties empirically on a finite set of sample inputs. In contrast, formal verification mathematically proves the correctness of security invariants across the infinite domain of all possible inputs.

PQCanary uses Homotopy Type Theory (HoTT), a foundational framework connecting:
- **Intuitionistic Type Theory**: Types represent mathematical propositions; terms represent proofs (Curry-Howard isomorphism).
- **Homotopy Theory**: Types represent topological spaces; terms represent points; identity types ($a =_A b$) represent continuous paths between points.
- **Higher Category Theory**: Higher identity types ($p =_{a = b} q$) represent homotopies (deformations) between paths.

Under HoTT's Univalence Axiom:

$$\text{Equivalence}(A, B) \simeq (A = B)$$

Isomorphic cryptographic specifications are propositionally identical, enabling automated transfer of verified proofs across representations.

---

## 2. HoTT Dependent Type Representation

The core proof synthesizer models dependent types via the `TypeExpr` abstract syntax tree:

| Type Expression | Formal Notation | Lean 4 Representation | Cryptographic Application |
| :--- | :--- | :--- | :--- |
| **Dependent Product** | $\Pi (x : A), B(x)$ | `(x : A) -> B x` | Parameterized key-dependent cipher functions |
| **Dependent Sum** | $\Sigma (x : A), B(x)$ | `Sigma (x : A), B x` | Ciphertext bundled with authenticated integrity tag |
| **Identity Type** | $a =_A b$ | `@Eq A a b` | Propositional equality proofs (e.g., $D(k, E(k, m)) = m$) |
| **BitVector Type** | $\text{BitVec}(n)$ | `BitVec n` | State spaces for keys ($n=256$) and blocks ($n=128$) |
| **Finite Type** | $\text{Fin}(n)$ | `Fin n` | Permutation indices and S-Box coordinates |

---

## 3. Algorithm-Aware Proof Families

PQCanary dispatches `HottProver::export_lean_proof` into **three cryptographically distinct, zero-`sorry`, zero-`axiom` Lean 4 proof families** so broken algorithms never receive misleading security theorems and signature schemes receive genuine signature specifications:

### 3.1. Quantum-Safe KEMs & Symmetric Ciphers (`ML-KEM-*`, `HQC-*`, `AES-256-*`, `ChaCha20-*`)
- **Round-Trip Invertibility (`BijectiveSpec`)**: Proves `Decrypt k (Encrypt k p) = p`, injectivity via HoTT path algebra (`Eq.trans`, `Eq.symm`, `congrArg`), and constructive surjectivity (`∃ p, Encrypt k p = c`).
- **Concrete `BitVec` Theorems**: Proves stream-mask XOR involution `(m ^^^ mask) ^^^ mask = m` (`by simp [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]`) and constant-time conditional select soundness (`ctSelect true a b = a := rfl`).
- **Parameterized IND-CPA Reduction**: Expresses semantic security via an explicit `HardnessReduction A lambda` witness (`Nat.le_trans h_red.reduction_bound h_red.hardness_bound`):

$$\text{Adv}_{\mathcal{A}}^{\text{IND-CPA}}(\lambda) \le \text{Adv}^{\text{Hard}}(\lambda) \le \text{negl}(\lambda)$$

- **CNSA 2.0 Floor Compliance**: Proves `MeetsCnsa20Floor 256 128 := by decide`.

### 3.2. Post-Quantum Digital Signatures (`ML-DSA-*`, `SLH-DSA-*`, `FN-DSA-*`, `LMS`, `XMSS`)
- **Digital Signature Specification (`SignatureSpec`)**: Models `(VerifyKey, SignKey, Message, Signature, Sign, Verify)` rather than encryption/decryption.
- **Verification Correctness & Congruence**: Proves `Verify vk m (Sign sk m) = true` (`verify_sign_correct`) and congruence over equal messages/signatures (`verify_respects_eq`).
- **Parameterized EUF-CMA Unforgeability Reduction**: Expresses existential unforgeability under chosen-message attacks via `EufCmaReduction A lambda` (`euf_cma_unforgeable`) and proves `MeetsCnsa20Floor` (`by decide`).

### 3.3. Quantum-Vulnerable & Classically Broken Primitives (`RSA-*`, `ECDSA`, `Ed25519`, `DH`, `AES-128`, `MD5`, `SHA-1`, `DES`, `RC4`)
- **Never emits `ind_cpa_secure` or `euf_cma_unforgeable`**: Instead emits a **constructive non-compliance & migration proof** (`fails_cnsa20_floor : ¬ MeetsCnsa20Floor classicalBits postQuantumBits := by decide` and `requires_pqc_migration : RequiresPqcMigration ... = true := rfl`) proving the primitive violates NSA CNSA 2.0 quantum security floors and requires migration to NIST FIPS 203/204/205.

---

## 4. Lean 4 Proof Synthesis Pipeline

When an algorithm is evaluated via CLI (`pqcanary prove <ALGORITHM>`) or API (`POST /hott/export`), the synthesis pipeline executes:

```
                      Cryptographic Algorithm Name
                                   |
                                   v
             +-------------------------------------------+
             |            HottProver Dispatcher          |
             +-------------------------------------------+
                                   |
                                   v
             +-------------------------------------------+
             |         Type Universe & Invariants        |
             |  (Key BitVec, Message BitVec, Equations)  |
             +-------------------------------------------+
                                   |
                                   v
             +-------------------------------------------+
             |            Proof Term Synthesizer         |
             |   (Constructs Lambda, Refl, Transport)    |
             +-------------------------------------------+
                                   |
                                   v
             +-------------------------------------------+
             |             Lean 4 Code Emitter           |
             |   - Standalone Lean 4 Core (No Mathlib)   |
             |   - Zero Axioms & Zero `sorry` Terms      |
             |   - KEM / EUF-CMA Sig / Non-Compliance    |
             +-------------------------------------------+
                                   |
                                   v
                           .lean Proof Output
```

---

## 5. Standalone Verification Against the Bare Lean 4 Kernel

Generated `.lean` files have **zero external Mathlib dependencies**, **zero `sorry` placeholders**, and **zero custom `axiom`s**, so they type-check directly in under a second with any bare Lean 4 toolchain:

```bash
# Generate and machine-check directly via PQCanary
pqcanary prove ML-KEM-768 --verify --output ML_KEM_768_proof.lean

# Or verify directly using the standalone Lean 4 compiler
lean ML_KEM_768_proof.lean
```

All theorems emitted by `HottProver::export_lean_proof` are complete constructive Lean 4 proof terms; instantiating `BijectiveSpec` and `HardnessReduction` for a concrete cipher implementation discharges the full end-to-end proof obligation cleanly.
