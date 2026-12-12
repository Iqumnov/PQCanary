# Relativistic Causality and Pulsar Synchronization Engine

This document specifies the optional analytical physics, timing, and bio-molecular models in PQCanary.

> [!NOTE]
> **Optional Research Feature (`experimental-models`)**: `horizon/relativistic`, `omega/pulsar_clock`, and `bio/*` are mathematical/analytical simulators isolated behind the `experimental-models` Cargo feature flag. Compiling with `cargo build --release --no-default-features -p pqcanary-cli -p pqcanary-mcp` strips them completely from regulated production binaries, and they never influence compliance outputs (`scan`, `cbom`, `sarif`, `qramm`, `oscal`).

---

## 1. Relativistic Light-Cone Causality Verification

In distributed cryptographic networks, adversaries can forge timestamps or deploy man-in-the-middle (MITM) proxies that claim distant geographical locations. PQCanary enforces physical light-cone bounds derived from special relativity to detect impossible latencies and proxy impersonation.

### 1.1. Physical Constants and Propagation Velocity
- Speed of light in vacuum: $c = 299,792.458 \text{ km/s}$.
- Typical refractive index of silica optical fiber: $n_{\text{silica}} = 1.4682$.
- Effective propagation speed of light in terrestrial fiber:

$$v_{\text{fiber}} = \frac{c}{n_{\text{silica}}} \approx 204,190.477 \text{ km/s}$$

### 1.2. WGS-84 Geodesic Distance (Vincenty Formula)
To determine the true physical separation between two geographic coordinates $(\phi_1, L_1)$ and $(\phi_2, L_2)$, PQCanary implements Vincenty's inverse geodesic formula on the WGS-84 reference ellipsoid ($a = 6,378,137.0 \text{ m}$, $f = 1/298.257223563$).

The minimal theoretical round-trip time (RTT) in vacuum ($c$, strict relativistic causality bound) and across terrestrial silica optical fiber ($v_{\text{fiber}}$, terrestrial fiber bound) are:

$$\text{RTT}_{\text{vacuum}} = \frac{2 \cdot d_{\text{Vincenty}}}{c}, \qquad \text{RTT}_{\text{fiber}} = \frac{2 \cdot d_{\text{Vincenty}}}{v_{\text{fiber}}}$$

`verify_causality` enforces the strict vacuum speed-of-light bound $c$ (so microwave/satellite/hollow-core fiber links are never falsely rejected as superluminal), while `verify_terrestrial_fiber_bound` checks the tighter Corning SMF-28e silica-fiber bound.

### 1.3. Causality & Fiber Bound Diagnostics
When called via the analytical API (`POST /relativistic/verify`), the engine compares measured RTT against $\text{RTT}_{\text{vacuum}}$ and $\text{RTT}_{\text{fiber}}$ to diagnose whether an endpoint is physically closer than claimed (e.g., an anycast CDN edge or caching proxy). During live web URL audits (`audit_remote_url`), PQCanary emits an informational `PQC-NET-RTT-TELEMETRY` optical-fiber upper-bound telemetry note without altering compliance pass/fail verdicts.

---

## 2. Cosmic Pulsar Ephemeris Model (Static ATNF Reference Catalog)

Standard network time synchronization protocols (NTP, PTP, and GPS time) are vulnerable to spoofing, clock skew attacks, and leap-second ambiguities.

PQCanary's experimental `PulsarClock` mathematical model embeds a static reference catalog of six radio pulsars from the Australia Telescope National Facility (ATNF, Manchester et al. 2005); it performs offline analytical dispersion and residual modeling and does **not** connect to live radio telescopes:

| Pulsar Identifier | Rotational Period ($P$) | Spin Down Rate ($\dot{P}$) | Class |
| :--- | :--- | :--- | :--- |
| **PSR J0437-4715** | $5.75745185 \text{ ms}$ | $5.729 \times 10^{-20} \text{ s/s}$ | Millisecond Pulsar (IPTA Standard) |
| **PSR J1713+0747** | $4.5701508 \text{ ms}$ | $8.50 \times 10^{-21} \text{ s/s}$ | High-Precision Timing Array MSP |
| **PSR J0030+0451** | $4.8651 \text{ ms}$ | $9.98 \times 10^{-21} \text{ s/s}$ | Millisecond Pulsar |
| **PSR J1614-2230** | $3.1508 \text{ ms}$ | $9.60 \times 10^{-21} \text{ s/s}$ | Millisecond Pulsar |
| **PSR B0531+21** | $33.392 \text{ ms}$ | $4.2095 \times 10^{-13} \text{ s/s}$ | Crab Pulsar (Young Pulsar) |
| **PSR J0835-4510** | $89.328 \text{ ms}$ | $1.2496 \times 10^{-13} \text{ s/s}$ | Vela Pulsar (Young Pulsar) |

### Analytical Timing Residual Model
When invoked directly via the experimental `PulsarClock` API (`POST /pulsar/verify`), the model computes predicted pulse counts since the ATNF reference epoch against barycentric arrival time residuals. It is a standalone mathematical ephemeris model and is **not** invoked during standard X.509 certificate or CI/CD compliance scans.

---

## 3. Biological and Quantum Decoherence Modeling

PQCanary extends cryptographic validation to bio-molecular computing and physical quantum systems:

### 3.1. DNA Cryptography (SantaLucia Nearest-Neighbor Model)
Evaluates nucleotide-based encryption keys against thermodynamic strand melting temperatures ($T_m$) using the SantaLucia 1998 nearest-neighbor enthalpy ($\Delta H$) and entropy ($\Delta S$) parameters:

$$T_m = \frac{\Delta H^\circ}{\Delta S^\circ + R \ln(C_{\text{total}} / 4)} - 273.15$$

Ensures synthetic DNA cryptographic keys remain physically stable under ambient physiological conditions.

### 3.2. Lindblad Master Equation Decoherence Simulation
Models the time evolution of physical qubit density matrices ($\rho(t)$) under environmental noise:

$$\frac{d\rho}{dt} = -\frac{i}{\hbar}[H, \rho] + \sum_k \left( L_k \rho L_k^\dagger - \frac{1}{2} \{L_k^\dagger L_k, \rho\} \right)$$

Calculates longitudinal relaxation ($T_1$) and transverse dephasing ($T_2$), von Neumann entropy, and state purity to predict when quantum memory states undergo decoherence.
