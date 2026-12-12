//! Formal Verification (`hott_prover`) and Optional Experimental Simulation Modules.
//! `hott_prover` (standalone zero-Mathlib Lean 4 proofs) is always compiled;
//! theoretical/simulation models (`qpu_offload`, `neuromorphic`, `tensor_network`,
//! `thermodynamics`, `pulsar_clock`) are gated behind Cargo feature `experimental-models`
//! (enabled by default; disable with `--no-default-features` for an empirical-only core).

pub mod hott_prover;
#[cfg(feature = "experimental-models")]
pub mod qpu_offload;
#[cfg(feature = "experimental-models")]
pub mod neuromorphic;
#[cfg(feature = "experimental-models")]
pub mod tensor_network;
#[cfg(feature = "experimental-models")]
pub mod thermodynamics;
#[cfg(feature = "experimental-models")]
pub mod pulsar_clock;
