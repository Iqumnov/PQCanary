//! Quantum Processing Unit (QPU) Network Offload & Statevector Simulation Engine
//!
//! Provides two real execution modes:
//! 1. Live IBM Quantum Runtime REST dispatch with token discovery (env var / ~/.qiskit/qiskit-ibm.json)
//! 2. Exact linear-algebra quantum statevector simulation using unitary matrix transformations

use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use reqwest::Client;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;

#[derive(Debug, Serialize, Deserialize)]
pub struct QpuJobRequest {
    pub backend: String,
    pub qasm: String,
    pub shots: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QpuJobResponse {
    pub id: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QpuJobResultResponse {
    pub id: String,
    pub status: String,
    pub results: Option<Vec<QpuExecutionResult>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QpuExecutionResult {
    pub data: QpuResultData,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QpuResultData {
    pub counts: HashMap<String, u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QuantumSimulationReport {
    pub num_qubits: u32,
    pub statevector_dimension: usize,
    pub measurement_counts: HashMap<String, u64>,
    pub probabilities: HashMap<String, f64>,
    pub dominant_state: String,
    pub execution_target: String,
}

/// Advanced QPU Network & Simulation Engine
pub struct QpuOffloadEngine {
    #[cfg(not(target_arch = "wasm32"))]
    client: Client,
    #[cfg(not(target_arch = "wasm32"))]
    api_token: Option<String>,
    #[cfg(not(target_arch = "wasm32"))]
    base_url: String,
}

impl QpuOffloadEngine {
    pub fn new(explicit_token: Option<String>) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let token = explicit_token.or_else(Self::discover_ibm_token);
        #[cfg(target_arch = "wasm32")]
        let _ = explicit_token;
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            client: Client::builder()
                .timeout(Duration::from_secs(45))
                .build()
                .unwrap_or_default(),
            #[cfg(not(target_arch = "wasm32"))]
            api_token: token,
            #[cfg(not(target_arch = "wasm32"))]
            // Note: Legacy IBM Quantum REST v2 endpoint; override via IBM_QUANTUM_ENDPOINT for IBM Quantum Platform Runtime (quantum.cloud.ibm.com)
            base_url: std::env::var("IBM_QUANTUM_ENDPOINT")
                .ok()
                .filter(|u| u.starts_with("https://"))
                .unwrap_or_else(|| "https://api.quantum-computing.ibm.com/v2".to_string()),
        }
    }

    /// Auto-discovers IBM Quantum credentials from environment variables or Qiskit config files.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn discover_ibm_token() -> Option<String> {
        // 1. Environment variables
        if let Ok(tok) = std::env::var("IBM_QUANTUM_TOKEN") {
            if !tok.trim().is_empty() { return Some(tok.trim().to_string()); }
        }
        if let Ok(tok) = std::env::var("QISKIT_IBM_TOKEN") {
            if !tok.trim().is_empty() { return Some(tok.trim().to_string()); }
        }

        // 2. Qiskit configuration file: ~/.qiskit/qiskit-ibm.json or ~/.qiskit/qiskitrc
        let home_dir = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .map(PathBuf::from);

        if let Ok(home) = home_dir {
            let qiskit_json = home.join(".qiskit").join("qiskit-ibm.json");
            if qiskit_json.exists() {
                if let Ok(content) = fs::read_to_string(&qiskit_json) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                        if let Some(tok) = val.get("default-ibm-quantum")
                            .and_then(|d| d.get("token"))
                            .and_then(|t| t.as_str())
                        {
                            return Some(tok.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    pub fn has_credentials(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        { self.api_token.is_some() }
        #[cfg(target_arch = "wasm32")]
        { false }
    }

    /// Submits OpenQASM circuit to real IBM Quantum cloud backend.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn dispatch_circuit_to_qpu(&self, backend: &str, qasm_payload: &str, shots: u32) -> Result<String, String> {
        let token = self.api_token.as_ref()
            .ok_or_else(|| "No IBM Quantum API credentials configured. Set IBM_QUANTUM_TOKEN or use local statevector simulation.".to_string())?;

        let endpoint = format!("{}/jobs", self.base_url);
        let payload = QpuJobRequest {
            backend: backend.to_string(),
            qasm: qasm_payload.to_string(),
            shots,
        };

        let response = self.client
            .post(&endpoint)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Network failure connecting to IBM QPU: {}", e))?;

        if response.status().is_success() {
            let job_data: QpuJobResponse = response.json().await
                .map_err(|e| format!("Failed to parse IBM API response: {}", e))?;
            Ok(job_data.id)
        } else {
            let err_text = response.text().await.unwrap_or_else(|_| "Unknown API error".to_string());
            Err(format!("IBM Quantum rejected job: {}", err_text))
        }
    }

    /// Polls job status until completion or timeout.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn poll_job_status(&self, job_id: &str, poll_interval_sec: u64, max_attempts: u32) -> Result<QpuJobResultResponse, String> {
        let clean_id = job_id.trim();
        if clean_id.is_empty() || !clean_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("Invalid QPU job ID: must contain only alphanumeric characters, hyphens, and underscores.".to_string());
        }

        let token = self.api_token.as_ref()
            .ok_or_else(|| "No IBM Quantum API credentials configured.".to_string())?;

        let endpoint = format!("{}/jobs/{}", self.base_url, clean_id);

        for _ in 0..max_attempts {
            let response = self.client
                .get(&endpoint)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("Failed to query job status: {}", e))?;

            if response.status().is_success() {
                let job_data: QpuJobResultResponse = response.json().await
                    .map_err(|e| format!("Failed to parse job result: {}", e))?;

                match job_data.status.to_uppercase().as_str() {
                    "COMPLETED" | "SUCCEEDED" => return Ok(job_data),
                    "FAILED" | "CANCELLED" => return Err(format!("QPU execution failed: {}", job_data.status)),
                    _ => tokio::time::sleep(Duration::from_secs(poll_interval_sec)).await,
                }
            } else {
                let err = response.text().await.unwrap_or_else(|_| "API status error".to_string());
                return Err(format!("IBM API error: {}", err));
            }
        }
        Err("QPU job polling timed out".to_string())
    }

    /// Generates OpenQASM 2.0 source for a full Grover search circuit on N qubits (1..=20)
    /// (Hadamard initialization, phase-flip oracle marking `target_bitstring` in standard OpenQASM/Qiskit
    /// little-endian bit order where `q[0]` is the rightmost LSB, and Grover diffusion).
    /// For `num_qubits > 20`, emits an explicit QASM comment refusing infeasible unrolled circuit generation.
    pub fn generate_grover_oracle_qasm(num_qubits: u32, target_bitstring: &str) -> String {
        if num_qubits == 0 || num_qubits > 20 {
            return format!(
                "// ERROR: Unrolled Grover OpenQASM 2.0 generation supports 1..=20 qubits (requested {}); \
                 for n > 20, optimal iterations R = floor((pi/4)*2^(n/2)) exceed practical static QASM expansion.\n",
                num_qubits
            );
        }
        let n = num_qubits as usize;
        let clean_raw: Vec<char> = target_bitstring
            .chars()
            .filter(|c| *c == '0' || *c == '1')
            .collect();
        let mut clean_bits = vec!['0'; n];
        let copy_len = clean_raw.len().min(n);
        clean_bits[n - copy_len..].copy_from_slice(&clean_raw[clean_raw.len() - copy_len..]);
        let mut qasm = String::from("OPENQASM 2.0;\ninclude \"qelib1.inc\";\n\n");
        qasm.push_str(&format!("qreg q[{}];\n", n));
        if n >= 4 {
            qasm.push_str(&format!("qreg anc[{}];\n", n - 3));
        }
        qasm.push_str(&format!("creg c[{}];\n\n", n));

        // State preparation (Hadamard transform H^⊗n)
        for i in 0..n {
            qasm.push_str(&format!("h q[{}];\n", i));
        }

        // Optimal number of Grover iterations R = floor((pi / 4) * sqrt(2^n)) (at least 1 for n >= 2; 0 for n == 1 since |s> is uniform)
        let iters = if n == 1 {
            1usize
        } else {
            ((std::f64::consts::FRAC_PI_4) * ((1usize << n) as f64).sqrt()).floor().max(1.0) as usize
        };

        let append_mcz = |out: &mut String, qubits: usize| {
            if qubits == 1 {
                out.push_str("z q[0];\n");
            } else if qubits == 2 {
                out.push_str("cz q[0], q[1];\n");
            } else if qubits == 3 {
                out.push_str("h q[2];\nccx q[0], q[1], q[2];\nh q[2];\n");
            } else {
                // Optimal (n - 3)-ancilla multi-controlled-Z: Toffoli ladder into anc[qubits - 4],
                // followed by CCZ(anc[qubits - 4], q[qubits - 2], q[qubits - 1]), then uncompute.
                out.push_str("ccx q[0], q[1], anc[0];\n");
                for k in 2..(qubits - 2) {
                    out.push_str(&format!("ccx q[{}], anc[{}], anc[{}];\n", k, k - 2, k - 1));
                }
                out.push_str(&format!("h q[{}];\n", qubits - 1));
                out.push_str(&format!("ccx anc[{}], q[{}], q[{}];\n", qubits - 4, qubits - 2, qubits - 1));
                out.push_str(&format!("h q[{}];\n", qubits - 1));
                for k in (2..(qubits - 2)).rev() {
                    out.push_str(&format!("ccx q[{}], anc[{}], anc[{}];\n", k, k - 2, k - 1));
                }
                out.push_str("ccx q[0], q[1], anc[0];\n");
            }
        };

        for _ in 0..iters {
            // 1. Phase-flip oracle O|x> = (-1)^(x == target) |x>
            // OpenQASM/Qiskit little-endian order: q[0] is the LSB (clean_bits[n - 1]), q[n - 1] is the MSB (clean_bits[0]).
            for i in 0..n {
                if clean_bits[n - 1 - i] == '0' {
                    qasm.push_str(&format!("x q[{}];\n", i));
                }
            }
            append_mcz(&mut qasm, n);
            for i in 0..n {
                if clean_bits[n - 1 - i] == '0' {
                    qasm.push_str(&format!("x q[{}];\n", i));
                }
            }

            // 2. Grover Diffusion Operator D = H^⊗n (2|0><0| - I) H^⊗n
            for i in 0..n {
                qasm.push_str(&format!("h q[{}];\n", i));
            }
            for i in 0..n {
                qasm.push_str(&format!("x q[{}];\n", i));
            }
            append_mcz(&mut qasm, n);
            for i in 0..n {
                qasm.push_str(&format!("x q[{}];\n", i));
            }
            for i in 0..n {
                qasm.push_str(&format!("h q[{}];\n", i));
            }
        }

        // Measure all qubits
        for i in 0..n {
            qasm.push_str(&format!("measure q[{}] -> c[{}];\n", i, i));
        }
        qasm
    }

    /// Exact Quantum Statevector Simulator:
    /// Evolves |ψ⟩ ∈ ℂ^(2^N) through H^⊗N followed by optimal Grover iterations
    /// R = max(1, floor(π/4 * √(2^N))) of (Oracle × Diffusion), then samples measurement counts.
    pub fn simulate_statevector(&self, num_qubits: u32, target_bitstring: &str, shots: u32) -> QuantumSimulationReport {
        let n = (num_qubits.clamp(1, 12)) as usize; // Clamp to 1..=12 qubits (2 to 4096 amplitudes)
        let dim = 1 << n;

        // Initialize state vector |00...0> in C^(2^N) -> apply H^⊗n
        let inv_sqrt_dim = 1.0 / (dim as f64).sqrt();
        let mut real = vec![inv_sqrt_dim; dim];
        let mut imag = vec![0.0f64; dim];

        // Normalize target bitstring identically to `generate_grover_oracle_qasm` (right-aligned, left-zero-padded to n bits)
        let clean_raw: Vec<char> = target_bitstring
            .chars()
            .filter(|c| *c == '0' || *c == '1')
            .collect();
        let mut clean_bits = vec!['0'; n];
        let copy_len = clean_raw.len().min(n);
        clean_bits[n - copy_len..].copy_from_slice(&clean_raw[clean_raw.len() - copy_len..]);
        let target_idx = clean_bits.iter().fold(0usize, |acc, &c| (acc << 1) | usize::from(c == '1'));

        // Run R = floor(pi/4 * sqrt(dim)) Grover iterations (1 iteration for N=1..2)
        let r_iters = if n <= 2 {
            1usize
        } else {
            ((std::f64::consts::FRAC_PI_4) * (dim as f64).sqrt()).floor().max(1.0) as usize
        };

        for _ in 0..r_iters {
            // Oracle phase flip: |target> -> -|target>
            real[target_idx] = -real[target_idx];
            imag[target_idx] = -imag[target_idx];

            // Grover Diffusion Operator D = 2|s><s| - I across BOTH real and imaginary amplitudes
            let mean_real: f64 = real.iter().sum::<f64>() / dim as f64;
            let mean_imag: f64 = imag.iter().sum::<f64>() / dim as f64;

            for i in 0..dim {
                real[i] = 2.0 * mean_real - real[i];
                imag[i] = 2.0 * mean_imag - imag[i];
            }
        }

        // Compute exact measurement probabilities P(i) = |ψ_i|^2
        let mut probabilities = HashMap::new();
        let mut prob_vec = Vec::with_capacity(dim);
        let mut total_prob = 0.0;

        for i in 0..dim {
            let p = real[i] * real[i] + imag[i] * imag[i];
            let bit_repr = format!("{:0>width$b}", i, width = n);
            probabilities.insert(bit_repr.clone(), p);
            prob_vec.push((bit_repr, p));
            total_prob += p;
        }

        let total_prob = total_prob.max(1e-15);

        // Largest-remainder (Hamilton) apportionment preserves exact shot sum Σ counts == shots
        let mut counts = HashMap::new();
        if shots > 0 {
            let mut quotas: Vec<(usize, u64, f64)> = Vec::with_capacity(prob_vec.len());
            let mut allocated = 0u64;
            for (idx, (_, p)) in prob_vec.iter().enumerate() {
                let exact = (p / total_prob) * (shots as f64);
                let base = exact.floor().max(0.0) as u64;
                allocated += base;
                quotas.push((idx, base, exact - base as f64));
            }
            let remainder = (shots as u64).saturating_sub(allocated);
            quotas.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
            for q_item in quotas.iter_mut().take(remainder as usize) {
                q_item.1 += 1;
            }
            for (idx, count, _) in quotas {
                if count > 0 {
                    counts.insert(prob_vec[idx].0.clone(), count);
                }
            }
        }

        // Break exact ties deterministically (for n = 1, 1 Grover iteration yields equal 0.5/0.5 amplitudes)
        let dominant_state = prob_vec
            .iter()
            .max_by(|(ba, pa), (bb, pb)| {
                pa.partial_cmp(pb)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| bb.cmp(ba))
            })
            .map(|(bits, _)| bits.clone())
            .unwrap_or_default();

        QuantumSimulationReport {
            num_qubits: n as u32,
            statevector_dimension: dim,
            measurement_counts: counts,
            probabilities,
            dominant_state,
            execution_target: "Local Unitary Statevector Simulator (CPU Exact Simulation)".to_string(),
        }
    }
}
