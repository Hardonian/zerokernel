use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use tracing::warn;
use zerokernel_common::{Digest, KernelSyscallEvent, SecurityPolicy, ZkAuditCommitment};

/// Proof descriptor emitted by `Sp1ProverEngine`.
///
/// NOTE: Until a real `sp1-sdk` prover ELF + verifier pipeline is integrated,
/// `prove_trace` fails closed unless the caller explicitly opts into
/// `--dev-mock-no-proof` (non-cryptographic SHA-256 commitment placeholder).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Sp1ProofDescriptor {
    pub is_dev_mock_no_proof: bool,
    pub elf_hash: String,
    pub cycles_estimated: u64,
    pub shard_count: u32,
    pub proof_mode: String,
    pub execution_journal_hex: String,
    pub stark_verifier_vkey: String,
    pub proof_seal_hex: String,
}

pub struct Sp1ProverEngine;

impl Sp1ProverEngine {
    pub const DEV_MOCK_ELF_MARKER: &'static str = "UNVERIFIED-DEV-MOCK-NO-ELF";
    pub const DEV_MOCK_PROOF_MODE: &'static str = "DEV-MOCK-NO-PROOF-SHA256-COMMITMENT";

    /// Estimates the RISC-V 32IM cycle count for executing the kernel trace audit circuit.
    pub fn estimate_cycles(event_count: usize) -> u64 {
        // ~120 cycles per KernelSyscallEvent (unpacking, bitmasks, monotonicity, SHA-256 compression)
        // Base circuit setup: 15,000 cycles
        15_000 + (event_count as u64 * 120)
    }

    /// Generates a proof descriptor for a kernel trace.
    ///
    /// **Fail-Closed Behavior**:
    /// This build does not integrate the real Succinct `sp1-sdk` STARK/Groth16/PLONK prover.
    /// Calling this function with `allow_dev_mock_no_proof == false` ALWAYS returns an error
    /// so a native Rust SHA-256 commitment can never be mistaken for a cryptographic zkVM proof.
    ///
    /// When `allow_dev_mock_no_proof == true` (via `--dev-mock-no-proof`), emits a clearly
    /// labeled non-cryptographic SHA-256 commitment placeholder for local development only.
    pub fn prove_trace(
        policy: &SecurityPolicy,
        events: &[KernelSyscallEvent],
        cuda_accelerated: bool,
        allow_dev_mock_no_proof: bool,
    ) -> Result<(ZkAuditCommitment, Sp1ProofDescriptor)> {
        if !allow_dev_mock_no_proof {
            bail!(
                "SP1 prover unavailable: real sp1-sdk STARK/Groth16/PLONK proving is not wired in this build. \
                 Refusing to emit a native SHA-256 commitment as an SP1 proof. \
                 For non-production development only, pass `--dev-mock-no-proof` explicitly."
            );
        }

        warn!(
            cuda_requested = cuda_accelerated,
            "DEV-MOCK-NO-PROOF ENABLED: executing guest logic natively on host CPU and emitting \
             a plain SHA-256 commitment placeholder. Output is NOT a cryptographic SP1 proof."
        );

        let commitment = zerokernel_zk_guest::run_zk_circuit(policy, events);
        let cycles = Self::estimate_cycles(events.len());
        let shards = (cycles / 1_000_000).max(1) as u32;

        let vkey_hash = crate::compute_circuit_vkey(policy);
        let seal = crate::compute_cryptographic_seal(&vkey_hash, &commitment)?;

        let mut journal_hasher = Sha256::new();
        journal_hasher.update(b"DEV_MOCK_NO_PROOF_JOURNAL_V1:");
        journal_hasher.update(bincode::serialize(&commitment)?);
        let journal_hash: Digest = journal_hasher.finalize().into();

        let proof_mode = if cuda_accelerated {
            format!("{} (cuda-flag-ignored)", Self::DEV_MOCK_PROOF_MODE)
        } else {
            Self::DEV_MOCK_PROOF_MODE.to_string()
        };

        let descriptor = Sp1ProofDescriptor {
            is_dev_mock_no_proof: true,
            elf_hash: Self::DEV_MOCK_ELF_MARKER.to_string(),
            cycles_estimated: cycles,
            shard_count: shards,
            proof_mode,
            execution_journal_hex: hex::encode(journal_hash),
            stark_verifier_vkey: hex::encode(vkey_hash),
            proof_seal_hex: hex::encode(seal),
        };

        Ok((commitment, descriptor))
    }
}
