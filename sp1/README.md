# ZeroKernel SP1 zkVM Toolchain Pipeline

This directory provides the build scripts and verification artifacts for running ZeroKernel's RISC-V 32IM guest circuit inside the Succinct SP1 zkVM.

---

## 1. Prerequisites

Install the SP1 toolchain and CLI (`sp1up` / `cargo-prove`):

```bash
curl -L https://sp1.succinct.xyz | bash
sp1up
cargo prove --version
```

---

## 2. Compile Guest to RISC-V 32IM ELF

Run the compilation script:

```bash
./sp1/build.sh
```

Or manually:

```bash
cargo prove build \
  --manifest-path zerokernel-zk-guest/Cargo.toml \
  --elf-name zerokernel-zk-guest-elf \
  --output-directory sp1/elf
```

This compiles the pure `no_std` guest circuit into an uncompressed, stripped ELF targeting `riscv32im-succinct-zkvm-elf`.

---

## 3. Host Prover Status & Dev-Mock Mode (Pre-Release `0.1.0`)

`zerokernel-host` does **not** yet link the live Succinct `sp1-sdk` prover crate. Calling `--prover sp1-cpu` or `--prover sp1-cuda` without opt-in **fails closed** with an error so a native SHA-256 commitment can never be mistaken for a cryptographic SP1 proof.

For non-production local development only, pass `--dev-mock-no-proof` to emit a clearly labeled SHA-256 commitment placeholder (`is_dev_mock_no_proof: true`, `proof_mode: "DEV-MOCK-NO-PROOF-SHA256-COMMITMENT"`):

```bash
# Non-production development placeholder (NOT a cryptographic SP1 proof)
cargo run --release --bin zerokernel -- prove \
  --prover sp1-cpu \
  --dev-mock-no-proof \
  --event-count 4096 \
  --output sp1_dev_mock_receipt.zk.json

# CUDA flag with explicit dev-mock opt-in (cuda flag is ignored in mock mode)
cargo run --release --bin zerokernel -- prove \
  --prover sp1-cuda \
  --dev-mock-no-proof \
  --event-count 65536 \
  --output sp1_dev_mock_gpu_receipt.zk.json
```

The emitted development descriptor contains:

- `is_dev_mock_no_proof`: `true` (explicitly marks non-cryptographic placeholder output).
- `vkey_hash`: Policy circuit fingerprint.
- `sp1_descriptor`: Estimated cycles (~120 cycles/event), shard allocation, and dev-mock journal digest.

---

## 4. On-Chain Verification

`contracts/ZeroKernelVerifier.sol` **fails closed** (`VerifierNotConfigured`) by default until an audited external `ISP1Verifier` (SP1 Groth16/PLONK/Gateway) is configured via `setSP1Verifier(...)`. Development mock commitments are **not** accepted on-chain:

```bash
cargo run --release --bin zerokernel -- export-evm \
  --receipt-path sp1_dev_mock_receipt.zk.json \
  --output evm_params.json
```
