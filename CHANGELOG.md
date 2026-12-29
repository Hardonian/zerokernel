# Changelog

All notable changes to ZeroKernel are documented in this file.

## [Unreleased]

### Security

- Hardened `contracts/ZeroKernelVerifier.sol` to fail closed (`VerifierNotConfigured`) until an audited external `ISP1Verifier` is configured, bound verified receipts (`agentId`, `policyId`, `policyCompliant`, single-use consumption) across all slashing and dispute paths, enforced an `authorizedAttestors` allowlist with EIP-2 low-`s` validation and isolated receipt IDs on `verifyReceiptEIP712`, and added `!isSlashed` re-deposit guards, SafeERC20 balance-delta accounting, reentrancy protection, and 2-step pull-based ETH/ERC-20 withdrawals (`e230669`).
- Gated host-side SHA-256 commitment placeholders in `zerokernel-host/src/sp1_driver.rs` behind explicit `--dev-mock-no-proof` opt-in so development placeholders fail closed by default and cannot be mistaken for SP1 proofs (`e230669`).
- Updated `SECURITY.md` and packaging/documentation metadata to use GitHub Private Vulnerability Reporting, remove unverified placeholder contact/key details, and align all manifests and documentation with pre-release `0.1.0` status (`39b9ac8`, `3e25b1b`).
- Thanks to Jarett Dunn (`@staccoverflow`, [github.com/staccDOTsol](https://github.com/staccDOTsol)) for responsibly disclosing these findings.
