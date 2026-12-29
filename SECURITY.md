# Security Policy

ZeroKernel treats system-level security, cryptographic soundness, and kernel-level integrity as foundational pillars. This document details our vulnerability reporting channel, disclosure process, pre-release security status, and acknowledgements policy.

## Supported Versions

ZeroKernel is currently in **pre-release (`0.1.0`)**. No audited production smart contracts are deployed and no live user or protocol funds are at risk.

| Version | Supported | Security Maintenance Status |
| :--- | :---: | :--- |
| `0.1.x` (pre-release) | Best-effort | Active development; not audited for production funds |

## Reporting a Security Vulnerability

If you discover a potential vulnerability in ZeroKernel (including Ring-0 eBPF probes, zkVM guest circuits, host provers, SDKs, or on-chain EVM verifiers), please report it privately through GitHub:

- **Preferred & Only Channel**: [GitHub Private Vulnerability Reporting](https://github.com/Hardonian/zerokernel/security/advisories/new)
- **Response SLA**: Initial triage target within 24 hours; status updates as remediation progresses.

Please include:

- A detailed description of the vulnerability and attack vector.
- Affected components (`zerokernel-ebpf`, `zerokernel-zk-guest`, `zerokernel-common`, `zerokernel-host`, SDK, or `ZeroKernelVerifier.sol`).
- Reproduction steps or proof-of-concept (PoC) trace.
- Potential impact on confidentiality, integrity, or soundness.

Please do **not** open public GitHub issues or disclose vulnerability details publicly prior to coordinated remediation.

## Responsible Disclosure Timeline

We follow a coordinated 90-day responsible disclosure timeline:

1. **Acknowledgment**: Initial confirmation of receipt.
2. **Assessment & Triage**: Independent verification against the affected commit and severity classification.
3. **Patch Development & Testing**: Remediation with regression tests on an isolated branch.
4. **Coordinated Public Release**: Publication of the patch and GitHub Security Advisory once remediation is merged.

## Bug Bounty Status

ZeroKernel is currently in **pre-release (`0.1.0`)** with **no audited production contracts deployed**, **no live user or protocol funds at risk**, and **no funded cash bug bounty program active**.

Ethical security research and coordinated disclosures are welcomed on a voluntary basis. Any future funded bug bounty program will be announced explicitly with formal scope, eligibility, and legal terms prior to mainnet or production launches.

### Out of Scope

- Attacks requiring physical access to the host machine or active root compromise before daemon startup.
- Denial-of-service attacks against public RPC nodes or third-party infrastructure.
- Social engineering, phishing, or physical security attacks against maintainers or contributors.

## Security Acknowledgements

We maintain a public Security Acknowledgements / Hall of Fame for researchers who responsibly disclose verified vulnerabilities. Credits are listed here once the corresponding fix is merged and the researcher confirms they would like public attribution.

- Jarett Dunn (`@staccoverflow`, [github.com/staccDOTsol](https://github.com/staccDOTsol)) — Responsible disclosure of `ZeroKernelVerifier.sol` proof-verification, slashing-binding, EIP-712 attestor/front-running, and staking/withdrawal issues (ZK-1 through ZK-5), `sp1_driver.rs` mock commitment gating, and `SECURITY.md` contact hygiene (fixed in `3e25b1b`).

## Cryptographic & Circuit Assumptions

ZeroKernel's design targets the following cryptographic and kernel assumptions (note: production on-chain proof verification requires wiring an audited external SP1 verifier contract and live `sp1-sdk` prover pipeline):

- Soundness of an audited external SP1 Groth16/PLONK verifier (`ISP1Verifier`) over canonical public values journals; `ZeroKernelVerifier.sol` fails closed until a verifier is explicitly configured.
- Collision resistance of standard SHA-256 (`ZK_LEAF_V1:` and `ZK_NODE_V1:` domain-separated prefixes).
- Invariant enforcement guarantees within the Linux eBPF verifier (kernel 5.15+).
