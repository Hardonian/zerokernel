# Receipt verification status

Receipt acceptance is disabled pending an actual proof-verification integration.
`verifyReceipt`, `verifyReceiptEIP712`, and `verifyAggregateReceipt` keep their
selectors and argument validation. Otherwise valid submissions revert with
`ProofVerificationUnavailable()`; they never record a verified receipt or emit a
receipt-success event. EIP-712 failure also rolls back the signer nonce.
New native and ERC-20 collateral deposits revert with
`CollateralStakingUnavailable()` before retaining ETH or calling the token.

## Security boundary

The previous single-receipt check accepted every nonzero 32-byte seal because a
`bytes32` value always has length 32. The aggregate path authenticated no proof
before setting the same `verifiedReceipts` mapping. EIP-712 signatures from a
caller-selected signer did not repair that boundary.

Removing only the length alternative is insufficient. Anyone can compute a
SHA-256 hash over public inputs. The current Rust producer, including its SP1
proof descriptor, computes public hashes rather than a cryptographic execution
proof. Its bincode commitment format also differs from the removed Solidity
packed-field hash. The aggregate hash does not bind all submitted metadata.

Both receipt writers now fail closed. The native slashing, ERC-20 slashing, and
optimistic-dispute admission gates still require a verified receipt; no receipt
can satisfy those gates in a fresh deployment. Policy registration, Merkle
inclusion checks, and collateral getters remain available. Merkle inclusion
by itself does not authenticate execution or establish a policy violation.

## Deployment and recovery

This is a containment release, not a working zk proof integration. Do not accept
new production collateral or automate slashing against the old deployment.
There is no upgrade or receipt-revocation mechanism in this contract; a source
update cannot protect deployed bytecode or invalidate previously accepted seals.
Existing deployments require an operator-led replacement and collateral-recovery
plan. No live deployment was changed as part of this patch. New deployments
cannot admit slashing and provide no general stake-withdrawal API, so new
deposits are rejected to avoid locking funds. Forced ETH transfers are not stake
deposits and cannot be prevented by this contract.

## Requirements before restoring acceptance

- Provide a safe collateral withdrawal/recovery path before re-enabling deposits.
- Generate actual zkVM proofs with a supported prover, rather than hash descriptors.
- Verify proofs against a vetted verifier and registered program verification key.
- Specify and test a canonical public-values encoding that binds every accepted
  claim, including policy, trace root, counts, compliance, and aggregation mode.
- Authenticate constituent proofs and aggregate metadata for the aggregate path.
- Bind slashable evidence to the accused agent and a policy violation, with replay
  controls. The current boolean mapping alone does not establish either fact.
- Add genuine proof fixtures and reject changed public inputs, wrong verification
  keys, malformed proofs, and cross-mode reuse before recording receipt state.

## Validation

```sh
forge fmt --check
forge build
forge test -vvv
```

The security regressions reject arbitrary seals, publicly computed commitment
hashes, aggregate hashes, and valid signatures from arbitrary and owner signers.
They check nonce rollback, absence of success events, collateral preservation,
and all three slashing admission gates. Fuzz cases exercise both compliance flags
and arbitrary nonzero seals. Argument-validation tests cover malformed lengths,
zero seals, unregistered policies, wrong keys, empty traces, and empty aggregates.
Deposit regressions assert that ETH is returned atomically and ERC-20 balances,
allowances, and stake accounting remain unchanged.

The pre-patch suite passed its 12 original tests, while all eight initial
security regression tests failed because forged submissions were accepted.
After containment, all 23 tests pass, including 257 runs for each of the two
receipt fuzz tests. `forge build`, `forge fmt --check`, `git diff --check`, and
Markdown lint on the changed documents pass. Solidity reports unused legacy
parameters and a possible mutability restriction in the disabled entry points;
these are compiler warnings, not verification failures. Rust and SDK code was
not changed, and their separate test suites were not run. No genuine proof
acceptance or live-chain migration was tested or implemented.
