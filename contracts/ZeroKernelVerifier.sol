// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title IERC20Minimal
 * @notice Minimal ERC-20 interface for balance inspection and token transfers.
 */
interface IERC20Minimal {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/**
 * @title ISP1Verifier
 * @notice Standard Succinct SP1 on-chain verifier interface (Groth16 / PLONK / Gateway).
 * @dev Implementations MUST revert if the proof is invalid for `(programVKey, publicValues)`.
 */
interface ISP1Verifier {
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view;
}

/**
 * @title IZeroKernelVerifier
 * @notice Interface for on-chain verification of ZeroKernel zero-knowledge execution receipts.
 */
interface IZeroKernelVerifier {
    struct PublicCommitment {
        uint32 policyId;
        uint32 totalEventsVerified;
        uint32 violationsDetected;
        uint64 windowStartNs;
        uint64 windowEndNs;
        bytes32 traceMerkleRoot;
        bool policyCompliant;
    }

    struct VerifiedReceipt {
        bytes32 commitmentHash;
        bytes32 agentId;
        uint32 policyId;
        bool policyCompliant;
        bool consumedForSlash;
        bool isAggregate;
        bool exists;
    }

    event SP1VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);
    event AttestorUpdated(address indexed attestor, bool authorized);
    event WithdrawalDelayUpdated(uint256 oldDelaySeconds, uint256 newDelaySeconds);

    event ReceiptVerified(
        bytes32 indexed receiptId,
        bytes32 indexed vkeyHash,
        bytes32 indexed agentId,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant
    );

    event ReceiptVerifiedEIP712(
        bytes32 indexed receiptId,
        address indexed attestor,
        bytes32 indexed agentId,
        uint32 policyId,
        uint256 nonce,
        bool policyCompliant
    );

    event PolicyRegistered(uint32 indexed policyId, bytes32 indexed vkeyHash, string description);
    event PolicyViolationAlert(
        bytes32 indexed receiptId,
        bytes32 indexed agentId,
        uint32 indexed policyId,
        uint32 violationsDetected
    );
    event AgentStaked(bytes32 indexed agentId, address indexed operator, uint256 amountWei);
    event AgentSlashed(
        address indexed penaltyRecipient,
        bytes32 indexed agentId,
        bytes32 indexed receiptId,
        uint256 slashAmountWei
    );
    event AgentERC20Staked(
        bytes32 indexed agentId, address indexed operator, address indexed token, uint256 netAmount
    );
    event AgentERC20Slashed(
        address indexed penaltyRecipient,
        bytes32 indexed agentId,
        address indexed token,
        bytes32 receiptId,
        uint256 slashAmount
    );
    event StakeWithdrawalRequested(
        bytes32 indexed agentId, address indexed operator, uint256 unlockTime
    );
    event StakeWithdrawn(bytes32 indexed agentId, address indexed operator, uint256 amountWei);
    event StakeERC20WithdrawalRequested(
        bytes32 indexed agentId, address indexed token, address indexed operator, uint256 unlockTime
    );
    event StakeERC20Withdrawn(
        bytes32 indexed agentId, address indexed token, address indexed operator, uint256 amount
    );
    event SlashingDisputeInitiated(
        bytes32 indexed disputeId,
        bytes32 indexed agentId,
        bytes32 indexed receiptId,
        uint32 policyId,
        uint256 disputeWindowSeconds
    );
    event SlashingDisputeExecuted(
        bytes32 indexed disputeId, bytes32 indexed agentId, uint256 slashAmountWei
    );
    event SlashingDisputeCancelled(bytes32 indexed disputeId, string reason);
    event AggregateReceiptVerified(
        bytes32 indexed receiptId,
        bytes32 indexed vkeyHash,
        bytes32 indexed agentId,
        uint32 policyId,
        uint32 totalWindows,
        uint32 totalEvents,
        bool allWindowsCompliant
    );

    function verifyReceipt(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 traceMerkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant,
        bytes calldata proofBytes
    ) external returns (bytes32 receiptId);

    function verifyReceiptEIP712(
        address signer,
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 traceMerkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant,
        bytes calldata proofBytes,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes32 receiptId);

    function verifyAggregateReceipt(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 superMerkleRoot,
        uint32 policyId,
        uint32 totalWindows,
        uint32 totalEvents,
        bool allWindowsCompliant,
        bytes calldata proofBytes
    ) external returns (bytes32 receiptId);
}

/**
 * @title ZeroKernelVerifier
 * @notice Fail-closed verifier for ZeroKernel zkVM receipts, agent staking, and slashing.
 * @dev Verification reverts with `VerifierNotConfigured` until an audited `ISP1Verifier`
 *      contract is configured by the owner. No off-chain-computable SHA-256 fallback exists.
 */
contract ZeroKernelVerifier is IZeroKernelVerifier {
    // Custom errors for clear, fail-closed revert reasons
    error VerifierNotConfigured();
    error InvalidVerifierAddress();
    error UnauthorizedAttestor(address signer);
    error InvalidSignature();
    error SignatureExpired();
    error ReentrancyDetected();
    error SafeERC20CallFailed();

    // Reentrancy guard states
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _reentrancyStatus;

    // secp256k1n / 2 for EIP-2 low-s signature malleability protection
    uint256 private constant _SECP256K1_HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // Domain separation tags for canonical journals and receipt IDs
    bytes32 public constant RECEIPT_JOURNAL_TAG = keccak256("ZEROKERNEL_RECEIPT_JOURNAL_V2");
    bytes32 public constant AGGREGATE_JOURNAL_TAG = keccak256("ZEROKERNEL_AGGREGATE_JOURNAL_V2");
    bytes32 public constant ZK_RECEIPT_ID_TAG = keccak256("ZEROKERNEL_ZK_RECEIPT_ID_V2");
    bytes32 public constant AGGREGATE_RECEIPT_ID_TAG =
        keccak256("ZEROKERNEL_AGGREGATE_RECEIPT_ID_V2");
    bytes32 public constant EIP712_RECEIPT_ID_TAG = keccak256("ZEROKERNEL_EIP712_RECEIPT_ID_V2");

    // EIP-712 TypeHashes
    bytes32 public constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant RECEIPT_TYPEHASH = keccak256(
        "Receipt(bytes32 vkeyHash,bytes32 agentId,bytes32 traceMerkleRoot,uint32 policyId,uint32 totalEvents,bool policyCompliant,bytes32 proofBytesHash,uint256 nonce,uint256 deadline)"
    );

    address public owner;

    /// @notice External audited SP1 proof verifier contract. Must be non-zero to verify proofs.
    address public sp1Verifier;

    /// @notice Delay required between requesting and executing a stake withdrawal.
    uint256 public withdrawalDelaySeconds = 1 days;

    // signer => authorized attestor role
    mapping(address => bool) public authorizedAttestors;

    // signer => monotonic EIP-712 nonce
    mapping(address => uint256) public nonces;

    struct PolicyConfig {
        bytes32 trustedVkeyHash;
        bool isActive;
        string description;
    }

    struct AgentStake {
        address operator;
        uint256 stakedAmountWei;
        uint256 activeDisputes;
        uint256 unlockTime;
        bool isRegistered;
        bool isSlashed;
    }

    struct AgentERC20Stake {
        address operator;
        uint256 stakedAmount;
        uint256 activeDisputes;
        uint256 unlockTime;
        bool isRegistered;
        bool isSlashed;
    }

    struct SlashingDispute {
        bytes32 agentId;
        uint32 policyId;
        bytes32 receiptId;
        address penaltyRecipient;
        uint256 initiatedAt;
        uint256 disputeWindowSeconds;
        bool resolved;
        bool cancelled;
    }

    // policyId => PolicyConfig
    mapping(uint32 => PolicyConfig) public policies;

    // receiptId => bound VerifiedReceipt metadata
    mapping(bytes32 => VerifiedReceipt) public verifiedReceipts;

    // commitmentHash => consumed for slashing (prevents cross-path double-slashing)
    mapping(bytes32 => bool) public consumedCommitments;

    // agentId => AgentStake
    mapping(bytes32 => AgentStake) public agentStakes;

    // agentId => tokenAddress => AgentERC20Stake
    mapping(bytes32 => mapping(address => AgentERC20Stake)) public agentERC20Stakes;

    // disputeId => SlashingDispute
    mapping(bytes32 => SlashingDispute) public slashingDisputes;

    modifier onlyOwner() {
        require(msg.sender == owner, "ZeroKernelVerifier: caller is not the owner");
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert ReentrancyDetected();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    constructor() {
        owner = msg.sender;
        _reentrancyStatus = _NOT_ENTERED;
        // sp1Verifier intentionally starts as address(0) (fail-closed until configured).

        // Register default ZeroKernel security policy (ID: 202601)
        policies[202601] = PolicyConfig({
            trustedVkeyHash: 0x6defd5edeed159f669924b211fb42fe437b7e11dacdc43bff0cc147b45570a5a,
            isActive: true,
            description: "Default ZeroKernel Ring-0 Kernel & XDP Invariant Policy"
        });

        // Register Agent Egress Guard policy (ID: 2002)
        policies[2002] = PolicyConfig({
            trustedVkeyHash: 0x937c4d5c80d463b2f567b1cb4172f883f3e2b295d852dbb0507d72ea1712a806,
            isActive: true,
            description: "Autonomous Agent Egress & C2 Exfiltration Defense Policy"
        });
    }

    // -------------------------------------------------------------------------
    // Governance & Configuration
    // -------------------------------------------------------------------------

    /**
     * @notice Sets the audited external SP1 verifier contract address (or address(0) to pause verification).
     */
    function setSP1Verifier(address newVerifier) external onlyOwner {
        if (newVerifier != address(0) && newVerifier.code.length == 0) {
            revert InvalidVerifierAddress();
        }
        address oldVerifier = sp1Verifier;
        sp1Verifier = newVerifier;
        emit SP1VerifierUpdated(oldVerifier, newVerifier);
    }

    /**
     * @notice Grants or revokes the authorized attestor role for `verifyReceiptEIP712`.
     */
    function setAuthorizedAttestor(address attestor, bool authorized) external onlyOwner {
        require(attestor != address(0), "ZeroKernelVerifier: zero attestor");
        authorizedAttestors[attestor] = authorized;
        emit AttestorUpdated(attestor, authorized);
    }

    /**
     * @notice Updates the mandatory unlock delay for pull-based stake withdrawals.
     */
    function setWithdrawalDelay(uint256 newDelaySeconds) external onlyOwner {
        uint256 oldDelay = withdrawalDelaySeconds;
        withdrawalDelaySeconds = newDelaySeconds;
        emit WithdrawalDelayUpdated(oldDelay, newDelaySeconds);
    }

    /**
     * @notice Registers or updates a trusted policy verification key.
     */
    function registerPolicy(uint32 policyId, bytes32 vkeyHash, string calldata description)
        external
        onlyOwner
    {
        require(vkeyHash != bytes32(0), "ZeroKernelVerifier: invalid vkey");
        policies[policyId] =
            PolicyConfig({ trustedVkeyHash: vkeyHash, isActive: true, description: description });
        emit PolicyRegistered(policyId, vkeyHash, description);
    }

    // -------------------------------------------------------------------------
    // Canonical Encodings & EIP-712 Domain
    // -------------------------------------------------------------------------

    /**
     * @notice Computes the current EIP-712 domain separator bound to chainId and contract address.
     */
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("ZeroKernelVerifier")),
                keccak256(bytes("2.0.0")),
                block.chainid,
                address(this)
            )
        );
    }

    /**
     * @notice Encodes canonical public values journal for a single-window receipt.
     */
    function encodeReceiptPublicValues(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 traceMerkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant
    ) public pure returns (bytes memory) {
        return abi.encode(
            RECEIPT_JOURNAL_TAG,
            vkeyHash,
            agentId,
            traceMerkleRoot,
            policyId,
            totalEvents,
            policyCompliant
        );
    }

    /**
     * @notice Encodes canonical public values journal for an aggregated multi-window receipt.
     */
    function encodeAggregatePublicValues(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 superMerkleRoot,
        uint32 policyId,
        uint32 totalWindows,
        uint32 totalEvents,
        bool allWindowsCompliant
    ) public pure returns (bytes memory) {
        return abi.encode(
            AGGREGATE_JOURNAL_TAG,
            vkeyHash,
            agentId,
            superMerkleRoot,
            policyId,
            totalWindows,
            totalEvents,
            allWindowsCompliant
        );
    }

    /**
     * @notice Computes deterministic receipt ID for a permissionless ZK-verified single receipt.
     */
    function computeReceiptId(bytes32 commitmentHash) public pure returns (bytes32) {
        return keccak256(abi.encode(ZK_RECEIPT_ID_TAG, commitmentHash));
    }

    /**
     * @notice Computes deterministic receipt ID for an aggregated ZK-verified receipt.
     */
    function computeAggregateReceiptId(bytes32 commitmentHash) public pure returns (bytes32) {
        return keccak256(abi.encode(AGGREGATE_RECEIPT_ID_TAG, commitmentHash));
    }

    /**
     * @notice Computes domain-separated receipt ID for an EIP-712 attested receipt,
     *         preventing front-running collisions with permissionless `verifyReceipt`.
     */
    function computeEIP712ReceiptId(address signer, uint256 nonce, bytes32 commitmentHash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(EIP712_RECEIPT_ID_TAG, signer, nonce, commitmentHash));
    }

    // -------------------------------------------------------------------------
    // Fail-Closed Cryptographic Verification
    // -------------------------------------------------------------------------

    /**
     * @notice Verifies a ZeroKernel zkVM receipt via the configured external `ISP1Verifier`.
     * @dev Reverts with `VerifierNotConfigured` if `sp1Verifier == address(0)`.
     */
    function verifyReceipt(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 traceMerkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant,
        bytes calldata proofBytes
    ) external override returns (bytes32 receiptId) {
        if (sp1Verifier == address(0)) revert VerifierNotConfigured();

        _validateReceiptInputs(
            vkeyHash, agentId, traceMerkleRoot, policyId, totalEvents, proofBytes
        );

        bytes memory publicValues = encodeReceiptPublicValues(
            vkeyHash, agentId, traceMerkleRoot, policyId, totalEvents, policyCompliant
        );
        bytes32 commitmentHash = keccak256(publicValues);
        receiptId = computeReceiptId(commitmentHash);

        require(!verifiedReceipts[receiptId].exists, "ZeroKernelVerifier: receipt already verified");

        // Delegate cryptographic verification to the audited SP1 Groth16/PLONK verifier.
        // Reverts on any invalid or forged proof.
        ISP1Verifier(sp1Verifier).verifyProof(vkeyHash, publicValues, proofBytes);

        verifiedReceipts[receiptId] = VerifiedReceipt({
            commitmentHash: commitmentHash,
            agentId: agentId,
            policyId: policyId,
            policyCompliant: policyCompliant,
            consumedForSlash: false,
            isAggregate: false,
            exists: true
        });

        emit ReceiptVerified(receiptId, vkeyHash, agentId, policyId, totalEvents, policyCompliant);

        if (!policyCompliant) {
            emit PolicyViolationAlert(receiptId, agentId, policyId, 1);
        }
    }

    /**
     * @notice Verifies a ZeroKernel zkVM receipt accompanied by an authorized attestor's EIP-712 signature.
     * @dev Enforces `authorizedAttestors[signer]`, domain/chainId/nonce/deadline, low-s signature check,
     *      full `ISP1Verifier` proof verification, and an isolated receipt ID namespace so permissionless
     *      `verifyReceipt` calls cannot front-run or collide with relayed EIP-712 submissions.
     */
    function verifyReceiptEIP712(
        address signer,
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 traceMerkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool policyCompliant,
        bytes calldata proofBytes,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external override returns (bytes32 receiptId) {
        if (sp1Verifier == address(0)) revert VerifierNotConfigured();
        if (block.timestamp > deadline) revert SignatureExpired();
        if (signer == address(0) || !authorizedAttestors[signer]) {
            revert UnauthorizedAttestor(signer);
        }
        if ((v != 27 && v != 28) || uint256(s) > _SECP256K1_HALF_ORDER) {
            revert InvalidSignature();
        }

        _validateReceiptInputs(
            vkeyHash, agentId, traceMerkleRoot, policyId, totalEvents, proofBytes
        );

        uint256 currentNonce = nonces[signer]++;
        bytes32 structHash = keccak256(
            abi.encode(
                RECEIPT_TYPEHASH,
                vkeyHash,
                agentId,
                traceMerkleRoot,
                policyId,
                totalEvents,
                policyCompliant,
                keccak256(proofBytes),
                currentNonce,
                deadline
            )
        );

        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != signer) revert InvalidSignature();

        bytes memory publicValues = encodeReceiptPublicValues(
            vkeyHash, agentId, traceMerkleRoot, policyId, totalEvents, policyCompliant
        );
        bytes32 commitmentHash = keccak256(publicValues);
        receiptId = computeEIP712ReceiptId(signer, currentNonce, commitmentHash);

        require(!verifiedReceipts[receiptId].exists, "ZeroKernelVerifier: receipt already verified");

        // Verify the underlying zkVM proof via the configured SP1 verifier.
        ISP1Verifier(sp1Verifier).verifyProof(vkeyHash, publicValues, proofBytes);

        verifiedReceipts[receiptId] = VerifiedReceipt({
            commitmentHash: commitmentHash,
            agentId: agentId,
            policyId: policyId,
            policyCompliant: policyCompliant,
            consumedForSlash: false,
            isAggregate: false,
            exists: true
        });

        emit ReceiptVerified(receiptId, vkeyHash, agentId, policyId, totalEvents, policyCompliant);
        emit ReceiptVerifiedEIP712(
            receiptId, signer, agentId, policyId, currentNonce, policyCompliant
        );

        if (!policyCompliant) {
            emit PolicyViolationAlert(receiptId, agentId, policyId, 1);
        }
    }

    /**
     * @notice Verifies a recursive ZeroKernel aggregate receipt via the configured `ISP1Verifier`.
     * @dev Reverts with `VerifierNotConfigured` if `sp1Verifier == address(0)`.
     */
    function verifyAggregateReceipt(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 superMerkleRoot,
        uint32 policyId,
        uint32 totalWindows,
        uint32 totalEvents,
        bool allWindowsCompliant,
        bytes calldata proofBytes
    ) external override returns (bytes32 receiptId) {
        if (sp1Verifier == address(0)) revert VerifierNotConfigured();

        require(totalWindows > 0, "ZeroKernelVerifier: empty aggregate windows");
        _validateReceiptInputs(
            vkeyHash, agentId, superMerkleRoot, policyId, totalEvents, proofBytes
        );

        bytes memory publicValues = encodeAggregatePublicValues(
            vkeyHash,
            agentId,
            superMerkleRoot,
            policyId,
            totalWindows,
            totalEvents,
            allWindowsCompliant
        );
        bytes32 commitmentHash = keccak256(publicValues);
        receiptId = computeAggregateReceiptId(commitmentHash);

        require(
            !verifiedReceipts[receiptId].exists,
            "ZeroKernelVerifier: aggregate receipt already verified"
        );

        // Delegate cryptographic verification to the audited SP1 Groth16/PLONK verifier.
        ISP1Verifier(sp1Verifier).verifyProof(vkeyHash, publicValues, proofBytes);

        verifiedReceipts[receiptId] = VerifiedReceipt({
            commitmentHash: commitmentHash,
            agentId: agentId,
            policyId: policyId,
            policyCompliant: allWindowsCompliant,
            consumedForSlash: false,
            isAggregate: true,
            exists: true
        });

        emit AggregateReceiptVerified(
            receiptId, vkeyHash, agentId, policyId, totalWindows, totalEvents, allWindowsCompliant
        );

        if (!allWindowsCompliant) {
            emit PolicyViolationAlert(receiptId, agentId, policyId, 1);
        }
    }

    /**
     * @notice Verifies a binary Merkle inclusion proof for a single syscall event.
     * @param root The trace Merkle root.
     * @param leaf The leaf hash of the syscall event: sha256("ZK_LEAF_V1:" || eventBytes).
     * @param leafIndex The 0-based index of the leaf in the tree.
     * @param siblings Array of sibling hashes along the Merkle branch.
     */
    function verifyMerkleProof(
        bytes32 root,
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[] calldata siblings
    ) external pure returns (bool) {
        bytes32 current = leaf;
        uint256 idx = leafIndex;

        for (uint256 i = 0; i < siblings.length; i++) {
            if (idx % 2 == 0) {
                current = sha256(abi.encodePacked("ZK_NODE_V1:", current, siblings[i]));
            } else {
                current = sha256(abi.encodePacked("ZK_NODE_V1:", siblings[i], current));
            }
            idx /= 2;
        }

        return current == root;
    }

    // -------------------------------------------------------------------------
    // Collateral Staking & Safe Pull-Based Withdrawals (Native ETH & ERC-20)
    // -------------------------------------------------------------------------

    /**
     * @notice Stakes native ETH collateral for an autonomous agent.
     * @dev Reverts if the agent is already slashed or if a non-operator attempts to modify an existing stake.
     */
    function stakeAgent(bytes32 agentId) external payable nonReentrant {
        require(agentId != bytes32(0), "ZeroKernelVerifier: invalid agentId");
        require(msg.value > 0, "ZeroKernelVerifier: stake must be positive");

        AgentStake storage stake = agentStakes[agentId];
        require(!stake.isSlashed, "ZeroKernelVerifier: agent is slashed");

        if (!stake.isRegistered) {
            stake.operator = msg.sender;
            stake.isRegistered = true;
        } else {
            require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        }

        // Cancel any pending withdrawal request on new deposit
        stake.unlockTime = 0;
        stake.stakedAmountWei += msg.value;

        emit AgentStaked(agentId, msg.sender, msg.value);
    }

    /**
     * @notice Stakes ERC-20 collateral (e.g. USDC, WETH) for an autonomous agent using SafeERC20
     *         and balance-delta accounting to handle fee-on-transfer tokens accurately.
     */
    function stakeAgentERC20(bytes32 agentId, address token, uint256 amount) external nonReentrant {
        require(agentId != bytes32(0), "ZeroKernelVerifier: invalid agentId");
        require(token != address(0), "ZeroKernelVerifier: invalid token address");
        require(amount > 0, "ZeroKernelVerifier: stake must be positive");

        AgentERC20Stake storage stake = agentERC20Stakes[agentId][token];
        require(!stake.isSlashed, "ZeroKernelVerifier: agent ERC20 stake is slashed");

        if (!stake.isRegistered) {
            stake.operator = msg.sender;
            stake.isRegistered = true;
        } else {
            require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        }

        uint256 balanceBefore = IERC20Minimal(token).balanceOf(address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balanceAfter = IERC20Minimal(token).balanceOf(address(this));

        require(balanceAfter > balanceBefore, "ZeroKernelVerifier: zero net tokens received");
        uint256 netReceived = balanceAfter - balanceBefore;

        stake.unlockTime = 0;
        stake.stakedAmount += netReceived;

        emit AgentERC20Staked(agentId, msg.sender, token, netReceived);
    }

    /**
     * @notice Requests withdrawal of native ETH collateral, starting the mandatory unlock delay.
     */
    function requestWithdrawStake(bytes32 agentId) external {
        AgentStake storage stake = agentStakes[agentId];
        require(stake.isRegistered, "ZeroKernelVerifier: agent not registered");
        require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        require(!stake.isSlashed, "ZeroKernelVerifier: agent is slashed");
        require(stake.stakedAmountWei > 0, "ZeroKernelVerifier: no stake to withdraw");
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute blocks withdrawal");
        require(stake.unlockTime == 0, "ZeroKernelVerifier: withdrawal already requested");

        uint256 unlockTime = block.timestamp + withdrawalDelaySeconds;
        stake.unlockTime = unlockTime;

        emit StakeWithdrawalRequested(agentId, msg.sender, unlockTime);
    }

    /**
     * @notice Completes a pull-based withdrawal of native ETH collateral once unlocked and undisputed.
     */
    function withdrawStake(bytes32 agentId) external nonReentrant {
        AgentStake storage stake = agentStakes[agentId];
        require(stake.isRegistered, "ZeroKernelVerifier: agent not registered");
        require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        require(!stake.isSlashed, "ZeroKernelVerifier: agent is slashed");
        require(stake.stakedAmountWei > 0, "ZeroKernelVerifier: no stake to withdraw");
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute blocks withdrawal");
        require(stake.unlockTime != 0, "ZeroKernelVerifier: withdrawal not requested");
        require(block.timestamp >= stake.unlockTime, "ZeroKernelVerifier: withdrawal still locked");

        uint256 amount = stake.stakedAmountWei;
        stake.stakedAmountWei = 0;
        stake.unlockTime = 0;

        emit StakeWithdrawn(agentId, msg.sender, amount);

        (bool sent,) = payable(msg.sender).call{ value: amount }("");
        require(sent, "ZeroKernelVerifier: ETH withdrawal failed");
    }

    /**
     * @notice Requests withdrawal of ERC-20 collateral, starting the mandatory unlock delay.
     */
    function requestWithdrawStakeERC20(bytes32 agentId, address token) external {
        AgentERC20Stake storage stake = agentERC20Stakes[agentId][token];
        require(stake.isRegistered, "ZeroKernelVerifier: agent ERC20 stake not registered");
        require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        require(!stake.isSlashed, "ZeroKernelVerifier: agent ERC20 stake is slashed");
        require(stake.stakedAmount > 0, "ZeroKernelVerifier: no stake to withdraw");
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute blocks withdrawal");
        require(stake.unlockTime == 0, "ZeroKernelVerifier: withdrawal already requested");

        uint256 unlockTime = block.timestamp + withdrawalDelaySeconds;
        stake.unlockTime = unlockTime;

        emit StakeERC20WithdrawalRequested(agentId, token, msg.sender, unlockTime);
    }

    /**
     * @notice Completes a pull-based withdrawal of ERC-20 collateral once unlocked and undisputed.
     */
    function withdrawStakeERC20(bytes32 agentId, address token) external nonReentrant {
        AgentERC20Stake storage stake = agentERC20Stakes[agentId][token];
        require(stake.isRegistered, "ZeroKernelVerifier: agent ERC20 stake not registered");
        require(stake.operator == msg.sender, "ZeroKernelVerifier: caller is not operator");
        require(!stake.isSlashed, "ZeroKernelVerifier: agent ERC20 stake is slashed");
        require(stake.stakedAmount > 0, "ZeroKernelVerifier: no stake to withdraw");
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute blocks withdrawal");
        require(stake.unlockTime != 0, "ZeroKernelVerifier: withdrawal not requested");
        require(block.timestamp >= stake.unlockTime, "ZeroKernelVerifier: withdrawal still locked");

        uint256 amount = stake.stakedAmount;
        stake.stakedAmount = 0;
        stake.unlockTime = 0;

        emit StakeERC20Withdrawn(agentId, token, msg.sender, amount);

        _safeTransfer(token, msg.sender, amount);
    }

    // -------------------------------------------------------------------------
    // Bound Slashing & Optimistic Dispute Resolution
    // -------------------------------------------------------------------------

    /**
     * @notice Immediately slashes an autonomous agent's ETH collateral using a verified,
     *         unconsumed, non-compliant receipt bound to the exact `(agentId, policyId)`.
     */
    function slashRogueAgent(
        bytes32 agentId,
        uint32 policyId,
        bytes32 receiptId,
        address penaltyRecipient
    ) external onlyOwner nonReentrant {
        require(penaltyRecipient != address(0), "ZeroKernelVerifier: zero penalty recipient");
        _consumeViolationReceipt(receiptId, agentId, policyId);

        AgentStake storage stake = agentStakes[agentId];
        require(
            stake.isRegistered && !stake.isSlashed && stake.stakedAmountWei > 0,
            "ZeroKernelVerifier: agent not eligible for slash"
        );
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute pending");

        uint256 amount = stake.stakedAmountWei;
        stake.stakedAmountWei = 0;
        stake.unlockTime = 0;
        stake.isSlashed = true;

        emit AgentSlashed(penaltyRecipient, agentId, receiptId, amount);

        (bool sent,) = penaltyRecipient.call{ value: amount }("");
        require(sent, "ZeroKernelVerifier: slashing transfer failed");
    }

    /**
     * @notice Slashes an autonomous agent's ERC-20 collateral using a verified,
     *         unconsumed, non-compliant receipt bound to the exact `(agentId, policyId)`.
     */
    function slashRogueAgentERC20(
        bytes32 agentId,
        uint32 policyId,
        address token,
        bytes32 receiptId,
        address penaltyRecipient
    ) external onlyOwner nonReentrant {
        require(penaltyRecipient != address(0), "ZeroKernelVerifier: zero penalty recipient");
        require(token != address(0), "ZeroKernelVerifier: invalid token address");
        _consumeViolationReceipt(receiptId, agentId, policyId);

        AgentERC20Stake storage stake = agentERC20Stakes[agentId][token];
        require(
            stake.isRegistered && !stake.isSlashed && stake.stakedAmount > 0,
            "ZeroKernelVerifier: agent ERC20 stake not eligible for slash"
        );
        require(stake.activeDisputes == 0, "ZeroKernelVerifier: active dispute pending");

        uint256 amount = stake.stakedAmount;
        stake.stakedAmount = 0;
        stake.unlockTime = 0;
        stake.isSlashed = true;

        emit AgentERC20Slashed(penaltyRecipient, agentId, token, receiptId, amount);

        _safeTransfer(token, penaltyRecipient, amount);
    }

    /**
     * @notice Initiates an optimistic slashing dispute window before ETH collateral is transferred.
     * @dev Consumes the bound violation receipt immediately and locks the agent's stake from withdrawal.
     */
    function initiateSlashingDispute(
        bytes32 disputeId,
        bytes32 agentId,
        uint32 policyId,
        bytes32 receiptId,
        address penaltyRecipient,
        uint256 disputeWindowSeconds
    ) external onlyOwner {
        require(disputeId != bytes32(0), "ZeroKernelVerifier: invalid dispute id");
        require(penaltyRecipient != address(0), "ZeroKernelVerifier: zero penalty recipient");
        require(disputeWindowSeconds > 0, "ZeroKernelVerifier: dispute window must be positive");
        require(
            slashingDisputes[disputeId].initiatedAt == 0,
            "ZeroKernelVerifier: dispute already exists"
        );

        _consumeViolationReceipt(receiptId, agentId, policyId);

        AgentStake storage stake = agentStakes[agentId];
        require(
            stake.isRegistered && !stake.isSlashed && stake.stakedAmountWei > 0,
            "ZeroKernelVerifier: agent not eligible for slash"
        );

        stake.activeDisputes += 1;
        stake.unlockTime = 0;

        slashingDisputes[disputeId] = SlashingDispute({
            agentId: agentId,
            policyId: policyId,
            receiptId: receiptId,
            penaltyRecipient: penaltyRecipient,
            initiatedAt: block.timestamp,
            disputeWindowSeconds: disputeWindowSeconds,
            resolved: false,
            cancelled: false
        });

        emit SlashingDisputeInitiated(disputeId, agentId, receiptId, policyId, disputeWindowSeconds);
    }

    /**
     * @notice Executes a slashing dispute once the challenge window has elapsed.
     */
    function executeSlashingDispute(bytes32 disputeId) external nonReentrant {
        SlashingDispute storage dispute = slashingDisputes[disputeId];
        require(dispute.initiatedAt > 0, "ZeroKernelVerifier: dispute not found");
        require(!dispute.resolved, "ZeroKernelVerifier: dispute already resolved");
        require(!dispute.cancelled, "ZeroKernelVerifier: dispute was cancelled");
        require(
            block.timestamp >= dispute.initiatedAt + dispute.disputeWindowSeconds,
            "ZeroKernelVerifier: dispute window active"
        );

        dispute.resolved = true;
        AgentStake storage stake = agentStakes[dispute.agentId];
        if (stake.activeDisputes > 0) {
            stake.activeDisputes -= 1;
        }
        require(
            stake.isRegistered && !stake.isSlashed && stake.stakedAmountWei > 0,
            "ZeroKernelVerifier: agent not eligible for slash"
        );

        uint256 amount = stake.stakedAmountWei;
        stake.stakedAmountWei = 0;
        stake.unlockTime = 0;
        stake.isSlashed = true;

        emit AgentSlashed(dispute.penaltyRecipient, dispute.agentId, dispute.receiptId, amount);
        emit SlashingDisputeExecuted(disputeId, dispute.agentId, amount);

        (bool sent,) = dispute.penaltyRecipient.call{ value: amount }("");
        require(sent, "ZeroKernelVerifier: slashing transfer failed");
    }

    /**
     * @notice Cancels an active slashing dispute if counter-evidence or a valid defense is accepted.
     */
    function cancelSlashingDispute(bytes32 disputeId, string calldata reason) external onlyOwner {
        SlashingDispute storage dispute = slashingDisputes[disputeId];
        require(dispute.initiatedAt > 0, "ZeroKernelVerifier: dispute not found");
        require(!dispute.resolved, "ZeroKernelVerifier: dispute already resolved");
        require(!dispute.cancelled, "ZeroKernelVerifier: dispute already cancelled");

        dispute.cancelled = true;
        AgentStake storage stake = agentStakes[dispute.agentId];
        if (stake.activeDisputes > 0) {
            stake.activeDisputes -= 1;
        }

        emit SlashingDisputeCancelled(disputeId, reason);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _validateReceiptInputs(
        bytes32 vkeyHash,
        bytes32 agentId,
        bytes32 merkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bytes calldata proofBytes
    ) internal view {
        require(agentId != bytes32(0), "ZeroKernelVerifier: invalid agentId");
        require(merkleRoot != bytes32(0), "ZeroKernelVerifier: invalid merkle root");
        require(totalEvents > 0, "ZeroKernelVerifier: empty trace");
        require(proofBytes.length > 0, "ZeroKernelVerifier: empty proof");

        PolicyConfig memory policy = policies[policyId];
        require(policy.isActive, "ZeroKernelVerifier: policy is inactive or unregistered");
        require(policy.trustedVkeyHash == vkeyHash, "ZeroKernelVerifier: untrusted vkey for policy");
    }

    function _consumeViolationReceipt(bytes32 receiptId, bytes32 agentId, uint32 policyId)
        internal
    {
        VerifiedReceipt storage receipt = verifiedReceipts[receiptId];
        require(receipt.exists, "ZeroKernelVerifier: receipt not verified");
        require(!receipt.policyCompliant, "ZeroKernelVerifier: receipt is compliant");
        require(receipt.agentId == agentId, "ZeroKernelVerifier: receipt agentId mismatch");
        require(receipt.policyId == policyId, "ZeroKernelVerifier: receipt policyId mismatch");
        require(!receipt.consumedForSlash, "ZeroKernelVerifier: receipt already consumed");
        require(
            !consumedCommitments[receipt.commitmentHash],
            "ZeroKernelVerifier: commitment already consumed"
        );

        receipt.consumedForSlash = true;
        consumedCommitments[receipt.commitmentHash] = true;
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        if (token.code.length == 0) revert SafeERC20CallFailed();
        (bool success, bytes memory data) =
            token.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert SafeERC20CallFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        if (token.code.length == 0) revert SafeERC20CallFailed();
        (bool success, bytes memory data) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount)
        );
        if (!success || (data.length != 0 && !abi.decode(data, (bool)))) {
            revert SafeERC20CallFailed();
        }
    }
}
