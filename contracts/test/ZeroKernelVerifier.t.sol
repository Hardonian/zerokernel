// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

import "../ZeroKernelVerifier.sol";

interface Vm {
    function sign(uint256 privateKey, bytes32 digest)
        external
        returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address who, uint256 newBalance) external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
}

Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

/**
 * @notice Strict test-only SP1 verifier mock.
 * @dev Rejects ALL proofs except those explicitly pre-approved for exact
 *      `(programVKey, publicValues, proofBytes)` tuples. This lets tests verify
 *      that `ZeroKernelVerifier` rejects arbitrary bytes32 / spoofed SHA-256 seals
 *      and delegates proof validation strictly to `ISP1Verifier`.
 */
contract StrictMockSP1Verifier is ISP1Verifier {
    error InvalidSP1Proof();

    mapping(bytes32 => bool) public approvedProofs;

    function approveProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external {
        approvedProofs[
            keccak256(abi.encode(programVKey, keccak256(publicValues), keccak256(proofBytes)))
        ] = true;
    }

    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view override {
        bytes32 key = keccak256(
            abi.encode(programVKey, keccak256(publicValues), keccak256(proofBytes))
        );
        if (!approvedProofs[key]) {
            revert InvalidSP1Proof();
        }
    }
}

contract MockERC20 is IERC20Minimal {
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "Insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        override
        returns (bool)
    {
        require(balanceOf[from] >= amount, "Insufficient balance");
        if (msg.sender != from) {
            require(allowance[from][msg.sender] >= amount, "Insufficient allowance");
            allowance[from][msg.sender] -= amount;
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice Fee-on-transfer ERC-20 token (5% transfer fee burned on transferFrom).
contract FeeOnTransferERC20 is IERC20Minimal {
    uint256 public constant FEE_BPS = 500; // 5%
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "Insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        override
        returns (bool)
    {
        require(balanceOf[from] >= amount, "Insufficient balance");
        if (msg.sender != from) {
            require(allowance[from][msg.sender] >= amount, "Insufficient allowance");
            allowance[from][msg.sender] -= amount;
        }
        uint256 fee = (amount * FEE_BPS) / 10_000;
        uint256 net = amount - fee;
        balanceOf[from] -= amount;
        balanceOf[to] += net;
        return true;
    }
}

/// @notice Non-standard USDT-style ERC-20 returning void on transfer/transferFrom.
contract VoidReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "Insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(balanceOf[from] >= amount, "Insufficient balance");
        if (msg.sender != from) {
            require(allowance[from][msg.sender] >= amount, "Insufficient allowance");
            allowance[from][msg.sender] -= amount;
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @notice Malicious operator contract attempting reentrancy on `withdrawStake`.
contract ReentrantOperator {
    ZeroKernelVerifier public immutable target;
    bytes32 public immutable agentId;
    bool public attemptedReentry;
    bool public reentrySucceeded;

    constructor(ZeroKernelVerifier _target, bytes32 _agentId) {
        target = _target;
        agentId = _agentId;
    }

    function deposit() external payable {
        target.stakeAgent{ value: msg.value }(agentId);
    }

    function requestWithdraw() external {
        target.requestWithdrawStake(agentId);
    }

    function executeWithdraw() external {
        target.withdrawStake(agentId);
    }

    receive() external payable {
        if (!attemptedReentry) {
            attemptedReentry = true;
            (bool ok,) =
                address(target).call(abi.encodeWithSelector(target.withdrawStake.selector, agentId));
            reentrySucceeded = ok;
        }
    }
}

contract ZeroKernelVerifierTest {
    ZeroKernelVerifier verifier;
    StrictMockSP1Verifier mockSp1;

    bytes32 constant DEFAULT_VKEY =
        0x6defd5edeed159f669924b211fb42fe437b7e11dacdc43bff0cc147b45570a5a;
    bytes32 constant EGRESS_VKEY =
        0x937c4d5c80d463b2f567b1cb4172f883f3e2b295d852dbb0507d72ea1712a806;

    uint256 constant ATTESTOR_PK = 0xA11CE;
    uint256 constant ROGUE_SIGNER_PK = 0xBAD01;

    receive() external payable { }

    function setUp() public {
        verifier = new ZeroKernelVerifier();
        mockSp1 = new StrictMockSP1Verifier();
    }

    // -------------------------------------------------------------------------
    // Helper to register & approve a valid mock SP1 proof for single receipt
    // -------------------------------------------------------------------------
    function _approveSingleProof(
        bytes32 vkey,
        bytes32 agentId,
        bytes32 merkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool compliant,
        bytes memory proofBytes
    ) internal {
        bytes memory pubVals = verifier.encodeReceiptPublicValues(
            vkey, agentId, merkleRoot, policyId, totalEvents, compliant
        );
        mockSp1.approveProof(vkey, pubVals, proofBytes);
    }

    function _approveAggregateProof(
        bytes32 vkey,
        bytes32 agentId,
        bytes32 superRoot,
        uint32 policyId,
        uint32 totalWindows,
        uint32 totalEvents,
        bool allCompliant,
        bytes memory proofBytes
    ) internal {
        bytes memory pubVals = verifier.encodeAggregatePublicValues(
            vkey, agentId, superRoot, policyId, totalWindows, totalEvents, allCompliant
        );
        mockSp1.approveProof(vkey, pubVals, proofBytes);
    }

    function _signEIP712Receipt(
        uint256 pk,
        bytes32 vkey,
        bytes32 agentId,
        bytes32 merkleRoot,
        uint32 policyId,
        uint32 totalEvents,
        bool compliant,
        bytes memory proofBytes,
        uint256 nonce,
        uint256 deadline
    ) internal returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(
                verifier.RECEIPT_TYPEHASH(),
                vkey,
                agentId,
                merkleRoot,
                policyId,
                totalEvents,
                compliant,
                keccak256(proofBytes),
                nonce,
                deadline
            )
        );
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", verifier.domainSeparator(), structHash));
        return vm.sign(pk, digest);
    }

    // -------------------------------------------------------------------------
    // Baseline Policy & Merkle Tests
    // -------------------------------------------------------------------------

    function testDefaultPolicyRegistered() public view {
        (bytes32 vkey, bool active,) = verifier.policies(202601);
        require(active, "Default policy must be active");
        require(vkey == DEFAULT_VKEY, "VKey mismatch");
        require(verifier.sp1Verifier() == address(0), "SP1 verifier must default to address(0)");
    }

    function testAgentEgressPolicyRegistered() public view {
        (bytes32 vkey, bool active,) = verifier.policies(2002);
        require(active, "Egress guard policy must be active");
        require(vkey == EGRESS_VKEY, "VKey mismatch");
    }

    function testMerkleInclusionProof() public view {
        bytes32 leaf0 = sha256(abi.encodePacked("ZK_LEAF_V1:leaf0"));
        bytes32 leaf1 = sha256(abi.encodePacked("ZK_LEAF_V1:leaf1"));
        bytes32 root = sha256(abi.encodePacked("ZK_NODE_V1:", leaf0, leaf1));

        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = leaf1;

        require(verifier.verifyMerkleProof(root, leaf0, 0, siblings), "Merkle proof must verify");
    }

    // -------------------------------------------------------------------------
    // ZK-1 & ZK-2 Regression Tests: Fail-Closed & Reject Spoofed/Arbitrary Proofs
    // -------------------------------------------------------------------------

    function testZK1_FailClosedWhenVerifierNotConfigured() public {
        bytes32 agentId = keccak256("agent-1");
        bytes32 merkleRoot = sha256("TRACE_ROOT_1");
        bytes memory arbitrarySeal = abi.encodePacked(sha256("ARBITRARY_SEAL"));

        vm.expectRevert(ZeroKernelVerifier.VerifierNotConfigured.selector);
        verifier.verifyReceipt(DEFAULT_VKEY, agentId, merkleRoot, 202601, 100, true, arbitrarySeal);
    }

    function testZK2_FailClosedAggregateWhenVerifierNotConfigured() public {
        bytes32 agentId = keccak256("agent-1");
        bytes32 superRoot = sha256("SUPER_ROOT_1");
        bytes memory arbitrarySeal = abi.encodePacked(sha256("ARBITRARY_MASTER_SEAL"));

        vm.expectRevert(ZeroKernelVerifier.VerifierNotConfigured.selector);
        verifier.verifyAggregateReceipt(
            DEFAULT_VKEY, agentId, superRoot, 202601, 4, 4096, true, arbitrarySeal
        );
    }

    function testZK1_RejectsArbitraryBytes32AndSpoofedSha256Seal() public {
        verifier.setSP1Verifier(address(mockSp1));

        bytes32 agentId = keccak256("agent-zk1");
        bytes32 merkleRoot = sha256("TRACE_ROOT_ZK1");

        // 1. Arbitrary 32-byte seal MUST revert (previously bypassed via `sealHash.length == 32`)
        bytes memory arbitrary32 = abi.encodePacked(bytes32(uint256(0xDEADBEEF)));
        vm.expectRevert(StrictMockSP1Verifier.InvalidSP1Proof.selector);
        verifier.verifyReceipt(DEFAULT_VKEY, agentId, merkleRoot, 202601, 4096, true, arbitrary32);

        // 2. Off-chain-computable spoofed SHA-256 seal MUST ALSO revert
        bytes32 spoofedSha256 = sha256(
            abi.encodePacked(
                "ZEROKERNEL_STARK_SEAL_V1:",
                DEFAULT_VKEY,
                uint32(202601),
                uint32(4096),
                merkleRoot,
                true
            )
        );
        vm.expectRevert(StrictMockSP1Verifier.InvalidSP1Proof.selector);
        verifier.verifyReceipt(
            DEFAULT_VKEY, agentId, merkleRoot, 202601, 4096, true, abi.encodePacked(spoofedSha256)
        );
    }

    function testZK2_RejectsArbitraryAndSpoofedAggregateProof() public {
        verifier.setSP1Verifier(address(mockSp1));

        bytes32 agentId = keccak256("agent-zk2");
        bytes32 superRoot = sha256("SUPER_MERKLE_ZK2");
        bytes memory arbitraryMasterSeal = abi.encodePacked(sha256("UNVERIFIED_MASTER_SEAL"));

        vm.expectRevert(StrictMockSP1Verifier.InvalidSP1Proof.selector);
        verifier.verifyAggregateReceipt(
            DEFAULT_VKEY, agentId, superRoot, 202601, 4, 16384, true, arbitraryMasterSeal
        );
    }

    function testZK1_And_ZK2_ValidApprovedProofsSucceed() public {
        verifier.setSP1Verifier(address(mockSp1));

        bytes32 agentId = keccak256("agent-valid");
        bytes32 merkleRoot = sha256("VALID_TRACE_ROOT");
        bytes memory validProof = hex"11223344556677889900aabbccddeeff";
        _approveSingleProof(DEFAULT_VKEY, agentId, merkleRoot, 202601, 4096, true, validProof);

        bytes32 receiptId = verifier.verifyReceipt(
            DEFAULT_VKEY, agentId, merkleRoot, 202601, 4096, true, validProof
        );
        (
            ,
            bytes32 storedAgent,
            uint32 storedPolicy,
            bool compliant,
            bool consumed,
            bool isAgg,
            bool exists
        ) = verifier.verifiedReceipts(receiptId);
        require(exists, "Receipt must exist");
        require(storedAgent == agentId, "Bound agentId mismatch");
        require(storedPolicy == 202601, "Bound policyId mismatch");
        require(compliant, "Compliant flag mismatch");
        require(!consumed, "Must not be consumed");
        require(!isAgg, "Single receipt must not be aggregate");

        // Aggregate proof
        bytes32 superRoot = sha256("VALID_SUPER_ROOT");
        bytes memory validAggProof = hex"aabbccddeeff00112233445566778899";
        _approveAggregateProof(
            DEFAULT_VKEY, agentId, superRoot, 202601, 4, 16384, true, validAggProof
        );

        bytes32 aggId = verifier.verifyAggregateReceipt(
            DEFAULT_VKEY, agentId, superRoot, 202601, 4, 16384, true, validAggProof
        );
        (,,,,, bool aggFlag, bool aggExists) = verifier.verifiedReceipts(aggId);
        require(aggExists && aggFlag, "Aggregate receipt must exist and be flagged");
    }

    // -------------------------------------------------------------------------
    // ZK-3 Regression Tests: Bound Receipts & Single-Use Slashing Enforcement
    // -------------------------------------------------------------------------

    function testZK3_RejectsSlashingWithCompliantWrongAgentWrongPolicyOrReusedReceipt() public {
        verifier.setSP1Verifier(address(mockSp1));

        bytes32 agentA = keccak256("agent-A");
        bytes32 agentB = keccak256("agent-B");
        verifier.stakeAgent{ value: 5 ether }(agentA);
        verifier.stakeAgent{ value: 5 ether }(agentB);

        // 1. Verify a COMPLIANT receipt for agentA under policy 2002
        bytes memory compliantProof = hex"01020304";
        bytes32 compliantRoot = sha256("COMPLIANT_ROOT");
        _approveSingleProof(EGRESS_VKEY, agentA, compliantRoot, 2002, 64, true, compliantProof);
        bytes32 compliantReceiptId = verifier.verifyReceipt(
            EGRESS_VKEY, agentA, compliantRoot, 2002, 64, true, compliantProof
        );

        // Attempt to slash with a COMPLIANT receipt -> MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: receipt is compliant"));
        verifier.slashRogueAgent(agentA, 2002, compliantReceiptId, address(this));

        // Attempt to initiate dispute with a COMPLIANT receipt -> MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: receipt is compliant"));
        verifier.initiateSlashingDispute(
            keccak256("disp-compliant"), agentA, 2002, compliantReceiptId, address(this), 600
        );

        // 2. Verify a NON-COMPLIANT receipt bound to (agentA, policy 2002)
        bytes memory violationProof = hex"deadbeef01";
        bytes32 violationRoot = sha256("VIOLATION_ROOT_A");
        _approveSingleProof(EGRESS_VKEY, agentA, violationRoot, 2002, 64, false, violationProof);
        bytes32 violationReceiptId = verifier.verifyReceipt(
            EGRESS_VKEY, agentA, violationRoot, 2002, 64, false, violationProof
        );

        // Wrong agentId (trying to slash agentB using agentA's receipt) -> MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: receipt agentId mismatch"));
        verifier.slashRogueAgent(agentB, 2002, violationReceiptId, address(this));

        // Wrong policyId (trying to slash agentA under policy 202601 using policy 2002 receipt) -> MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: receipt policyId mismatch"));
        verifier.slashRogueAgent(agentA, 202601, violationReceiptId, address(this));

        // Correct (agentA, 2002) slashes cleanly
        uint256 balBefore = address(this).balance;
        verifier.slashRogueAgent(agentA, 2002, violationReceiptId, address(this));
        require(address(this).balance == balBefore + 5 ether, "Slash payout mismatch");

        // Reusing the exact same consumed receipt on ERC-20 slash or dispute -> MUST revert
        MockERC20 token = new MockERC20();
        token.mint(address(this), 1000 ether);
        token.approve(address(verifier), 1000 ether);
        verifier.stakeAgentERC20(agentA, address(token), 500 ether);

        vm.expectRevert(bytes("ZeroKernelVerifier: receipt already consumed"));
        verifier.slashRogueAgentERC20(
            agentA, 2002, address(token), violationReceiptId, address(0xCAFE)
        );

        vm.expectRevert(bytes("ZeroKernelVerifier: receipt already consumed"));
        verifier.initiateSlashingDispute(
            keccak256("disp-reuse"), agentA, 2002, violationReceiptId, address(this), 600
        );
    }

    // -------------------------------------------------------------------------
    // ZK-4 Regression Tests: Authorized Attestor Role & Anti-Front-Running
    // -------------------------------------------------------------------------

    function testZK4_RejectsUnauthorizedEIP712SignerAndExpiredAndMalleableS() public {
        verifier.setSP1Verifier(address(mockSp1));

        address unauthorizedSigner = vm.addr(ROGUE_SIGNER_PK);
        address authorizedSigner = vm.addr(ATTESTOR_PK);
        verifier.setAuthorizedAttestor(authorizedSigner, true);

        bytes32 agentId = keccak256("agent-eip712");
        bytes32 root = sha256("EIP712_ROOT");
        bytes memory proofBytes = hex"cafebabe";
        _approveSingleProof(DEFAULT_VKEY, agentId, root, 202601, 256, true, proofBytes);

        uint256 deadline = block.timestamp + 1 hours;

        // 1. Unauthorized signer MUST revert with UnauthorizedAttestor
        (uint8 uv, bytes32 ur, bytes32 us) = _signEIP712Receipt(
            ROGUE_SIGNER_PK, DEFAULT_VKEY, agentId, root, 202601, 256, true, proofBytes, 0, deadline
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                ZeroKernelVerifier.UnauthorizedAttestor.selector, unauthorizedSigner
            )
        );
        verifier.verifyReceiptEIP712(
            unauthorizedSigner,
            DEFAULT_VKEY,
            agentId,
            root,
            202601,
            256,
            true,
            proofBytes,
            deadline,
            uv,
            ur,
            us
        );

        // 2. Expired signature MUST revert
        (uint8 ev, bytes32 er, bytes32 es) = _signEIP712Receipt(
            ATTESTOR_PK,
            DEFAULT_VKEY,
            agentId,
            root,
            202601,
            256,
            true,
            proofBytes,
            0,
            block.timestamp
        );
        vm.warp(block.timestamp + 10);
        vm.expectRevert(ZeroKernelVerifier.SignatureExpired.selector);
        verifier.verifyReceiptEIP712(
            authorizedSigner,
            DEFAULT_VKEY,
            agentId,
            root,
            202601,
            256,
            true,
            proofBytes,
            block.timestamp - 10,
            ev,
            er,
            es
        );

        // 3. High-s malleable signature MUST revert
        uint256 newDeadline = block.timestamp + 1 hours;
        bytes32 highS = bytes32(
            uint256(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141) - 1
        );
        vm.expectRevert(ZeroKernelVerifier.InvalidSignature.selector);
        verifier.verifyReceiptEIP712(
            authorizedSigner,
            DEFAULT_VKEY,
            agentId,
            root,
            202601,
            256,
            true,
            proofBytes,
            newDeadline,
            27,
            ur,
            highS
        );
    }

    function testZK4_FrontRunByPermissionlessVerifyReceiptDoesNotCollideAndBlocksDoubleSlash()
        public
    {
        verifier.setSP1Verifier(address(mockSp1));
        address authorizedSigner = vm.addr(ATTESTOR_PK);
        verifier.setAuthorizedAttestor(authorizedSigner, true);

        bytes32 agentId = keccak256("agent-frontrun");
        verifier.stakeAgent{ value: 2 ether }(agentId);

        bytes32 root = sha256("FRONTRUN_VIOLATION_ROOT");
        bytes memory proofBytes = hex"feedface";
        _approveSingleProof(EGRESS_VKEY, agentId, root, 2002, 128, false, proofBytes);

        uint256 deadline = block.timestamp + 1 hours;
        uint256 nonce = verifier.nonces(authorizedSigner);
        (uint8 v, bytes32 r, bytes32 s) = _signEIP712Receipt(
            ATTESTOR_PK, EGRESS_VKEY, agentId, root, 2002, 128, false, proofBytes, nonce, deadline
        );

        // Attacker front-runs in mempool by calling permissionless verifyReceipt first
        bytes32 zkReceiptId =
            verifier.verifyReceipt(EGRESS_VKEY, agentId, root, 2002, 128, false, proofBytes);

        // Relayed EIP-712 submission MUST STILL SUCCEED without collision
        bytes32 eip712ReceiptId = verifier.verifyReceiptEIP712(
            authorizedSigner,
            EGRESS_VKEY,
            agentId,
            root,
            2002,
            128,
            false,
            proofBytes,
            deadline,
            v,
            r,
            s
        );

        require(zkReceiptId != eip712ReceiptId, "Namespaces must be distinct");
        require(verifier.nonces(authorizedSigner) == nonce + 1, "Nonce must increment");

        // Slash ETH using zkReceiptId, then try to double-slash ERC-20 using eip712ReceiptId
        verifier.slashRogueAgent(agentId, 2002, zkReceiptId, address(this));

        MockERC20 token = new MockERC20();
        token.mint(address(this), 100 ether);
        token.approve(address(verifier), 100 ether);
        verifier.stakeAgentERC20(agentId, address(token), 100 ether);

        // Cross-path commitment consumption MUST block double-slashing
        vm.expectRevert(bytes("ZeroKernelVerifier: commitment already consumed"));
        verifier.slashRogueAgentERC20(
            agentId, 2002, address(token), eip712ReceiptId, address(0xCAFE)
        );
    }

    // -------------------------------------------------------------------------
    // ZK-5 Regression Tests: Slashed Re-Deposit, Fee-On-Transfer, Safe Withdraw
    // -------------------------------------------------------------------------

    function testZK5_BlocksSlashedAgentRedepositETHAndERC20() public {
        verifier.setSP1Verifier(address(mockSp1));
        bytes32 agentId = keccak256("agent-slashed-redeposit");

        // Stake & slash ETH
        verifier.stakeAgent{ value: 1 ether }(agentId);
        bytes memory p1 = hex"01";
        bytes32 r1 = sha256("SLASH_ETH_ROOT");
        _approveSingleProof(EGRESS_VKEY, agentId, r1, 2002, 10, false, p1);
        bytes32 rid1 = verifier.verifyReceipt(EGRESS_VKEY, agentId, r1, 2002, 10, false, p1);
        verifier.slashRogueAgent(agentId, 2002, rid1, address(this));

        // Re-depositing ETH into slashed agent MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: agent is slashed"));
        verifier.stakeAgent{ value: 1 ether }(agentId);

        // Stake & slash ERC-20
        MockERC20 token = new MockERC20();
        token.mint(address(this), 200 ether);
        token.approve(address(verifier), 200 ether);
        verifier.stakeAgentERC20(agentId, address(token), 100 ether);

        bytes memory p2 = hex"02";
        bytes32 r2 = sha256("SLASH_ERC20_ROOT");
        _approveSingleProof(EGRESS_VKEY, agentId, r2, 2002, 10, false, p2);
        bytes32 rid2 = verifier.verifyReceipt(EGRESS_VKEY, agentId, r2, 2002, 10, false, p2);
        verifier.slashRogueAgentERC20(agentId, 2002, address(token), rid2, address(0xCAFE));

        // Re-depositing ERC-20 into slashed agent MUST revert
        vm.expectRevert(bytes("ZeroKernelVerifier: agent ERC20 stake is slashed"));
        verifier.stakeAgentERC20(agentId, address(token), 50 ether);
    }

    function testZK5_FeeOnTransferAndVoidReturnERC20Accounting() public {
        bytes32 agentId = keccak256("agent-fot");

        // 1. Fee-on-transfer token (5% fee): deposit 10,000 -> net credited MUST be 9,500
        FeeOnTransferERC20 fot = new FeeOnTransferERC20();
        fot.mint(address(this), 10_000 ether);
        fot.approve(address(verifier), 10_000 ether);
        verifier.stakeAgentERC20(agentId, address(fot), 10_000 ether);

        (, uint256 credited,,,,) = verifier.agentERC20Stakes(agentId, address(fot));
        require(credited == 9_500 ether, "Must credit exact balance delta (9,500)");
        require(fot.balanceOf(address(verifier)) == 9_500 ether, "Contract balance mismatch");

        // Request and withdraw after delay
        verifier.requestWithdrawStakeERC20(agentId, address(fot));
        vm.warp(block.timestamp + verifier.withdrawalDelaySeconds());
        verifier.withdrawStakeERC20(agentId, address(fot));
        require(
            fot.balanceOf(address(this)) == 9_500 ether, "Operator must receive exact net stake"
        );

        // 2. Non-standard void-returning ERC-20 (USDT-style) works via SafeERC20
        VoidReturnERC20 usdt = new VoidReturnERC20();
        usdt.mint(address(this), 500 ether);
        usdt.approve(address(verifier), 500 ether);
        verifier.stakeAgentERC20(agentId, address(usdt), 500 ether);

        (, uint256 usdtCredited,,,,) = verifier.agentERC20Stakes(agentId, address(usdt));
        require(usdtCredited == 500 ether, "Void-return ERC20 stake failed");
    }

    function testZK5_SafeWithdrawalRespectsLockDisputeAndReentrancy() public {
        verifier.setSP1Verifier(address(mockSp1));
        bytes32 agentId = keccak256("agent-withdraw");

        address operator = address(0x1234);
        vm.deal(operator, 10 ether);

        vm.prank(operator);
        verifier.stakeAgent{ value: 4 ether }(agentId);

        // Withdrawal without request MUST revert
        vm.prank(operator);
        vm.expectRevert(bytes("ZeroKernelVerifier: withdrawal not requested"));
        verifier.withdrawStake(agentId);

        // Request withdrawal
        vm.prank(operator);
        verifier.requestWithdrawStake(agentId);

        // Premature withdrawal before unlockTime MUST revert
        vm.prank(operator);
        vm.expectRevert(bytes("ZeroKernelVerifier: withdrawal still locked"));
        verifier.withdrawStake(agentId);

        // Active dispute MUST block withdrawal even after unlockTime passes
        bytes memory proof = hex"9988";
        bytes32 root = sha256("DISPUTE_BLOCKS_WITHDRAW");
        _approveSingleProof(EGRESS_VKEY, agentId, root, 2002, 16, false, proof);
        bytes32 rid = verifier.verifyReceipt(EGRESS_VKEY, agentId, root, 2002, 16, false, proof);

        bytes32 disputeId = keccak256("dispute-lock-test");
        verifier.initiateSlashingDispute(disputeId, agentId, 2002, rid, address(this), 3600);

        vm.warp(block.timestamp + 2 days);
        vm.prank(operator);
        vm.expectRevert(bytes("ZeroKernelVerifier: active dispute blocks withdrawal"));
        verifier.withdrawStake(agentId);

        // Cancel dispute -> operator can now request & withdraw safely after delay
        verifier.cancelSlashingDispute(disputeId, "Counter-proof accepted");

        vm.prank(operator);
        verifier.requestWithdrawStake(agentId);

        vm.warp(block.timestamp + verifier.withdrawalDelaySeconds());
        uint256 opBalBefore = operator.balance;
        vm.prank(operator);
        verifier.withdrawStake(agentId);
        require(operator.balance == opBalBefore + 4 ether, "Operator withdrawal payout mismatch");

        // Reentrancy protection check
        bytes32 reentrantAgent = keccak256("agent-reentrant");
        ReentrantOperator attacker = new ReentrantOperator(verifier, reentrantAgent);
        vm.deal(address(attacker), 2 ether);
        attacker.deposit{ value: 2 ether }();
        attacker.requestWithdraw();
        vm.warp(block.timestamp + verifier.withdrawalDelaySeconds());
        attacker.executeWithdraw();
        require(attacker.attemptedReentry(), "Reentrancy probe did not trigger");
        require(!attacker.reentrySucceeded(), "Reentrancy attack must fail");
    }

    // -------------------------------------------------------------------------
    // Optimistic Dispute Execution End-to-End Test
    // -------------------------------------------------------------------------

    function testSlashingDisputeExecutionLifecycle() public {
        verifier.setSP1Verifier(address(mockSp1));
        bytes32 agentId = keccak256("agent-dispute-exec");
        verifier.stakeAgent{ value: 3 ether }(agentId);

        bytes memory proof = hex"aabbcc";
        bytes32 root = sha256("DISPUTE_EXEC_ROOT");
        _approveSingleProof(EGRESS_VKEY, agentId, root, 2002, 32, false, proof);
        bytes32 rid = verifier.verifyReceipt(EGRESS_VKEY, agentId, root, 2002, 32, false, proof);

        bytes32 disputeId = keccak256("dispute-exec-001");
        verifier.initiateSlashingDispute(disputeId, agentId, 2002, rid, address(this), 3600);

        // Premature execution reverts
        vm.expectRevert(bytes("ZeroKernelVerifier: dispute window active"));
        verifier.executeSlashingDispute(disputeId);

        // After dispute window, executes and transfers 3 ether
        vm.warp(block.timestamp + 3601);
        uint256 balBefore = address(this).balance;
        verifier.executeSlashingDispute(disputeId);

        (,,,,, bool isSlashed) = verifier.agentStakes(agentId);
        require(isSlashed, "Agent must be marked slashed");
        require(
            address(this).balance == balBefore + 3 ether, "Penalty recipient must receive 3 ether"
        );
    }
}
