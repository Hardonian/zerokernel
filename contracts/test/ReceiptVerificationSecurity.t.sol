// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

import "./ZeroKernelVerifier.t.sol";

// Regression coverage for the privately reported receipt forgery.
contract ReceiptVerificationSecurityTest {
    ZeroKernelVerifier verifier;
    bytes32 constant VKEY = 0x937c4d5c80d463b2f567b1cb4172f883f3e2b295d852dbb0507d72ea1712a806;
    bytes32 constant ROOT = keccak256("attacker-chosen-trace");
    bytes32 constant SEAL = bytes32(uint256(1));

    receive() external payable { }

    function setUp() public {
        verifier = new ZeroKernelVerifier();
    }

    function _expectUnavailable(bytes memory payload, bytes32 seal) internal {
        vm.recordLogs();
        (bool ok, bytes memory reason) = address(verifier).call(payload);
        require(!ok, "Forged receipt accepted");
        require(
            keccak256(reason)
                == keccak256(abi.encodeWithSignature("ProofVerificationUnavailable()")),
            "Wrong failure reason"
        );
        require(!verifier.verifiedReceipts(seal), "Forged receipt recorded");
        require(vm.getRecordedLogs().length == 0, "Failed verification emitted logs");
    }

    function _single(bytes32 seal, bool compliant) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZeroKernelVerifier.verifyReceipt,
            (VKEY, ROOT, uint32(2002), uint32(1), compliant, abi.encodePacked(seal))
        );
    }

    function _aggregate(bytes32 seal, bool compliant) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IZeroKernelVerifier.verifyAggregateReceipt,
            (VKEY, ROOT, uint32(2002), uint32(1), uint32(1), compliant, abi.encodePacked(seal))
        );
    }

    function testReportedArbitrarySealRejected() public {
        _expectUnavailable(_single(SEAL, false), SEAL);
    }

    function testPubliclyComputedCommitmentIsNotProof() public {
        bytes32 seal = sha256(
            abi.encodePacked(
                "ZEROKERNEL_STARK_SEAL_V1:", VKEY, uint32(2002), uint32(1), ROOT, false
            )
        );
        _expectUnavailable(_single(seal, false), seal);
    }

    function testFuzzSingleSealsNeverAuthorize(bytes32 seal, bool compliant) public {
        if (seal == bytes32(0)) seal = SEAL;
        _expectUnavailable(_single(seal, compliant), seal);
    }

    function testAggregateArbitrarySealRejected() public {
        _expectUnavailable(_aggregate(SEAL, false), SEAL);
    }

    function testFuzzAggregateSealsNeverAuthorize(bytes32 seal, bool compliant) public {
        if (seal == bytes32(0)) seal = SEAL;
        _expectUnavailable(_aggregate(seal, compliant), seal);
    }

    function testSignedForgeryRejectedAndNonceRolledBack() public {
        uint256 privateKey = 0xA11CE;
        address signer = vm.addr(privateKey);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                verifier.RECEIPT_TYPEHASH(),
                VKEY,
                ROOT,
                uint32(2002),
                uint32(1),
                false,
                SEAL,
                uint256(0),
                deadline
            )
        );
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", verifier.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        _expectUnavailable(
            abi.encodeCall(
                IZeroKernelVerifier.verifyReceiptEIP712,
                (
                    signer,
                    VKEY,
                    ROOT,
                    uint32(2002),
                    uint32(1),
                    false,
                    abi.encodePacked(SEAL),
                    deadline,
                    v,
                    r,
                    s
                )
            ),
            SEAL
        );
        require(verifier.nonces(signer) == 0, "Failed verification consumed nonce");
    }

    function testOwnerSignedForgeryAlsoRejected() public {
        vm.prank(vm.addr(0xA11CE));
        verifier = new ZeroKernelVerifier();
        testSignedForgeryRejectedAndNonceRolledBack();
    }

    function testPubliclyComputedAggregateHashIsNotProof() public {
        bytes32 seal = sha256(
            abi.encodePacked(
                "ZEROKERNEL_AGGREGATE_MASTER_SEAL_V1:",
                VKEY,
                ROOT,
                "0000000000000000000000000000000000000000000000000000000000000001"
            )
        );
        _expectUnavailable(_aggregate(seal, false), seal);
    }

    function _expectError(bytes memory payload, string memory message) internal {
        (bool ok, bytes memory reason) = address(verifier).call(payload);
        require(!ok, "Invalid arguments accepted");
        require(
            keccak256(reason) == keccak256(abi.encodeWithSignature("Error(string)", message)),
            "Input validation behavior changed"
        );
    }

    function testMalformedLengthsStillRejected() public {
        uint256[5] memory lengths = [uint256(0), 1, 31, 33, 64];
        for (uint256 i = 0; i < lengths.length; i++) {
            bytes memory seal = new bytes(lengths[i]);
            _expectError(
                abi.encodeCall(
                    IZeroKernelVerifier.verifyReceipt,
                    (VKEY, ROOT, uint32(2002), uint32(1), false, seal)
                ),
                "ZeroKernelVerifier: proof seal must be 32 bytes"
            );
            _expectError(
                abi.encodeCall(
                    IZeroKernelVerifier.verifyAggregateReceipt,
                    (VKEY, ROOT, uint32(2002), uint32(1), uint32(1), false, seal)
                ),
                "ZeroKernelVerifier: master seal must be 32 bytes"
            );
        }
        require(!verifier.verifiedReceipts(bytes32(0)), "Zero seal recorded");
    }

    function testZeroSealsStillRejected() public {
        _expectError(_single(bytes32(0), false), "ZeroKernelVerifier: invalid seal");
        _expectError(_aggregate(bytes32(0), false), "ZeroKernelVerifier: invalid master seal");
    }

    function testUnregisteredPolicyStillRejected() public {
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyReceipt,
                (VKEY, ROOT, uint32(999), uint32(1), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: policy is inactive or unregistered"
        );
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyAggregateReceipt,
                (VKEY, ROOT, uint32(999), uint32(1), uint32(1), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: policy is inactive or unregistered"
        );
    }

    function testWrongVkeyStillRejected() public {
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyReceipt,
                (bytes32(0), ROOT, uint32(2002), uint32(1), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: untrusted vkey for policy"
        );
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyAggregateReceipt,
                (
                    bytes32(0),
                    ROOT,
                    uint32(2002),
                    uint32(1),
                    uint32(1),
                    false,
                    abi.encodePacked(SEAL)
                )
            ),
            "ZeroKernelVerifier: untrusted vkey for policy"
        );
    }

    function testEmptyTraceAndAggregateStillRejected() public {
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyReceipt,
                (VKEY, ROOT, uint32(2002), uint32(0), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: empty trace"
        );
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyAggregateReceipt,
                (VKEY, ROOT, uint32(2002), uint32(0), uint32(1), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: empty aggregate"
        );
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyAggregateReceipt,
                (VKEY, ROOT, uint32(2002), uint32(1), uint32(0), false, abi.encodePacked(SEAL))
            ),
            "ZeroKernelVerifier: empty aggregate"
        );
    }

    function testZeroAggregateRootStillRejected() public {
        _expectError(
            abi.encodeCall(
                IZeroKernelVerifier.verifyAggregateReceipt,
                (
                    VKEY,
                    bytes32(0),
                    uint32(2002),
                    uint32(1),
                    uint32(1),
                    false,
                    abi.encodePacked(SEAL)
                )
            ),
            "ZeroKernelVerifier: invalid super merkle root"
        );
    }

    function _expectUnverified(bytes memory payload) internal {
        (bool ok, bytes memory reason) = address(verifier).call(payload);
        require(!ok, "Forged receipt authorized slashing");
        require(
            keccak256(reason)
                == keccak256(
                    abi.encodeWithSignature(
                        "Error(string)", "ZeroKernelVerifier: receipt not verified"
                    )
                ),
            "Wrong slashing failure"
        );
    }

    function testForgedReceiptCannotSlashETHOrStartDispute() public {
        bytes32 agentId = keccak256("victim-agent");

        _expectUnavailable(_single(SEAL, false), SEAL);
        _expectUnavailable(_aggregate(SEAL, false), SEAL);
        uint256 beforeBalance = address(this).balance;
        _expectUnverified(abi.encodeCall(verifier.slashRogueAgent, (agentId, SEAL, address(this))));
        _expectUnverified(
            abi.encodeCall(
                verifier.initiateSlashingDispute,
                (keccak256("dispute"), agentId, SEAL, address(this), uint256(1))
            )
        );
        (uint256 stake,, bool slashed) = verifier.agentStakes(agentId);
        require(stake == 0 && !slashed, "Victim stake changed");
        require(address(this).balance == beforeBalance, "Funds moved");
        (,,, uint256 initiatedAt,,,) = verifier.slashingDisputes(keccak256("dispute"));
        require(initiatedAt == 0, "Dispute recorded");
    }

    function testForgedReceiptCannotSlashERC20() public {
        MockERC20 token = new MockERC20();
        bytes32 agentId = keccak256("victim-token-agent");
        token.mint(address(this), 100);
        token.approve(address(verifier), 100);

        _expectUnavailable(_single(SEAL, false), SEAL);
        _expectUnavailable(_aggregate(SEAL, false), SEAL);
        _expectUnverified(
            abi.encodeCall(
                verifier.slashRogueAgentERC20, (agentId, address(token), SEAL, address(this))
            )
        );
        (uint256 stake,, bool slashed) = verifier.agentERC20Stakes(agentId, address(token));
        require(stake == 0 && !slashed, "Token stake changed");
        require(token.balanceOf(address(verifier)) == 0, "Tokens moved");
        require(token.balanceOf(address(this)) == 100, "Recipient paid");
    }
}
