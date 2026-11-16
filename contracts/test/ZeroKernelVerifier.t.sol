// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

import "../ZeroKernelVerifier.sol";

contract ZeroKernelVerifierTest {
    ZeroKernelVerifier verifier;

    function setUp() public {
        verifier = new ZeroKernelVerifier();
    }

    function testDefaultPolicyRegistered() public view {
        (bytes32 vkey, bool active,) = verifier.policies(202601);
        require(active, "Default policy must be active");
        require(
            vkey == 0x6defd5edeed159f669924b211fb42fe437b7e11dacdc43bff0cc147b45570a5a,
            "VKey mismatch"
        );
    }

    function testAgentEgressPolicyRegistered() public view {
        (bytes32 vkey, bool active,) = verifier.policies(2002);
        require(active, "Egress guard policy must be active");
        require(
            vkey == 0x937c4d5c80d463b2f567b1cb4172f883f3e2b295d852dbb0507d72ea1712a806,
            "VKey mismatch"
        );
    }

    function testMerkleInclusionProof() public view {
        bytes32 leaf0 = sha256(abi.encodePacked("ZK_LEAF_V1:leaf0"));
        bytes32 leaf1 = sha256(abi.encodePacked("ZK_LEAF_V1:leaf1"));
        bytes32 root = sha256(abi.encodePacked("ZK_NODE_V1:", leaf0, leaf1));
        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = leaf1;
        require(verifier.verifyMerkleProof(root, leaf0, 0, siblings), "Valid inclusion rejected");
        require(!verifier.verifyMerkleProof(root, leaf1, 0, siblings), "Invalid inclusion accepted");
    }

    function testNativeDepositsRejectedWithoutMovingFunds() public {
        uint256 balanceBefore = address(this).balance;
        (bool success, bytes memory reason) = address(verifier).call{ value: 2 ether }(
            abi.encodeCall(verifier.stakeAgent, (keccak256("agent-hermes-01")))
        );
        require(!success, "Deposit accepted while recovery unavailable");
        require(
            keccak256(reason)
                == keccak256(abi.encodeWithSignature("CollateralStakingUnavailable()")),
            "Wrong failure reason"
        );
        require(address(this).balance == balanceBefore, "Funds left depositor");
        require(address(verifier).balance == 0, "Funds trapped");
        (uint256 amount, bool registered, bool slashed) =
            verifier.agentStakes(keccak256("agent-hermes-01"));
        require(amount == 0 && !registered && !slashed, "Failed deposit changed stake");
    }

    function testRegisterPolicy() public {
        bytes32 newVkey = sha256("CUSTOM_SANDBOX_CIRCUIT_VKEY");
        verifier.registerPolicy(7777, newVkey, "Custom Financial Sandbox Policy");
        (bytes32 storedVkey, bool active, string memory description) = verifier.policies(7777);
        require(active && storedVkey == newVkey, "Policy registration failed");
        require(
            keccak256(bytes(description)) == keccak256(bytes("Custom Financial Sandbox Policy")),
            "Description mismatch"
        );
    }

    function testERC20DepositsRejectedBeforeTransfer() public {
        MockERC20 token = new MockERC20();
        bytes32 agentId = keccak256("agent-defi-bot");
        token.mint(address(this), 100);
        token.approve(address(verifier), 100);
        (bool success, bytes memory reason) = address(verifier)
            .call(abi.encodeCall(verifier.stakeAgentERC20, (agentId, address(token), uint256(100))));
        require(!success, "Token deposit accepted while recovery unavailable");
        require(
            keccak256(reason)
                == keccak256(abi.encodeWithSignature("CollateralStakingUnavailable()")),
            "Wrong failure reason"
        );
        (uint256 amount, bool registered, bool slashed) =
            verifier.agentERC20Stakes(agentId, address(token));
        require(amount == 0 && !registered && !slashed, "Failed deposit changed token stake");
        require(token.balanceOf(address(verifier)) == 0, "Tokens trapped");
        require(token.balanceOf(address(this)) == 100, "Tokens left depositor");
        require(token.allowance(address(this), address(verifier)) == 100, "Allowance consumed");
    }

    function testUnknownDisputeCannotExecute() public {
        (bool success,) = address(verifier)
            .call(abi.encodeCall(verifier.executeSlashingDispute, (keccak256("unknown"))));
        require(!success, "Unknown dispute executed");
    }
}

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }
    function prank(address sender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function sign(uint256 privateKey, bytes32 digest)
        external
        returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
    function warp(uint256 newTimestamp) external;
}

Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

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

