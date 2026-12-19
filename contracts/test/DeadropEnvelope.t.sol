// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/DeadropEnvelope.sol";

interface Vm {
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function deal(address who, uint256 newBalance) external;
}

contract DeadropEnvelopeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    DeadropEnvelope envelope;

    function setUp() public {
        envelope = new DeadropEnvelope();
    }

    function testRecordAttestationSaltedCommits() public {
        bytes32 readCommit = keccak256("salt|read|185.100.84.204|185.100.84.0/24|3243");
        bytes32 bcastCommit = keccak256("salt|broadcast|85.120.229.173|85.120.229.0/24|2694");
        bytes32 reportHash = keccak256("deadrop-canonical-report-v3");

        uint256 id = envelope.recordAttestation(readCommit, bcastCommit, reportHash, 9, 0);
        require(id == 1, "expected id 1");
        require(envelope.attestationCount() == 1, "expected count 1");

        (
            uint256 storedId,
            address reporter,
            bytes32 storedReadCommit,
            bytes32 storedBcastCommit,
            bytes32 storedReportHash,
            uint16 flowCount,
            uint8 bypassCount,
            uint64 recordedAt,
            uint64 anchorBlock
        ) = envelope.attestations(1);

        require(storedId == 1, "stored id mismatch");
        require(reporter == address(this), "reporter mismatch");
        require(storedReadCommit == readCommit, "read commit mismatch");
        require(storedBcastCommit == bcastCommit, "broadcast commit mismatch");
        require(storedReportHash == reportHash, "report hash mismatch");
        require(flowCount == 9, "flowCount mismatch");
        require(bypassCount == 0, "bypassCount mismatch");
        require(recordedAt > 0, "recordedAt zero");
        require(anchorBlock == block.number, "anchorBlock mismatch");
    }

    function testRejectsSameCommit() public {
        bytes32 sameCommit = keccak256("duplicate-commit");
        vm.expectRevert(DeadropEnvelope.SameExitCommit.selector);
        envelope.recordAttestation(sameCommit, sameCommit, keccak256("r"), 5, 0);
    }

    function testRejectsZeroCommit() public {
        vm.expectRevert(DeadropEnvelope.ZeroCommit.selector);
        envelope.recordAttestation(bytes32(0), keccak256("b"), keccak256("r"), 5, 0);
    }

    function testRejectsZeroFlowCount() public {
        vm.expectRevert(DeadropEnvelope.ZeroFlowCount.selector);
        envelope.recordAttestation(keccak256("a"), keccak256("b"), keccak256("r"), 0, 0);
    }

    function testRejectsNonZeroBypass() public {
        vm.expectRevert(abi.encodeWithSelector(DeadropEnvelope.NonZeroBypass.selector, uint8(1)));
        envelope.recordAttestation(keccak256("a"), keccak256("b"), keccak256("r"), 5, 1);
    }

    function testDispatchForwardsNativeValue() public {
        address payable recipient = payable(address(0xBEEF));
        uint256 beforeBal = recipient.balance;
        vm.deal(address(this), 1 ether);

        uint256 id = envelope.dispatch{value: 0.01 ether}(recipient, keccak256("ctx-tag"));
        require(id == 1, "dispatch id mismatch");
        require(envelope.dispatchCount() == 1, "dispatch count mismatch");
        require(recipient.balance == beforeBal + 0.01 ether, "recipient did not receive funds");
    }

    function testDispatchRejectsZeroRecipientAndValue() public {
        vm.deal(address(this), 1 ether);
        vm.expectRevert(DeadropEnvelope.ZeroRecipient.selector);
        envelope.dispatch{value: 1 wei}(payable(address(0)), keccak256("ctx"));

        vm.expectRevert(DeadropEnvelope.ZeroValue.selector);
        envelope.dispatch{value: 0}(payable(address(0xBEEF)), keccak256("ctx"));
    }
}
