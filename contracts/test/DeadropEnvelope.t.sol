// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DeadropEnvelope} from "../src/DeadropEnvelope.sol";

contract Receiver {
    uint256 public received;
    receive() external payable {
        received += msg.value;
    }
}

contract DeadropEnvelopeTest {
    DeadropEnvelope internal env;
    Receiver internal receiver;

    function setUp() public {
        env = new DeadropEnvelope();
        receiver = new Receiver();
    }

    function testRecordAttestationDistinctExits() public {
        uint256 id = env.recordAttestation(
            3509,
            1877,
            keccak256("read-exit"),
            keccak256("broadcast-exit"),
            keccak256("routing-report-v1"),
            8,
            0
        );
        require(id == 1, "id mismatch");
        require(env.attestationCount() == 1, "count mismatch");
        (
            uint256 rid,
            address reporter,
            uint32 readNode,
            uint32 bcastNode,
            ,
            ,
            bytes32 rHash,
            uint16 flows,
            uint8 bypass,
        ) = env.attestations(1);
        require(rid == 1 && reporter == address(this), "reporter mismatch");
        require(readNode == 3509 && bcastNode == 1877, "nodes mismatch");
        require(rHash == keccak256("routing-report-v1"), "hash mismatch");
        require(flows == 8 && bypass == 0, "meta mismatch");
    }

    function testRejectsSameNodeId() public {
        try env.recordAttestation(3509, 3509, keccak256("a"), keccak256("b"), keccak256("r"), 5, 0) {
            revert("expected revert on same nodeId");
        } catch {}
    }

    function testRejectsSameCommit() public {
        bytes32 c = keccak256("same");
        try env.recordAttestation(3509, 1877, c, c, keccak256("r"), 5, 0) {
            revert("expected revert on same commit");
        } catch {}
    }

    function testRejectsNonZeroBypass() public {
        try env.recordAttestation(3509, 1877, keccak256("a"), keccak256("b"), keccak256("r"), 5, 1) {
            revert("expected revert on non-zero bypass");
        } catch {}
    }

    function testDispatchForwardsNativeValue() public {
        uint256 id = env.dispatch{value: 1 ether}(payable(address(receiver)), keccak256("ctx-tag-1"));
        require(id == 1, "dispatch id");
        require(env.dispatchCount() == 1, "dispatch count");
        require(receiver.received() == 1 ether, "value not forwarded");
    }

    function testDispatchRejectsZeroRecipientAndValue() public {
        try env.dispatch{value: 1 wei}(payable(address(0)), bytes32(0)) {
            revert("expected zero recipient revert");
        } catch {}
        try env.dispatch{value: 0}(payable(address(receiver)), bytes32(0)) {
            revert("expected zero value revert");
        } catch {}
    }

    receive() external payable {}
}
