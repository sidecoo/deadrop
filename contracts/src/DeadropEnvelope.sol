// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title DeadropEnvelope
 * @notice Minimal on-chain anchor for Deadrop's dual-context Nym mixnet routing proofs and
 *         network-layer isolated native transfers on BNB Smart Chain & opBNB.
 * @dev Honest scope disclosure: Deadrop protects network-layer metadata (IP, DNS operator,
 *      entry gateway, exit node/subnet separation) via the Nym mixnet. This contract does NOT
 *      provide on-chain address or amount unlinkability; it anchors salted routing attestations
 *      and executes standard native transfers broadcast from an isolated Nym broadcast context.
 */
contract DeadropEnvelope {
    struct RoutingAttestation {
        uint256 id;
        address reporter;
        uint32 readNodeId;
        uint32 broadcastNodeId;
        bytes32 readExitCommit;
        bytes32 broadcastExitCommit;
        bytes32 reportHash;
        uint16 flowCount;
        uint8 bypassCount;
        uint64 recordedAt;
    }

    uint256 public attestationCount;
    uint256 public dispatchCount;
    mapping(uint256 => RoutingAttestation) public attestations;

    uint256 private _locked = 1;

    error SameExitNode(uint32 nodeId);
    error SameExitCommit();
    error NonZeroBypass(uint8 bypassCount);
    error ZeroRecipient();
    error ZeroValue();
    error TransferFailed();
    error ReentrantCall();

    event RoutingAttested(
        uint256 indexed id,
        address indexed reporter,
        uint32 indexed readNodeId,
        uint32 broadcastNodeId,
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint16 flowCount
    );

    event ContextDispatched(
        uint256 indexed id,
        address indexed sender,
        address indexed recipient,
        uint256 amountWei,
        bytes32 contextTag
    );

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    /**
     * @notice Records a verifiable dual-context Nym routing attestation on chain.
     * @param readNodeId Nym validator directory node_id of the read context exit IPR.
     * @param broadcastNodeId Nym validator directory node_id of the broadcast context exit IPR.
     * @param readExitCommit Salted keccak256 commitment to the read exit IP + /24 subnet.
     * @param broadcastExitCommit Salted keccak256 commitment to the broadcast exit IP + /24 subnet.
     * @param reportHash keccak256 hash of the canonical 4-part Routing Report artifact.
     * @param flowCount Number of declared mixnet-routed application flows verified.
     * @param bypassCount Observed unauthorized clearnet sockets during app phase (must be 0).
     */
    function recordAttestation(
        uint32 readNodeId,
        uint32 broadcastNodeId,
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint16 flowCount,
        uint8 bypassCount
    ) external returns (uint256 id) {
        if (bypassCount != 0) revert NonZeroBypass(bypassCount);
        if (readNodeId != 0 && readNodeId == broadcastNodeId) revert SameExitNode(readNodeId);
        if (readExitCommit == broadcastExitCommit) revert SameExitCommit();

        id = ++attestationCount;
        attestations[id] = RoutingAttestation({
            id: id,
            reporter: msg.sender,
            readNodeId: readNodeId,
            broadcastNodeId: broadcastNodeId,
            readExitCommit: readExitCommit,
            broadcastExitCommit: broadcastExitCommit,
            reportHash: reportHash,
            flowCount: flowCount,
            bypassCount: bypassCount,
            recordedAt: uint64(block.timestamp)
        });

        emit RoutingAttested(
            id,
            msg.sender,
            readNodeId,
            broadcastNodeId,
            readExitCommit,
            broadcastExitCommit,
            reportHash,
            flowCount
        );
    }

    /**
     * @notice Forwards native BNB/tBNB broadcast strictly from an isolated Nym broadcast context.
     *         Network-layer metadata forwarder only (on-chain sender/recipient/value remain public).
     */
    function dispatch(address payable recipient, bytes32 contextTag) external payable nonReentrant returns (uint256 id) {
        if (recipient == address(0)) revert ZeroRecipient();
        if (msg.value == 0) revert ZeroValue();

        id = ++dispatchCount;
        emit ContextDispatched(id, msg.sender, recipient, msg.value, contextTag);

        (bool ok, ) = recipient.call{value: msg.value}("");
        if (!ok) revert TransferFailed();
    }
}
