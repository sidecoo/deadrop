// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title DeadropEnvelope
 * @notice Minimal on-chain timestamp commitment anchor for Deadrop's dual-context Nym mixnet
 *         routing reports and network-layer isolated native transfers on BNB Smart Chain & opBNB.
 * @dev Honest scope & privacy guarantees:
 *      - Anchors salted keccak256 commitments to Read and Broadcast exit identities (IP, /24, node_id)
 *        so raw exit node_ids are NOT publicly linked on-chain to the reporter address.
 *      - Anchors a reproducible `reportHash = keccak256(canonicalRoutingReportJson)` so any auditor
 *        with the published report JSON + salt can verify commitment integrity against block time.
 *      - This contract is a public timestamp commitment anchor (not a trustless zero-knowledge proof
 *        of off-chain network routing) and does NOT provide on-chain address or amount unlinkability.
 */
contract DeadropEnvelope {
    struct RoutingAttestation {
        uint256 id;
        address reporter;
        bytes32 readExitCommit;
        bytes32 broadcastExitCommit;
        bytes32 reportHash;
        uint16 flowCount;
        uint8 bypassCount;
        uint64 recordedAt;
        uint64 anchorBlock;
    }

    uint256 public attestationCount;
    uint256 public dispatchCount;
    mapping(uint256 => RoutingAttestation) public attestations;

    uint256 private _locked = 1;

    error ZeroCommit();
    error SameExitCommit();
    error ZeroReportHash();
    error ZeroFlowCount();
    error NonZeroBypass(uint8 bypassCount);
    error ZeroRecipient();
    error ZeroValue();
    error TransferFailed();
    error ReentrantCall();

    event RoutingAttested(
        uint256 indexed id,
        address indexed reporter,
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint16 flowCount,
        uint64 anchorBlock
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
     * @notice Anchors salted dual-context exit commitments and a reproducible report hash on chain.
     * @param readExitCommit keccak256(salt | "read" | ip | subnet24 | nodeId) — hides plaintext node_id on chain.
     * @param broadcastExitCommit keccak256(salt | "broadcast" | ip | subnet24 | nodeId) — distinct from readExitCommit.
     * @param reportHash keccak256(canonical JSON of published routing evidence).
     * @param flowCount Measured count of mixnet-routed requests recorded in route logs (must be > 0).
     * @param bypassCount Measured unauthorized clearnet socket count during app phase (must be 0).
     */
    function recordAttestation(
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint16 flowCount,
        uint8 bypassCount
    ) external returns (uint256 id) {
        if (bypassCount != 0) revert NonZeroBypass(bypassCount);
        if (readExitCommit == bytes32(0) || broadcastExitCommit == bytes32(0)) revert ZeroCommit();
        if (readExitCommit == broadcastExitCommit) revert SameExitCommit();
        if (reportHash == bytes32(0)) revert ZeroReportHash();
        if (flowCount == 0) revert ZeroFlowCount();

        id = ++attestationCount;
        attestations[id] = RoutingAttestation({
            id: id,
            reporter: msg.sender,
            readExitCommit: readExitCommit,
            broadcastExitCommit: broadcastExitCommit,
            reportHash: reportHash,
            flowCount: flowCount,
            bypassCount: bypassCount,
            recordedAt: uint64(block.timestamp),
            anchorBlock: uint64(block.number)
        });

        emit RoutingAttested(
            id,
            msg.sender,
            readExitCommit,
            broadcastExitCommit,
            reportHash,
            flowCount,
            uint64(block.number)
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
