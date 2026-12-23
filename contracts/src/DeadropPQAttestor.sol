// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IDeadropEnvelope {
    function recordAttestation(
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint16 flowCount,
        uint8 bypassCount
    ) external returns (uint256 id);
}

/**
 * @title DeadropPQAttestor
 * @notice Post-quantum routing attestation verifier for Deadrop on BNB Smart Chain (Hooke / BEP-736).
 *         Calls BSC's native ML-DSA-65 (NIST FIPS 204) precompile at address `0x71` (9,000 gas)
 *         to verify a post-quantum signature over salted dual-context Nym routing commitments,
 *         then anchors the verified attestation into `DeadropEnvelope`.
 * @dev Honest scope & BEP-736 compliance:
 *      - Precompile `0x71` input layout (exact BEP-736 §4.2):
 *        `abi.encodePacked(publicKey[1952], message[32], signature[3309])` = 5,293 bytes.
 *      - Precompile `0x71` output layout (BEP-736 §4.3):
 *        32-byte big-endian uint256 equal to `1` iff signature is valid; `0` otherwise.
 *      - Signed 32-byte message binds `chainId`, contract address, `envelope`, `reporter`,
 *        monotonic `pqNonce`, `pubKeyHash`, exit commitments, `reportHash`, `flowCount`, and `bypassCount`
 *        to prevent cross-chain and same-chain replay (BEP-736 §7).
 *      - No plaintext exit node_ids or IPs are stored on-chain.
 */
contract DeadropPQAttestor {
    address public constant MLDSA65_PRECOMPILE = address(0x0000000000000000000000000000000000000071);
    uint256 public constant MLDSA65_PUBKEY_LEN = 1952;
    uint256 public constant MLDSA65_SIG_LEN = 3309;

    bytes32 public constant PQ_ATTEST_TYPEHASH = keccak256(
        "DeadropPQAttestation(uint256 chainId,address attestor,address envelope,address reporter,uint256 pqNonce,bytes32 pubKeyHash,bytes32 readExitCommit,bytes32 broadcastExitCommit,bytes32 reportHash,uint16 flowCount,uint8 bypassCount)"
    );

    bytes32 public constant PQ_ROTATE_TYPEHASH = keccak256(
        "DeadropPQKeyRotate(uint256 chainId,address attestor,address reporter,uint256 pqNonce,bytes32 oldPubKeyHash,bytes32 newPubKeyHash)"
    );

    struct AttestationInput {
        bytes32 readExitCommit;
        bytes32 broadcastExitCommit;
        bytes32 reportHash;
        uint16 flowCount;
        uint8 bypassCount;
    }

    struct PQAttestation {
        uint256 id;
        uint256 envelopeAttestationId;
        address reporter;
        bytes32 pubKeyHash;
        bytes32 messageDigest;
        bytes32 readExitCommit;
        bytes32 broadcastExitCommit;
        bytes32 reportHash;
        uint256 pqNonce;
        uint16 flowCount;
        uint8 bypassCount;
        uint64 anchorBlock;
    }

    IDeadropEnvelope public immutable envelope;

    uint256 public pqAttestationCount;
    mapping(uint256 => PQAttestation) public pqAttestations;
    mapping(address => bytes32) public registeredPQKeyHash;
    mapping(address => uint256) public pqNonces;

    error ZeroEnvelope();
    error ZeroPubKeyHash();
    error PQKeyAlreadyRegistered();
    error PQKeyNotRegistered();
    error PQKeyMismatch(bytes32 expectedHash, bytes32 providedHash);
    error InvalidPubKeyLength(uint256 length);
    error InvalidSignatureLength(uint256 length);
    error InvalidMLDSA65Signature();
    error ZeroCommit();
    error SameExitCommit();
    error ZeroReportHash();
    error ZeroFlowCount();
    error NonZeroBypass(uint8 bypassCount);

    event PQKeyRegistered(address indexed reporter, bytes32 indexed pubKeyHash);
    event PQKeyRotated(address indexed reporter, bytes32 indexed oldPubKeyHash, bytes32 indexed newPubKeyHash, uint256 pqNonce);
    event PostQuantumRoutingAttested(
        uint256 indexed pqId,
        uint256 indexed envelopeAttestationId,
        address indexed reporter,
        bytes32 pubKeyHash,
        bytes32 messageDigest,
        bytes32 readExitCommit,
        bytes32 broadcastExitCommit,
        bytes32 reportHash,
        uint256 pqNonce,
        uint16 flowCount,
        uint64 anchorBlock
    );

    constructor(address envelopeAddress) {
        if (envelopeAddress == address(0)) revert ZeroEnvelope();
        envelope = IDeadropEnvelope(envelopeAddress);
    }

    /**
     * @notice Explicitly commits a reporter's authorized ML-DSA-65 public key hash before first attestation.
     */
    function registerPQKey(bytes32 pubKeyHash) external {
        if (pubKeyHash == bytes32(0)) revert ZeroPubKeyHash();
        if (registeredPQKeyHash[msg.sender] != bytes32(0)) revert PQKeyAlreadyRegistered();
        registeredPQKeyHash[msg.sender] = pubKeyHash;
        emit PQKeyRegistered(msg.sender, pubKeyHash);
    }

    /**
     * @notice Computes the domain-separated 32-byte digest signed by ML-DSA-65 for routing attestations.
     */
    function computeAttestDigest(
        address reporter,
        uint256 pqNonce,
        bytes32 pubKeyHash,
        AttestationInput calldata input
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PQ_ATTEST_TYPEHASH,
                block.chainid,
                address(this),
                address(envelope),
                reporter,
                pqNonce,
                pubKeyHash,
                input.readExitCommit,
                input.broadcastExitCommit,
                input.reportHash,
                input.flowCount,
                input.bypassCount
            )
        );
    }

    /**
     * @notice Computes the domain-separated 32-byte digest signed by the current ML-DSA-65 key to rotate keys.
     */
    function computeRotateDigest(
        address reporter,
        uint256 pqNonce,
        bytes32 oldPubKeyHash,
        bytes32 newPubKeyHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PQ_ROTATE_TYPEHASH,
                block.chainid,
                address(this),
                reporter,
                pqNonce,
                oldPubKeyHash,
                newPubKeyHash
            )
        );
    }

    /**
     * @notice Verifies a FIPS 204 ML-DSA-65 signature via BSC Hooke BEP-736 precompile `0x71` (9,000 gas).
     */
    function verifyMLDSA65(
        bytes calldata publicKey,
        bytes32 message,
        bytes calldata signature
    ) public view returns (bool) {
        if (publicKey.length != MLDSA65_PUBKEY_LEN) return false;
        if (signature.length != MLDSA65_SIG_LEN) return false;

        bytes memory payload = abi.encodePacked(publicKey, message, signature);
        (bool ok, bytes memory result) = MLDSA65_PRECOMPILE.staticcall(payload);
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    /**
     * @notice Rotates a reporter's registered ML-DSA-65 public key hash, authorized by a valid
     *         ML-DSA-65 signature from the currently registered key.
     */
    function rotatePQKey(
        bytes calldata currentPublicKey,
        bytes32 newPubKeyHash,
        bytes calldata signature
    ) external {
        if (newPubKeyHash == bytes32(0)) revert ZeroPubKeyHash();
        bytes32 currentHash = registeredPQKeyHash[msg.sender];
        if (currentHash == bytes32(0)) revert PQKeyNotRegistered();
        if (currentPublicKey.length != MLDSA65_PUBKEY_LEN) revert InvalidPubKeyLength(currentPublicKey.length);
        if (signature.length != MLDSA65_SIG_LEN) revert InvalidSignatureLength(signature.length);

        bytes32 providedHash = keccak256(currentPublicKey);
        if (providedHash != currentHash) revert PQKeyMismatch(currentHash, providedHash);

        uint256 nonce = pqNonces[msg.sender];
        bytes32 digest = computeRotateDigest(msg.sender, nonce, currentHash, newPubKeyHash);
        if (!verifyMLDSA65(currentPublicKey, digest, signature)) revert InvalidMLDSA65Signature();

        pqNonces[msg.sender] = nonce + 1;
        registeredPQKeyHash[msg.sender] = newPubKeyHash;
        emit PQKeyRotated(msg.sender, currentHash, newPubKeyHash, nonce);
    }

    function _verifyAndConsumeNonce(
        AttestationInput calldata input,
        bytes calldata publicKey,
        bytes calldata signature
    ) internal returns (bytes32 pkHash, bytes32 digest, uint256 nonce) {
        pkHash = keccak256(publicKey);
        bytes32 registered = registeredPQKeyHash[msg.sender];
        if (registered == bytes32(0)) {
            registeredPQKeyHash[msg.sender] = pkHash;
            emit PQKeyRegistered(msg.sender, pkHash);
        } else if (registered != pkHash) {
            revert PQKeyMismatch(registered, pkHash);
        }

        nonce = pqNonces[msg.sender];
        digest = computeAttestDigest(msg.sender, nonce, pkHash, input);

        if (!verifyMLDSA65(publicKey, digest, signature)) {
            revert InvalidMLDSA65Signature();
        }

        pqNonces[msg.sender] = nonce + 1;
    }

    /**
     * @notice Verifies a BEP-736 ML-DSA-65 signature over salted dual-context Nym routing commitments
     *         and forwards the attestation to `DeadropEnvelope.recordAttestation()`.
     */
    function attestPostQuantum(
        AttestationInput calldata input,
        bytes calldata publicKey,
        bytes calldata signature
    ) external returns (uint256 pqId, uint256 envelopeAttestationId) {
        if (input.bypassCount != 0) revert NonZeroBypass(input.bypassCount);
        if (input.readExitCommit == bytes32(0) || input.broadcastExitCommit == bytes32(0)) revert ZeroCommit();
        if (input.readExitCommit == input.broadcastExitCommit) revert SameExitCommit();
        if (input.reportHash == bytes32(0)) revert ZeroReportHash();
        if (input.flowCount == 0) revert ZeroFlowCount();
        if (publicKey.length != MLDSA65_PUBKEY_LEN) revert InvalidPubKeyLength(publicKey.length);
        if (signature.length != MLDSA65_SIG_LEN) revert InvalidSignatureLength(signature.length);

        (bytes32 pkHash, bytes32 digest, uint256 nonce) = _verifyAndConsumeNonce(input, publicKey, signature);

        envelopeAttestationId = envelope.recordAttestation(
            input.readExitCommit,
            input.broadcastExitCommit,
            input.reportHash,
            input.flowCount,
            input.bypassCount
        );

        pqId = ++pqAttestationCount;
        _storeAndEmit(pqId, envelopeAttestationId, pkHash, digest, nonce, input);
    }

    function _storeAndEmit(
        uint256 pqId,
        uint256 envelopeAttestationId,
        bytes32 pkHash,
        bytes32 digest,
        uint256 nonce,
        AttestationInput calldata input
    ) internal {
        PQAttestation storage rec = pqAttestations[pqId];
        rec.id = pqId;
        rec.envelopeAttestationId = envelopeAttestationId;
        rec.reporter = msg.sender;
        rec.pubKeyHash = pkHash;
        rec.messageDigest = digest;
        rec.readExitCommit = input.readExitCommit;
        rec.broadcastExitCommit = input.broadcastExitCommit;
        rec.reportHash = input.reportHash;
        rec.pqNonce = nonce;
        rec.flowCount = input.flowCount;
        rec.bypassCount = input.bypassCount;
        rec.anchorBlock = uint64(block.number);

        emit PostQuantumRoutingAttested(
            pqId,
            envelopeAttestationId,
            msg.sender,
            pkHash,
            digest,
            input.readExitCommit,
            input.broadcastExitCommit,
            input.reportHash,
            nonce,
            input.flowCount,
            uint64(block.number)
        );
    }
}
