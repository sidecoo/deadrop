// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/DeadropEnvelope.sol";
import "../src/DeadropPQAttestor.sol";

interface VmPQ {
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

/**
 * @notice Deterministic local BEP-736 `0x71` precompile emulator for Foundry unit tests.
 *         Checks exact BEP-736 input length (5,293 bytes) and returns `1` iff the first 32 bytes
 *         of `signature` equal `keccak256(abi.encodePacked("MOCK-MLDSA65", publicKey, message))`.
 *         Real FIPS 204 ML-DSA-65 verification runs against BSC Testnet Hooke native precompile `0x71`.
 */
contract MockBEP736Precompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != 1952 + 32 + 3309) {
            return abi.encode(uint256(0));
        }
        bytes calldata pk = input[0:1952];
        bytes32 msgDigest = bytes32(input[1952:1984]);
        bytes32 sigTag = bytes32(input[1984:2016]);
        bytes32 expected = keccak256(abi.encodePacked("MOCK-MLDSA65", pk, msgDigest));
        return abi.encode(sigTag == expected ? uint256(1) : uint256(0));
    }
}

contract DeadropPQAttestorTest {
    VmPQ constant vm = VmPQ(address(uint160(uint256(keccak256("hevm cheat code")))));
    DeadropEnvelope envelope;
    DeadropPQAttestor attestor;

    function setUp() public {
        MockBEP736Precompile mock = new MockBEP736Precompile();
        vm.etch(address(0x71), address(mock).code);
        envelope = new DeadropEnvelope();
        attestor = new DeadropPQAttestor(address(envelope));
    }

    function _makePubKey(uint8 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(1952);
        pk[0] = bytes1(seed);
        pk[1951] = bytes1(seed ^ 0x5A);
    }

    function _mockSign(bytes memory pk, bytes32 digest) internal pure returns (bytes memory sig) {
        sig = new bytes(3309);
        bytes32 tag = keccak256(abi.encodePacked("MOCK-MLDSA65", pk, digest));
        for (uint256 i = 0; i < 32; i++) {
            sig[i] = tag[i];
        }
    }

    function testAttestPostQuantumVerifiesAndForwardsToEnvelope() public {
        bytes memory pk = _makePubKey(0x11);
        bytes32 pkHash = keccak256(pk);
        DeadropPQAttestor.AttestationInput memory inp = DeadropPQAttestor.AttestationInput({
            readExitCommit: keccak256("salt|read|128.127.180.224|128.127.180.0/24|2950"),
            broadcastExitCommit: keccak256("salt|broadcast|185.100.86.106|185.100.86.0/24|2894"),
            reportHash: keccak256("deadrop-pq-report-v3"),
            flowCount: 14,
            bypassCount: 0
        });

        bytes32 digest = attestor.computeAttestDigest(address(this), 0, pkHash, inp);
        bytes memory sig = _mockSign(pk, digest);

        (uint256 pqId, uint256 envId) = attestor.attestPostQuantum(inp, pk, sig);

        require(pqId == 1, "pqId mismatch");
        require(envId == 1, "envelopeAttestationId mismatch");
        require(attestor.pqAttestationCount() == 1, "pqAttestationCount mismatch");
        require(envelope.attestationCount() == 1, "envelope attestationCount mismatch");
        require(attestor.pqNonces(address(this)) == 1, "nonce did not increment");
        require(attestor.registeredPQKeyHash(address(this)) == pkHash, "key hash not pinned");
    }

    function testRejectsTamperedSignatureAndReplay() public {
        bytes memory pk = _makePubKey(0x22);
        bytes32 pkHash = keccak256(pk);
        DeadropPQAttestor.AttestationInput memory inp = DeadropPQAttestor.AttestationInput({
            readExitCommit: keccak256("r1"),
            broadcastExitCommit: keccak256("b1"),
            reportHash: keccak256("rep1"),
            flowCount: 8,
            bypassCount: 0
        });

        bytes32 digest = attestor.computeAttestDigest(address(this), 0, pkHash, inp);
        bytes memory validSig = _mockSign(pk, digest);
        bytes memory badSig = _mockSign(pk, digest);
        badSig[0] = bytes1(uint8(badSig[0]) ^ 0xFF);

        // 1. Tampered signature fails closed
        vm.expectRevert(DeadropPQAttestor.InvalidMLDSA65Signature.selector);
        attestor.attestPostQuantum(inp, pk, badSig);

        // 2. Valid signature succeeds once
        attestor.attestPostQuantum(inp, pk, validSig);

        // 3. Exact replay fails because pqNonce incremented to 1
        vm.expectRevert(DeadropPQAttestor.InvalidMLDSA65Signature.selector);
        attestor.attestPostQuantum(inp, pk, validSig);
    }

    function testRejectsMalformedLengthsAndMismatchedKey() public {
        DeadropPQAttestor.AttestationInput memory inp = DeadropPQAttestor.AttestationInput({
            readExitCommit: keccak256("a"),
            broadcastExitCommit: keccak256("b"),
            reportHash: keccak256("r"),
            flowCount: 4,
            bypassCount: 0
        });

        bytes memory shortPk = new bytes(100);
        bytes memory validSig = new bytes(3309);
        vm.expectRevert(abi.encodeWithSelector(DeadropPQAttestor.InvalidPubKeyLength.selector, 100));
        attestor.attestPostQuantum(inp, shortPk, validSig);

        bytes memory pk1 = _makePubKey(0x33);
        bytes memory pk2 = _makePubKey(0x44);
        attestor.registerPQKey(keccak256(pk1));

        bytes32 digest = attestor.computeAttestDigest(address(this), 0, keccak256(pk2), inp);
        bytes memory sig2 = _mockSign(pk2, digest);
        vm.expectRevert(abi.encodeWithSelector(DeadropPQAttestor.PQKeyMismatch.selector, keccak256(pk1), keccak256(pk2)));
        attestor.attestPostQuantum(inp, pk2, sig2);
    }

    function testRotatePQKeyRequiresCurrentKeySignature() public {
        bytes memory pk1 = _makePubKey(0x55);
        bytes memory pk2 = _makePubKey(0x66);
        bytes32 h1 = keccak256(pk1);
        bytes32 h2 = keccak256(pk2);
        attestor.registerPQKey(h1);

        bytes32 rotDigest = attestor.computeRotateDigest(address(this), 0, h1, h2);
        bytes memory rotSig = _mockSign(pk1, rotDigest);
        attestor.rotatePQKey(pk1, h2, rotSig);

        require(attestor.registeredPQKeyHash(address(this)) == h2, "rotation did not update key");
        require(attestor.pqNonces(address(this)) == 1, "rotation did not bump nonce");

        DeadropPQAttestor.AttestationInput memory inp = DeadropPQAttestor.AttestationInput({
            readExitCommit: keccak256("r2"),
            broadcastExitCommit: keccak256("b2"),
            reportHash: keccak256("rep2"),
            flowCount: 6,
            bypassCount: 0
        });
        bytes32 attestDigest = attestor.computeAttestDigest(address(this), 1, h2, inp);
        bytes memory attestSig = _mockSign(pk2, attestDigest);
        (uint256 pqId, ) = attestor.attestPostQuantum(inp, pk2, attestSig);
        require(pqId == 1, "expected pqId 1 after rotation");
    }

    function testRejectsZeroEnvelopeInConstructorAndNonZeroBypass() public {
        vm.expectRevert(DeadropPQAttestor.ZeroEnvelope.selector);
        new DeadropPQAttestor(address(0));

        DeadropPQAttestor.AttestationInput memory badInp = DeadropPQAttestor.AttestationInput({
            readExitCommit: keccak256("a"),
            broadcastExitCommit: keccak256("b"),
            reportHash: keccak256("r"),
            flowCount: 5,
            bypassCount: 1
        });
        bytes memory pk = _makePubKey(0x77);
        bytes memory sig = new bytes(3309);
        vm.expectRevert(abi.encodeWithSelector(DeadropPQAttestor.NonZeroBypass.selector, uint8(1)));
        attestor.attestPostQuantum(badInp, pk, sig);
    }
}
