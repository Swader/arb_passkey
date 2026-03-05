// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPasskeyVerifier} from "../interfaces/IPasskeyVerifier.sol";

contract MockPasskeyVerifier is IPasskeyVerifier {
    bool public accept = true;
    bytes32 public expectedChallenge;
    bool public expectedRequireUV;
    uint256 public expectedChallengeIndex;
    uint256 public expectedTypeIndex;
    bool public enforceSignatureHash;
    bytes32 public expectedSignatureHash;

    function setAccept(bool value) external {
        accept = value;
    }

    function configure(
        bytes32 challenge,
        bool requireUV,
        uint256 challengeIndex,
        uint256 typeIndex
    ) external {
        expectedChallenge = challenge;
        expectedRequireUV = requireUV;
        expectedChallengeIndex = challengeIndex;
        expectedTypeIndex = typeIndex;
    }

    function setSignatureExpectation(bytes32 signatureHash, bool enforce) external {
        expectedSignatureHash = signatureHash;
        enforceSignatureHash = enforce;
    }

    function verify(
        bytes32 challenge,
        bool requireUserVerification,
        WebAuthnAuth calldata auth,
        bytes32,
        bytes32
    ) external view returns (bool) {
        if (!accept) return false;
        if (challenge != expectedChallenge) return false;
        if (requireUserVerification != expectedRequireUV) return false;
        if (auth.challengeIndex != expectedChallengeIndex) return false;
        if (auth.typeIndex != expectedTypeIndex) return false;

        if (enforceSignatureHash && keccak256(auth.signature) != expectedSignatureHash) {
            return false;
        }

        if (requireUserVerification) {
            if (auth.authenticatorData.length <= 32) return false;
            uint8 flags = uint8(auth.authenticatorData[32]);
            if ((flags & 0x04) == 0) return false;
        }

        return true;
    }
}
