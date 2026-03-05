// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPasskeyVerifier {
    struct WebAuthnAuth {
        bytes authenticatorData;
        bytes clientDataJSON;
        uint256 challengeIndex;
        uint256 typeIndex;
        bytes signature;
    }

    function verify(
        bytes32 challenge,
        bool requireUserVerification,
        WebAuthnAuth calldata auth,
        bytes32 pubKeyX,
        bytes32 pubKeyY
    ) external view returns (bool);
}
