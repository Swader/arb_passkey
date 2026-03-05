// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Counter} from "../src/Counter.sol";
import {PasskeyAccount} from "../src/PasskeyAccount.sol";
import {IPasskeyVerifier} from "../src/interfaces/IPasskeyVerifier.sol";
import {MockPasskeyVerifier} from "../src/mocks/MockPasskeyVerifier.sol";

contract PasskeyAccountTest is Test {
    Counter internal counter;
    PasskeyAccount internal account;
    MockPasskeyVerifier internal verifier;

    address internal owner = makeAddr("owner");
    address internal relayer = makeAddr("relayer");

    uint256 internal constant CHALLENGE_INDEX = 11;
    uint256 internal constant TYPE_INDEX = 2;

    function setUp() external {
        verifier = new MockPasskeyVerifier();
        counter = new Counter();
        account = new PasskeyAccount(address(verifier), bytes32(uint256(1)), bytes32(uint256(2)), false, owner);
    }

    function testExecuteHappyPath() external {
        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 challenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(challenge, false, CHALLENGE_INDEX, TYPE_INDEX);

        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(0x01, CHALLENGE_INDEX, TYPE_INDEX, hex"3006020101020102");

        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);

        assertEq(counter.n(), 1);
        assertEq(account.nonce(), 1);
    }

    function testAnyRelayerCanExecute() external {
        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 challenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(challenge, false, CHALLENGE_INDEX, TYPE_INDEX);

        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(0x01, CHALLENGE_INDEX, TYPE_INDEX, hex"3006020101020102");

        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);

        assertEq(counter.n(), 1);
    }

    function testReplayPreventionRejectsOldAssertion() external {
        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 firstChallenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(firstChallenge, false, CHALLENGE_INDEX, TYPE_INDEX);

        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(0x01, CHALLENGE_INDEX, TYPE_INDEX, hex"3006020101020102");

        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);

        vm.expectRevert(PasskeyAccount.InvalidPasskeyAssertion.selector);
        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);
    }

    function testBadChallengeIndexFails() external {
        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 challenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(challenge, false, CHALLENGE_INDEX, TYPE_INDEX);

        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(
            0x01,
            CHALLENGE_INDEX + 1,
            TYPE_INDEX,
            hex"3006020101020102"
        );

        vm.expectRevert(PasskeyAccount.InvalidPasskeyAssertion.selector);
        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);
    }

    function testBadSignatureFails() external {
        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 challenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(challenge, false, CHALLENGE_INDEX, TYPE_INDEX);

        bytes memory goodSig = hex"3006020101020102";
        verifier.setSignatureExpectation(keccak256(goodSig), true);

        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(0x01, CHALLENGE_INDEX, TYPE_INDEX, hex"3006020101020103");

        vm.expectRevert(PasskeyAccount.InvalidPasskeyAssertion.selector);
        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);
    }

    function testRequireUVRejectsWhenFlagMissing() external {
        vm.prank(owner);
        account.setRequireUV(true);

        bytes memory callData = abi.encodeCall(Counter.inc, ());
        bytes32 challenge = account.computeChallenge(address(counter), 0, callData, account.nonce());
        verifier.configure(challenge, true, CHALLENGE_INDEX, TYPE_INDEX);

        // UP set, UV not set.
        IPasskeyVerifier.WebAuthnAuth memory auth = _buildAuth(0x01, CHALLENGE_INDEX, TYPE_INDEX, hex"3006020101020102");

        vm.expectRevert(PasskeyAccount.InvalidPasskeyAssertion.selector);
        vm.prank(relayer);
        account.execute(address(counter), 0, callData, auth);
    }

    function _buildAuth(
        uint8 flags,
        uint256 challengeIndex,
        uint256 typeIndex,
        bytes memory signature
    ) internal pure returns (IPasskeyVerifier.WebAuthnAuth memory auth) {
        bytes memory authenticatorData = new bytes(37);
        authenticatorData[32] = bytes1(flags);

        auth = IPasskeyVerifier.WebAuthnAuth({
            authenticatorData: authenticatorData,
            clientDataJSON: bytes('{"type":"webauthn.get","challenge":"abc"}'),
            challengeIndex: challengeIndex,
            typeIndex: typeIndex,
            signature: signature
        });
    }
}
