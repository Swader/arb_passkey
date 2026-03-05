// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPasskeyVerifier} from "./interfaces/IPasskeyVerifier.sol";

contract PasskeyAccount {
    error InvalidPasskeyAssertion();
    error NotOwner();
    error ZeroAddress();
    error ReentrantCall();

    event Executed(address indexed target, uint256 value, bytes data, uint256 nonce, address indexed relayer);
    event PasskeyRotated(bytes32 pubKeyX, bytes32 pubKeyY);
    event RequireUVSet(bool requireUV);
    event VerifierSet(address indexed verifier);
    event OwnerTransferred(address indexed previousOwner, address indexed newOwner);

    address public verifier;
    bytes32 public pubKeyX;
    bytes32 public pubKeyY;
    uint256 public nonce;
    bool public requireUV;
    address public owner;

    uint256 private _lock = 1;

    modifier onlyOwner() {
        if (msg.sender != owner) {
            revert NotOwner();
        }
        _;
    }

    modifier nonReentrant() {
        if (_lock == 2) {
            revert ReentrantCall();
        }
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(
        address verifier_,
        bytes32 pubKeyX_,
        bytes32 pubKeyY_,
        bool requireUV_,
        address owner_
    ) payable {
        if (verifier_ == address(0) || owner_ == address(0)) {
            revert ZeroAddress();
        }

        verifier = verifier_;
        pubKeyX = pubKeyX_;
        pubKeyY = pubKeyY_;
        requireUV = requireUV_;
        owner = owner_;
    }

    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        IPasskeyVerifier.WebAuthnAuth calldata auth
    ) external nonReentrant returns (bytes memory result) {
        if (target == address(0)) {
            revert ZeroAddress();
        }

        uint256 currentNonce = nonce;
        bytes32 challenge = computeChallenge(target, value, data, currentNonce);

        bool verified = IPasskeyVerifier(verifier).verify(
            challenge,
            requireUV,
            auth,
            pubKeyX,
            pubKeyY
        );

        if (!verified) {
            revert InvalidPasskeyAssertion();
        }

        nonce = currentNonce + 1;

        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            _bubbleRevert(ret);
        }

        emit Executed(target, value, data, currentNonce, msg.sender);
        return ret;
    }

    function computeChallenge(
        address target,
        uint256 value,
        bytes memory data,
        uint256 nonce_
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "PASSKEY_EXECUTE/v1",
                block.chainid,
                address(this),
                nonce_,
                target,
                value,
                keccak256(data)
            )
        );
    }

    function setPasskey(bytes32 newX, bytes32 newY) external onlyOwner {
        pubKeyX = newX;
        pubKeyY = newY;
        emit PasskeyRotated(newX, newY);
    }

    function setRequireUV(bool newRequireUV) external onlyOwner {
        requireUV = newRequireUV;
        emit RequireUVSet(newRequireUV);
    }

    function setVerifier(address newVerifier) external onlyOwner {
        if (newVerifier == address(0)) {
            revert ZeroAddress();
        }
        verifier = newVerifier;
        emit VerifierSet(newVerifier);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) {
            revert ZeroAddress();
        }
        address oldOwner = owner;
        owner = newOwner;
        emit OwnerTransferred(oldOwner, newOwner);
    }

    receive() external payable {}

    function _bubbleRevert(bytes memory revertData) internal pure {
        assembly {
            revert(add(revertData, 32), mload(revertData))
        }
    }
}
