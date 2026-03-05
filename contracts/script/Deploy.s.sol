// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {Counter} from "../src/Counter.sol";
import {PasskeyAccount} from "../src/PasskeyAccount.sol";

contract DeployScript is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address verifierAddress = vm.envAddress("VERIFIER_ADDRESS");
        bytes32 pubKeyX = vm.envBytes32("PASSKEY_PUBKEY_X");
        bytes32 pubKeyY = vm.envBytes32("PASSKEY_PUBKEY_Y");
        bool requireUV = vm.envBool("PASSKEY_REQUIRE_UV");

        vm.startBroadcast(deployerPrivateKey);

        Counter counter = new Counter();
        PasskeyAccount account = new PasskeyAccount(
            verifierAddress,
            pubKeyX,
            pubKeyY,
            requireUV,
            vm.addr(deployerPrivateKey)
        );

        vm.stopBroadcast();

        console2.log("Counter:", address(counter));
        console2.log("PasskeyAccount:", address(account));
        console2.log("Verifier:", verifierAddress);
    }
}
