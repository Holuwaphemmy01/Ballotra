// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {Ballotra} from "../src/Ballotra.sol";

/// @notice Deploys Ballotra. The sender needs a registered ML-DSA-87 key and a
///         live EVM authorisation window first (`pnpm window register` / `pnpm window open`).
contract BallotraScript is Script {
    function run() external returns (Ballotra ballotra) {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);
        address initialRelayer = vm.envOr("RELAYER_ADDRESS", deployer);
        vm.startBroadcast(deployerKey);
        ballotra = new Ballotra(initialRelayer);
        vm.stopBroadcast();
        console.log("Ballotra deployed at", address(ballotra));
        console.log("Initial relayer", initialRelayer);
    }
}
