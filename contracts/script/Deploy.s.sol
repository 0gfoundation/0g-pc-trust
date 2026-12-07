// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {PCRegistry} from "../src/PCRegistry.sol";

/// Deploys PCRegistry with the publisher and guardian given in the environment.
///
///   PUBLISHER=0x… GUARDIAN=0x… forge script script/Deploy.s.sol \
///     --rpc-url <rpc> --broadcast --account <keystore name>
///
/// Read `deployedAt` from the chain afterwards, not from this script's output:
/// the script runs against the latest block, and the transaction lands in a
/// later one.
///
/// The deploying key is not given any role: the two roles are the addresses in
/// the environment, and the deployer only pays for the transaction.
contract Deploy is Script {
    function run() external returns (PCRegistry reg) {
        address publisher = vm.envAddress("PUBLISHER");
        address guardian = vm.envAddress("GUARDIAN");
        vm.startBroadcast();
        reg = new PCRegistry(publisher, guardian);
        vm.stopBroadcast();
        console.log("PCRegistry", address(reg));
        console.log("chain id  ", block.chainid);
        console.log("publisher ", reg.publisher());
        console.log("guardian  ", reg.guardian());
    }
}
