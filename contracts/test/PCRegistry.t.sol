// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {PCRegistry} from "../src/PCRegistry.sol";

contract PCRegistryTest is Test {
    PCRegistry reg;
    address publisher = makeAddr("publisher");
    address guardian = makeAddr("guardian");
    address stranger = makeAddr("stranger");

    bytes32 constant DSTACK = bytes32("dstack");
    bytes32 constant DIGEST = keccak256("compose-1");

    function setUp() public {
        vm.roll(100);
        reg = new PCRegistry(publisher, guardian);
    }

    function _scope() internal pure returns (PCRegistry.Scope memory s) {
        s.network = "mainnet";
    }

    function _publish(bytes32 digest) internal returns (bytes32) {
        vm.prank(publisher);
        return reg.publish(PCRegistry.Kind.GATEWAY, DSTACK, digest, _scope(), "v1", "uri", "review");
    }

    // ------------------------------------------------------------ construction

    function test_constructorRejectsZero() public {
        vm.expectRevert(PCRegistry.ZeroAddress.selector);
        new PCRegistry(address(0), guardian);
        vm.expectRevert(PCRegistry.ZeroAddress.selector);
        new PCRegistry(publisher, address(0));
    }

    function test_deployedAt() public view {
        assertEq(reg.deployedAt(), 100);
    }

    // ------------------------------------------------------------ publish

    function test_publishWritesEffFromBlock() public {
        bytes32 id = _publish(DIGEST);
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.eff, 100);
        assertEq(r.ret, 0);
        assertEq(r.rev, 0);
        assertEq(r.compromisedFrom, 0);
        assertEq(r.digest, DIGEST);
        assertEq(r.platform, DSTACK);
        assertEq(uint8(r.kind), uint8(PCRegistry.Kind.GATEWAY));
        assertEq(reg.recordCount(), 1);
        assertEq(reg.recordIdAt(0), id);
    }

    function test_publishEmitsEverything() public {
        PCRegistry.Scope memory s = _scope();
        bytes32 id = reg.recordId(PCRegistry.Kind.GATEWAY, DSTACK, DIGEST, reg.scopeHash(s));
        vm.expectEmit(address(reg));
        emit PCRegistry.Published(id, PCRegistry.Kind.GATEWAY, DIGEST, DSTACK, s, 100, "v1", "uri", "review");
        _publish(DIGEST);
    }

    function test_publishOnlyPublisher() public {
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        vm.prank(guardian);
        reg.publish(PCRegistry.Kind.GATEWAY, DSTACK, DIGEST, _scope(), "", "", "");
    }

    function test_publishRejectsEmptyFields() public {
        vm.startPrank(publisher);
        vm.expectRevert(PCRegistry.EmptyField.selector);
        reg.publish(PCRegistry.Kind.GATEWAY, bytes32(0), DIGEST, _scope(), "", "", "");
        vm.expectRevert(PCRegistry.EmptyField.selector);
        reg.publish(PCRegistry.Kind.GATEWAY, DSTACK, bytes32(0), _scope(), "", "", "");
        PCRegistry.Scope memory s;
        vm.expectRevert(PCRegistry.EmptyField.selector);
        reg.publish(PCRegistry.Kind.GATEWAY, DSTACK, DIGEST, s, "", "", "");
        vm.stopPrank();
    }

    function test_publishTwiceReverts() public {
        bytes32 id = _publish(DIGEST);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyPublished.selector, id));
        _publish(DIGEST);
    }

    function test_republishAfterRetireOrRevokeReverts() public {
        bytes32 id = _publish(DIGEST);
        vm.prank(publisher);
        reg.retire(id);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyPublished.selector, id));
        _publish(DIGEST);
    }

    function test_sameDigestDifferentScopeOrKindIsDistinct() public {
        bytes32 a = _publish(DIGEST);
        PCRegistry.Scope memory s;
        s.network = "testnet";
        vm.startPrank(publisher);
        bytes32 b = reg.publish(PCRegistry.Kind.GATEWAY, DSTACK, DIGEST, s, "", "", "");
        bytes32 c = reg.publish(PCRegistry.Kind.PROVIDER_COMPOSE, DSTACK, DIGEST, _scope(), "", "", "");
        bytes32 d = reg.publish(PCRegistry.Kind.GATEWAY, bytes32("tapp"), DIGEST, _scope(), "", "", "");
        vm.stopPrank();
        assertTrue(a != b && a != c && a != d && b != c && b != d && c != d);
    }

    function test_providersMustBeSorted() public {
        PCRegistry.Scope memory s = _scope();
        s.providers = new address[](2);
        s.providers[0] = address(2);
        s.providers[1] = address(1);
        vm.expectRevert(PCRegistry.ProvidersNotSorted.selector);
        reg.scopeHash(s);
        s.providers[1] = address(2);
        vm.expectRevert(PCRegistry.ProvidersNotSorted.selector);
        reg.scopeHash(s);
        s.providers[1] = address(3);
        reg.scopeHash(s);
    }

    function test_unknownRecord() public {
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.UnknownRecord.selector, bytes32(uint256(1))));
        reg.getRecord(bytes32(uint256(1)));
    }

    // ------------------------------------------------------------ retire

    function test_retire() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(150);
        vm.prank(publisher);
        reg.retire(id);
        assertEq(reg.getRecord(id).ret, 150);
    }

    function test_retireOnlyPublisher() public {
        bytes32 id = _publish(DIGEST);
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        vm.prank(guardian);
        reg.retire(id);
    }

    function test_retireOnceAndNotAfterRevoke() public {
        bytes32 id = _publish(DIGEST);
        vm.startPrank(publisher);
        reg.retire(id);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyEnded.selector, id));
        reg.retire(id);
        bytes32 id2 = reg.publish(PCRegistry.Kind.OS_IMAGE, DSTACK, DIGEST, _scope(), "", "", "");
        reg.revoke(id2, "x");
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyEnded.selector, id2));
        reg.retire(id2);
        vm.stopPrank();
    }

    function test_retireBeforeEffectiveReverts() public {
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 10);
        vm.roll(110);
        bytes32 id = _publish(DIGEST);
        assertEq(reg.getRecord(id).eff, 120);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.NotYetEffective.selector, id, uint64(120)));
        vm.prank(publisher);
        reg.retire(id);
    }

    // ------------------------------------------------------------ revoke

    function test_revokeByEitherRole() public {
        bytes32 a = _publish(DIGEST);
        bytes32 b = _publish(keccak256("compose-2"));
        vm.roll(130);
        vm.prank(publisher);
        reg.revoke(a, "p");
        vm.prank(guardian);
        reg.revoke(b, "g");
        assertEq(reg.getRecord(a).rev, 130);
        assertEq(reg.getRecord(b).rev, 130);
    }

    function test_revokeStranger() public {
        bytes32 id = _publish(DIGEST);
        vm.expectRevert(PCRegistry.NotPublisherOrGuardian.selector);
        vm.prank(stranger);
        reg.revoke(id, "");
    }

    function test_revokeOnce() public {
        bytes32 id = _publish(DIGEST);
        vm.prank(guardian);
        reg.revoke(id, "");
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyRevoked.selector, id));
        vm.prank(guardian);
        reg.revoke(id, "");
    }

    function test_revokeAfterRetireKeepsRet() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(120);
        vm.prank(publisher);
        reg.retire(id);
        vm.roll(140);
        vm.prank(guardian);
        reg.revoke(id, "found later");
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.ret, 120);
        assertEq(r.rev, 140);
    }

    function test_revokeCancelsPendingPublication() public {
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 10);
        vm.roll(110);
        bytes32 id = _publish(DIGEST);
        vm.prank(guardian);
        reg.revoke(id, "cancel");
        assertEq(reg.getRecord(id).rev, 110);
    }

    // ------------------------------------------------------------ markCompromised

    function test_markCompromisedRevokesAnApprovedRecord() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(200);
        vm.prank(guardian);
        reg.markCompromised(id, 150, "key leaked");
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.compromisedFrom, 150);
        assertEq(r.rev, 200);
        assertEq(r.eff, 100);
    }

    function test_markCompromisedBoundsWhileApproved() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(200);
        vm.startPrank(guardian);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 99, 100, 200));
        reg.markCompromised(id, 99, "");
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 201, 100, 200));
        reg.markCompromised(id, 201, "");
        reg.markCompromised(id, 200, "");
        vm.stopPrank();
    }

    function test_markCompromisedAfterRetirementReachesNow() public {
        // A retired record is still trusted for the certificates issued before
        // retirement, so a compromise after retirement can be recorded.
        bytes32 id = _publish(DIGEST);
        vm.roll(150);
        vm.prank(publisher);
        reg.retire(id);
        vm.roll(300);
        vm.startPrank(guardian);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 301, 100, 300));
        reg.markCompromised(id, 301, "");
        reg.markCompromised(id, 250, "key stolen from a decommissioned machine");
        vm.stopPrank();
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.ret, 150);
        assertEq(r.compromisedFrom, 250);
        // Compromised means no longer trusted: the call revokes it as well.
        assertEq(r.rev, 300);
    }

    function test_markCompromisedRetiredThenRevokedUsesRevocation() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(150);
        vm.prank(publisher);
        reg.retire(id);
        vm.roll(200);
        vm.prank(guardian);
        reg.revoke(id, "");
        vm.roll(300);
        vm.startPrank(guardian);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 201, 100, 200));
        reg.markCompromised(id, 201, "");
        reg.markCompromised(id, 180, "");
        vm.stopPrank();
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.ret, 150);
        assertEq(r.rev, 200);
        assertEq(r.compromisedFrom, 180);
    }

    function test_markCompromisedBoundedByRevocation() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(150);
        vm.prank(guardian);
        reg.revoke(id, "");
        vm.roll(300);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 151, 100, 150));
        vm.prank(guardian);
        reg.markCompromised(id, 151, "");
        vm.prank(publisher);
        reg.markCompromised(id, 120, "");
        PCRegistry.Record memory r = reg.getRecord(id);
        assertEq(r.rev, 150);
        assertEq(r.compromisedFrom, 120);
    }

    function test_markCompromisedOnce() public {
        bytes32 id = _publish(DIGEST);
        vm.roll(200);
        vm.prank(guardian);
        reg.markCompromised(id, 150, "");
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyMarkedCompromised.selector, id));
        vm.prank(guardian);
        reg.markCompromised(id, 120, "");
    }

    function test_markCompromisedBeforeEffectiveImpossible() public {
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 10);
        vm.roll(110);
        bytes32 id = _publish(DIGEST);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, 115, 120, 110));
        vm.prank(guardian);
        reg.markCompromised(id, 115, "");
    }

    function test_markCompromisedStranger() public {
        bytes32 id = _publish(DIGEST);
        vm.expectRevert(PCRegistry.NotPublisherOrGuardian.selector);
        vm.prank(stranger);
        reg.markCompromised(id, 100, "");
    }

    // ------------------------------------------------------------ timelock

    function test_timelockDefaultsToZero() public view {
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 0);
        assertEq(reg.timelock(PCRegistry.Kind.OS_IMAGE), 0);
        assertEq(reg.timelock(PCRegistry.Kind.PROVIDER_COMPOSE), 0);
    }

    function test_raisingTimelockWaitsTheNewValue() public {
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 50);
        (uint64 v, uint64 at) = reg.pendingTimelock(PCRegistry.Kind.GATEWAY);
        assertEq(v, 50);
        assertEq(at, 150);
        vm.roll(149);
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 0);
        vm.roll(150);
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 50);
        (v, at) = reg.pendingTimelock(PCRegistry.Kind.GATEWAY);
        assertEq(at, 0);
        assertEq(reg.timelock(PCRegistry.Kind.OS_IMAGE), 0);
    }

    function test_loweringTimelockWaitsTheOldValue() public {
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 50);
        vm.roll(150);
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 0);
        vm.roll(199);
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 50);
        bytes32 id = _publish(DIGEST);
        assertEq(reg.getRecord(id).eff, 249);
        vm.roll(200);
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 0);
    }

    function test_replacingAPendingChangeStartsFromTheValueInForce() public {
        vm.startPrank(publisher);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 50);
        vm.roll(110);
        // 50 is not in force yet; lowering to 0 waits the value in force (0).
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 0);
        vm.stopPrank();
        assertEq(reg.timelock(PCRegistry.Kind.GATEWAY), 0);
    }

    function test_timelockBounds() public {
        vm.startPrank(publisher);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.TimelockTooLong.selector, uint64(2_592_001)));
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 2_592_001);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 2_592_000);
        vm.stopPrank();
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        vm.prank(guardian);
        reg.setTimelock(PCRegistry.Kind.GATEWAY, 1);
    }

    // ------------------------------------------------------------ roles

    function test_publisherTransferIsTwoStep() public {
        address next = makeAddr("next");
        vm.prank(publisher);
        reg.transferPublisher(next);
        assertEq(reg.publisher(), publisher);
        vm.expectRevert(PCRegistry.NotPendingPublisher.selector);
        vm.prank(stranger);
        reg.acceptPublisher();
        vm.prank(next);
        reg.acceptPublisher();
        assertEq(reg.publisher(), next);
        assertEq(reg.pendingPublisher(), address(0));
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        _publish(DIGEST);
    }

    function test_onlyGuardianMovesGuardian() public {
        address next = makeAddr("next");
        vm.expectRevert(PCRegistry.NotGuardian.selector);
        vm.prank(publisher);
        reg.transferGuardian(next);
        vm.prank(guardian);
        reg.transferGuardian(next);
        vm.prank(next);
        reg.acceptGuardian();
        assertEq(reg.guardian(), next);
    }

    function test_transferRejectsZero() public {
        vm.expectRevert(PCRegistry.ZeroAddress.selector);
        vm.prank(publisher);
        reg.transferPublisher(address(0));
        vm.expectRevert(PCRegistry.ZeroAddress.selector);
        vm.prank(guardian);
        reg.transferGuardian(address(0));
    }

    function test_samePartyMayHoldBothRoles() public {
        PCRegistry r = new PCRegistry(publisher, publisher);
        vm.startPrank(publisher);
        bytes32 id = r.publish(PCRegistry.Kind.GATEWAY, DSTACK, DIGEST, _scope(), "", "", "");
        r.revoke(id, "");
        vm.stopPrank();
    }

    // ------------------------------------------------------------ fuzz

    function testFuzz_effIsBlockPlusTimelock(uint64 lock, uint32 start) public {
        lock = uint64(bound(lock, 0, reg.MAX_TIMELOCK()));
        vm.prank(publisher);
        reg.setTimelock(PCRegistry.Kind.OS_IMAGE, lock);
        vm.roll(uint256(100) + lock + start);
        vm.prank(publisher);
        bytes32 id = reg.publish(PCRegistry.Kind.OS_IMAGE, DSTACK, DIGEST, _scope(), "", "", "");
        assertEq(reg.getRecord(id).eff, uint64(block.number) + lock);
    }

    function testFuzz_markCompromisedRange(uint64 retireAt, uint64 markAt, uint64 fromBlock) public {
        bytes32 id = _publish(DIGEST);
        retireAt = uint64(bound(retireAt, 100, 1_000_000));
        markAt = uint64(bound(markAt, retireAt, 2_000_000));
        vm.roll(retireAt);
        vm.prank(publisher);
        reg.retire(id);
        vm.roll(markAt);
        // Retired but not revoked: the bound is the current block.
        bool ok = fromBlock >= 100 && fromBlock <= markAt;
        if (!ok) {
            vm.expectRevert(
                abi.encodeWithSelector(PCRegistry.CompromiseOutOfRange.selector, id, fromBlock, 100, markAt)
            );
        }
        vm.prank(guardian);
        reg.markCompromised(id, fromBlock, "");
        if (ok) {
            PCRegistry.Record memory r = reg.getRecord(id);
            assertEq(r.compromisedFrom, fromBlock);
            assertEq(r.ret, retireAt);
            assertEq(r.rev, markAt);
        }
    }
}
