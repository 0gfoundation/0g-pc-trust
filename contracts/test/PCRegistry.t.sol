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

    uint8 constant GATEWAY = 0;
    uint8 constant OS_IMAGE = 1;
    uint8 constant PROVIDER_COMPOSE = 2;

    // Gateway and OS image records have an empty scope; a provider record's scope is
    // abi.encode(address).
    function _scope() internal pure returns (bytes memory) {
        return "";
    }

    function _publish(bytes32 digest) internal returns (bytes32) {
        vm.prank(publisher);
        return reg.publish(GATEWAY, DSTACK, digest, _scope(), PCRegistry.Info("v1", "uri", "review"));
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
        assertEq(uint8(r.kind), uint8(GATEWAY));
        assertEq(reg.recordCount(), 1);
        assertEq(reg.recordIdAt(0), id);
    }

    function test_publishEmitsEverything() public {
        bytes memory sc = _scope();
        bytes32 id = reg.recordId(GATEWAY, DSTACK, DIGEST, sc);
        assertEq(id, keccak256(abi.encode(GATEWAY, DSTACK, DIGEST, keccak256(sc))));
        vm.expectEmit(address(reg));
        emit PCRegistry.Published(id, GATEWAY, DIGEST, DSTACK, sc, 100, PCRegistry.Info("v1", "uri", "review"));
        assertEq(_publish(DIGEST), id);
    }

    function test_publishOnlyPublisher() public {
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        vm.prank(guardian);
        reg.publish(GATEWAY, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
    }

    function test_publishRejectsEmptyPlatformOrDigest() public {
        vm.startPrank(publisher);
        vm.expectRevert(PCRegistry.EmptyField.selector);
        reg.publish(GATEWAY, bytes32(0), DIGEST, _scope(), PCRegistry.Info("", "", ""));
        vm.expectRevert(PCRegistry.EmptyField.selector);
        reg.publish(GATEWAY, DSTACK, bytes32(0), _scope(), PCRegistry.Info("", "", ""));
        // The scope is opaque: empty is a value like any other.
        reg.publish(GATEWAY, DSTACK, DIGEST, "", PCRegistry.Info("", "", ""));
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
        vm.startPrank(publisher);
        bytes32 b =
            reg.publish(PROVIDER_COMPOSE, DSTACK, DIGEST, abi.encode(address(0xA11CE)), PCRegistry.Info("", "", ""));
        bytes32 c = reg.publish(PROVIDER_COMPOSE, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
        bytes32 d = reg.publish(GATEWAY, bytes32("tapp"), DIGEST, _scope(), PCRegistry.Info("", "", ""));
        vm.stopPrank();
        assertTrue(a != b && a != c && a != d && b != c && b != d && c != d);
    }

    function test_anyKindNumber() public {
        // A kind the specification adds later needs no new contract, and has its
        // own timelock.
        vm.startPrank(publisher);
        reg.setTimelock(4, 7);
        vm.roll(107);
        bytes32 id = reg.publish(4, DSTACK, DIGEST, hex"01", PCRegistry.Info("", "", ""));
        bytes32 id255 = reg.publish(255, DSTACK, DIGEST, hex"01", PCRegistry.Info("", "", ""));
        vm.stopPrank();
        assertEq(reg.getRecord(id).kind, 4);
        assertEq(reg.getRecord(id).eff, 114);
        assertEq(reg.getRecord(id255).eff, 107);
        assertEq(reg.timelock(GATEWAY), 0);
    }

    function test_scopeIsHashedAsBytes() public {
        // Two encodings of the same meaning are two scopes: the specification has
        // to give each meaning one encoding.
        vm.startPrank(publisher);
        bytes32 a = reg.publish(GATEWAY, DSTACK, DIGEST, hex"0102", PCRegistry.Info("", "", ""));
        bytes32 b = reg.publish(GATEWAY, DSTACK, DIGEST, hex"010200", PCRegistry.Info("", "", ""));
        vm.stopPrank();
        assertTrue(a != b);
        assertEq(reg.getRecord(a).scopeHash, keccak256(hex"0102"));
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
        bytes32 id2 = reg.publish(OS_IMAGE, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
        reg.revoke(id2, "x");
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.AlreadyEnded.selector, id2));
        reg.retire(id2);
        vm.stopPrank();
    }

    function test_retireBeforeEffectiveReverts() public {
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 10);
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
        reg.setTimelock(GATEWAY, 10);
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
        reg.setTimelock(GATEWAY, 10);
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
        assertEq(reg.timelock(GATEWAY), 0);
        assertEq(reg.timelock(OS_IMAGE), 0);
        assertEq(reg.timelock(PROVIDER_COMPOSE), 0);
    }

    function test_raisingTimelockWaitsTheNewValue() public {
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 50);
        (uint64 v, uint64 at) = reg.pendingTimelock(GATEWAY);
        assertEq(v, 50);
        assertEq(at, 150);
        vm.roll(149);
        assertEq(reg.timelock(GATEWAY), 0);
        vm.roll(150);
        assertEq(reg.timelock(GATEWAY), 50);
        (v, at) = reg.pendingTimelock(GATEWAY);
        assertEq(at, 0);
        assertEq(reg.timelock(OS_IMAGE), 0);
    }

    function test_loweringTimelockWaitsTheOldValue() public {
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 50);
        vm.roll(150);
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 0);
        vm.roll(199);
        assertEq(reg.timelock(GATEWAY), 50);
        bytes32 id = _publish(DIGEST);
        assertEq(reg.getRecord(id).eff, 249);
        vm.roll(200);
        assertEq(reg.timelock(GATEWAY), 0);
    }

    function test_replacingAPendingChangeStartsFromTheValueInForce() public {
        vm.startPrank(publisher);
        reg.setTimelock(GATEWAY, 50);
        vm.roll(110);
        // 50 is not in force yet; lowering to 0 waits the value in force (0).
        reg.setTimelock(GATEWAY, 0);
        vm.stopPrank();
        assertEq(reg.timelock(GATEWAY), 0);
    }

    function test_timelockBounds() public {
        vm.startPrank(publisher);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.TimelockTooLong.selector, uint64(2_592_001)));
        reg.setTimelock(GATEWAY, 2_592_001);
        reg.setTimelock(GATEWAY, 2_592_000);
        vm.stopPrank();
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        vm.prank(guardian);
        reg.setTimelock(GATEWAY, 1);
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
        bytes32 id = r.publish(GATEWAY, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
        r.revoke(id, "");
        vm.stopPrank();
    }

    // ------------------------------------------------------------ where the events are

    function _all() internal view returns (uint64[] memory) {
        return reg.changeBlocks(0, reg.MAX_PAGE());
    }

    function _eq(uint64[] memory got, uint64[] memory want) internal pure {
        assertEq(got.length, want.length, "length");
        for (uint256 i; i < want.length; ++i) {
            assertEq(got[i], want[i]);
        }
    }

    function test_changeBlocksStartAtDeployment() public view {
        assertEq(reg.changeBlockCount(), 1);
        _eq(_all(), _u(100));
    }

    function test_eventsInOneBlockAreNotedOnce() public {
        // The constructor's events, and two publications, all in block 100.
        _publish(DIGEST);
        _publish(keccak256("compose-2"));
        _eq(_all(), _u(100));
    }

    function test_everyCallThatEmitsNotesItsBlock() public {
        address next = makeAddr("next");
        vm.roll(110);
        bytes32 id = _publish(DIGEST);
        vm.roll(120);
        vm.prank(publisher);
        reg.retire(id);
        vm.roll(130);
        vm.prank(guardian);
        reg.revoke(id, "r");
        vm.roll(140);
        vm.prank(guardian);
        reg.markCompromised(id, 110, "c");
        vm.roll(150);
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 5);
        vm.roll(160);
        vm.prank(publisher);
        reg.transferPublisher(next);
        vm.roll(170);
        vm.prank(next);
        reg.acceptPublisher();
        vm.roll(180);
        vm.prank(guardian);
        reg.transferGuardian(next);
        vm.roll(190);
        vm.prank(next);
        reg.acceptGuardian();

        uint64[] memory want = new uint64[](10);
        for (uint256 i; i < 10; ++i) {
            want[i] = uint64(100 + 10 * i);
        }
        _eq(_all(), want);
    }

    function test_aRevertedCallNotesNothing() public {
        vm.roll(110);
        vm.prank(stranger);
        vm.expectRevert(PCRegistry.NotPublisher.selector);
        reg.publish(GATEWAY, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
        vm.prank(publisher);
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.UnknownRecord.selector, bytes32(0)));
        reg.retire(bytes32(0));
        _eq(_all(), _u(100));
    }

    function test_publishedBlockIsThePublishingBlockNotEff() public {
        vm.prank(publisher);
        reg.setTimelock(GATEWAY, 10);
        vm.roll(150);
        bytes32 id = _publish(DIGEST);
        assertEq(reg.getRecord(id).eff, 160);
        assertEq(reg.publishedBlock(id), 150);
        // Later calls on the record leave it alone.
        vm.roll(170);
        vm.prank(guardian);
        reg.revoke(id, "");
        assertEq(reg.publishedBlock(id), 150);
    }

    function test_publishedBlockOfUnknownRecord() public {
        vm.expectRevert(abi.encodeWithSelector(PCRegistry.UnknownRecord.selector, bytes32(uint256(1))));
        reg.publishedBlock(bytes32(uint256(1)));
    }

    /// One block per call, from block 101: n + 1 blocks in all, with deployment's.
    function _noteBlocks(uint256 n) internal {
        for (uint256 i; i < n; ++i) {
            vm.roll(101 + i);
            vm.prank(publisher);
            reg.transferPublisher(stranger);
        }
    }

    function test_changeBlocksPages() public {
        _noteBlocks(9); // blocks 100..109
        assertEq(reg.changeBlockCount(), 10);
        _eq(reg.changeBlocks(0, 3), _u3(100, 101, 102));
        _eq(reg.changeBlocks(7, 3), _u3(107, 108, 109));
        // The newest page, and a short last page.
        _eq(reg.changeBlocks(8, 3), _u2(108, 109));
        assertEq(reg.changeBlocks(10, 3).length, 0);
        assertEq(reg.changeBlocks(type(uint256).max, type(uint256).max).length, 0);
        assertEq(reg.changeBlocks(0, 0).length, 0);
        // A limit past the end, even the largest, is the rest.
        _eq(reg.changeBlocks(9, type(uint256).max), _u(109));
    }

    function test_changeBlocksPageIsCapped() public {
        uint256 max = reg.MAX_PAGE();
        _noteBlocks(max + 5);
        assertEq(reg.changeBlockCount(), max + 6);
        uint64[] memory page = reg.changeBlocks(0, max + 6);
        assertEq(page.length, max);
        assertEq(page[max - 1], 100 + max - 1);
        page = reg.changeBlocks(max, max);
        assertEq(page.length, 6);
        assertEq(page[5], 100 + max + 5);
    }

    function testFuzz_changeBlocksPage(uint8 n, uint16 offset, uint16 limit) public {
        _noteBlocks(n);
        uint256 total = uint256(n) + 1;
        uint64[] memory page = reg.changeBlocks(offset, limit);
        uint256 want = offset >= total ? 0 : total - offset < limit ? total - offset : limit;
        if (want > reg.MAX_PAGE()) want = reg.MAX_PAGE();
        assertEq(page.length, want);
        for (uint256 i; i < page.length; ++i) {
            assertEq(page[i], 100 + offset + i);
        }
    }

    function _u(uint64 a) internal pure returns (uint64[] memory r) {
        r = new uint64[](1);
        r[0] = a;
    }

    function _u2(uint64 a, uint64 b) internal pure returns (uint64[] memory r) {
        r = new uint64[](2);
        (r[0], r[1]) = (a, b);
    }

    function _u3(uint64 a, uint64 b, uint64 c) internal pure returns (uint64[] memory r) {
        r = new uint64[](3);
        (r[0], r[1], r[2]) = (a, b, c);
    }

    // ------------------------------------------------------------ fuzz

    function testFuzz_effIsBlockPlusTimelock(uint64 lock, uint32 start) public {
        lock = uint64(bound(lock, 0, reg.MAX_TIMELOCK()));
        vm.prank(publisher);
        reg.setTimelock(OS_IMAGE, lock);
        vm.roll(uint256(100) + lock + start);
        vm.prank(publisher);
        bytes32 id = reg.publish(OS_IMAGE, DSTACK, DIGEST, _scope(), PCRegistry.Info("", "", ""));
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
