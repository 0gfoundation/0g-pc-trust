// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {PCRegistry} from "../src/PCRegistry.sol";

/// Drives the registry through random sequences of every state-changing call,
/// from every role and from strangers, while blocks advance. It keeps the first
/// value it ever saw for each lifecycle field, so the invariants can check that a
/// field, once written, never moves.
contract Handler is Test {
    PCRegistry public reg;
    address public publisher;
    address public guardian;
    address[3] internal actors;

    bytes32[] public ids;
    mapping(bytes4 => uint256) public ok;
    mapping(bytes32 => PCRegistry.Record) public firstSeen;
    mapping(bytes32 => uint64) public publishedAt;
    mapping(bytes32 => uint64) public revokedByMarkAt;
    /// Every block in which a call succeeded, once, starting with deployment's.
    uint64[] public eventBlocks;

    constructor(PCRegistry reg_, address publisher_, address guardian_) {
        reg = reg_;
        publisher = publisher_;
        guardian = guardian_;
        actors = [publisher_, guardian_, makeAddr("stranger")];
        eventBlocks.push(reg_.deployedAt());
    }

    function eventBlockCount() external view returns (uint256) {
        return eventBlocks.length;
    }

    /// Every successful call here emits, so it should be noted in changeBlocks.
    function _emitted() internal {
        if (eventBlocks[eventBlocks.length - 1] != block.number) eventBlocks.push(uint64(block.number));
    }

    function idsLength() external view returns (uint256) {
        return ids.length;
    }

    function _actor(uint256 seed) internal view returns (address) {
        // Mostly the role a call needs, so sequences get past the permission
        // checks; sometimes a stranger, so the checks themselves are exercised.
        uint256 k = seed % 8;
        return k < 4 ? actors[0] : k < 7 ? actors[1] : actors[2];
    }

    function _id(uint256 seed) internal view returns (bytes32) {
        if (ids.length == 0) return bytes32(seed);
        return ids[seed % ids.length];
    }

    function roll(uint16 blocks) external {
        vm.roll(block.number + uint256(blocks) + 1);
    }

    function publish(uint256 actorSeed, uint8 kind, uint256 digestSeed, bool provider) external {
        bytes memory s = provider ? abi.encode(address(0xA11CE)) : bytes("");
        bytes32 digest = keccak256(abi.encode(digestSeed % 64));
        vm.prank(_actor(actorSeed));
        try reg.publish(kind % 5, bytes32("dstack"), digest, s, PCRegistry.Info("", "", "")) returns (bytes32 id) {
            ids.push(id);
            ok["pub"]++;
            _emitted();
            publishedAt[id] = uint64(block.number);
            _observe(id);
        } catch {}
    }

    function retire(uint256 actorSeed, uint256 idSeed) external {
        bytes32 id = _id(idSeed);
        vm.prank(_actor(actorSeed));
        try reg.retire(id) {
            ok["ret"]++;
            _emitted();
            _observe(id);
        } catch {}
    }

    function revoke(uint256 actorSeed, uint256 idSeed) external {
        bytes32 id = _id(idSeed);
        vm.prank(_actor(actorSeed));
        try reg.revoke(id, "") {
            ok["rev"]++;
            _emitted();
            _observe(id);
        } catch {}
    }

    function markCompromised(uint256 actorSeed, uint256 idSeed, uint64 fromBlock) external {
        bytes32 id = _id(idSeed);
        bool wasOpen;
        try reg.getRecord(id) returns (PCRegistry.Record memory r) {
            wasOpen = r.rev == 0;
            // Around the valid range [eff, rev or now], a few blocks either side.
            uint64 end = r.rev != 0 ? r.rev : uint64(block.number);
            uint64 lo = r.eff > 3 ? r.eff - 3 : 0;
            fromBlock = uint64(bound(fromBlock, lo, uint256(end) + 3));
        } catch {}
        vm.prank(_actor(actorSeed));
        try reg.markCompromised(id, fromBlock, "") {
            ok["cmp"]++;
            _emitted();
            if (wasOpen) revokedByMarkAt[id] = uint64(block.number);
            _observe(id);
        } catch {}
    }

    function setTimelock(uint256 actorSeed, uint8 kind, uint64 value) external {
        value = uint64(bound(value, 0, 20));
        vm.prank(_actor(actorSeed));
        try reg.setTimelock(kind % 5, value) {
            ok["tl"]++;
            _emitted();
        } catch {}
    }

    /// Record the first non-zero value of each lifecycle field.
    function _observe(bytes32 id) internal {
        PCRegistry.Record memory r = reg.getRecord(id);
        PCRegistry.Record storage f = firstSeen[id];
        if (f.eff == 0) {
            f.kind = r.kind;
            f.platform = r.platform;
            f.digest = r.digest;
            f.scopeHash = r.scopeHash;
            f.eff = r.eff;
        }
        if (f.ret == 0) f.ret = r.ret;
        if (f.rev == 0) f.rev = r.rev;
        if (f.compromisedFrom == 0) f.compromisedFrom = r.compromisedFrom;
    }

    function first(bytes32 id) external view returns (PCRegistry.Record memory) {
        return firstSeen[id];
    }
}

contract PCRegistryInvariantTest is Test {
    PCRegistry reg;
    Handler handler;
    address publisher = makeAddr("publisher");
    address guardian = makeAddr("guardian");

    function setUp() public {
        vm.roll(1000);
        reg = new PCRegistry(publisher, guardian);
        handler = new Handler(reg, publisher, guardian);
        targetContract(address(handler));
    }

    /// Records are never deleted, and the publication list matches them.
    function invariant_appendOnly() public view {
        assertEq(reg.recordCount(), handler.idsLength());
        for (uint256 i; i < handler.idsLength(); ++i) {
            assertEq(reg.recordIdAt(i), handler.ids(i));
            reg.getRecord(handler.ids(i)); // reverts if gone
        }
    }

    /// Once written, no field moves: key fields and every lifecycle block.
    function invariant_writtenOnce() public view {
        for (uint256 i; i < handler.idsLength(); ++i) {
            bytes32 id = handler.ids(i);
            PCRegistry.Record memory r = reg.getRecord(id);
            PCRegistry.Record memory f = handler.first(id);
            assertEq(uint8(r.kind), uint8(f.kind));
            assertEq(r.platform, f.platform);
            assertEq(r.digest, f.digest);
            assertEq(r.scopeHash, f.scopeHash);
            assertEq(r.eff, f.eff);
            if (f.ret != 0) assertEq(r.ret, f.ret);
            if (f.rev != 0) assertEq(r.rev, f.rev);
            if (f.compromisedFrom != 0) assertEq(r.compromisedFrom, f.compromisedFrom);
        }
    }

    /// The contract wrote the blocks, and they are consistent with each other.
    function invariant_lifecycleShape() public view {
        for (uint256 i; i < handler.idsLength(); ++i) {
            bytes32 id = handler.ids(i);
            PCRegistry.Record memory r = reg.getRecord(id);
            // eff is the publishing block plus a timelock, never in the past.
            assertGe(r.eff, handler.publishedAt(id));
            // Retirement only once effective.
            if (r.ret != 0) assertGe(r.ret, r.eff);
            // Both ends only as "retired, then revoked".
            if (r.ret != 0 && r.rev != 0) assertGe(r.rev, r.ret);
            // Nothing is written in the future.
            assertLe(r.ret, block.number);
            assertLe(r.rev, block.number);
            if (r.compromisedFrom != 0) {
                assertGe(r.compromisedFrom, r.eff);
                // A compromised record is always revoked, and the compromise lies
                // within its trust period: [eff, rev]. A record not yet revoked
                // when marked was revoked by that same call, at that block.
                assertTrue(r.rev != 0, "a compromised record is revoked");
                assertLe(r.compromisedFrom, r.rev);
                uint64 markAt = handler.revokedByMarkAt(id);
                if (markAt != 0) assertEq(r.rev, markAt);
            }
        }
    }

    /// Roles never move without the holder proposing and the new party accepting;
    /// the handler never does either, so they never move at all.
    /// Successful calls in the run, printed with -vv. A handler that only ever
    /// hits reverts proves nothing, so check these after changing it (a few
    /// seeds: --fuzz-seed N); every column should be non-zero.
    function afterInvariant() public {
        uint256[] memory a = new uint256[](5);
        a[0] = handler.ok("pub");
        a[1] = handler.ok("ret");
        a[2] = handler.ok("rev");
        a[3] = handler.ok("cmp");
        a[4] = handler.ok("tl");
        emit log_named_array("successful calls: publish retire revoke markCompromised setTimelock", a);
    }

    /// changeBlocks holds exactly the blocks in which something was emitted, in
    /// order, each once; publishedBlock is the block the record was published in.
    function invariant_changeBlocksAreTheEventBlocks() public view {
        uint256 n = handler.eventBlockCount();
        assertEq(reg.changeBlockCount(), n);
        for (uint256 offset; offset < n; offset += reg.MAX_PAGE()) {
            uint64[] memory page = reg.changeBlocks(offset, reg.MAX_PAGE());
            for (uint256 i; i < page.length; ++i) {
                assertEq(page[i], handler.eventBlocks(offset + i));
                if (offset + i > 0) assertGt(page[i], handler.eventBlocks(offset + i - 1));
            }
        }
        for (uint256 i; i < handler.idsLength(); ++i) {
            bytes32 id = handler.ids(i);
            assertEq(reg.publishedBlock(id), handler.publishedAt(id));
        }
    }

    function invariant_rolesFixed() public view {
        assertEq(reg.publisher(), publisher);
        assertEq(reg.guardian(), guardian);
    }
}
