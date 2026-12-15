// The part of PCRegistry this site reads. abi.test.ts checks every item against
// contracts/abi/PCRegistry.json, so it cannot drift from the deployed contract.
import { parseAbi } from 'viem'

export const registryAbi = parseAbi([
  'function deployedAt() view returns (uint64)',
  'function publisher() view returns (address)',
  'function guardian() view returns (address)',
  'function pendingPublisher() view returns (address)',
  'function pendingGuardian() view returns (address)',
  'function timelock(uint8 kind) view returns (uint64)',
  'function pendingTimelock(uint8 kind) view returns (uint64 value, uint64 activateAt)',
  'function recordCount() view returns (uint256)',
  'function recordIdAt(uint256 index) view returns (bytes32)',
  // Where the events are; deployments before 2026-12-14 have neither (chain.ts falls back).
  'function changeBlockCount() view returns (uint256)',
  'function changeBlocks(uint256 offset, uint256 limit) view returns (uint64[] page)',
  'struct Record { uint8 kind; bytes32 platform; bytes32 digest; bytes32 scopeHash; uint64 eff; uint64 ret; uint64 rev; uint64 compromisedFrom; }',
  'function getRecord(bytes32 id) view returns (Record)',
  'struct Info { string version; string contentURI; string reviewURI; }',
  'event Published(bytes32 indexed id, uint8 indexed kind, bytes32 indexed digest, bytes32 platform, bytes scope, uint64 eff, Info info)',
  'event Retired(bytes32 indexed id, uint64 ret)',
  'event Revoked(bytes32 indexed id, uint64 rev, string reason)',
  'event CompromiseMarked(bytes32 indexed id, uint64 compromisedFrom, string reason)',
  'event TimelockChanged(uint8 indexed kind, uint64 oldValue, uint64 newValue, uint64 activateAt)',
  'event PublisherTransferStarted(address indexed current, address indexed proposed)',
  'event PublisherChanged(address indexed previous, address indexed current)',
  'event GuardianTransferStarted(address indexed current, address indexed proposed)',
  'event GuardianChanged(address indexed previous, address indexed current)',
])
