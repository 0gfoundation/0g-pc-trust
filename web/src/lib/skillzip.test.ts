// /skills/pc-trust-check.zip: the skill as Claude's apps take an upload, its folder at
// the archive's root. These tests read the archive back with a reader of their own
// (and with unzip, where it is installed), not with the code that wrote it.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { crc32 as zlibCrc32 } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import { MODULES, OUT } from '../../scripts/build-skill.mjs'
import { skillZip } from './skillzip'
import { crc32, zip } from './zip'

const SKILL = path.join(OUT, '..', '..')

interface Read {
  name: string
  method: number
  crc: number
  mode: number
  data: Uint8Array
}

/** Every entry, found as unzip finds them: from the end record, through the central directory. */
function readZip(buf: Uint8Array): Read[] {
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const end = buf.length - 22
  expect(v.getUint32(end, true)).toBe(0x06054b50)
  const count = v.getUint16(end + 10, true)
  const dirSize = v.getUint32(end + 12, true)
  let at = v.getUint32(end + 16, true)
  expect(at + dirSize).toBe(end)
  const text = new TextDecoder()
  const out: Read[] = []
  for (let i = 0; i < count; i++) {
    expect(v.getUint32(at, true)).toBe(0x02014b50)
    const method = v.getUint16(at + 10, true)
    const crc = v.getUint32(at + 16, true)
    const packed = v.getUint32(at + 20, true)
    const size = v.getUint32(at + 24, true)
    const nameLen = v.getUint16(at + 28, true)
    const skip = nameLen + v.getUint16(at + 30, true) + v.getUint16(at + 32, true)
    const mode = v.getUint32(at + 38, true) >>> 16
    const offset = v.getUint32(at + 42, true)
    const name = text.decode(buf.subarray(at + 46, at + 46 + nameLen))
    // The local header says the same.
    expect(v.getUint32(offset, true)).toBe(0x04034b50)
    expect([v.getUint16(offset + 8, true), v.getUint32(offset + 14, true), v.getUint32(offset + 18, true), v.getUint32(offset + 22, true)]).toEqual([method, crc, packed, size])
    const localName = v.getUint16(offset + 26, true)
    expect(text.decode(buf.subarray(offset + 30, offset + 30 + localName))).toBe(name)
    const from = offset + 30 + localName + v.getUint16(offset + 28, true)
    out.push({ name, method, crc, mode, data: buf.subarray(from, from + packed) })
    at += 46 + skip
  }
  expect(at).toBe(end)
  return out
}

describe('the pc-trust-check zip', () => {
  const archive = skillZip('pc-trust-check')
  const entries = readZip(archive)

  it("holds the skill's folder at its root, with every file the skill runs", () => {
    const files = ['SKILL.md', 'references/verify-yourself.md', 'scripts/check.mjs', ...MODULES.map((m) => `scripts/lib/${m}.mjs`)].sort()
    expect(entries.map((e) => e.name)).toEqual(files.map((f) => `pc-trust-check/${f}`))
  })

  it("is named as SKILL.md names the skill, as Claude's apps require", () => {
    expect(readFileSync(path.join(SKILL, 'SKILL.md'), 'utf8')).toMatch(/^---\nname: pc-trust-check\n/)
  })

  it('stores each file as it is in the repository, as a regular file', () => {
    for (const e of entries) {
      const file = readFileSync(path.join(SKILL, e.name.slice('pc-trust-check/'.length)))
      expect(e.method, e.name).toBe(0)
      expect(Buffer.from(e.data).equals(file), e.name).toBe(true)
      expect(e.crc, e.name).toBe(zlibCrc32(file))
      expect(e.mode, e.name).toBe(0o100644)
    }
  })

  it('is the same bytes every build', () => {
    expect(Buffer.from(skillZip('pc-trust-check')).equals(Buffer.from(archive))).toBe(true)
  })

  it.skipIf(spawnSync('unzip', ['-v']).status !== 0)('passes unzip -t, and unpacks to the skill', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'skillzip-'))
    try {
      const file = path.join(dir, 'pc-trust-check.zip')
      writeFileSync(file, archive)
      const t = spawnSync('unzip', ['-tq', file], { encoding: 'utf8' })
      expect(t.status, t.stdout + t.stderr).toBe(0)
      const x = spawnSync('unzip', ['-q', file, '-d', path.join(dir, 'skills')], { encoding: 'utf8' })
      expect(x.status, x.stderr).toBe(0)
      expect(readFileSync(path.join(dir, 'skills', 'pc-trust-check', 'scripts', 'check.mjs'), 'utf8')).toBe(readFileSync(path.join(SKILL, 'scripts', 'check.mjs'), 'utf8'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('zip', () => {
  it('computes the CRC-32 that zlib does', () => {
    for (const s of ['', 'a', 'The quick brown fox jumps over the lazy dog', '\u00ff'.repeat(1000)]) {
      const b = new TextEncoder().encode(s)
      expect(crc32(b), s.slice(0, 10)).toBe(zlibCrc32(b))
    }
  })

  it('refuses a name that is not a relative path in printable ASCII', () => {
    const data = new Uint8Array()
    for (const name of ['/etc/passwd', 'a/../../b', '..', 'caf\u00e9.md', ' lead', 'tab\tname', ''])
      expect(() => zip([{ name, data }]), JSON.stringify(name)).toThrow(/not a relative path/)
    expect(readZip(zip([{ name: 'a b/c.md', data }])).map((e) => e.name)).toEqual(['a b/c.md'])
  })
})
