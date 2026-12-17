// A ZIP archive with its files stored as they are (no compression), the same bytes for
// the same files: every entry carries the same fixed time, and entries keep the order
// given. A site build can then be compared with a rebuild byte for byte.

const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[n] = c >>> 0
  }
  return t
})()

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

export interface ZipEntry {
  /** The path in the archive, with / between folders. */
  name: string
  data: Uint8Array
}

// 1980-01-01 00:00, the earliest time a ZIP entry can carry.
const DOS_TIME = 0
const DOS_DATE = (1 << 5) | 1
// Made by Unix (3), format version 2.0, so the external attributes hold the file mode.
const MADE_BY = (3 << 8) | 20
// A regular file, rw-r--r--.
const FILE_MODE = 0o100644

/** The ZIP archive of `entries`, in that order. */
export function zip(entries: ZipEntry[]): Uint8Array<ArrayBuffer> {
  if (entries.length > 0xffff) throw new Error(`zip: ${entries.length} entries, more than a ZIP without ZIP64 holds`)
  const local: Uint8Array[] = []
  const central: Uint8Array[] = []
  let offset = 0
  for (const e of entries) {
    // Printable ASCII only, so no flag or extra field is needed to say how names are encoded.
    if (!/^[\x21-\x7e][\x20-\x7e]*$/.test(e.name) || e.name.startsWith('/') || e.name.split('/').includes('..'))
      throw new Error(`zip: ${JSON.stringify(e.name)} is not a relative path in printable ASCII`)
    const name = new TextEncoder().encode(e.name)
    const crc = crc32(e.data)
    const size = e.data.length

    const head = new Uint8Array(30 + name.length)
    const h = new DataView(head.buffer)
    h.setUint32(0, 0x04034b50, true) // local file header
    h.setUint16(4, 10, true) // version needed: 1.0, stored
    h.setUint16(6, 0, true) // flags
    h.setUint16(8, 0, true) // method: stored
    h.setUint16(10, DOS_TIME, true)
    h.setUint16(12, DOS_DATE, true)
    h.setUint32(14, crc, true)
    h.setUint32(18, size, true)
    h.setUint32(22, size, true)
    h.setUint16(26, name.length, true)
    h.setUint16(28, 0, true) // extra field length
    head.set(name, 30)

    const dir = new Uint8Array(46 + name.length)
    const d = new DataView(dir.buffer)
    d.setUint32(0, 0x02014b50, true) // central directory header
    d.setUint16(4, MADE_BY, true)
    d.setUint16(6, 10, true)
    d.setUint16(8, 0, true)
    d.setUint16(10, 0, true)
    d.setUint16(12, DOS_TIME, true)
    d.setUint16(14, DOS_DATE, true)
    d.setUint32(16, crc, true)
    d.setUint32(20, size, true)
    d.setUint32(24, size, true)
    d.setUint16(28, name.length, true)
    // extra field, comment, disk number, internal attributes: all 0
    d.setUint32(38, (FILE_MODE << 16) >>> 0, true)
    d.setUint32(42, offset, true)
    dir.set(name, 46)

    local.push(head, e.data)
    central.push(dir)
    offset += head.length + size
    if (offset > 0xffffffff) throw new Error('zip: more than 4 GiB, more than a ZIP without ZIP64 holds')
  }
  const dirSize = central.reduce((n, c) => n + c.length, 0)
  const end = new Uint8Array(22)
  const z = new DataView(end.buffer)
  z.setUint32(0, 0x06054b50, true) // end of central directory
  z.setUint16(8, entries.length, true) // entries on this disk
  z.setUint16(10, entries.length, true) // entries in all
  z.setUint32(12, dirSize, true)
  z.setUint32(16, offset, true)

  const out = new Uint8Array(offset + dirSize + end.length)
  let at = 0
  for (const part of [...local, ...central, end]) {
    out.set(part, at)
    at += part.length
  }
  return out
}
