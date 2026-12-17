// Build time only (Node): a skill under skills/ as the ZIP an assistant takes. The
// skill's folder is the archive's root (pc-trust-check/SKILL.md), as Claude's apps
// want an upload, and as `unzip -d ~/.claude/skills` installs it.
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { zip } from './zip'

const SKILLS = path.resolve(process.cwd(), '..', 'skills')

/** The skill's files, relative to its folder, sorted; dotfiles (.DS_Store and such) left out. */
export function skillFiles(name: string): string[] {
  const walk = (rel: string): string[] =>
    readdirSync(path.join(SKILLS, name, rel), { withFileTypes: true })
      .filter((d) => !d.name.startsWith('.'))
      .flatMap((d) => {
        const p = rel ? `${rel}/${d.name}` : d.name
        return d.isDirectory() ? walk(p) : d.isFile() ? [p] : []
      })
  return walk('').sort()
}

export function skillZip(name: string): Uint8Array<ArrayBuffer> {
  return zip(skillFiles(name).map((f) => ({ name: `${name}/${f}`, data: readFileSync(path.join(SKILLS, name, f)) })))
}
