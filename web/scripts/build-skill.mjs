// Writes skills/pc-trust-check/scripts/lib/: /check/'s lookup (src/lib/check.ts)
// and the modules it imports, transpiled to plain JavaScript, so the skill answers
// exactly as the page does, from the same code. Run `pnpm skill` after changing any
// of them; src/lib/skill.test.ts fails while the copies differ.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const WEB = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

/** The modules the lookup needs: check.ts and everything it imports, nothing else. */
export const MODULES = ['check', 'ct', 'verdict']
export const OUT = path.join(WEB, '..', 'skills', 'pc-trust-check', 'scripts', 'lib')

/** src/lib/<name>.ts as the skill carries it. */
export function transpile(name) {
  const src = readFileSync(path.join(WEB, 'src', 'lib', `${name}.ts`), 'utf8')
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    fileName: `${name}.ts`,
  })
  // A module this list does not carry would fail where the skill runs, not here.
  const js = outputText.replace(/(\bfrom\s+|\bimport\s+|\bimport\()(['"])([^'"]+)\2/g, (_, kw, q, spec) => {
    const m = /^\.\/([\w-]+)$/.exec(spec)
    if (!m || !MODULES.includes(m[1])) throw new Error(`src/lib/${name}.ts imports ${spec}, which the skill does not carry (MODULES in scripts/build-skill.mjs)`)
    return `${kw}${q}./${m[1]}.mjs${q}`
  })
  return `// Generated from web/src/lib/${name}.ts by web/scripts/build-skill.mjs (pnpm skill). Do not edit.\n${js}`
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  mkdirSync(OUT, { recursive: true })
  for (const name of MODULES) writeFileSync(path.join(OUT, `${name}.mjs`), transpile(name))
  console.log(`wrote ${MODULES.map((m) => `${m}.mjs`).join(', ')} to ${path.relative(process.cwd(), OUT)}`)
}
