import { readFileSync } from 'node:fs'
import { formatAbiItem } from 'viem/utils'
import type { AbiEvent, AbiFunction } from 'viem'
import { describe, expect, it } from 'vitest'
import { registryAbi } from './abi'

const deployed = JSON.parse(
  readFileSync(new URL('../../../contracts/abi/PCRegistry.json', import.meta.url), 'utf8'),
) as (AbiFunction | AbiEvent)[]

type Param = { name?: string; type: string; components?: readonly Param[]; indexed?: boolean }
// Name, type and components only: the JSON carries internalType too.
const norm = (ps: readonly Param[]): unknown =>
  ps.map((p) => ({ name: p.name ?? '', type: p.type, indexed: p.indexed ?? false, components: p.components ? norm(p.components) : null }))
// formatAbiItem leaves out outputs, names and indexed flags, so compare those too.
const shape = (i: AbiFunction | AbiEvent) =>
  i.type === 'function'
    ? `${formatAbiItem(i)} ${JSON.stringify(norm(i.inputs))} -> ${JSON.stringify(norm(i.outputs))} ${i.stateMutability}`
    : `${formatAbiItem(i)} ${JSON.stringify(norm(i.inputs))}`

describe('registryAbi', () => {
  for (const item of registryAbi) {
    it(`${item.type} ${item.name} is the deployed contract's`, () => {
      const theirs = deployed.find((d) => d.type === item.type && d.name === item.name)
      expect(theirs, `${item.name} is not in contracts/abi/PCRegistry.json`).toBeDefined()
      expect(shape(item)).toBe(shape(theirs!))
    })
  }
})
