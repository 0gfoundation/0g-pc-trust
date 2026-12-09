import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { composeImages } from './content'

describe('composeImages', () => {
  it("lists staging's gateway services and images", () => {
    const text = readFileSync(new URL('../../../registry/staging/gateway/release-2026.12.03.1.json', import.meta.url), 'utf8')
    const imgs = composeImages(text)
    expect(imgs.map((i) => i.service)).toEqual(['cvm-identity', 'dstack-ingress', 'gateway', 'quoter', 'prometheus-agent'])
    expect(imgs.find((i) => i.service === 'gateway')?.image).toBe(
      'ghcr.io/0gfoundation/0g-pc-e2ee-gateway@sha256:4f957153fceaf0338ac6b0941cd3e0189adb301512c28dd80ed5b60926c6c9d1',
    )
  })
})
