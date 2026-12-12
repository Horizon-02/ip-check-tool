import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest'
import { fetchNetworkQuality, setEnv } from '../../functions/_shared/dataSources'
import { calculateScore } from '../../functions/_shared/scoreEngine'
import { onRequestPost } from '../../functions/api/ip-check/score'
import { checkIpScore } from '../../src/lib/api'
import { calculateIpScore } from '../../src/lib/ipScore'
import { detectDnsConsistency, detectWebRtcIp } from '../../src/lib/envConsistency'

beforeEach(() => setEnv({}))
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers() })

function providerFixture(url: string): Response {
  if (url.includes('ipapi.co')) return Response.json({ country_name: 'Fixture', country_code: 'ZZ', timezone: 'UTC', asn: 'AS1' })
  if (url.includes('ip-api.com')) return Response.json({ status: 'success', country: 'Fixture', countryCode: 'ZZ', as: 'AS1 Fixture', proxy: false })
  if (url.includes('dns.google')) return Response.json({ Status: 3 })
  if (url.includes('httpbin.org')) return Response.json({ origin: '192.0.2.1' })
  throw new Error('Unstubbed request')
}

describe('network evidence and compatibility', () => {
  it('does not infer visitor quality or issue an upstream request in evidence schema 2', async () => {
    const fetcher = vi.fn()
    vi.stubGlobal('fetch', fetcher)
    const value = await fetchNetworkQuality(true)
    fetcher.mock.calls.forEach(() => { throw new Error('Unexpected upstream request') })
    expect(value.status.status).toBe('not_configured')
    expect(value.networkQuality).toEqual({ latencyMs: null, packetLoss: null, ipv4Supported: null, ipv6Supported: null, connectivityScore: null, measurementScope: 'not-measured' })
  })

  it('keeps existing score weights and known dimensions while suppressing an unmeasured total', () => {
    const fixture = { measurementSchema: 2, geo: { country: 'Fixture' }, networkType: { type: 'residential' }, networkQuality: { measurementScope: 'not-measured' }, dataSources: [] }
    const value = calculateScore(fixture)
    expect(value.totalScore).toBeNull()
    expect(value.riskLevel).toBe('uncertain')
    expect(value.breakdown.find((item: any) => item.category === 'Network Quality').score).toBeNull()
    expect(value.breakdown.find((item: any) => item.category === 'Geo Trust').score).toBe(15)
    expect(value.breakdown.find((item: any) => item.category === 'Network Type').score).toBe(15)
    expect(value.breakdown.map((item: any) => item.maxScore)).toEqual([15, 15, 25, 25, 5, 10])
  })

  it('supports existing requests and the opt-in nullable API without adding a hard gate', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) => providerFixture(String(input)))
    vi.stubGlobal('fetch', fetcher)
    const request = (measurementSchema?: number) => new Request('https://fixture.invalid/api/ip-check/score', { method: 'POST', body: JSON.stringify({ ip: '1.1.1.1', ...(measurementSchema ? { measurementSchema } : {}) }) })
    const old = await onRequestPost({ request: request() })
    const oldBody = await old.json() as any
    expect(old.status).toBe(200)
    expect(oldBody.measurementSchema).toBeUndefined()
    expect(typeof oldBody.score.totalScore).toBe('number')
    expect(fetcher.mock.calls.some(call => String(call[0]).includes('httpbin.org'))).toBe(true)
    fetcher.mockClear()
    const current = await onRequestPost({ request: request(2) })
    const currentBody = await current.json() as any
    expect(current.status).toBe(200)
    expect(currentBody.measurementSchema).toBe(2)
    expect(currentBody.score.totalScore).toBeNull()
    expect(currentBody.networkQuality.ipv4Supported).toBeNull()
    expect(fetcher.mock.calls.some(call => String(call[0]).includes('httpbin.org'))).toBe(false)
    const frontend = calculateIpScore(currentBody)
    expect(frontend.totalScore).toBeNull()
    expect(frontend.riskLevel).toBe('uncertain')
  })

  it('new clients decline legacy server-ejection metrics and retain known evidence', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => Response.json({ ip: '1.1.1.1', geo: { country: 'Fixture' }, dataSources: [{ name: 'Network', status: 'success', latencyMs: 10 }], networkQuality: { latencyMs: 10, packetLoss: null, ipv4Supported: true, ipv6Supported: false, connectivityScore: 10 }, score: { totalScore: 100, riskLevel: 'excellent', isUncertain: false, keyFindings: ['Score: 100/100'], keyFindingsZh: ['评分: 100/100'], breakdown: [{ category: 'Geo Trust', score: 15 }, { category: 'Network Quality', score: 10 }] } }))
    vi.stubGlobal('fetch', fetcher)
    const value = await checkIpScore('1.1.1.1')
    expect(JSON.parse(fetcher.mock.calls[0]?.[1]?.body as string).measurementSchema).toBe(2)
    expect(value.score.totalScore).toBeNull()
    expect(value.networkQuality.latencyMs).toBeNull()
    expect(value.networkQuality.ipv4Supported).toBeNull()
    expect(value.score.breakdown[0].score).toBe(15)
    expect(value.score.keyFindings.join(' ')).not.toContain('100/100')
    expect(value.dataSources[0].status).toBe('not_configured')
  })

  it('bounds legacy server sampling and rejects HTTP failure as a latency result', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response('', { status: 503 }))
    vi.stubGlobal('fetch', fetcher)
    const value = await fetchNetworkQuality()
    expect(fetcher.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal)
    expect(value.networkQuality.latencyMs).toBeNull()
    expect(value.status.status).toBe('error')
  })

  it.each([new Response('ip=1.1.1.1', { status: 500 }), new Response('unexpected')])('does not claim a failed trace proves a mismatch', async response => {
    vi.stubGlobal('fetch', vi.fn(async () => response))
    expect((await detectDnsConsistency('1.1.1.1')).match).toBeNull()
  })

  it('keeps timeout unknown and does not expose raw error details', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new DOMException('private-fixture', 'TimeoutError') }))
    const value = await detectDnsConsistency('1.1.1.1')
    expect(value.match).toBeNull()
    expect(value.note).not.toContain('private-fixture')
  })

  it('a second HTTPS exit cannot establish a DNS leak', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('ip=8.8.8.8\n')))
    const value = await detectDnsConsistency('1.1.1.1')
    expect(value.match).toBe(false)
    expect(value.note).toContain('does not establish a DNS leak')
  })

  it('closes a failed WebRTC negotiation and clears its timer', async () => {
    vi.useFakeTimers()
    const close = vi.fn()
    vi.stubGlobal('RTCPeerConnection', vi.fn(() => ({ createDataChannel: vi.fn(), createOffer: vi.fn(async () => { throw new Error('fixture') }), close })))
    expect(await detectWebRtcIp()).toBeNull()
    expect(close).toHaveBeenCalledTimes(1)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('bounds a hung WebRTC offer and releases the connection', async () => {
    vi.useFakeTimers()
    const close = vi.fn()
    vi.stubGlobal('RTCPeerConnection', vi.fn(() => ({ createDataChannel: vi.fn(), createOffer: vi.fn(() => new Promise(() => {})), close })))
    const result = detectWebRtcIp()
    await vi.advanceTimersByTimeAsync(5000)
    expect(await result).toBeNull()
    expect(close).toHaveBeenCalledTimes(1)
  })
})
