import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'


import { callDnsbl, callIpapiCo } from '../../functions/_shared/dataSources'
import { calculateScore } from '../../functions/_shared/scoreEngine'

function dohResponse(status: number, answers?: Array<{ type: number; data: string }>): Response {
  return new Response(JSON.stringify({ Status: status, Answer: answers?.map((answer) => ({ ...answer })) }), {
    status: 200,
    headers: { 'Content-Type': 'application/dns-json' },
  })
}

describe('DNSBL unknown results', () => {
  beforeEach(() => {
    vi.stubEnv('ABUSEIPDB_API_KEY', '')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    vi.resetAllMocks()
  })

  it('does not treat DoH failures or provider error return codes as clean/listed', async () => {
    const requestedNames: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input))
      const name = url.searchParams.get('name') ?? ''
      requestedNames.push(name)
      if (name.endsWith('.zen.spamhaus.org')) return dohResponse(0, [{ type: 1, data: '127.255.255.254' }])
      if (name.endsWith('.multi.surbl.org')) return dohResponse(0, [{ type: 1, data: '127.0.0.1' }])
      if (name.endsWith('.b.barracudacentral.org')) throw new Error('synthetic DNS transport failure')
      return dohResponse(3)
    }))

    const result = await callDnsbl('8.8.8.8')
    const record = (listName: string) => result.blacklistRecords.find((entry) => entry.listName === listName)

    expect(record('Spamhaus ZEN')?.listed).toBeNull()
    expect(record('SURBL (multi)')?.listed).toBeNull()
    expect(record('Barracuda')?.listed).toBeNull()
    expect(record('Tor Exit Node')?.listed).toBeNull()
    expect(record('Sorbs')).toBeUndefined()
    expect(requestedNames.some((name) => name.includes('torproject.org'))).toBe(false)
    expect(requestedNames.some((name) => name.endsWith('.dnsbl.sorbs.net'))).toBe(false)
    expect(record('SpamCop')?.listed).toBe(false)
    expect(result.status.status).toBe('error')
  })

  it('keeps valid positive and NXDOMAIN answers while marking the unconfigured Tor check unknown', async () => {
    const requestedNames: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input))
      const name = url.searchParams.get('name') ?? ''
      requestedNames.push(name)
      if (name.endsWith('.bl.spamcop.net')) return dohResponse(0, [{ type: 1, data: '127.0.0.2' }])
      return dohResponse(3)
    }))

    const result = await callDnsbl('8.8.8.8')

    expect(result.blacklistRecords.find((entry) => entry.listName === 'SpamCop')?.listed).toBe(true)
    expect(result.blacklistRecords.find((entry) => entry.listName === 'Barracuda')?.listed).toBe(false)
    expect(result.blacklistRecords.find((entry) => entry.listName === 'Tor Exit Node')?.listed).toBeNull()
    expect(result.blacklistRecords.find((entry) => entry.listName === 'Sorbs')).toBeUndefined()
    expect(requestedNames.some((name) => name.includes('torproject.org'))).toBe(false)
    expect(requestedNames.some((name) => name.endsWith('.dnsbl.sorbs.net'))).toBe(false)
    expect(result.status.status).toBe('error')
  })

  it('leaves IPv6 DNSBL evidence unknown when supported query semantics are not configured', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)

    const result = await callDnsbl('2001:4860:4860::8888')

    expect(result.blacklistRecords).toMatchObject([{ listName: 'Tor Exit Node', listed: null }])
    expect(result.status.status).toBe('not_configured')
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('ipapi.co error classification', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('classifies HTTP 429 as rate limited without treating it as successful empty data', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      error: true,
      reason: 'RateLimited',
      message: 'Synthetic rate limit response',
    }), { status: 429, headers: { 'Content-Type': 'application/json' } })))

    const result = await callIpapiCo('8.8.8.8')

    expect(result.status.status).toBe('rate_limited')
    expect(result.status.errorMessage).toContain('429')
  })

  it('classifies the documented HTTP 200 rate-limit error envelope', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      error: true,
      reason: 'RateLimited',
      message: 'Synthetic rate limit response',
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })))

    const result = await callIpapiCo('8.8.8.8')

    expect(result.status.status).toBe('rate_limited')
    expect(result.geo.country).toBe('')
  })

  it('parses a valid documented geo response', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      ip: '8.8.8.8', country_code: 'US', country_name: 'United States', region: 'California',
      city: 'Mountain View', latitude: 37.4, longitude: -122.1, timezone: 'America/Los_Angeles',
      asn: 'AS15169', org: 'Google LLC', isp: 'Google',
      security: { is_vpn: false, is_proxy: false, is_tor: false, is_hosting: false },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })))

    const result = await callIpapiCo('8.8.8.8')

    expect(result.status.status).toBe('success')
    expect(result.geo).toMatchObject({ country: 'United States', countryCode: 'US', city: 'Mountain View' })
    expect(result.asn.asn).toBe('AS15169')
  })
})

describe('Pages score with incomplete blacklist data', () => {
  it('preserves known score weights while marking missing DNSBL evidence uncertain', () => {
    const result = calculateScore({
      geo: { country: 'US' },
      networkType: { type: 'residential' },
      proxyDetection: { isTor: false, isVpn: false, isProxy: false, isHosting: false, isRelay: false, isResidentialProxy: false },
      networkQuality: { latencyMs: 10 },
      abuseRecord: { confidenceScore: 0, totalReports: 0, source: 'AbuseIPDB' },
      blacklistRecords: [
        { listed: false, listName: 'AbuseIPDB', listType: 'abuse', source: 'AbuseIPDB' },
        { listed: null, listName: 'Spamhaus ZEN', listType: 'spam', source: 'DNSBL' },
      ],
      dataSources: [
        { name: 'ipapi.co', status: 'success', latencyMs: 50, errorMessage: null },
        { name: 'AbuseIPDB', status: 'success', latencyMs: 50, errorMessage: null },
        { name: 'DNSBL', status: 'error', latencyMs: 5000, errorMessage: 'lookup incomplete' },
        { name: 'network quality', status: 'success', latencyMs: 20, errorMessage: null },
      ],
    })

    expect(result.isUncertain).toBe(true)
    expect(result.riskLevel).toBe('uncertain')
    expect(result.uncertaintyReason).toContain('DNSBL')
    expect(result.breakdown.find((category: { category: string }) => category.category === 'Abuse Risk')?.score).toBe(25)
  })
})
