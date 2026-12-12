import { beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('../../functions/_shared/dataSources', () => ({
  callIpapiCo: vi.fn(), callIpinfo: vi.fn(), callIpApiCom: vi.fn(),
  callAbuseIPDB: vi.fn(), callDnsbl: vi.fn(), fetchNetworkQuality: vi.fn(),
}))
import { onRequestPost } from '../../functions/api/ip-check/score'
import * as sources from '../../functions/_shared/dataSources'
import { isValidIp, isPublicIp } from '../../functions/_shared/ipValidator'

beforeEach(() => vi.resetAllMocks())

async function score(body: string) {
  return onRequestPost({request: new Request('https://ip.test/api/ip-check/score', {
    method: 'POST', headers: {'Content-Type': 'application/json', 'CF-Connecting-IP': '8.8.8.8'}, body,
  })} as never)
}

describe('actual Pages input validation', () => {
  for (const ip of ['not-an-ip', '1:2', ':', '1:2:3:4:5:6:7:8::']) {
    it(`rejects malformed address ${ip} without provider queries`, async () => {
      const response = await score(JSON.stringify({ip}))
      expect(response.status).toBe(400)
      expect((await response.json()).code).toBe('INVALID_IP')
      expect(sources.callIpapiCo).not.toHaveBeenCalled()
    })
  }
  for (const ip of ['127.0.0.1', '10.0.0.1', '::1', 'FE90::1', '::FFFF:127.0.0.1', '0:0:0:0:0:ffff:7f00:1']) {
    it(`rejects non-public address ${ip} without provider queries`, async () => {
      const response = await score(JSON.stringify({ip}))
      expect(response.status).toBe(400)
      expect((await response.json()).code).toBe('PRIVATE_IP')
      expect(sources.callIpapiCo).not.toHaveBeenCalled()
    })
  }
  for (const body of ['{', '[]', '{"ip":123}', '{"ip":{}}']) {
    it(`rejects invalid JSON/body shape ${body} without falling back to client IP`, async () => {
      expect((await score(body)).status).toBe(400)
      expect(sources.callIpapiCo).not.toHaveBeenCalled()
    })
  }
  it('retains valid compressed, full, and IPv4-embedded IPv6 syntax', () => {
    for (const ip of ['2606:4700:4700::1111', '2001:4860:4860:0:0:0:0:8888', '::FFFF:8.8.8.8']) {
      expect(isValidIp(ip)).toBe(true)
      expect(isPublicIp(ip)).toBe(true)
    }
  })
  it('keeps a valid public query usable when optional data sources are unavailable', async () => {
    const status = { name: 'fixture', status: 'error' as const, latencyMs: 0, errorMessage: 'fixture unavailable' }
    const geo = { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }
    const asn = { asn: '', asnOrg: '', isp: '', org: null }
    const networkType = { type: 'unknown' as const, confidence: 0, source: 'fixture' }
    const proxyDetection = { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'fixture', details: '' }
    vi.mocked(sources.callIpapiCo).mockResolvedValue({ geo, asn, networkType, proxyDetection, status })
    vi.mocked(sources.callIpApiCom).mockResolvedValue({ geo, asn, networkType, proxyDetection, status })
    vi.mocked(sources.callIpinfo).mockResolvedValue(null)
    vi.mocked(sources.callAbuseIPDB).mockResolvedValue(null)
    vi.mocked(sources.callDnsbl).mockResolvedValue({ blacklistRecords: [], status })
    vi.mocked(sources.fetchNetworkQuality).mockResolvedValue({ networkQuality: { latencyMs: null, packetLoss: null, ipv4Supported: false, ipv6Supported: false, connectivityScore: 0 }, status })
    const response = await score('{"ip":"8.8.8.8"}')
    expect(response.status).toBe(200)
    const result = await response.json()
    expect(result.ip).toBe('8.8.8.8')
    expect(result.score.isUncertain).toBe(true)
    expect(sources.callIpapiCo).toHaveBeenCalledWith('8.8.8.8')
  })
})
