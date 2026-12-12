// Cloudflare Functions compatible data sources
// Uses DNS-over-HTTPS instead of node:dns for DNSBL lookups
import type { GeoLocation, AsnInfo, NetworkTypeInfo, ProxyDetection, AbuseRecord, BlacklistRecord, DataSourceInfo } from './types'

const TIMEOUT = 5000

// Env vars will be set per-request
let _env: any = {}

export function setEnv(env: any) { _env = env }

function ds(name: string, status: string, latencyMs: number, err?: string): DataSourceInfo {
  return { name, status, latencyMs, errorMessage: err ?? null }
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT) })
  if (!resp.ok) throw Object.assign(new Error(`HTTP ${resp.status}`), { status: resp.status })
  return resp.json() as Promise<T>
}

function failureStatus(error: any): string {
  if (error?.status === 429 || /\bHTTP 429\b/.test(error?.message ?? '')) return 'rate_limited'
  if (error?.name === 'AbortError' || error?.name === 'TimeoutError') return 'timeout'
  return 'error'
}

// ---- ipapi.co ----
export async function callIpapiCo(ip: string): Promise<{
  geo: GeoLocation; asn: AsnInfo; networkType: NetworkTypeInfo; proxyDetection: ProxyDetection; status: DataSourceInfo
}> {
  const start = Date.now()
  try {
    const data: any = await fetchJson(`https://ipapi.co/${ip}/json/`)
    const latency = Date.now() - start
    if (data.error) {
      const status = /rate.?limit/i.test(String(data.reason ?? '')) ? 'rate_limited' : 'error'
      return { geo: { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }, asn: { asn: '', asnOrg: '', isp: '', org: null }, networkType: { type: 'unknown', confidence: 0, source: 'ipapi.co' }, proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'ipapi.co', details: '' }, status: ds('ipapi.co', status, latency, status === 'rate_limited' ? 'Provider rate limit' : 'Provider error') }
    }
    const sec = data.security
    return {
      geo: { country: data.country_name ?? '', countryCode: data.country_code ?? '', region: data.region ?? '', city: data.city ?? '', latitude: data.latitude ?? null, longitude: data.longitude ?? null, timezone: data.timezone ?? '' },
      asn: { asn: data.asn ?? '', asnOrg: data.org ?? '', isp: data.isp ?? '', org: data.org ?? null },
      networkType: sec?.is_hosting ? { type: 'hosting', confidence: 80, source: 'ipapi.co' } : { type: 'unknown', confidence: 0, source: 'ipapi.co' },
      proxyDetection: { isVpn: sec?.is_vpn ?? false, isProxy: sec?.is_proxy ?? false, isTor: sec?.is_tor ?? false, isRelay: sec?.is_relay ?? false, isHosting: sec?.is_hosting ?? false, isResidentialProxy: false, confidence: sec ? 70 : 0, source: 'ipapi.co', details: sec ? `VPN:${sec.is_vpn} Proxy:${sec.is_proxy} Tor:${sec.is_tor} Hosting:${sec.is_hosting}` : '' },
      status: ds('ipapi.co', 'success', latency),
    }
  } catch (e: any) {
    const latency = Date.now() - start
    const status = failureStatus(e)
    return { geo: { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }, asn: { asn: '', asnOrg: '', isp: '', org: null }, networkType: { type: 'unknown', confidence: 0, source: 'ipapi.co' }, proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'ipapi.co', details: '' }, status: ds('ipapi.co', status, latency, status === 'rate_limited' ? 'HTTP 429' : status === 'timeout' ? 'Request timed out' : 'Request failed') }
  }
}

// ---- IPinfo ----
export async function callIpinfo(ip: string): Promise<{
  geo: GeoLocation; asn: AsnInfo; networkType: NetworkTypeInfo; proxyDetection: ProxyDetection; status: DataSourceInfo
} | null> {
  const key = _env.IPINFO_API_KEY
  if (!key) return null
  const start = Date.now()
  try {
    const data: any = await fetchJson(`https://ipinfo.io/${ip}?token=${key}`)
    const latency = Date.now() - start
    const [lat, lon] = (data.loc ?? '').split(',').map(Number)
    const asnMatch = data.org?.match(/^(AS\d+)\s+(.+)/)
    return {
      geo: { country: data.country ?? '', countryCode: data.country ?? '', region: data.region ?? '', city: data.city ?? '', latitude: lat || null, longitude: lon || null, timezone: data.timezone ?? '' },
      asn: { asn: asnMatch?.[1] ?? '', asnOrg: asnMatch?.[2] ?? data.org ?? '', isp: data.org ?? '', org: data.org ?? null },
      networkType: { type: 'unknown', confidence: 0, source: 'IPinfo' },
      proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'IPinfo', details: 'Free tier: no privacy data' },
      status: ds('IPinfo', 'success', latency),
    }
  } catch (e: any) {
    const latency = Date.now() - start
    return { geo: { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }, asn: { asn: '', asnOrg: '', isp: '', org: null }, networkType: { type: 'unknown', confidence: 0, source: 'IPinfo' }, proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'IPinfo', details: '' }, status: ds('IPinfo', 'error', latency, e.message) }
  }
}

// ---- AbuseIPDB ----
export async function callAbuseIPDB(ip: string): Promise<{
  abuseRecord: AbuseRecord | null; blacklistRecords: BlacklistRecord[]; status: DataSourceInfo
} | null> {
  const key = _env.ABUSEIPDB_API_KEY
  if (!key) return null
  const start = Date.now()
  try {
    const resp = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
      headers: { Key: key, Accept: 'application/json' }, signal: AbortSignal.timeout(TIMEOUT),
    })
    const latency = Date.now() - start
    if (!resp.ok) {
      return { abuseRecord: null, blacklistRecords: [], status: ds('AbuseIPDB', 'error', latency, `HTTP ${resp.status}`) }
    }
    const json: any = await resp.json()
    const record = json?.data
    if (Array.isArray(json?.errors) && json.errors.length > 0) {
      return { abuseRecord: null, blacklistRecords: [], status: ds('AbuseIPDB', 'error', latency, 'AbuseIPDB returned an error') }
    }
    if (!record || typeof record !== 'object' || Array.isArray(record)
      || !Number.isInteger(record.abuseConfidenceScore) || record.abuseConfidenceScore < 0 || record.abuseConfidenceScore > 100
      || !Number.isSafeInteger(record.totalReports) || record.totalReports < 0
      || (record.lastReportedAt !== undefined && record.lastReportedAt !== null && typeof record.lastReportedAt !== 'string')) {
      return { abuseRecord: null, blacklistRecords: [], status: ds('AbuseIPDB', 'error', latency, 'Invalid AbuseIPDB response') }
    }
    const abuseRecord: AbuseRecord = { confidenceScore: record.abuseConfidenceScore, totalReports: record.totalReports, lastReportedAt: record.lastReportedAt ?? null, categories: [], source: 'AbuseIPDB' }
    return { abuseRecord, blacklistRecords: [{ listed: record?.abuseConfidenceScore > 0, listName: 'AbuseIPDB', listType: 'abuse', source: 'AbuseIPDB' }], status: ds('AbuseIPDB', 'success', latency) }
  } catch (e: any) {
    const latency = Date.now() - start
    return { abuseRecord: null, blacklistRecords: [], status: ds('AbuseIPDB', 'error', latency, 'Request failed') }
  }
}

// ---- DNSBL via DNS-over-HTTPS ----
const DNSBL_LIST = [
  { name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org', type: 'spam' },
  { name: 'Barracuda', zone: 'b.barracudacentral.org', type: 'spam' },
  { name: 'SpamCop', zone: 'bl.spamcop.net', type: 'spam' },
  { name: 'SURBL (multi)', zone: 'multi.surbl.org', type: 'phishing' },
]
const TOR_EXIT_NODE_UNKNOWN: BlacklistRecord = {
  listed: null, listName: 'Tor Exit Node', listType: 'tor', source: 'DNSBL',
}

function reverseIp4(ip: string): string { return ip.split('.').reverse().join('.') }

function classifyDnsblAnswer(data: any, providerName: string): boolean | null {
  if (!data || !Number.isInteger(data.Status)) return null
  if (data.Status === 3) return false
  if (data.Status !== 0) return null
  if (data.Answer === undefined) return false
  if (!Array.isArray(data.Answer)) return null
  if (data.Answer.length === 0) return false

  const answers = data.Answer as Array<{ type?: unknown; data?: unknown }>
  if (answers.some(answer => answer.type !== 1 || typeof answer.data !== 'string')) return null
  const addresses = answers.map(answer => answer.data as string)
  if (addresses.some(address => !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(address)
    || address.split('.').some(octet => Number(octet) > 255))) return null

  // These provider return codes indicate resolver/query errors, not listings.
  if (providerName === 'Spamhaus ZEN' && addresses.some(address => address.startsWith('127.255.255.'))) return null
  if (providerName === 'SURBL (multi)' && addresses.includes('127.0.0.1')) return null

  return addresses.every(address => address.startsWith('127.')) ? true : null
}

export async function callDnsbl(ip: string): Promise<{
  blacklistRecords: BlacklistRecord[]; status: DataSourceInfo
}> {
  const start = Date.now()

  if (ip.includes(':')) {
    return { blacklistRecords: [{ ...TOR_EXIT_NODE_UNKNOWN }], status: ds('DNSBL', 'not_configured', Date.now() - start, 'IPv6 DNSBL checks are unsupported') }
  }

  const reversed = reverseIp4(ip)
  const lookups = DNSBL_LIST.map(async (provider): Promise<BlacklistRecord> => {
    const url = `https://dns.google/resolve?name=${reversed}.${provider.zone}&type=A`
    try {
      const data: any = await fetchJson(url)
      return { listed: classifyDnsblAnswer(data, provider.name), listName: provider.name, listType: provider.type, source: 'DNSBL' }
    } catch {
      return { listed: null, listName: provider.name, listType: provider.type, source: 'DNSBL' }
    }
  })
  const results = [...await Promise.all(lookups), { ...TOR_EXIT_NODE_UNKNOWN }]
  const latency = Date.now() - start
  const unknownCount = results.filter(record => record.listed === null).length
  const status = unknownCount > 0
    ? ds('DNSBL', 'error', latency, `${unknownCount}/${results.length} checks incomplete`)
    : ds('DNSBL', 'success', latency)
  return { blacklistRecords: results, status }
}

// ---- ip-api.com — free tier, no key, 45 req/min — fallback for ipapi.co ----
export async function callIpApiCom(ip: string): Promise<{
  geo: GeoLocation; asn: AsnInfo; networkType: NetworkTypeInfo; proxyDetection: ProxyDetection; status: DataSourceInfo
}> {
  const start = Date.now()
  try {
    const data: any = await fetchJson(`http://ip-api.com/json/${ip}?fields=status,message,country,countryCode,region,city,lat,lon,timezone,as,org,isp,proxy,hosting,mobile,query`)
    const latency = Date.now() - start
    if (data.status !== 'success') {
      return { geo: { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }, asn: { asn: '', asnOrg: '', isp: '', org: null }, networkType: { type: 'unknown', confidence: 0, source: 'ip-api.com' }, proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'ip-api.com', details: '' }, status: ds('ip-api.com', 'error', latency, data.message) }
    }
    const asnMatch = data.as?.match(/^(AS\d+)\s+(.+)/)
    let ntType = 'unknown'; let ntConf = 0
    if (data.hosting) { ntType = 'hosting'; ntConf = 60 }
    else if (data.mobile) { ntType = 'mobile'; ntConf = 60 }
    return {
      geo: { country: data.country ?? '', countryCode: data.countryCode ?? '', region: data.region ?? '', city: data.city ?? '', latitude: data.lat ?? null, longitude: data.lon ?? null, timezone: data.timezone ?? '' },
      asn: { asn: asnMatch?.[1] ?? data.as ?? '', asnOrg: asnMatch?.[2] ?? data.org ?? '', isp: data.isp ?? '', org: data.org ?? null },
      networkType: { type: ntType as any, confidence: ntConf, source: 'ip-api.com' },
      proxyDetection: { isVpn: false, isProxy: data.proxy ?? false, isTor: false, isRelay: false, isHosting: data.hosting ?? false, isResidentialProxy: false, confidence: (data.proxy || data.hosting) ? 60 : 0, source: 'ip-api.com', details: `Proxy:${data.proxy} Hosting:${data.hosting}` },
      status: ds('ip-api.com', 'success', latency),
    }
  } catch (e: any) {
    const latency = Date.now() - start
    return { geo: { country: '', countryCode: '', region: '', city: '', latitude: null, longitude: null, timezone: '' }, asn: { asn: '', asnOrg: '', isp: '', org: null }, networkType: { type: 'unknown', confidence: 0, source: 'ip-api.com' }, proxyDetection: { isVpn: false, isProxy: false, isTor: false, isRelay: false, isHosting: false, isResidentialProxy: false, confidence: 0, source: 'ip-api.com', details: '' }, status: ds('ip-api.com', 'error', latency, e.message) }
  }
}

// ---- Network quality ----
export async function fetchNetworkQuality(visitorEvidence = false): Promise<{
  networkQuality: { latencyMs: number | null; packetLoss: number | null; ipv4Supported: boolean | null; ipv6Supported: boolean | null; connectivityScore: number | null; measurementScope?: string }; status: DataSourceInfo
}> {
  if (visitorEvidence) return {
    networkQuality: { latencyMs: null, packetLoss: null, ipv4Supported: null, ipv6Supported: null, connectivityScore: null, measurementScope: 'not-measured' },
    status: ds('Network', 'not_configured', 0, 'Target IP network quality cannot be inferred from a server HTTP request'),
  }
  const start = Date.now()
  let latencyMs: number | null = null
  try {
    const t0 = Date.now()
    const response = await fetch('https://httpbin.org/ip', { signal: AbortSignal.timeout(TIMEOUT) })
    if (!response.ok) throw new Error('Network measurement endpoint failed')
    latencyMs = Date.now() - t0
  } catch { latencyMs = null }
  const latency = Date.now() - start
  return {
    networkQuality: { latencyMs, packetLoss: null, ipv4Supported: true, ipv6Supported: false, connectivityScore: latencyMs ? (latencyMs < 200 ? 10 : latencyMs < 500 ? 7 : 4) : 0 },
    status: ds('Network', latencyMs ? 'success' : 'error', latency),
  }
}
