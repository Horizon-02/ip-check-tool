import { callIpapiCo, callIpinfo, callIpApiCom, callAbuseIPDB, callDnsbl, fetchNetworkQuality } from '../../_shared/dataSources'
import { calculateScore } from '../../_shared/scoreEngine'
import { isValidIp, isPublicIp } from '../../_shared/ipValidator'
import type { DataSourceInfo } from '../../_shared/types'

export const onRequestPost = async (ctx: { request: Request }): Promise<Response> => {
  let ip: string
  let clientConsistency: any = null
  let measurementSchema = 1
  try {
    const body: any = await ctx.request.json()
    if (!body || typeof body !== 'object' || Array.isArray(body)
      || (body.ip != null && typeof body.ip !== 'string')) {
      return new Response(JSON.stringify({ error: 'Invalid request body.', code: 'INVALID_BODY', details: null }),
        { status: 400, headers: { 'Content-Type': 'application/json' } })
    }
    ip = body?.ip?.trim() || ctx.request.headers.get('CF-Connecting-IP') || '127.0.0.1'
    clientConsistency = body?.consistency ?? null
    measurementSchema = body.measurementSchema === 2 ? 2 : 1
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON body.', code: 'INVALID_BODY', details: null }),
      { status: 400, headers: { 'Content-Type': 'application/json' } })
  }

  if (!isValidIp(ip)) {
    return new Response(JSON.stringify({ error: 'Invalid IP address provided.', code: 'INVALID_IP', details: `"${ip}" is not a valid IPv4 or IPv6 address.` }), { status: 400, headers: { 'Content-Type': 'application/json' } })
  }
  if (!isPublicIp(ip)) {
    return new Response(JSON.stringify({ error: 'Only public IP addresses can be checked.', code: 'PRIVATE_IP', details: `"${ip}" is a private, reserved, or non-routable address.` }), { status: 400, headers: { 'Content-Type': 'application/json' } })
  }

  const [ipapi, ipinfo, ipapicom, abuse, dnsbl, network] = await Promise.all([
    callIpapiCo(ip), callIpinfo(ip), callIpApiCom(ip), callAbuseIPDB(ip), callDnsbl(ip), fetchNetworkQuality(measurementSchema === 2),
  ])

  const dataSources: DataSourceInfo[] = [ipapi.status, ipapicom.status, network.status, dnsbl.status]
  if (ipinfo) dataSources.unshift(ipinfo.status)
  if (abuse) dataSources.unshift(abuse.status)

  // Merge geo: prefer IPinfo > ipapi > ip-api.com
  const geo = ipinfo?.geo?.country ? ipinfo.geo : (ipapi.geo.country ? ipapi.geo : ipapicom.geo)
  const asn = ipinfo?.asn?.asn || ipinfo?.asn?.asnOrg ? ipinfo.asn : (ipapi.asn.asn ? ipapi.asn : ipapicom.asn)
  const networkType = ipapi.networkType.type !== 'unknown' ? ipapi.networkType : (ipapicom.networkType.type !== 'unknown' ? ipapicom.networkType : (ipinfo?.networkType ?? { type: 'unknown', confidence: 0, source: '' }))

  const checkResult = {
    ...(measurementSchema === 2 ? { measurementSchema: 2 } : {}),
    ip, geo, asn, networkType,
    proxyDetection: ipapi.proxyDetection,
    abuseRecord: abuse?.abuseRecord ?? null,
    blacklistRecords: dnsbl.blacklistRecords,
    consistency: clientConsistency,
    networkQuality: network.networkQuality,
    dataSources,
    checkedAt: new Date().toISOString(),
  }

  const score = calculateScore(checkResult)

  return new Response(JSON.stringify({ ...checkResult, score }), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=30' },
  })
}
