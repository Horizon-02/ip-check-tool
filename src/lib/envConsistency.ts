import type { ConsistencyCheck } from '../types/ipCheck'

// Public STUN servers — needed for WebRTC ICE candidate gathering.
// Reference: jason5ng32/MyIP (10.3k stars) uses 4 servers; we use 2 key ones.
const STUN_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
]

// Match both IPv4 and IPv6 addresses in ICE candidates
// Reference: MyIP's CANDIDATE_IP_RE
const CANDIDATE_IP_RE = /([0-9a-f]{1,4}(:[0-9a-f]{1,4}){7}|[0-9a-f]{0,4}(:[0-9a-f]{1,4}){0,6}::[0-9a-f]{0,4}|::[0-9a-f]{1,4}(:[0-9a-f]{1,4}){0,6}|[0-9]{1,3}(\.[0-9]{1,3}){3})/i

/**
 * Detect the real public IP via WebRTC STUN.
 * Only accepts server-reflexive (srflx) candidates — these prove the STUN
 * server responded with the client's public IP. Host candidates are ignored
 * because they only show local network IPs.
 *
 * Reference: jason5ng32/MyIP checkSTUNServer() — only srflx/prflx candidates
 */
export async function detectWebRtcIp(): Promise<string | null> {
  try {
    const pc = new RTCPeerConnection({ iceServers: STUN_SERVERS })
    return new Promise<string | null>((resolve) => {
      let settled = false
      const finish = (ip: string | null) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        pc.close()
        resolve(ip)
      }

      const timer = setTimeout(() => finish(null), 5000)

      pc.onicecandidate = (event) => {
        if (settled) return
        if (!event.candidate) { finish(null); return }
        const candidate = event.candidate.candidate
        // Candidate format: "candidate:... typ <type> ..."
        // Only srflx (server-reflexive) proves STUN worked.
        // prflx (peer-reflexive) can also contain the public IP.
        const parts = candidate.split(' ')
        const type = parts[7]
        if (type !== 'srflx' && type !== 'prflx') return

        const match = CANDIDATE_IP_RE.exec(candidate)
        if (match && match[0]) {
          clearTimeout(timer)
          finish(match[0])
        }
      }
      try {
        pc.createDataChannel('')
        pc.createOffer().then(offer => { if (!settled) return pc.setLocalDescription(offer) }).catch(() => finish(null))
      } catch { finish(null) }
    })
  } catch {
    return null
  }
}

/**
 * Compare the HTTPS exit seen by Cloudflare with the checked IP.
 * This request cannot observe the browser's DNS resolver or prove a DNS leak.
 */
export async function detectDnsConsistency(reportedIp: string): Promise<{ match: boolean | null; note: string }> {
  try {
    // Cloudflare's trace endpoint returns the IP of the TCP connection
    const resp = await fetch('https://cloudflare.com/cdn-cgi/trace', { signal: AbortSignal.timeout(5000) })
    if (!resp.ok) return { match: null, note: 'HTTPS exit comparison unavailable' }
    const text = await resp.text()
    const cfIp = /ip=([^\n]+)/.exec(text)?.[1]
    if (!cfIp) {
      return { match: null, note: 'Could not detect connection IP via Cloudflare trace' }
    }
    const match = cfIp === reportedIp
    return {
      match,
      note: match
        ? `Connection IP (${cfIp}) matches reported IP`
        : `HTTPS exit (${cfIp}) differs from checked IP (${reportedIp}); this does not establish a DNS leak`,
    }
  } catch {
    return { match: null, note: 'HTTPS exit comparison unavailable or timed out; DNS resolver was not measured' }
  }
}

/**
 * Collect browser-side signals for environment consistency checks.
 *
 * @param ipTimezone - The timezone reported by the IP geo database (optional).
 * @param ipLanguages - The expected / accept-language hint from IP data (optional).
 *
 * When `ipTimezone` or `ipLanguages` are supplied the returned object includes
 * the comparison result. Otherwise the match fields default to `false` so the
 * caller can reconcile after receiving geo data.
 */
export function collectBrowserSignals(
  ipTimezone?: string,
  ipLanguages?: string[],
): ConsistencyCheck {
  const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone
  const browserLangs: string[] =
    navigator.languages.length > 0
      ? Array.from(navigator.languages)
      : [navigator.language || 'en-US']

  return {
    timezoneMatch: ipTimezone
      ? normalizeTimezone(browserTz) === normalizeTimezone(ipTimezone)
      : null,
    timezoneExpected: ipTimezone ?? browserTz,
    timezoneActual: browserTz,

    languageMatch: ipLanguages
      ? arraysEqualIgnoringCase(browserLangs, ipLanguages)
      : null,
    languageExpected: ipLanguages ?? browserLangs,
    languageActual: browserLangs,

    dnsMatch: null,
    dnsNote: 'HTTPS exit comparison pending; DNS resolver is not measured',

    webrtcMatch: null,
    webrtcNote: 'WebRTC check pending; call detectWebRtcIp()',
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Normalise timezone strings for comparison (case-insensitive, strip spaces). */
function normalizeTimezone(tz: string): string {
  return tz.replace(/[\s_]/g, '').toLowerCase()
}

/** Compare two string arrays ignoring case (used for language tags). */
function arraysEqualIgnoringCase(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false
  return a.every((v, i) => v.toLowerCase() === b[i].toLowerCase())
}
