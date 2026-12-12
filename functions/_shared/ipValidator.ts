// Cloudflare Workers compatible IP validation (no node:net dependency)

/**
 * Validate whether a string is a properly formatted IPv4 or IPv6 address.
 */
export function isValidIp(ip: string): boolean {
  if (!ip || typeof ip !== 'string') return false
  return isValidIPv4(ip) || isValidIPv6(ip)
}

function isValidIPv4(ip: string): boolean {
  const parts = ip.split('.')
  if (parts.length !== 4) return false
  return parts.every((part) => {
    const num = Number(part)
    return part === String(num) && num >= 0 && num <= 255
  })
}

function isValidIPv6(ip: string): boolean {
  return ipv6Words(ip) !== null
}

function ipv6Words(ip: string): number[] | null {
  // RFC 4291: eight words; one :: must stand for at least one word.
  let normalized = ip
  if (ip.includes('.')) {
    const split = ip.lastIndexOf(':')
    const v4 = ip.slice(split + 1)
    if (split < 0 || !isValidIPv4(v4)) return null
    const bytes = v4.split('.').map(Number)
    normalized = ip.slice(0, split + 1) + (bytes[0] * 256 + bytes[1]).toString(16)
      + ':' + (bytes[2] * 256 + bytes[3]).toString(16)
  }
  const halves = normalized.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const parts = [...left, ...right]
  if (!parts.every(word => /^[0-9a-f]{1,4}$/i.test(word))) return null
  if (halves.length === 1 && parts.length !== 8) return null
  if (halves.length === 2 && parts.length >= 8) return null
  return [...left, ...Array(8 - parts.length).fill('0'), ...right].map(word => parseInt(word, 16))
}

/**
 * Check whether an IP address is a public (routable) address.
 */
export function isPublicIp(ip: string): boolean {
  if (!isValidIp(ip)) return false

  // Unwrap IPv4-mapped IPv6
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7)
  }

  if (ip.includes(':')) {
    const words = ipv6Words(ip)!
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) {
      return isPublicIp([words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255].join('.'))
    }
    if (words.slice(0, 6).every(word => word === 0)) return false
    if ((words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xffc0) === 0xfec0) return false
    if ((words[0] & 0xfe00) === 0xfc00 || (words[0] & 0xff00) === 0xff00) return false
    if (words[0] === 0x2001 && words[1] === 0xdb8) return false
    return true
  }

  // IPv4 checks
  const parts = ip.split('.').map(Number)
  if (parts[0] === 0) return false
  if (parts[0] === 10) return false
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return false
  if (parts[0] === 127) return false
  if (parts[0] === 169 && parts[1] === 254) return false
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false
  if (parts[0] === 192 && parts[1] === 0 && parts[2] === 0) return false
  if (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) return false
  if (parts[0] === 192 && parts[1] === 88 && parts[2] === 99) return false
  if (parts[0] === 192 && parts[1] === 168) return false
  if (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) return false
  if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) return false
  if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) return false
  if (parts[0] >= 224 && parts[0] <= 239) return false
  if (parts[0] >= 240) return false
  if (parts[0] === 255 && parts[1] === 255 && parts[2] === 255 && parts[3] === 255) return false
  return true
}
