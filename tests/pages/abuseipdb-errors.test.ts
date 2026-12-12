import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { callAbuseIPDB, setEnv } from '../../functions/_shared/dataSources'


const API_KEY = 'synthetic-abuseipdb-key'

function response(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

async function queryPages(body: unknown, status = 200) {
  vi.stubGlobal('fetch', vi.fn().mockImplementation(async () => response(body, status)))
  const pages = await callAbuseIPDB('8.8.8.8')
  return { pages }
}

function expectErrorResult(result: Awaited<ReturnType<typeof queryPages>>) {
  expect(result.pages?.abuseRecord).toBeNull()
  expect(result.pages?.blacklistRecords).toEqual([])
  expect(result.pages?.status.status).toBe('error')
  expect(JSON.stringify(result)).not.toContain(API_KEY)
}

describe('AbuseIPDB response validation', () => {
  beforeEach(() => {
    setEnv({ ABUSEIPDB_API_KEY: API_KEY })
    vi.stubEnv('ABUSEIPDB_API_KEY', API_KEY)
  })

  afterEach(() => {
    setEnv({})
    vi.unstubAllEnvs()
    vi.unstubAllGlobals()
    vi.clearAllMocks()
  })

  for (const status of [401, 429, 500]) {
    it(`treats HTTP ${status} as an AbuseIPDB error`, async () => {
      expectErrorResult(await queryPages({ data: { abuseConfidenceScore: 0, totalReports: 0 } }, status))
    })
  }

  it('treats an API error envelope as an error even on HTTP 200', async () => {
    expectErrorResult(await queryPages({ errors: [{ detail: `invalid key ${API_KEY}` }] }))
  })

  for (const body of [
    null,
    {},
    { data: null },
    { data: [] },
    { data: { totalReports: 0 } },
    { data: { abuseConfidenceScore: 0 } },
    { data: { abuseConfidenceScore: '0', totalReports: 0 } },
    { data: { abuseConfidenceScore: 101, totalReports: 0 } },
    { data: { abuseConfidenceScore: 0, totalReports: -1 } },
    { data: { abuseConfidenceScore: 0, totalReports: 0, lastReportedAt: 123 } },
  ]) {
    it(`rejects malformed AbuseIPDB data ${JSON.stringify(body)}`, async () => {
      expectErrorResult(await queryPages(body))
    })
  }

  it('accepts a valid explicit zero result', async () => {
    const result = await queryPages({ data: { abuseConfidenceScore: 0, totalReports: 0, lastReportedAt: null } })
    expect(result.pages?.status.status).toBe('success')
    expect(result.pages?.abuseRecord).toMatchObject({ confidenceScore: 0, totalReports: 0, lastReportedAt: null })
    expect(result.pages?.blacklistRecords).toMatchObject([{ listed: false }])
  })

  it('accepts a valid positive result', async () => {
    const result = await queryPages({ data: { abuseConfidenceScore: 42, totalReports: 7, lastReportedAt: '2026-01-02T03:04:05+00:00' } })
    expect(result.pages?.status.status).toBe('success')
    expect(result.pages?.abuseRecord).toMatchObject({ confidenceScore: 42, totalReports: 7 })
    expect(result.pages?.blacklistRecords).toMatchObject([{ listed: true }])
  })
})
