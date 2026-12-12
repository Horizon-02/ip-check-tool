import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const { default: worker } = await import(pathToFileURL(join(root, 'dist/_worker.js/index.js')));
const originalFetch = globalThis.fetch;
const OriginalDate = globalThis.Date;
const fixedTime = OriginalDate.parse('2026-12-12T12:00:00Z');
const queries = [];
let checks = 0;
globalThis.Date = class extends OriginalDate {
  constructor(...args) { super(...(args.length ? args : [fixedTime])); }
  static now() { return fixedTime; }
};
globalThis.fetch = async input => {
  const url = new URL(String(input));
  queries.push(url.hostname);
  if (url.hostname === 'ipapi.co') return Response.json({ country_name: 'Fixture', country_code: 'ZZ', timezone: 'UTC', asn: 'AS1' });
  if (url.hostname === 'ip-api.com') return Response.json({ status: 'success', country: 'Fixture', countryCode: 'ZZ', as: 'AS1 Fixture', proxy: false });
  if (url.hostname === 'dns.google') return Response.json({ Status: 3 });
  if (url.hostname === 'httpbin.org') return Response.json({ origin: '192.0.2.1' });
  throw new Error('Unexpected upstream request');
};
async function call(path, body) {
  queries.length = 0;
  const request = new Request('https://fixture.invalid' + path, { ...(body !== undefined ? { method: 'POST', body: JSON.stringify(body) } : {}), headers: { 'CF-Connecting-IP': '1.1.1.1' } });
  const result = await worker.fetch(request, { ASSETS: { fetch: async () => new Response('fixture') } }, { waitUntil() {} });
  return { status: result.status, body: await result.json(), queries: [...queries] };
}
try {
  for (const [body, code] of [[{ ip: '127.0.0.1' }, 'PRIVATE_IP'], [{ ip: 'invalid' }, 'INVALID_IP'], [[], 'INVALID_BODY']]) {
    const result = await call('/api/ip-check/score', body);
    assert.equal(result.status, 400);
    assert.equal(result.body.code, code);
    assert.deepEqual(result.queries, []);
    checks += 3;
  }
  const old = await call('/api/ip-check/score', { ip: '1.1.1.1' });
  assert.equal(old.status, 200);
  assert.equal(typeof old.body.score.totalScore, 'number');
  assert.equal(old.body.measurementSchema, undefined);
  const current = await call('/api/ip-check/score', { ip: '1.1.1.1', measurementSchema: 2 });
  assert.equal(current.status, 200);
  assert.equal(current.body.measurementSchema, 2);
  assert.equal(current.body.score.totalScore, null);
  assert.equal(current.body.score.riskLevel, 'uncertain');
  assert.equal(current.body.networkQuality.ipv4Supported, null);
  assert.equal(current.body.networkQuality.ipv6Supported, null);
  assert.equal(current.body.networkQuality.connectivityScore, null);
  assert.equal(current.body.networkQuality.measurementScope, 'not-measured');
  assert.deepEqual(current.body.score.breakdown.slice(0, -1), old.body.score.breakdown.slice(0, -1));
  assert.equal(current.body.score.breakdown.at(-1).score, null);
  assert.equal(current.queries.includes('httpbin.org'), false);
  const reputation = await call('/api/ip-check/reputation?ip=127.0.0.1');
  assert.equal(reputation.status, 400);
  assert.deepEqual(reputation.queries, []);
  checks += 16;
  console.log(JSON.stringify({ ok: true, checks, built_worker_executed: true, opt_in_schema: 2, legacy_supported: true, upstream_network: 'all requests stubbed' }));
} finally {
  globalThis.fetch = originalFetch;
  globalThis.Date = OriginalDate;
}
