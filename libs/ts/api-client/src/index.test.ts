import assert from 'node:assert/strict';
import test from 'node:test';

import {
  BACKEND_PRESETS,
  buildGreetUrl,
  buildHealthUrl,
  fetchGreeting,
  fetchHealth,
  normalizeBaseUrl,
} from './index.js';

test('normalizeBaseUrl strips trailing slashes and whitespace', () => {
  assert.equal(normalizeBaseUrl('  http://localhost:3001///  '), 'http://localhost:3001');
});

test('buildHealthUrl and buildGreetUrl format endpoints properly', () => {
  assert.equal(buildHealthUrl('http://localhost:3001/'), 'http://localhost:3001/api/health');
  assert.equal(buildGreetUrl('http://localhost:8001/'), 'http://localhost:8001/api/greet');
  assert.equal(
    buildGreetUrl('http://localhost:8001', 'Bazel User'),
    'http://localhost:8001/api/greet?name=Bazel+User',
  );
});

test('BACKEND_PRESETS includes both Axum and FastAPI servers', () => {
  const ids = BACKEND_PRESETS.map((p) => p.id);
  assert.deepEqual(ids, ['axum', 'fastapi']);
});

test('fetchHealth parses JSON payload', async () => {
  const mockFetch = (async () =>
    new Response(
      JSON.stringify({ status: 'ok', backend: 'axum', language: 'rust' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    )) as unknown as typeof fetch;

  const health = await fetchHealth('http://localhost:3001', mockFetch);
  assert.equal(health.status, 'ok');
  assert.equal(health.backend, 'axum');
  assert.equal(health.language, 'rust');
});

test('fetchGreeting supports both GET and POST', async () => {
  const seen: Array<{ url: string; method: string; body?: string }> = [];
  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push({
      url: String(input),
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? init.body : undefined,
    });
    return new Response(
      JSON.stringify({
        message: 'Hello, Angular!',
        backend: 'fastapi',
        source: 'libs/python/greeter',
        name_length: 7,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }) as unknown as typeof fetch;

  const getRes = await fetchGreeting('http://localhost:8001', 'Angular', 'GET', mockFetch);
  assert.equal(getRes.name_length, 7);
  assert.equal(seen[0].url, 'http://localhost:8001/api/greet?name=Angular');
  assert.equal(seen[0].method, 'GET');

  const postRes = await fetchGreeting('http://localhost:8001', 'Angular', 'POST', mockFetch);
  assert.equal(postRes.backend, 'fastapi');
  assert.equal(seen[1].url, 'http://localhost:8001/api/greet');
  assert.equal(seen[1].method, 'POST');
  assert.equal(seen[1].body, JSON.stringify({ name: 'Angular' }));
});
