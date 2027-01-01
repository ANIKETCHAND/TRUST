import assert from 'node:assert/strict';

// Minimal localStorage + window mock before importing browser modules
const store = new Map<string, string>();
const mockLocalStorage = {
  getItem: (key: string) => store.get(key) ?? null,
  setItem: (key: string, value: string) => {
    store.set(key, String(value));
  },
  removeItem: (key: string) => {
    store.delete(key);
  },
  clear: () => {
    store.clear();
  },
};

(globalThis as Record<string, unknown>).window = {
  localStorage: mockLocalStorage,
};
(globalThis as Record<string, unknown>).localStorage = mockLocalStorage;

const { ENV } = await import('../src/config/env.ts');
const { tokenStorage } = await import('../src/utils/tokenStorage.ts');
const { api, apiClient, ApiError } = await import('../src/services/api.client.ts');

console.log('--- API CLIENT & TOKEN STORAGE RUNTIME TESTS ---');

// 1. ENV defaults are valid positive integers
assert.ok(ENV.POLL_INTERVAL_MS > 0, 'POLL_INTERVAL_MS must be positive');
assert.ok(ENV.TELEMETRY_REFRESH_MS > 0, 'TELEMETRY_REFRESH_MS must be positive');
assert.ok(ENV.REQUEST_TIMEOUT_MS > 0, 'REQUEST_TIMEOUT_MS must be positive');
console.log('PASS: ENV positive integer defaults verified.');

// 2. tokenStorage migrates legacy key to canonical key and deletes legacy key
store.clear();
store.set('agenttrust_token', 'legacy-jwt-123');
assert.equal(tokenStorage.get(), 'legacy-jwt-123');
assert.equal(store.get(ENV.TOKEN_STORAGE_KEY), 'legacy-jwt-123');
assert.equal(store.get('agenttrust_token'), undefined);
console.log('PASS: tokenStorage.get() migrates legacy key and removes it.');

// 3. tokenStorage.set() writes exclusively to canonical key and removes legacy keys
store.clear();
store.set('agenttrust_token', 'old-1');
store.set('access_token', 'old-2');
tokenStorage.set('new-canonical');
assert.equal(store.get(ENV.TOKEN_STORAGE_KEY), 'new-canonical');
assert.equal(store.get('agenttrust_token'), undefined);
assert.equal(store.get('access_token'), undefined);
console.log('PASS: tokenStorage.set() enforces canonical key only.');

// 4. tokenStorage.clear() removes canonical and legacy keys
store.set('agenttrust_token', 'stale');
store.set('access_token', 'stale2');
tokenStorage.clear();
assert.equal(store.size, 0);
console.log('PASS: tokenStorage.clear() wipes canonical and legacy keys.');

const originalFetch = globalThis.fetch;

try {
  // 5. api.login() MUST NOT attach a stale Authorization header
  tokenStorage.set('stale-expired-token');
  let capturedHeaders: Record<string, string> = {};
  globalThis.fetch = async (_input: RequestInfo | URL, init?: RequestInit) => {
    capturedHeaders = (init?.headers as Record<string, string>) || {};
    return new Response(JSON.stringify({ access_token: 'fresh-token' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  const loginRes = await api.login({ username: 'admin', password: 'secret' });
  assert.equal(loginRes.access_token, 'fresh-token');
  assert.equal(capturedHeaders.Authorization, undefined, 'login must not send stale Bearer token');
  assert.equal(tokenStorage.get(), 'fresh-token');
  console.log('PASS: api.login() omits stale Authorization header and stores fresh token.');

  // 6. FastAPI 422 array detail is formatted cleanly (no [object Object])
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        detail: [
          { loc: ['body', 'username'], msg: 'Field required', type: 'missing' },
          { loc: ['body', 'password'], msg: 'String too short', type: 'string_too_short' },
        ],
      }),
      { status: 422, headers: { 'Content-Type': 'application/json' } }
    );
  await assert.rejects(
    () => apiClient.post('/auth/login', {}),
    (err: unknown) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.statusCode, 422);
      assert.ok(!err.message.includes('[object Object]'), `Bad message: ${err.message}`);
      assert.ok(err.message.includes('Field required'));
      assert.ok(err.message.includes('String too short'));
      assert.ok(Array.isArray(err.details));
      return true;
    }
  );
  console.log('PASS: parseApiError() formats FastAPI 422 validation arrays cleanly.');

  // 7. 204 No Content does not throw JSON parse error
  globalThis.fetch = async () => new Response(null, { status: 204 });
  const emptyRes = await apiClient.delete('/agents/test-id');
  assert.equal(emptyRes, undefined);
  console.log('PASS: apiClient handles 204 No Content cleanly.');

  // 8. Non-DOMException AbortError from caller abort is NOT misreported as 408 timeout
  globalThis.fetch = async () => {
    const abortErr = new Error('The operation was aborted.');
    abortErr.name = 'AbortError';
    throw abortErr;
  };
  await assert.rejects(
    () => apiClient.get('/health'),
    (err: unknown) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.statusCode, 0);
      assert.equal(err.message, 'Request was aborted');
      return true;
    }
  );
  console.log('PASS: caller/external AbortError is distinct from timeout 408.');

  // 9. Query parameter encoding in listAgents
  let capturedUrl = '';
  globalThis.fetch = async (input: RequestInfo | URL) => {
    capturedUrl = String(input);
    return new Response(JSON.stringify([]), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  await api.listAgents('active&evil=1');
  assert.ok(capturedUrl.endsWith('/agents?status=active%26evil%3D1'), `Unexpected URL: ${capturedUrl}`);
  console.log('PASS: api.listAgents() URL-encodes query parameters.');

  // 10. Path segment encoding in getAgent
  await api.getAgent('a/b?c=1');
  assert.ok(capturedUrl.endsWith('/agents/a%2Fb%3Fc%3D1'), `Unexpected URL: ${capturedUrl}`);
  console.log('PASS: api.getAgent() URL-encodes path segments.');
} finally {
  globalThis.fetch = originalFetch;
}

console.log('ALL API CLIENT & TOKEN STORAGE TESTS PASSED SUCCESSFULLY!');
