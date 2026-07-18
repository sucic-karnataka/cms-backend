import assert from 'node:assert/strict';
import test from 'node:test';

import worker from './index.js';

const env = {
  ALLOWED_DOMAINS: 'sucic-karnataka.org, admin-sucic-karnataka.pages.dev',
  GITHUB_CLIENT_ID: 'test-client-id',
  GITHUB_CLIENT_SECRET: 'test-client-secret',
  GITHUB_SCOPE: 'public_repo read:user',
  OAUTH_STATE_SECRET: 'test-only-state-secret-with-more-than-32-bytes',
};

test('rejects a site ID that is not explicitly allowed', async () => {
  const response = await worker.fetch(
    new Request('https://cms-auth.example/auth?provider=github&site_id=sucic-karnataka.github.io'),
    env,
  );

  assert.equal(response.status, 200);
  assert.match(await response.text(), /domain is not allowed/);
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
});

test('binds an allowed portal origin into signed OAuth state', async () => {
  const response = await worker.fetch(
    new Request('https://cms-auth.example/auth?provider=github&site_id=admin-sucic-karnataka.pages.dev'),
    env,
  );

  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('Location'));
  assert.equal(location.origin + location.pathname, 'https://github.com/login/oauth/authorize');
  assert.equal(location.searchParams.get('scope'), 'public_repo read:user');
  assert.match(location.searchParams.get('state'), /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  assert.match(response.headers.get('Set-Cookie'), /HttpOnly.*SameSite=Lax.*Secure/);
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
});

test('returns a token only to the origin verified by signed state', async () => {
  const startResponse = await worker.fetch(
    new Request('https://cms-auth.example/auth?provider=github&site_id=admin-sucic-karnataka.pages.dev'),
    env,
  );
  const state = new URL(startResponse.headers.get('Location')).searchParams.get('state');
  const cookie = startResponse.headers.get('Set-Cookie').split(';', 1)[0];

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ access_token: 'github-test-token' });
  try {
    const callbackResponse = await worker.fetch(
      new Request(`https://cms-auth.example/callback?code=test-code&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: cookie },
      }),
      env,
    );
    const html = await callbackResponse.text();

    assert.match(html, /https:\/\/admin-sucic-karnataka\.pages\.dev/);
    assert.match(html, /github-test-token/);
    assert.doesNotMatch(html, /postMessage\([^)]*,\s*['"]\*['"]/);
    assert.match(callbackResponse.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
