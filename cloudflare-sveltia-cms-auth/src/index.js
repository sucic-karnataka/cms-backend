/**
 * List of supported OAuth providers.
 */
const supportedProviders = ['github', 'gitlab'];

const STATE_TTL_SECONDS = 600;

const encodeBase64Url = (value) => {
  const bytes = typeof value === 'string' ? new TextEncoder().encode(value) : new Uint8Array(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};

const decodeBase64Url = (value) => {
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(base64);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
};

const importStateKey = (secret) => globalThis.crypto.subtle.importKey(
  'raw',
  new TextEncoder().encode(secret),
  { name: 'HMAC', hash: 'SHA-256' },
  false,
  ['sign', 'verify'],
);

const signState = async (payload, secret) => {
  const encodedPayload = encodeBase64Url(JSON.stringify(payload));
  const signature = await globalThis.crypto.subtle.sign(
    'HMAC',
    await importStateKey(secret),
    new TextEncoder().encode(encodedPayload),
  );
  return `${encodedPayload}.${encodeBase64Url(signature)}`;
};

const verifyState = async (state, secret) => {
  const [encodedPayload, encodedSignature, extra] = String(state || '').split('.');
  if (!encodedPayload || !encodedSignature || extra) return null;

  let signature;
  try {
    signature = decodeBase64Url(encodedSignature);
  } catch {
    return null;
  }

  const valid = await globalThis.crypto.subtle.verify(
    'HMAC',
    await importStateKey(secret),
    signature,
    new TextEncoder().encode(encodedPayload),
  );
  if (!valid) return null;

  try {
    const payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedPayload)));
    const age = Math.floor(Date.now() / 1000) - Number(payload.issuedAt);
    if (age < -60 || age > STATE_TTL_SECONDS) return null;
    return payload;
  } catch {
    return null;
  }
};

const allowedOriginForSite = (siteId, allowedDomains = '') => {
  const normalizedSiteId = String(siteId || '').trim().toLowerCase();
  if (!/^[a-z0-9.-]+$/.test(normalizedSiteId)) return null;

  const allowed = allowedDomains
    .split(',')
    .map((domain) => domain.trim().toLowerCase())
    .filter(Boolean);
  return allowed.includes(normalizedSiteId) ? `https://${normalizedSiteId}` : null;
};

const serializeForScript = (value) => JSON.stringify(value)
  .replaceAll('<', '\\u003c')
  .replaceAll('>', '\\u003e')
  .replaceAll('&', '\\u0026')
  .replaceAll('\u2028', '\\u2028')
  .replaceAll('\u2029', '\\u2029');

const escapeHTML = (value) => String(value || '')
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;')
  .replaceAll("'", '&#39;');

/**
 * Output HTML response that communicates with the window opener.
 * @param {object} args - Options.
 * @param {string} [args.provider] - Backend name, e.g. `github`.
 * @param {string} [args.token] - OAuth token.
 * @param {string} [args.error] - Error message when an OAuth token is not available.
 * @param {string} [args.errorCode] - Error code to be used to localize the error message in
 * Sveltia CMS.
 * @returns {Response} Response with HTML.
 */
const outputHTML = ({ provider = 'unknown', token, error, errorCode, targetOrigin }) => {
  const state = error ? 'error' : 'success';
  const content = error ? { provider, error, errorCode } : { provider, token };
  const message = `authorization:${provider}:${state}:${JSON.stringify(content)}`;
  const statusText = error ? escapeHTML(error) : 'Completing sign-in&hellip;';
  const scriptNonce = globalThis.crypto.randomUUID().replaceAll('-', '');

  return new Response(
    `
<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"></head>
<body><p>${statusText}</p><script nonce="${scriptNonce}">
        (() => {
          const targetOrigin = ${serializeForScript(targetOrigin || null)};
          const opener = window.opener;
          if (!opener || !targetOrigin) return;
          window.addEventListener('message', (event) => {
            if (event.source !== opener || event.origin !== targetOrigin) return;
            if (event.data !== 'authorizing:${provider}') return;
            opener.postMessage(${serializeForScript(message)}, targetOrigin);
            window.close();
          });
          opener.postMessage('authorizing:${provider}', targetOrigin);
        })();
      </script></body></html>
  `,
    {
      headers: {
        'Content-Type': 'text/html;charset=UTF-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${scriptNonce}'; base-uri 'none'; frame-ancestors 'none'`,
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        // Delete CSRF token
        'Set-Cookie': `csrf-token=deleted; HttpOnly; Max-Age=0; Path=/; SameSite=Lax; Secure`,
      },
    },
  );
};

/**
 * Handle the `auth` method, which is the first request in the authorization flow.
 * @param {Request} request - HTTP request.
 * @param {{ [key: string]: string }} env - Environment variables.
 * @returns {Promise<Response>} HTTP response.
 */
const handleAuth = async (request, env) => {
  const { url } = request;
  const { origin, searchParams } = new URL(url);
  const { provider, site_id: domain } = Object.fromEntries(searchParams);

  if (!provider || !supportedProviders.includes(provider)) {
    return outputHTML({
      error: 'Your Git backend is not supported by the authenticator.',
      errorCode: 'UNSUPPORTED_BACKEND',
    });
  }

  const {
    ALLOWED_DOMAINS,
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    GITHUB_HOSTNAME = 'github.com',
    GITHUB_SCOPE = 'public_repo read:user',
    GITLAB_CLIENT_ID,
    GITLAB_CLIENT_SECRET,
    GITLAB_HOSTNAME = 'gitlab.com',
    OAUTH_STATE_SECRET,
  } = env;

  const targetOrigin = allowedOriginForSite(domain, ALLOWED_DOMAINS);
  if (!targetOrigin) {
    return outputHTML({
      provider,
      error: 'Your domain is not allowed to use the authenticator.',
      errorCode: 'UNSUPPORTED_DOMAIN',
    });
  }

  if (!OAUTH_STATE_SECRET) {
    return outputHTML({
      provider,
      targetOrigin,
      error: 'OAuth state signing is not configured.',
      errorCode: 'MISCONFIGURED_STATE',
    });
  }

  const csrfToken = globalThis.crypto.randomUUID().replaceAll('-', '');
  const state = await signState({
    provider,
    targetOrigin,
    nonce: csrfToken,
    issuedAt: Math.floor(Date.now() / 1000),
  }, OAUTH_STATE_SECRET);
  let authURL = '';

  // GitHub
  if (provider === 'github') {
    if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
      return outputHTML({
        provider,
        targetOrigin,
        error: 'OAuth app client ID or secret is not configured.',
        errorCode: 'MISCONFIGURED_CLIENT',
      });
    }

    const params = new URLSearchParams({
      client_id: GITHUB_CLIENT_ID,
      redirect_uri: `${origin}/callback`,
      scope: GITHUB_SCOPE,
      state,
    });

    authURL = `https://${GITHUB_HOSTNAME}/login/oauth/authorize?${params.toString()}`;
  }

  // GitLab
  if (provider === 'gitlab') {
    if (!GITLAB_CLIENT_ID || !GITLAB_CLIENT_SECRET) {
      return outputHTML({
        provider,
        targetOrigin,
        error: 'OAuth app client ID or secret is not configured.',
        errorCode: 'MISCONFIGURED_CLIENT',
      });
    }

    const params = new URLSearchParams({
      client_id: GITLAB_CLIENT_ID,
      redirect_uri: `${origin}/callback`,
      response_type: 'code',
      scope: 'api',
      state,
    });

    authURL = `https://${GITLAB_HOSTNAME}/oauth/authorize?${params.toString()}`;
  }

  // Redirect to the authorization server
  return new Response('', {
    status: 302,
    headers: {
      Location: authURL,
      'Cache-Control': 'no-store',
      // Cookie expires in 10 minutes; Use `SameSite=Lax` to make sure the cookie is sent by the
      // browser after redirect
      'Set-Cookie':
        `csrf-token=${csrfToken}; ` +
        `HttpOnly; Path=/; Max-Age=600; SameSite=Lax; Secure`,
    },
  });
};

/**
 * Handle the `callback` method, which is the second request in the authorization flow.
 * @param {Request} request - HTTP request.
 * @param {{ [key: string]: string }} env - Environment variables.
 * @returns {Promise<Response>} HTTP response.
 */
const handleCallback = async (request, env) => {
  const { url, headers } = request;
  const { origin, searchParams } = new URL(url);
  const { code, state } = Object.fromEntries(searchParams);

  if (!code || !state) {
    return outputHTML({
      error: 'Failed to receive an authorization code. Please try again later.',
      errorCode: 'AUTH_CODE_REQUEST_FAILED',
    });
  }

  const {
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    GITHUB_HOSTNAME = 'github.com',
    GITLAB_CLIENT_ID,
    GITLAB_CLIENT_SECRET,
    GITLAB_HOSTNAME = 'gitlab.com',
    OAUTH_STATE_SECRET,
  } = env;

  if (!OAUTH_STATE_SECRET) {
    return outputHTML({
      error: 'OAuth state signing is not configured.',
      errorCode: 'MISCONFIGURED_STATE',
    });
  }

  const verifiedState = await verifyState(state, OAUTH_STATE_SECRET);
  if (!verifiedState) {
    return outputHTML({
      error: 'Invalid or expired OAuth state. Authentication flow aborted.',
      errorCode: 'INVALID_STATE',
    });
  }

  const { provider, targetOrigin, nonce } = verifiedState;
  const [, csrfToken] = headers.get('Cookie')?.match(/\bcsrf-token=([0-9a-f]{32})\b/) ?? [];
  if (
    !supportedProviders.includes(provider) ||
    allowedOriginForSite(new URL(targetOrigin).hostname, env.ALLOWED_DOMAINS) !== targetOrigin ||
    !csrfToken ||
    csrfToken !== nonce
  ) {
    return outputHTML({
      error: 'Potential CSRF attack detected. Authentication flow aborted.',
      errorCode: 'CSRF_DETECTED',
    });
  }

  let tokenURL = '';
  let requestBody = {};

  // GitHub
  if (provider === 'github') {
    if (!GITHUB_CLIENT_ID || !GITHUB_CLIENT_SECRET) {
      return outputHTML({
        provider,
        targetOrigin,
        error: 'OAuth app client ID or secret is not configured.',
        errorCode: 'MISCONFIGURED_CLIENT',
      });
    }

    tokenURL = `https://${GITHUB_HOSTNAME}/login/oauth/access_token`;
    requestBody = {
      code,
      client_id: GITHUB_CLIENT_ID,
      client_secret: GITHUB_CLIENT_SECRET,
      redirect_uri: `${origin}/callback`,
    };
  }

  if (provider === 'gitlab') {
    if (!GITLAB_CLIENT_ID || !GITLAB_CLIENT_SECRET) {
      return outputHTML({
        provider,
        targetOrigin,
        error: 'OAuth app client ID or secret is not configured.',
        errorCode: 'MISCONFIGURED_CLIENT',
      });
    }

    tokenURL = `https://${GITLAB_HOSTNAME}/oauth/token`;
    requestBody = {
      code,
      client_id: GITLAB_CLIENT_ID,
      client_secret: GITLAB_CLIENT_SECRET,
      grant_type: 'authorization_code',
      redirect_uri: `${origin}/callback`,
    };
  }

  let response;
  let token = '';
  let error = '';

  try {
    response = await fetch(tokenURL, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(requestBody),
    });
  } catch {
    // network error
  }

  if (!response) {
    return outputHTML({
      provider,
      targetOrigin,
      error: 'Failed to request an access token. Please try again later.',
      errorCode: 'TOKEN_REQUEST_FAILED',
    });
  }

  try {
    ({ access_token: token, error } = await response.json());
  } catch {
    return outputHTML({
      provider,
      targetOrigin,
      error: 'Server responded with malformed data. Please try again later.',
      errorCode: 'MALFORMED_RESPONSE',
    });
  }

  if (!response.ok || !token) {
    return outputHTML({
      provider,
      targetOrigin,
      error: error || 'Git provider did not return an access token.',
      errorCode: 'TOKEN_REQUEST_FAILED',
    });
  }

  return outputHTML({ provider, targetOrigin, token });
};

export default {
  /**
   * The main request handler.
   * @param {Request} request - HTTP request.
   * @param {{ [key: string]: string }} env - Environment variables.
   * @returns {Promise<Response>} HTTP response.
   * @see https://developers.cloudflare.com/workers/runtime-apis/fetch/
   * @see https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
   * @see https://docs.gitlab.com/ee/api/oauth2.html#authorization-code-flow
   */
  async fetch(request, env) {
    const { method, url } = request;
    const { pathname } = new URL(url);

    if (method === 'GET' && ['/auth', '/oauth/authorize'].includes(pathname)) {
      return handleAuth(request, env);
    }

    if (method === 'GET' && ['/callback', '/oauth/redirect'].includes(pathname)) {
      return handleCallback(request, env);
    }

    return new Response('', { status: 404 });
  },
};
