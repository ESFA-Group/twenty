import { createHash, generateKeyPairSync } from 'crypto';

import { sign } from 'jsonwebtoken';

import {
  CentralAuthService,
  getCentralAuthBinding,
  type CentralAuthTransaction,
} from './central-auth.service';

const ISSUER = 'https://identity.example.com/realms/staff';
const CLIENT_ID = 'crm';
const WORKSPACE_ID = '23226814-2665-4db4-bf05-4d4a396f42df';
const USER_ID = '62176983-b57b-401a-a6d2-79825d40d12a';
const SUBJECT = 'example-subject';

const CONFIG = {
  CENTRAL_AUTH_ISSUER: ISSUER,
  CENTRAL_AUTH_CLIENT_ID: CLIENT_ID,
  CENTRAL_AUTH_CLIENT_SECRET: 'example-secret',
  CENTRAL_AUTH_GROUP: '/crm',
  CENTRAL_AUTH_WORKSPACE_ID: WORKSPACE_ID,
  CENTRAL_AUTH_BINDINGS: JSON.stringify({ [SUBJECT]: USER_ID }),
  SERVER_URL: 'https://crm.example.com',
};

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
});
const otherKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;

const METADATA = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/authorize`,
  token_endpoint: `${ISSUER}/token`,
  jwks_uri: `${ISSUER}/jwks`,
  end_session_endpoint: `${ISSUER}/logout`,
  code_challenge_methods_supported: ['S256'],
  id_token_signing_alg_values_supported: ['RS256'],
};

describe('CentralAuthService', () => {
  let service: CentralAuthService;
  let fetchMock: jest.SpyInstance<
    ReturnType<typeof fetch>,
    Parameters<typeof fetch>
  >;
  let metadata: typeof METADATA;
  let idToken: string;
  let logoutResponse: Response;

  beforeEach(() => {
    jest.useRealTimers();
    jest.replaceProperty(process, 'env', { ...process.env, ...CONFIG });
    service = new CentralAuthService();
    metadata = { ...METADATA };
    logoutResponse = Response.redirect(`${CONFIG.SERVER_URL}/welcome`);
    fetchMock = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input) => {
        switch (String(input)) {
          case `${ISSUER}/.well-known/openid-configuration`:
            return Response.json(metadata);
          case METADATA.token_endpoint:
            return Response.json({
              access_token: 'example-access-token',
              token_type: 'Bearer',
              id_token: idToken,
            });
          case METADATA.jwks_uri:
            return Response.json({
              keys: [
                {
                  ...publicKey.export({ format: 'jwk' }),
                  kid: 'test-key',
                  use: 'sig',
                  alg: 'RS256',
                },
              ],
            });
          case METADATA.end_session_endpoint:
            return logoutResponse;
          default:
            throw new Error('Unexpected request');
        }
      });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  const issueIdToken = (
    transaction: CentralAuthTransaction,
    overrides: Record<string, unknown> = {},
    signingKey = privateKey,
  ) => {
    const now = Math.floor(Date.now() / 1000);

    return sign(
      {
        sub: SUBJECT,
        iss: ISSUER,
        aud: CLIENT_ID,
        azp: CLIENT_ID,
        sid: 'example-session',
        nonce: transaction.nonce,
        iat: now,
        exp: now + 300,
        email: 'staff@example.com',
        email_verified: true,
        groups: ['/crm'],
        ...overrides,
      },
      signingKey,
      { algorithm: 'RS256', keyid: 'test-key' },
    );
  };

  const callbackParams = (transaction: CentralAuthTransaction) =>
    new URLSearchParams({ code: 'example-code', state: transaction.state });

  it('creates a confidential authorization code request and resolves the explicitly bound user', async () => {
    const { url, transaction } = await service.start();
    const authorization = new URL(url);

    expect(authorization.origin + authorization.pathname).toBe(
      METADATA.authorization_endpoint,
    );
    expect(authorization.searchParams.get('response_type')).toBe('code');
    expect(authorization.searchParams.get('client_id')).toBe(CLIENT_ID);
    expect(authorization.searchParams.get('redirect_uri')).toBe(
      `${CONFIG.SERVER_URL}/auth/central/callback`,
    );
    expect(authorization.searchParams.get('state')).toBe(transaction.state);
    expect(authorization.searchParams.get('nonce')).toBe(transaction.nonce);
    expect(authorization.searchParams.get('code_challenge_method')).toBe(
      'S256',
    );
    expect(authorization.searchParams.get('code_challenge')).toBe(
      createHash('sha256').update(transaction.codeVerifier).digest('base64url'),
    );

    idToken = issueIdToken(transaction);

    await expect(
      service.finish(callbackParams(transaction), transaction),
    ).resolves.toEqual({
      subject: SUBJECT,
      userId: USER_ID,
      workspaceId: WORKSPACE_ID,
      email: 'staff@example.com',
      idToken,
    });

    const tokenRequest = fetchMock.mock.calls.find(
      ([input]) => String(input) === METADATA.token_endpoint,
    );
    const body = new URLSearchParams(String(tokenRequest?.[1]?.body));

    expect(body.get('code_verifier')).toBe(transaction.codeVerifier);
    expect(new Headers(tokenRequest?.[1]?.headers).get('authorization')).toBe(
      `Basic ${Buffer.from(`${CLIENT_ID}:example%2Dsecret`).toString('base64')}`,
    );
  });

  it('rejects a callback with incorrect state before exchanging the code', async () => {
    const { transaction } = await service.start();
    const params = callbackParams(transaction);

    params.set('state', 'incorrect-state');

    await expect(service.finish(params, transaction)).rejects.toThrow(
      'Central authentication failed',
    );
    expect(fetchMock.mock.calls.map(([input]) => String(input))).not.toContain(
      METADATA.token_endpoint,
    );
  });

  it.each<[string, Record<string, unknown>]>([
    ['issuer', { iss: 'https://other.example.com/realms/staff' }],
    ['audience', { aud: 'other-client' }],
    ['additional audience', { aud: [CLIENT_ID, 'other-client'] }],
    ['authorized party', { azp: 'other-client' }],
    ['missing session', { sid: undefined }],
    ['empty session', { sid: ' ' }],
    ['malformed session', { sid: 42 }],
    ['nonce', { nonce: 'incorrect-nonce' }],
    ['expiry', { exp: 1 }],
    ['issued at', { iat: 4_102_444_800 }],
    ['unverified email', { email_verified: false }],
    ['non-boolean email verification', { email_verified: 'true' }],
    ['empty email', { email: '' }],
    ['missing group', { groups: ['/other'] }],
    ['inexact group', { groups: ['/crm/other'] }],
    ['malformed groups', { groups: [1, '/crm'] }],
    ['unbound subject', { sub: 'other-subject' }],
  ])('rejects an ID token with invalid %s', async (_description, overrides) => {
    const { transaction } = await service.start();

    idToken = issueIdToken(transaction, overrides);

    await expect(
      service.finish(callbackParams(transaction), transaction),
    ).rejects.toThrow('Central authentication failed');
  });

  it('rejects an ID token signed with a different key', async () => {
    const { transaction } = await service.start();

    idToken = issueIdToken(transaction, {}, otherKey);

    await expect(
      service.finish(callbackParams(transaction), transaction),
    ).rejects.toThrow('Central authentication failed');
  });

  it.each([
    { issuer: 'https://other.example.com/realms/staff' },
    { code_challenge_methods_supported: ['plain'] },
    { authorization_endpoint: 'http://identity.example.com/authorize' },
    { token_endpoint: 'http://localhost:3001/token' },
    { end_session_endpoint: '' },
    { end_session_endpoint: 'https://other.example.com/logout' },
    { end_session_endpoint: 'https://user@identity.example.com/logout' },
    { end_session_endpoint: `${ISSUER}/logout#fragment` },
    { end_session_endpoint: `${ISSUER}/logout#` },
  ])('rejects invalid discovery metadata', async (overrides) => {
    metadata = { ...metadata, ...overrides };

    await expect(service.start()).rejects.toThrow(
      'Central authentication unavailable',
    );
  });

  it('ends the original session even after the ID token expires', async () => {
    const { transaction } = await service.start();

    idToken = issueIdToken(transaction, { exp: 1 });
    await expect(service.endSession(idToken)).resolves.toBeUndefined();

    const logoutRequest = fetchMock.mock.calls.find(
      ([input]) => String(input) === METADATA.end_session_endpoint,
    );

    expect(logoutRequest?.[1]).toMatchObject({
      method: 'POST',
      redirect: 'manual',
      signal: expect.any(AbortSignal),
    });
    expect(
      Object.fromEntries(new URLSearchParams(String(logoutRequest?.[1]?.body))),
    ).toEqual({
      client_id: CLIENT_ID,
      id_token_hint: idToken,
      post_logout_redirect_uri: `${CONFIG.SERVER_URL}/welcome`,
    });
    expect(new Headers(logoutRequest?.[1]?.headers).has('authorization')).toBe(
      false,
    );
    expect(new Headers(logoutRequest?.[1]?.headers).has('cookie')).toBe(false);
  });

  it.each([
    { iss: 'https://other.example.com/realms/staff' },
    { aud: 'other-client' },
    { aud: [CLIENT_ID, 'other-client'] },
    { azp: 'other-client' },
    { sid: undefined },
  ])(
    'does not send an ID token with unexpected session claims',
    async (overrides) => {
      const { transaction } = await service.start();

      fetchMock.mockClear();
      idToken = issueIdToken(transaction, overrides);

      await expect(service.endSession(idToken)).rejects.toThrow(
        'Central authentication logout failed',
      );
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each([
    { status: 200 },
    {
      status: 302,
      headers: { location: 'https://other.example.com/welcome' },
    },
    { status: 400 },
  ])('rejects unsuccessful logout responses', async (response) => {
    const { transaction } = await service.start();

    idToken = issueIdToken(transaction);
    logoutResponse = new Response(null, response);

    await expect(service.endSession(idToken)).rejects.toThrow(
      'Central authentication logout failed',
    );
  });

  it('disables the provider if required configuration is missing', async () => {
    delete process.env.CENTRAL_AUTH_CLIENT_SECRET;

    const disabledService = new CentralAuthService();

    expect(disabledService.enabled).toBe(false);
    expect(getCentralAuthBinding(SUBJECT)).toBeUndefined();
    await expect(disabledService.start()).rejects.toThrow(
      'Central authentication unavailable',
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    { CENTRAL_AUTH_ISSUER: 'http://identity.example.com' },
    { SERVER_URL: 'https://user:pass@crm.example.com' },
    { CENTRAL_AUTH_BINDINGS: '{invalid' },
    {
      CENTRAL_AUTH_BINDINGS: JSON.stringify({ staff: USER_ID, other: USER_ID }),
    },
    { CENTRAL_AUTH_BINDINGS: JSON.stringify({ [SUBJECT]: 'invalid-user-id' }) },
  ])('disables the provider if configuration is invalid', (overrides) => {
    Object.assign(process.env, overrides);

    expect(new CentralAuthService().enabled).toBe(false);
  });

  it('rechecks the current configuration when resolving a pending binding', () => {
    expect(getCentralAuthBinding(SUBJECT)).toEqual({
      userId: USER_ID,
      workspaceId: WORKSPACE_ID,
    });

    process.env.CENTRAL_AUTH_BINDINGS = '{}';

    expect(getCentralAuthBinding(SUBJECT)).toBeUndefined();
  });
});
