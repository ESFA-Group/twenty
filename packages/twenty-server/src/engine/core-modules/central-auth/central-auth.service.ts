import { Injectable, UnauthorizedException } from '@nestjs/common';

import { decode } from 'jsonwebtoken';
import * as oauth from 'oauth4webapi';
import { AppPath } from 'twenty-shared/types';
import * as z from 'zod';

export type CentralAuthTransaction = {
  state: string;
  nonce: string;
  codeVerifier: string;
};

const CENTRAL_AUTH_CONFIG_SCHEMA = z.object({
  CENTRAL_AUTH_ISSUER: z.string().min(1),
  CENTRAL_AUTH_CLIENT_ID: z.string().min(1),
  CENTRAL_AUTH_CLIENT_SECRET: z.string().min(1),
  CENTRAL_AUTH_GROUP: z.string().min(1),
  CENTRAL_AUTH_WORKSPACE_ID: z.uuid(),
  CENTRAL_AUTH_BINDINGS: z.string().min(1),
  SERVER_URL: z.string().min(1),
});

const parseTrustedUrl = (value: string): URL => {
  const url = new URL(value);

  if (
    url.username ||
    url.password ||
    url.href.includes('#') ||
    (url.protocol !== 'https:' &&
      !(
        url.protocol === 'http:' &&
        ['localhost', '127.0.0.1'].includes(url.hostname)
      ))
  ) {
    throw new Error('Invalid central authentication URL');
  }

  return url;
};

const readConfiguration = () => {
  try {
    const config = CENTRAL_AUTH_CONFIG_SCHEMA.parse(process.env);
    const issuer = parseTrustedUrl(config.CENTRAL_AUTH_ISSUER);
    const server = parseTrustedUrl(config.SERVER_URL);
    const entries = Object.entries(
      z
        .record(z.string().min(1), z.uuid())
        .parse(JSON.parse(config.CENTRAL_AUTH_BINDINGS)),
    ).map(([subject, userId]) => [subject, userId.toLowerCase()] as const);

    if (
      issuer.search ||
      server.search ||
      entries.length === 0 ||
      new Set(entries.map(([, userId]) => userId)).size !== entries.length
    ) {
      return;
    }

    return {
      issuer,
      issuerIdentifier: config.CENTRAL_AUTH_ISSUER,
      client: {
        client_id: config.CENTRAL_AUTH_CLIENT_ID,
        id_token_signed_response_alg: 'RS256',
      } satisfies oauth.Client,
      clientSecret: config.CENTRAL_AUTH_CLIENT_SECRET,
      group: config.CENTRAL_AUTH_GROUP,
      workspaceId: config.CENTRAL_AUTH_WORKSPACE_ID.toLowerCase(),
      bindings: new Map(entries),
      redirectUri: new URL('/auth/central/callback', server).href,
      postLogoutRedirectUri: new URL(AppPath.SignInUp, server).href,
    };
  } catch {
    return;
  }
};

type CentralAuthConfiguration = NonNullable<
  ReturnType<typeof readConfiguration>
>;

const hasExpectedSessionClaims = (
  claims: { iss?: unknown; aud?: unknown; azp?: unknown; sid?: unknown },
  config: CentralAuthConfiguration,
): boolean =>
  claims.iss === config.issuerIdentifier &&
  (claims.aud === config.client.client_id ||
    (Array.isArray(claims.aud) &&
      claims.aud.length === 1 &&
      claims.aud[0] === config.client.client_id)) &&
  (claims.azp === undefined || claims.azp === config.client.client_id) &&
  typeof claims.sid === 'string' &&
  claims.sid.trim() !== '';

export const getCentralAuthBinding = (subject: string) => {
  const config = readConfiguration();
  const userId = config?.bindings.get(subject);

  if (config && userId) {
    return { userId, workspaceId: config.workspaceId };
  }
};

@Injectable()
export class CentralAuthService {
  private readonly config = readConfiguration();

  get enabled(): boolean {
    return this.config !== undefined;
  }

  async start(): Promise<{ url: string; transaction: CentralAuthTransaction }> {
    try {
      const config = this.getConfiguration();
      const { authorizationUrl } = await this.discover(config);
      const transaction = {
        state: oauth.generateRandomState(),
        nonce: oauth.generateRandomNonce(),
        codeVerifier: oauth.generateRandomCodeVerifier(),
      };

      authorizationUrl.searchParams.set('client_id', config.client.client_id);
      authorizationUrl.searchParams.set('redirect_uri', config.redirectUri);
      authorizationUrl.searchParams.set('response_type', 'code');
      authorizationUrl.searchParams.set('scope', 'openid email profile');
      authorizationUrl.searchParams.set('state', transaction.state);
      authorizationUrl.searchParams.set('nonce', transaction.nonce);
      authorizationUrl.searchParams.set('code_challenge_method', 'S256');
      authorizationUrl.searchParams.set(
        'code_challenge',
        await oauth.calculatePKCECodeChallenge(transaction.codeVerifier),
      );

      return { url: authorizationUrl.href, transaction };
    } catch {
      throw new UnauthorizedException('Central authentication unavailable');
    }
  }

  async finish(
    params: URLSearchParams,
    transaction: CentralAuthTransaction,
  ): Promise<{
    subject: string;
    userId: string;
    workspaceId: string;
    email: string;
    idToken: string;
  }> {
    try {
      if (
        !transaction.state ||
        !transaction.nonce ||
        !transaction.codeVerifier
      ) {
        throw new Error('Invalid central authentication transaction');
      }

      const config = this.getConfiguration();
      const { metadata } = await this.discover(config);

      const response = await oauth.authorizationCodeGrantRequest(
        metadata,
        config.client,
        oauth.ClientSecretBasic(config.clientSecret),
        oauth.validateAuthResponse(
          metadata,
          config.client,
          params,
          transaction.state,
        ),
        config.redirectUri,
        transaction.codeVerifier,
        this.requestOptions(config),
      );

      const tokens = await oauth.processAuthorizationCodeResponse(
        metadata,
        config.client,
        response,
        { expectedNonce: transaction.nonce, requireIdToken: true },
      );

      await oauth.validateApplicationLevelSignature(
        metadata,
        response,
        this.requestOptions(config),
      );

      const claims = oauth.getValidatedIdTokenClaims(tokens);
      const now = Math.floor(Date.now() / 1000);
      const userId = claims && config.bindings.get(claims.sub);

      if (
        !claims ||
        !userId ||
        !tokens.id_token ||
        !hasExpectedSessionClaims(claims, config) ||
        !Number.isFinite(claims.exp) ||
        !Number.isFinite(claims.iat) ||
        claims.exp <= now ||
        claims.iat > now + 30 ||
        claims.iat >= claims.exp ||
        typeof claims.email !== 'string' ||
        claims.email.trim() === '' ||
        claims.email_verified !== true ||
        !Array.isArray(claims.groups) ||
        !claims.groups.every((group) => typeof group === 'string') ||
        !claims.groups.includes(config.group)
      ) {
        throw new Error('Central identity rejected');
      }

      return {
        subject: claims.sub,
        userId,
        workspaceId: config.workspaceId,
        email: claims.email,
        idToken: tokens.id_token,
      };
    } catch {
      throw new UnauthorizedException('Central authentication failed');
    }
  }

  async endSession(idToken: string): Promise<void> {
    try {
      const config = this.getConfiguration();
      const claims = decode(idToken);

      // The previously validated token must still belong to the configured provider and client.
      if (
        !claims ||
        typeof claims === 'string' ||
        !hasExpectedSessionClaims(claims, config)
      ) {
        throw new Error('Invalid central authentication session');
      }

      const { endSessionUrl } = await this.discover(config);
      const response = await fetch(endSessionUrl, {
        method: 'POST',
        body: new URLSearchParams({
          client_id: config.client.client_id,
          id_token_hint: idToken,
          post_logout_redirect_uri: config.postLogoutRedirectUri,
        }),
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      });

      if (
        ![302, 303].includes(response.status) ||
        response.headers.get('location') !== config.postLogoutRedirectUri
      ) {
        throw new Error('Invalid central authentication logout response');
      }
    } catch {
      throw new Error('Central authentication logout failed');
    }
  }

  private getConfiguration(): CentralAuthConfiguration {
    if (!this.config) {
      throw new Error('Central authentication is disabled');
    }

    return this.config;
  }

  private requestOptions(config: CentralAuthConfiguration) {
    return {
      [oauth.allowInsecureRequests]: config.issuer.protocol === 'http:',
      signal: AbortSignal.timeout(10_000),
    };
  }

  private async discover(config: CentralAuthConfiguration) {
    const metadata = await oauth.processDiscoveryResponse(
      config.issuer,
      await oauth.discoveryRequest(config.issuer, this.requestOptions(config)),
    );

    if (
      metadata.issuer !== config.issuerIdentifier ||
      !metadata.authorization_endpoint ||
      !metadata.token_endpoint ||
      !metadata.jwks_uri ||
      typeof metadata.end_session_endpoint !== 'string' ||
      !metadata.end_session_endpoint ||
      !metadata.code_challenge_methods_supported?.includes('S256')
    ) {
      throw new Error('Invalid central authentication discovery');
    }

    for (const endpoint of [
      metadata.authorization_endpoint,
      metadata.token_endpoint,
      metadata.jwks_uri,
    ]) {
      const endpointUrl = parseTrustedUrl(endpoint);

      if (
        endpointUrl.protocol === 'http:' &&
        endpointUrl.origin !== config.issuer.origin
      ) {
        throw new Error('Invalid central authentication endpoint');
      }
    }

    const endSessionUrl = parseTrustedUrl(metadata.end_session_endpoint);

    if (endSessionUrl.origin !== config.issuer.origin) {
      throw new Error('Invalid central authentication logout endpoint');
    }

    return {
      metadata,
      authorizationUrl: new URL(metadata.authorization_endpoint),
      endSessionUrl,
    };
  }
}
