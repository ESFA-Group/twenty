import { Test } from '@nestjs/testing';
import { getRepositoryToken } from '@nestjs/typeorm';

import { type Request, type Response } from 'express';
import { WorkspaceActivationStatus } from 'twenty-shared/workspace';

import { LoginTokenService } from 'src/engine/core-modules/auth/token/services/login-token.service';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { assertCentralAuthLoginAccessOrThrow } from 'src/engine/core-modules/central-auth/assert-central-auth-login-access-or-throw.util';
import { CentralAuthSessionService } from 'src/engine/core-modules/central-auth/central-auth-session.service';
import { CentralAuthController } from 'src/engine/core-modules/central-auth/central-auth.controller';
import { CentralAuthService } from 'src/engine/core-modules/central-auth/central-auth.service';
import { WorkspaceDomainsService } from 'src/engine/core-modules/domain/workspace-domains/services/workspace-domains.service';
import { ThrottlerService } from 'src/engine/core-modules/throttler/throttler.service';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { UserWorkspaceEntity } from 'src/engine/core-modules/user-workspace/user-workspace.entity';
import { UserEntity } from 'src/engine/core-modules/user/user.entity';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';

const WORKSPACE_ID = '23226814-2665-4db4-bf05-4d4a396f42df';
const USER_ID = '62176983-b57b-401a-a6d2-79825d40d12a';
const SUBJECT = 'test-subject';
const SERVER_URL = 'https://crm.example.com';
const EMAIL = 'member@example.com';

const USER = {
  id: USER_ID,
  email: EMAIL,
  disabled: false,
  isEmailVerified: true,
};
const WORKSPACE = {
  id: WORKSPACE_ID,
  activationStatus: WorkspaceActivationStatus.ACTIVE,
};
const IDENTITY = {
  idToken: 'provider-id-token',
  subject: SUBJECT,
  userId: USER_ID,
  workspaceId: WORKSPACE_ID,
  email: EMAIL.toUpperCase(),
};

describe('CentralAuthController', () => {
  let controller: CentralAuthController;
  const cache = new Map<string, unknown>();
  const transaction = {
    state: 'state',
    nonce: 'nonce',
    codeVerifier: 'verifier',
  };
  const centralAuthService = {
    enabled: true,
    start: jest.fn(),
    finish: jest.fn(),
  };
  const userRepository = { findOneBy: jest.fn() };
  const centralAuthSessionService = { prepare: jest.fn() };
  const workspaceRepository = { findOneBy: jest.fn() };
  const userWorkspaceRepository = { findOneBy: jest.fn() };
  const loginTokenService = { generateLoginToken: jest.fn() };
  const response = {
    cookie: jest.fn(),
    clearCookie: jest.fn(),
    redirect: jest.fn(),
  };

  const browserRequest = (cookie?: string) =>
    ({
      headers: { cookie },
      originalUrl: '/auth/central/callback?state=state&code=code',
      ip: '127.0.0.1',
    }) as Request;

  beforeEach(async () => {
    jest.clearAllMocks();
    jest.replaceProperty(process, 'env', {
      ...process.env,
      CENTRAL_AUTH_ISSUER: 'https://identity.example.com/realms/staff',
      CENTRAL_AUTH_CLIENT_ID: 'crm',
      CENTRAL_AUTH_CLIENT_SECRET: 'example-secret',
      CENTRAL_AUTH_GROUP: '/crm',
      CENTRAL_AUTH_WORKSPACE_ID: WORKSPACE_ID,
      CENTRAL_AUTH_BINDINGS: JSON.stringify({ [SUBJECT]: USER_ID }),
      SERVER_URL,
    });

    cache.clear();
    centralAuthService.enabled = true;
    centralAuthService.start.mockResolvedValue({
      url: 'https://identity.example.com/authorize',
      transaction,
    });
    centralAuthService.finish.mockResolvedValue(IDENTITY);
    userRepository.findOneBy.mockResolvedValue(USER);
    workspaceRepository.findOneBy.mockResolvedValue(WORKSPACE);
    userWorkspaceRepository.findOneBy.mockResolvedValue({ userId: USER_ID });
    loginTokenService.generateLoginToken.mockResolvedValue({
      token: 'test-login-token',
    });

    const module = await Test.createTestingModule({
      providers: [
        CentralAuthController,
        { provide: CentralAuthService, useValue: centralAuthService },
        {
          provide: CentralAuthSessionService,
          useValue: centralAuthSessionService,
        },
        { provide: TwentyConfigService, useValue: { get: () => SERVER_URL } },
        { provide: LoginTokenService, useValue: loginTokenService },
        {
          provide: WorkspaceDomainsService,
          useValue: {
            buildWorkspaceURL: ({
              pathname,
              hash,
            }: {
              pathname: string;
              hash: string;
            }) => {
              const url = new URL(pathname, SERVER_URL);

              url.hash = hash;

              return url;
            },
          },
        },
        {
          provide: ThrottlerService,
          useValue: { tokenBucketThrottleOrThrow: jest.fn() },
        },
        {
          provide: CacheStorageNamespace.EngineAuthSession,
          useValue: {
            get: (key: string) => cache.get(key),
            set: (key: string, value: unknown) => cache.set(key, value),
            del: (key: string) => cache.delete(key),
            setIfAbsent: (key: string, value: unknown) => {
              if (cache.has(key)) {
                return false;
              }

              cache.set(key, value);

              return true;
            },
          },
        },
        { provide: getRepositoryToken(UserEntity), useValue: userRepository },
        {
          provide: getRepositoryToken(WorkspaceEntity),
          useValue: workspaceRepository,
        },
        {
          provide: getRepositoryToken(UserWorkspaceEntity),
          useValue: userWorkspaceRepository,
        },
      ],
    }).compile();

    controller = module.get(CentralAuthController);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  const startLogin = async () => {
    await controller.login(browserRequest(), response as unknown as Response);

    const [cookieName, browserId] = response.cookie.mock.calls[0];

    return browserRequest(`${cookieName}=${browserId}`);
  };

  const completeLogin = (request: Request) =>
    controller.callback(request, response as unknown as Response);

  it('creates a native login token for the existing bound member', async () => {
    const request = await startLogin();

    expect(response.cookie).toHaveBeenCalledWith(
      '__Host-twenty-central-auth',
      expect.any(String),
      expect.objectContaining({
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
      }),
    );

    await completeLogin(request);

    expect(centralAuthService.finish).toHaveBeenCalledWith(
      new URLSearchParams('state=state&code=code'),
      transaction,
    );
    expect(loginTokenService.generateLoginToken).toHaveBeenCalledWith(
      EMAIL,
      WORKSPACE_ID,
      AuthProviderEnum.CentralAuth,
      { centralAuthIdentity: { subject: SUBJECT, userId: USER_ID } },
    );
    expect(centralAuthSessionService.prepare).toHaveBeenCalledWith(
      { token: 'test-login-token' },
      IDENTITY.idToken,
    );
    expect(response.redirect).toHaveBeenLastCalledWith(
      `${SERVER_URL}/verify#loginToken=test-login-token`,
    );
    expect(response.clearCookie).toHaveBeenCalled();
  });

  it('requires fresh credentials after a failed provider logout until login succeeds', async () => {
    const cookie = 'twenty-central-reauth=1';

    await controller.login(
      browserRequest(cookie),
      response as unknown as Response,
    );

    expect(response.redirect).toHaveBeenCalledWith(
      'https://identity.example.com/authorize?prompt=login',
    );
    expect(response.clearCookie).not.toHaveBeenCalled();

    const [cookieName, browserId] = response.cookie.mock.calls[0];

    await completeLogin(
      browserRequest(`${cookie}; ${cookieName}=${browserId}`),
    );

    expect(response.clearCookie).toHaveBeenCalledWith(
      'twenty-central-reauth',
      expect.objectContaining({ httpOnly: true, secure: true, path: '/' }),
    );
  });

  it('rejects concurrent callback replay', async () => {
    const request = await startLogin();
    const outcomes = await Promise.allSettled([
      completeLogin(request),
      completeLogin(request),
    ]);

    expect(outcomes.map(({ status }) => status).sort()).toEqual([
      'fulfilled',
      'rejected',
    ]);
    expect(centralAuthService.finish).toHaveBeenCalledTimes(1);
    expect(loginTokenService.generateLoginToken).toHaveBeenCalledTimes(1);
  });

  it('rejects a callback from a browser without the transaction cookie', async () => {
    await startLogin();

    await expect(completeLogin(browserRequest())).rejects.toThrow(
      'Central authentication failed',
    );
    expect(centralAuthService.finish).not.toHaveBeenCalled();
  });

  it('rejects a missing member', async () => {
    userWorkspaceRepository.findOneBy.mockResolvedValue(null);

    await expect(completeLogin(await startLogin())).rejects.toThrow(
      'Central authentication failed',
    );
    expect(loginTokenService.generateLoginToken).not.toHaveBeenCalled();
  });

  it.each([
    { ...USER, disabled: true },
    { ...USER, isEmailVerified: false },
    { ...USER, email: 'different@example.com' },
    { ...USER, id: 'another-user' },
    null,
  ])('rejects an unavailable or mismatched user', async (user) => {
    userRepository.findOneBy.mockResolvedValue(user);

    await expect(completeLogin(await startLogin())).rejects.toThrow(
      'Central authentication failed',
    );
    expect(loginTokenService.generateLoginToken).not.toHaveBeenCalled();
  });

  it('rejects an inactive workspace', async () => {
    workspaceRepository.findOneBy.mockResolvedValue({
      ...WORKSPACE,
      activationStatus: WorkspaceActivationStatus.INACTIVE,
    });

    await expect(completeLogin(await startLogin())).rejects.toThrow(
      'Central authentication failed',
    );
    expect(loginTokenService.generateLoginToken).not.toHaveBeenCalled();
  });

  it('reports disabled configuration and rejects login', async () => {
    centralAuthService.enabled = false;

    expect(controller.getConfig()).toEqual({ enabled: false });
    await expect(startLogin()).rejects.toThrow('Not Found');
    expect(centralAuthService.start).not.toHaveBeenCalled();
  });

  it('rechecks the subject binding and exact native user at token redemption', () => {
    const loginToken = {
      sub: EMAIL,
      authProvider: AuthProviderEnum.CentralAuth,
      centralAuthIdentity: { subject: SUBJECT, userId: USER_ID },
      workspaceId: WORKSPACE_ID,
    };
    const input = {
      loginToken,
      user: USER,
      workspace: WORKSPACE,
    };

    expect(() => assertCentralAuthLoginAccessOrThrow(input)).not.toThrow();
    expect(() =>
      assertCentralAuthLoginAccessOrThrow({
        ...input,
        user: { ...USER, deletedAt: new Date(0) },
      }),
    ).toThrow();

    process.env.CENTRAL_AUTH_BINDINGS = '{}';

    expect(() => assertCentralAuthLoginAccessOrThrow(input)).toThrow();
    expect(() =>
      assertCentralAuthLoginAccessOrThrow({
        ...input,
        loginToken: {
          ...loginToken,
          authProvider: AuthProviderEnum.Password,
        },
      }),
    ).not.toThrow();
  });
});
