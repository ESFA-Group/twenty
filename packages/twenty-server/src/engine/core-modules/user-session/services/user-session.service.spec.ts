import { Test } from '@nestjs/testing';
import { getRepositoryToken } from '@nestjs/typeorm';

import { type Request } from 'express';

import { AppTokenEntity } from 'src/engine/core-modules/app-token/app-token.entity';
import { JwtTokenTypeEnum } from 'src/engine/core-modules/auth/types/jwt-token-type.enum';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { CentralAuthSessionService } from 'src/engine/core-modules/central-auth/central-auth-session.service';
import { EventLogEmitterService } from 'src/engine/core-modules/event-logs/emit/event-log-emitter.service';
import { JwtWrapperService } from 'src/engine/core-modules/jwt/services/jwt-wrapper.service';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { UserSessionCookieService } from 'src/engine/core-modules/user-session/services/user-session-cookie.service';
import { UserSessionRevokedReason } from 'src/engine/core-modules/user-session/types/user-session-revoked-reason.type';
import { UserSessionEntity } from 'src/engine/core-modules/user-session/user-session.entity';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';

import { UserSessionService } from './user-session.service';

describe('UserSessionService central authentication', () => {
  let service: UserSessionService;
  const sessionRepository = {
    findOneBy: jest.fn(),
    create: jest.fn(),
    save: jest.fn(),
    update: jest.fn(),
  };
  const cache = { del: jest.fn() };
  const cookies = {
    extractSessionTokenFromRequest: jest.fn(),
    attachSessionTokenToResponse: jest.fn(),
  };
  const centralAuth = { bind: jest.fn(), signOut: jest.fn() };
  const buildSession = () =>
    Object.assign(new UserSessionEntity(), {
      id: 'existing-session',
      tokenHash: 'token-hash',
      userId: 'user-id',
      authProvider: AuthProviderEnum.CentralAuth,
      workspaceId: null,
      createdAt: new Date(),
      lastActiveAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: null,
    });

  beforeEach(async () => {
    jest.resetAllMocks();
    sessionRepository.findOneBy.mockResolvedValue(buildSession());
    sessionRepository.save.mockResolvedValue(buildSession());
    sessionRepository.update.mockResolvedValue({ affected: 1 });
    centralAuth.signOut.mockResolvedValue(true);

    const module = await Test.createTestingModule({
      providers: [
        UserSessionService,
        {
          provide: getRepositoryToken(UserSessionEntity),
          useValue: sessionRepository,
        },
        { provide: getRepositoryToken(AppTokenEntity), useValue: {} },
        { provide: CacheStorageNamespace.EngineAuthSession, useValue: cache },
        {
          provide: TwentyConfigService,
          useValue: {
            get: (name: string) =>
              name === 'SESSION_ABSOLUTE_LIFETIME' ||
              name === 'SESSION_IDLE_TIMEOUT'
                ? '1h'
                : false,
          },
        },
        {
          provide: JwtWrapperService,
          useValue: {
            decode: () => ({
              type: JwtTokenTypeEnum.ACCESS,
              userId: 'user-id',
              authProvider: AuthProviderEnum.CentralAuth,
            }),
          },
        },
        { provide: EventLogEmitterService, useValue: {} },
        { provide: UserSessionCookieService, useValue: cookies },
        { provide: CentralAuthSessionService, useValue: centralAuth },
      ],
    }).compile();

    service = module.get(UserSessionService);
  });

  const issueCentralSession = () =>
    service.issueSessionForTokenPair({
      tokenPair: {
        accessOrWorkspaceAgnosticToken: {
          token: 'access-token',
          expiresAt: new Date(),
        },
      },
      request: { headers: {}, res: {} } as unknown as Request,
      centralAuthLoginToken: 'login-token',
    });

  it('binds the provider session before issuing the native cookie', async () => {
    await issueCentralSession();

    expect(centralAuth.bind).toHaveBeenCalledWith(
      'login-token',
      expect.objectContaining({ id: 'existing-session' }),
    );
    expect(centralAuth.bind.mock.invocationCallOrder[0]).toBeLessThan(
      cookies.attachSessionTokenToResponse.mock.invocationCallOrder[0],
    );
  });

  it('revokes an unbound session without issuing a cookie on binding failure', async () => {
    centralAuth.bind.mockRejectedValue(new Error('Binding unavailable'));

    await expect(issueCentralSession()).rejects.toThrow('Binding unavailable');

    expect(sessionRepository.update).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'existing-session' }),
      expect.objectContaining({
        revokedReason: UserSessionRevokedReason.UserRevoked,
      }),
    );
    expect(cookies.attachSessionTokenToResponse).not.toHaveBeenCalled();
  });

  it.each([true, false])(
    'revokes the native session and propagates central sign-out result %s',
    async (succeeded) => {
      centralAuth.signOut.mockResolvedValue(succeeded);

      await expect(service.signOut({ sessionToken: 'session' })).resolves.toBe(
        succeeded,
      );

      expect(sessionRepository.update).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'existing-session' }),
        expect.objectContaining({
          revokedReason: UserSessionRevokedReason.UserSignOut,
        }),
      );
      expect(cache.del).toHaveBeenCalledWith('token-hash');
      expect(centralAuth.signOut).toHaveBeenCalledWith('existing-session');
      expect(cache.del.mock.invocationCallOrder[0]).toBeLessThan(
        centralAuth.signOut.mock.invocationCallOrder[0],
      );
    },
  );

  it('leaves provider sessions alone when a native session is superseded', async () => {
    await service.revokeSessionByToken(
      'session',
      UserSessionRevokedReason.Superseded,
    );

    expect(centralAuth.signOut).not.toHaveBeenCalled();
  });

  it('does not contact the provider for password sign-out', async () => {
    sessionRepository.findOneBy.mockResolvedValue({
      ...buildSession(),
      authProvider: AuthProviderEnum.Password,
    });

    await expect(service.signOut({ sessionToken: 'session' })).resolves.toBe(
      true,
    );
    expect(centralAuth.signOut).not.toHaveBeenCalled();
  });

  it('does not contact the provider for an expired native session', async () => {
    sessionRepository.findOneBy.mockResolvedValue({
      ...buildSession(),
      expiresAt: new Date(Date.now() - 1),
    });

    await expect(service.signOut({ sessionToken: 'session' })).resolves.toBe(
      true,
    );
    expect(centralAuth.signOut).not.toHaveBeenCalled();
  });
});
