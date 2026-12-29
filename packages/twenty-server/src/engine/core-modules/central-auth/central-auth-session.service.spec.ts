import { Logger } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { CentralAuthSessionService } from 'src/engine/core-modules/central-auth/central-auth-session.service';
import { CentralAuthService } from 'src/engine/core-modules/central-auth/central-auth.service';
import { SecretEncryptionService } from 'src/engine/core-modules/secret-encryption/secret-encryption.service';
import { hashUserSessionToken } from 'src/engine/core-modules/user-session/utils/hash-user-session-token.util';

describe('CentralAuthSessionService', () => {
  let service: CentralAuthSessionService;

  const loginToken = 'login-token';
  const idToken = 'id-token';
  const encryptedToken = 'encrypted-token';
  const pendingKey = `central-auth-pending:${hashUserSessionToken(loginToken)}`;
  const sessionId = 'session-id';
  const sessionKey = `central-auth-session:${sessionId}`;
  const cache = new Map<string, string>();
  const cacheStorage = {
    set: jest.fn((key: string, value: string, _ttl: number) => {
      cache.set(key, value);
    }),
    get: jest.fn((key: string) => cache.get(key)),
    del: jest.fn((key: string) => cache.delete(key)),
  };
  const encryptionService = {
    encryptVersioned: jest.fn(() => encryptedToken),
    decryptVersionedOrThrow: jest.fn(() => idToken),
  };
  const centralAuthService = { endSession: jest.fn() };

  beforeEach(async () => {
    jest.clearAllMocks();
    cache.clear();
    centralAuthService.endSession.mockResolvedValue(undefined);
    jest.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});

    const module = await Test.createTestingModule({
      providers: [
        CentralAuthSessionService,
        {
          provide: CacheStorageNamespace.EngineAuthSession,
          useValue: cacheStorage,
        },
        { provide: SecretEncryptionService, useValue: encryptionService },
        { provide: CentralAuthService, useValue: centralAuthService },
      ],
    }).compile();

    service = module.get(CentralAuthSessionService);
    jest.useFakeTimers();
  });

  afterEach(() => {
    jest.restoreAllMocks();
    jest.useRealTimers();
  });

  it('encrypts the hint and binds it to the issued session until logout', async () => {
    await service.prepare(
      { token: loginToken, expiresAt: new Date(Date.now() + 60_000) },
      idToken,
    );

    expect(encryptionService.encryptVersioned).toHaveBeenCalledWith(idToken);
    expect(cacheStorage.set).toHaveBeenCalledWith(
      pendingKey,
      encryptedToken,
      60_000,
    );

    await service.bind(loginToken, {
      id: sessionId,
      expiresAt: new Date(Date.now() + 600_000),
    });

    expect(cacheStorage.set).toHaveBeenCalledWith(
      sessionKey,
      encryptedToken,
      600_000,
    );
    expect(cache.has(pendingKey)).toBe(false);

    cache.set('central-auth-session:other-session', 'other-encrypted-token');

    await expect(service.signOut(sessionId)).resolves.toBe(true);

    expect(encryptionService.decryptVersionedOrThrow).toHaveBeenCalledWith(
      encryptedToken,
    );
    expect(centralAuthService.endSession).toHaveBeenCalledWith(idToken);
    expect(cache.has(sessionKey)).toBe(false);
    expect(cache.get('central-auth-session:other-session')).toBe(
      'other-encrypted-token',
    );
  });

  it('does not bind a session without a pending hint', async () => {
    await expect(
      service.bind(loginToken, {
        id: sessionId,
        expiresAt: new Date(Date.now() + 60_000),
      }),
    ).rejects.toThrow('Central authentication session is unavailable');

    expect(cacheStorage.set).not.toHaveBeenCalled();
  });

  it('never stores a hint with an expired login token', async () => {
    await expect(
      service.prepare(
        { token: loginToken, expiresAt: new Date(Date.now()) },
        idToken,
      ),
    ).rejects.toThrow('Central authentication login token has expired');

    expect(cacheStorage.set).not.toHaveBeenCalled();
  });

  it('reports a missing hint as a logout failure', async () => {
    await expect(service.signOut(sessionId)).resolves.toBe(false);

    expect(centralAuthService.endSession).not.toHaveBeenCalled();
  });

  it('reports an issuer failure without logging the hint or issuer error', async () => {
    cache.set(sessionKey, encryptedToken);
    centralAuthService.endSession.mockRejectedValue(new Error(idToken));

    await expect(service.signOut(sessionId)).resolves.toBe(false);

    expect(Logger.prototype.warn).toHaveBeenCalledWith(
      'Failed to end the central authentication session',
    );
    expect(cache.has(sessionKey)).toBe(false);
  });
});
