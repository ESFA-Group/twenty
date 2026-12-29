import { Injectable, Logger } from '@nestjs/common';

import { InjectCacheStorage } from 'src/engine/core-modules/cache-storage/decorators/cache-storage.decorator';
import { CacheStorageService } from 'src/engine/core-modules/cache-storage/services/cache-storage.service';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { CentralAuthService } from 'src/engine/core-modules/central-auth/central-auth.service';
import { type EncryptedString } from 'src/engine/core-modules/secret-encryption/branded-strings/encrypted-string.type';
import { type PlaintextString } from 'src/engine/core-modules/secret-encryption/branded-strings/plaintext-string.type';
import { SecretEncryptionService } from 'src/engine/core-modules/secret-encryption/secret-encryption.service';
import { type UserSessionEntity } from 'src/engine/core-modules/user-session/user-session.entity';
import { hashUserSessionToken } from 'src/engine/core-modules/user-session/utils/hash-user-session-token.util';

@Injectable()
export class CentralAuthSessionService {
  private readonly logger = new Logger(CentralAuthSessionService.name);

  constructor(
    @InjectCacheStorage(CacheStorageNamespace.EngineAuthSession)
    private readonly cacheStorage: CacheStorageService,
    private readonly secretEncryptionService: SecretEncryptionService,
    private readonly centralAuthService: CentralAuthService,
  ) {}

  async prepare(
    loginToken: { token: string; expiresAt: Date },
    idToken: string,
  ): Promise<void> {
    const ttl = loginToken.expiresAt.getTime() - Date.now();

    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new Error('Central authentication login token has expired');
    }

    await this.cacheStorage.set(
      `central-auth-pending:${hashUserSessionToken(loginToken.token)}`,
      this.secretEncryptionService.encryptVersioned(idToken as PlaintextString),
      ttl,
    );
  }

  async bind(
    loginToken: string,
    session: Pick<UserSessionEntity, 'id' | 'expiresAt'>,
  ): Promise<void> {
    const pendingKey = `central-auth-pending:${hashUserSessionToken(loginToken)}`;
    const hint = await this.cacheStorage.get<EncryptedString>(pendingKey);
    const ttl = session.expiresAt.getTime() - Date.now();

    if (!hint || !Number.isFinite(ttl) || ttl <= 0) {
      throw new Error('Central authentication session is unavailable');
    }

    await this.cacheStorage.set(
      `central-auth-session:${session.id}`,
      hint,
      ttl,
    );
    await this.cacheStorage.del(pendingKey);
  }

  async signOut(sessionId: string): Promise<boolean> {
    try {
      const key = `central-auth-session:${sessionId}`;
      const hint = await this.cacheStorage.get<EncryptedString>(key);

      if (!hint) {
        throw new Error('Central authentication session is unavailable');
      }

      await this.cacheStorage.del(key);
      await this.centralAuthService.endSession(
        this.secretEncryptionService.decryptVersionedOrThrow(hint),
      );

      return true;
    } catch {
      this.logger.warn('Failed to end the central authentication session');

      return false;
    }
  }
}
