import { Module } from '@nestjs/common';

import { CentralAuthSessionService } from 'src/engine/core-modules/central-auth/central-auth-session.service';
import { CentralAuthService } from 'src/engine/core-modules/central-auth/central-auth.service';
import { SecretEncryptionModule } from 'src/engine/core-modules/secret-encryption/secret-encryption.module';

@Module({
  imports: [SecretEncryptionModule],
  providers: [CentralAuthService, CentralAuthSessionService],
  exports: [CentralAuthService, CentralAuthSessionService],
})
export class CentralAuthSessionModule {}
