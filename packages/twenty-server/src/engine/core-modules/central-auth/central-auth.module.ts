import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { TokenModule } from 'src/engine/core-modules/auth/token/token.module';
import { CentralAuthController } from 'src/engine/core-modules/central-auth/central-auth.controller';
import { CentralAuthService } from 'src/engine/core-modules/central-auth/central-auth.service';
import { WorkspaceDomainsModule } from 'src/engine/core-modules/domain/workspace-domains/workspace-domains.module';
import { ThrottlerModule } from 'src/engine/core-modules/throttler/throttler.module';
import { UserWorkspaceEntity } from 'src/engine/core-modules/user-workspace/user-workspace.entity';
import { UserEntity } from 'src/engine/core-modules/user/user.entity';
import { WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';

@Module({
  imports: [
    TokenModule,
    WorkspaceDomainsModule,
    ThrottlerModule,
    TypeOrmModule.forFeature([
      UserEntity,
      WorkspaceEntity,
      UserWorkspaceEntity,
    ]),
  ],
  controllers: [CentralAuthController],
  providers: [CentralAuthService],
})
export class CentralAuthModule {}
