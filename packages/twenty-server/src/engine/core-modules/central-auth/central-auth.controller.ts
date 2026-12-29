import {
  Controller,
  Get,
  Header,
  NotFoundException,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';

import { randomBytes } from 'node:crypto';

import { type CookieOptions, type Request, type Response } from 'express';
import { ApiPath, AppPath } from 'twenty-shared/types';
import { Repository } from 'typeorm';

import { LoginTokenService } from 'src/engine/core-modules/auth/token/services/login-token.service';
import { InjectCacheStorage } from 'src/engine/core-modules/cache-storage/decorators/cache-storage.decorator';
import { CacheStorageService } from 'src/engine/core-modules/cache-storage/services/cache-storage.service';
import { CacheStorageNamespace } from 'src/engine/core-modules/cache-storage/types/cache-storage-namespace.enum';
import { assertCentralAuthLoginAccessOrThrow } from 'src/engine/core-modules/central-auth/assert-central-auth-login-access-or-throw.util';
import { CentralAuthSessionService } from 'src/engine/core-modules/central-auth/central-auth-session.service';
import {
  CentralAuthService,
  type CentralAuthTransaction,
} from 'src/engine/core-modules/central-auth/central-auth.service';
import { WorkspaceDomainsService } from 'src/engine/core-modules/domain/workspace-domains/services/workspace-domains.service';
import { ThrottlerService } from 'src/engine/core-modules/throttler/throttler.service';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';
import { readCookieValue } from 'src/engine/core-modules/user-session/utils/read-cookie-value.util';
import { UserWorkspaceEntity } from 'src/engine/core-modules/user-workspace/user-workspace.entity';
import { UserEntity } from 'src/engine/core-modules/user/user.entity';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';
import { NoPermissionGuard } from 'src/engine/guards/no-permission.guard';
import { PublicEndpointGuard } from 'src/engine/guards/public-endpoint.guard';

const TRANSACTION_TTL_MS = 5 * 60 * 1000;

@Controller(`${ApiPath.Auth}/central`)
@UseGuards(PublicEndpointGuard, NoPermissionGuard)
export class CentralAuthController {
  constructor(
    private readonly centralAuthService: CentralAuthService,
    private readonly centralAuthSessionService: CentralAuthSessionService,
    private readonly twentyConfigService: TwentyConfigService,
    private readonly loginTokenService: LoginTokenService,
    private readonly workspaceDomainsService: WorkspaceDomainsService,
    private readonly throttlerService: ThrottlerService,
    @InjectCacheStorage(CacheStorageNamespace.EngineAuthSession)
    private readonly cacheStorage: CacheStorageService,
    @InjectRepository(UserEntity)
    private readonly userRepository: Repository<UserEntity>,
    @InjectRepository(WorkspaceEntity)
    private readonly workspaceRepository: Repository<WorkspaceEntity>,
    @InjectRepository(UserWorkspaceEntity)
    private readonly userWorkspaceRepository: Repository<UserWorkspaceEntity>,
  ) {}

  @Get('config')
  @Header('Cache-Control', 'no-store')
  getConfig() {
    return { enabled: this.centralAuthService.enabled };
  }

  @Get('login')
  @Header('Cache-Control', 'no-store')
  @Header('Referrer-Policy', 'no-referrer')
  async login(@Req() request: Request, @Res() response: Response) {
    if (!this.centralAuthService.enabled) {
      throw new NotFoundException();
    }

    try {
      await this.throttlerService.tokenBucketThrottleOrThrow(
        `central-auth:${request.ip}`,
        1,
        30,
        60_000,
      );

      const { url, transaction } = await this.centralAuthService.start();
      const browserId = randomBytes(32).toString('base64url');

      await this.cacheStorage.set(
        `central-auth:${browserId}`,
        transaction,
        TRANSACTION_TTL_MS,
      );

      const { name, options } = this.getCookieSettings();

      response.cookie(name, browserId, {
        ...options,
        maxAge: TRANSACTION_TTL_MS,
      });

      if (this.requiresFreshLogin(request)) {
        const authorizationUrl = new URL(url);

        authorizationUrl.searchParams.set('prompt', 'login');

        return response.redirect(authorizationUrl.href);
      }

      return response.redirect(url);
    } catch {
      throw new UnauthorizedException('Central authentication unavailable');
    }
  }

  @Get('callback')
  @Header('Cache-Control', 'no-store')
  @Header('Referrer-Policy', 'no-referrer')
  async callback(@Req() request: Request, @Res() response: Response) {
    if (!this.centralAuthService.enabled) {
      throw new NotFoundException();
    }

    try {
      const transaction = await this.consumeTransaction(request, response);
      const params = new URL(
        request.originalUrl,
        this.twentyConfigService.get('SERVER_URL'),
      ).searchParams;

      const { subject, userId, workspaceId, email, idToken } =
        await this.centralAuthService.finish(params, transaction);

      const [user, workspace, userWorkspace] = await Promise.all([
        this.userRepository.findOneBy({ id: userId }),
        this.workspaceRepository.findOneBy({ id: workspaceId }),
        this.userWorkspaceRepository.findOneBy({ userId, workspaceId }),
      ]);

      if (!user || !workspace || !userWorkspace) {
        throw new UnauthorizedException();
      }

      const centralAuthIdentity = { subject, userId };

      assertCentralAuthLoginAccessOrThrow({
        loginToken: {
          authProvider: AuthProviderEnum.CentralAuth,
          centralAuthIdentity,
          workspaceId,
          sub: email,
        },
        user,
        workspace,
      });

      const loginToken = await this.loginTokenService.generateLoginToken(
        user.email,
        workspace.id,
        AuthProviderEnum.CentralAuth,
        { centralAuthIdentity },
      );

      await this.centralAuthSessionService.prepare(loginToken, idToken);

      if (this.requiresFreshLogin(request)) {
        response.clearCookie(
          'twenty-central-reauth',
          this.getCookieSettings().options,
        );
      }

      return response.redirect(
        this.workspaceDomainsService
          .buildWorkspaceURL({
            workspace,
            pathname: AppPath.Verify,
            hash: new URLSearchParams({
              loginToken: loginToken.token,
            }).toString(),
          })
          .toString(),
      );
    } catch {
      throw new UnauthorizedException('Central authentication failed');
    }
  }

  private requiresFreshLogin(request: Request) {
    return (
      readCookieValue({
        cookieHeader: request.headers.cookie ?? '',
        cookieName: 'twenty-central-reauth',
      }) === '1'
    );
  }

  private getCookieSettings(): { name: string; options: CookieOptions } {
    const secure =
      new URL(this.twentyConfigService.get('SERVER_URL')).protocol === 'https:';

    return {
      name: secure ? '__Host-twenty-central-auth' : 'twenty-central-auth',
      options: { httpOnly: true, secure, sameSite: 'lax', path: '/' },
    };
  }

  private async consumeTransaction(
    request: Request,
    response: Response,
  ): Promise<CentralAuthTransaction> {
    const { name, options } = this.getCookieSettings();
    const browserId = readCookieValue({
      cookieHeader: request.headers.cookie ?? '',
      cookieName: name,
    });

    response.clearCookie(name, options);

    if (!browserId || !/^[A-Za-z0-9_-]{43}$/.test(browserId)) {
      throw new UnauthorizedException();
    }

    const key = `central-auth:${browserId}`;
    const transaction =
      await this.cacheStorage.get<CentralAuthTransaction>(key);

    // Redis NX ensures concurrent callbacks cannot both redeem the same transaction.
    if (
      !transaction ||
      !(await this.cacheStorage.setIfAbsent(
        `${key}:used`,
        true,
        TRANSACTION_TTL_MS,
      ))
    ) {
      throw new UnauthorizedException();
    }

    await this.cacheStorage.del(key);

    return transaction;
  }
}
