import { WorkspaceActivationStatus } from 'twenty-shared/workspace';

import {
  AuthException,
  AuthExceptionCode,
} from 'src/engine/core-modules/auth/auth.exception';
import { type LoginTokenJwtPayload } from 'src/engine/core-modules/auth/types/login-token-jwt-payload.type';
import { getCentralAuthBinding } from 'src/engine/core-modules/central-auth/central-auth.service';
import { type UserEntity } from 'src/engine/core-modules/user/user.entity';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { type WorkspaceEntity } from 'src/engine/core-modules/workspace/workspace.entity';

export const assertCentralAuthLoginAccessOrThrow = ({
  loginToken,
  user,
  workspace,
}: {
  loginToken: Pick<
    LoginTokenJwtPayload,
    'authProvider' | 'centralAuthIdentity' | 'workspaceId' | 'sub'
  >;
  user: Pick<UserEntity, 'id' | 'email' | 'disabled' | 'isEmailVerified'> & {
    deletedAt?: Date | null;
  };
  workspace: Pick<WorkspaceEntity, 'id' | 'activationStatus' | 'deletedAt'>;
}) => {
  if (loginToken.authProvider !== AuthProviderEnum.CentralAuth) {
    return;
  }

  const identity = loginToken.centralAuthIdentity;
  const binding = identity && getCentralAuthBinding(identity.subject);

  if (
    !identity ||
    !binding ||
    identity.userId !== user.id ||
    binding.userId !== user.id ||
    binding.workspaceId !== workspace.id ||
    loginToken.workspaceId !== workspace.id ||
    loginToken.sub.toLowerCase() !== user.email.toLowerCase() ||
    user.isEmailVerified !== true ||
    user.disabled !== false ||
    user.deletedAt ||
    workspace.deletedAt ||
    workspace.activationStatus !== WorkspaceActivationStatus.ACTIVE
  ) {
    throw new AuthException(
      'Central authentication failed',
      AuthExceptionCode.OAUTH_ACCESS_DENIED,
    );
  }
};
