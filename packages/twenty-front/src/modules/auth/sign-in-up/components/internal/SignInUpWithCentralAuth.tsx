import { SignInUpSeparator } from '@/auth/sign-in-up/components/internal/SignInUpSeparator';
import { StyledSsoButtonContainer } from '@/auth/sign-in-up/components/internal/SignInUpSsoButtonStyles';
import { isCreateNewWorkspaceActionRequested } from '@/auth/utils/isCreateNewWorkspaceActionRequested';
import { useLingui } from '@lingui/react/macro';
import { useEffect, useState } from 'react';
import { AppPath } from 'twenty-shared/types';
import { isPlainObject } from 'twenty-shared/utils';
import { MainButton } from 'twenty-ui/components/input';
import { IconLock } from 'twenty-ui/icon';
import { useTheme } from 'twenty-ui/theme';
import { REACT_APP_SERVER_BASE_URL } from '~/config';
import { isMatchingPathname } from '~/utils/isMatchingPathname';

export const SignInUpWithCentralAuth = () => {
  const { t } = useLingui();
  const theme = useTheme();
  const [isEnabled, setIsEnabled] = useState(false);
  const isInvitation =
    isMatchingPathname(window.location.pathname, AppPath.Invite) ||
    new URLSearchParams(window.location.search).has('inviteToken');
  const shouldOfferCentralAuth =
    !isInvitation && !isCreateNewWorkspaceActionRequested();

  useEffect(() => {
    if (!shouldOfferCentralAuth) {
      setIsEnabled(false);
      return;
    }

    const abortController = new AbortController();

    const loadConfig = async () => {
      const response = await fetch(
        `${REACT_APP_SERVER_BASE_URL}/auth/central/config`,
        { cache: 'no-store', signal: abortController.signal },
      );

      if (!response.ok) {
        return;
      }

      const config: unknown = await response.json();

      if (!abortController.signal.aborted) {
        setIsEnabled(isPlainObject(config) && config.enabled === true);
      }
    };

    void loadConfig().catch(() => undefined);

    return () => abortController.abort();
  }, [shouldOfferCentralAuth]);

  if (!shouldOfferCentralAuth || !isEnabled) {
    return null;
  }

  return (
    <>
      <StyledSsoButtonContainer>
        <MainButton
          href={`${REACT_APP_SERVER_BASE_URL}/auth/central/login`}
          startIcon={<IconLock size={theme.icon.size.md} />}
          fullWidth
          variant="outline"
        >{t`Continue with central sign-in`}</MainButton>
      </StyledSsoButtonContainer>
      <SignInUpSeparator />
    </>
  );
};
