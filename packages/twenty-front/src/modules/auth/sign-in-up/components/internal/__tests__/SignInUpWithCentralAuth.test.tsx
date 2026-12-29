import { SignInUpWithCentralAuth } from '@/auth/sign-in-up/components/internal/SignInUpWithCentralAuth';
import { act, render, screen } from '@testing-library/react';
import { ThemeProvider } from 'twenty-ui/theme';
import { REACT_APP_SERVER_BASE_URL } from '~/config';

const renderCentralAuth = () =>
  render(
    <ThemeProvider colorScheme="light">
      <SignInUpWithCentralAuth />
    </ThemeProvider>,
  );

describe('SignInUpWithCentralAuth', () => {
  const originalFetch = globalThis.fetch;
  const fetchMock = jest.fn();
  const getSignInLink = () =>
    screen.queryByRole('link', { name: 'Continue with central sign-in' });

  beforeEach(() => {
    fetchMock.mockReset();
    globalThis.fetch = fetchMock;
    window.history.replaceState({}, '', '/welcome');
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('only exposes the central login link after explicit enablement', async () => {
    fetchMock.mockResolvedValue({
      ok: true,
      json: async () => ({ enabled: true }),
    });

    renderCentralAuth();

    expect(getSignInLink()).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      `${REACT_APP_SERVER_BASE_URL}/auth/central/config`,
      expect.objectContaining({ cache: 'no-store' }),
    );
    expect(
      await screen.findByRole('link', {
        name: 'Continue with central sign-in',
      }),
    ).toHaveAttribute(
      'href',
      `${REACT_APP_SERVER_BASE_URL}/auth/central/login`,
    );
  });

  it.each([{ enabled: false }, { enabled: 'true' }, null])(
    'hides the link for config %j',
    async (config) => {
      fetchMock.mockResolvedValue({ ok: true, json: async () => config });

      await act(async () => {
        renderCentralAuth();
      });

      expect(getSignInLink()).not.toBeInTheDocument();
    },
  );

  it('hides the link when the request fails', async () => {
    fetchMock.mockRejectedValue(new Error('Network error'));

    await act(async () => {
      renderCentralAuth();
    });

    expect(getSignInLink()).not.toBeInTheDocument();
  });

  it.each([
    '/invite/example-hash',
    '/welcome?inviteToken=example',
    '/welcome?action=create-new-workspace',
  ])('hides central sign-in at %s', (path) => {
    window.history.replaceState({}, '', path);

    renderCentralAuth();

    expect(fetchMock).not.toHaveBeenCalled();
    expect(getSignInLink()).not.toBeInTheDocument();
  });
});
