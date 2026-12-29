import { VerifyLoginTokenEffect } from '@/auth/components/VerifyLoginTokenEffect';
import { render } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';

const verifyLoginTokenMock = jest.fn();
const navigateMock = jest.fn();

jest.mock('@/auth/hooks/useIsLogged', () => ({ useIsLogged: () => false }));

jest.mock('@/auth/hooks/useVerifyLogin', () => ({
  useVerifyLogin: () => ({ verifyLoginToken: verifyLoginTokenMock }),
}));

jest.mock('~/hooks/useNavigateApp', () => ({
  useNavigateApp: () => navigateMock,
}));

const renderEffect = (url: string) => {
  window.history.replaceState({}, '', url);

  return render(
    <BrowserRouter>
      <VerifyLoginTokenEffect />
    </BrowserRouter>,
  );
};

describe('VerifyLoginTokenEffect', () => {
  beforeEach(() => jest.clearAllMocks());

  it('clears fragment credentials before starting native token verification', () => {
    verifyLoginTokenMock.mockImplementationOnce(() => {
      expect(window.location.hash).toBe('');
    });

    renderEffect('/verify#loginToken=central-token');

    expect(verifyLoginTokenMock).toHaveBeenCalledWith('central-token');
    expect(navigateMock).not.toHaveBeenCalled();
  });

  it('keeps the existing query-token handoff', () => {
    renderEffect('/verify?loginToken=query-token');

    expect(verifyLoginTokenMock).toHaveBeenCalledWith('query-token');
  });

  it('prioritizes the query token when both kinds of token are present', () => {
    renderEffect('/verify?loginToken=query-token#loginToken=fragment-token');

    expect(verifyLoginTokenMock).toHaveBeenCalledWith('query-token');
    expect(window.location.hash).toBe('');
    expect(window.location.search).toBe('?loginToken=query-token');
  });
});
