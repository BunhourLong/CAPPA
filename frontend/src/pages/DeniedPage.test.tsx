import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { renderApp, signIn, user } from '../test/fixtures';

describe('DeniedPage', () => {
  it('names the current and required roles and links back to the dashboard', async () => {
    signIn(user('readonly'));
    renderApp('/denied?required=admin');

    expect(await screen.findByRole('heading', { name: 'Access Denied' })).toBeInTheDocument();
    expect(document.title).toBe('Cappa — Access Denied');
    expect(screen.getByText('(readonly)')).toBeInTheDocument();
    expect(screen.getByText(/Required role:/)).toHaveTextContent('Required role: admin or above.');
    expect(screen.getByRole('link', { name: 'Return to Dashboard' })).toHaveAttribute(
      'href',
      '/dashboard',
    );
    expect(screen.getByText('Access control')).toBeInTheDocument();
  });

  it('names the analyst requirement', async () => {
    signIn(user('readonly'));
    renderApp('/denied?required=analyst');
    expect(await screen.findByText(/Required role:/)).toHaveTextContent(
      'Required role: analyst or above.',
    );
  });

  it.each(['<img src=x onerror=alert(1)>', 'Admin', 'admin. Call us'])(
    'prints nothing for the unknown required role %j',
    async (required) => {
      signIn(user('readonly'));
      renderApp(`/denied?required=${encodeURIComponent(required)}`);
      await screen.findByRole('heading', { name: 'Access Denied' });
      expect(screen.queryByText(/Required role:/)).toBeNull();
      expect(screen.getByRole('main')).not.toHaveTextContent(required);
      expect(document.querySelector('main img')).toBeNull();
    },
  );

  it('omits the required role line without the query parameter', async () => {
    signIn(user('readonly'));
    renderApp('/denied');
    await screen.findByRole('heading', { name: 'Access Denied' });
    expect(screen.queryByText(/Required role:/)).toBeNull();
  });
});
