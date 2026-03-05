import { expect, test } from '@playwright/test';

test('ui renders and drives mocked register/execute flow', async ({ page }) => {
  await page.addInitScript(() => {
    window.__coprocMocks = {
      startRegistration: async () => ({ id: 'reg-id', response: {} }),
      startAuthentication: async () => ({
        id: 'auth-id',
        response: {
          authenticatorData: 'AA',
          clientDataJSON: 'AA',
          signature: 'AA'
        }
      })
    };
  });

  await page.route('**/config', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, chainConfigured: false, passkeyRegistered: false })
    });
  });

  await page.route('**/webauthn/register/options', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, options: { challenge: 'abc' } })
    });
  });

  await page.route('**/webauthn/register/verify', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, credentialId: 'cred-1' })
    });
  });

  await page.route('**/webauthn/auth/options', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, options: { challenge: 'def' } })
    });
  });

  await page.route('**/webauthn/auth/execute', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true, txHash: '0xabc', counter: 1 })
    });
  });

  await page.goto('/');

  await expect(page.getByText('Stylus Passkey Smart Account (Coproc)')).toBeVisible();

  await page.getByRole('button', { name: 'Register passkey' }).click();
  await expect(page.locator('#status')).toContainText('Passkey registered');

  await page.getByRole('button', { name: 'Execute increment' }).click();
  await expect(page.locator('#status')).toContainText('Execute submitted');
});
