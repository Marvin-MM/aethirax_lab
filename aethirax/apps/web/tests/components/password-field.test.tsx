// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { hydrateRoot } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, describe, expect, test } from 'vitest';
import { PasswordField } from '../../app/components/ui/password-field';
import { createI18n } from '../../app/lib/i18n';

afterEach(cleanup);

const i18n = createI18n('en');
const ui = <I18nextProvider i18n={i18n}><PasswordField id="pw" name="password" label="Password" /></I18nextProvider>;

describe('PasswordField', () => {
  test('server HTML has no toggle (it would not work without JavaScript)', () => {
    const html = renderToString(ui);
    expect(html).toContain('type="password"');
    expect(html).not.toContain('Show password');
  });

  test('hydration adds the toggle without re-mounting the input, so text typed before hydration is kept', async () => {
    const container = document.createElement('div');
    container.innerHTML = renderToString(ui);
    document.body.append(container);
    const before = container.querySelector('input')!;
    before.value = 'typed before hydration';
    await act(async () => {
      hydrateRoot(container, ui);
    });
    const after = container.querySelector('input')!;
    expect(after).toBe(before);
    expect(after.value).toBe('typed before hydration');
    expect(container.querySelector('button[aria-label="Show password"]')).not.toBeNull();
    container.remove();
  });

  test('the toggle reveals and hides the text and reports its state', () => {
    render(ui);
    const input = screen.getByLabelText('Password');
    const toggle = screen.getByRole('button', { name: 'Show password' });
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(toggle);
    expect(input).toHaveAttribute('type', 'text');
    expect(input).toHaveAttribute('spellcheck', 'false');
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(toggle);
    expect(input).toHaveAttribute('type', 'password');
  });
});
