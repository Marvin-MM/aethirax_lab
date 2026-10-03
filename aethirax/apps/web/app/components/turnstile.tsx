import { useTranslation } from 'react-i18next';
import { useNonce } from '../lib/nonce';

/**
 * Cloudflare Turnstile, rendered only when the server requires a challenge
 * (§14.1). The script is the only third-party script on any page; without
 * JavaScript the challenge cannot run, and the page says so.
 */
export function Turnstile({ siteKey }: { siteKey: string | null }) {
  const { t } = useTranslation();
  const nonce = useNonce();
  if (!siteKey) return null;
  return (
    <div className="space-y-2">
      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce={nonce} suppressHydrationWarning />
      <div className="cf-turnstile" data-sitekey={siteKey} data-response-field-name="turnstile_token" data-theme="auto" />
      <noscript>
        <p className="text-sm text-danger">{t('turnstile.noscript')}</p>
      </noscript>
    </div>
  );
}
