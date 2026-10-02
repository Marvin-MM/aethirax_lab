import { startTransition, StrictMode } from 'react';
import { hydrateRoot } from 'react-dom/client';
import { I18nextProvider } from 'react-i18next';
import { HydratedRouter } from 'react-router/dom';
import { createI18n } from './lib/i18n';
import { documentNonce, NonceProvider } from './lib/nonce';

const i18n = createI18n(document.documentElement.lang || 'en');

startTransition(() => {
  hydrateRoot(
    document,
    <StrictMode>
      <NonceProvider value={documentNonce()}>
        <I18nextProvider i18n={i18n}>
          <HydratedRouter />
        </I18nextProvider>
      </NonceProvider>
    </StrictMode>,
  );
});
