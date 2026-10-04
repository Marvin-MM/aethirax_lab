/**
 * Copy / download helpers for values shown once (recovery codes, the
 * authenticator key). JavaScript only, so they appear after hydration; the
 * values themselves are always on the page to select and copy by hand.
 */
import { Check, Copy, Download } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useHydrated } from '../lib/use-hydrated';
import { Button } from './ui/button';

export function CopyButton({ value, label }: { value: string; label: string }) {
  const { t } = useTranslation();
  const hydrated = useHydrated();
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const timer = setTimeout(() => setState('idle'), 2500);
    return () => clearTimeout(timer);
  }, [state]);
  if (!hydrated || typeof navigator === 'undefined' || !navigator.clipboard) return null;
  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        onClick={() => {
          navigator.clipboard.writeText(value).then(() => setState('copied'), () => setState('failed'));
        }}
      >
        {state === 'copied' ? <Check aria-hidden="true" className="size-4" /> : <Copy aria-hidden="true" className="size-4" />}
        {label}
      </Button>
      <span role="status" className="sr-only">
        {state === 'copied' ? t('common.copied') : state === 'failed' ? t('common.copyFailed') : ''}
      </span>
    </>
  );
}

export function DownloadButton({ text, filename, label }: { text: string; filename: string; label: string }) {
  const hydrated = useHydrated();
  if (!hydrated) return null;
  return (
    <Button
      variant="secondary"
      size="sm"
      onClick={() => {
        const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }}
    >
      <Download aria-hidden="true" className="size-4" />
      {label}
    </Button>
  );
}
