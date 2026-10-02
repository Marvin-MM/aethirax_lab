import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';

export interface SummaryError {
  message: string;
  /** Field id to link to, when the error belongs to a field. */
  fieldId?: string;
}

/**
 * Error summary at the top of a form (WCAG 3.3.1): announced, focused when
 * it appears, each entry linking to its field.
 */
export function ErrorSummary({ errors }: { errors: SummaryError[] }) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  const key = errors.map((e) => e.message).join('|');
  useEffect(() => {
    if (key) ref.current?.focus();
  }, [key]);
  if (errors.length === 0) return null;
  return (
    <div ref={ref} tabIndex={-1} role="alert" aria-labelledby="error-summary-title" className="rounded-md border border-danger bg-danger-surface p-3 text-sm">
      <p id="error-summary-title" className="font-semibold text-ink">
        {t('common.errorSummary')}
      </p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5 text-ink">
        {errors.map((error) => (
          <li key={`${error.fieldId ?? 'form'}:${error.message}`}>
            {error.fieldId ? <a className="link" href={`#${error.fieldId}`}>{error.message}</a> : error.message}
          </li>
        ))}
      </ul>
    </div>
  );
}
