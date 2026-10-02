import type { TFunction } from 'i18next';

/** Form errors are i18n keys, or `raw:` server wording that is safe to show (validation detail). */
export function formErrorText(t: TFunction, value: string): string {
  return value.startsWith('raw:') ? value.slice(4) : t(value);
}

export function formErrorList(t: TFunction, values: readonly string[] | undefined): string[] {
  return (values ?? []).map((v) => formErrorText(t, v));
}
