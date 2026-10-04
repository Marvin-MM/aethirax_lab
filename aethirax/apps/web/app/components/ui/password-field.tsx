import { Eye, EyeOff } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useHydrated } from '../../lib/use-hydrated';
import { Field, type FieldProps } from './field';

/**
 * Password input with a show/hide toggle (NIST SP 800-63B §5.1.1.2: let
 * people see what they type). The toggle needs JavaScript, so it appears
 * only once the page is interactive; while the text is shown, spell
 * checking and autocapitalisation stay off so the password is not sent to
 * a spelling service.
 */
export function PasswordField(props: Omit<FieldProps, 'type' | 'trailing'>) {
  const { t } = useTranslation();
  const hydrated = useHydrated();
  const [visible, setVisible] = useState(false);
  return (
    <Field
      {...props}
      type={visible ? 'text' : 'password'}
      spellCheck={false}
      autoCapitalize="none"
      autoCorrect="off"
      trailing={
        hydrated ? (
          <button
            type="button"
            className="inline-flex size-10 items-center justify-center rounded-md text-ink-muted hover:text-ink"
            aria-controls={props.id}
            aria-pressed={visible}
            aria-label={t('fields.showPassword')}
            onClick={() => setVisible((v) => !v)}
          >
            {visible ? <EyeOff aria-hidden="true" className="size-5" /> : <Eye aria-hidden="true" className="size-5" />}
          </button>
        ) : undefined
      }
    />
  );
}
