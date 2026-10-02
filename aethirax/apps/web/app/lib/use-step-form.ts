import { useForm, type SubmissionResult } from '@conform-to/react';
import { parseWithZod } from '@conform-to/zod/v4';
import type { z, ZodType } from 'zod';

/**
 * One schema validates on the client (Conform, after hydration) and on the
 * server (the action re-parses the same FormData; the Interaction API parses
 * again with the contracts schema).
 */
export function useStepForm<S extends ZodType<Record<string, unknown>, Record<string, unknown>>>(schema: S, lastResult: SubmissionResult<string[]> | undefined, id?: string) {
  return useForm<z.input<S>, z.output<S>, string[]>({
    ...(id && { id }),
    lastResult: lastResult ?? null,
    onValidate: ({ formData }) => parseWithZod(formData, { schema }),
    shouldValidate: 'onBlur',
    shouldRevalidate: 'onInput',
  });
}
