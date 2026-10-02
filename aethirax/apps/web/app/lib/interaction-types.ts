import type { SubmissionResult } from '@conform-to/react';
import type { InteractionStep } from '@aethirax/contracts';
import type { BrandingData } from './branding';

export interface StepData<S extends InteractionStep = InteractionStep> {
  interactionId: string;
  csrfToken: string;
  step: S;
  branding: BrandingData | null;
  /** One-off notice from the previous action (e.g. "code sent"). */
  notice: string | null;
  /** Error code carried in the URL (e.g. a social sign-in failure). */
  error: string | null;
  turnstileSiteKey: string | null;
}

/** Form result for Conform plus page-level flags. */
export interface ActionData {
  result?: SubmissionResult<string[]> | undefined;
  /** Leave this origin from a POST: rendered as a Continue page (CSP form-action). */
  continueTo?: string | undefined;
  /** The server asked for a bot challenge. */
  challenge?: boolean | undefined;
}
