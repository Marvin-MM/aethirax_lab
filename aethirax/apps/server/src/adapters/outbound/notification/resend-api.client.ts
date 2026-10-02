/**
 * Thin wrapper around the Resend HTTP API (Priority 13). Used only by
 * email-outbox.worker.ts — never called directly by application code,
 * which goes through ResendEmailClient -> the outbox instead.
 */
export interface ResendApiConfig {
  apiKey: string;
  /** Default https://api.resend.com (a local mail sink in end-to-end tests). */
  baseUrl?: string;
  fromAddress: string;
  fromName: string;
  replyTo?: string;
}

export interface ResendSendInput {
  to: string;
  subject: string;
  html: string;
  text: string;
  idempotencyKey: string;
}

export class ResendApiError extends Error {
  constructor(message: string, readonly status: number, readonly retryable: boolean) {
    super(message);
    this.name = 'ResendApiError';
  }
}

export class ResendApiClient {
  constructor(private readonly config: ResendApiConfig) {}

  async send(input: ResendSendInput): Promise<{ id: string }> {
    const response = await fetch(`${(this.config.baseUrl ?? 'https://api.resend.com').replace(/\/$/, '')}/emails`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.config.apiKey}`,
        'Content-Type': 'application/json',
        'Idempotency-Key': input.idempotencyKey,
      },
      body: JSON.stringify({
        from: `${this.config.fromName} <${this.config.fromAddress}>`,
        to: [input.to],
        subject: input.subject,
        html: input.html,
        text: input.text,
        ...(this.config.replyTo && { reply_to: this.config.replyTo }),
      }),
    });

    if (!response.ok) {
      const body = (await response.text()).slice(0, 1000).replace(/[\r\n]+/g, ' ');
      throw new ResendApiError(`Resend API error (${response.status}): ${body}`, response.status, response.status === 408 || response.status === 429 || response.status >= 500);
    }
    const data = await response.json() as { id?: string };
    if (!data.id) throw new ResendApiError('Resend response did not include a message id.', 502, true);
    return { id: data.id };
  }
}
