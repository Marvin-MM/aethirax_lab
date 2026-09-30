/**
 * Path B account recovery (§10.1): the user lost every second factor and
 * every recovery code. Recovery weakens security by design (it must not be
 * possible to lock yourself out permanently); the mitigations are the
 * waiting period, multi-channel notifications with cancellation codes,
 * auto-cancel on a successful second-factor sign-in, and the freeze on
 * sensitive changes while a request is pending.
 */
export type RecoveryStatus = 'pending_wait' | 'ready' | 'completed' | 'cancelled' | 'expired';
export type RecoveryChannel = 'recovery_email' | 'support';

export interface RecoveryRequest {
  id: string;
  userId: string;
  status: RecoveryStatus;
  channel: RecoveryChannel;
  requestedAt: Date;
  availableAt: Date;
  completedAt: Date | null;
  cancelledAt: Date | null;
  cancelReason: string | null;
  halfwayNotifiedAt: Date | null;
  finalNotifiedAt: Date | null;
}

/** A ready request that is not completed within this window expires. */
export const RECOVERY_COMPLETION_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
const FINAL_NOTICE_BEFORE_MS = 24 * 60 * 60 * 1000;

export function isActiveRecovery(request: Pick<RecoveryRequest, 'status'>): boolean {
  return request.status === 'pending_wait' || request.status === 'ready';
}

export function halfwayAt(request: Pick<RecoveryRequest, 'requestedAt' | 'availableAt'>): Date {
  return new Date(request.requestedAt.getTime() + (request.availableAt.getTime() - request.requestedAt.getTime()) / 2);
}

export function finalNoticeAt(request: Pick<RecoveryRequest, 'availableAt'>): Date {
  return new Date(request.availableAt.getTime() - FINAL_NOTICE_BEFORE_MS);
}

export type RecoveryScheduleAction = 'halfway_notice' | 'final_notice' | 'mark_ready' | 'expire';

/** What the scheduler must do for a request now (in order; at most one of each). */
export function dueActions(request: RecoveryRequest, now: Date): RecoveryScheduleAction[] {
  const actions: RecoveryScheduleAction[] = [];
  if (request.status === 'pending_wait') {
    if (!request.halfwayNotifiedAt && now >= halfwayAt(request)) actions.push('halfway_notice');
    if (!request.finalNotifiedAt && now >= finalNoticeAt(request)) actions.push('final_notice');
    if (request.channel === 'recovery_email' && now >= request.availableAt) actions.push('mark_ready');
  }
  if (isActiveRecovery(request) && now.getTime() >= request.availableAt.getTime() + RECOVERY_COMPLETION_WINDOW_MS) actions.push('expire');
  return actions;
}
