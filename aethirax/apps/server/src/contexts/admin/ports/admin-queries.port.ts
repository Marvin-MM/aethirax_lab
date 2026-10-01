/** Read models and narrow updates behind the Admin API (§14.6). */
export interface SecurityReportView {
  id: string;
  userId: string;
  notificationType: string | null;
  status: 'open' | 'reviewed';
  createdAt: Date;
  createdIp: string;
  reviewedAt: Date | null;
  reviewedBy: string | null;
  reviewNotes: string | null;
}

export interface RecoveryRequestView {
  id: string;
  userId: string;
  status: string;
  channel: string;
  requestedAt: Date;
  availableAt: Date;
  createdIp: string;
}

export interface DeadLetterView {
  id: string;
  kind: string;
  eventId: string | null;
  attempts: number;
  lastError: string | null;
  createdAt: Date;
  /** Non-secret routing details only (subscription / client / sid / event type). */
  summary: Record<string, unknown>;
}

export interface IAdminQueries {
  listSecurityReports(status: 'open' | 'reviewed' | null, limit: number): Promise<SecurityReportView[]>;
  reviewSecurityReport(id: string, reviewerId: string, notes: string): Promise<boolean>;
  listRecoveryRequests(filter: { channel?: string; status?: string }, limit: number): Promise<RecoveryRequestView[]>;
  findRecoveryRequest(id: string): Promise<RecoveryRequestView | null>;
  listDeadLetters(kind: string | null, limit: number): Promise<DeadLetterView[]>;
  /** Webhooks only (back-channel tokens are redacted at dead-letter time). */
  requeueDeadLetter(id: string): Promise<boolean>;
}
