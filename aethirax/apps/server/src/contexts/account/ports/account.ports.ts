/** Security activity shown to the user (§11.3 `GET /activity`). */
export interface ActivityEntry {
  id: string;
  eventType: string;
  ipAddress: string;
  userAgent: string;
  clientId: string | null;
  createdAt: Date;
}

export interface IAccountActivityRepository {
  /** Newest first; keyset pagination (strictly older than the cursor). */
  listForUser(userId: string, eventTypes: readonly string[], limit: number, before: { createdAt: Date; id: string } | null): Promise<ActivityEntry[]>;
}
