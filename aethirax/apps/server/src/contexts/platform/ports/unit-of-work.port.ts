/**
 * Unit of work (§12.1): a state change and the outbox rows it causes
 * (product events, back-channel logout tokens, security notifications)
 * commit in one database transaction, or not at all.
 *
 * Repositories join the open unit of work automatically; use cases only
 * mark its boundary. Redis is outside every unit of work: Redis writes made
 * inside one take effect immediately and are not rolled back.
 */
export interface IUnitOfWork {
  /** Runs `work` in one database transaction; joins the enclosing one when already inside a unit of work. */
  run<T>(work: () => Promise<T>): Promise<T>;
  /**
   * Defers `task` until the enclosing unit of work commits (dropped if it
   * rolls back). Outside a unit of work the task runs immediately.
   */
  afterCommit(task: () => Promise<unknown>): Promise<void>;
  /** True while the caller runs inside a unit of work. */
  isActive(): boolean;
}

/** No transaction at all: for unit tests and wiring without a database. */
export const immediateUnitOfWork: IUnitOfWork = {
  run: (work) => work(),
  afterCommit: async (task) => {
    await task();
  },
  isActive: () => false,
};
