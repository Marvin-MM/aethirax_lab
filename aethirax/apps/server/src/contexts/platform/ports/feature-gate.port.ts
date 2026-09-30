/** Kill-switch checks as seen by use cases (implemented by KillSwitchService). */
export interface IFeatureGate {
  isAvailable(key: string): Promise<boolean>;
  /** Throws FEATURE_DISABLED (503) with a clear, non-leaky message. */
  assertAvailable(key: string, message?: string): Promise<void>;
}
