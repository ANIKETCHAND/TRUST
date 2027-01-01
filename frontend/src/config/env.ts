/**
 * Centralized environment configuration.
 * Avoids hardcoding ports, URLs, storage keys, or timing constants across code.
 */
const metaEnv: Record<string, string | undefined> =
  (import.meta as { env?: Record<string, string | undefined> }).env ?? {};

function parsePositiveInt(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

export const ENV = {
  API_BASE_URL: metaEnv.VITE_API_BASE_URL || '/api/v1',
  POLL_INTERVAL_MS: parsePositiveInt(metaEnv.VITE_POLL_INTERVAL_MS, 3000),
  TELEMETRY_REFRESH_MS: parsePositiveInt(metaEnv.VITE_TELEMETRY_REFRESH_MS, 10000),
  REQUEST_TIMEOUT_MS: parsePositiveInt(metaEnv.VITE_REQUEST_TIMEOUT_MS, 30000),
  TOKEN_STORAGE_KEY: 'crossx_token',
  LEGACY_TOKEN_KEYS: ['agenttrust_token', 'access_token'] as const,
  APP_NAME: metaEnv.VITE_APP_NAME || 'CrossX AI Security Platform',
  APP_VERSION: metaEnv.VITE_APP_VERSION || '0.2.0',
} as const;
