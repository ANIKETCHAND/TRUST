import { ENV } from '../config/env.ts';

/**
 * Single source of truth for browser auth token storage.
 * Writes exclusively to the canonical key while migrating/clearing legacy keys.
 */
export const tokenStorage = {
  get(): string | null {
    if (typeof window === 'undefined') return null;
    try {
      const canonical = window.localStorage.getItem(ENV.TOKEN_STORAGE_KEY);
      if (canonical) return canonical;
      for (const legacyKey of ENV.LEGACY_TOKEN_KEYS) {
        const legacy = window.localStorage.getItem(legacyKey);
        if (legacy) {
          window.localStorage.setItem(ENV.TOKEN_STORAGE_KEY, legacy);
          window.localStorage.removeItem(legacyKey);
          return legacy;
        }
      }
      return null;
    } catch {
      return null;
    }
  },

  set(token: string): void {
    if (typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(ENV.TOKEN_STORAGE_KEY, token);
      for (const legacyKey of ENV.LEGACY_TOKEN_KEYS) {
        window.localStorage.removeItem(legacyKey);
      }
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  },

  clear(): void {
    if (typeof window === 'undefined') return;
    try {
      window.localStorage.removeItem(ENV.TOKEN_STORAGE_KEY);
      for (const legacyKey of ENV.LEGACY_TOKEN_KEYS) {
        window.localStorage.removeItem(legacyKey);
      }
    } catch {
      // Ignore storage access errors
    }
  },
};
