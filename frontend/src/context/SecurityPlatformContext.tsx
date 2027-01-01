import React, { createContext, useContext, useState, useEffect, useCallback, useRef, type ReactNode } from 'react';
import { api } from '../services/api.client';
import { ENV } from '../config/env';
import { useRouter } from './RouterContext';

export type PlatformTab =
  | 'overview'
  | 'threat-map'
  | 'active-defense'
  | 'agents'
  | 'tools'
  | 'monitor'
  | 'guardian'
  | 'delegations'
  | 'provenance'
  | 'policies'
  | 'endpoints'
  | 'browser-shield'
  | 'integrations'
  | 'incidents'
  | 'reports'
  | 'audit'
  | 'agent-runner'
  | 'settings';

export type ActiveTabId = PlatformTab;

export interface SecurityPlatformContextValue {
  activeTab: PlatformTab;
  setActiveTab: (tab: PlatformTab, options?: { replace?: boolean }) => void;
  scrollToChapter: (tab: PlatformTab, instant?: boolean) => void;
  isProgrammaticScrollRef: React.MutableRefObject<boolean>;
  isAutoPolling: boolean;
  autoRefresh: boolean;
  toggleAutoPolling: () => void;
  setAutoRefresh: (val: boolean) => void;
  refreshInterval: number;
  setRefreshInterval: (val: number) => void;
  refreshTrigger: number;
  triggerRefresh: () => void;
  triggerGlobalRefresh: () => void;
  health: any;
  healthError: string | null;
  checkHealth: () => Promise<void>;
  isSidebarCollapsed: boolean;
  toggleSidebarCollapse: () => void;
  isMobileMenuOpen: boolean;
  setIsMobileMenuOpen: (open: boolean) => void;
  isSearchOpen: boolean;
  setIsSearchOpen: (open: boolean) => void;
  toggleSearch: () => void;
  selectedOrg: string;
  setSelectedOrg: (org: string) => void;
}

const SecurityPlatformContext = createContext<SecurityPlatformContextValue | undefined>(undefined);

export const SecurityPlatformProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const { activeTab, setActiveTab } = useRouter();
  const [isAutoPolling, setIsAutoPolling] = useState(true);
  const [refreshInterval, setRefreshInterval] = useState<number>(ENV.POLL_INTERVAL_MS);
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [health, setHealth] = useState<any>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [selectedOrg, setSelectedOrg] = useState('SOC-PRIMARY');

  const isProgrammaticScrollRef = useRef<boolean>(false);
  const scrollEndTimerRef = useRef<any>(null);

  const scrollToChapter = useCallback(
    (tab: PlatformTab, instant: boolean = false) => {
      isProgrammaticScrollRef.current = true;
      if (scrollEndTimerRef.current) {
        clearTimeout(scrollEndTimerRef.current);
      }

      setActiveTab(tab);

      const el = document.getElementById(tab);
      if (el) {
        el.scrollIntoView({ behavior: instant ? 'auto' : 'smooth', block: 'start' });
      }

      scrollEndTimerRef.current = setTimeout(
        () => {
          isProgrammaticScrollRef.current = false;
        },
        instant ? 50 : 1200
      );
    },
    [setActiveTab]
  );

  const toggleSidebarCollapse = useCallback(() => {
    setIsSidebarCollapsed((prev) => !prev);
  }, []);

  const toggleSearch = useCallback(() => {
    setIsSearchOpen((prev) => !prev);
  }, []);

  const triggerRefresh = useCallback(() => {
    setRefreshTrigger((prev) => prev + 1);
  }, []);

  const triggerGlobalRefresh = useCallback(() => {
    setRefreshTrigger((prev) => prev + 1);
  }, []);

  const toggleAutoPolling = useCallback(() => {
    setIsAutoPolling((prev) => !prev);
  }, []);

  const setAutoRefresh = useCallback((val: boolean) => {
    setIsAutoPolling(val);
  }, []);

  const checkHealth = useCallback(async () => {
    try {
      const res = await api.getHealth();
      setHealth(res);
      setHealthError(null);
    } catch (err: any) {
      const msg = err?.message || 'Failed to query platform health';
      setHealthError(msg);
      console.error('Failed to query platform health:', err);
    }
  }, []);

  useEffect(() => {
    checkHealth();
    return () => {
      if (scrollEndTimerRef.current) {
        clearTimeout(scrollEndTimerRef.current);
      }
    };
  }, [checkHealth]);

  // Global keyboard shortcuts (Ctrl+B for sidebar, Ctrl+K for search)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Ctrl+B: Toggle Sidebar
      if ((e.ctrlKey || e.metaKey) && (e.key === 'b' || e.key === 'B')) {
        e.preventDefault();
        toggleSidebarCollapse();
      }
      // Ctrl+K: Toggle Command Palette / Search
      if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        toggleSearch();
      }
      // ESC: Close search if open
      if (e.key === 'Escape') {
        setIsSearchOpen(false);
        setIsMobileMenuOpen(false);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [toggleSidebarCollapse, toggleSearch]);

  return (
    <SecurityPlatformContext.Provider
      value={{
        activeTab,
        setActiveTab,
        scrollToChapter,
        isProgrammaticScrollRef,
        isAutoPolling,
        autoRefresh: isAutoPolling,
        toggleAutoPolling,
        setAutoRefresh,
        refreshInterval,
        setRefreshInterval,
        refreshTrigger,
        triggerRefresh,
        triggerGlobalRefresh,
        health,
        healthError,
        checkHealth,
        isSidebarCollapsed,
        toggleSidebarCollapse,
        isMobileMenuOpen,
        setIsMobileMenuOpen,
        isSearchOpen,
        setIsSearchOpen,
        toggleSearch,
        selectedOrg,
        setSelectedOrg,
      }}
    >
      {children}
    </SecurityPlatformContext.Provider>
  );
};

export const useSecurityPlatform = () => {
  const context = useContext(SecurityPlatformContext);
  if (!context) {
    throw new Error('useSecurityPlatform must be used within a SecurityPlatformProvider');
  }
  return context;
};
