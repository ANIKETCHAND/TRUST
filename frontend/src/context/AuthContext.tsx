import React, { createContext, useContext, useState, useEffect, type ReactNode } from 'react';
import { api } from '../services/api.client';
import { tokenStorage } from '../utils/tokenStorage';

export interface UserProfile {
  id: string;
  username: string;
  email?: string;
  role: string;
  tenant_id?: string;
}

interface AuthContextValue {
  user: UserProfile | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [token, setToken] = useState<string | null>(() => tokenStorage.get());
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    async function loadUser() {
      const storedToken = tokenStorage.get();
      if (!storedToken) {
        setIsLoading(false);
        return;
      }
      try {
        const profile = await api.getCurrentUser();
        setUser(profile);
      } catch (err) {
        console.warn('Failed to validate active session token:', err);
        api.logout();
        setToken(null);
        setUser(null);
      } finally {
        setIsLoading(false);
      }
    }
    loadUser();
  }, []);

  const login = async (username: string, password: string) => {
    const res = await api.login({ username, password });
    if (!res?.access_token) {
      api.logout();
      setToken(null);
      setUser(null);
      throw new Error('Authentication failed: server did not return an access token.');
    }
    try {
      const profile = await api.getCurrentUser();
      setToken(res.access_token);
      setUser(profile);
    } catch (err) {
      // Fail closed: never fabricate a privileged admin profile when session verification fails
      api.logout();
      setToken(null);
      setUser(null);
      throw err;
    }
  };

  const logout = () => {
    api.logout();
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!token && !!user,
        isLoading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextValue => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
