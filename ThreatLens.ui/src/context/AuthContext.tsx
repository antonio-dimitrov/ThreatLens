import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import api from '../api/client';

export interface User {
  email: string;
  roles: string[];
  isAdmin: boolean;
  isGuest: boolean;
  profilePictureUrl?: string;
}

interface AuthContextType {
  user: User | null;
  token: string | null;
  login: (token: string) => void;
  logout: () => void;
  updateProfilePicture: (url: string) => void;
  loading: boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const parseJwt = (token: string) => {
  try {
    const base64Url = token.split('.')[1];
    const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const jsonPayload = decodeURIComponent(
      atob(base64)
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    return JSON.parse(jsonPayload);
  } catch {
    return null;
  }
};

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('token'));
  const [loading, setLoading] = useState<boolean>(true);

  const logout = useCallback(() => {
    localStorage.removeItem('token');
    setToken(null);
    setUser(null);
    setLoading(false);
  }, []);

  const initializeUser = useCallback(
    async (jwtToken: string) => {
      try {
        const decoded: any = parseJwt(jwtToken);
        if (!decoded) {
          logout();
          return;
        }

        const email =
          decoded['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'] ||
          decoded['email'] ||
          '';

        const rawRoles =
          decoded['http://schemas.microsoft.com/ws/2008/06/identity/claims/role'] ||
          decoded['role'] ||
          [];
        const roles: string[] = Array.isArray(rawRoles) ? rawRoles : [rawRoles].filter(Boolean);

        const isAdmin = roles.includes('Admin');
        const isGuest = roles.includes('Guest') && !isAdmin;

        let profilePictureUrl: string | undefined = undefined;
        try {
          const res = await api.get('/profile', {
            headers: { Authorization: `Bearer ${jwtToken}` },
          });
          profilePictureUrl = res.data?.profilePictureUrl ?? res.data?.PictureUrl ?? undefined;
        } catch (err) {
          console.warn('Could not fetch extra profile details', err);
        }

        setUser({
          email,
          roles,
          isAdmin,
          isGuest,
          profilePictureUrl,
        });
      } catch (error) {
        console.error('Failed to parse token or load user', error);
        logout();
      } finally {
        setLoading(false);
      }
    },
    [logout]
  );

  useEffect(() => {
    if (token) {
      setLoading(true);
      initializeUser(token);
    } else {
      setLoading(false);
    }
  }, [token, initializeUser]);

  const login = (newToken: string) => {
    localStorage.setItem('token', newToken);
    setToken(newToken);
  };

  const updateProfilePicture = (url: string) => {
    setUser((prev) => (prev ? { ...prev, profilePictureUrl: url } : null));
  };

  return (
    <AuthContext.Provider value={{ user, token, login, logout, updateProfilePicture, loading }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};