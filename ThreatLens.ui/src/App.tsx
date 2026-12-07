import React from 'react';
import { BrowserRouter, Routes, Route, Navigate, Link } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { AdminPage } from './pages/AdminPage';
import { ProfilePage } from './pages/ProfilePage';
import { AdminUsersPage } from './pages/AdminUsersPage';
import { Shield, LogOut } from 'lucide-react';
import { ScanDetailsPage } from './pages/ScanDetailsPage';

const Navbar: React.FC = () => {
  const { user, logout } = useAuth();
  const username = user?.email?.split('@')[0] || 'User';

  return (
    <nav className="border-b border-slate-800 bg-slate-900/60 backdrop-blur sticky top-0 z-50 px-6 py-3 flex items-center justify-between">
      <Link to="/" className="flex items-center gap-2 font-bold text-white text-lg tracking-wide">
        <Shield className="w-5 h-5 text-cyan-400" /> ThreatLens
      </Link>
      
      <div className="flex items-center gap-4 text-xs">
        {user?.isAdmin && (
          <div className="flex items-center gap-2 mr-2">
            <Link to="/admin" className="px-3 py-1.5 rounded text-cyan-400 hover:bg-slate-800 font-semibold transition">
              Scans Audit
            </Link>
            <Link to="/admin/users" className="px-3 py-1.5 rounded text-amber-400 hover:bg-slate-800 font-semibold transition">
              Users
            </Link>
          </div>
        )}
        
        <Link 
          to="/profile" 
          className="flex items-center gap-2 text-slate-300 font-medium hover:text-cyan-400 transition cursor-pointer"
          title="View Profile"
        >
          {user?.profilePictureUrl ? (
             <img src={user.profilePictureUrl} alt="Profile" className="w-7 h-7 rounded-full object-cover border border-slate-700" />
          ) : (
             <div className="w-7 h-7 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-[10px] font-bold">
               {username.charAt(0).toUpperCase()}
             </div>
          )}
          <span>{username}</span>
        </Link>

        <button
          onClick={logout}
          className="text-slate-500 hover:text-red-400 transition cursor-pointer ml-2"
          title="Sign out"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </nav>
  );
};

const ProtectedRoute: React.FC<{ children: React.ReactNode; adminOnly?: boolean }> = ({
  children,
  adminOnly,
}) => {
  const { token, user } = useAuth();
  
  // Ако няма токен (не е логнат), го пращаме към началната публична страница ( LandingPage )
  if (!token) return <Navigate to="/" replace />;
  
  if (adminOnly && !user?.isAdmin) return <Navigate to="/" replace />;
  
  return (
    <>
      <Navbar />
      {children}
    </>
  );
};

// Публичен маршрут: ако потребителят ВЕЧЕ е логнат, го пренасочваме директно към таблото
const PublicRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { token } = useAuth();
  if (token) return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
};

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Публична начална страница за нелогнати гости */}
          <Route path="/" element={<PublicRoute><LandingPage /></PublicRoute>} />
          
          {/* Страница за вход / регистрация */}
          <Route path="/login" element={<PublicRoute><LoginPage /></PublicRoute>} />
          
          {/* Защитени страници за логнати потребители */}
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          
          <Route
            path="/profile"
            element={
              <ProtectedRoute>
                <ProfilePage />
              </ProtectedRoute>
            }
          />
          
          <Route
            path="/admin"
            element={
              <ProtectedRoute adminOnly>
                <AdminPage />
              </ProtectedRoute>
            }
          />

          <Route
            path="/admin/users"
            element={
              <ProtectedRoute adminOnly>
                <AdminUsersPage />
              </ProtectedRoute>
            }
          />

          <Route
             path="/scans/:id"
             element={
              <ProtectedRoute>
                <ScanDetailsPage />
              </ProtectedRoute>
             }
          />

          {/* Catch-all */}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};