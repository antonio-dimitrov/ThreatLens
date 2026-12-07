import React from 'react';
import { Link } from 'react-router-dom';
import { Shield, Lock, Activity, Users, ArrowRight } from 'lucide-react';

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col justify-between">
      {/* Навигация за публичната част */}
      <header className="border-b border-slate-800 bg-slate-900/60 backdrop-blur px-8 py-4 flex items-center justify-between">
        <div className="flex items-center gap-2 font-bold text-white text-xl tracking-wide">
          <Shield className="w-6 h-6 text-cyan-400" /> ThreatLens
        </div>
        <div className="flex items-center gap-4 text-sm font-semibold">
          <Link to="/login" className="text-slate-300 hover:text-white transition">
            Sign In
          </Link>
          <Link 
            to="/login" 
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg transition shadow-lg shadow-cyan-900/30"
          >
            Get Started
          </Link>
        </div>
      </header>

      {/* Херо секция */}
      <main className="max-w-5xl mx-auto px-6 py-20 text-center space-y-8">
        

        <h1 className="text-4xl md:text-6xl font-extrabold tracking-tight text-white">
          Intelligence and Threat Analysis <span className="text-cyan-400">Simplified</span>.
        </h1>

        <p className="max-w-2xl mx-auto text-slate-400 text-base md:text-lg">
          ThreatLens provides investigators and security teams with robust target scanning, role-based access management, and comprehensive threat auditing tools.
        </p>

        <div className="flex items-center justify-center gap-4 pt-4">
          <Link 
            to="/login" 
            className="flex items-center gap-2 px-6 py-3 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold rounded-xl transition shadow-xl shadow-cyan-900/40"
          >
            Register / Login <ArrowRight className="w-4 h-4" />
          </Link>
        </div>

        {/* Секция с основни характеристики */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-16 text-left">
          <div className="bg-slate-900/60 border border-slate-800 p-6 rounded-2xl space-y-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-950 text-cyan-400 flex items-center justify-center border border-cyan-800">
              <Activity className="w-5 h-5" />
            </div>
            <h2 className="text-lg font-bold text-white">Advanced Scans</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Run targeted checks against IP addresses and domains seamlessly integrated with external threat databases.
            </p>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 p-6 rounded-2xl space-y-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-950 text-cyan-400 flex items-center justify-center border border-cyan-800">
              <Lock className="w-5 h-5" />
            </div>
            <h2 className="text-lg font-bold text-white">Role-Based Access</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Strict multi-tier security separation ensuring safe execution of sensitive audit operations.
            </p>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 p-6 rounded-2xl space-y-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-950 text-cyan-400 flex items-center justify-center border border-cyan-800">
              <Users className="w-5 h-5" />
            </div>
            <h2 className="text-lg font-bold text-white">Investigator Management</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Complete administrative oversight to monitor registered users, manage roles, and review audit trails.
            </p>
          </div>
        </div>
      </main>

      {/* Футър */}
      <footer className="border-t border-slate-800 bg-slate-900/30 text-center py-6 text-xs text-slate-500">
        &copy; {new Date().getFullYear()} ThreatLens Security Platform. All rights reserved.
      </footer>
    </div>
  );
};