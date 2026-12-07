import React from 'react';
import { ShieldAlert } from 'lucide-react';

export const GuestRestrictionBanner: React.FC = () => {
  return (
    <div className="max-w-2xl mx-auto my-12 p-6 bg-amber-950/30 border border-amber-800/60 rounded-xl shadow-xl flex items-start gap-4">
      <div className="p-3 bg-amber-900/40 text-amber-400 rounded-lg shrink-0">
        <ShieldAlert className="w-6 h-6" />
      </div>
      <div className="space-y-2">
        <h2 className="text-lg font-bold text-white">Guest Account Restrictions</h2>
        <p className="text-sm text-slate-300">
          Your account is currently operating in <span className="text-amber-400 font-semibold">Guest Mode</span>. 
          Guests can view their profile and account settings, but cannot execute security scans or access restricted investigator tools.
        </p>
        <p className="text-xs text-slate-400 pt-1">
          Please contact a system administrator to upgrade your account to <span className="text-cyan-400 font-semibold">Investigator (User)</span> status.
        </p>
      </div>
    </div>
  );
};