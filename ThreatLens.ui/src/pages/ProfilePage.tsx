import React, { useState, useRef, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import api from '../api/client';
import { User, Trash2, AlertTriangle, Camera } from 'lucide-react';

export const ProfilePage: React.FC = () => {
  const { user, token, logout, updateProfilePicture } = useAuth();
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [uploadingPic, setUploadingPic] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [localPic, setLocalPic] = useState<string | undefined>(user?.profilePictureUrl);
  const [isImageModalOpen, setIsImageModalOpen] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setLocalPic(user?.profilePictureUrl);
  }, [user?.profilePictureUrl]);

  const username = user?.email?.split('@')[0] || 'Unknown';

  const handlePictureClick = () => {
    fileInputRef.current?.click();
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (!file.type.startsWith('image/')) {
      alert('Please select a valid image file.');
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      alert('File is too large. Max size is 2MB.');
      return;
    }

    setError(null);
    const reader = new FileReader();
    reader.onloadend = async () => {
      const base64String = reader.result as string;
      setUploadingPic(true);

      try {
        const res = await api.put(
          '/profile/picture',
          { pictureUrl: base64String },
          token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
        );

        const savedUrl: string =
          res.data?.profilePictureUrl ?? res.data?.pictureUrl ?? base64String;

        setLocalPic(savedUrl);
        updateProfilePicture(savedUrl);
      } catch (err: any) {
        console.error(err);
        const errData = err.response?.data;
        const message =
          typeof errData === 'object'
            ? errData.title || errData.message || JSON.stringify(errData)
            : errData || 'Failed to upload picture.';
        setError(message);
        alert(message);
      } finally {
        setUploadingPic(false);
        if (fileInputRef.current) {
          fileInputRef.current.value = '';
        }
      }
    };
    reader.readAsDataURL(file);
  };

  const handleDeleteAccount = async () => {
    const isConfirmed = window.confirm(
      'Are you absolutely sure you want to delete your account? This action cannot be undone and all your scan history will be lost.'
    );

    if (!isConfirmed) return;

    setLoading(true);
    setError(null);

    try {
      await api.delete(
        '/profile',
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );
      logout();
      navigate('/login');
    } catch (err) {
      console.error(err);
      setError('Failed to delete account. Please try again.');
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto px-4 py-12">
      {isImageModalOpen && localPic && (
        <div
          className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4"
          onClick={() => setIsImageModalOpen(false)}
        >
          <img
            src={localPic}
            alt="Profile Full"
            className="max-w-full max-h-[80vh] object-contain rounded-lg shadow-2xl border border-slate-700"
            onClick={(e) => e.stopPropagation()}
          />
          <button
            type="button"
            className="absolute top-6 right-6 p-2 text-white/70 hover:text-white hover:bg-white/10 rounded-full transition cursor-pointer"
            onClick={() => setIsImageModalOpen(false)}
          >
            ✕
          </button>
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 shadow-2xl space-y-8">
        <div className="flex items-center gap-6 border-b border-slate-800 pb-6">
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileChange}
            accept="image/*"
            className="hidden"
          />

          <div className="flex flex-col items-center gap-3 shrink-0">
            <div
              className="relative w-24 h-24 cursor-pointer hover:opacity-80 transition"
              onClick={() => (localPic ? setIsImageModalOpen(true) : handlePictureClick())}
              title={localPic ? 'View Picture' : 'Upload Picture'}
            >
              {localPic ? (
                <img
                  src={localPic}
                  alt="Profile"
                  className="w-full h-full rounded-full object-cover border-[3px] border-cyan-800"
                />
              ) : (
                <div className="w-full h-full rounded-full bg-cyan-950 text-cyan-400 border-[3px] border-cyan-800 flex items-center justify-center">
                  <User className="w-10 h-10" />
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={handlePictureClick}
              disabled={uploadingPic}
              className="flex items-center gap-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer disabled:opacity-50"
            >
              <Camera className="w-3.5 h-3.5" />
              {uploadingPic ? 'Uploading...' : 'Change Picture'}
            </button>
          </div>

          <div>
            <h1 className="text-2xl font-bold text-white">Profile Settings</h1>
            <p className="text-slate-400 text-sm">Manage your account and preferences</p>
          </div>
        </div>

        <div className="space-y-5 text-sm">
          <div>
            <label className="text-xs text-slate-500 block mb-1 uppercase tracking-wider font-semibold">
              Username
            </label>
            <p className="text-xl text-white font-semibold">{username}</p>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1 uppercase tracking-wider font-semibold">
              Email Address
            </label>
            <p className="text-slate-300">{user?.email}</p>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1 uppercase tracking-wider font-semibold">
              Account Role
            </label>
            <span
              className={`inline-block mt-1 px-3 py-1 text-xs font-bold rounded-full ${
                user?.isAdmin
                  ? 'bg-amber-950 text-amber-400 border border-amber-800'
                  : 'bg-slate-800 text-slate-300 border border-slate-700'
              }`}
            >
              {user?.isAdmin ? 'Administrator' : 'Standard Investigator'}
            </span>
          </div>
        </div>

        {error && (
          <div className="p-3 bg-red-950/60 border border-red-800 text-red-300 rounded text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}

        <div className="pt-6 border-t border-slate-800 mt-8">
          <h3 className="text-red-400 font-semibold mb-2 text-sm">Danger Zone</h3>
          <p className="text-xs text-slate-500 mb-4">
            Once you delete your account, there is no going back. All your threat intelligence history
            will be permanently deleted.
          </p>
          <button
            type="button"
            onClick={handleDeleteAccount}
            disabled={loading}
            className="flex items-center gap-2 px-4 py-2 bg-red-950/40 hover:bg-red-900 border border-red-800 text-red-400 hover:text-white rounded-lg text-sm transition font-semibold cursor-pointer disabled:opacity-50"
          >
            <Trash2 className="w-4 h-4" />
            {loading ? 'Deleting...' : 'Delete Account'}
          </button>
        </div>
      </div>
    </div>
  );
};

export default ProfilePage;