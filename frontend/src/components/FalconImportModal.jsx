import React, { useState, useEffect } from 'react';
import { CloudDownload, X, ShieldCheck, Trash2, BookmarkPlus } from 'lucide-react';
import { api } from '../api/client';
import { useToast } from '../hooks/useToast';

const CLOUD_REGIONS = [
  { value: 'us1', label: 'US-1 (us1)' },
  { value: 'us2', label: 'US-2 (us2)' },
  { value: 'eu1', label: 'EU-1 (eu1)' },
  { value: 'usgov1', label: 'US-GOV-1 (usgov1)' },
  { value: 'usgov2', label: 'US-GOV-2 (usgov2)' },
];

function toLocalDateTimeInput(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

/**
 * Modal to fetch CrowdStrike Falcon NGSIEM / LogScale events for a device
 * and time window directly into a new dataset.
 *
 * Analysts can save named Client ID + Cloud Region profiles for reuse;
 * Client Secret is always requested at fetch time and is never stored.
 */
export default function FalconImportModal({ onClose, onImported }) {
  const now = new Date();
  const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);

  const [profiles, setProfiles] = useState([]);
  const [selectedProfileId, setSelectedProfileId] = useState('');
  const [loadingProfiles, setLoadingProfiles] = useState(true);

  const [deviceName, setDeviceName] = useState('');
  const [startTime, setStartTime] = useState(() => toLocalDateTimeInput(oneHourAgo));
  const [endTime, setEndTime] = useState(() => toLocalDateTimeInput(now));
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [cloudRegion, setCloudRegion] = useState('us2');
  const [repository, setRepository] = useState('search-all');
  const [limit, setLimit] = useState('1000');
  const [datasetName, setDatasetName] = useState('');

  const [saveProfile, setSaveProfile] = useState(false);
  const [profileName, setProfileName] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);

  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const toast = useToast();

  const loadProfiles = async () => {
    setLoadingProfiles(true);
    try {
      const list = await api.listFalconProfiles();
      setProfiles(Array.isArray(list) ? list : []);
    } catch {
      setProfiles([]);
    } finally {
      setLoadingProfiles(false);
    }
  };

  useEffect(() => {
    loadProfiles();
  }, []);

  const handleSelectProfile = (value) => {
    setSelectedProfileId(value);
    setClientSecret('');
    if (!value) {
      return;
    }
    const found = profiles.find((p) => String(p.id) === String(value));
    if (found) {
      setClientId(found.client_id);
      setCloudRegion(found.cloud_region || 'us2');
      setRepository(found.repository || 'search-all');
      setSaveProfile(false);
      setProfileName('');
    }
  };

  const handleSaveProfileNow = async () => {
    setError(null);
    const trimmedName = profileName.trim();
    const trimmedId = clientId.trim();
    if (!trimmedName || !trimmedId) {
      setError('Enter both a profile name and a Client ID to save.');
      return;
    }
    setSavingProfile(true);
    try {
      const saved = await api.createFalconProfile({
        name: trimmedName,
        client_id: trimmedId,
        cloud_region: cloudRegion,
        repository: repository.trim() || 'search-all',
      });
      await loadProfiles();
      setSelectedProfileId(String(saved.id));
      setSaveProfile(false);
      setProfileName('');
      toast.success(`Saved Falcon profile "${saved.name}".`);
    } catch (err) {
      setError(err.message || 'Could not save Falcon profile.');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!selectedProfileId) return;
    const found = profiles.find((p) => String(p.id) === String(selectedProfileId));
    if (!found) return;
    if (!confirm(`Delete saved Falcon profile "${found.name}"?`)) return;
    setError(null);
    try {
      await api.deleteFalconProfile(found.id);
      setSelectedProfileId('');
      await loadProfiles();
      toast.success(`Deleted Falcon profile "${found.name}".`);
    } catch (err) {
      setError(err.message || 'Could not delete Falcon profile.');
    }
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError(null);

    const startDate = new Date(startTime);
    const endDate = new Date(endTime);
    if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
      setError('Please enter valid start and end timestamps.');
      return;
    }
    if (startDate >= endDate) {
      setError('Start time must be earlier than end time.');
      return;
    }
    if (saveProfile && !profileName.trim()) {
      setError('Enter a name for the profile to save.');
      return;
    }

    const parsedLimit = limit.trim() === '' ? 0 : Number.parseInt(limit, 10);
    if (Number.isNaN(parsedLimit) || parsedLimit < 0) {
      setError('Max events must be 0 (no limit) or a positive integer.');
      return;
    }

    const payload = {
      device_name: deviceName.trim(),
      start_time: startDate.toISOString(),
      end_time: endDate.toISOString(),
      client_id: clientId.trim(),
      client_secret: clientSecret.trim(),
      cloud_region: cloudRegion,
      repository: repository.trim() || 'search-all',
      limit: parsedLimit,
      save_profile: saveProfile,
    };

    if (selectedProfileId) {
      payload.profile_id = Number(selectedProfileId);
    }
    if (saveProfile) {
      payload.profile_name = profileName.trim();
    }
    if (datasetName.trim()) {
      payload.dataset_name = datasetName.trim();
    }

    setSubmitting(true);
    try {
      const result = await api.importFalcon(payload);
      toast.success(result?.message || 'CrowdStrike Falcon events imported.');
      if (onImported) await onImported(result.dataset_id);
      onClose();
    } catch (err) {
      setError(err.message || 'Failed to fetch events from CrowdStrike Falcon.');
    } finally {
      setSubmitting(false);
    }
  };

  const inputClass =
    'w-full bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-slate-600 rounded p-2 text-sm focus:ring-1 focus:ring-blue-500 outline-none';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 px-4"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="falcon-import-title"
        className="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg shadow-lg p-6 space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CloudDownload size={20} className="text-red-500" aria-hidden="true" />
            <h2 id="falcon-import-title" className="text-lg font-bold">
              Fetch from CrowdStrike Falcon
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Close"
            aria-label="Close"
          >
            <X size={18} />
          </button>
        </div>

        <p className="text-xs text-slate-500 dark:text-slate-400">
          Runs a Falcon NGSIEM / LogScale query for a device and time window and imports the
          matching events as a dataset.
        </p>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          {/* Saved Client ID Profile selector */}
          <div>
            <label
              htmlFor="falcon-saved-profile"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Saved Client ID profile
            </label>
            <div className="flex gap-2">
              <select
                id="falcon-saved-profile"
                value={selectedProfileId}
                onChange={(e) => handleSelectProfile(e.target.value)}
                disabled={submitting || loadingProfiles}
                className={inputClass}
              >
                <option value="">
                  {loadingProfiles ? 'Loading saved profiles…' : 'Manual entry'}
                </option>
                {profiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name} — {profile.client_id} ({profile.cloud_region})
                  </option>
                ))}
              </select>
              {selectedProfileId && (
                <button
                  type="button"
                  onClick={handleDeleteProfile}
                  disabled={submitting}
                  title="Delete selected profile"
                  aria-label="Delete selected profile"
                  className="px-2.5 rounded border border-red-300 dark:border-red-800 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors shrink-0"
                >
                  <Trash2 size={16} />
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label
                htmlFor="falcon-client-id"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Client ID
              </label>
              <input
                id="falcon-client-id"
                type="text"
                value={clientId}
                onChange={(e) => {
                  setClientId(e.target.value);
                  if (selectedProfileId) setSelectedProfileId('');
                }}
                placeholder="CrowdStrike API Client ID"
                required
                disabled={submitting}
                className={inputClass}
              />
            </div>
            <div>
              <label
                htmlFor="falcon-cloud-region"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Cloud region
              </label>
              <select
                id="falcon-cloud-region"
                value={cloudRegion}
                onChange={(e) => setCloudRegion(e.target.value)}
                disabled={submitting}
                className={inputClass}
              >
                {CLOUD_REGIONS.map((region) => (
                  <option key={region.value} value={region.value}>
                    {region.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Save Client ID for reuse */}
          <div className="space-y-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/50 p-2.5">
            <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={saveProfile}
                onChange={(e) => setSaveProfile(e.target.checked)}
                disabled={submitting}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Save Client ID &amp; cloud region for later use</span>
            </label>
            {saveProfile && (
              <div className="flex gap-2">
                <input
                  id="falcon-profile-name"
                  type="text"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  placeholder="Profile name (e.g. Prod US-2)"
                  required={saveProfile}
                  disabled={submitting || savingProfile}
                  className={inputClass}
                />
                <button
                  type="button"
                  onClick={handleSaveProfileNow}
                  disabled={submitting || savingProfile || !profileName.trim() || !clientId.trim()}
                  className="flex items-center gap-1 px-3 py-2 rounded border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-xs font-semibold shrink-0 disabled:opacity-50"
                  title="Save profile without running a query yet"
                >
                  <BookmarkPlus size={14} />
                  {savingProfile ? 'Saving…' : 'Save'}
                </button>
              </div>
            )}
          </div>

          <div>
            <label
              htmlFor="falcon-client-secret"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Client Secret (asked every time)
            </label>
            <input
              id="falcon-client-secret"
              type="password"
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              autoComplete="off"
              placeholder="Enter CrowdStrike API Client Secret"
              required
              disabled={submitting}
              className={inputClass}
            />
          </div>

          <div>
            <label
              htmlFor="falcon-device-name"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Device name (ComputerName)
            </label>
            <input
              id="falcon-device-name"
              type="text"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="e.g. WORKSTATION-01"
              required
              disabled={submitting}
              className={inputClass}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="falcon-start-time"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Start date &amp; time
              </label>
              <input
                id="falcon-start-time"
                type="datetime-local"
                value={startTime}
                onChange={(e) => setStartTime(e.target.value)}
                required
                disabled={submitting}
                className={inputClass}
              />
            </div>
            <div>
              <label
                htmlFor="falcon-end-time"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                End date &amp; time
              </label>
              <input
                id="falcon-end-time"
                type="datetime-local"
                value={endTime}
                onChange={(e) => setEndTime(e.target.value)}
                required
                disabled={submitting}
                className={inputClass}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="falcon-repository"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Repository / View
              </label>
              <input
                id="falcon-repository"
                type="text"
                value={repository}
                onChange={(e) => setRepository(e.target.value)}
                placeholder="search-all"
                disabled={submitting}
                className={inputClass}
              />
            </div>
            <div>
              <label
                htmlFor="falcon-limit"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Max events (0 = no limit)
              </label>
              <input
                id="falcon-limit"
                type="number"
                min={0}
                max={100000}
                value={limit}
                onChange={(e) => setLimit(e.target.value)}
                disabled={submitting}
                className={inputClass}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="falcon-dataset-name"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Dataset name (optional)
            </label>
            <input
              id="falcon-dataset-name"
              type="text"
              value={datasetName}
              onChange={(e) => setDatasetName(e.target.value)}
              disabled={submitting}
              placeholder="Auto-generated from device and time range"
              className={inputClass}
            />
          </div>

          <div className="flex items-start gap-2 rounded bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-700 p-2 text-[11px] text-slate-500 dark:text-slate-400">
            <ShieldCheck size={14} className="shrink-0 mt-0.5 text-emerald-500" aria-hidden="true" />
            <span>
              Client Secret is required every time and is never saved. Saved profiles store only
              the name, Client ID, cloud region, and repository.
            </span>
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400 break-words">
              {error}
            </p>
          )}

          <div className="flex gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="flex-1 bg-slate-200 hover:bg-slate-300 dark:bg-slate-700 dark:hover:bg-slate-600 text-slate-700 dark:text-slate-200 px-3 py-2 rounded font-semibold text-sm transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="flex-1 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-white px-3 py-2 rounded font-semibold text-sm transition-colors"
            >
              {submitting ? 'Fetching & importing…' : 'Fetch & Import'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
