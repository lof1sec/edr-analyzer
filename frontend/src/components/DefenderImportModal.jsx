import React, { useState } from 'react';
import { CloudDownload, X, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { useToast } from '../hooks/useToast';

function toLocalDateTimeInput(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

/**
 * Modal to fetch Defender XDR Advanced Hunting events for a specific device
 * and time window directly into a new dataset.
 *
 * Credentials are sent only for the live fetch request and are never stored.
 */
export default function DefenderImportModal({ onClose, onImported }) {
  const now = new Date();
  const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);

  const [deviceName, setDeviceName] = useState('');
  const [startTime, setStartTime] = useState(() => toLocalDateTimeInput(oneHourAgo));
  const [endTime, setEndTime] = useState(() => toLocalDateTimeInput(now));
  const [tenantId, setTenantId] = useState('');
  const [authMethod, setAuthMethod] = useState('refresh_token');
  const [refreshToken, setRefreshToken] = useState('');
  const [clientId, setClientId] = useState('');
  const [estsCookie, setEstsCookie] = useState('');
  const [includeTimeline, setIncludeTimeline] = useState(true);
  const [timelineSearch, setTimelineSearch] = useState('AmsiContentDetails');
  const [datasetName, setDatasetName] = useState('');
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const toast = useToast();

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

    const payload = {
      device_name: deviceName.trim(),
      start_time: startDate.toISOString(),
      end_time: endDate.toISOString(),
      tenant_id: tenantId.trim(),
      auth_method: authMethod,
      include_timeline: includeTimeline,
    };

    if (includeTimeline && timelineSearch.trim()) {
      payload.timeline_search = timelineSearch.trim();
    }

    if (authMethod === 'refresh_token') {
      payload.refresh_token = refreshToken.trim();
      if (clientId.trim()) payload.client_id = clientId.trim();
    } else {
      payload.ests_cookie = estsCookie.trim();
    }
    if (datasetName.trim()) {
      payload.dataset_name = datasetName.trim();
    }

    setSubmitting(true);
    try {
      const result = await api.importDefender(payload);
      toast.success(result?.message || 'Defender events imported.');
      if (onImported) await onImported(result.dataset_id);
      onClose();
    } catch (err) {
      setError(err.message || 'Failed to fetch events from Defender XDR.');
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
        aria-labelledby="defender-import-title"
        className="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg shadow-lg p-6 space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CloudDownload size={20} className="text-blue-500" aria-hidden="true" />
            <h2 id="defender-import-title" className="text-lg font-bold">
              Fetch from Defender XDR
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
          Runs the unified 11-table Defender Advanced Hunting query for a device and time window
          and imports the results as a dataset.
        </p>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label
              htmlFor="defender-device-name"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Device name
            </label>
            <input
              id="defender-device-name"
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
                htmlFor="defender-start-time"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                Start date &amp; time
              </label>
              <input
                id="defender-start-time"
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
                htmlFor="defender-end-time"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                End date &amp; time
              </label>
              <input
                id="defender-end-time"
                type="datetime-local"
                value={endTime}
                onChange={(e) => setEndTime(e.target.value)}
                required
                disabled={submitting}
                className={inputClass}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="defender-tenant-id"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Tenant ID {authMethod === 'ests_cookie' ? '(optional)' : ''}
            </label>
            <input
              id="defender-tenant-id"
              type="text"
              value={tenantId}
              onChange={(e) => setTenantId(e.target.value)}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              required={authMethod === 'refresh_token'}
              disabled={submitting}
              className={inputClass}
            />
          </div>

          <div>
            <span className="font-semibold text-xs text-slate-500 uppercase mb-1 block">
              Authentication method
            </span>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setAuthMethod('refresh_token')}
                aria-pressed={authMethod === 'refresh_token'}
                disabled={submitting}
                className={`px-3 py-2 rounded border text-xs font-semibold transition-colors ${
                  authMethod === 'refresh_token'
                    ? 'bg-blue-50 border-blue-500 text-blue-700 dark:bg-blue-900/30 dark:border-blue-400 dark:text-blue-200'
                    : 'bg-slate-50 border-slate-300 text-slate-600 dark:bg-slate-900 dark:border-slate-600 dark:text-slate-300'
                }`}
              >
                OAuth Refresh Token
              </button>
              <button
                type="button"
                onClick={() => setAuthMethod('ests_cookie')}
                aria-pressed={authMethod === 'ests_cookie'}
                disabled={submitting}
                className={`px-3 py-2 rounded border text-xs font-semibold transition-colors ${
                  authMethod === 'ests_cookie'
                    ? 'bg-blue-50 border-blue-500 text-blue-700 dark:bg-blue-900/30 dark:border-blue-400 dark:text-blue-200'
                    : 'bg-slate-50 border-slate-300 text-slate-600 dark:bg-slate-900 dark:border-slate-600 dark:text-slate-300'
                }`}
              >
                ESTS Persistent Cookie
              </button>
            </div>
          </div>

          {authMethod === 'refresh_token' ? (
            <>
              <div>
                <label
                  htmlFor="defender-refresh-token"
                  className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
                >
                  OAuth 2.0 Refresh Token
                </label>
                <input
                  id="defender-refresh-token"
                  type="password"
                  value={refreshToken}
                  onChange={(e) => setRefreshToken(e.target.value)}
                  autoComplete="off"
                  required
                  disabled={submitting}
                  placeholder="Paste refresh token"
                  className={inputClass}
                />
              </div>
              <div>
                <label
                  htmlFor="defender-client-id"
                  className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
                >
                  Client ID (optional)
                </label>
                <input
                  id="defender-client-id"
                  type="text"
                  value={clientId}
                  onChange={(e) => setClientId(e.target.value)}
                  disabled={submitting}
                  placeholder="Default: 1fec8e78-bce4-4aaf-ab1b-5451cc387264 (Teams)"
                  className={inputClass}
                />
              </div>
            </>
          ) : (
            <div>
              <label
                htmlFor="defender-ests-cookie"
                className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
              >
                ESTSAUTHPERSISTENT Cookie
              </label>
              <input
                id="defender-ests-cookie"
                type="password"
                value={estsCookie}
                onChange={(e) => setEstsCookie(e.target.value)}
                autoComplete="off"
                required
                disabled={submitting}
                placeholder="Paste ESTSAUTHPERSISTENT cookie value"
                className={inputClass}
              />
            </div>
          )}

          <div className="space-y-2 rounded border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/50 p-2.5">
            <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={includeTimeline}
                onChange={(e) => setIncludeTimeline(e.target.checked)}
                disabled={submitting}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Include Device Timeline events (e.g. AMSI scripts &amp; ancestor chains)</span>
            </label>
            {includeTimeline && (
              <div>
                <label
                  htmlFor="defender-timeline-search"
                  className="font-semibold text-[11px] text-slate-500 uppercase mb-1 block"
                >
                  Timeline search filter (leave blank for all)
                </label>
                <input
                  id="defender-timeline-search"
                  type="text"
                  value={timelineSearch}
                  onChange={(e) => setTimelineSearch(e.target.value)}
                  disabled={submitting}
                  placeholder="e.g. AmsiContentDetails"
                  className={inputClass}
                />
              </div>
            )}
          </div>

          <div>
            <label
              htmlFor="defender-dataset-name"
              className="font-semibold text-xs text-slate-500 uppercase mb-1 block"
            >
              Dataset name (optional)
            </label>
            <input
              id="defender-dataset-name"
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
            <span>Credentials are used only for this live query and are never saved.</span>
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
