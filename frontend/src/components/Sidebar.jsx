import React, { useState, useRef } from 'react';
import {
  Upload,
  CloudDownload,
  Download,
  FilePlus2,
  X,
  Database,
  Menu,
  LogOut,
  KeyRound,
  Sun,
  Moon,
  Monitor,
} from 'lucide-react';
import { api } from '../api/client';
import ChangePasswordModal from './ChangePasswordModal';
import DefenderImportModal from './DefenderImportModal';
import FalconImportModal from './FalconImportModal';
import EmptyState from './EmptyState';
import { useToast } from '../hooks/useToast';
import { createUploadForm } from '../utils/uploadForm';

const THEME_META = {
  light: { Icon: Sun, label: 'Light' },
  dark: { Icon: Moon, label: 'Dark' },
  system: { Icon: Monitor, label: 'System' },
};

export default function Sidebar({
  datasets,
  activeDataset,
  setActiveDataset,
  fetchDatasets,
  onDatasetUpdated,
  isUploading,
  setIsUploading,
  isOpen,
  setIsOpen,
  username,
  onLogout,
  theme,
  onCycleTheme,
}) {
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [showDefenderImport, setShowDefenderImport] = useState(false);
  const [showFalconImport, setShowFalconImport] = useState(false);
  const [downloadMenuId, setDownloadMenuId] = useState(null);
  const [downloadingId, setDownloadingId] = useState(null);
  const [appendingId, setAppendingId] = useState(null);
  const appendTargetRef = useRef(null);
  const appendInputRef = useRef(null);
  const [uploadTimezone, setUploadTimezone] = useState('America/Santiago');
  const toast = useToast();
  const { Icon: ThemeIcon, label: themeLabel } = THEME_META[theme] || THEME_META.system;

  const handleFileUpload = async (event) => {
    const file = event.target.files[0];
    if (!file) return;

    setIsUploading(true);
    const formData = createUploadForm(file, uploadTimezone);

    try {
      const result = await api.uploadDataset(formData);
      await fetchDatasets();
      toast.success(result?.message || 'Dataset uploaded.');
    } catch (error) {
      toast.error(error.message || 'Upload failed.');
    } finally {
      setIsUploading(false);
      event.target.value = null;
    }
  };

  const handleDelete = async (id, e) => {
    e.stopPropagation();
    if (!confirm('Are you sure you want to delete this dataset?')) return;
    try {
      await api.deleteDataset(id);
      if (activeDataset === id) setActiveDataset(null);
      fetchDatasets();
      toast.success('Dataset deleted.');
    } catch (err) {
      toast.error(err.message || 'Could not delete the dataset.');
    }
  };

  const handleDefenderImported = async (datasetId) => {
    await fetchDatasets();
    if (datasetId) setActiveDataset(datasetId);
  };

  const handleDownload = async (dataset, format, e) => {
    e.stopPropagation();
    setDownloadMenuId(null);
    setDownloadingId(dataset.id);
    try {
      const { filename } = await api.downloadDataset(dataset.id, format, dataset.name);
      toast.success(`Downloaded ${filename}`);
    } catch (err) {
      toast.error(err.message || 'Could not download dataset.');
    } finally {
      setDownloadingId(null);
    }
  };

  const triggerAppendUpload = (datasetId, e) => {
    e.stopPropagation();
    appendTargetRef.current = datasetId;
    if (appendInputRef.current) appendInputRef.current.click();
  };

  const handleAppendFileChange = async (event) => {
    const file = event.target.files?.[0];
    const targetId = appendTargetRef.current;
    event.target.value = null;
    if (!file || !targetId) return;

    setAppendingId(targetId);
    const formData = createUploadForm(file, uploadTimezone);
    try {
      const result = await api.appendDataset(targetId, formData);
      await fetchDatasets();
      if (onDatasetUpdated) onDatasetUpdated(targetId);
      toast.success(result?.message || 'Logs added to dataset.');
    } catch (err) {
      toast.error(err.message || 'Could not add logs to dataset.');
    } finally {
      setAppendingId(null);
      appendTargetRef.current = null;
    }
  };

  if (!isOpen) {
    return (
      <>
        <div className="w-16 h-full bg-white dark:bg-slate-800 border-r border-slate-200 dark:border-slate-700 flex flex-col items-center py-4 transition-all duration-300 z-30 shrink-0">
          <button
            onClick={() => setIsOpen(true)}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Open sidebar"
            aria-label="Open sidebar"
          >
            <Menu size={24} />
          </button>
          <button
            onClick={onCycleTheme}
            className="mt-auto p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title={`Theme: ${themeLabel}`}
            aria-label={`Theme: ${themeLabel}. Click to change.`}
          >
            <ThemeIcon size={20} />
          </button>
          <button
            onClick={() => setShowChangePassword(true)}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Change password"
            aria-label="Change password"
          >
            <KeyRound size={20} />
          </button>
          <button
            onClick={onLogout}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Sign out"
            aria-label="Sign out"
          >
            <LogOut size={20} />
          </button>
        </div>
        {showChangePassword && (
          <ChangePasswordModal onClose={() => setShowChangePassword(false)} />
        )}
        {showDefenderImport && (
          <DefenderImportModal
            onClose={() => setShowDefenderImport(false)}
            onImported={handleDefenderImported}
          />
        )}
        {showFalconImport && (
          <FalconImportModal
            onClose={() => setShowFalconImport(false)}
            onImported={handleDefenderImported}
          />
        )}
      </>
    );
  }

  return (
    <div className="w-80 h-full bg-white dark:bg-slate-800 border-r border-slate-200 dark:border-slate-700 flex flex-col transition-all duration-300 z-30 shrink-0 max-md:absolute max-md:inset-y-0 max-md:left-0 max-md:shadow-xl">
      <div className="p-4 border-b border-slate-200 dark:border-slate-700 flex justify-between items-center">
        <div className="flex items-center gap-2">
          <Database size={24} className="text-blue-500" aria-hidden="true" />
          <h1 className="text-xl font-bold truncate">EDR Analyzer</h1>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={onCycleTheme}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title={`Theme: ${themeLabel}. Click to change.`}
            aria-label={`Theme: ${themeLabel}. Click to change.`}
          >
            <ThemeIcon size={20} />
          </button>
          <button
            onClick={() => setIsOpen(false)}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Collapse sidebar"
            aria-label="Collapse sidebar"
          >
            <Menu size={20} />
          </button>
        </div>
      </div>

      <div className="p-4 border-b border-slate-200 dark:border-slate-700">
        <label htmlFor="upload-timezone" className="block text-sm font-medium mb-1">CSV timestamp timezone</label>
        <input
          id="upload-timezone"
          type="text"
          list="upload-timezone-options"
          value={uploadTimezone}
          onChange={(event) => setUploadTimezone(event.target.value)}
          disabled={isUploading}
          className="w-full mb-2 rounded-md border border-slate-300 bg-white text-slate-900 p-2 text-sm dark:border-slate-600 dark:bg-slate-700 dark:text-white"
        />
        <datalist id="upload-timezone-options">
          {['America/Santiago', 'UTC', 'America/New_York', 'America/Los_Angeles', 'Europe/London', 'Europe/Madrid', 'Asia/Tokyo'].map((zone) => (
            <option key={zone} value={zone} />
          ))}
        </datalist>
        <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">Applies to timestamps without an offset. Existing datasets require reimporting.</p>
        <label className="flex flex-col items-center justify-center w-full h-32 border-2 border-dashed rounded-lg cursor-pointer bg-slate-50 hover:bg-slate-100 dark:bg-slate-700 dark:border-slate-600 dark:hover:bg-slate-600 transition-colors">
          <div className="flex flex-col items-center justify-center pt-5 pb-6">
            <Upload className="w-8 h-8 mb-3 text-slate-500 dark:text-slate-400" aria-hidden="true" />
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              <span className="font-semibold">Click to upload CSV/JSON</span>
            </p>
            {isUploading && <p className="text-xs text-blue-500 font-bold">Uploading &amp; parsing…</p>}
          </div>
          <input
            type="file"
            className="hidden"
            accept=".csv,.json,.jsonl"
            onChange={handleFileUpload}
            disabled={isUploading}
            aria-label="Upload a CSV, JSON or JSONL log export"
          />
        </label>
        <button
          type="button"
          onClick={() => setShowDefenderImport(true)}
          disabled={isUploading}
          className="mt-2.5 w-full flex items-center justify-center gap-2 rounded-lg border border-blue-200 dark:border-blue-800 bg-blue-50 hover:bg-blue-100 dark:bg-blue-950/40 dark:hover:bg-blue-900/40 text-blue-700 dark:text-blue-300 px-3 py-2 text-xs font-semibold transition-colors disabled:opacity-50"
        >
          <CloudDownload size={16} aria-hidden="true" />
          Fetch from Defender XDR
        </button>
        <button
          type="button"
          onClick={() => setShowFalconImport(true)}
          disabled={isUploading}
          className="mt-2 w-full flex items-center justify-center gap-2 rounded-lg border border-red-200 dark:border-red-800 bg-red-50 hover:bg-red-100 dark:bg-red-950/40 dark:hover:bg-red-900/40 text-red-700 dark:text-red-300 px-3 py-2 text-xs font-semibold transition-colors disabled:opacity-50"
        >
          <CloudDownload size={16} aria-hidden="true" />
          Fetch from CrowdStrike Falcon
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 custom-scrollbar">
        <input
          ref={appendInputRef}
          type="file"
          className="hidden"
          accept=".csv,.json,.jsonl"
          onChange={handleAppendFileChange}
          aria-label="Add or merge a CSV, JSON, or JSONL log export into an existing dataset"
        />
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-4">
          Datasets
        </h2>
        <div className="space-y-2">
          {datasets.map((ds) => (
            <div
              key={ds.id}
              onClick={() => {
                setDownloadMenuId(null);
                setActiveDataset(ds.id);
              }}
              className={`p-3 rounded-lg border cursor-pointer transition-all ${
                activeDataset === ds.id
                  ? 'bg-blue-50 border-blue-500 dark:bg-blue-900/20 dark:border-blue-400'
                  : 'bg-white border-slate-200 hover:border-blue-300 dark:bg-slate-800 dark:border-slate-700 dark:hover:border-slate-500'
              }`}
            >
              <div className="flex justify-between items-start gap-2">
                <div className="overflow-hidden">
                  <p className="font-medium text-sm truncate" title={ds.name}>{ds.name}</p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{ds.log_count} logs</p>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={(e) => triggerAppendUpload(ds.id, e)}
                    disabled={appendingId === ds.id || isUploading}
                    className="text-slate-400 hover:text-emerald-500 disabled:opacity-50 transition-colors p-0.5"
                    title="Add / merge logs into dataset (e.g. Defender Device Timeline JSON/JSONL)"
                    aria-label={`Add logs to dataset ${ds.name}`}
                  >
                    <FilePlus2 size={15} />
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setDownloadMenuId((cur) => (cur === ds.id ? null : ds.id));
                    }}
                    disabled={downloadingId === ds.id}
                    className="text-slate-400 hover:text-blue-500 disabled:opacity-50 transition-colors p-0.5"
                    title="Download dataset"
                    aria-label={`Download dataset ${ds.name}`}
                    aria-expanded={downloadMenuId === ds.id}
                  >
                    <Download size={15} />
                  </button>
                  <button
                    type="button"
                    onClick={(e) => handleDelete(ds.id, e)}
                    className="text-slate-400 hover:text-red-500 transition-colors p-0.5"
                    title="Delete dataset"
                    aria-label={`Delete dataset ${ds.name}`}
                  >
                    <X size={16} />
                  </button>
                </div>
              </div>
              {downloadMenuId === ds.id && (
                <div
                  className="mt-2 pt-2 border-t border-slate-200 dark:border-slate-700 flex items-center gap-1.5"
                  onClick={(e) => e.stopPropagation()}
                >
                  <span className="text-[11px] text-slate-500 dark:text-slate-400 mr-auto">
                    Export:
                  </span>
                  {['jsonl', 'json', 'csv'].map((fmt) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={(e) => handleDownload(ds, fmt, e)}
                      className="px-2 py-0.5 rounded border border-slate-300 dark:border-slate-600 bg-slate-50 hover:bg-blue-50 hover:border-blue-400 dark:bg-slate-700 dark:hover:bg-blue-900/40 text-[11px] font-semibold uppercase text-slate-700 dark:text-slate-200 transition-colors"
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              )}
            </div>
          ))}
          {datasets.length === 0 && (
            <EmptyState
              icon={Database}
              title="No datasets yet"
              description="Upload a Defender or Falcon export to build a graph."
            />
          )}
        </div>
      </div>

      <div className="p-3 border-t border-slate-200 dark:border-slate-700 flex items-center justify-between gap-2">
        <span className="text-xs text-slate-500 dark:text-slate-400 truncate" title={username}>
          {username}
        </span>
        <div className="flex items-center shrink-0">
          <button
            onClick={() => setShowChangePassword(true)}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Change password"
            aria-label="Change password"
          >
            <KeyRound size={18} />
          </button>
          <button
            onClick={onLogout}
            className="p-2 rounded-md hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors text-slate-500 dark:text-slate-400"
            title="Sign out"
            aria-label="Sign out"
          >
            <LogOut size={18} />
          </button>
        </div>
      </div>

      {showChangePassword && (
        <ChangePasswordModal onClose={() => setShowChangePassword(false)} />
      )}
      {showDefenderImport && (
        <DefenderImportModal
          onClose={() => setShowDefenderImport(false)}
          onImported={handleDefenderImported}
        />
      )}
      {showFalconImport && (
        <FalconImportModal
          onClose={() => setShowFalconImport(false)}
          onImported={handleDefenderImported}
        />
      )}
    </div>
  );
}
