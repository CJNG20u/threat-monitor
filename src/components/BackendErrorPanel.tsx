import React from 'react';
import { AlertTriangle, RefreshCw, Settings2 } from 'lucide-react';
import { useApp } from '../context/AppContext';

interface BackendErrorPanelProps {
  title?: string;
  message: string;
  onRetry?: () => void;
}

export const BackendErrorPanel: React.FC<BackendErrorPanelProps> = ({
  title = 'FastAPI Backend Unreachable',
  message,
  onRetry,
}) => {
  const { updateSettings, setCurrentPage } = useApp();

  return (
    <div className="soc-panel rounded-xl p-6 max-w-2xl mx-auto my-8">
      <div className="flex items-start gap-3.5">
        <div className="p-2.5 rounded-lg bg-red-500/10 text-red-500 dark:text-red-400 shrink-0">
          <AlertTriangle className="w-5 h-5" />
        </div>
        <div className="space-y-3 flex-1 min-w-0">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">{message}</p>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live Backend Mode never silently substitutes simulated telemetry when your self-hosted API is unavailable.
          </p>
          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 dark:hover:bg-slate-700 text-xs font-medium text-white transition-colors cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Retry Connection</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => void updateSettings({ demoMode: true })}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors cursor-pointer"
            >
              <span>Enable Demonstration Mode</span>
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage('settings')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800/70 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors cursor-pointer"
            >
              <Settings2 className="w-3.5 h-3.5" />
              <span>Backend Settings</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
