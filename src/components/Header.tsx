import React from 'react';
import { 
  ShieldCheck, 
  Activity, 
  BarChart3, 
  AlertTriangle, 
  Code2, 
  Info,
  Radio,
  FileCode2
} from 'lucide-react';

interface HeaderProps {
  activeTab: 'capture' | 'analytics' | 'threats' | 'code';
  setActiveTab: (tab: 'capture' | 'analytics' | 'threats' | 'code') => void;
  isSniffing: boolean;
  durationSeconds: number;
  threatCount: number;
  onOpenEthicalModal: () => void;
  onOpenCodeModal: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  setActiveTab,
  isSniffing,
  durationSeconds,
  threatCount,
  onOpenEthicalModal,
  onOpenCodeModal,
}) => {
  const formatDuration = (totalSeconds: number) => {
    const mins = Math.floor(totalSeconds / 60);
    const secs = totalSeconds % 60;
    return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
  };

  return (
    <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur-md sticky top-0 z-30 px-4 py-3">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        {/* Brand & Project Info */}
        <div className="flex items-center gap-3">
          <div className="relative flex items-center justify-center w-10 h-10 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20 text-white font-bold">
            <ShieldCheck className="w-6 h-6" />
            {isSniffing && (
              <span className="absolute -top-1 -right-1 flex h-3 w-3">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-3 w-3 bg-emerald-500"></span>
              </span>
            )}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-1.5">
                NetSentry
                <span className="text-xs font-medium px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                  Packet Analyzer
                </span>
              </h1>
              <span className="text-xs font-semibold px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30">
                CODSOFT Task 1
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Python + Scapy Network Protocol Dissector & Cyber Threat Inspector
            </p>
          </div>
        </div>

        {/* Live Sniffing Status & Timer */}
        <div className="flex items-center gap-4 flex-wrap">
          <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-slate-950/80 border border-slate-800 text-xs">
            <div className="flex items-center gap-1.5">
              <span
                className={`w-2.5 h-2.5 rounded-full ${
                  isSniffing
                    ? 'bg-emerald-500 shadow-[0_0_8px_#10b981]'
                    : 'bg-slate-500'
                }`}
              />
              <span className="font-mono font-medium text-slate-200">
                {isSniffing ? 'SNIFFING ACTIVE' : 'ENGINE IDLE'}
              </span>
            </div>
            <span className="text-slate-600">|</span>
            <div className="flex items-center gap-1 text-slate-400 font-mono">
              <Radio className="w-3 h-3 text-cyan-400 animate-pulse" />
              <span>{formatDuration(durationSeconds)}</span>
            </div>
          </div>

          {/* Navigation Views */}
          <nav className="flex items-center bg-slate-950 p-1 rounded-lg border border-slate-800 gap-1">
            <button
              id="tab-btn-capture"
              onClick={() => setActiveTab('capture')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                activeTab === 'capture'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Packet Capture</span>
            </button>

            <button
              id="tab-btn-analytics"
              onClick={() => setActiveTab('analytics')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                activeTab === 'analytics'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <BarChart3 className="w-3.5 h-3.5" />
              <span>Analytics</span>
            </button>

            <button
              id="tab-btn-threats"
              onClick={() => setActiveTab('threats')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-all relative ${
                activeTab === 'threats'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
              }`}
            >
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              <span>Threats</span>
              {threatCount > 0 && (
                <span className="ml-1 px-1.5 py-0.2 rounded-full bg-red-500 text-white text-[10px] font-bold animate-bounce">
                  {threatCount}
                </span>
              )}
            </button>
          </nav>

          {/* Action Modals */}
          <div className="flex items-center gap-1.5">
            <button
              id="btn-open-python-code"
              onClick={onOpenCodeModal}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-blue-500/10 hover:bg-blue-500/20 text-blue-300 border border-blue-500/30 text-xs font-medium transition-colors"
              title="View & Download Python + Scapy Code files (netsentry.py, netsentry_gui.py, requirements.txt, README.md)"
            >
              <FileCode2 className="w-3.5 h-3.5 text-blue-400" />
              <span className="hidden sm:inline">Python Files</span>
            </button>

            <button
              id="btn-open-ethical-notice"
              onClick={onOpenEthicalModal}
              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs transition-colors"
              title="Authorized Lab & Ethical Testing Guidelines"
            >
              <Info className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
