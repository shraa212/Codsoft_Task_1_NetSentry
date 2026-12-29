import React from 'react';
import { CaptureStats } from '../types';
import { 
  Layers, 
  HardDrive, 
  Zap, 
  ShieldAlert, 
  ArrowUpRight,
  Filter
} from 'lucide-react';

interface StatsBarProps {
  stats: CaptureStats;
  selectedProtocol: string;
  onSelectProtocol: (proto: string) => void;
}

export const StatsBar: React.FC<StatsBarProps> = ({
  stats,
  selectedProtocol,
  onSelectProtocol,
}) => {
  const formatBytes = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const avgSize = stats.totalPackets > 0 
    ? Math.round(stats.totalBytes / stats.totalPackets) 
    : 0;

  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 p-4 bg-slate-900/40 border-b border-slate-800/80">
      {/* Metric 1: Total Packets */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3 shadow-sm hover:border-slate-700 transition-colors">
        <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
          <span className="font-medium">Total Packets</span>
          <Layers className="w-3.5 h-3.5 text-cyan-400" />
        </div>
        <div className="text-xl font-bold font-mono text-white">
          {stats.totalPackets.toLocaleString()}
        </div>
        <div className="text-[11px] text-slate-400 flex items-center gap-1 mt-1">
          <span>Avg Size:</span>
          <span className="font-mono text-slate-300 font-semibold">{avgSize} B</span>
        </div>
      </div>

      {/* Metric 2: Data Volume */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3 shadow-sm hover:border-slate-700 transition-colors">
        <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
          <span className="font-medium">Data Volume</span>
          <HardDrive className="w-3.5 h-3.5 text-blue-400" />
        </div>
        <div className="text-xl font-bold font-mono text-white">
          {formatBytes(stats.totalBytes)}
        </div>
        <div className="text-[11px] text-slate-400 flex items-center gap-1 mt-1">
          <span>Bandwidth:</span>
          <span className="font-mono text-blue-300 font-semibold">
            {formatBytes(stats.bytesPerSecond)}/s
          </span>
        </div>
      </div>

      {/* Metric 3: Packet Rate (PPS) */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3 shadow-sm hover:border-slate-700 transition-colors">
        <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
          <span className="font-medium">Throughput</span>
          <Zap className="w-3.5 h-3.5 text-amber-400" />
        </div>
        <div className="text-xl font-bold font-mono text-emerald-400 flex items-center gap-1">
          {stats.packetsPerSecond.toFixed(1)}
          <span className="text-xs font-normal text-slate-400">pkts/s</span>
        </div>
        <div className="text-[11px] text-slate-400 flex items-center gap-1 mt-1">
          <span className="inline-block w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
          <span>Real-time Stream</span>
        </div>
      </div>

      {/* Metric 4: Cyber Threats Detected */}
      <div className={`border rounded-xl p-3 shadow-sm transition-colors ${
        stats.threatCount > 0 
          ? 'bg-red-950/30 border-red-800/80' 
          : 'bg-slate-900/90 border-slate-800'
      }`}>
        <div className="flex items-center justify-between text-slate-400 text-xs mb-1">
          <span className="font-medium">Threat Alerts</span>
          <ShieldAlert className={`w-3.5 h-3.5 ${stats.threatCount > 0 ? 'text-red-400 animate-bounce' : 'text-slate-500'}`} />
        </div>
        <div className={`text-xl font-bold font-mono ${stats.threatCount > 0 ? 'text-red-400' : 'text-slate-400'}`}>
          {stats.threatCount}
        </div>
        <div className="text-[11px] text-slate-400 flex items-center gap-1 mt-1">
          {stats.threatCount > 0 ? (
            <span className="text-red-300 font-medium">Anomalies Detected</span>
          ) : (
            <span className="text-emerald-400">All Traffic Normal</span>
          )}
        </div>
      </div>

      {/* Metric 5: Protocol Quick Selector Bar */}
      <div className="col-span-2 sm:col-span-3 lg:col-span-1 bg-slate-900/90 border border-slate-800 rounded-xl p-2.5 flex flex-col justify-center">
        <div className="text-[11px] font-medium text-slate-400 mb-1.5 flex items-center justify-between">
          <span>Protocol Mix</span>
          <Filter className="w-3 h-3 text-slate-500" />
        </div>
        <div className="grid grid-cols-3 gap-1 text-[10px] font-mono">
          <button
            onClick={() => onSelectProtocol('TCP')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'TCP' ? 'bg-emerald-500 text-black font-bold' : 'bg-slate-800 text-emerald-400 hover:bg-slate-700'
            }`}
          >
            TCP: {stats.tcpCount}
          </button>
          <button
            onClick={() => onSelectProtocol('UDP')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'UDP' ? 'bg-blue-500 text-white font-bold' : 'bg-slate-800 text-blue-400 hover:bg-slate-700'
            }`}
          >
            UDP: {stats.udpCount}
          </button>
          <button
            onClick={() => onSelectProtocol('DNS')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'DNS' ? 'bg-cyan-500 text-black font-bold' : 'bg-slate-800 text-cyan-400 hover:bg-slate-700'
            }`}
          >
            DNS: {stats.dnsCount}
          </button>
          <button
            onClick={() => onSelectProtocol('ICMP')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'ICMP' ? 'bg-purple-500 text-white font-bold' : 'bg-slate-800 text-purple-300 hover:bg-slate-700'
            }`}
          >
            ICMP: {stats.icmpCount}
          </button>
          <button
            onClick={() => onSelectProtocol('HTTP')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'HTTP' ? 'bg-amber-500 text-black font-bold' : 'bg-slate-800 text-amber-400 hover:bg-slate-700'
            }`}
          >
            HTTP: {stats.httpCount}
          </button>
          <button
            onClick={() => onSelectProtocol('ARP')}
            className={`px-1.5 py-0.5 rounded text-center transition-colors ${
              selectedProtocol === 'ARP' ? 'bg-yellow-500 text-black font-bold' : 'bg-slate-800 text-yellow-300 hover:bg-slate-700'
            }`}
          >
            ARP: {stats.arpCount}
          </button>
        </div>
      </div>
    </div>
  );
};
