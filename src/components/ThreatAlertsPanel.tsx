import React, { useState } from 'react';
import { ThreatAlert, NetworkPacket } from '../types';
import { 
  ShieldAlert, 
  AlertTriangle, 
  CheckCircle, 
  ArrowRight, 
  Filter, 
  Search,
  ExternalLink,
  ShieldCheck,
  Lock
} from 'lucide-react';

interface ThreatAlertsPanelProps {
  packets: NetworkPacket[];
  onSelectPacket: (packet: NetworkPacket) => void;
}

export const ThreatAlertsPanel: React.FC<ThreatAlertsPanelProps> = ({
  packets,
  onSelectPacket,
}) => {
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  // Extract all threat alerts across packets
  const allThreats: Array<{ threat: ThreatAlert; packet: NetworkPacket }> = [];
  for (const p of packets) {
    if (p.threats) {
      for (const t of p.threats) {
        allThreats.push({ threat: t, packet: p });
      }
    }
  }

  const filteredThreats = allThreats.filter((item) => {
    if (severityFilter === 'ALL') return true;
    return item.threat.severity.toLowerCase() === severityFilter.toLowerCase();
  });

  const getSeverityBadge = (sev: string) => {
    switch (sev.toLowerCase()) {
      case 'critical':
        return 'bg-red-500 text-white font-bold animate-pulse';
      case 'high':
        return 'bg-amber-500 text-slate-950 font-bold';
      case 'medium':
        return 'bg-yellow-500 text-slate-950 font-semibold';
      default:
        return 'bg-blue-500 text-white font-medium';
    }
  };

  return (
    <div className="flex-1 overflow-y-auto p-4 md:p-6 bg-slate-950 space-y-6">
      {/* Header & Filter Controls */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 bg-slate-900 p-4 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-red-400" />
            <h2 className="text-base font-bold text-white">SOC Cyber Threat & Anomaly Inspector</h2>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time rule-based heuristics detecting network reconnaissance, plaintext credentials, and tunneling.
          </p>
        </div>

        {/* Severity Filter */}
        <div className="flex items-center gap-1.5 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 rounded-md transition-colors ${
                severityFilter === sev
                  ? 'bg-red-600 text-white font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Threats List */}
      {filteredThreats.length === 0 ? (
        <div className="flex flex-col items-center justify-center p-16 rounded-2xl bg-slate-900/60 border border-slate-800 text-center">
          <div className="p-4 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 mb-3">
            <ShieldCheck className="w-10 h-10" />
          </div>
          <h3 className="text-base font-bold text-slate-200">No Security Threats Detected</h3>
          <p className="text-xs text-slate-400 max-w-md mt-1">
            All captured network frames comply with baseline protocol hygiene. To simulate and analyze threats, select the 
            <strong className="text-cyan-400"> "TCP SYN Port Scan"</strong> or <strong className="text-amber-400">"Insecure Plaintext Credentials"</strong> profile.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredThreats.map(({ threat, packet }, idx) => (
            <div
              key={`${threat.id}-${idx}`}
              className="border border-red-800/60 bg-red-950/20 rounded-2xl p-5 shadow-lg space-y-4 hover:border-red-600/80 transition-all"
            >
              {/* Threat Banner */}
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 pb-3 border-b border-red-900/40">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-xl bg-red-500/20 border border-red-500/30 text-red-400">
                    <AlertTriangle className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-bold text-white">{threat.title}</h3>
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase tracking-wider ${getSeverityBadge(threat.severity)}`}>
                        {threat.severity}
                      </span>
                    </div>
                    <span className="text-xs text-red-300/80 font-mono">
                      Category: {threat.category} • Frame #{packet.id} • {packet.timestamp}
                    </span>
                  </div>
                </div>

                <button
                  onClick={() => onSelectPacket(packet)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600/80 hover:bg-red-600 text-white text-xs font-semibold shadow-sm transition-colors"
                >
                  <span>Inspect Offending Frame</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Threat Details Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 space-y-1.5">
                  <span className="text-slate-400 font-semibold uppercase text-[10px] tracking-wider block">
                    Telemetry & Attack Flow
                  </span>
                  <div className="font-mono text-slate-200">
                    {packet.srcIp}:{packet.srcPort || '—'} → {packet.dstIp}:{packet.dstPort || '—'}
                  </div>
                  <p className="text-slate-300 leading-relaxed pt-1">
                    {threat.description}
                  </p>
                </div>

                <div className="bg-emerald-950/20 border border-emerald-800/40 rounded-xl p-3.5 space-y-1.5">
                  <span className="text-emerald-400 font-semibold uppercase text-[10px] tracking-wider block flex items-center gap-1">
                    <Lock className="w-3 h-3" />
                    Defensive Mitigation Plan
                  </span>
                  <p className="text-emerald-300/90 leading-relaxed">
                    {threat.mitigation}
                  </p>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
