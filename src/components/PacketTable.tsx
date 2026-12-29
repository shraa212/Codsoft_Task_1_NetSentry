import React, { useEffect, useRef } from 'react';
import { NetworkPacket, ProtocolType } from '../types';
import { 
  AlertTriangle, 
  ArrowRight, 
  ShieldAlert, 
  ChevronRight,
  Radio
} from 'lucide-react';

interface PacketTableProps {
  packets: NetworkPacket[];
  selectedPacket: NetworkPacket | null;
  onSelectPacket: (packet: NetworkPacket) => void;
  autoScroll: boolean;
  isSniffing: boolean;
}

export const PacketTable: React.FC<PacketTableProps> = ({
  packets,
  selectedPacket,
  onSelectPacket,
  autoScroll,
  isSniffing,
}) => {
  const tableContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (autoScroll && tableContainerRef.current) {
      tableContainerRef.current.scrollTop = tableContainerRef.current.scrollHeight;
    }
  }, [packets.length, autoScroll]);

  // Protocol styling helper
  const getProtocolBadge = (protocol: ProtocolType) => {
    switch (protocol) {
      case 'TCP':
        return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
      case 'UDP':
        return 'bg-blue-500/10 text-blue-400 border-blue-500/30';
      case 'DNS':
        return 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30 font-bold';
      case 'ICMP':
        return 'bg-purple-500/10 text-purple-300 border-purple-500/30';
      case 'HTTP':
        return 'bg-amber-500/10 text-amber-300 border-amber-500/30 font-bold';
      case 'HTTPS':
        return 'bg-teal-500/10 text-teal-300 border-teal-500/30';
      case 'ARP':
        return 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30';
      default:
        return 'bg-slate-700/30 text-slate-300 border-slate-600/30';
    }
  };

  return (
    <div 
      ref={tableContainerRef}
      className="flex-1 overflow-y-auto overflow-x-auto bg-slate-950 font-mono text-xs select-text scrollbar-thin"
    >
      <table className="w-full text-left border-collapse">
        {/* Table Header */}
        <thead className="bg-slate-900/90 backdrop-blur sticky top-0 z-10 border-b border-slate-800 text-[11px] text-slate-400 font-semibold tracking-wider select-none">
          <tr>
            <th className="py-2.5 px-3 w-16 text-slate-500 text-center">#</th>
            <th className="py-2.5 px-3 w-24">Time</th>
            <th className="py-2.5 px-3 w-48">Source</th>
            <th className="py-2.5 px-1 w-6 text-center"></th>
            <th className="py-2.5 px-3 w-48">Destination</th>
            <th className="py-2.5 px-3 w-24 text-center">Protocol</th>
            <th className="py-2.5 px-3 w-20 text-right">Length</th>
            <th className="py-2.5 px-4 min-w-[300px]">Info / Summary</th>
          </tr>
        </thead>

        {/* Table Body */}
        <tbody className="divide-y divide-slate-850">
          {packets.length === 0 ? (
            <tr>
              <td colSpan={8} className="py-16 text-center text-slate-500">
                <div className="flex flex-col items-center justify-center gap-3">
                  <div className="p-3 rounded-full bg-slate-900 border border-slate-800 text-cyan-400">
                    <Radio className="w-8 h-8 animate-pulse" />
                  </div>
                  <div>
                    <p className="text-sm font-medium text-slate-300">
                      {isSniffing ? 'Sniffing interface... waiting for matching packets' : 'No packets captured in session'}
                    </p>
                    <p className="text-xs text-slate-500 mt-1">
                      Click <strong className="text-emerald-400">Start Capture</strong> or choose a Traffic Profile from the toolbar above.
                    </p>
                  </div>
                </div>
              </td>
            </tr>
          ) : (
            packets.map((pkt) => {
              const isSelected = selectedPacket?.id === pkt.id;
              const hasThreat = pkt.threats && pkt.threats.length > 0;

              return (
                <tr
                  key={pkt.id}
                  id={`packet-row-${pkt.id}`}
                  onClick={() => onSelectPacket(pkt)}
                  className={`cursor-pointer transition-colors group ${
                    isSelected
                      ? 'bg-cyan-950/60 text-cyan-100 border-l-2 border-cyan-400'
                      : hasThreat
                      ? 'bg-red-950/20 hover:bg-red-950/40 text-slate-200'
                      : 'hover:bg-slate-900/60 text-slate-300'
                  }`}
                >
                  {/* # ID */}
                  <td className="py-1.5 px-3 text-center text-slate-500 font-mono text-[11px]">
                    {pkt.id}
                  </td>

                  {/* Timestamp */}
                  <td className="py-1.5 px-3 text-slate-400 whitespace-nowrap">
                    {pkt.timestamp}
                  </td>

                  {/* Source */}
                  <td className="py-1.5 px-3 whitespace-nowrap">
                    <span className="text-slate-200 font-medium">{pkt.srcIp}</span>
                    {pkt.srcPort && (
                      <span className="text-slate-400 text-[10px]">:{pkt.srcPort}</span>
                    )}
                  </td>

                  {/* Arrow Indicator */}
                  <td className="py-1.5 px-1 text-center text-slate-600">
                    <ArrowRight className="w-3 h-3 inline-block" />
                  </td>

                  {/* Destination */}
                  <td className="py-1.5 px-3 whitespace-nowrap">
                    <span className="text-slate-200 font-medium">{pkt.dstIp}</span>
                    {pkt.dstPort && (
                      <span className="text-slate-400 text-[10px]">:{pkt.dstPort}</span>
                    )}
                  </td>

                  {/* Protocol */}
                  <td className="py-1.5 px-3 text-center">
                    <span
                      className={`inline-block px-2 py-0.5 rounded border text-[10px] uppercase tracking-wide ${getProtocolBadge(
                        pkt.protocol
                      )}`}
                    >
                      {pkt.protocol}
                    </span>
                  </td>

                  {/* Length */}
                  <td className="py-1.5 px-3 text-right text-slate-400 font-mono">
                    {pkt.length} B
                  </td>

                  {/* Info / Threats */}
                  <td className="py-1.5 px-4 text-slate-300">
                    <div className="flex items-center gap-2">
                      {hasThreat && (
                        <span 
                          className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/40 text-[10px] font-bold tracking-tight whitespace-nowrap animate-pulse"
                          title={pkt.threats?.[0]?.description}
                        >
                          <ShieldAlert className="w-3 h-3" />
                          {pkt.threats?.[0]?.title}
                        </span>
                      )}
                      <span className="truncate">{pkt.info}</span>
                    </div>
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
};
