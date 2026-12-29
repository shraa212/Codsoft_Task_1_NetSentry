import React, { useState } from 'react';
import { NetworkPacket } from '../types';
import { 
  X, 
  Layers, 
  Binary, 
  ShieldAlert, 
  Copy, 
  Check, 
  ChevronDown, 
  ChevronRight,
  ExternalLink,
  Lock,
  Unlock,
  CornerDownRight
} from 'lucide-react';

interface PacketInspectorProps {
  packet: NetworkPacket | null;
  onClose: () => void;
}

export const PacketInspector: React.FC<PacketInspectorProps> = ({
  packet,
  onClose,
}) => {
  const [activeTab, setActiveTab] = useState<'layers' | 'hexdump' | 'threats'>('layers');
  const [expandedLayers, setExpandedLayers] = useState<Record<string, boolean>>({
    'Ethernet II': true,
    'Internet Protocol Version 4': true,
    'Transmission Control Protocol': true,
    'User Datagram Protocol': true,
    'Domain Name System': true,
    'Hypertext Transfer Protocol': true,
    'Transport Layer Security': true,
    'Internet Control Message Protocol': true,
    'Address Resolution Protocol': true,
  });
  const [copiedHex, setCopiedHex] = useState(false);
  const [copiedAscii, setCopiedAscii] = useState(false);

  if (!packet) {
    return (
      <div className="h-64 border-t border-slate-800 bg-slate-900/60 p-6 flex flex-col items-center justify-center text-slate-500 font-mono text-xs">
        <Layers className="w-8 h-8 mb-2 opacity-40 text-slate-400" />
        <p className="font-sans font-medium text-slate-400">No Packet Selected</p>
        <p className="text-slate-500 mt-0.5">Click any row in the capture table above to inspect deep packet dissection & hexdump.</p>
      </div>
    );
  }

  const toggleLayer = (layerName: string) => {
    setExpandedLayers(prev => ({
      ...prev,
      [layerName]: !prev[layerName]
    }));
  };

  const handleCopyHex = () => {
    navigator.clipboard.writeText(packet.payloadHex);
    setCopiedHex(true);
    setTimeout(() => setCopiedHex(false), 1500);
  };

  const handleCopyAscii = () => {
    navigator.clipboard.writeText(packet.payloadAscii);
    setCopiedAscii(true);
    setTimeout(() => setCopiedAscii(false), 1500);
  };

  // Generate Wireshark-style 3-column hexdump lines
  const generateHexdumpLines = () => {
    const raw = packet.rawBytes && packet.rawBytes.length > 0 ? packet.rawBytes : [0x45, 0x00];
    const lines = [];
    for (let i = 0; i < raw.length; i += 16) {
      const chunk = raw.slice(i, i + 16);
      const offset = i.toString(16).padStart(4, '0');
      const hexPairs = chunk.map(b => b.toString(16).padStart(2, '0')).join(' ');
      const paddedHex = hexPairs.padEnd(48, ' ');
      const ascii = chunk.map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
      lines.push({ offset, hex: paddedHex, ascii });
    }
    return lines;
  };

  const hexdumpLines = generateHexdumpLines();
  const hasThreats = packet.threats && packet.threats.length > 0;

  return (
    <div className="h-80 md:h-96 border-t-2 border-slate-800 bg-slate-900 flex flex-col z-20 shadow-2xl">
      {/* Top Header of Inspector */}
      <div className="bg-slate-950 px-4 py-2 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 font-mono text-xs">
            <span className="font-bold text-cyan-400">Frame #{packet.id}</span>
            <span className="text-slate-500">|</span>
            <span className="text-slate-300 font-semibold">{packet.protocol}</span>
            <span className="text-slate-500">|</span>
            <span className="text-slate-400">{packet.length} bytes</span>
            <span className="text-slate-500">|</span>
            <span className="text-slate-400">{packet.srcIp}:{packet.srcPort || '—'} → {packet.dstIp}:{packet.dstPort || '—'}</span>
          </div>
        </div>

        {/* Tab Buttons & Close */}
        <div className="flex items-center gap-2">
          <div className="flex items-center bg-slate-900 rounded-lg p-0.5 border border-slate-800 text-xs">
            <button
              onClick={() => setActiveTab('layers')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md transition-colors ${
                activeTab === 'layers'
                  ? 'bg-cyan-600 text-white font-medium shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Packet Dissection</span>
            </button>

            <button
              onClick={() => setActiveTab('hexdump')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md transition-colors ${
                activeTab === 'hexdump'
                  ? 'bg-cyan-600 text-white font-medium shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Binary className="w-3.5 h-3.5" />
              <span>Raw Hexdump</span>
            </button>

            {hasThreats && (
              <button
                onClick={() => setActiveTab('threats')}
                className={`flex items-center gap-1.5 px-3 py-1 rounded-md transition-colors ${
                  activeTab === 'threats'
                    ? 'bg-red-600 text-white font-medium shadow-sm'
                    : 'text-red-400 hover:bg-red-950/40'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Threat Advisory ({packet.threats?.length})</span>
              </button>
            )}
          </div>

          <button
            onClick={onClose}
            className="p-1 rounded-md text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            title="Close Inspector"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Body Content */}
      <div className="flex-1 overflow-y-auto p-4 bg-slate-950/70">
        {/* TAB 1: Packet Layers Dissection */}
        {activeTab === 'layers' && (
          <div className="space-y-2 font-mono text-xs">
            {packet.layers && packet.layers.length > 0 ? (
              packet.layers.map((layer, index) => {
                const isExpanded = expandedLayers[layer.name] ?? true;
                return (
                  <div
                    key={index}
                    className="border border-slate-800 rounded-lg bg-slate-900/90 overflow-hidden shadow-sm"
                  >
                    {/* Layer Bar */}
                    <button
                      onClick={() => toggleLayer(layer.name)}
                      className="w-full px-3 py-2 flex items-center justify-between text-left hover:bg-slate-850 transition-colors"
                    >
                      <div className="flex items-center gap-2 text-slate-200 font-semibold">
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5 text-cyan-400" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                        )}
                        <span>{layer.name}</span>
                        <span className="text-[11px] font-normal text-slate-400">
                          — {layer.summary}
                        </span>
                      </div>
                      <span className="text-[10px] text-slate-500 uppercase tracking-wider font-sans">
                        Layer {index + 2}
                      </span>
                    </button>

                    {/* Layer Field Values */}
                    {isExpanded && (
                      <div className="px-4 py-2.5 bg-slate-950/60 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1.5 text-[11px]">
                        {Object.entries(layer.fields).map(([k, v]) => (
                          <div key={k} className="flex items-baseline justify-between gap-2 border-b border-slate-900/60 pb-1">
                            <span className="text-slate-400">{k}:</span>
                            <span className="text-cyan-300 font-medium text-right break-all">
                              {String(v)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            ) : (
              <div className="text-slate-500 p-4 text-center">No detailed layer breakdown available for this frame.</div>
            )}
          </div>
        )}

        {/* TAB 2: Hexdump & ASCII Matrix */}
        {activeTab === 'hexdump' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono text-slate-400">
                Offset | Hex Bytes (16 bytes per row) | ASCII Printable
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopyHex}
                  className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors"
                >
                  {copiedHex ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedHex ? 'Copied Hex' : 'Copy Hex'}</span>
                </button>
                <button
                  onClick={handleCopyAscii}
                  className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors"
                >
                  {copiedAscii ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedAscii ? 'Copied Text' : 'Copy ASCII'}</span>
                </button>
              </div>
            </div>

            {/* Matrix View */}
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs overflow-x-auto select-text shadow-inner">
              {hexdumpLines.map((line, idx) => (
                <div key={idx} className="flex gap-4 py-0.5 hover:bg-slate-900/50 rounded px-1">
                  <span className="text-slate-500 select-none w-12">{line.offset}</span>
                  <span className="text-emerald-400 tracking-wider flex-1 whitespace-pre">
                    {line.hex}
                  </span>
                  <span className="text-cyan-300 border-l border-slate-800 pl-3 w-40 whitespace-pre">
                    |{line.ascii}|
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 3: Threats & Security Advisory */}
        {activeTab === 'threats' && packet.threats && (
          <div className="space-y-4">
            {packet.threats.map((threat) => (
              <div
                key={threat.id}
                className="border border-red-800/80 bg-red-950/30 rounded-xl p-4 space-y-3"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="p-1.5 rounded-lg bg-red-500/20 text-red-400 border border-red-500/30">
                      <ShieldAlert className="w-5 h-5" />
                    </span>
                    <div>
                      <h4 className="text-sm font-bold text-red-300">{threat.title}</h4>
                      <p className="text-xs text-slate-400">Category: {threat.category}</p>
                    </div>
                  </div>
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-red-500 text-white">
                    {threat.severity} Severity
                  </span>
                </div>

                <div className="text-xs text-slate-200 bg-slate-900/80 p-3 rounded-lg border border-slate-800">
                  <strong className="text-slate-400 block mb-1">SOC Observation / Vulnerability:</strong>
                  {threat.description}
                </div>

                <div className="text-xs text-emerald-300 bg-emerald-950/20 p-3 rounded-lg border border-emerald-800/40">
                  <strong className="text-emerald-400 block mb-1">Recommended Defensive Mitigation:</strong>
                  {threat.mitigation}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
