import React, { useRef } from 'react';
import { 
  Play, 
  Square, 
  Trash2, 
  Download, 
  Upload, 
  Search, 
  Filter, 
  SlidersHorizontal,
  ChevronDown,
  ShieldAlert,
  ArrowDownToLine,
  FileSpreadsheet,
  FileJson,
  Radio,
  Sparkles
} from 'lucide-react';
import { ProtocolType, ScenarioType, FilterOptions } from '../types';
import { TRAFFIC_SCENARIOS, NETWORK_INTERFACES } from '../data/mockScenarios';

interface ControlsBarProps {
  isSniffing: boolean;
  onStartCapture: () => void;
  onStopCapture: () => void;
  onClearCapture: () => void;
  selectedScenario: ScenarioType;
  onSelectScenario: (scenario: ScenarioType) => void;
  selectedInterface: string;
  onSelectInterface: (iface: string) => void;
  packetRate: number;
  onPacketRateChange: (rate: number) => void;
  filters: FilterOptions;
  onUpdateFilters: (filters: Partial<FilterOptions>) => void;
  onExportPcap: () => void;
  onExportJson: () => void;
  onExportCsv: () => void;
  onImportFile: (e: React.ChangeEvent<HTMLInputElement>) => void;
  autoScroll: boolean;
  onToggleAutoScroll: () => void;
  totalPackets: number;
}

export const ControlsBar: React.FC<ControlsBarProps> = ({
  isSniffing,
  onStartCapture,
  onStopCapture,
  onClearCapture,
  selectedScenario,
  onSelectScenario,
  selectedInterface,
  onSelectInterface,
  packetRate,
  onPacketRateChange,
  filters,
  onUpdateFilters,
  onExportPcap,
  onExportJson,
  onExportCsv,
  onImportFile,
  autoScroll,
  onToggleAutoScroll,
  totalPackets
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [showExportMenu, setShowExportMenu] = React.useState(false);

  const protocolList: Array<'ALL' | ProtocolType> = [
    'ALL',
    'TCP',
    'UDP',
    'DNS',
    'HTTP',
    'HTTPS',
    'ICMP',
    'ARP'
  ];

  return (
    <div className="bg-slate-900 border-b border-slate-800 px-4 py-3 space-y-3">
      {/* Upper Control Bar: Start/Stop, Interface, Scenario, Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        {/* Left: Primary Capture Controls */}
        <div className="flex items-center gap-2 flex-wrap">
          {/* Start/Stop Button */}
          {!isSniffing ? (
            <button
              id="btn-start-capture"
              onClick={onStartCapture}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold shadow-lg shadow-emerald-600/20 transition-all active:scale-95"
            >
              <Play className="w-4 h-4 fill-white" />
              <span>Start Capture</span>
            </button>
          ) : (
            <button
              id="btn-stop-capture"
              onClick={onStopCapture}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-sm font-semibold shadow-lg shadow-red-600/20 transition-all active:scale-95 animate-pulse"
            >
              <Square className="w-4 h-4 fill-white" />
              <span>Stop Capture</span>
            </button>
          )}

          {/* Traffic Scenario Generator Selector */}
          <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5">
            <span className="text-xs text-slate-400 font-medium flex items-center gap-1">
              <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
              Profile:
            </span>
            <select
              id="select-scenario"
              value={selectedScenario}
              onChange={(e) => onSelectScenario(e.target.value as ScenarioType)}
              className="bg-transparent text-xs font-semibold text-cyan-300 focus:outline-none cursor-pointer"
            >
              {TRAFFIC_SCENARIOS.map((sc) => (
                <option key={sc.id} value={sc.id} className="bg-slate-900 text-slate-200">
                  {sc.name} ({sc.threatLevel})
                </option>
              ))}
            </select>
          </div>

          {/* Interface Selector */}
          <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5">
            <span className="text-xs text-slate-400 font-medium">Interface:</span>
            <select
              id="select-interface"
              value={selectedInterface}
              onChange={(e) => onSelectInterface(e.target.value)}
              className="bg-transparent text-xs font-mono text-emerald-400 focus:outline-none cursor-pointer"
            >
              {NETWORK_INTERFACES.map((iface) => (
                <option key={iface.id} value={iface.id} className="bg-slate-900 text-slate-200">
                  {iface.name}
                </option>
              ))}
            </select>
          </div>

          {/* Capture Rate Slider */}
          <div className="hidden sm:flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-400">
            <Radio className="w-3 h-3 text-amber-400" />
            <span>Rate:</span>
            <input
              type="range"
              min="1"
              max="25"
              value={packetRate}
              onChange={(e) => onPacketRateChange(Number(e.target.value))}
              className="w-16 h-1.5 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-cyan-500"
              title={`${packetRate} packets / second`}
            />
            <span className="font-mono text-slate-200 w-6">{packetRate}/s</span>
          </div>
        </div>

        {/* Right: Data Actions (Clear, Export, Import, AutoScroll) */}
        <div className="flex items-center gap-2 flex-wrap">
          {/* Clear Button */}
          <button
            id="btn-clear-capture"
            onClick={onClearCapture}
            disabled={totalPackets === 0}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-slate-300 text-xs font-medium transition-colors"
            title="Clear all captured packets and reset counters"
          >
            <Trash2 className="w-3.5 h-3.5 text-slate-400" />
            <span>Clear</span>
          </button>

          {/* Auto-scroll lock toggle */}
          <button
            id="btn-toggle-autoscroll"
            onClick={onToggleAutoScroll}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
              autoScroll
                ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                : 'bg-slate-800 border-slate-700 text-slate-400'
            }`}
            title="Toggle live auto-scroll to newest packet"
          >
            <ArrowDownToLine className="w-3.5 h-3.5" />
            <span>{autoScroll ? 'Auto-Scroll ON' : 'Scroll Locked'}</span>
          </button>

          {/* Export Dropdown */}
          <div className="relative">
            <button
              id="btn-export-dropdown"
              onClick={() => setShowExportMenu(!showExportMenu)}
              disabled={totalPackets === 0}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-xs font-medium shadow transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export</span>
              <ChevronDown className="w-3 h-3 opacity-80" />
            </button>

            {showExportMenu && totalPackets > 0 && (
              <div 
                className="absolute right-0 mt-1 w-44 bg-slate-900 border border-slate-700 rounded-lg shadow-xl py-1 z-40 text-xs text-slate-200"
                onClick={() => setShowExportMenu(false)}
              >
                <button
                  id="export-pcap-btn"
                  onClick={onExportPcap}
                  className="w-full text-left px-3 py-2 hover:bg-slate-800 flex items-center gap-2"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Wireshark PCAP (.pcap)</span>
                </button>
                <button
                  id="export-json-btn"
                  onClick={onExportJson}
                  className="w-full text-left px-3 py-2 hover:bg-slate-800 flex items-center gap-2"
                >
                  <FileJson className="w-3.5 h-3.5 text-amber-400" />
                  <span>JSON Session Dump</span>
                </button>
                <button
                  id="export-csv-btn"
                  onClick={onExportCsv}
                  className="w-full text-left px-3 py-2 hover:bg-slate-800 flex items-center gap-2"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                  <span>CSV Spreadsheet (.csv)</span>
                </button>
              </div>
            )}
          </div>

          {/* Import PCAP/JSON */}
          <input
            type="file"
            ref={fileInputRef}
            onChange={onImportFile}
            accept=".pcap,.json,.cap"
            className="hidden"
          />
          <button
            id="btn-import-trace"
            onClick={() => fileInputRef.current?.click()}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition-colors"
            title="Import PCAP or JSON packet dump for offline analysis"
          >
            <Upload className="w-3.5 h-3.5 text-slate-400" />
            <span className="hidden sm:inline">Import Trace</span>
          </button>
        </div>
      </div>

      {/* Lower Filter Bar: Protocol Filter Chips, Search, Threat Filter */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-2.5 pt-1">
        {/* Protocol Filter Pills */}
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1 md:pb-0 scrollbar-none">
          <span className="text-xs text-slate-400 flex items-center gap-1 mr-1">
            <Filter className="w-3 h-3 text-slate-500" />
            Filter:
          </span>
          {protocolList.map((proto) => {
            const isSelected = filters.protocol === proto && !filters.showOnlyThreats;
            return (
              <button
                key={proto}
                id={`filter-proto-${proto.toLowerCase()}`}
                onClick={() => onUpdateFilters({ protocol: proto, showOnlyThreats: false })}
                className={`px-2.5 py-1 rounded-md text-xs font-mono transition-all whitespace-nowrap ${
                  isSelected
                    ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                    : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800 hover:border-slate-700'
                }`}
              >
                {proto}
              </button>
            );
          })}

          {/* Show Threats Only Filter */}
          <button
            id="filter-threats-only"
            onClick={() => onUpdateFilters({ showOnlyThreats: !filters.showOnlyThreats })}
            className={`flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-mono transition-all whitespace-nowrap ${
              filters.showOnlyThreats
                ? 'bg-red-500 text-white font-bold shadow-md shadow-red-500/20'
                : 'bg-slate-950 text-red-400 border border-red-900/50 hover:bg-red-950/30'
            }`}
          >
            <ShieldAlert className="w-3 h-3" />
            <span>Threats Only</span>
          </button>
        </div>

        {/* Live Search Bar with Filter Hints */}
        <div className="relative flex-1 max-w-md">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            id="input-search-filter"
            type="text"
            placeholder="Search IP, Port, BPF syntax, hex or payload text (e.g. 192.168.1.1, 443, password)..."
            value={filters.searchQuery}
            onChange={(e) => onUpdateFilters({ searchQuery: e.target.value })}
            className="w-full pl-8 pr-8 py-1.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30 text-xs text-slate-200 placeholder:text-slate-500 font-mono outline-none"
          />
          {filters.searchQuery && (
            <button
              onClick={() => onUpdateFilters({ searchQuery: '' })}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 text-xs"
            >
              ×
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
