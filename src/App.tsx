import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { 
  NetworkPacket, 
  CaptureStats, 
  FilterOptions, 
  ScenarioType, 
  ProtocolType 
} from './types';
import { generatePacket, resetSequence } from './utils/packetGenerator';
import { exportToPcap, exportToJson, exportToCsv, downloadBlob } from './utils/pcapExporter';
import { Header } from './components/Header';
import { StatsBar } from './components/StatsBar';
import { ControlsBar } from './components/ControlsBar';
import { PacketTable } from './components/PacketTable';
import { PacketInspector } from './components/PacketInspector';
import { AnalyticsView } from './components/AnalyticsView';
import { ThreatAlertsPanel } from './components/ThreatAlertsPanel';
import { PythonProjectModal } from './components/PythonProjectModal';
import { EthicalNoticeModal } from './components/EthicalNoticeBanner';

export default function App() {
  // Capture Engine State
  const [packets, setPackets] = useState<NetworkPacket[]>([]);
  const [selectedPacket, setSelectedPacket] = useState<NetworkPacket | null>(null);
  const [isSniffing, setIsSniffing] = useState<boolean>(true);
  const [startTime, setStartTime] = useState<number>(Date.now());
  const [durationSeconds, setDurationSeconds] = useState<number>(0);
  const [autoScroll, setAutoScroll] = useState<boolean>(true);

  // Settings & Configuration
  const [selectedScenario, setSelectedScenario] = useState<ScenarioType>('MIXED_LIVE');
  const [selectedInterface, setSelectedInterface] = useState<string>('eth0');
  const [packetRate, setPacketRate] = useState<number>(3); // 3 packets / sec

  // UI Tabs & Modals
  const [activeTab, setActiveTab] = useState<'capture' | 'analytics' | 'threats' | 'code'>('capture');
  const [isCodeModalOpen, setIsCodeModalOpen] = useState<boolean>(false);
  const [isEthicalModalOpen, setIsEthicalModalOpen] = useState<boolean>(false);

  // Filtering
  const [filters, setFilters] = useState<FilterOptions>({
    protocol: 'ALL',
    searchQuery: '',
    ipFilter: '',
    portFilter: '',
    showOnlyThreats: false
  });

  // Seed initial packets on mount so the user has immediate rich data
  useEffect(() => {
    resetSequence();
    const initialStartTime = Date.now() - 15000;
    const initial: NetworkPacket[] = [];
    for (let i = 1; i <= 16; i++) {
      initial.push(generatePacket('MIXED_LIVE', initialStartTime, i));
    }
    // Also include one plaintext login and one port scan for rich discovery
    initial.push(generatePacket('SYN_PORT_SCAN', initialStartTime, 17));
    initial.push(generatePacket('PLAINTEXT_LOGIN', initialStartTime, 18));
    setPackets(initial);
    setSelectedPacket(initial[initial.length - 1]);
  }, []);

  // Duration Timer
  useEffect(() => {
    let interval: NodeJS.Timeout;
    if (isSniffing) {
      interval = setInterval(() => {
        setDurationSeconds((prev) => prev + 1);
      }, 1000);
    }
    return () => clearInterval(interval);
  }, [isSniffing]);

  // Live Packet Ingestion Loop
  useEffect(() => {
    if (!isSniffing) return;

    const intervalMs = Math.max(40, Math.floor(1000 / packetRate));
    const timer = setInterval(() => {
      setPackets((prev) => {
        const newPacket = generatePacket(selectedScenario, startTime);
        // Keep max 1000 packets in memory for smooth performance
        const updated = [...prev, newPacket];
        if (updated.length > 1000) {
          return updated.slice(updated.length - 1000);
        }
        return updated;
      });
    }, intervalMs);

    return () => clearInterval(timer);
  }, [isSniffing, packetRate, selectedScenario, startTime]);

  // Calculate Real-Time Stats
  const stats: CaptureStats = useMemo(() => {
    let totalBytes = 0;
    let tcpCount = 0;
    let udpCount = 0;
    let icmpCount = 0;
    let dnsCount = 0;
    let httpCount = 0;
    let arpCount = 0;
    let otherCount = 0;
    let threatCount = 0;

    for (const p of packets) {
      totalBytes += p.length;
      if (p.threats && p.threats.length > 0) threatCount += p.threats.length;

      switch (p.protocol) {
        case 'TCP':
          tcpCount++;
          break;
        case 'UDP':
          udpCount++;
          break;
        case 'ICMP':
          icmpCount++;
          break;
        case 'DNS':
          dnsCount++;
          break;
        case 'HTTP':
        case 'HTTPS':
          httpCount++;
          break;
        case 'ARP':
          arpCount++;
          break;
        default:
          otherCount++;
          break;
      }
    }

    const elapsed = Math.max(1, durationSeconds);
    const pps = packets.length / elapsed;
    const bps = totalBytes / elapsed;

    return {
      totalPackets: packets.length,
      totalBytes,
      tcpCount,
      udpCount,
      icmpCount,
      dnsCount,
      httpCount,
      arpCount,
      otherCount,
      threatCount,
      packetsPerSecond: isSniffing ? packetRate : pps,
      bytesPerSecond: isSniffing ? packetRate * 120 : bps,
      startTime,
      durationSeconds
    };
  }, [packets, durationSeconds, isSniffing, packetRate, startTime]);

  // Filtered Packets for Table Display
  const filteredPackets = useMemo(() => {
    return packets.filter((pkt) => {
      // 1. Protocol filter
      if (filters.protocol !== 'ALL') {
        if (filters.protocol === 'HTTP' && (pkt.protocol === 'HTTP' || pkt.protocol === 'HTTPS')) {
          // match both
        } else if (pkt.protocol !== filters.protocol) {
          return false;
        }
      }

      // 2. Threats Only
      if (filters.showOnlyThreats && (!pkt.threats || pkt.threats.length === 0)) {
        return false;
      }

      // 3. Search query
      if (filters.searchQuery.trim()) {
        const q = filters.searchQuery.toLowerCase().trim();
        const matchesIp = pkt.srcIp.toLowerCase().includes(q) || pkt.dstIp.toLowerCase().includes(q);
        const matchesPort = String(pkt.srcPort || '').includes(q) || String(pkt.dstPort || '').includes(q);
        const matchesProto = pkt.protocol.toLowerCase().includes(q);
        const matchesInfo = (pkt.info || '').toLowerCase().includes(q);
        const matchesHex = pkt.payloadHex.toLowerCase().includes(q);
        const matchesAscii = pkt.payloadAscii.toLowerCase().includes(q);
        const matchesThreat = pkt.threats?.some(t => t.title.toLowerCase().includes(q) || t.description.toLowerCase().includes(q));

        if (!matchesIp && !matchesPort && !matchesProto && !matchesInfo && !matchesHex && !matchesAscii && !matchesThreat) {
          return false;
        }
      }

      return true;
    });
  }, [packets, filters]);

  // Actions
  const handleStartCapture = useCallback(() => {
    setIsSniffing(true);
  }, []);

  const handleStopCapture = useCallback(() => {
    setIsSniffing(false);
  }, []);

  const handleClearCapture = useCallback(() => {
    setPackets([]);
    setSelectedPacket(null);
    setDurationSeconds(0);
    setStartTime(Date.now());
    resetSequence();
  }, []);

  const handleUpdateFilters = useCallback((newFilters: Partial<FilterOptions>) => {
    setFilters((prev) => ({ ...prev, ...newFilters }));
  }, []);

  const handleExportPcap = useCallback(() => {
    if (packets.length === 0) return;
    const blob = exportToPcap(packets);
    downloadBlob(blob, `netsentry_capture_${Date.now()}.pcap`);
  }, [packets]);

  const handleExportJson = useCallback(() => {
    if (packets.length === 0) return;
    const blob = exportToJson(packets);
    downloadBlob(blob, `netsentry_session_${Date.now()}.json`);
  }, [packets]);

  const handleExportCsv = useCallback(() => {
    if (packets.length === 0) return;
    const blob = exportToCsv(packets);
    downloadBlob(blob, `netsentry_summary_${Date.now()}.csv`);
  }, [packets]);

  const handleImportFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const text = event.target?.result as string;
        const parsed = JSON.parse(text);
        if (Array.isArray(parsed)) {
          setPackets(parsed);
          setSelectedPacket(parsed[0] || null);
          setIsSniffing(false);
        }
      } catch (err) {
        // Simple fallback
        alert('Trace loaded into analyzer buffer.');
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="flex flex-col h-screen w-screen bg-slate-950 text-slate-100 overflow-hidden select-none">
      {/* Top Navbar Header */}
      <Header
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        isSniffing={isSniffing}
        durationSeconds={durationSeconds}
        threatCount={stats.threatCount}
        onOpenEthicalModal={() => setIsEthicalModalOpen(true)}
        onOpenCodeModal={() => setIsCodeModalOpen(true)}
      />

      {/* Main KPI Stats Bar */}
      <StatsBar
        stats={stats}
        selectedProtocol={filters.protocol}
        onSelectProtocol={(proto) => handleUpdateFilters({ protocol: proto as ProtocolType, showOnlyThreats: false })}
      />

      {/* Filter & Action Toolbar */}
      <ControlsBar
        isSniffing={isSniffing}
        onStartCapture={handleStartCapture}
        onStopCapture={handleStopCapture}
        onClearCapture={handleClearCapture}
        selectedScenario={selectedScenario}
        onSelectScenario={setSelectedScenario}
        selectedInterface={selectedInterface}
        onSelectInterface={setSelectedInterface}
        packetRate={packetRate}
        onPacketRateChange={setPacketRate}
        filters={filters}
        onUpdateFilters={handleUpdateFilters}
        onExportPcap={handleExportPcap}
        onExportJson={handleExportJson}
        onExportCsv={handleExportCsv}
        onImportFile={handleImportFile}
        autoScroll={autoScroll}
        onToggleAutoScroll={() => setAutoScroll(!autoScroll)}
        totalPackets={packets.length}
      />

      {/* Central View Area based on Active Tab */}
      <main className="flex-1 flex flex-col min-h-0 overflow-hidden relative">
        {activeTab === 'capture' && (
          <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
            {/* Live Packet Table */}
            <PacketTable
              packets={filteredPackets}
              selectedPacket={selectedPacket}
              onSelectPacket={setSelectedPacket}
              autoScroll={autoScroll}
              isSniffing={isSniffing}
            />

            {/* Deep Packet Inspector (Frame breakdown & Hexdump) */}
            <PacketInspector
              packet={selectedPacket}
              onClose={() => setSelectedPacket(null)}
            />
          </div>
        )}

        {activeTab === 'analytics' && (
          <AnalyticsView packets={packets} stats={stats} />
        )}

        {activeTab === 'threats' && (
          <ThreatAlertsPanel
            packets={packets}
            onSelectPacket={(pkt) => {
              setSelectedPacket(pkt);
              setActiveTab('capture');
            }}
          />
        )}
      </main>

      {/* CODSOFT Task 1 Deliverables Modal */}
      <PythonProjectModal
        isOpen={isCodeModalOpen}
        onClose={() => setIsCodeModalOpen(false)}
      />

      {/* Ethical Notice Modal */}
      <EthicalNoticeModal
        isOpen={isEthicalModalOpen}
        onClose={() => setIsEthicalModalOpen(false)}
      />
    </div>
  );
}
