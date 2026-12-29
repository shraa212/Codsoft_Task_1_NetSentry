import React, { useMemo } from 'react';
import { NetworkPacket, CaptureStats } from '../types';
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  Tooltip, 
  PieChart, 
  Pie, 
  Cell, 
  BarChart, 
  Bar 
} from 'recharts';
import { 
  BarChart3, 
  PieChart as PieIcon, 
  TrendingUp, 
  Activity, 
  ShieldCheck, 
  Server, 
  Radio,
  ArrowUpRight
} from 'lucide-react';

interface AnalyticsViewProps {
  packets: NetworkPacket[];
  stats: CaptureStats;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({
  packets,
  stats,
}) => {
  // 1. Protocol Distribution Data for Pie Chart
  const protocolData = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const p of packets) {
      counts[p.protocol] = (counts[p.protocol] || 0) + 1;
    }
    const colors: Record<string, string> = {
      TCP: '#10b981', // emerald
      UDP: '#3b82f6', // blue
      DNS: '#06b6d4', // cyan
      HTTP: '#f59e0b', // amber
      HTTPS: '#14b8a6', // teal
      ICMP: '#a855f7', // purple
      ARP: '#eab308', // yellow
      OTHER: '#64748b' // slate
    };

    return Object.entries(counts).map(([name, value]) => ({
      name,
      value,
      color: colors[name] || '#64748b'
    }));
  }, [packets]);

  // 2. Throughput / Time Series Data for Area Chart
  const throughputData = useMemo(() => {
    if (packets.length === 0) return [];
    // Group packets by 1-second buckets
    const buckets: Record<number, { count: number; bytes: number }> = {};
    const maxTime = Math.ceil(packets[packets.length - 1]?.relativeTime || 1);

    for (let t = 0; t <= maxTime; t++) {
      buckets[t] = { count: 0, bytes: 0 };
    }

    for (const p of packets) {
      const sec = Math.floor(p.relativeTime || 0);
      if (buckets[sec]) {
        buckets[sec].count++;
        buckets[sec].bytes += p.length;
      }
    }

    return Object.entries(buckets).map(([sec, data]) => ({
      time: `${sec}s`,
      packets: data.count,
      bytes: data.bytes
    }));
  }, [packets]);

  // 3. Top Source IPs
  const topSourceIps = useMemo(() => {
    const map: Record<string, number> = {};
    for (const p of packets) {
      map[p.srcIp] = (map[p.srcIp] || 0) + 1;
    }
    return Object.entries(map)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count, pct: Math.round((count / (packets.length || 1)) * 100) }));
  }, [packets]);

  // 4. Top Destination IPs
  const topDestIps = useMemo(() => {
    const map: Record<string, number> = {};
    for (const p of packets) {
      map[p.dstIp] = (map[p.dstIp] || 0) + 1;
    }
    return Object.entries(map)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ip, count]) => ({ ip, count, pct: Math.round((count / (packets.length || 1)) * 100) }));
  }, [packets]);

  // 5. Port Breakdown
  const topPorts = useMemo(() => {
    const portMap: Record<number, number> = {};
    for (const p of packets) {
      if (p.dstPort) portMap[p.dstPort] = (portMap[p.dstPort] || 0) + 1;
      if (p.srcPort) portMap[p.srcPort] = (portMap[p.srcPort] || 0) + 1;
    }
    return Object.entries(portMap)
      .sort((a, b) => Number(b[1]) - Number(a[1]))
      .slice(0, 6)
      .map(([port, count]) => ({
        port: `Port ${port}`,
        count,
      }));
  }, [packets]);

  if (packets.length === 0) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center p-12 bg-slate-950 text-slate-500">
        <Activity className="w-12 h-12 mb-3 text-cyan-500/40 animate-pulse" />
        <h3 className="text-base font-semibold text-slate-300">No Telemetry Available</h3>
        <p className="text-xs text-slate-500 mt-1 max-w-sm text-center">
          Start packet sniffing or run a traffic profile scenario to generate real-time protocol and throughput analytics.
        </p>
      </div>
    );
  }

  return (
    <div className="flex-1 overflow-y-auto p-4 md:p-6 bg-slate-950 space-y-6">
      {/* Top Metrics Banner */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Session Packets</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.totalPackets.toLocaleString()}</div>
        </div>
        <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Unique Source IPs</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{topSourceIps.length} hosts</div>
        </div>
        <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Average PPS</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.packetsPerSecond.toFixed(1)} pkts/s</div>
        </div>
        <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="text-xs text-slate-400 font-medium">Security Alerts</div>
          <div className="text-xl font-bold font-mono text-amber-400 mt-1">{stats.threatCount} flagged</div>
        </div>
      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Live Throughput Area Chart */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-slate-900 border border-slate-800 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-slate-200">Packet Traffic Flow Rate</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">Packets / Sec</span>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={throughputData}>
                <defs>
                  <linearGradient id="packetFlow" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#475569" fontSize={11} />
                <YAxis stroke="#475569" fontSize={11} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
                <Area type="monotone" dataKey="packets" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#packetFlow)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Protocol Distribution Donut Chart */}
        <div className="p-5 rounded-2xl bg-slate-900 border border-slate-800 shadow-sm space-y-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <PieIcon className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-200">Protocol Breakdown</h3>
            </div>
            <span className="text-xs font-mono text-slate-400">{protocolData.length} Protocols</span>
          </div>

          <div className="h-44 w-full flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={protocolData}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={3}
                  dataKey="value"
                >
                  {protocolData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          {/* Legend */}
          <div className="grid grid-cols-3 gap-2 text-xs font-mono">
            {protocolData.map((p) => (
              <div key={p.name} className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: p.color }} />
                <span className="text-slate-300">{p.name}:</span>
                <span className="text-slate-400 font-semibold">{p.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Lower Row: Top Talkers & Port Activity */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {/* Top Source IPs */}
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 shadow-sm space-y-3">
          <div className="flex items-center gap-2 text-slate-200 text-xs font-bold uppercase tracking-wider">
            <Server className="w-3.5 h-3.5 text-cyan-400" />
            <span>Top Source Talkers</span>
          </div>
          <div className="space-y-2 text-xs font-mono">
            {topSourceIps.map((src) => (
              <div key={src.ip} className="space-y-1">
                <div className="flex justify-between text-slate-300">
                  <span>{src.ip}</span>
                  <span className="text-slate-400">{src.count} pkts ({src.pct}%)</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-cyan-500 rounded-full" style={{ width: `${src.pct}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Top Destination IPs */}
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 shadow-sm space-y-3">
          <div className="flex items-center gap-2 text-slate-200 text-xs font-bold uppercase tracking-wider">
            <Server className="w-3.5 h-3.5 text-emerald-400" />
            <span>Top Destinations</span>
          </div>
          <div className="space-y-2 text-xs font-mono">
            {topDestIps.map((dst) => (
              <div key={dst.ip} className="space-y-1">
                <div className="flex justify-between text-slate-300">
                  <span>{dst.ip}</span>
                  <span className="text-slate-400">{dst.count} pkts ({dst.pct}%)</span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${dst.pct}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Active Ports */}
        <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 shadow-sm space-y-3">
          <div className="flex items-center gap-2 text-slate-200 text-xs font-bold uppercase tracking-wider">
            <Radio className="w-3.5 h-3.5 text-amber-400" />
            <span>Top Transport Ports</span>
          </div>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topPorts} layout="vertical">
                <XAxis type="number" stroke="#475569" fontSize={10} hide />
                <YAxis dataKey="port" type="category" stroke="#94a3b8" fontSize={11} width={65} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '11px' }} />
                <Bar dataKey="count" fill="#f59e0b" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
};
