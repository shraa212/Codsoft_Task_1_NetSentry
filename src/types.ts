export type ProtocolType = 
  | 'TCP'
  | 'UDP'
  | 'ICMP'
  | 'DNS'
  | 'HTTP'
  | 'HTTPS'
  | 'ARP'
  | 'SSH'
  | 'FTP'
  | 'DHCP'
  | 'NTP'
  | 'OTHER';

export type ThreatSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface ThreatAlert {
  id: string;
  packetId: number;
  title: string;
  severity: ThreatSeverity;
  description: string;
  mitigation: string;
  category: 'RECON' | 'PLAINTEXT_CREDS' | 'DOS_SUSPICION' | 'ANOMALY' | 'POLICY_VIOLATION';
}

export interface LayerData {
  name: string;
  summary: string;
  fields: Record<string, string | number | boolean>;
}

export interface NetworkPacket {
  id: number;
  timestamp: string;
  relativeTime: number; // in seconds from capture start
  srcIp: string;
  dstIp: string;
  srcPort?: number;
  dstPort?: number;
  srcMac: string;
  dstMac: string;
  protocol: ProtocolType;
  length: number; // in bytes
  info: string;
  ttl?: number;
  flags?: {
    syn?: boolean;
    ack?: boolean;
    fin?: boolean;
    rst?: boolean;
    psh?: boolean;
    urg?: boolean;
  };
  seqNumber?: number;
  ackNumber?: number;
  windowSize?: number;
  checksum?: string;
  payloadHex: string;
  payloadAscii: string;
  rawBytes: number[];
  layers: LayerData[];
  threats?: ThreatAlert[];
}

export interface CaptureStats {
  totalPackets: number;
  totalBytes: number;
  tcpCount: number;
  udpCount: number;
  icmpCount: number;
  dnsCount: number;
  httpCount: number;
  arpCount: number;
  otherCount: number;
  threatCount: number;
  packetsPerSecond: number;
  bytesPerSecond: number;
  startTime: number | null;
  durationSeconds: number;
}

export interface FilterOptions {
  protocol: 'ALL' | ProtocolType;
  searchQuery: string;
  ipFilter: string;
  portFilter: string;
  showOnlyThreats: boolean;
  minPacketSize?: number;
  maxPacketSize?: number;
}

export type ScenarioType = 
  | 'MIXED_LIVE'
  | 'WEB_BROWSING'
  | 'DNS_QUERIES'
  | 'PING_SWEEP'
  | 'SYN_PORT_SCAN'
  | 'PLAINTEXT_LOGIN'
  | 'DATA_EXFILTRATION';

export interface TrafficScenario {
  id: ScenarioType;
  name: string;
  description: string;
  threatLevel: 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS';
  icon: string;
}
