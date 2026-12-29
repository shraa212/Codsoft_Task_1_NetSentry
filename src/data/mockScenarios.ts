import { TrafficScenario } from '../types';

export const TRAFFIC_SCENARIOS: TrafficScenario[] = [
  {
    id: 'MIXED_LIVE',
    name: 'Standard Network Flow',
    description: 'Realistic corporate & home LAN mix: HTTPS/TLS, DNS queries, ARP broadcasts, NTP sync, and TCP sessions.',
    threatLevel: 'BENIGN',
    icon: 'Activity'
  },
  {
    id: 'WEB_BROWSING',
    name: 'Web & API Traffic (HTTP/HTTPS)',
    description: 'Full TCP 3-way handshakes, HTTP GET/POST API calls, TLS 1.3 ClientHello, and JSON payloads.',
    threatLevel: 'BENIGN',
    icon: 'Globe'
  },
  {
    id: 'DNS_QUERIES',
    name: 'DNS Resolver Traffic',
    description: 'High-frequency domain name resolution: A, AAAA, MX, TXT records and root nameserver queries.',
    threatLevel: 'BENIGN',
    icon: 'Server'
  },
  {
    id: 'PING_SWEEP',
    name: 'ICMP Echo Ping Sweep',
    description: 'Subnet discovery with ICMP Echo Requests (Type 8) and Echo Replies (Type 0) across local hosts.',
    threatLevel: 'BENIGN',
    icon: 'Radio'
  },
  {
    id: 'SYN_PORT_SCAN',
    name: 'TCP SYN Port Scan (Recon)',
    description: 'Simulated Nmap/Masscan reconnaissance probing ports 21, 22, 23, 80, 443, 3306, 8080.',
    threatLevel: 'SUSPICIOUS',
    icon: 'Radar'
  },
  {
    id: 'PLAINTEXT_LOGIN',
    name: 'Insecure Plaintext Credentials',
    description: 'Unencrypted HTTP POST / Telnet authentication passing username and passwords in cleartext.',
    threatLevel: 'MALICIOUS',
    icon: 'ShieldAlert'
  },
  {
    id: 'DATA_EXFILTRATION',
    name: 'DNS Tunneling / Exfiltration',
    description: 'Suspicious long DNS TXT queries carrying encoded binary data payloads.',
    threatLevel: 'MALICIOUS',
    icon: 'Zap'
  }
];

export const NETWORK_INTERFACES = [
  { id: 'eth0', name: 'eth0 (192.168.1.45)', type: 'Ethernet', active: true },
  { id: 'wlan0', name: 'wlan0 (10.0.0.120)', type: 'Wi-Fi', active: true },
  { id: 'lo', name: 'lo (127.0.0.1)', type: 'Loopback', active: true },
  { id: 'docker0', name: 'docker0 (172.17.0.1)', type: 'Bridge', active: false },
  { id: 'tun0', name: 'tun0 (10.8.0.2)', type: 'VPN Tunnel', active: false }
];
