import { NetworkPacket, ProtocolType, LayerData, ThreatAlert, ScenarioType } from '../types';

let packetSequence = 0;

export function resetSequence() {
  packetSequence = 0;
}

function randomMac(): string {
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
  return `02:${hex()}:${hex()}:${hex()}:${hex()}:${hex()}`;
}

function stringToBytes(str: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < str.length; i++) {
    bytes.push(str.charCodeAt(i) & 0xff);
  }
  return bytes;
}

function formatHex(bytes: number[]): string {
  return bytes.map(b => b.toString(16).padStart(2, '0')).join(' ');
}

function formatAscii(bytes: number[]): string {
  return bytes.map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
}

export function generatePacket(
  scenario: ScenarioType,
  startTime: number,
  indexOverride?: number
): NetworkPacket {
  packetSequence++;
  const id = indexOverride ?? packetSequence;
  const now = new Date();
  const timestamp = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');
  const relativeTime = Number(((Date.now() - startTime) / 1000).toFixed(3));

  const localHost = '192.168.1.105';
  const gateway = '192.168.1.1';
  const myMac = 'bc:d0:74:12:ef:90';
  const gatewayMac = '00:1a:2b:3c:4d:5e';

  let packet: NetworkPacket;

  switch (scenario) {
    case 'SYN_PORT_SCAN': {
      const scanPorts = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443];
      const targetPort = scanPorts[id % scanPorts.length];
      const scannerIp = '192.168.1.240';
      const seq = 1000000 + id * 1024;
      const isReply = id % 3 === 0;

      const payloadStr = '';
      const rawBytes = [
        0x45, 0x00, 0x00, 0x28, 0xa1, 0x02, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
        192, 168, 1, 240, 192, 168, 1, 105,
        ...stringToBytes(`SYN_PROBE_${targetPort}`)
      ];

      const threats: ThreatAlert[] = [
        {
          id: `threat-${id}`,
          packetId: id,
          title: 'TCP SYN Stealth Port Scan',
          severity: 'high',
          description: `Rapid sequential SYN connection attempt to port ${targetPort} without completed handshake.`,
          mitigation: 'Implement rate limiting and drop unauthorized scanning sources via iptables / firewall rules.',
          category: 'RECON'
        }
      ];

      packet = {
        id,
        timestamp,
        relativeTime,
        srcIp: isReply ? localHost : scannerIp,
        dstIp: isReply ? scannerIp : localHost,
        srcPort: isReply ? targetPort : 49152 + (id % 5000),
        dstPort: isReply ? 49152 + (id % 5000) : targetPort,
        srcMac: isReply ? myMac : '52:54:00:12:34:56',
        dstMac: isReply ? '52:54:00:12:34:56' : myMac,
        protocol: 'TCP',
        length: isReply ? 44 : 58,
        info: isReply ? `${targetPort} → 49152 [RST, ACK] Seq=0 Ack=${seq + 1}` : `49152 → ${targetPort} [SYN] Seq=${seq} Win=1024 Len=0`,
        ttl: 64,
        flags: isReply ? { rst: true, ack: true } : { syn: true },
        seqNumber: seq,
        ackNumber: isReply ? seq + 1 : 0,
        windowSize: 1024,
        checksum: '0x3f4a',
        payloadHex: formatHex(rawBytes),
        payloadAscii: formatAscii(rawBytes),
        rawBytes,
        threats: isReply ? undefined : threats,
        layers: [
          {
            name: 'Ethernet II',
            summary: `Src: ${isReply ? myMac : '52:54:00:12:34:56'}, Dst: ${isReply ? '52:54:00:12:34:56' : myMac}`,
            fields: { 'Destination MAC': isReply ? '52:54:00:12:34:56' : myMac, 'Source MAC': isReply ? myMac : '52:54:00:12:34:56', 'Type': 'IPv4 (0x0800)' }
          },
          {
            name: 'Internet Protocol Version 4',
            summary: `Src: ${isReply ? localHost : scannerIp}, Dst: ${isReply ? scannerIp : localHost}`,
            fields: { 'Version': 4, 'Header Length': '20 bytes', 'TTL': 64, 'Protocol': 'TCP (6)', 'Total Length': 58 }
          },
          {
            name: 'Transmission Control Protocol',
            summary: `Src Port: ${isReply ? targetPort : 49152}, Dst Port: ${isReply ? 49152 : targetPort}, Flags: [${isReply ? 'RST, ACK' : 'SYN'}]`,
            fields: { 'Source Port': isReply ? targetPort : 49152, 'Destination Port': isReply ? 49152 : targetPort, 'Sequence Number': seq, 'Flags': isReply ? '0x014 (RST, ACK)' : '0x002 (SYN)', 'Window': 1024 }
          }
        ]
      };
      break;
    }

    case 'PLAINTEXT_LOGIN': {
      const isPost = id % 2 === 1;
      const payloadText = isPost
        ? 'POST /api/v1/auth/login HTTP/1.1\r\nHost: intranet.bank.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 54\r\n\r\nuser=administrator&password=SuperSecretPassword2026!&role=root'
        : 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.52\r\nSet-Cookie: session_id=9f8e7d6c5b4a3; HttpOnly; Path=/\r\nContent-Length: 32\r\n\r\n{"status":"auth_granted","uid":1}';

      const rawBytes = stringToBytes(payloadText);

      const threats: ThreatAlert[] = isPost ? [
        {
          id: `threat-cleartext-${id}`,
          packetId: id,
          title: 'Cleartext Credentials Transmitted',
          severity: 'critical',
          description: 'Sensitive authentication parameters (user=administrator, password=***) transmitted over unencrypted HTTP (Port 80).',
          mitigation: 'Enforce HTTPS / TLS 1.3 encryption (Port 443) and mandate HSTS (Strict-Transport-Security).',
          category: 'PLAINTEXT_CREDS'
        }
      ] : undefined;

      packet = {
        id,
        timestamp,
        relativeTime,
        srcIp: isPost ? localHost : '10.10.40.15',
        dstIp: isPost ? '10.10.40.15' : localHost,
        srcPort: isPost ? 54320 : 80,
        dstPort: isPost ? 80 : 54320,
        srcMac: isPost ? myMac : gatewayMac,
        dstMac: isPost ? gatewayMac : myMac,
        protocol: 'HTTP',
        length: rawBytes.length + 54,
        info: isPost ? 'POST /api/v1/auth/login [user=administrator, password=***]' : 'HTTP/1.1 200 OK (application/json) [session_id created]',
        ttl: 128,
        flags: { psh: true, ack: true },
        seqNumber: 429100 + id * 200,
        ackNumber: 100200 + id * 200,
        windowSize: 64240,
        checksum: '0x8b12',
        payloadHex: formatHex(rawBytes),
        payloadAscii: formatAscii(rawBytes),
        rawBytes,
        threats,
        layers: [
          {
            name: 'Ethernet II',
            summary: `Src: ${isPost ? myMac : gatewayMac}, Dst: ${isPost ? gatewayMac : myMac}`,
            fields: { 'Source': isPost ? myMac : gatewayMac, 'Destination': isPost ? gatewayMac : myMac, 'Type': 'IPv4 (0x0800)' }
          },
          {
            name: 'Internet Protocol Version 4',
            summary: `Src: ${isPost ? localHost : '10.10.40.15'}, Dst: ${isPost ? '10.10.40.15' : localHost}`,
            fields: { 'Version': 4, 'Header Length': '20 bytes', 'TTL': 128, 'Protocol': 'TCP (6)' }
          },
          {
            name: 'Transmission Control Protocol',
            summary: `Port ${isPost ? 54320 : 80} → ${isPost ? 80 : 54320} [PSH, ACK]`,
            fields: { 'Flags': '0x018 (PSH, ACK)', 'Window': 64240, 'Checksum': '0x8b12' }
          },
          {
            name: 'Hypertext Transfer Protocol',
            summary: isPost ? 'POST /api/v1/auth/login HTTP/1.1' : 'HTTP/1.1 200 OK',
            fields: isPost ? {
              'Request Method': 'POST',
              'Request URI': '/api/v1/auth/login',
              'Content-Type': 'application/x-www-form-urlencoded',
              'Captured Data': 'user=administrator&password=SuperSecretPassword2026!&role=root'
            } : {
              'Response Code': 200,
              'Server': 'Apache/2.4.52',
              'Set-Cookie': 'session_id=9f8e7d6c5b4a3'
            }
          }
        ]
      };
      break;
    }

    case 'DATA_EXFILTRATION': {
      const exfilChunk = btoa(`SECRET_DATA_BLOCK_${id}_${Date.now()}`);
      const domain = `chunk-${id}.${exfilChunk.substring(0, 16).toLowerCase()}.c2-exfil-node.darknet`;
      const queryBytes = stringToBytes(`\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00${domain}\x00\x00\x10\x00\x01`);

      const threats: ThreatAlert[] = [
        {
          id: `threat-exfil-${id}`,
          packetId: id,
          title: 'Suspicious DNS Tunneling / Exfiltration',
          severity: 'high',
          description: `Anomalous high-entropy DNS query to suspicious domain '${domain}'. Possible C2 data exfiltration channel.`,
          mitigation: 'Block domain at DNS firewall level, isolate host 192.168.1.105, and review endpoint processes.',
          category: 'ANOMALY'
        }
      ];

      packet = {
        id,
        timestamp,
        relativeTime,
        srcIp: localHost,
        dstIp: '8.8.8.8',
        srcPort: 53210 + (id % 1000),
        dstPort: 53,
        srcMac: myMac,
        dstMac: gatewayMac,
        protocol: 'DNS',
        length: queryBytes.length + 42,
        info: `Standard Query 0x${(id * 13).toString(16)} TXT ${domain}`,
        ttl: 64,
        checksum: '0xa411',
        payloadHex: formatHex(queryBytes),
        payloadAscii: formatAscii(queryBytes),
        rawBytes: queryBytes,
        threats,
        layers: [
          {
            name: 'Ethernet II',
            summary: `Src: ${myMac}, Dst: ${gatewayMac}`,
            fields: { 'Source': myMac, 'Destination': gatewayMac, 'Type': 'IPv4 (0x0800)' }
          },
          {
            name: 'Internet Protocol Version 4',
            summary: `Src: ${localHost}, Dst: 8.8.8.8`,
            fields: { 'Version': 4, 'TTL': 64, 'Protocol': 'UDP (17)' }
          },
          {
            name: 'User Datagram Protocol',
            summary: `Src Port: 53210, Dst Port: 53`,
            fields: { 'Source Port': 53210, 'Destination Port': 53, 'Length': queryBytes.length + 8 }
          },
          {
            name: 'Domain Name System (Query)',
            summary: `Transaction ID: 0x${(id * 13).toString(16)}, TXT Query`,
            fields: {
              'Transaction ID': `0x${(id * 13).toString(16)}`,
              'Query Name': domain,
              'Type': 'TXT (Text Strings) (16)',
              'Class': 'IN (0x0001)'
            }
          }
        ]
      };
      break;
    }

    case 'PING_SWEEP': {
      const hostOctet = (id % 14) + 1;
      const targetHost = `192.168.1.${hostOctet}`;
      const isRequest = id % 2 === 1;
      const seq = Math.floor(id / 2) + 1;
      const icmpPayload = stringToBytes(`NetSentry_ICMP_Ping_Sweep_Packet_Data_Seq_${seq}_Echo`);

      packet = {
        id,
        timestamp,
        relativeTime,
        srcIp: isRequest ? localHost : targetHost,
        dstIp: isRequest ? targetHost : localHost,
        srcMac: isRequest ? myMac : randomMac(),
        dstMac: isRequest ? randomMac() : myMac,
        protocol: 'ICMP',
        length: 84,
        info: isRequest ? `Echo (ping) request  id=0x1a2b, seq=${seq}/0x${seq.toString(16)}, ttl=64` : `Echo (ping) reply    id=0x1a2b, seq=${seq}/0x${seq.toString(16)}, ttl=64 (reply in 1.4ms)`,
        ttl: 64,
        seqNumber: seq,
        checksum: '0x4d5e',
        payloadHex: formatHex(icmpPayload),
        payloadAscii: formatAscii(icmpPayload),
        rawBytes: icmpPayload,
        layers: [
          {
            name: 'Ethernet II',
            summary: `Src: ${isRequest ? myMac : '00:50:56:c0:00:08'}, Dst: ${isRequest ? '00:50:56:c0:00:08' : myMac}`,
            fields: { 'Source': isRequest ? myMac : '00:50:56:c0:00:08', 'Destination': isRequest ? '00:50:56:c0:00:08' : myMac, 'Type': 'IPv4 (0x0800)' }
          },
          {
            name: 'Internet Protocol Version 4',
            summary: `Src: ${isRequest ? localHost : targetHost}, Dst: ${isRequest ? targetHost : localHost}`,
            fields: { 'Version': 4, 'TTL': 64, 'Protocol': 'ICMP (1)', 'Total Length': 84 }
          },
          {
            name: 'Internet Control Message Protocol',
            summary: isRequest ? 'Echo (ping) request' : 'Echo (ping) reply',
            fields: {
              'Type': isRequest ? '8 (Echo Request)' : '0 (Echo Reply)',
              'Code': 0,
              'Identifier (BE)': 6699,
              'Sequence Number': seq,
              'Data (32 bytes)': 'NetSentry_ICMP_Ping_Sweep_Packet...'
            }
          }
        ]
      };
      break;
    }

    case 'DNS_QUERIES': {
      const domains = [
        'api.github.com',
        'cloudflare.com',
        'google.com',
        'codsoft.in',
        'cdn.jsdelivr.net',
        'raw.githubusercontent.com',
        'scapy.net',
        'registry.npmjs.org'
      ];
      const selectedDomain = domains[id % domains.length];
      const isResponse = id % 2 === 0;
      const dnsRaw = stringToBytes(`DNS_${isResponse ? 'RESP' : 'QUERY'}_${selectedDomain}_A_RECORD_DATA`);

      packet = {
        id,
        timestamp,
        relativeTime,
        srcIp: isResponse ? '1.1.1.1' : localHost,
        dstIp: isResponse ? localHost : '1.1.1.1',
        srcPort: isResponse ? 53 : 51230 + (id % 1000),
        dstPort: isResponse ? 51230 + (id % 1000) : 53,
        srcMac: isResponse ? gatewayMac : myMac,
        dstMac: isResponse ? myMac : gatewayMac,
        protocol: 'DNS',
        length: 74 + selectedDomain.length,
        info: isResponse
          ? `Standard query response 0x${id.toString(16)} A ${selectedDomain} A 104.16.132.229`
          : `Standard query 0x${id.toString(16)} A ${selectedDomain}`,
        ttl: isResponse ? 58 : 64,
        payloadHex: formatHex(dnsRaw),
        payloadAscii: formatAscii(dnsRaw),
        rawBytes: dnsRaw,
        layers: [
          {
            name: 'Ethernet II',
            summary: `Src: ${isResponse ? gatewayMac : myMac}, Dst: ${isResponse ? myMac : gatewayMac}`,
            fields: { 'Source': isResponse ? gatewayMac : myMac, 'Destination': isResponse ? myMac : gatewayMac, 'Type': 'IPv4 (0x0800)' }
          },
          {
            name: 'Internet Protocol Version 4',
            summary: `Src: ${isResponse ? '1.1.1.1' : localHost}, Dst: ${isResponse ? localHost : '1.1.1.1'}`,
            fields: { 'Version': 4, 'Protocol': 'UDP (17)', 'TTL': isResponse ? 58 : 64 }
          },
          {
            name: 'User Datagram Protocol',
            summary: `Src Port: ${isResponse ? 53 : 51230}, Dst Port: ${isResponse ? 51230 : 53}`,
            fields: { 'Source Port': isResponse ? 53 : 51230, 'Destination Port': isResponse ? 51230 : 53, 'Length': dnsRaw.length + 8 }
          },
          {
            name: 'Domain Name System',
            summary: isResponse ? `Response for ${selectedDomain}` : `Query for ${selectedDomain}`,
            fields: {
              'Transaction ID': `0x${id.toString(16)}`,
              'Flags': isResponse ? '0x8180 (Standard query response, No error)' : '0x0100 (Standard query)',
              'Questions': 1,
              'Answer RRs': isResponse ? 2 : 0,
              'Queries': `${selectedDomain}: type A, class IN`
            }
          }
        ]
      };
      break;
    }

    case 'WEB_BROWSING': {
      const mode = id % 4;
      if (mode === 0) {
        // SYN
        const raw = [0x45, 0x00, 0x00, 0x3c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06];
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: '140.82.121.4',
          srcPort: 54100,
          dstPort: 443,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'TCP',
          length: 66,
          info: '54100 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM=1',
          ttl: 64,
          flags: { syn: true },
          seqNumber: 1000,
          ackNumber: 0,
          windowSize: 64240,
          checksum: '0x12a4',
          payloadHex: formatHex(raw),
          payloadAscii: formatAscii(raw),
          rawBytes: raw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac, 'Type': 'IPv4' } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: 140.82.121.4`, fields: { 'Protocol': 'TCP', 'TTL': 64 } },
            { name: 'Transmission Control Protocol', summary: '54100 → 443 [SYN]', fields: { 'Flags': '0x002 (SYN)', 'MSS': 1460, 'Window': 64240 } }
          ]
        };
      } else if (mode === 1) {
        // SYN-ACK
        const raw = [0x45, 0x00, 0x00, 0x3c, 0x56, 0x78, 0x40, 0x00, 0x38, 0x06];
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: '140.82.121.4',
          dstIp: localHost,
          srcPort: 443,
          dstPort: 54100,
          srcMac: gatewayMac,
          dstMac: myMac,
          protocol: 'TCP',
          length: 66,
          info: '443 → 54100 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0 MSS=1440',
          ttl: 56,
          flags: { syn: true, ack: true },
          seqNumber: 50000,
          ackNumber: 1001,
          windowSize: 65535,
          checksum: '0x88f1',
          payloadHex: formatHex(raw),
          payloadAscii: formatAscii(raw),
          rawBytes: raw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${gatewayMac}, Dst: ${myMac}`, fields: { 'Source': gatewayMac, 'Destination': myMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: 140.82.121.4, Dst: ${localHost}`, fields: { 'TTL': 56, 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '443 → 54100 [SYN, ACK]', fields: { 'Flags': '0x012 (SYN, ACK)', 'Window': 65535 } }
          ]
        };
      } else if (mode === 2) {
        // TLS Client Hello
        const tlsData = stringToBytes('\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03TLS_1_3_CLIENT_HELLO_SNI_github_com_CIPHER_AES_256_GCM_SHA384');
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: '140.82.121.4',
          srcPort: 54100,
          dstPort: 443,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'HTTPS',
          length: tlsData.length + 54,
          info: 'Client Hello (TLS 1.3), Server Name: api.github.com, ALPN: h2, http/1.1',
          ttl: 64,
          flags: { psh: true, ack: true },
          seqNumber: 1001,
          ackNumber: 50001,
          windowSize: 64240,
          checksum: '0x4321',
          payloadHex: formatHex(tlsData),
          payloadAscii: formatAscii(tlsData),
          rawBytes: tlsData,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: 140.82.121.4`, fields: { 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '54100 → 443 [PSH, ACK]', fields: { 'Flags': '0x018 (PSH, ACK)' } },
            {
              name: 'Transport Layer Security (TLSv1.3)',
              summary: 'Handshake Protocol: Client Hello',
              fields: {
                'Handshake Type': 'Client Hello (1)',
                'Version': 'TLS 1.2 (0x0303)',
                'Server Name Indication (SNI)': 'api.github.com',
                'Supported Cipher Suites': 'TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256'
              }
            }
          ]
        };
      } else {
        // Application Data
        const appData = stringToBytes('TLSv1.3 Encrypted Application Data (HTTP/2 stream id=1, frame=HEADERS, status=200)');
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: '140.82.121.4',
          dstIp: localHost,
          srcPort: 443,
          dstPort: 54100,
          srcMac: gatewayMac,
          dstMac: myMac,
          protocol: 'HTTPS',
          length: appData.length + 54,
          info: 'Application Data (TLS 1.3 Encrypted Packet)',
          ttl: 56,
          flags: { ack: true },
          seqNumber: 50200,
          ackNumber: 1540,
          windowSize: 65535,
          checksum: '0x9920',
          payloadHex: formatHex(appData),
          payloadAscii: formatAscii(appData),
          rawBytes: appData,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${gatewayMac}, Dst: ${myMac}`, fields: { 'Source': gatewayMac, 'Destination': myMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: 140.82.121.4, Dst: ${localHost}`, fields: { 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '443 → 54100 [ACK]', fields: { 'Flags': '0x010 (ACK)' } },
            { name: 'Transport Layer Security', summary: 'Encrypted Application Data (128 bytes)', fields: { 'Content Type': 'Application Data (23)', 'Version': 'TLS 1.3' } }
          ]
        };
      }
      break;
    }

    case 'MIXED_LIVE':
    default: {
      const protos: ProtocolType[] = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'ICMP', 'ARP'];
      const proto = protos[id % protos.length];

      if (proto === 'ARP') {
        const isReq = id % 2 === 1;
        const targetIp = `192.168.1.${10 + (id % 20)}`;
        const arpData = stringToBytes(`ARP_${isReq ? 'WHO_HAS' : 'IS_AT'}_${targetIp}`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: isReq ? localHost : targetIp,
          dstIp: isReq ? targetIp : localHost,
          srcMac: isReq ? myMac : '00:1c:bf:8a:44:21',
          dstMac: isReq ? 'ff:ff:ff:ff:ff:ff' : myMac,
          protocol: 'ARP',
          length: 42,
          info: isReq ? `Who has ${targetIp}? Tell ${localHost}` : `${targetIp} is at 00:1c:bf:8a:44:21`,
          checksum: '0x0000',
          payloadHex: formatHex(arpData),
          payloadAscii: formatAscii(arpData),
          rawBytes: arpData,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${isReq ? myMac : '00:1c:bf:8a:44:21'}, Dst: ${isReq ? 'Broadcast' : myMac}`, fields: { 'Source': myMac, 'Destination': isReq ? 'Broadcast (ff:ff:ff:ff:ff:ff)' : myMac, 'Type': 'ARP (0x0806)' } },
            { name: 'Address Resolution Protocol', summary: isReq ? 'Request' : 'Reply', fields: { 'Hardware Type': 'Ethernet (1)', 'Protocol Type': 'IPv4 (0x0800)', 'Opcode': isReq ? 'request (1)' : 'reply (2)', 'Sender MAC': myMac, 'Sender IP': localHost, 'Target IP': targetIp } }
          ]
        };
      } else if (proto === 'DNS') {
        const dnsData = stringToBytes(`DNS_QUERY_time.cloudflare.com_A_RECORD`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: '1.1.1.1',
          srcPort: 51900 + (id % 100),
          dstPort: 53,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'DNS',
          length: 68,
          info: `Standard query 0x${id.toString(16)} A time.cloudflare.com`,
          ttl: 64,
          payloadHex: formatHex(dnsData),
          payloadAscii: formatAscii(dnsData),
          rawBytes: dnsData,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: 1.1.1.1`, fields: { 'TTL': 64, 'Protocol': 'UDP (17)' } },
            { name: 'User Datagram Protocol', summary: '51900 → 53', fields: { 'Source Port': 51900, 'Destination Port': 53 } },
            { name: 'Domain Name System (Query)', summary: 'A time.cloudflare.com', fields: { 'Query': 'time.cloudflare.com' } }
          ]
        };
      } else if (proto === 'ICMP') {
        const icmpRaw = stringToBytes(`PING_ECHO_PACKET_${id}`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: gateway,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'ICMP',
          length: 64,
          info: `Echo (ping) request  id=0x${id.toString(16)}, seq=${id}, ttl=64`,
          ttl: 64,
          payloadHex: formatHex(icmpRaw),
          payloadAscii: formatAscii(icmpRaw),
          rawBytes: icmpRaw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: ${gateway}`, fields: { 'TTL': 64, 'Protocol': 'ICMP (1)' } },
            { name: 'Internet Control Message Protocol', summary: 'Echo Request', fields: { 'Type': '8 (Echo Request)', 'Code': 0 } }
          ]
        };
      } else if (proto === 'HTTP') {
        const httpRaw = stringToBytes(`GET /status HTTP/1.1\r\nHost: 192.168.1.1\r\nUser-Agent: NetSentry/1.0\r\n\r\n`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: gateway,
          srcPort: 52140,
          dstPort: 80,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'HTTP',
          length: httpRaw.length + 54,
          info: 'GET /status HTTP/1.1 [User-Agent: NetSentry/1.0]',
          ttl: 64,
          flags: { psh: true, ack: true },
          seqNumber: 20000 + id * 50,
          ackNumber: 10000,
          windowSize: 64240,
          payloadHex: formatHex(httpRaw),
          payloadAscii: formatAscii(httpRaw),
          rawBytes: httpRaw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: ${gateway}`, fields: { 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '52140 → 80 [PSH, ACK]', fields: { 'Flags': '0x018 (PSH, ACK)' } },
            { name: 'Hypertext Transfer Protocol', summary: 'GET /status HTTP/1.1', fields: { 'Method': 'GET', 'URI': '/status' } }
          ]
        };
      } else if (proto === 'HTTPS') {
        const tlsRaw = stringToBytes(`TLSv1.3 Application Data Record Seq=${id}`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: '104.21.48.12',
          dstIp: localHost,
          srcPort: 443,
          dstPort: 53100,
          srcMac: gatewayMac,
          dstMac: myMac,
          protocol: 'HTTPS',
          length: 128,
          info: 'TLSv1.3 Encrypted Application Data (Len=74)',
          ttl: 57,
          flags: { ack: true },
          payloadHex: formatHex(tlsRaw),
          payloadAscii: formatAscii(tlsRaw),
          rawBytes: tlsRaw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${gatewayMac}, Dst: ${myMac}`, fields: { 'Source': gatewayMac, 'Destination': myMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: 104.21.48.12, Dst: ${localHost}`, fields: { 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '443 → 53100 [ACK]', fields: { 'Flags': '0x010 (ACK)' } },
            { name: 'Transport Layer Security', summary: 'Application Data Protocol: http-over-tls', fields: { 'Content Type': 'Application Data (23)' } }
          ]
        };
      } else if (proto === 'UDP') {
        const udpRaw = stringToBytes(`NTP_NETWORK_TIME_PROTOCOL_CLIENT_REQUEST_V4`);
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: '216.239.35.0',
          srcPort: 123,
          dstPort: 123,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'UDP',
          length: 76,
          info: 'NTP Client Request (Time Sync with time.google.com)',
          ttl: 64,
          payloadHex: formatHex(udpRaw),
          payloadAscii: formatAscii(udpRaw),
          rawBytes: udpRaw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: 216.239.35.0`, fields: { 'Protocol': 'UDP (17)' } },
            { name: 'User Datagram Protocol', summary: '123 → 123 (NTP)', fields: { 'Source Port': 123, 'Destination Port': 123 } },
            { name: 'Network Time Protocol', summary: 'NTP Version 4, client', fields: { 'Leap Indicator': 0, 'Version': 4, 'Mode': 'Client (3)' } }
          ]
        };
      } else {
        // TCP Keepalive
        const tcpRaw = [0x45, 0x00, 0x00, 0x34, 0x01, 0x02, 0x40, 0x00, 0x40, 0x06];
        packet = {
          id,
          timestamp,
          relativeTime,
          srcIp: localHost,
          dstIp: '142.250.190.46',
          srcPort: 54990,
          dstPort: 443,
          srcMac: myMac,
          dstMac: gatewayMac,
          protocol: 'TCP',
          length: 54,
          info: '54990 → 443 [ACK] Seq=8120 Ack=4030 Win=64240 Len=0 [TCP Keep-Alive]',
          ttl: 64,
          flags: { ack: true },
          seqNumber: 8120,
          ackNumber: 4030,
          windowSize: 64240,
          payloadHex: formatHex(tcpRaw),
          payloadAscii: formatAscii(tcpRaw),
          rawBytes: tcpRaw,
          layers: [
            { name: 'Ethernet II', summary: `Src: ${myMac}, Dst: ${gatewayMac}`, fields: { 'Source': myMac, 'Destination': gatewayMac } },
            { name: 'Internet Protocol Version 4', summary: `Src: ${localHost}, Dst: 142.250.190.46`, fields: { 'Protocol': 'TCP' } },
            { name: 'Transmission Control Protocol', summary: '54990 → 443 [ACK]', fields: { 'Flags': '0x010 (ACK)', 'Window': 64240 } }
          ]
        };
      }
      break;
    }
  }

  return packet;
}
