import { NetworkPacket } from '../types';

/**
 * Generate standard libpcap binary file format (.pcap)
 * Global Header (24 bytes):
 * - Magic Number (4 bytes): 0xa1b2c3d4 (microsecond timestamps)
 * - Version Major (2 bytes): 2
 * - Version Minor (2 bytes): 4
 * - Timezone GMT (4 bytes): 0
 * - SigFigs (4 bytes): 0
 * - Snaplen (4 bytes): 65535
 * - LinkType (4 bytes): 1 (LINKTYPE_ETHERNET)
 */
export function exportToPcap(packets: NetworkPacket[]): Blob {
  // Compute total byte size needed
  let totalPacketBytes = 0;
  for (const pkt of packets) {
    const rawLen = pkt.rawBytes ? pkt.rawBytes.length : 14;
    totalPacketBytes += 16 + rawLen; // 16-byte packet header + raw bytes
  }

  const buffer = new ArrayBuffer(24 + totalPacketBytes);
  const view = new DataView(buffer);

  // Write Global Header (24 bytes) - Little Endian
  view.setUint32(0, 0xa1b2c3d4, true); // Magic
  view.setUint16(4, 2, true); // Major
  view.setUint16(6, 4, true); // Minor
  view.setInt32(8, 0, true); // Timezone
  view.setUint32(12, 0, true); // Sigfigs
  view.setUint32(16, 65535, true); // Snaplen
  view.setUint32(20, 1, true); // Linktype Ethernet

  let offset = 24;
  const epochBase = Math.floor(Date.now() / 1000) - 30;

  for (let i = 0; i < packets.length; i++) {
    const pkt = packets[i];
    const raw = pkt.rawBytes && pkt.rawBytes.length > 0 ? pkt.rawBytes : [0x00, 0x00, 0x00, 0x00];
    const capLen = raw.length;
    const origLen = pkt.length || capLen;

    const tsSec = epochBase + Math.floor(pkt.relativeTime || i);
    const tsUsec = Math.floor(((pkt.relativeTime || i) % 1) * 1000000);

    // Packet Header (16 bytes)
    view.setUint32(offset, tsSec, true);
    view.setUint32(offset + 4, tsUsec, true);
    view.setUint32(offset + 8, capLen, true);
    view.setUint32(offset + 12, origLen, true);
    offset += 16;

    // Packet Raw Data
    const uint8View = new Uint8Array(buffer, offset, capLen);
    for (let b = 0; b < capLen; b++) {
      uint8View[b] = raw[b];
    }
    offset += capLen;
  }

  return new Blob([buffer], { type: 'application/vnd.tcpdump.pcap' });
}

export function exportToJson(packets: NetworkPacket[]): Blob {
  const jsonStr = JSON.stringify(packets, null, 2);
  return new Blob([jsonStr], { type: 'application/json' });
}

export function exportToCsv(packets: NetworkPacket[]): Blob {
  const headers = ['No', 'Time', 'Source_IP', 'Source_Port', 'Destination_IP', 'Dest_Port', 'Protocol', 'Length_Bytes', 'Info', 'Threats'];
  const rows = packets.map(p => [
    p.id,
    `"${p.timestamp}"`,
    `"${p.srcIp}"`,
    p.srcPort || '',
    `"${p.dstIp}"`,
    p.dstPort || '',
    `"${p.protocol}"`,
    p.length,
    `"${(p.info || '').replace(/"/g, '""')}"`,
    `"${(p.threats?.map(t => t.title).join('; ') || 'None').replace(/"/g, '""')}"`
  ]);

  const csvContent = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
  return new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
