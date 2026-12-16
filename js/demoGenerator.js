/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — Gerçekçi DFIR Demo PCAP Üreticisi
   Saf Vanilla JS • file:// uyumlu • Wireshark uyumlu Little-Endian Libpcap
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};

  // Sabitler
  var PCAP_MAGIC_LE = 0xa1b2c3d4; // LE bayt sırası: d4 c3 b2 a1
  var PCAP_VERSION_MAJOR = 2;
  var PCAP_VERSION_MINOR = 4;
  var PCAP_SNAPLEN = 65535;
  var LINKTYPE_ETHERNET = 1;

  var ETHERTYPE_IPV4 = 0x0800;
  var ETHERTYPE_ARP = 0x0806;

  var PROTO_ICMP = 1;
  var PROTO_TCP = 6;
  var PROTO_UDP = 17;

  // TCP Bayrak Bitleri
  var TCP_FIN = 0x01;
  var TCP_SYN = 0x02;
  var TCP_RST = 0x04;
  var TCP_PSH = 0x08;
  var TCP_ACK = 0x10;
  var TCP_URG = 0x20;

  // DNS Sorgu Tipleri
  var DNS_TYPE_A = 1;
  var DNS_TYPE_TXT = 16;
  var DNS_TYPE_AAAA = 28;

  // Ağ Topolojisi (MAC & IP)
  var MAC_CLIENT = "aa:bb:cc:11:22:10";
  var MAC_GATEWAY = "00:1a:2b:3c:4d:01";
  var MAC_ATTACKER = "de:ad:be:ef:66:66";
  var MAC_HTTP_SRV = "00:11:22:33:44:50";
  var MAC_FTP_SRV = "00:11:22:33:44:60";
  var MAC_BROADCAST = "ff:ff:ff:ff:ff:ff";
  var MAC_ZERO = "00:00:00:00:00:00";

  var IP_CLIENT = "192.168.1.10";
  var IP_GATEWAY = "192.168.1.1";
  var IP_HTTP_SRV = "192.168.1.50";
  var IP_FTP_SRV = "192.168.1.60";
  var IP_DNS_SRV = "8.8.8.8";
  var IP_SCANNER = "10.0.0.66";
  var IP_ICMP_DST = "1.1.1.1";
  var IP_TLS_DST = "140.82.121.4";
  var IP_WEB_DST = "93.184.216.34";

  /* ------------------------------------------------------------------------
     Bayt, Adres ve Checksum Yardımcıları
     ------------------------------------------------------------------------ */

  function parseMac(mac) {
    if (mac instanceof Uint8Array) {
      return mac;
    }
    var parts = String(mac).split(":");
    var out = new Uint8Array(6);
    for (var i = 0; i < 6; i++) {
      out[i] = parseInt(parts[i] || "0", 16) & 0xff;
    }
    return out;
  }

  function parseIp(ip) {
    if (ip instanceof Uint8Array) {
      return ip;
    }
    var parts = String(ip).split(".");
    var out = new Uint8Array(4);
    for (var i = 0; i < 4; i++) {
      out[i] = parseInt(parts[i] || "0", 10) & 0xff;
    }
    return out;
  }

  function stringToBytes(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) {
      out[i] = str.charCodeAt(i) & 0xff;
    }
    return out;
  }

  function concatBytes(chunks) {
    var total = 0;
    var i;
    for (i = 0; i < chunks.length; i++) {
      total += chunks[i].length;
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (i = 0; i < chunks.length; i++) {
      out.set(chunks[i], offset);
      offset += chunks[i].length;
    }
    return out;
  }

  function internetChecksum(bytes, start, length) {
    var sum = 0;
    var i = start || 0;
    var end = i + (typeof length === "number" ? length : bytes.length - i);

    while (i + 1 < end) {
      sum += (bytes[i] << 8) | bytes[i + 1];
      i += 2;
    }
    if (i < end) {
      sum += bytes[i] << 8;
    }
    while (sum >>> 16) {
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    return (~sum) & 0xffff;
  }

  function transportChecksum(srcIpBytes, dstIpBytes, protocol, segmentBytes) {
    var pseudo = new Uint8Array(12 + segmentBytes.length);
    pseudo.set(srcIpBytes, 0);
    pseudo.set(dstIpBytes, 4);
    pseudo[8] = 0;
    pseudo[9] = protocol & 0xff;
    pseudo[10] = (segmentBytes.length >>> 8) & 0xff;
    pseudo[11] = segmentBytes.length & 0xff;
    pseudo.set(segmentBytes, 12);
    return internetChecksum(pseudo, 0, pseudo.length);
  }

  function flagsToByte(flags) {
    if (typeof flags === "number") {
      return flags & 0x3f;
    }
    var b = 0;
    if (flags) {
      if (flags.fin) b |= TCP_FIN;
      if (flags.syn) b |= TCP_SYN;
      if (flags.rst) b |= TCP_RST;
      if (flags.psh) b |= TCP_PSH;
      if (flags.ack) b |= TCP_ACK;
      if (flags.urg) b |= TCP_URG;
    }
    return b;
  }

  /* ------------------------------------------------------------------------
     Protokol Çerçeve İnşa Yardımcıları
     ------------------------------------------------------------------------ */

  /**
   * Ethernet II (14 bayt) + üst katman yükünü birleştirir.
   */
  function buildEth(dstMac, srcMac, etherType, payload) {
    var body = payload || new Uint8Array(0);
    var frame = new Uint8Array(14 + body.length);
    frame.set(parseMac(dstMac), 0);
    frame.set(parseMac(srcMac), 6);
    frame[12] = (etherType >>> 8) & 0xff;
    frame[13] = etherType & 0xff;
    frame.set(body, 14);
    return frame;
  }

  /**
   * IPv4 başlığı (20 bayt, geçerli header checksum hesaplı) + üst katman yükü.
   */
  function buildIpv4(srcIp, dstIp, protocol, payload, options) {
    var opts = options || {};
    var body = payload || new Uint8Array(0);
    var totalLen = 20 + body.length;
    var ipId = typeof opts.id === "number" ? opts.id : 1;
    var ttl = typeof opts.ttl === "number" ? opts.ttl : 64;
    var flagsFrag = typeof opts.flagsFrag === "number" ? opts.flagsFrag : 0x4000; // DF biti

    var packet = new Uint8Array(totalLen);
    var view = new DataView(packet.buffer);

    packet[0] = 0x45; // Versiyon 4, IHL 5 (20 bayt)
    packet[1] = 0x00; // DSCP/ECN
    view.setUint16(2, totalLen, false);
    view.setUint16(4, ipId & 0xffff, false);
    view.setUint16(6, flagsFrag & 0xffff, false);
    packet[8] = ttl & 0xff;
    packet[9] = protocol & 0xff;
    view.setUint16(10, 0, false); // Checksum hesabı öncesi sıfırla
    packet.set(parseIp(srcIp), 12);
    packet.set(parseIp(dstIp), 16);

    var checksum = internetChecksum(packet, 0, 20);
    view.setUint16(10, checksum, false);

    packet.set(body, 20);
    return packet;
  }

  /**
   * ARP paketi (28 bayt, Ethernet/IPv4).
   */
  function buildArp(opcode, senderMac, senderIp, targetMac, targetIp) {
    var arp = new Uint8Array(28);
    var view = new DataView(arp.buffer);

    view.setUint16(0, 1, false); // Donanım tipi: Ethernet (1)
    view.setUint16(2, ETHERTYPE_IPV4, false); // Protokol tipi: IPv4 (0x0800)
    arp[4] = 6; // MAC uzunluğu
    arp[5] = 4; // IPv4 uzunluğu
    view.setUint16(6, opcode & 0xffff, false); // 1: Request, 2: Reply

    arp.set(parseMac(senderMac), 8);
    arp.set(parseIp(senderIp), 14);
    arp.set(parseMac(targetMac), 18);
    arp.set(parseIp(targetIp), 24);

    return arp;
  }

  /**
   * TCP segmenti (20 bayt başlık + payload, pseudo-header checksum hesaplı).
   */
  function buildTcp(srcPort, dstPort, seq, ack, flags, windowSize, payload, srcIp, dstIp) {
    var body = payload || new Uint8Array(0);
    var seg = new Uint8Array(20 + body.length);
    var view = new DataView(seg.buffer);

    view.setUint16(0, srcPort & 0xffff, false);
    view.setUint16(2, dstPort & 0xffff, false);
    view.setUint32(4, seq >>> 0, false);
    view.setUint32(8, ack >>> 0, false);
    seg[12] = 0x50; // Data Offset: 5 (20 bayt)
    seg[13] = flagsToByte(flags);
    view.setUint16(14, (typeof windowSize === "number" ? windowSize : 64240) & 0xffff, false);
    view.setUint16(16, 0, false); // Checksum hesabı öncesi sıfırla
    view.setUint16(18, 0, false); // Urgent Pointer

    seg.set(body, 20);

    if (srcIp && dstIp) {
      var sum = transportChecksum(parseIp(srcIp), parseIp(dstIp), PROTO_TCP, seg);
      view.setUint16(16, sum, false);
    }

    return seg;
  }

  /**
   * UDP datagramı (8 bayt başlık + payload, pseudo-header checksum hesaplı).
   */
  function buildUdp(srcPort, dstPort, payload, srcIp, dstIp) {
    var body = payload || new Uint8Array(0);
    var totalLen = 8 + body.length;
    var seg = new Uint8Array(totalLen);
    var view = new DataView(seg.buffer);

    view.setUint16(0, srcPort & 0xffff, false);
    view.setUint16(2, dstPort & 0xffff, false);
    view.setUint16(4, totalLen, false);
    view.setUint16(6, 0, false);

    seg.set(body, 8);

    if (srcIp && dstIp) {
      var sum = transportChecksum(parseIp(srcIp), parseIp(dstIp), PROTO_UDP, seg);
      // RFC 768: 0 sonucu 0xffff olarak yazılır
      view.setUint16(6, sum === 0 ? 0xffff : sum, false);
    }

    return seg;
  }

  /**
   * ICMP Echo Request/Reply paketi (8 bayt başlık + payload, checksum hesaplı).
   */
  function buildIcmp(type, code, identifier, sequence, payload) {
    var body = payload || stringToBytes("abcdefghijklmnopqrstuvwabcdefghi");
    var icmp = new Uint8Array(8 + body.length);
    var view = new DataView(icmp.buffer);

    icmp[0] = type & 0xff;
    icmp[1] = code & 0xff;
    view.setUint16(2, 0, false); // Checksum öncesi sıfırla
    view.setUint16(4, identifier & 0xffff, false);
    view.setUint16(6, sequence & 0xffff, false);
    icmp.set(body, 8);

    var checksum = internetChecksum(icmp, 0, icmp.length);
    view.setUint16(2, checksum, false);

    return icmp;
  }

  /**
   * RFC 1035 uyumlu DNS sorgu yükü (standart query, RD=1).
   */
  function buildDnsQuery(txId, domain, qtypeCode) {
    var labels = String(domain).split(".");
    var nameBytesLen = 1; // sonlandırıcı 0x00
    var i;
    for (i = 0; i < labels.length; i++) {
      nameBytesLen += 1 + labels[i].length;
    }

    var buf = new Uint8Array(12 + nameBytesLen + 4);
    var view = new DataView(buf.buffer);

    view.setUint16(0, txId & 0xffff, false);
    view.setUint16(2, 0x0100, false); // Standart sorgu, Recursion Desired = 1
    view.setUint16(4, 1, false); // QDCOUNT = 1
    view.setUint16(6, 0, false); // ANCOUNT = 0
    view.setUint16(8, 0, false); // NSCOUNT = 0
    view.setUint16(10, 0, false); // ARCOUNT = 0

    var offset = 12;
    for (i = 0; i < labels.length; i++) {
      var label = labels[i];
      buf[offset++] = label.length & 0xff;
      for (var j = 0; j < label.length; j++) {
        buf[offset++] = label.charCodeAt(j) & 0xff;
      }
    }
    buf[offset++] = 0x00;

    view.setUint16(offset, (qtypeCode || DNS_TYPE_A) & 0xffff, false);
    view.setUint16(offset + 2, 1, false); // QCLASS: IN (1)

    return buf;
  }

  /* ------------------------------------------------------------------------
     TLS Handshake Kayıt Üreticileri (0x16, 0x03, 0x01 ön ekli)
     ------------------------------------------------------------------------ */

  function buildTlsRecord(handshakeType, bodyBytes) {
    var hsLen = bodyBytes.length;
    var recordLen = 4 + hsLen;
    var record = new Uint8Array(5 + recordLen);

    record[0] = 0x16; // Content Type: Handshake
    record[1] = 0x03; // Major Version
    record[2] = 0x01; // Minor Version (TLS 1.0 record header)
    record[3] = (recordLen >>> 8) & 0xff;
    record[4] = recordLen & 0xff;

    record[5] = handshakeType & 0xff;
    record[6] = (hsLen >>> 16) & 0xff;
    record[7] = (hsLen >>> 8) & 0xff;
    record[8] = hsLen & 0xff;

    record.set(bodyBytes, 9);
    return record;
  }

  function buildTlsClientHello(sniHost) {
    var hostBytes = stringToBytes(sniHost);
    var sniEntryLen = 1 + 2 + hostBytes.length;
    var sniExtDataLen = 2 + sniEntryLen;
    var extBlockLen = 2 + 2 + sniExtDataLen;

    var random = new Uint8Array(32);
    for (var i = 0; i < 32; i++) {
      random[i] = (0x21 + i * 7) & 0xff;
    }

    var body = concatBytes([
      new Uint8Array([0x03, 0x03]), // TLS 1.2 Client Version
      random,
      new Uint8Array([0x00]), // Session ID length = 0
      new Uint8Array([0x00, 0x04, 0xc0, 0x2f, 0x00, 0x9c]), // 2 Cipher Suites
      new Uint8Array([0x01, 0x00]), // Compression: null
      new Uint8Array([
        (extBlockLen >>> 8) & 0xff,
        extBlockLen & 0xff,
        0x00, 0x00, // Extension: server_name (SNI)
        (sniExtDataLen >>> 8) & 0xff,
        sniExtDataLen & 0xff,
        (sniEntryLen >>> 8) & 0xff,
        sniEntryLen & 0xff,
        0x00, // Name Type: host_name
        (hostBytes.length >>> 8) & 0xff,
        hostBytes.length & 0xff
      ]),
      hostBytes
    ]);

    return buildTlsRecord(0x01, body); // 0x01: Client Hello
  }

  function buildTlsServerHello() {
    var random = new Uint8Array(32);
    for (var i = 0; i < 32; i++) {
      random[i] = (0x85 + i * 11) & 0xff;
    }

    var body = concatBytes([
      new Uint8Array([0x03, 0x03]), // TLS 1.2 Server Version
      random,
      new Uint8Array([0x00]), // Session ID length = 0
      new Uint8Array([0xc0, 0x2f]), // Seçilen Cipher Suite
      new Uint8Array([0x00]) // Compression: null
    ]);

    return buildTlsRecord(0x02, body); // 0x02: Server Hello
  }

  function buildTlsClientKeyExchange() {
    var pubKey = new Uint8Array(32);
    for (var i = 0; i < 32; i++) {
      pubKey[i] = (0x4f + i * 5) & 0xff;
    }

    var body = concatBytes([new Uint8Array([32]), pubKey]);
    return buildTlsRecord(0x10, body); // 0x10: Client Key Exchange
  }

  /* ------------------------------------------------------------------------
     Libpcap Dosya Paketleyici (Global Header + Packet Records)
     ------------------------------------------------------------------------ */

  function packLibpcap(records) {
    var totalSize = 24;
    var i;
    for (i = 0; i < records.length; i++) {
      totalSize += 16 + records[i].frame.length;
    }

    var buffer = new ArrayBuffer(totalSize);
    var view = new DataView(buffer);
    var bytes = new Uint8Array(buffer);

    // Libpcap Global Header (24 bayt, Little-Endian)
    view.setUint32(0, PCAP_MAGIC_LE, true);
    view.setUint16(4, PCAP_VERSION_MAJOR, true);
    view.setUint16(6, PCAP_VERSION_MINOR, true);
    view.setInt32(8, 0, true); // thiszone
    view.setUint32(12, 0, true); // sigfigs
    view.setUint32(16, PCAP_SNAPLEN, true);
    view.setUint32(20, LINKTYPE_ETHERNET, true);

    var offset = 24;
    for (i = 0; i < records.length; i++) {
      var rec = records[i];
      var frame = rec.frame;

      // Libpcap Packet Header (16 bayt, Little-Endian)
      view.setUint32(offset, rec.sec >>> 0, true);
      view.setUint32(offset + 4, rec.usec >>> 0, true);
      view.setUint32(offset + 8, frame.length >>> 0, true);
      view.setUint32(offset + 12, frame.length >>> 0, true);
      offset += 16;

      bytes.set(frame, offset);
      offset += frame.length;
    }

    return buffer;
  }

  /* ------------------------------------------------------------------------
     Ana Senaryo Üretici: generate()
     ------------------------------------------------------------------------ */

  function generate() {
    var records = [];
    var currentTime = Math.floor(Date.now() / 1000) - 180;
    var ipId = 0x1000;

    // Deterministik zaman damgası ilerletici (+0.05 ile +0.80 sn arası)
    function pushPacket(frame, deltaSec) {
      var step = typeof deltaSec === "number" ? deltaSec : 0.12;
      currentTime += step;
      var sec = Math.floor(currentTime);
      var usec = Math.round((currentTime - sec) * 1e6);
      if (usec >= 1000000) {
        sec += 1;
        usec -= 1000000;
      }
      records.push({ sec: sec, usec: usec, frame: frame });
    }

    function nextIpId() {
      ipId = (ipId + 1) & 0xffff;
      return ipId;
    }

    function pushIpv4Packet(dstMac, srcMac, srcIp, dstIp, proto, l4Bytes, deltaSec, ttl) {
      var ipBytes = buildIpv4(srcIp, dstIp, proto, l4Bytes, {
        id: nextIpId(),
        ttl: typeof ttl === "number" ? ttl : 64
      });
      pushPacket(buildEth(dstMac, srcMac, ETHERTYPE_IPV4, ipBytes), deltaSec);
    }

    // ----------------------------------------------------------------------
    // 1. Normal ARP & ARP Spoofing Çakışması (5 paket)
    // ----------------------------------------------------------------------
    pushPacket(
      buildEth(
        MAC_BROADCAST,
        MAC_CLIENT,
        ETHERTYPE_ARP,
        buildArp(1, MAC_CLIENT, IP_CLIENT, MAC_ZERO, IP_GATEWAY)
      ),
      0.08
    );

    pushPacket(
      buildEth(
        MAC_CLIENT,
        MAC_GATEWAY,
        ETHERTYPE_ARP,
        buildArp(2, MAC_GATEWAY, IP_GATEWAY, MAC_CLIENT, IP_CLIENT)
      ),
      0.11
    );

    // Saldırgan (de:ad:be:ef:66:66), 192.168.1.1 IP'sini 3 kez sahte ARP Reply ile duyurur
    for (var arpIdx = 0; arpIdx < 3; arpIdx++) {
      pushPacket(
        buildEth(
          MAC_CLIENT,
          MAC_ATTACKER,
          ETHERTYPE_ARP,
          buildArp(2, MAC_ATTACKER, IP_GATEWAY, MAC_CLIENT, IP_CLIENT)
        ),
        0.22 + arpIdx * 0.08
      );
    }

    // ----------------------------------------------------------------------
    // 2. Normal DNS + Şüpheli DNS Tünelleme Sorguları (6 paket)
    // ----------------------------------------------------------------------
    var dnsQueries = [
      { port: 51201, txId: 0x1a01, domain: "github.com", qtype: DNS_TYPE_A, dt: 0.45 },
      { port: 51202, txId: 0x1a02, domain: "firat.edu.tr", qtype: DNS_TYPE_A, dt: 0.31 },
      { port: 51203, txId: 0x1a03, domain: "cloudflare.com", qtype: DNS_TYPE_AAAA, dt: 0.28 },
      {
        port: 51204,
        txId: 0x7c11,
        domain: "4a7f9c2e8b1d0f3a6e5c9b2a4d8f1e7c.exfil.evil-c2.xyz",
        qtype: DNS_TYPE_TXT,
        dt: 0.62
      },
      {
        port: 51205,
        txId: 0x7c12,
        domain: "9f1c3e5a7b9d2f4e6a8c0b1d3e5f7a9c.data.evil-c2.xyz",
        qtype: DNS_TYPE_TXT,
        dt: 0.19
      },
      {
        port: 51206,
        txId: 0x7c13,
        domain: "7b2e4d6f8a1c3e5b7d9f0a2c4e6b8d1f.cmd.evil-c2.xyz",
        qtype: DNS_TYPE_A,
        dt: 0.24
      }
    ];

    for (var dIdx = 0; dIdx < dnsQueries.length; dIdx++) {
      var dq = dnsQueries[dIdx];
      var dnsPayload = buildDnsQuery(dq.txId, dq.domain, dq.qtype);
      var dnsUdp = buildUdp(dq.port, 53, dnsPayload, IP_CLIENT, IP_DNS_SRV);
      pushIpv4Packet(MAC_GATEWAY, MAC_CLIENT, IP_CLIENT, IP_DNS_SRV, PROTO_UDP, dnsUdp, dq.dt);
    }

    // ----------------------------------------------------------------------
    // 3. HTTP Basic Auth Kimlik Sızıntısı (2 paket)
    //    YWRtaW46U3VwZXJTZWNyZXQxMjM= -> admin:SuperSecret123
    // ----------------------------------------------------------------------
    var httpAuthPort = 52100;
    var cSeqHttp1 = 10001;
    var sSeqHttp1 = 20001;

    var httpAuthReq = stringToBytes(
      "GET /admin/panel HTTP/1.1\r\n" +
        "Host: intranet.local\r\n" +
        "User-Agent: Mozilla/5.0\r\n" +
        "Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\n\r\n"
    );
    pushIpv4Packet(
      MAC_HTTP_SRV,
      MAC_CLIENT,
      IP_CLIENT,
      IP_HTTP_SRV,
      PROTO_TCP,
      buildTcp(httpAuthPort, 80, cSeqHttp1, sSeqHttp1, TCP_PSH | TCP_ACK, 64240, httpAuthReq, IP_CLIENT, IP_HTTP_SRV),
      0.58
    );
    cSeqHttp1 += httpAuthReq.length;

    var httpAuthRes = stringToBytes(
      "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Yonetim Paneli</h1>"
    );
    pushIpv4Packet(
      MAC_CLIENT,
      MAC_HTTP_SRV,
      IP_HTTP_SRV,
      IP_CLIENT,
      PROTO_TCP,
      buildTcp(80, httpAuthPort, sSeqHttp1, cSeqHttp1, TCP_PSH | TCP_ACK, 65160, httpAuthRes, IP_HTTP_SRV, IP_CLIENT),
      0.14
    );

    // ----------------------------------------------------------------------
    // 4. HTTP POST Form Parola Sızıntısı (2 paket)
    // ----------------------------------------------------------------------
    var httpPostPort = 52101;
    var cSeqHttp2 = 30001;
    var sSeqHttp2 = 40001;

    var httpPostReq = stringToBytes(
      "POST /login HTTP/1.1\r\n" +
        "Host: portal.local\r\n" +
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
        "username=ata_admin&password=Firat2026!&remember=1"
    );
    pushIpv4Packet(
      MAC_HTTP_SRV,
      MAC_CLIENT,
      IP_CLIENT,
      IP_HTTP_SRV,
      PROTO_TCP,
      buildTcp(httpPostPort, 80, cSeqHttp2, sSeqHttp2, TCP_PSH | TCP_ACK, 64240, httpPostReq, IP_CLIENT, IP_HTTP_SRV),
      0.74
    );
    cSeqHttp2 += httpPostReq.length;

    var httpPostRes = stringToBytes(
      "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n"
    );
    pushIpv4Packet(
      MAC_CLIENT,
      MAC_HTTP_SRV,
      IP_HTTP_SRV,
      IP_CLIENT,
      PROTO_TCP,
      buildTcp(80, httpPostPort, sSeqHttp2, cSeqHttp2, TCP_PSH | TCP_ACK, 65160, httpPostRes, IP_HTTP_SRV, IP_CLIENT),
      0.16
    );

    // ----------------------------------------------------------------------
    // 5. Şifresiz FTP Oturumu (6 paket)
    // ----------------------------------------------------------------------
    var ftpClientPort = 52240;
    var cSeqFtp = 50001;
    var sSeqFtp = 60001;

    var ftpTranscript = [
      { fromServer: true, text: "220 ProFTPD Server Ready\r\n", dt: 0.65 },
      { fromServer: false, text: "USER backup_svc\r\n", dt: 0.34 },
      { fromServer: true, text: "331 Password required for backup_svc\r\n", dt: 0.11 },
      { fromServer: false, text: "PASS Backup#2026!\r\n", dt: 0.42 },
      { fromServer: true, text: "230 User backup_svc logged in\r\n", dt: 0.15 },
      { fromServer: false, text: "RETR veritabani_yedek.sql\r\n", dt: 0.51 }
    ];

    for (var fIdx = 0; fIdx < ftpTranscript.length; fIdx++) {
      var stepFtp = ftpTranscript[fIdx];
      var ftpPayload = stringToBytes(stepFtp.text);

      if (stepFtp.fromServer) {
        pushIpv4Packet(
          MAC_CLIENT,
          MAC_FTP_SRV,
          IP_FTP_SRV,
          IP_CLIENT,
          PROTO_TCP,
          buildTcp(21, ftpClientPort, sSeqFtp, cSeqFtp, TCP_PSH | TCP_ACK, 65160, ftpPayload, IP_FTP_SRV, IP_CLIENT),
          stepFtp.dt
        );
        sSeqFtp += ftpPayload.length;
      } else {
        pushIpv4Packet(
          MAC_FTP_SRV,
          MAC_CLIENT,
          IP_CLIENT,
          IP_FTP_SRV,
          PROTO_TCP,
          buildTcp(ftpClientPort, 21, cSeqFtp, sSeqFtp, TCP_PSH | TCP_ACK, 64240, ftpPayload, IP_CLIENT, IP_FTP_SRV),
          stepFtp.dt
        );
        cSeqFtp += ftpPayload.length;
      }
    }

    // ----------------------------------------------------------------------
    // 6. TCP SYN Port Taraması (16 SYN + 4 yanıt = 20 paket)
    // ----------------------------------------------------------------------
    var scanPorts = [
      21, 22, 23, 25, 53, 80, 110, 139,
      443, 445, 1433, 3306, 3389, 5432, 8080, 8443
    ];
    var scanResponses = {
      23: TCP_RST | TCP_ACK,
      80: TCP_SYN | TCP_ACK,
      1433: TCP_RST | TCP_ACK,
      3389: TCP_RST | TCP_ACK
    };

    for (var sIdx = 0; sIdx < scanPorts.length; sIdx++) {
      var targetPort = scanPorts[sIdx];
      var scannerSrcPort = 40001 + sIdx;
      var scanSeq = 900000 + sIdx * 100;

      pushIpv4Packet(
        MAC_CLIENT,
        MAC_GATEWAY,
        IP_SCANNER,
        IP_CLIENT,
        PROTO_TCP,
        buildTcp(scannerSrcPort, targetPort, scanSeq, 0, TCP_SYN, 1024, null, IP_SCANNER, IP_CLIENT),
        sIdx === 0 ? 0.78 : 0.05 + (sIdx % 3) * 0.02,
        52
      );

      if (typeof scanResponses[targetPort] === "number") {
        var respFlags = scanResponses[targetPort];
        var respSeq = (respFlags & TCP_SYN) ? 770001 : 0;
        pushIpv4Packet(
          MAC_GATEWAY,
          MAC_CLIENT,
          IP_CLIENT,
          IP_SCANNER,
          PROTO_TCP,
          buildTcp(targetPort, scannerSrcPort, respSeq, scanSeq + 1, respFlags, (respFlags & TCP_SYN) ? 64240 : 0, null, IP_CLIENT, IP_SCANNER),
          0.05,
          64
        );
      }
    }

    // ----------------------------------------------------------------------
    // 7. ICMP Ping (4 paket) + TLS/HTTPS (3 paket) + Normal HTTP (2 paket)
    // ----------------------------------------------------------------------
    for (var pingSeq = 1; pingSeq <= 2; pingSeq++) {
      pushIpv4Packet(
        MAC_GATEWAY,
        MAC_CLIENT,
        IP_CLIENT,
        IP_ICMP_DST,
        PROTO_ICMP,
        buildIcmp(8, 0, 0x1234, pingSeq),
        pingSeq === 1 ? 0.68 : 0.72,
        64
      );

      pushIpv4Packet(
        MAC_CLIENT,
        MAC_GATEWAY,
        IP_ICMP_DST,
        IP_CLIENT,
        PROTO_ICMP,
        buildIcmp(0, 0, 0x1234, pingSeq),
        0.07,
        57
      );
    }

    // TLS Paketleri (ilk 3 bayt: 0x16, 0x03, 0x01)
    var tlsClientPort = 52410;
    var cSeqTls = 810001;
    var sSeqTls = 910001;

    var tlsClientHello = buildTlsClientHello("github.com");
    pushIpv4Packet(
      MAC_GATEWAY,
      MAC_CLIENT,
      IP_CLIENT,
      IP_TLS_DST,
      PROTO_TCP,
      buildTcp(tlsClientPort, 443, cSeqTls, sSeqTls, TCP_PSH | TCP_ACK, 64240, tlsClientHello, IP_CLIENT, IP_TLS_DST),
      0.46,
      64
    );
    cSeqTls += tlsClientHello.length;

    var tlsServerHello = buildTlsServerHello();
    pushIpv4Packet(
      MAC_CLIENT,
      MAC_GATEWAY,
      IP_TLS_DST,
      IP_CLIENT,
      PROTO_TCP,
      buildTcp(443, tlsClientPort, sSeqTls, cSeqTls, TCP_PSH | TCP_ACK, 65160, tlsServerHello, IP_TLS_DST, IP_CLIENT),
      0.13,
      54
    );
    sSeqTls += tlsServerHello.length;

    var tlsKeyExchange = buildTlsClientKeyExchange();
    pushIpv4Packet(
      MAC_GATEWAY,
      MAC_CLIENT,
      IP_CLIENT,
      IP_TLS_DST,
      PROTO_TCP,
      buildTcp(tlsClientPort, 443, cSeqTls, sSeqTls, TCP_PSH | TCP_ACK, 64240, tlsKeyExchange, IP_CLIENT, IP_TLS_DST),
      0.09,
      64
    );

    // Normal HTTP İsteği ve 200 OK Yanıtı (93.184.216.34:80)
    var webPort = 53100;
    var cSeqWeb = 440001;
    var sSeqWeb = 550001;

    var normalHttpReq = stringToBytes(
      "GET /index.html HTTP/1.1\r\n" +
        "Host: example.com\r\n" +
        "User-Agent: Mozilla/5.0\r\n" +
        "Connection: close\r\n\r\n"
    );
    pushIpv4Packet(
      MAC_GATEWAY,
      MAC_CLIENT,
      IP_CLIENT,
      IP_WEB_DST,
      PROTO_TCP,
      buildTcp(webPort, 80, cSeqWeb, sSeqWeb, TCP_PSH | TCP_ACK, 64240, normalHttpReq, IP_CLIENT, IP_WEB_DST),
      0.55,
      64
    );
    cSeqWeb += normalHttpReq.length;

    var normalHttpRes = stringToBytes(
      "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><h1>Merhaba</h1></body></html>"
    );
    pushIpv4Packet(
      MAC_CLIENT,
      MAC_GATEWAY,
      IP_WEB_DST,
      IP_CLIENT,
      PROTO_TCP,
      buildTcp(80, webPort, sSeqWeb, cSeqWeb, TCP_PSH | TCP_ACK, 65160, normalHttpRes, IP_WEB_DST, IP_CLIENT),
      0.18,
      56
    );

    return {
      buffer: packLibpcap(records),
      fileName: "demo_dfir_senaryo.pcap"
    };
  }

  window.PcapInspector.DemoGenerator = {
    generate: generate
  };
})();