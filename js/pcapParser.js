/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — İkili PCAP / PCAPNG Çözümleyici
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};

  // PCAP / PCAPNG Magic Number sabitleri (Big-Endian okuma ile)
  var PCAP_MAGIC_BE_US = 0xa1b2c3d4;
  var PCAP_MAGIC_LE_US = 0xd4c3b2a1;
  var PCAP_MAGIC_BE_NS = 0xa1b23c4d;
  var PCAP_MAGIC_LE_NS = 0x4d3cb2a1;

  var PCAPNG_SHB_TYPE = 0x0a0d0d0a;
  var PCAPNG_BOM_BE = 0x1a2b3c4d;
  var PCAPNG_BOM_LE = 0x4d3c2b1a;
  var PCAPNG_IDB_TYPE = 0x00000001;
  var PCAPNG_EPB_TYPE = 0x00000006;

  // Bağlantı Katmanı (Link-Layer) türleri
  var DLT_ETHERNET = 1;
  var DLT_RAW_IP = 101;
  var DLT_LINUX_SLL = 113;

  var LINK_TYPE_NAMES = {
    1: "Ethernet II (DLT 1)",
    101: "Ham IP / Raw IP (DLT 101)",
    113: "Linux Cooked SLL (DLT 113)"
  };

  var ETHER_TYPE_NAMES = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8035: "RARP",
    0x8100: "IEEE 802.1Q VLAN",
    0x86dd: "IPv6",
    0x88a8: "IEEE 802.1ad QinQ"
  };

  var IP_PROTO_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6 Tünel",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF"
  };

  var DNS_QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    48: "DNSKEY",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY"
  };

  var DNS_RCODE_NAMES = {
    0: "Hata Yok (NOERROR)",
    1: "Biçim Hatası (FORMERR)",
    2: "Sunucu Hatası (SERVFAIL)",
    3: "Alan Adı Bulunamadı (NXDOMAIN)",
    4: "Desteklenmiyor (NOTIMP)",
    5: "Reddedildi (REFUSED)"
  };

  var ICMP_TYPE_NAMES = {
    0: "Echo Yanıtı (Ping Reply)",
    3: "Hedefe Ulaşılamadı",
    4: "Kaynak Kısıtlaması",
    5: "Yönlendirme (Redirect)",
    8: "Echo İsteği (Ping Request)",
    9: "Yönlendirici Duyurusu",
    10: "Yönlendirici İstemi",
    11: "TTL Aşıldı (Time Exceeded)",
    12: "Parametre Sorunu",
    13: "Zaman Damgası İsteği",
    14: "Zaman Damgası Yanıtı"
  };

  var ICMP_UNREACH_CODES = {
    0: "Ağa ulaşılamadı",
    1: "Ana makineye ulaşılamadı",
    2: "Protokole ulaşılamadı",
    3: "Porta ulaşılamadı",
    4: "Parçalanma gerekli ama DF biti ayarlı",
    6: "Hedef ağ bilinmiyor",
    7: "Hedef ana makine bilinmiyor",
    13: "İletişim yönetimsel olarak yasaklandı"
  };

  var ICMP_TIME_EXCEEDED_CODES = {
    0: "Transit sırasında TTL sıfırlandı",
    1: "Parça yeniden birleştirme süresi aşıldı"
  };

  var ICMPV6_TYPE_NAMES = {
    1: "Hedefe Ulaşılamadı",
    2: "Paket Çok Büyük",
    3: "Süre Aşıldı",
    128: "Echo İsteği",
    129: "Echo Yanıtı",
    133: "Yönlendirici İstemi",
    134: "Yönlendirici Duyurusu",
    135: "Komşu İstemi",
    136: "Komşu Duyurusu"
  };

  var ARP_OPCODE_NAMES = {
    1: "İstek (Request)",
    2: "Yanıt (Reply)",
    3: "RARP İsteği",
    4: "RARP Yanıtı"
  };

  var TLS_CONTENT_TYPES = {
    20: "Change Cipher Spec",
    21: "Uyarı (Alert)",
    22: "El Sıkışma (Handshake)",
    23: "Uygulama Verisi (Application Data)"
  };

  var TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3"
  };

  var TLS_HANDSHAKE_TYPES = {
    0: "Hello Request",
    1: "Client Hello",
    2: "Server Hello",
    4: "New Session Ticket",
    11: "Certificate",
    12: "Server Key Exchange",
    13: "Certificate Request",
    14: "Server Hello Done",
    15: "Certificate Verify",
    16: "Client Key Exchange",
    20: "Finished"
  };

  var SLL_PACKET_TYPES = {
    0: "Bize gönderildi (Unicast)",
    1: "Yayın (Broadcast)",
    2: "Çoklu yayın (Multicast)",
    3: "Başka bir ana makineye",
    4: "Tarafımızdan gönderildi"
  };

  var MAX_TEXT_CAPTURE = 8192;
  var MAX_PAYLOAD_PREVIEW = 4096;

  /* ------------------------------------------------------------------------
     Yardımcı Biçimlendirme Fonksiyonları
     ------------------------------------------------------------------------ */

  function padHex(num, width) {
    var s = (num >>> 0).toString(16);
    while (s.length < width) {
      s = "0" + s;
    }
    return "0x" + s;
  }

  function formatMac(bytes, offset, length) {
    var len = typeof length === "number" ? length : 6;
    if (offset < 0 || offset + len > bytes.length || len <= 0) {
      return "—";
    }
    var parts = [];
    for (var i = 0; i < len; i++) {
      var h = bytes[offset + i].toString(16);
      parts.push(h.length === 1 ? "0" + h : h);
    }
    return parts.join(":");
  }

  function formatIPv4(bytes, offset) {
    if (offset + 4 > bytes.length) {
      return "—";
    }
    return (
      bytes[offset] +
      "." +
      bytes[offset + 1] +
      "." +
      bytes[offset + 2] +
      "." +
      bytes[offset + 3]
    );
  }

  function formatIPv6(view, offset) {
    if (offset + 16 > view.byteLength) {
      return "—";
    }
    var groups = [];
    var i;
    for (i = 0; i < 8; i++) {
      groups.push(view.getUint16(offset + i * 2, false));
    }

    // RFC 5952 uyumlu en uzun ardışık sıfır bloğu sıkıştırması
    var bestStart = -1;
    var bestLen = 0;
    var curStart = -1;
    var curLen = 0;

    for (i = 0; i < 8; i++) {
      if (groups[i] === 0) {
        if (curStart === -1) {
          curStart = i;
          curLen = 1;
        } else {
          curLen += 1;
        }
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }

    if (bestLen < 2) {
      return groups
        .map(function (g) {
          return g.toString(16);
        })
        .join(":");
    }

    var left = groups
      .slice(0, bestStart)
      .map(function (g) {
        return g.toString(16);
      })
      .join(":");
    var right = groups
      .slice(bestStart + bestLen)
      .map(function (g) {
        return g.toString(16);
      })
      .join(":");

    return left + "::" + right;
  }

  function formatTimestamp(ts) {
    if (!Number.isFinite(ts) || ts <= 0) {
      return "0.000000 sn";
    }
    var ms = ts * 1000;
    if (ms > 0 && ms < 8.64e15) {
      try {
        var d = new Date(ms);
        if (!isNaN(d.getTime())) {
          return d.toLocaleString("tr-TR") + " (" + ts.toFixed(6) + ")";
        }
      } catch (_err) {
        // Tarih dönüşümü başarısız olursa epoch gösterilir
      }
    }
    return ts.toFixed(6) + " sn";
  }

  function bytesToAsciiRaw(bytes, start, end, maxLen) {
    var limit = Math.min(end, start + (maxLen || MAX_TEXT_CAPTURE));
    var out = "";
    for (var i = start; i < limit; i++) {
      var b = bytes[i];
      if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
        out += String.fromCharCode(b);
      } else {
        out += ".";
      }
    }
    return out;
  }

  function truncateText(text, maxLen) {
    var s = String(text || "").replace(/\s+/g, " ").trim();
    if (s.length <= maxLen) {
      return s;
    }
    return s.slice(0, maxLen - 3) + "...";
  }

  function getLinkTypeName(linkType) {
    return LINK_TYPE_NAMES[linkType] || "Bilinmeyen Bağlantı Türü (DLT " + linkType + ")";
  }

  /* ------------------------------------------------------------------------
     DNS İsim Çözümleme (0xC0 sıkıştırma işaretçisi destekli)
     ------------------------------------------------------------------------ */

  function readDnsName(bytes, dnsStart, dnsEnd, startPos) {
    var labels = [];
    var pos = startPos;
    var nextOffset = startPos;
    var jumped = false;
    var visited = Object.create(null);
    var safety = 0;

    while (pos >= dnsStart && pos < dnsEnd && safety < 128) {
      safety += 1;

      if (visited[pos]) {
        break;
      }
      visited[pos] = true;

      var len = bytes[pos];
      if (len === 0) {
        if (!jumped) {
          nextOffset = pos + 1;
        }
        break;
      }

      // Sıkıştırma işaretçisi (en yüksek 2 bit = 11 -> 0xC0)
      if ((len & 0xc0) === 0xc0) {
        if (pos + 1 >= dnsEnd) {
          break;
        }
        var ptr = ((len & 0x3f) << 8) | bytes[pos + 1];
        if (!jumped) {
          nextOffset = pos + 2;
          jumped = true;
        }
        var target = dnsStart + ptr;
        if (target < dnsStart || target >= dnsEnd) {
          break;
        }
        pos = target;
        continue;
      }

      // Standart DNS etiketi (maksimum 63 bayt)
      if ((len & 0xc0) !== 0 || pos + 1 + len > dnsEnd) {
        break;
      }

      var label = "";
      for (var i = 0; i < len; i++) {
        var ch = bytes[pos + 1 + i];
        label += ch >= 0x20 && ch <= 0x7e ? String.fromCharCode(ch) : ".";
      }
      labels.push(label);
      pos += 1 + len;

      if (!jumped) {
        nextOffset = pos;
      }
    }

    return {
      name: labels.length > 0 ? labels.join(".") : ".",
      nextOffset: nextOffset
    };
  }

  /* ------------------------------------------------------------------------
     L7 Çözümleyiciler (DNS, HTTP, FTP, TELNET, TLS)
     ------------------------------------------------------------------------ */

  function parseDns(rawBytes, pktView, payloadOffset, payloadEnd, isTcp) {
    var payloadLen = payloadEnd - payloadOffset;
    if (payloadLen < 12) {
      return null;
    }

    var dnsStart = payloadOffset;
    var dnsEnd = payloadEnd;

    // DNS over TCP (RFC 1035): ilk 2 bayt mesaj uzunluğudur
    if (isTcp) {
      if (payloadLen < 14) {
        return null;
      }
      var tcpMsgLen = pktView.getUint16(payloadOffset, false);
      if (tcpMsgLen >= 12 && payloadOffset + 2 + tcpMsgLen <= payloadEnd) {
        dnsStart = payloadOffset + 2;
        dnsEnd = dnsStart + tcpMsgLen;
      } else {
        return null;
      }
    }

    if (dnsEnd - dnsStart < 12) {
      return null;
    }

    var txId = pktView.getUint16(dnsStart, false);
    var flags = pktView.getUint16(dnsStart + 2, false);
    var isResponse = (flags & 0x8000) !== 0;
    var rcode = flags & 0x000f;
    var qdCount = pktView.getUint16(dnsStart + 4, false);
    var anCount = pktView.getUint16(dnsStart + 6, false);
    var nsCount = pktView.getUint16(dnsStart + 8, false);
    var arCount = pktView.getUint16(dnsStart + 10, false);

    // Makul olmayan rastgele port 53 verilerini ele
    if (qdCount > 64 || anCount > 256 || nsCount > 128 || arCount > 128) {
      return null;
    }

    var cursor = dnsStart + 12;
    var qname = "";
    var qtypeCode = 0;
    var qtype = "";
    var i;

    for (i = 0; i < qdCount && cursor < dnsEnd; i++) {
      var qRes = readDnsName(rawBytes, dnsStart, dnsEnd, cursor);
      if (qRes.nextOffset <= cursor || qRes.nextOffset + 4 > dnsEnd) {
        break;
      }
      var tCode = pktView.getUint16(qRes.nextOffset, false);
      if (i === 0) {
        qname = qRes.name;
        qtypeCode = tCode;
        qtype = DNS_QTYPE_NAMES[tCode] || "TYPE" + tCode;
      }
      cursor = qRes.nextOffset + 4;
    }

    // Yanıt kayıtlarını önizleme amaçlı oku (ilk birkaç kayıt)
    var answersPreview = [];
    if (isResponse && anCount > 0) {
      var maxPreview = Math.min(anCount, 4);
      for (i = 0; i < maxPreview && cursor < dnsEnd; i++) {
        var ansNameRes = readDnsName(rawBytes, dnsStart, dnsEnd, cursor);
        if (ansNameRes.nextOffset <= cursor || ansNameRes.nextOffset + 10 > dnsEnd) {
          break;
        }
        var aType = pktView.getUint16(ansNameRes.nextOffset, false);
        var rdLen = pktView.getUint16(ansNameRes.nextOffset + 8, false);
        var rdOff = ansNameRes.nextOffset + 10;
        if (rdOff + rdLen > dnsEnd) {
          break;
        }

        if (aType === 1 && rdLen === 4) {
          answersPreview.push("A " + formatIPv4(rawBytes, rdOff));
        } else if (aType === 28 && rdLen === 16) {
          answersPreview.push("AAAA " + formatIPv6(pktView, rdOff));
        } else if ((aType === 5 || aType === 12 || aType === 2) && rdLen > 0) {
          var targetRes = readDnsName(rawBytes, dnsStart, dnsEnd, rdOff);
          answersPreview.push((DNS_QTYPE_NAMES[aType] || "Kayıt") + " " + targetRes.name);
        } else if (aType === 15 && rdLen > 2) {
          var mxRes = readDnsName(rawBytes, dnsStart, dnsEnd, rdOff + 2);
          answersPreview.push("MX " + mxRes.name);
        }

        cursor = rdOff + rdLen;
      }
    }

    var fields = [
      { label: "İşlem Kimliği (TxID)", value: padHex(txId, 4) },
      { label: "Tür", value: isResponse ? "Yanıt (Response)" : "Sorgu (Query)" }
    ];

    if (isResponse) {
      fields.push({
        label: "Yanıt Kodu (RCODE)",
        value: DNS_RCODE_NAMES[rcode] || "Kod " + rcode
      });
    }

    fields.push(
      { label: "Soru Sayısı (QDCOUNT)", value: String(qdCount) },
      { label: "Yanıt Sayısı (ANCOUNT)", value: String(anCount) },
      { label: "Yetkili / Ek Kayıt", value: nsCount + " / " + arCount }
    );

    if (qname) {
      fields.push({ label: "Sorgulanan Alan Adı", value: qname });
      fields.push({ label: "Sorgu Tipi", value: qtype + " (" + qtypeCode + ")" });
    }
    if (answersPreview.length > 0) {
      fields.push({ label: "Çözümlenen Yanıtlar", value: answersPreview.join(", ") });
    }

    var info = (isResponse ? "Standart sorgu yanıtı " : "Standart sorgu ") + padHex(txId, 4);
    if (qname) {
      info += " " + qtype + " " + qname;
    }
    if (isResponse) {
      info += " (" + anCount + " yanıt)";
      if (answersPreview.length > 0) {
        info += " → " + answersPreview[0];
      }
    }

    return {
      protocol: "DNS",
      info: info,
      meta: {
        isResponse: isResponse,
        qname: qname,
        qtype: qtype,
        qtypeCode: qtypeCode,
        txId: txId,
        anCount: anCount
      },
      layer: {
        name: "DNS (Alan Adı Sistemi)",
        offset: payloadOffset,
        length: payloadLen,
        fields: fields
      }
    };
  }

  function parseHttp(rawBytes, payloadOffset, payloadEnd) {
    var payloadLen = payloadEnd - payloadOffset;
    if (payloadLen < 8) {
      return null;
    }

    var prefix = bytesToAsciiRaw(rawBytes, payloadOffset, payloadEnd, 16);
    var isReqPrefix = /^(GET|POST|PUT|DELETE|HEAD) /.test(prefix);
    var isResPrefix = /^HTTP\/1\./.test(prefix);

    if (!isReqPrefix && !isResPrefix) {
      return null;
    }

    var rawText = bytesToAsciiRaw(rawBytes, payloadOffset, payloadEnd, MAX_TEXT_CAPTURE);
    var sepIdx = rawText.indexOf("\r\n\r\n");
    var sepLen = 4;
    if (sepIdx === -1) {
      sepIdx = rawText.indexOf("\n\n");
      sepLen = 2;
    }

    var headerPart = sepIdx !== -1 ? rawText.slice(0, sepIdx) : rawText;
    var body = sepIdx !== -1 ? rawText.slice(sepIdx + sepLen) : "";
    var lines = headerPart.split(/\r?\n/);
    var startLine = (lines[0] || "").trim();

    var isRequest = isReqPrefix;
    var method = null;
    var path = null;
    var statusCode = null;

    if (isRequest) {
      var reqParts = startLine.split(/\s+/);
      method = reqParts[0] || "";
      path = reqParts[1] || "/";
    } else {
      var resMatch = startLine.match(/^HTTP\/\d\.\d\s+(\d{3})/);
      statusCode = resMatch ? parseInt(resMatch[1], 10) : null;
    }

    var host = null;
    var authorization = null;
    var userAgent = null;
    var contentType = null;

    for (var i = 1; i < lines.length; i++) {
      var colon = lines[i].indexOf(":");
      if (colon === -1) {
        continue;
      }
      var key = lines[i].slice(0, colon).trim().toLowerCase();
      var val = lines[i].slice(colon + 1).trim();

      if (key === "host") {
        host = val;
      } else if (key === "authorization") {
        authorization = val;
      } else if (key === "user-agent") {
        userAgent = val;
      } else if (key === "content-type") {
        contentType = val;
      }
    }

    var fields = [
      { label: "Tür", value: isRequest ? "HTTP İsteği" : "HTTP Yanıtı" },
      { label: "Başlangıç Satırı", value: startLine || "—" }
    ];

    if (isRequest) {
      fields.push({ label: "Metot", value: method });
      fields.push({ label: "Yol (URI)", value: path });
    } else if (statusCode !== null) {
      fields.push({ label: "Durum Kodu", value: String(statusCode) });
    }

    if (host) {
      fields.push({ label: "Host", value: host });
    }
    if (authorization) {
      fields.push({ label: "Authorization", value: authorization });
    }
    if (userAgent) {
      fields.push({ label: "User-Agent", value: userAgent });
    }
    if (contentType) {
      fields.push({ label: "Content-Type", value: contentType });
    }
    if (body) {
      fields.push({ label: "Gövde (Body)", value: truncateText(body, 200) });
    }

    return {
      protocol: "HTTP",
      info: startLine || (isRequest ? method + " " + path : "HTTP Yanıtı"),
      meta: {
        isRequest: isRequest,
        method: method,
        path: path,
        statusCode: statusCode,
        host: host,
        authorization: authorization,
        userAgent: userAgent,
        body: body,
        rawText: rawText
      },
      layer: {
        name: "HTTP (Hiper Metin Aktarım Protokolü)",
        offset: payloadOffset,
        length: payloadLen,
        fields: fields
      }
    };
  }

  function parseFtp(rawBytes, payloadOffset, payloadEnd) {
    var payloadLen = payloadEnd - payloadOffset;
    if (payloadLen <= 0) {
      return null;
    }

    var rawText = bytesToAsciiRaw(rawBytes, payloadOffset, payloadEnd, 1024);
    var lines = rawText.split(/\r?\n/);
    var rawLine = "";
    for (var i = 0; i < lines.length; i++) {
      var trimmed = lines[i].trim();
      if (trimmed) {
        rawLine = trimmed;
        break;
      }
    }

    if (!rawLine) {
      return null;
    }

    var command = "";
    var arg = "";
    var match = rawLine.match(/^([A-Za-z]{3,6}|\d{3})(?:[ -](.*))?$/);
    if (match) {
      command = match[1].toUpperCase();
      arg = (match[2] || "").trim();
    } else {
      var parts = rawLine.split(/\s+/);
      command = (parts[0] || "").toUpperCase();
      arg = parts.slice(1).join(" ");
    }

    var isReply = /^\d{3}$/.test(command);
    var info = (isReply ? "Yanıt: " : "İstek: ") + rawLine;

    return {
      protocol: "FTP",
      info: truncateText(info, 120),
      meta: {
        command: command,
        arg: arg,
        rawLine: rawLine
      },
      layer: {
        name: "FTP (Dosya Aktarım Protokolü)",
        offset: payloadOffset,
        length: payloadLen,
        fields: [
          { label: isReply ? "Yanıt Kodu" : "Komut", value: command },
          { label: "Argüman", value: arg || "—" },
          { label: "Ham Satır", value: rawLine }
        ]
      }
    };
  }

  function parseTelnet(rawBytes, payloadOffset, payloadEnd) {
    var payloadLen = payloadEnd - payloadOffset;
    if (payloadLen <= 0) {
      return null;
    }

    var IAC_CMD_NAMES = {
      251: "WILL",
      252: "WONT",
      253: "DO",
      254: "DONT"
    };

    var iacCommands = [];
    var textBytes = [];
    var limit = Math.min(payloadEnd, payloadOffset + 1024);
    var i = payloadOffset;

    while (i < limit) {
      if (rawBytes[i] === 0xff && i + 1 < limit) {
        var cmd = rawBytes[i + 1];
        if (IAC_CMD_NAMES[cmd] && i + 2 < limit) {
          iacCommands.push(IAC_CMD_NAMES[cmd] + " (" + rawBytes[i + 2] + ")");
          i += 3;
          continue;
        }
        i += 2;
        continue;
      }
      var b = rawBytes[i];
      if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
        textBytes.push(String.fromCharCode(b));
      }
      i += 1;
    }

    var text = textBytes.join("").replace(/\r\n/g, " ").trim();
    var fields = [{ label: "Veri Uzunluğu", value: payloadLen + " bayt" }];

    if (iacCommands.length > 0) {
      fields.push({
        label: "IAC Müzakere Komutları",
        value: iacCommands.slice(0, 8).join(", ")
      });
    }
    if (text) {
      fields.push({ label: "Metin İçeriği", value: truncateText(text, 200) });
    }

    var info = text
      ? "Telnet Veri: " + truncateText(text, 80)
      : "Telnet Seçenek Müzakeresi (" + iacCommands.length + " komut)";

    return {
      protocol: "TELNET",
      info: info,
      layer: {
        name: "TELNET (Uzak Terminal Protokolü)",
        offset: payloadOffset,
        length: payloadLen,
        fields: fields
      }
    };
  }

  function parseTls(rawBytes, pktView, payloadOffset, payloadEnd, isPort443) {
    var payloadLen = payloadEnd - payloadOffset;
    if (payloadLen <= 0) {
      return null;
    }

    var contentType = rawBytes[payloadOffset];
    var verMajor = payloadLen >= 2 ? rawBytes[payloadOffset + 1] : 0;
    var verMinor = payloadLen >= 3 ? rawBytes[payloadOffset + 2] : 0;
    var verCode = (verMajor << 8) | verMinor;

    var isHandshakeSig = payloadLen >= 5 && contentType === 0x16 && verMajor === 0x03 && verMinor <= 0x04;
    var isTlsRecordOn443 =
      isPort443 &&
      payloadLen >= 5 &&
      contentType >= 0x14 &&
      contentType <= 0x17 &&
      verMajor === 0x03 &&
      verMinor <= 0x04;

    if (!isHandshakeSig && !isTlsRecordOn443 && !isPort443) {
      return null;
    }

    var fields = [];
    var info = "Şifreli TLS/HTTPS Verisi (" + payloadLen + " bayt)";

    if (isHandshakeSig || isTlsRecordOn443) {
      var versionName = TLS_VERSIONS[verCode] || "TLS (" + padHex(verCode, 4) + ")";
      var contentName = TLS_CONTENT_TYPES[contentType] || "Bilinmeyen (" + contentType + ")";
      var recordLen = pktView.getUint16(payloadOffset + 3, false);

      fields.push({ label: "İçerik Türü", value: contentName + " (" + contentType + ")" });
      fields.push({ label: "Protokol Sürümü", value: versionName });
      fields.push({ label: "Kayıt Uzunluğu", value: recordLen + " bayt" });

      if (contentType === 0x16 && payloadLen >= 6) {
        var hsType = rawBytes[payloadOffset + 5];
        var hsName = TLS_HANDSHAKE_TYPES[hsType] || "Handshake (" + hsType + ")";
        fields.push({ label: "El Sıkışma Mesajı", value: hsName });
        info = versionName + " • " + hsName;
      } else {
        info = versionName + " • " + contentName;
      }
    } else {
      fields.push({ label: "Durum", value: "Şifreli devam paketi / HTTPS yükü" });
      fields.push({ label: "Veri Uzunluğu", value: payloadLen + " bayt" });
    }

    return {
      protocol: "TLS",
      info: info,
      layer: {
        name: "TLS / HTTPS (Aktarım Katmanı Güvenliği)",
        offset: payloadOffset,
        length: payloadLen,
        fields: fields
      }
    };
  }

  /* ------------------------------------------------------------------------
     Tek Paket Katman Çözümleyici (L2 -> L3 -> L4 -> L7)
     ------------------------------------------------------------------------ */

  function dissectPacket(no, timestamp, relTime, origLen, rawBytes, linkType) {
    var inclLen = rawBytes.length;
    var pktView = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);

    var layers = [
      {
        name: "Çerçeve " + no + ": " + inclLen + " bayt",
        offset: 0,
        length: inclLen,
        fields: [
          { label: "Paket No", value: String(no) },
          { label: "Zaman Damgası", value: formatTimestamp(timestamp) },
          { label: "Göreli Zaman", value: relTime.toFixed(6) + " sn" },
          { label: "Yakalanan Uzunluk", value: inclLen + " bayt" },
          { label: "Orijinal Uzunluk", value: origLen + " bayt" },
          { label: "Bağlantı Katmanı", value: getLinkTypeName(linkType) }
        ]
      }
    ];

    var packet = {
      no: no,
      timestamp: timestamp,
      relTime: relTime,
      origLen: origLen,
      inclLen: inclLen,
      rawBytes: rawBytes,
      srcIp: "—",
      dstIp: "—",
      srcPort: null,
      dstPort: null,
      protocol: "OTHER",
      transport: "OTHER",
      info: "Bilinmeyen veya desteklenmeyen çerçeve (" + inclLen + " bayt)",
      layers: layers,
      meta: {
        tcpFlags: { syn: false, ack: false, fin: false, rst: false, psh: false, urg: false },
        dns: null,
        http: null,
        ftp: null,
        arp: null,
        icmp: null,
        payloadText: ""
      }
    };

    // ---- L2: Bağlantı Katmanı ----
    var curOffset = 0;
    var etherType = 0;

    if (linkType === DLT_ETHERNET) {
      if (inclLen < 14) {
        packet.info = "Kesik Ethernet II çerçevesi (" + inclLen + " bayt)";
        return packet;
      }

      var dstMac = formatMac(rawBytes, 0, 6);
      var srcMac = formatMac(rawBytes, 6, 6);
      etherType = pktView.getUint16(12, false);
      curOffset = 14;

      layers.push({
        name: "Ethernet II (" + srcMac + " → " + dstMac + ")",
        offset: 0,
        length: 14,
        fields: [
          { label: "Hedef MAC", value: dstMac },
          { label: "Kaynak MAC", value: srcMac },
          {
            label: "EtherType",
            value: (ETHER_TYPE_NAMES[etherType] || "Bilinmeyen") + " (" + padHex(etherType, 4) + ")"
          }
        ]
      });

      // 802.1Q VLAN (0x8100) veya QinQ (0x88A8) etiketlerini atla
      var vlanDepth = 0;
      while ((etherType === 0x8100 || etherType === 0x88a8) && curOffset + 4 <= inclLen && vlanDepth < 4) {
        var tci = pktView.getUint16(curOffset, false);
        var pcp = (tci >>> 13) & 0x07;
        var dei = (tci >>> 12) & 0x01;
        var vlanId = tci & 0x0fff;
        var nextType = pktView.getUint16(curOffset + 2, false);

        layers.push({
          name: "IEEE 802.1Q VLAN (ID: " + vlanId + ")",
          offset: curOffset,
          length: 4,
          fields: [
            { label: "Öncelik (PCP)", value: String(pcp) },
            { label: "DEI", value: String(dei) },
            { label: "VLAN Kimliği (VID)", value: String(vlanId) },
            {
              label: "İç EtherType",
              value: (ETHER_TYPE_NAMES[nextType] || "Bilinmeyen") + " (" + padHex(nextType, 4) + ")"
            }
          ]
        });

        etherType = nextType;
        curOffset += 4;
        vlanDepth += 1;
      }
    } else if (linkType === DLT_RAW_IP) {
      if (inclLen < 1) {
        return packet;
      }
      var ipVer = rawBytes[0] >>> 4;
      etherType = ipVer === 4 ? 0x0800 : ipVer === 6 ? 0x86dd : 0;
      curOffset = 0;
    } else if (linkType === DLT_LINUX_SLL) {
      if (inclLen < 16) {
        packet.info = "Kesik Linux Cooked SLL çerçevesi (" + inclLen + " bayt)";
        return packet;
      }

      var sllPktType = pktView.getUint16(0, false);
      var sllArpType = pktView.getUint16(2, false);
      var sllAddrLen = Math.min(pktView.getUint16(4, false), 8);
      var sllAddr = sllAddrLen > 0 ? formatMac(rawBytes, 6, sllAddrLen) : "—";
      etherType = pktView.getUint16(14, false);
      curOffset = 16;

      layers.push({
        name: "Linux Cooked Capture (SLL)",
        offset: 0,
        length: 16,
        fields: [
          { label: "Paket Türü", value: SLL_PACKET_TYPES[sllPktType] || "Kod " + sllPktType },
          { label: "Bağlantı Donanım Tipi", value: String(sllArpType) },
          { label: "Adres Uzunluğu", value: sllAddrLen + " bayt" },
          { label: "Kaynak Adres", value: sllAddr },
          {
            label: "Protokol",
            value: (ETHER_TYPE_NAMES[etherType] || "Bilinmeyen") + " (" + padHex(etherType, 4) + ")"
          }
        ]
      });

      if ((etherType === 0x8100 || etherType === 0x88a8) && curOffset + 4 <= inclLen) {
        var sllVlanId = pktView.getUint16(curOffset, false) & 0x0fff;
        var sllNextType = pktView.getUint16(curOffset + 2, false);
        layers.push({
          name: "IEEE 802.1Q VLAN (ID: " + sllVlanId + ")",
          offset: curOffset,
          length: 4,
          fields: [
            { label: "VLAN Kimliği (VID)", value: String(sllVlanId) },
            {
              label: "İç EtherType",
              value: (ETHER_TYPE_NAMES[sllNextType] || "Bilinmeyen") + " (" + padHex(sllNextType, 4) + ")"
            }
          ]
        });
        etherType = sllNextType;
        curOffset += 4;
      }
    } else {
      packet.info = "Desteklenmeyen bağlantı katmanı: DLT " + linkType;
      return packet;
    }

    // ---- L3: Ağ Katmanı ----
    var l4Offset = -1;
    var l4End = inclLen;
    var ipProto = -1;
    var isIPv6 = false;

    if (etherType === 0x0806) {
      // ARP
      if (curOffset + 8 > inclLen) {
        packet.info = "Kesik ARP paketi";
        packet.transport = "ARP";
        packet.protocol = "ARP";
        return packet;
      }

      var htype = pktView.getUint16(curOffset, false);
      var ptype = pktView.getUint16(curOffset + 2, false);
      var hlen = rawBytes[curOffset + 4];
      var plen = rawBytes[curOffset + 5];
      var opcode = pktView.getUint16(curOffset + 6, false);
      var arpLen = Math.min(8 + 2 * hlen + 2 * plen, inclLen - curOffset);

      var senderMac = "—";
      var senderIp = "—";
      var targetMac = "—";
      var targetIp = "—";

      if (curOffset + 8 + 2 * hlen + 2 * plen <= inclLen) {
        senderMac = formatMac(rawBytes, curOffset + 8, hlen);
        senderIp = plen === 4 ? formatIPv4(rawBytes, curOffset + 8 + hlen) : formatMac(rawBytes, curOffset + 8 + hlen, plen);
        targetMac = formatMac(rawBytes, curOffset + 8 + hlen + plen, hlen);
        targetIp =
          plen === 4
            ? formatIPv4(rawBytes, curOffset + 8 + 2 * hlen + plen)
            : formatMac(rawBytes, curOffset + 8 + 2 * hlen + plen, plen);
      }

      packet.srcIp = senderIp;
      packet.dstIp = targetIp;
      packet.transport = "ARP";
      packet.protocol = "ARP";
      packet.meta.arp = {
        opcode: opcode,
        senderIp: senderIp,
        senderMac: senderMac,
        targetIp: targetIp,
        targetMac: targetMac
      };

      if (opcode === 1) {
        packet.info = targetIp + " kimde? " + senderIp + " adresine bildir";
      } else if (opcode === 2) {
        packet.info = senderIp + " adresi " + senderMac + " konumunda";
      } else {
        packet.info = "ARP (" + (ARP_OPCODE_NAMES[opcode] || opcode) + "): " + senderIp + " → " + targetIp;
      }

      layers.push({
        name: "ARP (" + (ARP_OPCODE_NAMES[opcode] || "İşlem " + opcode) + ")",
        offset: curOffset,
        length: arpLen,
        fields: [
          { label: "Donanım Tipi", value: String(htype) },
          { label: "Protokol Tipi", value: padHex(ptype, 4) },
          { label: "İşlem Tipi", value: (ARP_OPCODE_NAMES[opcode] || "Bilinmeyen") + " (" + opcode + ")" },
          { label: "Gönderen MAC", value: senderMac },
          { label: "Gönderen IP", value: senderIp },
          { label: "Hedef MAC", value: targetMac },
          { label: "Hedef IP", value: targetIp }
        ]
      });

      return packet;
    } else if (etherType === 0x0800) {
      // IPv4
      if (curOffset + 20 > inclLen) {
        packet.info = "Kesik IPv4 başlığı";
        return packet;
      }

      var verIhl = rawBytes[curOffset];
      var version = verIhl >>> 4;
      var ihl = (verIhl & 0x0f) * 4;
      if (version !== 4 || ihl < 20 || curOffset + ihl > inclLen) {
        packet.info = "Geçersiz IPv4 başlığı (Versiyon=" + version + ", IHL=" + ihl + ")";
        return packet;
      }

      var totalLen = pktView.getUint16(curOffset + 2, false);
      var ipId = pktView.getUint16(curOffset + 4, false);
      var ttl = rawBytes[curOffset + 8];
      ipProto = rawBytes[curOffset + 9];
      var ipChecksum = pktView.getUint16(curOffset + 10, false);
      var srcIpv4 = formatIPv4(rawBytes, curOffset + 12);
      var dstIpv4 = formatIPv4(rawBytes, curOffset + 16);

      packet.srcIp = srcIpv4;
      packet.dstIp = dstIpv4;

      layers.push({
        name: "IPv4 (" + srcIpv4 + " → " + dstIpv4 + ")",
        offset: curOffset,
        length: ihl,
        fields: [
          { label: "Versiyon", value: "4" },
          { label: "Başlık Uzunluğu (IHL)", value: ihl + " bayt" },
          { label: "Toplam Uzunluk", value: totalLen + " bayt" },
          { label: "Kimlik (ID)", value: padHex(ipId, 4) },
          { label: "TTL", value: String(ttl) },
          {
            label: "Protokol",
            value: (IP_PROTO_NAMES[ipProto] || "Diğer") + " (" + ipProto + ")"
          },
          { label: "Başlık Sağlama Toplamı", value: padHex(ipChecksum, 4) },
          { label: "Kaynak IP", value: srcIpv4 },
          { label: "Hedef IP", value: dstIpv4 }
        ]
      });

      l4Offset = curOffset + ihl;
      if (totalLen >= ihl && curOffset + totalLen <= inclLen) {
        l4End = curOffset + totalLen;
      }
    } else if (etherType === 0x86dd) {
      // IPv6
      if (curOffset + 40 > inclLen) {
        packet.info = "Kesik IPv6 başlığı";
        return packet;
      }

      isIPv6 = true;
      var vtcfl = pktView.getUint32(curOffset, false);
      var v6Version = vtcfl >>> 28;
      var v6PayloadLen = pktView.getUint16(curOffset + 4, false);
      var nextHeader = rawBytes[curOffset + 6];
      var hopLimit = rawBytes[curOffset + 7];
      var srcIpv6 = formatIPv6(pktView, curOffset + 8);
      var dstIpv6 = formatIPv6(pktView, curOffset + 24);

      packet.srcIp = srcIpv6;
      packet.dstIp = dstIpv6;

      layers.push({
        name: "IPv6 (" + srcIpv6 + " → " + dstIpv6 + ")",
        offset: curOffset,
        length: 40,
        fields: [
          { label: "Versiyon", value: String(v6Version) },
          { label: "Yük Uzunluğu", value: v6PayloadLen + " bayt" },
          {
            label: "Sonraki Başlık (Next Header)",
            value: (IP_PROTO_NAMES[nextHeader] || "Diğer") + " (" + nextHeader + ")"
          },
          { label: "Atlama Sınırı (Hop Limit)", value: String(hopLimit) },
          { label: "Kaynak IPv6", value: srcIpv6 },
          { label: "Hedef IPv6", value: dstIpv6 }
        ]
      });

      l4Offset = curOffset + 40;
      if (v6PayloadLen > 0 && curOffset + 40 + v6PayloadLen <= inclLen) {
        l4End = curOffset + 40 + v6PayloadLen;
      }

      // Yaygın IPv6 uzantı başlıklarını güvenli şekilde atla
      var extCount = 0;
      ipProto = nextHeader;
      while (
        (ipProto === 0 || ipProto === 43 || ipProto === 44 || ipProto === 60) &&
        l4Offset + 8 <= l4End &&
        extCount < 6
      ) {
        var extNext = rawBytes[l4Offset];
        var extLen = ipProto === 44 ? 8 : (rawBytes[l4Offset + 1] + 1) * 8;
        if (extLen <= 0 || l4Offset + extLen > l4End) {
          break;
        }
        layers.push({
          name: "IPv6 Uzantı Başlığı (Tip " + ipProto + ")",
          offset: l4Offset,
          length: extLen,
          fields: [
            { label: "Sonraki Başlık", value: String(extNext) },
            { label: "Uzunluk", value: extLen + " bayt" }
          ]
        });
        l4Offset += extLen;
        ipProto = extNext;
        extCount += 1;
      }
    } else {
      packet.info =
        "EtherType " +
        padHex(etherType, 4) +
        (etherType <= 0x05dc ? " (IEEE 802.3 çerçeve)" : " (" + (ETHER_TYPE_NAMES[etherType] || "Bilinmeyen") + ")");
      return packet;
    }

    // ---- L4: Taşıma Katmanı ----
    if (l4Offset < 0 || l4Offset >= l4End) {
      packet.info = (IP_PROTO_NAMES[ipProto] || "IP Protokol " + ipProto) + " (L4 verisi yok)";
      return packet;
    }

    if (ipProto === 6) {
      // TCP
      if (l4Offset + 20 > inclLen) {
        packet.transport = "TCP";
        packet.protocol = "TCP";
        packet.info = "Kesik TCP başlığı";
        return packet;
      }

      var tcpSrc = pktView.getUint16(l4Offset, false);
      var tcpDst = pktView.getUint16(l4Offset + 2, false);
      var seq = pktView.getUint32(l4Offset + 4, false);
      var ack = pktView.getUint32(l4Offset + 8, false);
      var tcpHdrLen = (rawBytes[l4Offset + 12] >>> 4) * 4;
      if (tcpHdrLen < 20) {
        tcpHdrLen = 20;
      }
      if (l4Offset + tcpHdrLen > inclLen) {
        tcpHdrLen = inclLen - l4Offset;
      }

      var flagByte = rawBytes[l4Offset + 13];
      var tcpFlags = {
        syn: (flagByte & 0x02) !== 0,
        ack: (flagByte & 0x10) !== 0,
        fin: (flagByte & 0x01) !== 0,
        rst: (flagByte & 0x04) !== 0,
        psh: (flagByte & 0x08) !== 0,
        urg: (flagByte & 0x20) !== 0
      };

      var flagNames = [];
      if (tcpFlags.syn) flagNames.push("SYN");
      if (tcpFlags.ack) flagNames.push("ACK");
      if (tcpFlags.fin) flagNames.push("FIN");
      if (tcpFlags.rst) flagNames.push("RST");
      if (tcpFlags.psh) flagNames.push("PSH");
      if (tcpFlags.urg) flagNames.push("URG");

      var windowSize = pktView.getUint16(l4Offset + 14, false);
      var tcpChecksum = pktView.getUint16(l4Offset + 16, false);
      var tcpPayloadOff = l4Offset + tcpHdrLen;
      var tcpPayloadEnd = Math.max(tcpPayloadOff, l4End);
      var tcpPayloadLen = tcpPayloadEnd - tcpPayloadOff;

      packet.srcPort = tcpSrc;
      packet.dstPort = tcpDst;
      packet.transport = "TCP";
      packet.protocol = "TCP";
      packet.meta.tcpFlags = tcpFlags;
      packet.info =
        tcpSrc +
        " → " +
        tcpDst +
        (flagNames.length > 0 ? " [" + flagNames.join(", ") + "]" : "") +
        " Seq=" +
        seq +
        " Ack=" +
        ack +
        " Win=" +
        windowSize +
        " Len=" +
        tcpPayloadLen;

      layers.push({
        name: "TCP (" + tcpSrc + " → " + tcpDst + ")",
        offset: l4Offset,
        length: tcpHdrLen,
        fields: [
          { label: "Kaynak Port", value: String(tcpSrc) },
          { label: "Hedef Port", value: String(tcpDst) },
          { label: "Sıra No (Seq)", value: String(seq) },
          { label: "Onay No (Ack)", value: String(ack) },
          { label: "Başlık Uzunluğu", value: tcpHdrLen + " bayt" },
          {
            label: "Bayraklar",
            value: (flagNames.length > 0 ? flagNames.join(", ") : "Yok") + " (" + padHex(flagByte, 2) + ")"
          },
          { label: "Pencere Boyutu (Window)", value: String(windowSize) },
          { label: "Sağlama Toplamı", value: padHex(tcpChecksum, 4) },
          { label: "Yük Uzunluğu (Payload)", value: tcpPayloadLen + " bayt" }
        ]
      });

      // ---- L7 (TCP) ----
      if (tcpPayloadLen > 0) {
        packet.meta.payloadText = bytesToAsciiRaw(
          rawBytes,
          tcpPayloadOff,
          tcpPayloadEnd,
          MAX_PAYLOAD_PREVIEW
        );

        var l7Result = null;
        var isDnsPort = tcpSrc === 53 || tcpDst === 53;
        var isFtpPort = tcpSrc === 21 || tcpDst === 21;
        var isTelnetPort = tcpSrc === 23 || tcpDst === 23;
        var isHttpsPort = tcpSrc === 443 || tcpDst === 443;

        if (isDnsPort) {
          l7Result = parseDns(rawBytes, pktView, tcpPayloadOff, tcpPayloadEnd, true);
        }
        if (!l7Result) {
          l7Result = parseHttp(rawBytes, tcpPayloadOff, tcpPayloadEnd);
        }
        if (!l7Result) {
          // 0x16 0x03 handshake tespiti (herhangi bir portta) veya port 443 TLS tespiti
          l7Result = parseTls(rawBytes, pktView, tcpPayloadOff, tcpPayloadEnd, isHttpsPort);
        }
        if (!l7Result && isFtpPort) {
          l7Result = parseFtp(rawBytes, tcpPayloadOff, tcpPayloadEnd);
        }
        if (!l7Result && isTelnetPort) {
          l7Result = parseTelnet(rawBytes, tcpPayloadOff, tcpPayloadEnd);
        }

        if (l7Result) {
          packet.protocol = l7Result.protocol;
          packet.info = l7Result.info;
          layers.push(l7Result.layer);

          if (l7Result.protocol === "DNS") {
            packet.meta.dns = l7Result.meta;
          } else if (l7Result.protocol === "HTTP") {
            packet.meta.http = l7Result.meta;
          } else if (l7Result.protocol === "FTP") {
            packet.meta.ftp = l7Result.meta;
          }
        }
      }
    } else if (ipProto === 17) {
      // UDP
      if (l4Offset + 8 > inclLen) {
        packet.transport = "UDP";
        packet.protocol = "UDP";
        packet.info = "Kesik UDP başlığı";
        return packet;
      }

      var udpSrc = pktView.getUint16(l4Offset, false);
      var udpDst = pktView.getUint16(l4Offset + 2, false);
      var udpLen = pktView.getUint16(l4Offset + 4, false);
      var udpChecksum = pktView.getUint16(l4Offset + 6, false);

      var udpPayloadOff = l4Offset + 8;
      var udpEnd = udpLen >= 8 && l4Offset + udpLen <= inclLen ? l4Offset + udpLen : l4End;
      var udpPayloadEnd = Math.max(udpPayloadOff, udpEnd);
      var udpPayloadLen = udpPayloadEnd - udpPayloadOff;

      packet.srcPort = udpSrc;
      packet.dstPort = udpDst;
      packet.transport = "UDP";
      packet.protocol = "UDP";
      packet.info = udpSrc + " → " + udpDst + " Uzunluk=" + udpLen + " (Yük=" + udpPayloadLen + ")";

      layers.push({
        name: "UDP (" + udpSrc + " → " + udpDst + ")",
        offset: l4Offset,
        length: 8,
        fields: [
          { label: "Kaynak Port", value: String(udpSrc) },
          { label: "Hedef Port", value: String(udpDst) },
          { label: "Uzunluk", value: udpLen + " bayt" },
          { label: "Sağlama Toplamı", value: padHex(udpChecksum, 4) },
          { label: "Yük Uzunluğu (Payload)", value: udpPayloadLen + " bayt" }
        ]
      });

      // ---- L7 (UDP) ----
      if (udpPayloadLen > 0) {
        packet.meta.payloadText = bytesToAsciiRaw(
          rawBytes,
          udpPayloadOff,
          udpPayloadEnd,
          MAX_PAYLOAD_PREVIEW
        );

        if (udpSrc === 53 || udpDst === 53) {
          var dnsResult = parseDns(rawBytes, pktView, udpPayloadOff, udpPayloadEnd, false);
          if (dnsResult) {
            packet.protocol = "DNS";
            packet.info = dnsResult.info;
            packet.meta.dns = dnsResult.meta;
            layers.push(dnsResult.layer);
          }
        }
      }
    } else if (ipProto === 1 || (isIPv6 && ipProto === 58)) {
      // ICMP / ICMPv6
      if (l4Offset + 4 > inclLen) {
        packet.transport = "ICMP";
        packet.protocol = "ICMP";
        packet.info = "Kesik ICMP başlığı";
        return packet;
      }

      var icmpType = rawBytes[l4Offset];
      var icmpCode = rawBytes[l4Offset + 1];
      var icmpChecksum = pktView.getUint16(l4Offset + 2, false);
      var icmpLen = Math.max(4, l4End - l4Offset);

      packet.transport = "ICMP";
      packet.protocol = "ICMP";
      packet.meta.icmp = {
        type: icmpType,
        code: icmpCode
      };

      var typeLabel = isIPv6
        ? ICMPV6_TYPE_NAMES[icmpType] || "ICMPv6 Tip " + icmpType
        : ICMP_TYPE_NAMES[icmpType] || "ICMP Tip " + icmpType;

      var codeLabel = String(icmpCode);
      if (!isIPv6 && icmpType === 3 && ICMP_UNREACH_CODES[icmpCode]) {
        codeLabel = icmpCode + " (" + ICMP_UNREACH_CODES[icmpCode] + ")";
      } else if (!isIPv6 && icmpType === 11 && ICMP_TIME_EXCEEDED_CODES[icmpCode]) {
        codeLabel = icmpCode + " (" + ICMP_TIME_EXCEEDED_CODES[icmpCode] + ")";
      }

      var icmpFields = [
        { label: "Tip", value: typeLabel + " (" + icmpType + ")" },
        { label: "Kod", value: codeLabel },
        { label: "Sağlama Toplamı", value: padHex(icmpChecksum, 4) }
      ];

      var icmpInfo = typeLabel;
      if ((!isIPv6 && (icmpType === 0 || icmpType === 8)) || (isIPv6 && (icmpType === 128 || icmpType === 129))) {
        if (l4Offset + 8 <= inclLen) {
          var echoId = pktView.getUint16(l4Offset + 4, false);
          var echoSeq = pktView.getUint16(l4Offset + 6, false);
          icmpFields.push({ label: "Tanımlayıcı (ID)", value: padHex(echoId, 4) });
          icmpFields.push({ label: "Sıra No (Seq)", value: String(echoSeq) });
          icmpInfo += " • ID=" + padHex(echoId, 4) + " Seq=" + echoSeq;
        }
      } else if (icmpCode !== 0 || (!isIPv6 && (icmpType === 3 || icmpType === 11))) {
        icmpInfo += " • Kod: " + codeLabel;
      }

      packet.info = icmpInfo;

      layers.push({
        name: isIPv6 ? "ICMPv6 (İnternet Kontrol Mesajları v6)" : "ICMP (İnternet Kontrol Mesajları)",
        offset: l4Offset,
        length: icmpLen,
        fields: icmpFields
      });
    } else {
      packet.info = "IP Protokolü: " + (IP_PROTO_NAMES[ipProto] || "Kod " + ipProto);
    }

    return packet;
  }

  /* ------------------------------------------------------------------------
     Klasik Libpcap Çözümleyici
     ------------------------------------------------------------------------ */

  function parseClassicPcap(buffer, view, littleEndian, isNano) {
    var byteLength = buffer.byteLength;
    var linkType = view.getUint32(20, littleEndian);
    var subsecDiv = isNano ? 1e9 : 1e6;
    var format =
      "PCAP (" +
      (littleEndian ? "Little-Endian" : "Big-Endian") +
      ", " +
      (isNano ? "ns" : "µs") +
      ")";

    var offset = 24;
    var packets = [];
    var firstTs = null;
    var no = 1;

    while (offset + 16 <= byteLength) {
      var tsSec = view.getUint32(offset, littleEndian);
      var tsSub = view.getUint32(offset + 4, littleEndian);
      var inclLen = view.getUint32(offset + 8, littleEndian);
      var origLen = view.getUint32(offset + 12, littleEndian);
      offset += 16;

      if (offset + inclLen > byteLength) {
        if (packets.length === 0) {
          throw new Error(
            "Bozuk PCAP dosyası: İlk paket uzunluğu (" +
              inclLen +
              " bayt) kalan dosya boyutunu aşıyor."
          );
        }
        // Yakalama sırasında kesilmiş son paketi güvenli şekilde atla
        break;
      }

      var timestamp = tsSec + tsSub / subsecDiv;
      if (firstTs === null) {
        firstTs = timestamp;
      }
      var relTime = Math.max(0, timestamp - firstTs);

      var rawBytes = new Uint8Array(buffer, offset, inclLen);
      packets.push(dissectPacket(no, timestamp, relTime, origLen, rawBytes, linkType));

      offset += inclLen;
      no += 1;
    }

    return {
      format: format,
      linkType: linkType,
      totalBytes: byteLength,
      packets: packets
    };
  }

  /* ------------------------------------------------------------------------
     PCAPNG Çözümleyici (SHB, IDB, EPB)
     ------------------------------------------------------------------------ */

  function parsePcapng(buffer, view) {
    var byteLength = buffer.byteLength;
    if (byteLength < 28) {
      throw new Error("Bozuk PCAPNG dosyası: Section Header Block eksik (en az 28 bayt gerekli).");
    }

    var offset = 0;
    var littleEndian = true;
    var interfaces = [];
    var packets = [];
    var primaryLinkType = null;
    var firstTs = null;
    var no = 1;

    while (offset + 12 <= byteLength) {
      // Section Header Block tipi palindromdur (0x0A0D0D0A), önce onu kontrol et
      var rawTypeBE = view.getUint32(offset, false);
      var blockType;
      var blockLen;

      if (rawTypeBE === PCAPNG_SHB_TYPE) {
        if (offset + 28 > byteLength) {
          break;
        }
        var bomBE = view.getUint32(offset + 8, false);
        if (bomBE === PCAPNG_BOM_BE) {
          littleEndian = false;
        } else if (bomBE === PCAPNG_BOM_LE) {
          littleEndian = true;
        } else {
          throw new Error("Geçersiz PCAPNG bayt sırası sihirli sayısı (Byte-Order Magic).");
        }

        blockLen = view.getUint32(offset + 4, littleEndian);
        if (blockLen < 28 || (blockLen & 3) !== 0 || offset + blockLen > byteLength) {
          throw new Error("Bozuk PCAPNG dosyası: Section Header Block uzunluğu geçersiz.");
        }

        interfaces = [];
        offset += blockLen;
        continue;
      }

      blockType = view.getUint32(offset, littleEndian);
      blockLen = view.getUint32(offset + 4, littleEndian);

      if (blockLen < 12 || (blockLen & 3) !== 0 || offset + blockLen > byteLength) {
        if (packets.length === 0) {
          throw new Error(
            "Bozuk PCAPNG dosyası: Geçersiz blok uzunluğu (" + blockLen + " bayt, konum: " + offset + ")."
          );
        }
        break;
      }

      if (blockType === PCAPNG_IDB_TYPE) {
        if (blockLen >= 20) {
          var ifaceLinkType = view.getUint16(offset + 8, littleEndian);
          var tsFactor = 1e-6; // Varsayılan: mikrosaniye (10^-6)
          var tsOffset = 0;

          // IDB seçeneklerini (if_tsresol, if_tsoffset) tara
          var optOff = offset + 16;
          var optEnd = offset + blockLen - 4;
          while (optOff + 4 <= optEnd) {
            var optCode = view.getUint16(optOff, littleEndian);
            var optLen = view.getUint16(optOff + 2, littleEndian);
            if (optCode === 0) {
              break;
            }
            var valStart = optOff + 4;
            if (valStart + optLen > optEnd) {
              break;
            }

            if (optCode === 9 && optLen === 1) {
              var resol = view.getUint8(valStart);
              tsFactor = (resol & 0x80) !== 0 ? Math.pow(2, -(resol & 0x7f)) : Math.pow(10, -(resol & 0x7f));
            } else if (optCode === 14 && optLen === 8) {
              var offLo = view.getUint32(littleEndian ? valStart : valStart + 4, littleEndian);
              var offHi = view.getInt32(littleEndian ? valStart + 4 : valStart, littleEndian);
              tsOffset = offHi * 4294967296 + offLo;
            }

            var paddedOptLen = (optLen + 3) & ~3;
            optOff = valStart + paddedOptLen;
          }

          interfaces.push({
            linkType: ifaceLinkType,
            tsFactor: tsFactor,
            tsOffset: tsOffset
          });

          if (primaryLinkType === null) {
            primaryLinkType = ifaceLinkType;
          }
        }
      } else if (blockType === PCAPNG_EPB_TYPE) {
        if (blockLen >= 32) {
          var interfaceId = view.getUint32(offset + 8, littleEndian);
          var tsHigh = view.getUint32(offset + 12, littleEndian);
          var tsLow = view.getUint32(offset + 16, littleEndian);
          var inclLen = view.getUint32(offset + 20, littleEndian);
          var origLen = view.getUint32(offset + 24, littleEndian);

          var dataStart = offset + 28;
          var blockPayloadLimit = offset + blockLen - 4;
          if (dataStart + inclLen > blockPayloadLimit) {
            if (packets.length === 0) {
              throw new Error(
                "Bozuk PCAPNG dosyası: EPB paket uzunluğu (" + inclLen + " bayt) blok sınırını aşıyor."
              );
            }
            break;
          }

          var iface = interfaces[interfaceId] || {
            linkType: primaryLinkType !== null ? primaryLinkType : DLT_ETHERNET,
            tsFactor: 1e-6,
            tsOffset: 0
          };

          var timestamp = tsHigh * 4294967296 * iface.tsFactor + tsLow * iface.tsFactor + iface.tsOffset;
          if (firstTs === null) {
            firstTs = timestamp;
          }
          var relTime = Math.max(0, timestamp - firstTs);

          var rawBytes = new Uint8Array(buffer, dataStart, inclLen);
          packets.push(dissectPacket(no, timestamp, relTime, origLen, rawBytes, iface.linkType));
          no += 1;
        }
      }

      offset += blockLen;
    }

    return {
      format: "PCAPNG (" + (littleEndian ? "Little-Endian" : "Big-Endian") + ")",
      linkType: primaryLinkType !== null ? primaryLinkType : DLT_ETHERNET,
      totalBytes: byteLength,
      packets: packets
    };
  }

  /* ------------------------------------------------------------------------
     Ana Giriş Noktası: parse(arrayBuffer)
     ------------------------------------------------------------------------ */

  function parse(arrayBuffer) {
    if (!(arrayBuffer instanceof ArrayBuffer)) {
      throw new Error("Geçersiz giriş verisi: parse() fonksiyonuna bir ArrayBuffer verilmelidir.");
    }

    if (arrayBuffer.byteLength < 24) {
      throw new Error(
        "Dosya çok küçük: Geçerli bir PCAP veya PCAPNG başlığı bulunamadı (" +
          arrayBuffer.byteLength +
          " bayt)."
      );
    }

    var view = new DataView(arrayBuffer);
    var magicBE = view.getUint32(0, false);

    if (magicBE === PCAP_MAGIC_LE_US) {
      return parseClassicPcap(arrayBuffer, view, true, false);
    }
    if (magicBE === PCAP_MAGIC_BE_US) {
      return parseClassicPcap(arrayBuffer, view, false, false);
    }
    if (magicBE === PCAP_MAGIC_LE_NS) {
      return parseClassicPcap(arrayBuffer, view, true, true);
    }
    if (magicBE === PCAP_MAGIC_BE_NS) {
      return parseClassicPcap(arrayBuffer, view, false, true);
    }
    if (magicBE === PCAPNG_SHB_TYPE) {
      return parsePcapng(arrayBuffer, view);
    }

    throw new Error(
      "Desteklenmeyen veya bozuk dosya biçimi. Geçerli bir .pcap / .cap veya .pcapng dosyası seçin (Bulunan imza: " +
        padHex(magicBE, 8) +
        ")."
    );
  }

  window.PcapInspector.Parser = {
    parse: parse
  };
})();