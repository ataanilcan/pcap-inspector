/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — Anomali Tespit Motoru
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};
  var App = window.PcapInspector;

  var MAX_RELATED_PACKETS = 6;
  var EMPTY_DEFAULT_TITLE = "Tespit edilmiş anomali bulunmuyor";
  var EMPTY_DEFAULT_DESC =
    "Port taraması, ARP spoofing, şüpheli DNS trafiği ve benzeri bulgular analiz sonrası kartlar halinde listelenecek.";
  var EMPTY_CLEAN_TITLE = "Tanımlı anomali bulgusuna rastlanmadı";
  var EMPTY_CLEAN_DESC =
    "Analiz edilen paketlerde ARP çakışması, port taraması, DNS tünelleme, şifresiz parola veya bilinen web saldırı imzası tespit edilmedi.";

  var SEVERITY_ORDER = {
    kritik: 0,
    yuksek: 1,
    orta: 2
  };

  var SEVERITY_LABELS = {
    kritik: "Kritik",
    yuksek: "Yüksek",
    orta: "Orta"
  };

  var CRITICAL_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt"
  };

  var SECOND_LEVEL_TLDS = {
    "edu.tr": true,
    "com.tr": true,
    "gov.tr": true,
    "org.tr": true,
    "net.tr": true,
    "co.uk": true,
    "org.uk": true,
    "com.au": true
  };

  var SENSITIVE_FORM_KEYS = {
    password: true,
    pass: true,
    pwd: true,
    api_key: true,
    token: true
  };

  // Kimlik ve saldırı imza düzenli ifadeleri
  var RE_BASIC_VAL = /^Basic\s+([A-Za-z0-9+/=]+)/i;
  var RE_BASIC_RAW = /Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)/gi;
  var RE_BEARER_VAL = /^Bearer\s+(\S+)/i;
  var RE_BEARER_RAW = /Authorization:\s*Bearer\s+(\S+)/gi;
  var RE_FORM_CRED =
    /(?:^|[?&\s;\r\n])(username|user|login|email|password|pass|pwd|api_key|token)=([^&\s\r\n;"']+)/gi;
  var RE_FTP_USER = /^USER\s+(.+)$/i;
  var RE_FTP_PASS = /^PASS\s+(.+)$/i;
  var RE_FTP_FILE = /^(RETR|STOR)\s+(.+)$/i;

  var WEB_ATTACK_PATTERNS = [
    {
      label: "SQL Enjeksiyonu (SQLi)",
      regex:
        /(\bunion\s+(?:all\s+)?select\b|['"]\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bor\s+1\s*=\s*1\b|\bdrop\s+table\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\()/i
    },
    {
      label: "Siteler Arası Betik Çalıştırma (XSS)",
      regex: /(<script\b|javascript\s*:|\bon(?:error|load|click|mouseover)\s*=)/i
    },
    {
      label: "Dizin Atlama (Path Traversal)",
      regex: /(\.\.\/|\.\.\\|\/etc\/passwd|\/windows\/system32|boot\.ini)/i
    },
    {
      label: "Komut Enjeksiyonu (Command Injection)",
      regex: /(?:;|\||&&)\s*(?:id|whoami|uname|cat\s+\/|wget\s+|curl\s+|nc\s+|bash\s+-i)/i
    }
  ];

  /* ------------------------------------------------------------------------
     Güvenlik & Yardımcı Fonksiyonlar
     ------------------------------------------------------------------------ */

  function getEl(id) {
    return document.getElementById(id);
  }

  function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isValidIp(ip) {
    var val = String(ip || "").trim();
    return val !== "" && val !== "-" && val !== "—";
  }

  function isValidMac(mac) {
    var val = String(mac || "").trim().toLowerCase();
    return (
      val !== "" &&
      val !== "-" &&
      val !== "—" &&
      val !== "00:00:00:00:00:00" &&
      val !== "ff:ff:ff:ff:ff:ff"
    );
  }

  function safeDecodeBase64(token) {
    try {
      var cleaned = String(token || "").replace(/\s+/g, "");
      if (!cleaned) {
        return null;
      }
      var decoded = window.atob(cleaned);
      return decoded.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ".");
    } catch (_err) {
      return null;
    }
  }

  function safeDecodeUri(value) {
    try {
      return decodeURIComponent(String(value || "").replace(/\+/g, " "));
    } catch (_err) {
      return String(value || "");
    }
  }

  function truncate(str, maxLen) {
    var s = String(str || "").trim();
    if (s.length <= maxLen) {
      return s;
    }
    return s.slice(0, maxLen - 3) + "...";
  }

  function pushUniqueLimited(list, seenMap, value, limit) {
    var key = String(value);
    if (!seenMap[key]) {
      seenMap[key] = true;
      if (list.length < limit) {
        list.push(value);
      }
    }
  }

  function normalizeRelatedPackets(arr) {
    var seen = Object.create(null);
    var out = [];
    if (!Array.isArray(arr)) {
      return out;
    }
    for (var i = 0; i < arr.length; i++) {
      var n = parseInt(arr[i], 10);
      if (isFinite(n) && n > 0 && !seen[n]) {
        seen[n] = true;
        out.push(n);
      }
    }
    out.sort(function (a, b) {
      return a - b;
    });
    return out.slice(0, MAX_RELATED_PACKETS);
  }

  function calculateShannonEntropy(str) {
    var input = String(str || "");
    var len = input.length;
    if (len === 0) {
      return 0;
    }

    var freq = Object.create(null);
    for (var i = 0; i < len; i++) {
      var ch = input.charAt(i);
      freq[ch] = (freq[ch] || 0) + 1;
    }

    var entropy = 0;
    for (var key in freq) {
      if (hasOwn(freq, key)) {
        var p = freq[key] / len;
        entropy -= p * (Math.log(p) / Math.LN2);
      }
    }
    return entropy;
  }

  function extractBaseDomain(qname) {
    var clean = String(qname || "")
      .trim()
      .toLowerCase()
      .replace(/\.+$/, "");
    var parts = clean.split(".");
    if (parts.length <= 2) {
      return clean;
    }
    var lastTwo = parts.slice(-2).join(".");
    if (hasOwn(SECOND_LEVEL_TLDS, lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  function hasNxDomainRcode(packet) {
    if (!packet || !Array.isArray(packet.layers)) {
      return false;
    }
    for (var i = 0; i < packet.layers.length; i++) {
      var layer = packet.layers[i];
      if (!layer || !Array.isArray(layer.fields)) {
        continue;
      }
      for (var j = 0; j < layer.fields.length; j++) {
        var field = layer.fields[j];
        if (
          field &&
          String(field.label || "").indexOf("RCODE") !== -1 &&
          String(field.value || "").indexOf("NXDOMAIN") !== -1
        ) {
          return true;
        }
      }
    }
    return false;
  }

  function normalizeTelnetText(rawText) {
    return String(rawText || "")
      .replace(/\.{2,}/g, " ")
      .replace(/[\r\n\t]+/g, " ")
      .replace(/\s{2,}/g, " ")
      .trim();
  }

  /* ------------------------------------------------------------------------
     Anomali Tespit Motoru: detect(packets)
     ------------------------------------------------------------------------ */

  function detect(packets) {
    var list = Array.isArray(packets) ? packets : [];
    var alerts = [];

    // Benzersiz uyarı ID sayacı
    var idCounters = Object.create(null);
    function nextId(prefix) {
      idCounters[prefix] = (idCounters[prefix] || 0) + 1;
      return prefix + "_" + idCounters[prefix];
    }

    // İzleme tabloları
    var arpByIp = Object.create(null); // ip -> { macs: { mac -> { count, packets } }, packets }
    var synByPair = Object.create(null); // src->dst -> { src, dst, ports: {}, portList: [], count, packets }
    var synFloodByTarget = Object.create(null); // src->dst:port -> { src, dst, port, count, packets }
    var stealthByPair = Object.create(null); // type|src->dst -> { type, src, dst, count, ports: {}, packets }
    var rstBySrc = Object.create(null); // src -> { count, dsts: {}, packets }
    var icmpEchoBySrc = Object.create(null); // src -> { count, dsts: {}, dstCounts: {}, packets }
    var dnsTunnelByKey = Object.create(null); // client|baseDomain -> { ... }
    var nxDomainByClient = Object.create(null); // dstIp -> { count, domains: [], seenDom: {}, packets }
    var basicAuthByPair = Object.create(null);
    var bearerByPair = Object.create(null);
    var formCredByPair = Object.create(null);
    var ftpByPair = Object.create(null);
    var telnetByPair = Object.create(null);
    var webAttackByPair = Object.create(null);

    for (var i = 0; i < list.length; i++) {
      var pkt = list[i];
      if (!pkt) {
        continue;
      }

      var no = parseInt(pkt.no, 10) || i + 1;
      var srcIp = isValidIp(pkt.srcIp) ? String(pkt.srcIp).trim() : "";
      var dstIp = isValidIp(pkt.dstIp) ? String(pkt.dstIp).trim() : "";
      var srcPort = typeof pkt.srcPort === "number" ? pkt.srcPort : null;
      var dstPort = typeof pkt.dstPort === "number" ? pkt.dstPort : null;
      var proto = String(pkt.protocol || "OTHER").toUpperCase();
      var transport = String(pkt.transport || "OTHER").toUpperCase();
      var meta = pkt.meta || {};
      var flags = meta.tcpFlags || {};
      var payloadText = typeof meta.payloadText === "string" ? meta.payloadText : "";

      // ------------------------------------------------------------------
      // 1. ARP Önbellek Zehirlenmesi (ARP Spoofing)
      // ------------------------------------------------------------------
      if (meta.arp && meta.arp.opcode === 2) {
        var arpIp = isValidIp(meta.arp.senderIp) ? String(meta.arp.senderIp).trim() : "";
        var arpMac = isValidMac(meta.arp.senderMac) ? String(meta.arp.senderMac).trim().toLowerCase() : "";
        if (arpIp && arpIp !== "0.0.0.0" && arpMac) {
          if (!hasOwn(arpByIp, arpIp)) {
            arpByIp[arpIp] = {
              ip: arpIp,
              macs: Object.create(null),
              macOrder: [],
              packets: []
            };
          }
          var arpRec = arpByIp[arpIp];
          if (!hasOwn(arpRec.macs, arpMac)) {
            arpRec.macs[arpMac] = { mac: arpMac, count: 0, packets: [] };
            arpRec.macOrder.push(arpMac);
          }
          arpRec.macs[arpMac].count += 1;
          arpRec.macs[arpMac].packets.push(no);
          arpRec.packets.push(no);
        }
      }

      // ------------------------------------------------------------------
      // 2. TCP Tabanlı Taramalar, Flood ve RST Fırtınası
      // ------------------------------------------------------------------
      if (transport === "TCP" && srcIp && dstIp) {
        var isSynOnly = flags.syn && !flags.ack && !flags.rst && !flags.fin;
        var isXmas = flags.fin && flags.psh && flags.urg && !flags.syn && !flags.ack && !flags.rst;
        var isNullScan =
          !flags.syn &&
          !flags.ack &&
          !flags.fin &&
          !flags.rst &&
          !flags.psh &&
          !flags.urg &&
          payloadText.length === 0;

        if (isSynOnly && dstPort !== null) {
          var pairKey = srcIp + "->" + dstIp;
          if (!hasOwn(synByPair, pairKey)) {
            synByPair[pairKey] = {
              src: srcIp,
              dst: dstIp,
              ports: Object.create(null),
              portList: [],
              count: 0,
              packets: []
            };
          }
          var synRec = synByPair[pairKey];
          synRec.count += 1;
          synRec.packets.push(no);
          if (!synRec.ports[dstPort]) {
            synRec.ports[dstPort] = true;
            synRec.portList.push(dstPort);
          }

          var floodKey = pairKey + ":" + dstPort;
          if (!hasOwn(synFloodByTarget, floodKey)) {
            synFloodByTarget[floodKey] = {
              src: srcIp,
              dst: dstIp,
              port: dstPort,
              count: 0,
              packets: []
            };
          }
          synFloodByTarget[floodKey].count += 1;
          synFloodByTarget[floodKey].packets.push(no);
        }

        if ((isXmas || isNullScan) && dstPort !== null) {
          var scanType = isXmas ? "XMAS" : "NULL";
          var stealthKey = scanType + "|" + srcIp + "->" + dstIp;
          if (!hasOwn(stealthByPair, stealthKey)) {
            stealthByPair[stealthKey] = {
              type: scanType,
              src: srcIp,
              dst: dstIp,
              count: 0,
              ports: Object.create(null),
              portList: [],
              packets: []
            };
          }
          var stRec = stealthByPair[stealthKey];
          stRec.count += 1;
          stRec.packets.push(no);
          if (!stRec.ports[dstPort]) {
            stRec.ports[dstPort] = true;
            stRec.portList.push(dstPort);
          }
        }

        if (flags.rst) {
          if (!hasOwn(rstBySrc, srcIp)) {
            rstBySrc[srcIp] = {
              src: srcIp,
              count: 0,
              dsts: Object.create(null),
              dstCount: 0,
              packets: []
            };
          }
          var rstRec = rstBySrc[srcIp];
          rstRec.count += 1;
          rstRec.packets.push(no);
          if (!rstRec.dsts[dstIp]) {
            rstRec.dsts[dstIp] = true;
            rstRec.dstCount += 1;
          }
        }
      }

      // ------------------------------------------------------------------
      // 3. ICMP Ping Taraması / Flood
      // ------------------------------------------------------------------
      if (meta.icmp && meta.icmp.type === 8 && srcIp && dstIp) {
        if (!hasOwn(icmpEchoBySrc, srcIp)) {
          icmpEchoBySrc[srcIp] = {
            src: srcIp,
            count: 0,
            dsts: Object.create(null),
            dstCount: 0,
            dstHits: Object.create(null),
            packets: []
          };
        }
        var icmpRec = icmpEchoBySrc[srcIp];
        icmpRec.count += 1;
        icmpRec.packets.push(no);
        icmpRec.dstHits[dstIp] = (icmpRec.dstHits[dstIp] || 0) + 1;
        if (!icmpRec.dsts[dstIp]) {
          icmpRec.dsts[dstIp] = true;
          icmpRec.dstCount += 1;
        }
      }

      // ------------------------------------------------------------------
      // 4. DNS Tünelleme / Yüksek Entropili Alt Alan Adları & NXDOMAIN
      // ------------------------------------------------------------------
      if (meta.dns && meta.dns.qname && meta.dns.qname !== ".") {
        var qname = String(meta.dns.qname).trim();
        var dotIdx = qname.indexOf(".");
        var leftLabel = dotIdx !== -1 ? qname.slice(0, dotIdx) : qname;
        var entropy = calculateShannonEntropy(dotIdx !== -1 ? leftLabel : qname);
        var isSuspiciousDns =
          qname.length > 42 ||
          (dotIdx !== -1 && leftLabel.length >= 24) ||
          entropy >= 3.6;

        if (isSuspiciousDns && !meta.dns.isResponse) {
          var baseDomain = extractBaseDomain(qname);
          var dnsKey = (srcIp || "bilinmeyen") + "|" + baseDomain;
          if (!hasOwn(dnsTunnelByKey, dnsKey)) {
            dnsTunnelByKey[dnsKey] = {
              clientIp: srcIp || "—",
              dnsServer: dstIp || "—",
              baseDomain: baseDomain,
              count: 0,
              maxLen: 0,
              maxEntropy: 0,
              qtypes: Object.create(null),
              qtypeList: [],
              samples: [],
              seenSamples: Object.create(null),
              packets: []
            };
          }
          var dtRec = dnsTunnelByKey[dnsKey];
          dtRec.count += 1;
          if (qname.length > dtRec.maxLen) {
            dtRec.maxLen = qname.length;
          }
          if (entropy > dtRec.maxEntropy) {
            dtRec.maxEntropy = entropy;
          }
          var qtypeStr = String(meta.dns.qtype || "A");
          if (!dtRec.qtypes[qtypeStr]) {
            dtRec.qtypes[qtypeStr] = true;
            dtRec.qtypeList.push(qtypeStr);
          }
          pushUniqueLimited(dtRec.samples, dtRec.seenSamples, qname, 4);
          dtRec.packets.push(no);
        }

        if (meta.dns.isResponse && hasNxDomainRcode(pkt) && dstIp) {
          if (!hasOwn(nxDomainByClient, dstIp)) {
            nxDomainByClient[dstIp] = {
              clientIp: dstIp,
              count: 0,
              domains: [],
              seenDom: Object.create(null),
              packets: []
            };
          }
          var nxRec = nxDomainByClient[dstIp];
          nxRec.count += 1;
          pushUniqueLimited(nxRec.domains, nxRec.seenDom, qname, 5);
          nxRec.packets.push(no);
        }
      }

      // ------------------------------------------------------------------
      // 5. Şifresiz HTTP Kimlik Bilgileri & Web Saldırı İmzaları
      // ------------------------------------------------------------------
      var httpMeta = meta.http || null;
      var httpRaw = httpMeta && typeof httpMeta.rawText === "string" ? httpMeta.rawText : payloadText;
      var isHttpContext =
        Boolean(httpMeta) ||
        proto === "HTTP" ||
        dstPort === 80 ||
        srcPort === 80 ||
        dstPort === 8080 ||
        srcPort === 8080;

      if (isHttpContext && srcIp && dstIp) {
        var httpPair = srcIp + "->" + dstIp + (dstPort ? ":" + dstPort : "");

        // 5A. HTTP Basic Auth
        var foundBasicTokens = [];
        var seenBasic = Object.create(null);

        if (httpMeta && httpMeta.authorization) {
          var bm = String(httpMeta.authorization).match(RE_BASIC_VAL);
          if (bm && bm[1] && !seenBasic[bm[1]]) {
            seenBasic[bm[1]] = true;
            foundBasicTokens.push(bm[1]);
          }
        }
        if (httpRaw) {
          RE_BASIC_RAW.lastIndex = 0;
          var brm;
          while ((brm = RE_BASIC_RAW.exec(httpRaw)) !== null) {
            if (brm[1] && !seenBasic[brm[1]]) {
              seenBasic[brm[1]] = true;
              foundBasicTokens.push(brm[1]);
            }
          }
        }

        if (foundBasicTokens.length > 0) {
          if (!hasOwn(basicAuthByPair, httpPair)) {
            basicAuthByPair[httpPair] = {
              src: srcIp,
              dst: dstIp,
              port: dstPort,
              host: (httpMeta && httpMeta.host) || "",
              paths: [],
              seenPaths: Object.create(null),
              samples: [],
              seenSamples: Object.create(null),
              packets: []
            };
          }
          var baRec = basicAuthByPair[httpPair];
          baRec.packets.push(no);
          if (httpMeta && httpMeta.host && !baRec.host) {
            baRec.host = httpMeta.host;
          }
          if (httpMeta && httpMeta.path) {
            pushUniqueLimited(baRec.paths, baRec.seenPaths, httpMeta.path, 3);
          }
          for (var bt = 0; bt < foundBasicTokens.length; bt++) {
            var bTok = foundBasicTokens[bt];
            var decoded = safeDecodeBase64(bTok);
            var sampleText = decoded !== null ? decoded + " (Base64: " + bTok + ")" : "Base64: " + bTok;
            pushUniqueLimited(baRec.samples, baRec.seenSamples, sampleText, 4);
          }
        }

        // 5B. HTTP Bearer Token
        var foundBearers = [];
        var seenBearer = Object.create(null);
        if (httpMeta && httpMeta.authorization) {
          var brh = String(httpMeta.authorization).match(RE_BEARER_VAL);
          if (brh && brh[1] && !seenBearer[brh[1]]) {
            seenBearer[brh[1]] = true;
            foundBearers.push(brh[1]);
          }
        }
        if (httpRaw) {
          RE_BEARER_RAW.lastIndex = 0;
          var brx;
          while ((brx = RE_BEARER_RAW.exec(httpRaw)) !== null) {
            if (brx[1] && !seenBearer[brx[1]]) {
              seenBearer[brx[1]] = true;
              foundBearers.push(brx[1]);
            }
          }
        }
        if (foundBearers.length > 0) {
          if (!hasOwn(bearerByPair, httpPair)) {
            bearerByPair[httpPair] = {
              src: srcIp,
              dst: dstIp,
              port: dstPort,
              host: (httpMeta && httpMeta.host) || "",
              tokens: [],
              seenTokens: Object.create(null),
              packets: []
            };
          }
          var bearRec = bearerByPair[httpPair];
          bearRec.packets.push(no);
          for (var bk = 0; bk < foundBearers.length; bk++) {
            pushUniqueLimited(bearRec.tokens, bearRec.seenTokens, truncate(foundBearers[bk], 64), 4);
          }
        }

        // 5C. HTTP POST / URL Form Kimlik Bilgileri
        var formSources = [];
        if (httpMeta && typeof httpMeta.body === "string" && httpMeta.body) {
          formSources.push(httpMeta.body);
        }
        if (httpMeta && typeof httpMeta.path === "string" && httpMeta.path.indexOf("?") !== -1) {
          formSources.push(httpMeta.path.slice(httpMeta.path.indexOf("?") + 1));
        }
        if (httpRaw) {
          formSources.push(httpRaw);
        }

        var credPairs = [];
        var seenFormPair = Object.create(null);
        var hasPasswordKey = false;
        for (var fsIdx = 0; fsIdx < formSources.length; fsIdx++) {
          RE_FORM_CRED.lastIndex = 0;
          var fm;
          while ((fm = RE_FORM_CRED.exec(formSources[fsIdx])) !== null) {
            var k = String(fm[1] || "").trim();
            var v = safeDecodeUri(fm[2] || "").trim();
            if (!k || !v) {
              continue;
            }
            var pairStr = k.toLowerCase() + "=" + v;
            if (!seenFormPair[pairStr]) {
              seenFormPair[pairStr] = true;
              credPairs.push(k + "=" + truncate(v, 48));
              if (hasOwn(SENSITIVE_FORM_KEYS, k.toLowerCase())) {
                hasPasswordKey = true;
              }
            }
          }
        }

        if (credPairs.length > 0 && hasPasswordKey) {
          if (!hasOwn(formCredByPair, httpPair)) {
            formCredByPair[httpPair] = {
              src: srcIp,
              dst: dstIp,
              port: dstPort,
              host: (httpMeta && httpMeta.host) || "",
              paths: [],
              seenPaths: Object.create(null),
              samples: [],
              seenSamples: Object.create(null),
              packets: []
            };
          }
          var fcRec = formCredByPair[httpPair];
          fcRec.packets.push(no);
          if (httpMeta && httpMeta.host && !fcRec.host) {
            fcRec.host = httpMeta.host;
          }
          if (httpMeta && httpMeta.path) {
            pushUniqueLimited(fcRec.paths, fcRec.seenPaths, httpMeta.path, 3);
          }
          pushUniqueLimited(fcRec.samples, fcRec.seenSamples, credPairs.join(" & "), 4);
        }

        // 5D. Şüpheli Web Saldırı İmzaları (SQLi / XSS / Traversal / CmdInj)
        if (httpMeta && httpMeta.isRequest) {
          var inspectTarget =
            safeDecodeUri(httpMeta.path || "") + "\n" + safeDecodeUri(httpMeta.body || "");
          for (var wa = 0; wa < WEB_ATTACK_PATTERNS.length; wa++) {
            var pat = WEB_ATTACK_PATTERNS[wa];
            if (pat.regex.test(inspectTarget)) {
              var waKey = pat.label + "|" + srcIp + "->" + dstIp;
              if (!hasOwn(webAttackByPair, waKey)) {
                webAttackByPair[waKey] = {
                  attackType: pat.label,
                  src: srcIp,
                  dst: dstIp,
                  port: dstPort,
                  samples: [],
                  seenSamples: Object.create(null),
                  packets: []
                };
              }
              var waRec = webAttackByPair[waKey];
              waRec.packets.push(no);
              pushUniqueLimited(
                waRec.samples,
                waRec.seenSamples,
                truncate((httpMeta.method || "GET") + " " + (httpMeta.path || "/"), 90),
                4
              );
            }
          }
        }
      }

      // ------------------------------------------------------------------
      // 6. Şifresiz FTP Kimlik Bilgisi Sızıntısı
      // ------------------------------------------------------------------
      if (proto === "FTP" || srcPort === 21 || dstPort === 21) {
        var ftpClientIp = dstPort === 21 ? srcIp : srcPort === 21 ? dstIp : srcIp;
        var ftpServerIp = dstPort === 21 ? dstIp : srcPort === 21 ? srcIp : dstIp;
        var ftpKey = ftpClientIp + "->" + ftpServerIp;
        var ftpHit = null;

        if (meta.ftp && meta.ftp.command) {
          var fCmd = String(meta.ftp.command).toUpperCase();
          var fArg = String(meta.ftp.arg || "").trim();
          if ((fCmd === "USER" || fCmd === "PASS" || fCmd === "RETR" || fCmd === "STOR") && fArg) {
            ftpHit = { cmd: fCmd, arg: fArg };
          }
        } else if (payloadText) {
          var fLines = payloadText.split(/\r?\n/);
          for (var fl = 0; fl < fLines.length; fl++) {
            var fline = fLines[fl].trim();
            var um = fline.match(RE_FTP_USER);
            var pm = fline.match(RE_FTP_PASS);
            var rm = fline.match(RE_FTP_FILE);
            if (um) {
              ftpHit = { cmd: "USER", arg: um[1].trim() };
              break;
            }
            if (pm) {
              ftpHit = { cmd: "PASS", arg: pm[1].trim() };
              break;
            }
            if (rm) {
              ftpHit = { cmd: rm[1].toUpperCase(), arg: rm[2].trim() };
              break;
            }
          }
        }

        if (ftpHit && ftpClientIp && ftpServerIp) {
          if (!hasOwn(ftpByPair, ftpKey)) {
            ftpByPair[ftpKey] = {
              client: ftpClientIp,
              server: ftpServerIp,
              users: [],
              seenUsers: Object.create(null),
              passes: [],
              seenPasses: Object.create(null),
              files: [],
              seenFiles: Object.create(null),
              packets: []
            };
          }
          var fRec = ftpByPair[ftpKey];
          fRec.packets.push(no);
          if (ftpHit.cmd === "USER") {
            pushUniqueLimited(fRec.users, fRec.seenUsers, ftpHit.arg, 3);
          } else if (ftpHit.cmd === "PASS") {
            pushUniqueLimited(fRec.passes, fRec.seenPasses, ftpHit.arg, 3);
          } else if (ftpHit.cmd === "RETR" || ftpHit.cmd === "STOR") {
            pushUniqueLimited(fRec.files, fRec.seenFiles, ftpHit.cmd + " " + ftpHit.arg, 3);
          }
        }
      }

      // ------------------------------------------------------------------
      // 7. Şifresiz Telnet Oturumu (Port 23, veri içeren paketler)
      // ------------------------------------------------------------------
      if ((proto === "TELNET" || srcPort === 23 || dstPort === 23) && payloadText) {
        var telClean = normalizeTelnetText(payloadText);
        if (telClean && /[A-Za-z0-9]/.test(telClean)) {
          var telClient = dstPort === 23 ? srcIp : dstIp;
          var telServer = dstPort === 23 ? dstIp : srcIp;
          var telKey = telClient + "->" + telServer;
          if (!hasOwn(telnetByPair, telKey)) {
            telnetByPair[telKey] = {
              client: telClient,
              server: telServer,
              samples: [],
              seenSamples: Object.create(null),
              packets: []
            };
          }
          var tRec = telnetByPair[telKey];
          tRec.packets.push(no);
          pushUniqueLimited(tRec.samples, tRec.seenSamples, truncate(telClean, 72), 4);
        }
      }
    }

    /* ----------------------------------------------------------------------
       Toplanan İstatistiklerden Uyarı Kartlarını Oluştur
       ---------------------------------------------------------------------- */

    var key;

    // 1. ARP Spoofing uyarıları
    for (key in arpByIp) {
      if (!hasOwn(arpByIp, key)) continue;
      var a = arpByIp[key];
      if (a.macOrder.length >= 2) {
        var macDetails = [];
        for (var mi = 0; mi < a.macOrder.length; mi++) {
          var mAddr = a.macOrder[mi];
          macDetails.push(mAddr + " (" + a.macs[mAddr].count + " yanıt)");
        }
        alerts.push({
          id: nextId("ARP_SPOOF"),
          severity: "kritik",
          title: "ARP Spoofing / Önbellek Zehirlenmesi Şüphesi (" + a.ip + ")",
          mitre: "T1557.002 - ARP Önbellek Zehirlenmesi",
          description:
            a.ip +
            " IP adresi için ağ üzerinde birden fazla farklı MAC adresinden ARP yanıtı (Reply) alındı. Bu durum genellikle ortadaki adam (MitM) saldırısına veya hatalı IP yapılandırmasına işaret eder.",
          evidence: [
            "Çakışan IP Adresi: " + a.ip,
            "Görülen MAC Adresleri: " + macDetails.join(" | "),
            "Toplam ARP Yanıtı: " + a.packets.length + " paket"
          ],
          recommendation:
            "Yönetilen switchlerde Dynamic ARP Inspection (DAI) ve DHCP Snooping özelliklerini etkinleştirin. Şüpheli MAC adresine sahip portu ağdan izole edip ARP tablosunu doğrulayın.",
          relatedPackets: normalizeRelatedPackets(a.packets)
        });
      }
    }

    // 2. TCP SYN Port Taraması uyarıları
    for (key in synByPair) {
      if (!hasOwn(synByPair, key)) continue;
      var s = synByPair[key];
      if (s.portList.length >= 8) {
        s.portList.sort(function (x, y) {
          return x - y;
        });
        var criticalHits = [];
        for (var pi = 0; pi < s.portList.length; pi++) {
          var prt = s.portList[pi];
          if (hasOwn(CRITICAL_PORTS, prt)) {
            criticalHits.push(prt + " (" + CRITICAL_PORTS[prt] + ")");
          }
        }
        var scanSev = s.portList.length >= 15 ? "kritik" : "yuksek";
        var evidenceSyn = [
          "Kaynak IP: " + s.src,
          "Hedef IP: " + s.dst,
          "Taranan Farklı Port Sayısı: " + s.portList.length + " (" + s.count + " SYN paketi)",
          "Hedeflenen Portlar: " + s.portList.slice(0, 20).join(", ") + (s.portList.length > 20 ? "..." : "")
        ];
        if (criticalHits.length > 0) {
          evidenceSyn.push("Kritik Servis Portları: " + criticalHits.join(", "));
        }
        alerts.push({
          id: nextId("SYN_SCAN"),
          severity: scanSev,
          title: "TCP SYN Port Taraması Tespit Edildi (" + s.src + " → " + s.dst + ")",
          mitre: "T1046 - Ağ Servis Keşfi",
          description:
            s.src +
            " adresinden " +
            s.dst +
            " hedefine kısa sürede " +
            s.portList.length +
            " farklı porta yalnızca SYN bayraklı bağlantı denemesi yapıldı. Bu davranış klasik yarı-açık (half-open) keşif taramasıyla örtüşür.",
          evidence: evidenceSyn,
          recommendation:
            "Kaynak IP'yi güvenlik duvarı/IPS üzerinde engelleyin veya hız sınırlaması uygulayın. Hedefte gereksiz açık servis portlarını kapatın ve SYN çerezleri (SYN cookies) gibi korumaları gözden geçirin.",
          relatedPackets: normalizeRelatedPackets(s.packets)
        });
      }
    }

    // 3. TCP SYN Flood uyarıları (tek porta yoğun SYN)
    for (key in synFloodByTarget) {
      if (!hasOwn(synFloodByTarget, key)) continue;
      var sf = synFloodByTarget[key];
      if (sf.count >= 25) {
        alerts.push({
          id: nextId("SYN_FLOOD"),
          severity: "kritik",
          title: "Olası TCP SYN Flood Saldırısı (" + sf.dst + ":" + sf.port + ")",
          mitre: "T1498.001 - Doğrudan Ağ Hizmet Reddi",
          description:
            sf.src +
            " kaynağından " +
            sf.dst +
            ":" +
            sf.port +
            " noktasına " +
            sf.count +
            " adet SYN paketi gönderildi. Bu yoğunluk servis reddi (DoS) amaçlı taşkın denemesine işaret edebilir.",
          evidence: [
            "Kaynak IP: " + sf.src,
            "Hedef: " + sf.dst + ":" + sf.port,
            "Gönderilen SYN Sayısı: " + sf.count
          ],
          recommendation:
            "İşletim sisteminde TCP SYN cookies korumasını devreye alın ve güvenlik duvarında kaynak IP başına saniyelik bağlantı limiti tanımlayın.",
          relatedPackets: normalizeRelatedPackets(sf.packets)
        });
      }
    }

    // 4. Gizli TCP Taramaları (XMAS / NULL)
    for (key in stealthByPair) {
      if (!hasOwn(stealthByPair, key)) continue;
      var st = stealthByPair[key];
      if (st.count >= 5) {
        alerts.push({
          id: nextId(st.type + "_SCAN"),
          severity: "yuksek",
          title: "TCP " + st.type + " Gizli Port Taraması (" + st.src + " → " + st.dst + ")",
          mitre: "T1046 - Ağ Servis Keşfi",
          description:
            st.src +
            " adresinden anormal bayrak kombinasyonuna sahip (" +
            (st.type === "XMAS" ? "FIN + PSH + URG" : "hiçbir bayrak ayarlı değil") +
            ") " +
            st.count +
            " adet TCP paketi gönderildi.",
          evidence: [
            "Kaynak → Hedef: " + st.src + " → " + st.dst,
            "Paket Sayısı: " + st.count,
            "Hedeflenen Portlar: " + st.portList.slice(0, 16).join(", ")
          ],
          recommendation:
            "Durum bilgili (stateful) güvenlik duvarında geçersiz bayraklı TCP paketlerini düşürün ve kaynak IP'yi incelemeye alın.",
          relatedPackets: normalizeRelatedPackets(st.packets)
        });
      }
    }

    // 5. DNS Tünelleme / Yüksek Entropili Alt Alan Adları
    for (key in dnsTunnelByKey) {
      if (!hasOwn(dnsTunnelByKey, key)) continue;
      var dt = dnsTunnelByKey[key];
      var dnsSev =
        dt.count >= 3 || dt.maxEntropy >= 3.8 || dt.maxLen >= 50 ? "kritik" : "yuksek";
      alerts.push({
        id: nextId("DNS_TUNNEL"),
        severity: dnsSev,
        title: "Şüpheli DNS Tünelleme / Veri Sızdırma (" + dt.baseDomain + ")",
        mitre: "T1048.003 - Alternatif Protokol ile Veri Sızdırma",
        description:
          dt.clientIp +
          " istemcisinden " +
          dt.baseDomain +
          " alan adına olağandışı uzunlukta veya yüksek entropili " +
          dt.count +
          " DNS sorgusu tespit edildi. Kodlanmış alt alan adları DNS üzerinden veri sızdırma veya C2 iletişimi belirtisi olabilir.",
        evidence: [
          "İstemci IP → DNS Sunucu: " + dt.clientIp + " → " + dt.dnsServer,
          "Hedef Ana Alan Adı: " + dt.baseDomain,
          "Sorgu Sayısı / Tipleri: " + dt.count + " sorgu (" + dt.qtypeList.join(", ") + ")",
          "Maks. Uzunluk / Entropi: " + dt.maxLen + " karakter / " + dt.maxEntropy.toFixed(2),
          "Örnek Sorgular: " + dt.samples.join(" | ")
        ],
        recommendation:
          dt.baseDomain +
          " alan adını DNS sinkhole/güvenlik duvarı ile engelleyin. İstemci cihazda çalışan süreçleri ve dış ağ bağlantılarını EDR/antivirüs ile inceleyin.",
        relatedPackets: normalizeRelatedPackets(dt.packets)
      });
    }

    // 6. Yoğun DNS NXDOMAIN (Olası DGA / Alan Adı Taraması)
    for (key in nxDomainByClient) {
      if (!hasOwn(nxDomainByClient, key)) continue;
      var nx = nxDomainByClient[key];
      if (nx.count >= 10) {
        alerts.push({
          id: nextId("DNS_NXDOMAIN"),
          severity: "orta",
          title: "Yoğun DNS NXDOMAIN Yanıtı (" + nx.clientIp + ")",
          mitre: "T1568.002 - Alan Adı Üretim Algoritmaları (DGA)",
          description:
            nx.clientIp +
            " istemcisine kısa sürede " +
            nx.count +
            " adet bulunamayan alan adı (NXDOMAIN) yanıtı döndü. Bu durum DGA kullanan zararlı yazılım veya DNS keşif trafiğine işaret edebilir.",
          evidence: [
            "İstemci IP: " + nx.clientIp,
            "NXDOMAIN Sayısı: " + nx.count,
            "Örnek Alan Adları: " + nx.domains.join(", ")
          ],
          recommendation:
            "İlgili istemcinin DNS çözümleme günlüklerini inceleyin ve beklenmedik süreçlerin dış ağ erişimini denetleyin.",
          relatedPackets: normalizeRelatedPackets(nx.packets)
        });
      }
    }

    // 7. HTTP Basic Auth Kimlik Sızıntısı
    for (key in basicAuthByPair) {
      if (!hasOwn(basicAuthByPair, key)) continue;
      var ba = basicAuthByPair[key];
      var baEvidence = [
        "İstemci → Sunucu: " + ba.src + " → " + ba.dst + (ba.port ? ":" + ba.port : "")
      ];
      if (ba.host) {
        baEvidence.push("Host: " + ba.host);
      }
      if (ba.paths.length > 0) {
        baEvidence.push("İstek Yolu: " + ba.paths.join(", "));
      }
      baEvidence.push("Yakalanan Yetkilendirme: " + ba.samples.join(" | "));
      alerts.push({
        id: nextId("HTTP_BASIC_AUTH"),
        severity: "kritik",
        title: "Şifresiz HTTP Basic Auth Kimlik Sızıntısı",
        mitre: "T1040 - Ağ Trafiği Dinleme (Credential Sniffing)",
        description:
          "Şifrelenmemiş HTTP bağlantısı üzerinden Base64 kodlu Basic Auth kimlik bilgisi gönderildiği tespit edildi. Base64 şifreleme değildir ve ağ trafiğini gören herkes tarafından anında çözümlenebilir.",
        evidence: baEvidence,
        recommendation:
          "İfşa olan parolaları hemen değiştirin ve ilgili yönetim panelini zorunlu HTTPS (TLS 1.2+) arkasına taşıyın. Mümkünse Basic Auth yerine OAuth2/OIDC veya MFA destekli oturum yöntemi kullanın.",
        relatedPackets: normalizeRelatedPackets(ba.packets)
      });
    }

    // 8. HTTP Bearer Token İfşası
    for (key in bearerByPair) {
      if (!hasOwn(bearerByPair, key)) continue;
      var br = bearerByPair[key];
      alerts.push({
        id: nextId("HTTP_BEARER"),
        severity: "kritik",
        title: "Şifresiz HTTP Üzerinden Bearer Token İfşası",
        mitre: "T1528 - Uygulama Erişim Belirteci Çalma",
        description:
          "Düz metin HTTP trafiğinde yetkilendirme belirteci (Bearer Token) yakalandı. Bu belirteç ele geçirilirse oturum taklidi için kullanılabilir.",
        evidence: [
          "İstemci → Sunucu: " + br.src + " → " + br.dst + (br.port ? ":" + br.port : ""),
          "Yakalanan Belirteç: " + br.tokens.join(" | ")
        ],
        recommendation:
          "Etkilenen erişim belirteçlerini (token) derhal iptal edip yenileyin ve tüm API çağrılarını HTTPS üzerinden zorunlu hale getirin.",
        relatedPackets: normalizeRelatedPackets(br.packets)
      });
    }

    // 9. HTTP Form Parola Sızıntısı
    for (key in formCredByPair) {
      if (!hasOwn(formCredByPair, key)) continue;
      var fc = formCredByPair[key];
      var fcEvidence = [
        "İstemci → Sunucu: " + fc.src + " → " + fc.dst + (fc.port ? ":" + fc.port : "")
      ];
      if (fc.host) {
        fcEvidence.push("Host: " + fc.host);
      }
      if (fc.paths.length > 0) {
        fcEvidence.push("Hedef Yol: " + fc.paths.join(", "));
      }
      fcEvidence.push("Yakalanan Parametreler: " + fc.samples.join(" | "));
      alerts.push({
        id: nextId("HTTP_FORM_CRED"),
        severity: "kritik",
        title: "Şifresiz HTTP Form / URL Parola Sızıntısı",
        mitre: "T1552.001 - Ağ Trafiğinde Şifresiz Kimlik Bilgileri",
        description:
          "HTTP isteği gövdesinde veya URL sorgusunda şifrelenmemiş kullanıcı adı/parola parametreleri gönderildi. Bu veriler ağ dinleme (sniffing) saldırılarıyla doğrudan okunabilir.",
        evidence: fcEvidence,
        recommendation:
          "Sızan kullanıcı parolalarını derhal sıfırlayın, giriş formlarını HTTPS/HSTS ile şifreleyin ve parola gibi hassas verileri kesinlikle GET/URL parametresi olarak taşımayın.",
        relatedPackets: normalizeRelatedPackets(fc.packets)
      });
    }

    // 10. Şifresiz FTP Oturumu / Parola Sızıntısı
    for (key in ftpByPair) {
      if (!hasOwn(ftpByPair, key)) continue;
      var f = ftpByPair[key];
      if (f.users.length === 0 && f.passes.length === 0) {
        continue;
      }
      var ftpEvidence = ["İstemci → FTP Sunucu: " + f.client + " → " + f.server + ":21"];
      if (f.users.length > 0) {
        ftpEvidence.push("Kullanıcı Adı (USER): " + f.users.join(", "));
      }
      if (f.passes.length > 0) {
        ftpEvidence.push("Parola (PASS): " + f.passes.join(", "));
      }
      if (f.files.length > 0) {
        ftpEvidence.push("Aktarılan Dosya İşlemleri: " + f.files.join(", "));
      }
      alerts.push({
        id: nextId("FTP_CLEARTEXT"),
        severity: f.passes.length > 0 ? "kritik" : "yuksek",
        title: "Şifresiz FTP Kimlik Bilgisi İfşası (" + f.server + ":21)",
        mitre: "T1040 - Ağ Trafiği Dinleme (Credential Sniffing)",
        description:
          "Klasik FTP (Port 21) protokolü tüm komut, parola ve dosya içeriklerini düz metin olarak iletir. Trafik içinde açık kimlik bilgileri yakalandı.",
        evidence: ftpEvidence,
        recommendation:
          "Açığa çıkan FTP hesabının parolasını değiştirin ve düz FTP yerine şifreli SFTP (SSH) veya FTPS (TLS) kullanımına geçin.",
        relatedPackets: normalizeRelatedPackets(f.packets)
      });
    }

    // 11. Şifresiz Telnet Oturumu
    for (key in telnetByPair) {
      if (!hasOwn(telnetByPair, key)) continue;
      var tel = telnetByPair[key];
      alerts.push({
        id: nextId("TELNET_CLEARTEXT"),
        severity: "yuksek",
        title: "Şifresiz Telnet Uzak Terminal Trafiği (" + tel.server + ":23)",
        mitre: "T1021 - Uzak Servisler (Şifresiz Yönetim)",
        description:
          tel.client +
          " ile " +
          tel.server +
          " arasında güvensiz Telnet (Port 23) veri trafiği tespit edildi. Girilen komut ve parolalar ağ üzerinde açık olarak okunabilir.",
        evidence: [
          "İstemci → Sunucu: " + tel.client + " → " + tel.server + ":23",
          "Paket Sayısı: " + tel.packets.length,
          "Örnek İçerik: " + tel.samples.join(" | ")
        ],
        recommendation:
          "Telnet servisini devre dışı bırakın ve uzak yönetim erişimlerini yalnızca SSH (Port 22) üzerinden anahtar tabanlı doğrulamayla yürütün.",
        relatedPackets: normalizeRelatedPackets(tel.packets)
      });
    }

    // 12. Web Uygulama Saldırı İmzaları
    for (key in webAttackByPair) {
      if (!hasOwn(webAttackByPair, key)) continue;
      var waItem = webAttackByPair[key];
      alerts.push({
        id: nextId("WEB_ATTACK"),
        severity: "kritik",
        title: "Şüpheli Web Saldırısı: " + waItem.attackType,
        mitre: "T1190 - Dışa Açık Uygulama İstismarı",
        description:
          waItem.src +
          " kaynağından " +
          waItem.dst +
          " hedefine gönderilen HTTP isteğinde " +
          waItem.attackType +
          " ile eşleşen şüpheli desenler tespit edildi.",
        evidence: [
          "Kaynak → Hedef: " + waItem.src + " → " + waItem.dst + (waItem.port ? ":" + waItem.port : ""),
          "İstek Sayısı: " + waItem.packets.length,
          "Örnek İstekler: " + waItem.samples.join(" | ")
        ],
        recommendation:
          "WAF kurallarını sıkılaştırın, uygulama tarafında girdi doğrulaması/parametreli sorgular kullanın ve ilgili sunucu erişim günlüklerini kontrol edin.",
        relatedPackets: normalizeRelatedPackets(waItem.packets)
      });
    }

    // 13. ICMP Keşif Taraması / Flood
    for (key in icmpEchoBySrc) {
      if (!hasOwn(icmpEchoBySrc, key)) continue;
      var ic = icmpEchoBySrc[key];
      if (ic.dstCount >= 5 && ic.count >= 5) {
        alerts.push({
          id: nextId("ICMP_SWEEP"),
          severity: "orta",
          title: "ICMP Ping Taraması (Host Discovery) Şüphesi (" + ic.src + ")",
          mitre: "T1018 - Uzak Sistem Keşfi",
          description:
            ic.src +
            " adresinden " +
            ic.dstCount +
            " farklı hedefe toplam " +
            ic.count +
            " adet ICMP Echo Request gönderildi.",
          evidence: [
            "Kaynak IP: " + ic.src,
            "Farklı Hedef Sayısı: " + ic.dstCount,
            "Toplam Echo İsteği: " + ic.count
          ],
          recommendation:
            "Ağ içi keşif trafiğinin yetkili bir izleme/yönetim aracına ait olup olmadığını doğrulayın; değilse kaynak cihazı inceleyin.",
          relatedPackets: normalizeRelatedPackets(ic.packets)
        });
      } else if (ic.count >= 20) {
        alerts.push({
          id: nextId("ICMP_FLOOD"),
          severity: "yuksek",
          title: "Yoğun ICMP Echo Trafiği / Olası Flood (" + ic.src + ")",
          mitre: "T1498.001 - Doğrudan Ağ Hizmet Reddi",
          description:
            ic.src +
            " adresinden olağandışı sayıda (" +
            ic.count +
            ") ICMP Echo Request paketi gönderildi.",
          evidence: [
            "Kaynak IP: " + ic.src,
            "Toplam Echo İsteği: " + ic.count
          ],
          recommendation:
            "Güvenlik duvarı ve yönlendiricilerde ICMP hız sınırlaması (rate limit) uygulayın.",
          relatedPackets: normalizeRelatedPackets(ic.packets)
        });
      }
    }

    // 14. Yoğun TCP RST Anomalisi
    for (key in rstBySrc) {
      if (!hasOwn(rstBySrc, key)) continue;
      var r = rstBySrc[key];
      if (r.count >= 15) {
        alerts.push({
          id: nextId("RST_STORM"),
          severity: "orta",
          title: "Yoğun TCP RST Paket Anomalisi (" + r.src + ")",
          mitre: "T1046 - Ağ Servis Keşfi",
          description:
            r.src +
            " kaynağından " +
            r.count +
            " adet TCP RST paketi üretildi. Bu durum port taraması yanıtı, güvenlik duvarı müdahalesi veya bağlantı sıfırlama (reset) saldırısına işaret edebilir.",
          evidence: [
            "Kaynak IP: " + r.src,
            "RST Paket Sayısı: " + r.count,
            "Etkilenen Hedef Sayısı: " + r.dstCount
          ],
          recommendation:
            "RST paketlerinin eşleştiği port taraması veya uygulama çökmelerini paket zaman çizelgesinden doğrulayın.",
          relatedPackets: normalizeRelatedPackets(r.packets)
        });
      }
    }

    // Önem derecesine göre sırala: kritik -> yuksek -> orta
    alerts.sort(function (a, b) {
      var rankA = hasOwn(SEVERITY_ORDER, a.severity) ? SEVERITY_ORDER[a.severity] : 9;
      var rankB = hasOwn(SEVERITY_ORDER, b.severity) ? SEVERITY_ORDER[b.severity] : 9;
      if (rankA !== rankB) {
        return rankA - rankB;
      }
      var firstA = a.relatedPackets && a.relatedPackets.length > 0 ? a.relatedPackets[0] : 0;
      var firstB = b.relatedPackets && b.relatedPackets.length > 0 ? b.relatedPackets[0] : 0;
      return firstA - firstB;
    });

    return alerts;
  }

  /* ------------------------------------------------------------------------
     KPI, Boş Durum ve Kart Çizim Fonksiyonları
     ------------------------------------------------------------------------ */

  function updateAlertsKpi(count) {
    var kpiEl = getEl("kpi-alerts");
    if (kpiEl) {
      kpiEl.textContent = String(count || 0);
    }
  }

  function renderEmptyState(container, title, description, isClean) {
    if (!container) {
      return;
    }
    var iconStroke = isClean ? "#00ff9d" : "currentColor";
    var cleanClass = isClean ? " anomaly-empty-clean" : "";
    container.innerHTML =
      '<div class="empty-state anomaly-empty' +
      cleanClass +
      '">' +
      '<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="' +
      iconStroke +
      '" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>' +
      '<polyline points="9 12 11 14 15 10"></polyline>' +
      "</svg>" +
      "<strong>" +
      escapeHtml(title) +
      "</strong>" +
      "<span>" +
      escapeHtml(description) +
      "</span>" +
      "</div>";
  }

  function jumpToPacket(packetNo) {
    var num = parseInt(packetNo, 10);
    if (!isFinite(num) || num <= 0) {
      return;
    }

    var packetsTabBtn = document.querySelector('.tab-btn[data-tab="packets"]');
    if (packetsTabBtn && typeof packetsTabBtn.click === "function") {
      packetsTabBtn.click();
    }

    var selector = '#packet-table-body tr[data-no="' + num + '"]';
    var row = document.querySelector(selector);

    if (!row) {
      var filterInput = getEl("packet-filter-input");
      var allChip = document.querySelector('.filter-chip[data-filter=""]');
      if (filterInput && filterInput.value !== "") {
        filterInput.value = "";
        if (App.state) {
          App.state.searchQuery = "";
        }
      }
      if (allChip && typeof allChip.click === "function") {
        allChip.click();
      } else if (typeof App.applyFilters === "function") {
        if (App.state) {
          App.state.activeProtocol = "ALL";
        }
        App.applyFilters();
      }
      row = document.querySelector(selector);
    }

    if (row) {
      row.click();
      if (typeof row.scrollIntoView === "function") {
        try {
          row.scrollIntoView({ behavior: "smooth", block: "center" });
        } catch (_err) {
          row.scrollIntoView();
        }
      }
    }
  }

  function bindJumpDelegation() {
    var container = getEl("anomaly-list");
    if (!container || container.dataset.jumpBound === "true") {
      return;
    }
    container.dataset.jumpBound = "true";
    container.addEventListener("click", function (e) {
      var target = e.target;
      if (!target || typeof target.closest !== "function") {
        return;
      }
      var btn = target.closest(".pkt-jump-btn");
      if (!btn) {
        return;
      }
      var pktNo = btn.getAttribute("data-no");
      if (pktNo) {
        jumpToPacket(pktNo);
      }
    });
  }

  function render(alerts) {
    bindJumpDelegation();

    var container = getEl("anomaly-list");
    var list = Array.isArray(alerts) ? alerts : [];
    updateAlertsKpi(list.length);

    if (!container) {
      return;
    }

    if (list.length === 0) {
      var hasLoadedPackets =
        App.state && Array.isArray(App.state.packets) && App.state.packets.length > 0;
      if (hasLoadedPackets) {
        renderEmptyState(container, EMPTY_CLEAN_TITLE, EMPTY_CLEAN_DESC, true);
      } else {
        renderEmptyState(container, EMPTY_DEFAULT_TITLE, EMPTY_DEFAULT_DESC, false);
      }
      return;
    }

    var cardsHtml = [];
    for (var i = 0; i < list.length; i++) {
      var alert = list[i] || {};
      var sev = hasOwn(SEVERITY_LABELS, alert.severity) ? alert.severity : "orta";
      var sevLabel = SEVERITY_LABELS[sev];
      var evidenceArr = Array.isArray(alert.evidence) ? alert.evidence : [];
      var relatedArr = normalizeRelatedPackets(alert.relatedPackets);

      var evidenceHtml = "";
      if (evidenceArr.length > 0) {
        var evItems = [];
        for (var j = 0; j < evidenceArr.length; j++) {
          evItems.push("<li>" + escapeHtml(evidenceArr[j]) + "</li>");
        }
        evidenceHtml =
          '<div class="anomaly-evidence">' +
            '<span class="anomaly-section-label">Kanıtlar</span>' +
            '<ul class="anomaly-evidence-list">' +
              evItems.join("") +
            "</ul>" +
          "</div>";
      }

      var packetsHtml = "";
      if (relatedArr.length > 0) {
        var pktBtns = [];
        for (var k = 0; k < relatedArr.length; k++) {
          var pNo = relatedArr[k];
          pktBtns.push(
            '<button type="button" class="pkt-jump-btn" data-no="' +
              pNo +
              '">#' +
              pNo +
              "</button>"
          );
        }
        packetsHtml =
          '<div class="anomaly-packets">' +
            '<span class="anomaly-section-label">İlgili Paketler:</span>' +
            '<div class="anomaly-packet-chips">' +
              pktBtns.join("") +
            "</div>" +
          "</div>";
      }

      cardsHtml.push(
        '<article class="anomaly-card severity-' +
          sev +
          '" data-alert-id="' +
          escapeHtml(alert.id || "") +
          '">' +
          '<header class="anomaly-header">' +
            '<div class="anomaly-title-group">' +
              '<span class="anomaly-severity-badge sev-' +
                sev +
                '">' +
                escapeHtml(sevLabel) +
              "</span>" +
              '<h3 class="anomaly-title">' +
                escapeHtml(alert.title || "Güvenlik Anomalisi") +
              "</h3>" +
            "</div>" +
            '<span class="anomaly-mitre">' +
              escapeHtml(alert.mitre || "MITRE ATT&CK") +
            "</span>" +
          "</header>" +
          '<div class="anomaly-body">' +
            '<p class="anomaly-desc">' +
              escapeHtml(alert.description || "") +
            "</p>" +
            evidenceHtml +
            '<div class="anomaly-rec">' +
              '<span class="anomaly-section-label">Çözüm Önerisi:</span> ' +
              escapeHtml(alert.recommendation || "") +
            "</div>" +
          "</div>" +
          (packetsHtml ? '<footer class="anomaly-footer">' + packetsHtml + "</footer>" : "") +
        "</article>"
      );
    }

    container.innerHTML = cardsHtml.join("");
  }

  function clear() {
    updateAlertsKpi(0);
    renderEmptyState(getEl("anomaly-list"), EMPTY_DEFAULT_TITLE, EMPTY_DEFAULT_DESC, false);
  }

  /* ------------------------------------------------------------------------
     Olay Entegrasyonu
     ------------------------------------------------------------------------ */

  document.addEventListener("pcap:loaded", function (e) {
    var packets = e && e.detail && Array.isArray(e.detail.packets) ? e.detail.packets : [];
    var alerts = detect(packets);

    App.state = App.state || {};
    App.state.anomalies = alerts;

    render(alerts);
  });

  document.addEventListener("pcap:reset", function () {
    if (App.state) {
      App.state.anomalies = [];
    }
    clear();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindJumpDelegation);
  } else {
    bindJumpDelegation();
  }

  App.Anomalies = {
    detect: detect,
    render: render,
    clear: clear
  };
})();