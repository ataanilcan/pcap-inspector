/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — Trafik İstatistikleri Modülü
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};
  var App = window.PcapInspector;

  var TOP_LIMIT = 8;
  var EMPTY_DEFAULT_MSG = "Analiz için önce bir PCAP dosyası yükleyin";

  var SERVICE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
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

  /* ------------------------------------------------------------------------
     Yardımcı Fonksiyonlar
     ------------------------------------------------------------------------ */

  function getEl(id) {
    return document.getElementById(id);
  }

  function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

  function sanitizeSlug(value) {
    return (
      String(value || "other")
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "") || "other"
    );
  }

  function formatBytes(bytes) {
    if (App.formatBytes && typeof App.formatBytes === "function") {
      return App.formatBytes(bytes);
    }
    if (!Number.isFinite(bytes) || bytes <= 0) {
      return "0 B";
    }
    var units = ["B", "KB", "MB", "GB", "TB"];
    var idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    var val = bytes / Math.pow(1024, idx);
    return (idx === 0 ? val.toFixed(0) : val.toFixed(2)) + " " + units[idx];
  }

  function formatPercent(value) {
    if (!Number.isFinite(value) || value <= 0) {
      return "0.0";
    }
    return value.toFixed(1);
  }

  function clampBarWidth(value) {
    if (!Number.isFinite(value) || value <= 0) {
      return "0%";
    }
    if (value >= 100) {
      return "100%";
    }
    return value.toFixed(2) + "%";
  }

  function getPacketLength(pkt) {
    if (pkt && typeof pkt.origLen === "number" && isFinite(pkt.origLen) && pkt.origLen >= 0) {
      return pkt.origLen;
    }
    if (pkt && typeof pkt.inclLen === "number" && isFinite(pkt.inclLen) && pkt.inclLen >= 0) {
      return pkt.inclLen;
    }
    return 0;
  }

  function isValidIp(ip) {
    if (ip === null || ip === undefined) {
      return false;
    }
    var val = String(ip).trim();
    return val !== "" && val !== "-" && val !== "—";
  }

  function isValidPort(port) {
    return typeof port === "number" && isFinite(port) && Math.floor(port) === port && port > 0 && port <= 65535;
  }

  function isKnownServicePort(port) {
    return port <= 1024 || hasOwn(SERVICE_PORTS, port);
  }

  function getServiceName(port) {
    if (hasOwn(SERVICE_PORTS, port)) {
      return SERVICE_PORTS[port];
    }
    return port <= 1024 ? "Sistem" : "Diğer";
  }

  function createEmptyState(message) {
    var div = document.createElement("div");
    div.className = "empty-state-sm";
    div.textContent = message || EMPTY_DEFAULT_MSG;
    return div;
  }

  function ensureIpEntry(map, ip) {
    if (!hasOwn(map, ip)) {
      map[ip] = {
        ip: ip,
        sentPackets: 0,
        sentBytes: 0,
        recvPackets: 0,
        recvBytes: 0,
        totalPackets: 0,
        totalBytes: 0
      };
    }
    return map[ip];
  }

  function ensurePortEntry(map, port) {
    var key = String(port);
    if (!hasOwn(map, key)) {
      map[key] = {
        port: port,
        service: getServiceName(port),
        count: 0,
        bytes: 0
      };
    }
    return map[key];
  }

  /* ------------------------------------------------------------------------
     Analiz Motoru: analyze(packets)
     ------------------------------------------------------------------------ */

  function analyze(packets) {
    var list = Array.isArray(packets) ? packets : [];
    var totalPackets = list.length;
    var totalBytes = 0;

    var protoMap = Object.create(null);
    var ipMap = Object.create(null);
    var knownDstPortMap = Object.create(null);
    var allDstPortMap = Object.create(null);

    for (var i = 0; i < list.length; i++) {
      var pkt = list[i];
      if (!pkt) {
        continue;
      }

      var len = getPacketLength(pkt);
      totalBytes += len;

      // 1. Protokol Dağılımı
      var proto = String(pkt.protocol || "OTHER").trim().toUpperCase() || "OTHER";
      if (!hasOwn(protoMap, proto)) {
        protoMap[proto] = {
          protocol: proto,
          count: 0,
          bytes: 0
        };
      }
      protoMap[proto].count += 1;
      protoMap[proto].bytes += len;

      // 2. En Aktif IP'ler (Top Talkers)
      var srcValid = isValidIp(pkt.srcIp);
      var dstValid = isValidIp(pkt.dstIp);
      if (srcValid) {
        var srcEntry = ensureIpEntry(ipMap, String(pkt.srcIp).trim());
        srcEntry.sentPackets += 1;
        srcEntry.sentBytes += len;
        srcEntry.totalPackets += 1;
        srcEntry.totalBytes += len;
      }
      if (dstValid) {
        var dstEntry = ensureIpEntry(ipMap, String(pkt.dstIp).trim());
        dstEntry.recvPackets += 1;
        dstEntry.recvBytes += len;
        dstEntry.totalPackets += 1;
        dstEntry.totalBytes += len;
      }

      // 3. En Çok Kullanılan Portlar (öncelik: bilinen/sistem dstPort, yoksa tüm dstPort)
      if (isValidPort(pkt.dstPort)) {
        var allPortItem = ensurePortEntry(allDstPortMap, pkt.dstPort);
        allPortItem.count += 1;
        allPortItem.bytes += len;

        if (isKnownServicePort(pkt.dstPort)) {
          var knownPortItem = ensurePortEntry(knownDstPortMap, pkt.dstPort);
          knownPortItem.count += 1;
          knownPortItem.bytes += len;
        }
      }
    }

    // Protokolleri sırala ve yüzdeleri hesapla
    var protocols = [];
    var protoKey;
    for (protoKey in protoMap) {
      if (hasOwn(protoMap, protoKey)) {
        var pItem = protoMap[protoKey];
        protocols.push({
          protocol: pItem.protocol,
          count: pItem.count,
          bytes: pItem.bytes,
          percent: totalPackets > 0 ? (pItem.count / totalPackets) * 100 : 0
        });
      }
    }
    protocols.sort(function (a, b) {
      if (b.count !== a.count) {
        return b.count - a.count;
      }
      return b.bytes - a.bytes;
    });

    // IP'leri sırala ve ilk 8'i al
    var allIps = [];
    var ipKey;
    for (ipKey in ipMap) {
      if (hasOwn(ipMap, ipKey)) {
        allIps.push(ipMap[ipKey]);
      }
    }
    allIps.sort(function (a, b) {
      if (b.totalPackets !== a.totalPackets) {
        return b.totalPackets - a.totalPackets;
      }
      return b.totalBytes - a.totalBytes;
    });

    var topIps = allIps.slice(0, TOP_LIMIT).map(function (entry) {
      return {
        ip: entry.ip,
        sentPackets: entry.sentPackets,
        sentBytes: entry.sentBytes,
        recvPackets: entry.recvPackets,
        recvBytes: entry.recvBytes,
        totalPackets: entry.totalPackets,
        totalBytes: entry.totalBytes,
        percent: totalPackets > 0 ? (entry.totalPackets / totalPackets) * 100 : 0
      };
    });

    // Bilinen servis dstPort varsa onu, yoksa tüm dstPort kayıtlarını kullan
    var hasKnownPorts = false;
    var k;
    for (k in knownDstPortMap) {
      if (hasOwn(knownDstPortMap, k)) {
        hasKnownPorts = true;
        break;
      }
    }

    var selectedPortMap = hasKnownPorts ? knownDstPortMap : allDstPortMap;
    var portList = [];
    var totalPortPackets = 0;

    for (k in selectedPortMap) {
      if (hasOwn(selectedPortMap, k)) {
        portList.push(selectedPortMap[k]);
        totalPortPackets += selectedPortMap[k].count;
      }
    }

    portList.sort(function (a, b) {
      if (b.count !== a.count) {
        return b.count - a.count;
      }
      if (b.bytes !== a.bytes) {
        return b.bytes - a.bytes;
      }
      return a.port - b.port;
    });

    var ports = portList.slice(0, TOP_LIMIT).map(function (entry) {
      return {
        port: entry.port,
        service: entry.service,
        count: entry.count,
        bytes: entry.bytes,
        percent: totalPortPackets > 0 ? (entry.count / totalPortPackets) * 100 : 0
      };
    });

    return {
      totalPackets: totalPackets,
      totalBytes: totalBytes,
      uniqueIpCount: allIps.length,
      totalPortPackets: totalPortPackets,
      protocols: protocols,
      topIps: topIps,
      ports: ports
    };
  }

  /* ------------------------------------------------------------------------
     Arayüz Çizim Fonksiyonları: render(stats) & clear()
     ------------------------------------------------------------------------ */

  function renderProtocols(container, protocols) {
    if (!container) {
      return;
    }
    container.textContent = "";

    if (!Array.isArray(protocols) || protocols.length === 0) {
      container.appendChild(createEmptyState("Görüntülenecek protokol verisi bulunamadı"));
      return;
    }

    var fragment = document.createDocumentFragment();

    for (var i = 0; i < protocols.length; i++) {
      var item = protocols[i];
      var protoText = String(item.protocol || "OTHER");
      var slug = sanitizeSlug(protoText);
      var pctText = formatPercent(item.percent);

      var row = document.createElement("div");
      row.className = "stat-row";

      var header = document.createElement("div");
      header.className = "stat-row-header";

      var badge = document.createElement("span");
      badge.className = "proto-badge proto-" + slug;
      badge.textContent = protoText;

      var meta = document.createElement("span");
      meta.className = "stat-meta";
      meta.textContent =
        item.count + " paket • " + formatBytes(item.bytes) + " (%" + pctText + ")";

      header.appendChild(badge);
      header.appendChild(meta);

      var track = document.createElement("div");
      track.className = "stat-bar-track";

      var fill = document.createElement("div");
      fill.className = "stat-bar-fill proto-bar-" + slug;
      fill.style.width = clampBarWidth(item.percent);

      track.appendChild(fill);
      row.appendChild(header);
      row.appendChild(track);
      fragment.appendChild(row);
    }

    container.appendChild(fragment);
  }

  function renderTopIps(container, topIps) {
    if (!container) {
      return;
    }
    container.textContent = "";

    if (!Array.isArray(topIps) || topIps.length === 0) {
      container.appendChild(createEmptyState("Geçerli IP trafiği verisi bulunamadı"));
      return;
    }

    var maxPackets = 0;
    var i;
    for (i = 0; i < topIps.length; i++) {
      if (topIps[i].totalPackets > maxPackets) {
        maxPackets = topIps[i].totalPackets;
      }
    }

    var fragment = document.createDocumentFragment();

    for (i = 0; i < topIps.length; i++) {
      var item = topIps[i];
      var ratio = maxPackets > 0 ? (item.totalPackets / maxPackets) * 100 : 0;

      var row = document.createElement("div");
      row.className = "stat-row";

      var header = document.createElement("div");
      header.className = "stat-row-header";

      var ipSpan = document.createElement("span");
      ipSpan.className = "stat-ip";
      ipSpan.textContent = item.ip;

      var meta = document.createElement("span");
      meta.className = "stat-meta";
      meta.textContent =
        item.totalPackets +
        " paket (↑" +
        item.sentPackets +
        " / ↓" +
        item.recvPackets +
        ") • " +
        formatBytes(item.totalBytes);

      header.appendChild(ipSpan);
      header.appendChild(meta);

      var track = document.createElement("div");
      track.className = "stat-bar-track";

      var fill = document.createElement("div");
      fill.className = "stat-bar-fill bar-cyan";
      fill.style.width = clampBarWidth(ratio);

      track.appendChild(fill);
      row.appendChild(header);
      row.appendChild(track);
      fragment.appendChild(row);
    }

    container.appendChild(fragment);
  }

  function renderPorts(container, ports) {
    if (!container) {
      return;
    }
    container.textContent = "";

    if (!Array.isArray(ports) || ports.length === 0) {
      container.appendChild(createEmptyState("Hedef port bilgisi içeren paket bulunamadı"));
      return;
    }

    var maxCount = 0;
    var i;
    for (i = 0; i < ports.length; i++) {
      if (ports[i].count > maxCount) {
        maxCount = ports[i].count;
      }
    }

    var fragment = document.createDocumentFragment();

    for (i = 0; i < ports.length; i++) {
      var item = ports[i];
      var ratio = maxCount > 0 ? (item.count / maxCount) * 100 : 0;
      var pctText = formatPercent(item.percent);

      var row = document.createElement("div");
      row.className = "stat-row";

      var header = document.createElement("div");
      header.className = "stat-row-header";

      var leftWrap = document.createElement("span");
      leftWrap.className = "stat-port-wrap";

      var portSpan = document.createElement("span");
      portSpan.className = "stat-port";
      portSpan.textContent = "Port " + item.port;

      var serviceSpan = document.createElement("span");
      serviceSpan.className = "stat-service";
      serviceSpan.textContent = item.service || getServiceName(item.port);

      leftWrap.appendChild(portSpan);
      leftWrap.appendChild(document.createTextNode(" "));
      leftWrap.appendChild(serviceSpan);

      var meta = document.createElement("span");
      meta.className = "stat-meta";
      meta.textContent = item.count + " paket (%" + pctText + ")";

      header.appendChild(leftWrap);
      header.appendChild(meta);

      var track = document.createElement("div");
      track.className = "stat-bar-track";

      var fill = document.createElement("div");
      fill.className = "stat-bar-fill bar-green";
      fill.style.width = clampBarWidth(ratio);

      track.appendChild(fill);
      row.appendChild(header);
      row.appendChild(track);
      fragment.appendChild(row);
    }

    container.appendChild(fragment);
  }

  function render(stats) {
    if (!stats || typeof stats !== "object") {
      clear();
      return;
    }

    renderProtocols(getEl("stats-protocols"), stats.protocols);
    renderTopIps(getEl("stats-top-ips"), stats.topIps);
    renderPorts(getEl("stats-ports"), stats.ports);
  }

  function clear() {
    var ids = ["stats-protocols", "stats-top-ips", "stats-ports"];
    for (var i = 0; i < ids.length; i++) {
      var container = getEl(ids[i]);
      if (container) {
        container.textContent = "";
        container.appendChild(createEmptyState(EMPTY_DEFAULT_MSG));
      }
    }
  }

  /* ------------------------------------------------------------------------
     Olay Entegrasyonu
     ------------------------------------------------------------------------ */

  document.addEventListener("pcap:loaded", function (e) {
    var packets = e && e.detail && Array.isArray(e.detail.packets) ? e.detail.packets : [];
    var stats = analyze(packets);

    App.state = App.state || {};
    App.state.stats = stats;

    render(stats);
  });

  document.addEventListener("pcap:reset", function () {
    if (App.state) {
      App.state.stats = null;
    }
    clear();
  });

  App.Stats = {
    analyze: analyze,
    render: render,
    clear: clear
  };
})();