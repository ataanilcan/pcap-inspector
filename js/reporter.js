/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — DFIR Raporlama & Dışa Aktarma
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};
  var App = window.PcapInspector;

  var TOOL_LABEL = "pcap-inspector • %100 Yerel Analiz";

  var SEVERITY_LABELS = {
    kritik: "Kritik",
    yuksek: "Yüksek",
    orta: "Orta",
    "uyarı": "Uyarı"
  };

  var TR_CHAR_MAP = {
    "ç": "c",
    "Ç": "C",
    "ğ": "g",
    "Ğ": "G",
    "ı": "i",
    "İ": "I",
    "ö": "o",
    "Ö": "O",
    "ş": "s",
    "Ş": "S",
    "ü": "u",
    "Ü": "U"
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

  function notify(message, type) {
    if (App.showToast && typeof App.showToast === "function") {
      App.showToast(message, type || "info");
    }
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
    var value = bytes / Math.pow(1024, idx);
    return (idx === 0 ? value.toFixed(0) : value.toFixed(2)) + " " + units[idx];
  }

  function formatEpochTimestamp(ts) {
    if (typeof ts !== "number" || !isFinite(ts) || ts <= 0) {
      return null;
    }
    var ms = ts * 1000;
    if (ms > 0 && ms < 8.64e15) {
      try {
        var d = new Date(ms);
        if (!isNaN(d.getTime())) {
          return d.toLocaleString("tr-TR");
        }
      } catch (_err) {
        // Tarih dönüşümü başarısız olursa epoch değerini döndür
      }
    }
    return ts.toFixed(6) + " sn";
  }

  function isValidIp(ip) {
    if (ip === null || ip === undefined) {
      return false;
    }
    var val = String(ip).trim();
    return val !== "" && val !== "-" && val !== "—";
  }

  function countUniqueIps(packets) {
    var seen = Object.create(null);
    var count = 0;
    for (var i = 0; i < packets.length; i++) {
      var p = packets[i];
      if (!p) continue;
      if (isValidIp(p.srcIp)) {
        var src = String(p.srcIp).trim();
        if (!seen[src]) {
          seen[src] = true;
          count += 1;
        }
      }
      if (isValidIp(p.dstIp)) {
        var dst = String(p.dstIp).trim();
        if (!seen[dst]) {
          seen[dst] = true;
          count += 1;
        }
      }
    }
    return count;
  }

  function pad2(num) {
    return num < 10 ? "0" + num : String(num);
  }

  function sanitizeFileNameBase(fileName) {
    var raw = String(fileName || "").trim();
    raw = raw.replace(/\.(pcapng|pcap|cap)$/i, "");
    var normalized = "";
    for (var i = 0; i < raw.length; i++) {
      var ch = raw.charAt(i);
      normalized += hasOwn(TR_CHAR_MAP, ch) ? TR_CHAR_MAP[ch] : ch;
    }
    normalized = normalized
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_")
      .replace(/_+/g, "_")
      .replace(/^[_-]+|[_-]+$/g, "");
    return normalized || "analiz";
  }

  function buildTimestampSuffix() {
    var now = new Date();
    return (
      now.getFullYear() +
      pad2(now.getMonth() + 1) +
      pad2(now.getDate()) +
      "_" +
      pad2(now.getHours()) +
      pad2(now.getMinutes())
    );
  }

  function buildExportFileName(fileName, extension) {
    var cleanBase = sanitizeFileNameBase(fileName);
    var stamp = buildTimestampSuffix();
    return "dfir_rapor_" + cleanBase + "_" + stamp + "." + extension;
  }

  function escapeMdCell(value) {
    if (value === null || value === undefined) {
      return "—";
    }
    var text = String(value)
      .replace(/\r\n|\r|\n/g, " ")
      .replace(/\|/g, "\\|")
      .trim();
    return text || "—";
  }

  function getSeverityLabel(severity) {
    var key = String(severity || "").toLowerCase();
    return hasOwn(SEVERITY_LABELS, key) ? SEVERITY_LABELS[key] : "Bilgi";
  }

  function getTimeBounds(packets) {
    var firstTs = null;
    var lastTs = null;
    for (var i = 0; i < packets.length; i++) {
      var pkt = packets[i];
      if (!pkt || typeof pkt.timestamp !== "number" || !isFinite(pkt.timestamp) || pkt.timestamp <= 0) {
        continue;
      }
      if (firstTs === null || pkt.timestamp < firstTs) {
        firstTs = pkt.timestamp;
      }
      if (lastTs === null || pkt.timestamp > lastTs) {
        lastTs = pkt.timestamp;
      }
    }
    return {
      firstTimestamp: firstTs,
      lastTimestamp: lastTs,
      firstFormatted: formatEpochTimestamp(firstTs),
      lastFormatted: formatEpochTimestamp(lastTs),
      durationSec: firstTs !== null && lastTs !== null ? Math.max(0, Number((lastTs - firstTs).toFixed(6))) : null
    };
  }

  function triggerDownload(content, fileName, mimeType) {
    if (typeof Blob === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
      throw new Error("Tarayıcınız istemci tarafı dosya indirme API'sini desteklemiyor.");
    }

    var blob = new Blob([content], { type: mimeType + ";charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = fileName;
    link.style.display = "none";

    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);

    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  /* ------------------------------------------------------------------------
     Rapor Verisi Toplama: buildReportData()
     ------------------------------------------------------------------------ */

  function buildReportData() {
    var state = App.state || {};
    var packets = Array.isArray(state.packets) ? state.packets : [];
    var fileName = state.fileName || "adsiz_yakalama.pcap";
    var format = state.format || "Bilinmiyor";
    var fileSize = typeof state.fileSize === "number" && isFinite(state.fileSize) && state.fileSize >= 0
      ? state.fileSize
      : 0;

    // Yedek güvenlik: eksik modül sonuçlarını anlık hesapla
    var stats = state.stats;
    if ((!stats || typeof stats !== "object") && App.Stats && typeof App.Stats.analyze === "function") {
      stats = App.Stats.analyze(packets);
    }
    if (!stats || typeof stats !== "object") {
      stats = {
        totalPackets: packets.length,
        totalBytes: fileSize,
        uniqueIpCount: countUniqueIps(packets),
        totalPortPackets: 0,
        protocols: [],
        topIps: [],
        ports: []
      };
    }

    var hunter = state.hunter;
    if ((!hunter || typeof hunter !== "object") && App.Hunter && typeof App.Hunter.analyze === "function") {
      hunter = App.Hunter.analyze(packets);
    }
    if (!hunter || typeof hunter !== "object") {
      hunter = {
        credentials: [],
        dnsQueries: []
      };
    }

    var anomalies = state.anomalies;
    if (!Array.isArray(anomalies) && App.Anomalies && typeof App.Anomalies.detect === "function") {
      anomalies = App.Anomalies.detect(packets);
    }
    if (!Array.isArray(anomalies)) {
      anomalies = [];
    }

    var credentials = Array.isArray(hunter.credentials) ? hunter.credentials : [];
    var dnsQueries = Array.isArray(hunter.dnsQueries) ? hunter.dnsQueries : [];
    var suspiciousDnsCount = 0;
    var i;
    for (i = 0; i < dnsQueries.length; i++) {
      if (dnsQueries[i] && dnsQueries[i].suspicious) {
        suspiciousDnsCount += 1;
      }
    }

    // rawBytes dizisini JSON'dan hariç tutarak özet paket listesi oluştur
    var packetSummaries = [];
    for (i = 0; i < packets.length; i++) {
      var p = packets[i];
      if (!p) continue;
      packetSummaries.push({
        no: p.no,
        relTime: typeof p.relTime === "number" && isFinite(p.relTime) ? Number(p.relTime.toFixed(6)) : 0,
        srcIp: p.srcIp || "—",
        dstIp: p.dstIp || "—",
        srcPort: p.srcPort !== undefined ? p.srcPort : null,
        dstPort: p.dstPort !== undefined ? p.dstPort : null,
        protocol: p.protocol || "OTHER",
        origLen: typeof p.origLen === "number" ? p.origLen : p.inclLen || 0,
        info: p.info || ""
      });
    }

    var uniqueIps =
      typeof stats.uniqueIpCount === "number" && isFinite(stats.uniqueIpCount)
        ? stats.uniqueIpCount
        : countUniqueIps(packets);

    var bounds = getTimeBounds(packets);
    var reportDate = new Date().toLocaleString("tr-TR");

    return {
      summary: {
        fileName: fileName,
        format: format,
        fileSize: fileSize,
        fileSizeFormatted: formatBytes(fileSize),
        totalPackets: packets.length,
        uniqueIpCount: uniqueIps,
        alertCount: anomalies.length,
        credentialCount: credentials.length,
        dnsQueryCount: dnsQueries.length,
        suspiciousDnsCount: suspiciousDnsCount,
        firstPacketTimestamp: bounds.firstTimestamp,
        lastPacketTimestamp: bounds.lastTimestamp,
        firstPacketTime: bounds.firstFormatted,
        lastPacketTime: bounds.lastFormatted,
        durationSec: bounds.durationSec,
        reportDate: reportDate,
        tool: TOOL_LABEL
      },
      stats: stats,
      anomalies: anomalies,
      credentials: credentials,
      dnsQueries: dnsQueries,
      packets: packetSummaries
    };
  }

  /* ------------------------------------------------------------------------
     Markdown Rapor Üretimi & İndirme: exportMarkdown()
     ------------------------------------------------------------------------ */

  function buildMarkdownContent(data) {
    var s = data.summary;
    var anomalies = data.anomalies;
    var credentials = data.credentials;
    var dnsQueries = data.dnsQueries;
    var stats = data.stats || {};
    var lines = [];
    var i;
    var j;

    // 1. Başlık
    lines.push("# PCAP Ağ Trafiği Adli Bilişim (DFIR) Raporu");
    lines.push("");

    // 2. Genel Özet Tablosu
    lines.push("## 1. Genel Özet");
    lines.push("");
    lines.push("| Alan | Değer |");
    lines.push("| :--- | :--- |");
    lines.push("| İncelenen Dosya | " + escapeMdCell(s.fileName) + " |");
    lines.push("| Format | " + escapeMdCell(s.format) + " |");
    lines.push("| Dosya Boyutu | " + escapeMdCell(s.fileSizeFormatted + " (" + s.fileSize + " bayt)") + " |");
    lines.push("| Toplam Paket | " + escapeMdCell(s.totalPackets) + " |");
    lines.push("| Benzersiz IP | " + escapeMdCell(s.uniqueIpCount) + " |");
    lines.push("| Güvenlik Uyarısı Sayısı | " + escapeMdCell(s.alertCount) + " |");
    lines.push("| Şifresiz Kimlik Sızıntısı | " + escapeMdCell(s.credentialCount) + " |");
    lines.push("| DNS Sorgu Sayısı | " + escapeMdCell(s.dnsQueryCount + (s.suspiciousDnsCount > 0 ? " (" + s.suspiciousDnsCount + " şüpheli)" : "")) + " |");
    if (s.firstPacketTime) {
      lines.push("| İlk Paket Zamanı | " + escapeMdCell(s.firstPacketTime) + " |");
    }
    if (s.lastPacketTime) {
      lines.push("| Son Paket Zamanı | " + escapeMdCell(s.lastPacketTime) + " |");
    }
    if (s.durationSec !== null) {
      lines.push("| Yakalama Süresi | " + escapeMdCell(s.durationSec.toFixed(3) + " sn") + " |");
    }
    lines.push("| Rapor Tarihi | " + escapeMdCell(s.reportDate) + " |");
    lines.push("| Araç | " + escapeMdCell(s.tool) + " |");
    lines.push("");

    // 3. Tespit Edilen Güvenlik Anomalileri
    lines.push("## 2. Tespit Edilen Güvenlik Anomalileri");
    lines.push("");
    if (!anomalies || anomalies.length === 0) {
      lines.push("Anomali tespit edilmedi.");
      lines.push("");
    } else {
      for (i = 0; i < anomalies.length; i++) {
        var alert = anomalies[i] || {};
        var sevLabel = getSeverityLabel(alert.severity);
        var title = alert.title || "Güvenlik Anomalisi";
        var mitre = alert.mitre || "MITRE ATT&CK belirtilmedi";

        lines.push("### " + (i + 1) + ". [" + sevLabel.toUpperCase() + "] " + title);
        lines.push("");
        lines.push("- **Önem Derecesi:** " + sevLabel);
        lines.push("- **MITRE ATT&CK:** " + mitre);
        if (alert.id) {
          lines.push("- **Uyarı Kimliği:** `" + String(alert.id).replace(/`/g, "") + "`");
        }
        if (alert.description) {
          lines.push("- **Açıklama:** " + alert.description);
        }

        if (Array.isArray(alert.evidence) && alert.evidence.length > 0) {
          lines.push("- **Kanıtlar:**");
          for (j = 0; j < alert.evidence.length; j++) {
            lines.push("  - " + String(alert.evidence[j]));
          }
        }

        if (Array.isArray(alert.relatedPackets) && alert.relatedPackets.length > 0) {
          var pktTags = alert.relatedPackets.map(function (n) {
            return "#" + n;
          });
          lines.push("- **İlgili Paketler:** " + pktTags.join(", "));
        }

        if (alert.recommendation) {
          lines.push("- **Çözüm Önerisi:** " + alert.recommendation);
        }
        lines.push("");
      }
    }

    // 4. Şifresiz Parola & Hassas Veri Bulguları
    lines.push("## 3. Şifresiz Parola & Hassas Veri Bulguları");
    lines.push("");
    if (!credentials || credentials.length === 0) {
      lines.push("Şifresiz parola veya hassas veri tespit edilmedi.");
      lines.push("");
    } else {
      lines.push("| Paket No | Protokol | Kaynak -> Hedef | Tür | Yakalanan Veri |");
      lines.push("| :--- | :--- | :--- | :--- | :--- |");
      for (i = 0; i < credentials.length; i++) {
        var cred = credentials[i] || {};
        var endpoint =
          (cred.srcIp || "—") +
          " -> " +
          (cred.dstIp || "—") +
          (cred.dstPort ? ":" + cred.dstPort : "");
        lines.push(
          "| " +
            escapeMdCell("#" + (cred.packetNo || 0)) +
            " | " +
            escapeMdCell(cred.protocol || "OTHER") +
            " | " +
            escapeMdCell(endpoint) +
            " | " +
            escapeMdCell(cred.type || "Hassas Veri") +
            " | " +
            escapeMdCell(cred.value || "") +
            " |"
        );
      }
      lines.push("");
    }

    // 5. DNS Sorgu Geçmişi
    lines.push("## 4. DNS Sorgu Geçmişi");
    lines.push("");
    if (!dnsQueries || dnsQueries.length === 0) {
      lines.push("DNS sorgusu bulunamadı.");
      lines.push("");
    } else {
      lines.push("| Paket No | İstemci IP | Sorgulanan Alan Adı | Tip | Durum |");
      lines.push("| :--- | :--- | :--- | :--- | :--- |");
      for (i = 0; i < dnsQueries.length; i++) {
        var dns = dnsQueries[i] || {};
        var statusText = dns.suspicious ? "Şüpheli" : "Normal";
        lines.push(
          "| " +
            escapeMdCell("#" + (dns.packetNo || 0)) +
            " | " +
            escapeMdCell(dns.clientIp || "—") +
            " | " +
            escapeMdCell(dns.qname || "—") +
            " | " +
            escapeMdCell(dns.qtype || "A") +
            " | " +
            escapeMdCell(statusText) +
            " |"
        );
      }
      lines.push("");
    }

    // 6. Protokol ve Trafik İstatistikleri
    lines.push("## 5. Protokol ve Trafik İstatistikleri");
    lines.push("");

    var protocols = Array.isArray(stats.protocols) ? stats.protocols : [];
    lines.push("### Protokol Dağılımı");
    lines.push("");
    if (protocols.length === 0) {
      lines.push("Protokol istatistiği bulunamadı.");
      lines.push("");
    } else {
      lines.push("| Protokol | Paket Sayısı | Toplam Boyut | Oran (%) |");
      lines.push("| :--- | :---: | :---: | :---: |");
      for (i = 0; i < protocols.length; i++) {
        var proto = protocols[i] || {};
        var pct = typeof proto.percent === "number" && isFinite(proto.percent) ? proto.percent.toFixed(1) : "0.0";
        lines.push(
          "| " +
            escapeMdCell(proto.protocol || "OTHER") +
            " | " +
            escapeMdCell(proto.count || 0) +
            " | " +
            escapeMdCell(formatBytes(proto.bytes || 0)) +
            " | " +
            escapeMdCell("%" + pct) +
            " |"
        );
      }
      lines.push("");
    }

    var topIps = Array.isArray(stats.topIps) ? stats.topIps : [];
    lines.push("### En Aktif IP'ler (Top Talkers)");
    lines.push("");
    if (topIps.length === 0) {
      lines.push("IP trafik istatistiği bulunamadı.");
      lines.push("");
    } else {
      lines.push("| IP Adresi | Toplam Paket | Gönderilen | Alınan | Toplam Boyut |");
      lines.push("| :--- | :---: | :---: | :---: | :---: |");
      for (i = 0; i < topIps.length; i++) {
        var ipItem = topIps[i] || {};
        lines.push(
          "| " +
            escapeMdCell(ipItem.ip || "—") +
            " | " +
            escapeMdCell(ipItem.totalPackets || 0) +
            " | " +
            escapeMdCell(ipItem.sentPackets || 0) +
            " | " +
            escapeMdCell(ipItem.recvPackets || 0) +
            " | " +
            escapeMdCell(formatBytes(ipItem.totalBytes || 0)) +
            " |"
        );
      }
      lines.push("");
    }

    var ports = Array.isArray(stats.ports) ? stats.ports : [];
    if (ports.length > 0) {
      lines.push("### En Çok Kullanılan Portlar");
      lines.push("");
      lines.push("| Port | Servis | Paket Sayısı | Oran (%) |");
      lines.push("| :--- | :--- | :---: | :---: |");
      for (i = 0; i < ports.length; i++) {
        var portItem = ports[i] || {};
        var portPct = typeof portItem.percent === "number" && isFinite(portItem.percent)
          ? portItem.percent.toFixed(1)
          : "0.0";
        lines.push(
          "| " +
            escapeMdCell(portItem.port) +
            " | " +
            escapeMdCell(portItem.service || "Diğer") +
            " | " +
            escapeMdCell(portItem.count || 0) +
            " | " +
            escapeMdCell("%" + portPct) +
            " |"
        );
      }
      lines.push("");
    }

    lines.push("---");
    lines.push("*Bu rapor " + s.tool + " tarafından istemci tarafında oluşturulmuştur.*");
    lines.push("");

    return lines.join("\n");
  }

  function exportMarkdown() {
    var state = App.state || {};
    var hasData = Boolean(state.fileName) || (Array.isArray(state.packets) && state.packets.length > 0);
    if (!hasData) {
      notify("Rapor oluşturmak için önce bir PCAP dosyası yükleyin.", "warning");
      return null;
    }

    try {
      var data = buildReportData();
      var markdown = buildMarkdownContent(data);
      var fileName = buildExportFileName(data.summary.fileName, "md");
      triggerDownload(markdown, fileName, "text/markdown");
      notify("Markdown DFIR raporu indirildi.", "success");
      return fileName;
    } catch (err) {
      notify(
        err && err.message ? err.message : "Markdown raporu indirilirken bir hata oluştu.",
        "error"
      );
      return null;
    }
  }

  /* ------------------------------------------------------------------------
     JSON Rapor İndirme: exportJson()
     ------------------------------------------------------------------------ */

  function exportJson() {
    var state = App.state || {};
    var hasData = Boolean(state.fileName) || (Array.isArray(state.packets) && state.packets.length > 0);
    if (!hasData) {
      notify("Rapor oluşturmak için önce bir PCAP dosyası yükleyin.", "warning");
      return null;
    }

    try {
      var data = buildReportData();
      var jsonString = JSON.stringify(data, null, 2);
      var fileName = buildExportFileName(data.summary.fileName, "json");
      triggerDownload(jsonString, fileName, "application/json");
      notify("JSON analiz raporu indirildi.", "success");
      return fileName;
    } catch (err) {
      notify(
        err && err.message ? err.message : "JSON raporu indirilirken bir hata oluştu.",
        "error"
      );
      return null;
    }
  }

  /* ------------------------------------------------------------------------
     Buton & Olay Entegrasyonu
     ------------------------------------------------------------------------ */

  function setExportButtonsDisabled(isDisabled) {
    var mdBtn = getEl("btn-export-md");
    var jsonBtn = getEl("btn-export-json");
    if (mdBtn) {
      mdBtn.disabled = Boolean(isDisabled);
    }
    if (jsonBtn) {
      jsonBtn.disabled = Boolean(isDisabled);
    }
  }

  function bindButtons() {
    var mdBtn = getEl("btn-export-md");
    var jsonBtn = getEl("btn-export-json");

    if (mdBtn && mdBtn.dataset.exportBound !== "true") {
      mdBtn.dataset.exportBound = "true";
      mdBtn.addEventListener("click", function () {
        exportMarkdown();
      });
    }

    if (jsonBtn && jsonBtn.dataset.exportBound !== "true") {
      jsonBtn.dataset.exportBound = "true";
      jsonBtn.addEventListener("click", function () {
        exportJson();
      });
    }

    var state = App.state || {};
    var loaded = Boolean(state.fileName) && Array.isArray(state.packets);
    setExportButtonsDisabled(!loaded);
  }

  document.addEventListener("pcap:loaded", function () {
    setExportButtonsDisabled(false);
  });

  document.addEventListener("pcap:reset", function () {
    setExportButtonsDisabled(true);
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindButtons);
  } else {
    bindButtons();
  }

  App.Reporter = {
    buildReportData: buildReportData,
    exportMarkdown: exportMarkdown,
    exportJson: exportJson
  };
})();