/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — DNS & Şifresiz Parola Avcısı
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};
  var App = window.PcapInspector;

  var EMPTY_CREDS_MSG = "Şifresiz parola veya hassas veri tespit edilmedi";
  var EMPTY_DNS_MSG = "DNS sorgusu bulunamadı";

  var SENSITIVE_PARAM_KEYS = {
    password: true,
    pass: true,
    pwd: true,
    api_key: true,
    token: true
  };

  var RE_BASIC_HEADER_VAL = /^Basic\s+([A-Za-z0-9+/=]+)/i;
  var RE_BASIC_RAW = /Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)/gi;
  var RE_BEARER_HEADER_VAL = /^Bearer\s+(\S+)/i;
  var RE_BEARER_RAW = /Authorization:\s*Bearer\s+(\S+)/gi;
  var RE_COOKIE_RAW = /^Cookie:\s*([^\r\n]+)/gim;
  var RE_SENSITIVE_COOKIE = /(sessionid|phpsessid|jsessionid|asp\.net_sessionid|session|sess|token|auth|jwt|sid)=/i;
  var RE_FORM_CRED = /(?:^|[?&\s;\r\n])(username|user|login|email|password|pass|pwd|api_key|token)=([^&\s\r\n;"']+)/gi;
  var RE_FTP_USER = /^USER\s+(.+)$/i;
  var RE_FTP_PASS = /^PASS\s+(.+)$/i;
  var RE_TELNET_KEYWORD = /(login\s*:|username|user\b|password|pass\b|pwd\b)/i;
  var RE_TELNET_CRIT = /(password|pass\b|pwd\b)/i;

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

  function sanitizeSlug(value) {
    return (
      String(value || "other")
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, "") || "other"
    );
  }

  function safeDecodeBase64(token) {
    try {
      var cleaned = String(token || "").replace(/\s+/g, "");
      if (!cleaned) {
        return null;
      }
      var decoded = window.atob(cleaned);
      // Yazdırılamayan kontrol karakterlerini nokta ile maskele
      return decoded.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ".");
    } catch (_err) {
      return null;
    }
  }

  function safeDecodeUri(value) {
    try {
      return decodeURIComponent(String(value || ""));
    } catch (_err) {
      return String(value || "");
    }
  }

  /**
   * Verilen metin için Shannon entropisini hesaplar.
   * @param {string} str
   * @returns {number}
   */
  function calculateShannonEntropy(str) {
    var input = String(str || "");
    var len = input.length;
    if (len === 0) {
      return 0;
    }

    var freq = Object.create(null);
    var i;
    for (i = 0; i < len; i++) {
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

  function normalizeTelnetText(rawText) {
    var text = String(rawText || "");
    // Telnet IAC artıklarından kalan ardışık nokta gruplarını ve kontrol boşluklarını temizle
    text = text.replace(/\.{2,}/g, " ");
    text = text.replace(/[\r\n\t]+/g, " ");
    text = text.replace(/\s{2,}/g, " ").trim();
    return text;
  }

  function isMeaningfulTelnetText(text) {
    if (!text || text.length < 2) {
      return false;
    }
    // Sadece noktalama/boşluktan oluşan gürültüyü ele
    return /[A-Za-z0-9]/.test(text);
  }

  function getPacketEndpointPort(packet) {
    if (typeof packet.dstPort === "number" && packet.dstPort > 0) {
      return packet.dstPort;
    }
    return null;
  }

  /* ------------------------------------------------------------------------
     Analiz Motoru: analyze(packets)
     ------------------------------------------------------------------------ */

  function analyze(packets) {
    var list = Array.isArray(packets) ? packets : [];
    var credentials = [];
    var queryList = [];
    var responseList = [];

    for (var i = 0; i < list.length; i++) {
      var pkt = list[i];
      if (!pkt) {
        continue;
      }

      var meta = pkt.meta || {};
      var httpMeta = meta.http || null;
      var ftpMeta = meta.ftp || null;
      var dnsMeta = meta.dns || null;
      var payloadText = typeof meta.payloadText === "string" ? meta.payloadText : "";
      var httpRawText = httpMeta && typeof httpMeta.rawText === "string" ? httpMeta.rawText : payloadText;
      var proto = String(pkt.protocol || "OTHER").toUpperCase();
      var srcPort = pkt.srcPort;
      var dstPort = pkt.dstPort;

      // Aynı paket içinde tekrar eden bulguları engelle
      var seenInPacket = Object.create(null);

      function addCredential(type, severity, value, overrideProto) {
        var cleanValue = String(value || "").trim();
        if (!cleanValue) {
          return;
        }
        var dedupeKey = type + "::" + cleanValue;
        if (seenInPacket[dedupeKey]) {
          return;
        }
        seenInPacket[dedupeKey] = true;

        credentials.push({
          packetNo: pkt.no,
          protocol: overrideProto || proto,
          srcIp: pkt.srcIp || "—",
          dstIp: pkt.dstIp || "—",
          dstPort: getPacketEndpointPort(pkt),
          type: type,
          severity: severity === "kritik" ? "kritik" : "uyarı",
          value: cleanValue
        });
      }

      // ------------------------------------------------------------------
      // 1A. HTTP Basic Auth
      // ------------------------------------------------------------------
      var basicTokens = Object.create(null);

      function recordBasicToken(token) {
        var cleanToken = String(token || "").trim();
        if (!cleanToken || basicTokens[cleanToken]) {
          return;
        }
        basicTokens[cleanToken] = true;
        var decoded = safeDecodeBase64(cleanToken);
        var displayVal =
          decoded !== null
            ? "Çözümlenen: " + decoded + " (Base64: " + cleanToken + ")"
            : "Base64 çözümlenemedi: " + cleanToken;
        addCredential("HTTP Basic Auth", "kritik", displayVal, "HTTP");
      }

      if (httpMeta && httpMeta.authorization) {
        var basicHeaderMatch = String(httpMeta.authorization).match(RE_BASIC_HEADER_VAL);
        if (basicHeaderMatch && basicHeaderMatch[1]) {
          recordBasicToken(basicHeaderMatch[1]);
        }
      }

      if (httpRawText) {
        RE_BASIC_RAW.lastIndex = 0;
        var basicRawMatch;
        while ((basicRawMatch = RE_BASIC_RAW.exec(httpRawText)) !== null) {
          if (basicRawMatch[1]) {
            recordBasicToken(basicRawMatch[1]);
          }
        }
      }

      // ------------------------------------------------------------------
      // 1B. HTTP Bearer Token / Hassas Cookie
      // ------------------------------------------------------------------
      var bearerTokens = Object.create(null);

      function recordBearerToken(token) {
        var cleanToken = String(token || "").trim();
        if (!cleanToken || bearerTokens[cleanToken]) {
          return;
        }
        bearerTokens[cleanToken] = true;
        addCredential("Bearer Token", "kritik", "Bearer " + cleanToken, "HTTP");
      }

      if (httpMeta && httpMeta.authorization) {
        var bearerHeaderMatch = String(httpMeta.authorization).match(RE_BEARER_HEADER_VAL);
        if (bearerHeaderMatch && bearerHeaderMatch[1]) {
          recordBearerToken(bearerHeaderMatch[1]);
        }
      }

      if (httpRawText) {
        RE_BEARER_RAW.lastIndex = 0;
        var bearerRawMatch;
        while ((bearerRawMatch = RE_BEARER_RAW.exec(httpRawText)) !== null) {
          if (bearerRawMatch[1]) {
            recordBearerToken(bearerRawMatch[1]);
          }
        }

        // Oturum veya kimlik içeren şifresiz HTTP Cookie başlıkları
        RE_COOKIE_RAW.lastIndex = 0;
        var cookieMatch;
        while ((cookieMatch = RE_COOKIE_RAW.exec(httpRawText)) !== null) {
          var cookieVal = String(cookieMatch[1] || "").trim();
          if (cookieVal && RE_SENSITIVE_COOKIE.test(cookieVal)) {
            addCredential("HTTP Cookie / Oturum", "uyarı", cookieVal, "HTTP");
          }
        }
      }

      // ------------------------------------------------------------------
      // 1C. HTTP Form / URL Kimlik Bilgisi
      // ------------------------------------------------------------------
      var isHttpContext =
        Boolean(httpMeta) ||
        proto === "HTTP" ||
        dstPort === 80 ||
        srcPort === 80 ||
        dstPort === 8080 ||
        srcPort === 8080;

      if (isHttpContext) {
        var formSources = [];
        if (httpMeta && typeof httpMeta.body === "string" && httpMeta.body) {
          formSources.push(httpMeta.body);
        }
        if (httpMeta && typeof httpMeta.path === "string" && httpMeta.path.indexOf("?") !== -1) {
          formSources.push(httpMeta.path.slice(httpMeta.path.indexOf("?") + 1));
        }
        if (httpRawText) {
          formSources.push(httpRawText);
        }

        var foundFormPairs = [];
        var seenFormPair = Object.create(null);
        var hasCriticalFormParam = false;

        for (var sIdx = 0; sIdx < formSources.length; sIdx++) {
          var srcText = formSources[sIdx];
          RE_FORM_CRED.lastIndex = 0;
          var formMatch;
          while ((formMatch = RE_FORM_CRED.exec(srcText)) !== null) {
            var paramKey = String(formMatch[1] || "").trim();
            var paramVal = safeDecodeUri(formMatch[2] || "").trim();
            if (!paramKey || !paramVal) {
              continue;
            }
            var pairKey = paramKey.toLowerCase() + "=" + paramVal;
            if (!seenFormPair[pairKey]) {
              seenFormPair[pairKey] = true;
              foundFormPairs.push(paramKey + "=" + paramVal);
              if (hasOwn(SENSITIVE_PARAM_KEYS, paramKey.toLowerCase())) {
                hasCriticalFormParam = true;
              }
            }
          }
        }

        if (foundFormPairs.length > 0) {
          addCredential(
            "HTTP Form Girişi",
            hasCriticalFormParam ? "kritik" : "uyarı",
            foundFormPairs.join(" & "),
            "HTTP"
          );
        }
      }

      // ------------------------------------------------------------------
      // 1D. FTP Kimlik Bilgisi (USER / PASS)
      // ------------------------------------------------------------------
      var isFtpContext = proto === "FTP" || srcPort === 21 || dstPort === 21;
      if (isFtpContext) {
        if (ftpMeta && ftpMeta.command) {
          var ftpCmd = String(ftpMeta.command).toUpperCase();
          var ftpArg = String(ftpMeta.arg || "").trim();
          if (ftpCmd === "USER" && ftpArg) {
            addCredential("FTP Kullanıcı Adı", "uyarı", ftpArg, "FTP");
          } else if (ftpCmd === "PASS" && ftpArg) {
            addCredential("FTP Parolası", "kritik", ftpArg, "FTP");
          }
        }

        if (payloadText) {
          var ftpLines = payloadText.split(/\r?\n/);
          for (var fIdx = 0; fIdx < ftpLines.length; fIdx++) {
            var line = ftpLines[fIdx].trim();
            if (!line) {
              continue;
            }
            var userMatch = line.match(RE_FTP_USER);
            if (userMatch && userMatch[1]) {
              addCredential("FTP Kullanıcı Adı", "uyarı", userMatch[1].trim(), "FTP");
            }
            var passMatch = line.match(RE_FTP_PASS);
            if (passMatch && passMatch[1]) {
              addCredential("FTP Parolası", "kritik", passMatch[1].trim(), "FTP");
            }
          }
        }
      }

      // ------------------------------------------------------------------
      // 1E. Telnet Şifresiz Giriş Verisi
      // ------------------------------------------------------------------
      var isTelnetContext = proto === "TELNET" || srcPort === 23 || dstPort === 23;
      if (isTelnetContext && payloadText) {
        var telnetClean = normalizeTelnetText(payloadText);
        if (isMeaningfulTelnetText(telnetClean)) {
          var telnetSeverity = RE_TELNET_CRIT.test(telnetClean)
            ? "kritik"
            : RE_TELNET_KEYWORD.test(telnetClean)
              ? "uyarı"
              : "uyarı";
          addCredential("Telnet Şifresiz Veri", telnetSeverity, telnetClean, "TELNET");
        }
      }

      // ------------------------------------------------------------------
      // 2. DNS Sorgu Geçmişi Toplama
      // ------------------------------------------------------------------
      if (dnsMeta && dnsMeta.qname && String(dnsMeta.qname).trim() !== "" && dnsMeta.qname !== ".") {
        var qname = String(dnsMeta.qname).trim();
        var dotIdx = qname.indexOf(".");
        var leftmostLabel = dotIdx !== -1 ? qname.slice(0, dotIdx) : qname;
        var entropyTarget = dotIdx !== -1 ? leftmostLabel : qname;
        var entropyVal = calculateShannonEntropy(entropyTarget);

        var isSuspicious =
          qname.length > 42 ||
          (dotIdx !== -1 && leftmostLabel.length >= 24) ||
          entropyVal >= 3.6;

        var dnsEntry = {
          packetNo: pkt.no,
          relTime: typeof pkt.relTime === "number" && isFinite(pkt.relTime) ? pkt.relTime : 0,
          clientIp: pkt.srcIp || "—",
          qname: qname,
          qtype: String(dnsMeta.qtype || "A"),
          isResponse: Boolean(dnsMeta.isResponse),
          suspicious: isSuspicious,
          entropy: Number(entropyVal.toFixed(2))
        };

        if (dnsMeta.isResponse) {
          responseList.push(dnsEntry);
        } else {
          queryList.push(dnsEntry);
        }
      }
    }

    // Tekrar kalabalığını önlemek için önce sorguları listele; hiç sorgu yoksa yanıtları göster
    var dnsQueries = queryList.length > 0 ? queryList : responseList;

    return {
      credentials: credentials,
      dnsQueries: dnsQueries
    };
  }

  /* ------------------------------------------------------------------------
     KPI ve Tablo Çizim Fonksiyonları: render(result) & clear()
     ------------------------------------------------------------------------ */

  function updateCredsKpi(count) {
    var kpiEl = getEl("kpi-creds");
    if (kpiEl) {
      kpiEl.textContent = String(count || 0);
    }
  }

  function renderEmptyRow(tbody, message) {
    if (!tbody) {
      return;
    }
    tbody.innerHTML =
      '<tr class="empty-row"><td colspan="5">' +
      '<div class="empty-state empty-state-compact">' +
      "<span>" +
      escapeHtml(message) +
      "</span></div></td></tr>";
  }

  function jumpToPacket(packetNo) {
    var num = parseInt(packetNo, 10);
    if (!isFinite(num) || num <= 0) {
      return;
    }

    // 1. Paket Gezgini sekmesine geç
    var packetsTabBtn = document.querySelector('.tab-btn[data-tab="packets"]');
    if (packetsTabBtn && typeof packetsTabBtn.click === "function") {
      packetsTabBtn.click();
    }

    // 2. Paket satırını bul ve seç
    var selector = '#packet-table-body tr[data-no="' + num + '"]';
    var row = document.querySelector(selector);

    // Aktif filtre nedeniyle satır gizliyse filtreyi temizleyip yeniden ara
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

  function handleJumpClick(e) {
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
  }

  function bindJumpDelegation() {
    var ids = ["creds-table-body", "dns-table-body"];
    for (var i = 0; i < ids.length; i++) {
      var tbody = getEl(ids[i]);
      if (tbody && tbody.dataset.jumpBound !== "true") {
        tbody.dataset.jumpBound = "true";
        tbody.addEventListener("click", handleJumpClick);
      }
    }
  }

  function renderCredsTable(credentials) {
    var tbody = getEl("creds-table-body");
    if (!tbody) {
      return;
    }

    if (!Array.isArray(credentials) || credentials.length === 0) {
      renderEmptyRow(tbody, EMPTY_CREDS_MSG);
      return;
    }

    var rowsHtml = [];
    for (var i = 0; i < credentials.length; i++) {
      var item = credentials[i];
      var pktNo = parseInt(item.packetNo, 10) || 0;
      var protoText = String(item.protocol || "OTHER");
      var protoSlug = sanitizeSlug(protoText);
      var endpoint =
        escapeHtml(item.srcIp || "—") +
        " &rarr; " +
        escapeHtml(item.dstIp || "—") +
        (item.dstPort ? ":" + escapeHtml(item.dstPort) : "");
      var sevClass = item.severity === "kritik" ? "crit" : "warn";

      rowsHtml.push(
        "<tr>" +
          '<td class="col-no">' +
            '<button type="button" class="pkt-jump-btn" data-no="' + pktNo + '">#' + pktNo + "</button>" +
          "</td>" +
          '<td class="col-proto">' +
            '<span class="proto-badge proto-' + protoSlug + '">' + escapeHtml(protoText) + "</span>" +
          "</td>" +
          "<td>" + endpoint + "</td>" +
          "<td>" +
            '<span class="cred-type-badge ' + sevClass + '">' + escapeHtml(item.type || "Hassas Veri") + "</span>" +
          "</td>" +
          "<td>" +
            '<span class="cred-value">' + escapeHtml(item.value || "") + "</span>" +
          "</td>" +
        "</tr>"
      );
    }

    tbody.innerHTML = rowsHtml.join("");
  }

  function renderDnsTable(dnsQueries) {
    var tbody = getEl("dns-table-body");
    if (!tbody) {
      return;
    }

    if (!Array.isArray(dnsQueries) || dnsQueries.length === 0) {
      renderEmptyRow(tbody, EMPTY_DNS_MSG);
      return;
    }

    var rowsHtml = [];
    for (var i = 0; i < dnsQueries.length; i++) {
      var item = dnsQueries[i];
      var pktNo = parseInt(item.packetNo, 10) || 0;
      var relTime = typeof item.relTime === "number" && isFinite(item.relTime) ? item.relTime : 0;
      var entropyTitle = "Shannon Entropisi: " + escapeHtml(item.entropy) + " | Uzunluk: " + String(item.qname || "").length;

      var domainCell = escapeHtml(item.qname || "—");
      if (item.isResponse) {
        domainCell += ' <span class="dns-role-note">(Yanıt)</span>';
      }
      if (item.suspicious) {
        domainCell +=
          ' <span class="dns-suspicious-badge" title="' + entropyTitle + '">Şüpheli / Uzun</span>';
      }

      rowsHtml.push(
        "<tr>" +
          '<td class="col-no">' +
            '<button type="button" class="pkt-jump-btn" data-no="' + pktNo + '">#' + pktNo + "</button>" +
          "</td>" +
          '<td class="col-time">' + escapeHtml(relTime.toFixed(6)) + " sn</td>" +
          '<td class="col-ip">' + escapeHtml(item.clientIp || "—") + "</td>" +
          "<td>" + domainCell + "</td>" +
          '<td class="col-proto">' +
            '<span class="proto-badge proto-dns">' + escapeHtml(item.qtype || "A") + "</span>" +
          "</td>" +
        "</tr>"
      );
    }

    tbody.innerHTML = rowsHtml.join("");
  }

  function render(result) {
    bindJumpDelegation();

    if (!result || typeof result !== "object") {
      clear();
      return;
    }

    var creds = Array.isArray(result.credentials) ? result.credentials : [];
    var dnsQueries = Array.isArray(result.dnsQueries) ? result.dnsQueries : [];

    updateCredsKpi(creds.length);
    renderCredsTable(creds);
    renderDnsTable(dnsQueries);
  }

  function clear() {
    updateCredsKpi(0);
    renderEmptyRow(getEl("creds-table-body"), EMPTY_CREDS_MSG);
    renderEmptyRow(getEl("dns-table-body"), EMPTY_DNS_MSG);
  }

  /* ------------------------------------------------------------------------
     Olay Entegrasyonu
     ------------------------------------------------------------------------ */

  document.addEventListener("pcap:loaded", function (e) {
    var packets = e && e.detail && Array.isArray(e.detail.packets) ? e.detail.packets : [];
    var result = analyze(packets);

    App.state = App.state || {};
    App.state.hunter = result;

    render(result);
  });

  document.addEventListener("pcap:reset", function () {
    if (App.state) {
      App.state.hunter = null;
    }
    clear();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindJumpDelegation);
  } else {
    bindJumpDelegation();
  }

  App.Hunter = {
    analyze: analyze,
    render: render,
    clear: clear
  };
})();