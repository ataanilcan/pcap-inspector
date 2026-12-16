/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — Faz 2: Çekirdek Entegrasyon
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};
  var App = window.PcapInspector;

  App.state = {
    fileName: null,
    fileSize: 0,
    format: null,
    packets: [],
    filteredPackets: [],
    selectedPacketNo: null,
    activeProtocol: "ALL",
    searchQuery: ""
  };

  var MAX_TOASTS = 4;
  var VALID_EXTENSIONS = [".pcap", ".cap", ".pcapng"];
  var DEFAULT_STATUS_TEXT = "Hazır • İstemci tarafı analiz motoru aktif";

  var TOAST_ICONS = {
    info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>',
    success: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>',
    warning: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>',
    error: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>'
  };

  /* ------------------------------------------------------------------------
     DOM & Yardımcı Fonksiyonlar
     ------------------------------------------------------------------------ */

  function getEl(id) {
    return document.getElementById(id);
  }

  function sanitizeProtoSlug(protocol) {
    return String(protocol || "other")
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "") || "other";
  }

  function hasValidExtension(fileName) {
    var lower = String(fileName || "").toLowerCase();
    for (var i = 0; i < VALID_EXTENSIONS.length; i++) {
      if (lower.endsWith(VALID_EXTENSIONS[i])) {
        return true;
      }
    }
    return false;
  }

  function isValidIp(ip) {
    var val = String(ip || "").trim();
    return val !== "" && val !== "-" && val !== "—";
  }

  function countUniqueIps(packets) {
    var set = typeof Set === "function" ? new Set() : null;
    var map = set ? null : Object.create(null);
    var count = 0;

    for (var i = 0; i < packets.length; i++) {
      var p = packets[i];
      if (!p) continue;

      if (isValidIp(p.srcIp)) {
        if (set) {
          set.add(p.srcIp);
        } else if (!map[p.srcIp]) {
          map[p.srcIp] = true;
          count += 1;
        }
      }

      if (isValidIp(p.dstIp)) {
        if (set) {
          set.add(p.dstIp);
        } else if (!map[p.dstIp]) {
          map[p.dstIp] = true;
          count += 1;
        }
      }
    }

    return set ? set.size : count;
  }

  function setText(id, value) {
    var el = getEl(id);
    if (el) {
      el.textContent = String(value);
    }
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) {
      return "0 B";
    }
    var units = ["B", "KB", "MB", "GB", "TB"];
    var idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    var value = bytes / Math.pow(1024, idx);
    return (idx === 0 ? value.toFixed(0) : value.toFixed(2)) + " " + units[idx];
  }

  function setStatus(text, tone) {
    setText("status-text", text);
    var dot = document.querySelector(".app-footer .status-dot");
    if (dot) {
      dot.classList.remove("busy", "error");
      if (tone === "busy" || tone === "error") {
        dot.classList.add(tone);
      }
    }
  }

  function findPacketByNo(packetNo) {
    var packets = App.state.packets;
    for (var i = 0; i < packets.length; i++) {
      if (packets[i].no === packetNo) {
        return packets[i];
      }
    }
    return null;
  }

  /* ------------------------------------------------------------------------
     Toast Bildirim Sistemi
     ------------------------------------------------------------------------ */

  function getToastContainer() {
    var container = getEl("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      container.setAttribute("aria-live", "polite");
      container.setAttribute("aria-atomic", "true");
      document.body.appendChild(container);
    }
    return container;
  }

  function dismissToast(toast) {
    if (!toast || toast.dataset.closing === "true") {
      return;
    }
    toast.dataset.closing = "true";
    toast.classList.add("toast-leaving");
    window.setTimeout(function () {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 200);
  }

  function showToast(message, type, duration) {
    var toastType = TOAST_ICONS[type] ? type : "info";
    var timeout = typeof duration === "number" ? duration : 3800;
    var container = getToastContainer();

    while (container.children.length >= MAX_TOASTS) {
      container.removeChild(container.firstElementChild);
    }

    var toast = document.createElement("div");
    toast.className = "toast toast-" + toastType;
    toast.setAttribute("role", toastType === "error" ? "alert" : "status");

    var iconWrap = document.createElement("span");
    iconWrap.className = "toast-icon";
    iconWrap.innerHTML = TOAST_ICONS[toastType];

    var textEl = document.createElement("span");
    textEl.className = "toast-message";
    textEl.textContent = String(message);

    var closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "toast-close";
    closeBtn.setAttribute("aria-label", "Bildirimi kapat");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", function () {
      dismissToast(toast);
    });

    toast.appendChild(iconWrap);
    toast.appendChild(textEl);
    toast.appendChild(closeBtn);
    container.appendChild(toast);

    if (timeout > 0) {
      window.setTimeout(function () {
        dismissToast(toast);
      }, timeout);
    }

    return toast;
  }

  /* ------------------------------------------------------------------------
     Boş Durum Görünümleri
     ------------------------------------------------------------------------ */

  function renderTableEmptyState(tbody, title, subtitle) {
    if (!tbody) return;
    tbody.textContent = "";

    var tr = document.createElement("tr");
    tr.className = "empty-row";

    var td = document.createElement("td");
    td.colSpan = 7;

    var wrap = document.createElement("div");
    wrap.className = "empty-state";
    wrap.innerHTML =
      '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="2" y="4" width="20" height="16" rx="2"></rect>' +
      '<path d="M2 10h20"></path>' +
      '<path d="M8 14h8"></path>' +
      "</svg>";

    var strong = document.createElement("strong");
    strong.textContent = title;
    wrap.appendChild(strong);

    var span = document.createElement("span");
    span.textContent = subtitle;
    wrap.appendChild(span);

    td.appendChild(wrap);
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function renderDetailEmptyState(message) {
    var detailEl = getEl("packet-detail-tree");
    if (!detailEl) return;
    detailEl.textContent = "";

    var wrap = document.createElement("div");
    wrap.className = "empty-state empty-state-compact";

    var span = document.createElement("span");
    span.textContent = message || "Detayları görmek için bir paket seçin";
    wrap.appendChild(span);

    detailEl.appendChild(wrap);
  }

  function clearHexView() {
    var hexEl = getEl("packet-hex-dump");
    if (!hexEl) return;

    if (App.HexViewer && typeof App.HexViewer.clear === "function") {
      App.HexViewer.clear(hexEl);
    } else {
      hexEl.textContent = "";
      var empty = document.createElement("div");
      empty.className = "hex-empty";
      empty.textContent = "Ham bayt görünümü burada listelenir";
      hexEl.appendChild(empty);
    }
  }

  /* ------------------------------------------------------------------------
     Paket Tablosu, Katman Ağacı ve Hex Senkronizasyonu
     ------------------------------------------------------------------------ */

  function renderPacketTable(packets) {
    var tbody = getEl("packet-table-body");
    if (!tbody) return;

    if (!packets || packets.length === 0) {
      if (App.state.packets.length === 0) {
        renderTableEmptyState(
          tbody,
          "Henüz analiz edilecek paket yok",
          "Bir .pcap / .cap / .pcapng dosyası yükleyin veya Demo PCAP seçeneğini deneyin."
        );
      } else {
        renderTableEmptyState(
          tbody,
          "Filtreyle eşleşen paket bulunamadı",
          "Arama terimini değiştirin veya protokol filtresini \"Tümü\" olarak sıfırlayın."
        );
      }
      return;
    }

    var fragment = document.createDocumentFragment();
    var selectedNo = App.state.selectedPacketNo;

    for (var i = 0; i < packets.length; i++) {
      var p = packets[i];
      var protoText = String(p.protocol || "OTHER");
      var protoSlug = sanitizeProtoSlug(protoText);

      var tr = document.createElement("tr");
      tr.className = "packet-row proto-row-" + protoSlug;
      if (p.no === selectedNo) {
        tr.classList.add("selected");
      }
      tr.setAttribute("data-no", String(p.no));

      var tdNo = document.createElement("td");
      tdNo.className = "col-no";
      tdNo.textContent = String(p.no);

      var tdTime = document.createElement("td");
      tdTime.className = "col-time";
      var relTime = typeof p.relTime === "number" && isFinite(p.relTime) ? p.relTime : 0;
      tdTime.textContent = relTime.toFixed(6);

      var tdSrc = document.createElement("td");
      tdSrc.className = "col-ip";
      tdSrc.textContent = p.srcIp || "—";

      var tdDst = document.createElement("td");
      tdDst.className = "col-ip";
      tdDst.textContent = p.dstIp || "—";

      var tdProto = document.createElement("td");
      tdProto.className = "col-proto";
      var badge = document.createElement("span");
      badge.className = "proto-badge proto-" + protoSlug;
      badge.textContent = protoText;
      tdProto.appendChild(badge);

      var tdLen = document.createElement("td");
      tdLen.className = "col-len";
      tdLen.textContent = String(typeof p.origLen === "number" ? p.origLen : p.inclLen || 0);

      var tdInfo = document.createElement("td");
      tdInfo.className = "col-info";
      tdInfo.textContent = p.info || "—";

      tr.appendChild(tdNo);
      tr.appendChild(tdTime);
      tr.appendChild(tdSrc);
      tr.appendChild(tdDst);
      tr.appendChild(tdProto);
      tr.appendChild(tdLen);
      tr.appendChild(tdInfo);
      fragment.appendChild(tr);
    }

    tbody.textContent = "";
    tbody.appendChild(fragment);
  }

  function renderLayerTree(packet) {
    var detailEl = getEl("packet-detail-tree");
    if (!detailEl) return;

    if (!packet || !Array.isArray(packet.layers) || packet.layers.length === 0) {
      renderDetailEmptyState("Bu paket için çözümlenmiş katman bilgisi bulunmuyor");
      return;
    }

    var fragment = document.createDocumentFragment();

    for (var i = 0; i < packet.layers.length; i++) {
      var layer = packet.layers[i];
      var offset = typeof layer.offset === "number" && isFinite(layer.offset) ? layer.offset : 0;
      var length = typeof layer.length === "number" && isFinite(layer.length) ? layer.length : 0;

      var details = document.createElement("details");
      details.className = "layer-item";
      details.open = true;

      var summary = document.createElement("summary");
      summary.className = "layer-header";
      summary.setAttribute("data-offset", String(offset));
      summary.setAttribute("data-length", String(length));

      var nameSpan = document.createElement("span");
      nameSpan.className = "layer-name";
      nameSpan.textContent = layer.name || "Katman " + (i + 1);

      var lenSpan = document.createElement("span");
      lenSpan.className = "layer-length";
      lenSpan.textContent = length + " bayt";

      summary.appendChild(nameSpan);
      summary.appendChild(lenSpan);
      details.appendChild(summary);

      var fieldsWrap = document.createElement("div");
      fieldsWrap.className = "layer-fields";

      var fields = Array.isArray(layer.fields) ? layer.fields : [];
      for (var j = 0; j < fields.length; j++) {
        var f = fields[j];
        var row = document.createElement("div");
        row.className = "layer-field";

        var labelEl = document.createElement("span");
        labelEl.className = "field-label";
        labelEl.textContent = f.label || "—";

        var valueEl = document.createElement("span");
        valueEl.className = "field-value";
        valueEl.textContent = f.value !== undefined && f.value !== null ? String(f.value) : "—";

        row.appendChild(labelEl);
        row.appendChild(valueEl);
        fieldsWrap.appendChild(row);
      }

      details.appendChild(fieldsWrap);
      fragment.appendChild(details);
    }

    detailEl.textContent = "";
    detailEl.appendChild(fragment);
    detailEl.scrollTop = 0;
  }

  function selectPacket(packetNo, shouldScrollRow) {
    var num = parseInt(packetNo, 10);
    if (!isFinite(num)) {
      return;
    }

    var packet = findPacketByNo(num);
    if (!packet) {
      return;
    }

    App.state.selectedPacketNo = packet.no;

    var tbody = getEl("packet-table-body");
    if (tbody) {
      var prevSelected = tbody.querySelectorAll(".packet-row.selected");
      for (var i = 0; i < prevSelected.length; i++) {
        prevSelected[i].classList.remove("selected");
      }

      var targetRow = tbody.querySelector('.packet-row[data-no="' + packet.no + '"]');
      if (targetRow) {
        targetRow.classList.add("selected");
        if (shouldScrollRow && typeof targetRow.scrollIntoView === "function") {
          try {
            targetRow.scrollIntoView({ behavior: "smooth", block: "nearest" });
          } catch (_err) {
            targetRow.scrollIntoView();
          }
        }
      }
    }

    renderLayerTree(packet);

    var hexEl = getEl("packet-hex-dump");
    if (hexEl && App.HexViewer && typeof App.HexViewer.render === "function") {
      App.HexViewer.render(hexEl, packet.rawBytes, null);
      hexEl.scrollTop = 0;
    }

    document.dispatchEvent(new CustomEvent("pcap:packetselected", { detail: packet }));
  }

  /* ------------------------------------------------------------------------
     Filtreleme (Protokol Çipleri + Serbest Metin Arama)
     ------------------------------------------------------------------------ */

  function syncChipUI(activeProtocol) {
    var chips = document.querySelectorAll(".filter-chip");
    var normalized = String(activeProtocol || "ALL").toUpperCase();

    chips.forEach(function (chip) {
      var raw = String(chip.getAttribute("data-filter") || "").trim().toUpperCase();
      var chipProto = raw === "" || raw === "ALL" ? "ALL" : raw;
      chip.classList.toggle("active", chipProto === normalized);
    });
  }

  function packetMatchesProtocol(packet, activeProtocol) {
    if (!activeProtocol || activeProtocol === "ALL") {
      return true;
    }
    var proto = String(packet.protocol || "").toUpperCase();
    var transport = String(packet.transport || "").toUpperCase();

    if (activeProtocol === "TCP") {
      return proto === "TCP" || transport === "TCP";
    }
    if (activeProtocol === "UDP") {
      return proto === "UDP" || transport === "UDP";
    }
    return proto === activeProtocol || transport === activeProtocol;
  }

  function packetMatchesQuery(packet, queryLower) {
    if (!queryLower) {
      return true;
    }
    var haystack = [
      packet.no,
      packet.srcIp,
      packet.dstIp,
      packet.srcPort !== null && packet.srcPort !== undefined ? packet.srcPort : "",
      packet.dstPort !== null && packet.dstPort !== undefined ? packet.dstPort : "",
      packet.protocol,
      packet.transport,
      packet.info
    ]
      .join(" ")
      .toLowerCase();

    return haystack.indexOf(queryLower) !== -1;
  }

  function updatePacketCountLabel(filteredCount, totalCount) {
    setText("packet-count-label", filteredCount + " / " + totalCount + " paket");
  }

  function applyFilters() {
    var allPackets = App.state.packets || [];
    var activeProto = String(App.state.activeProtocol || "ALL").toUpperCase();
    var queryLower = String(App.state.searchQuery || "").trim().toLowerCase();

    var filtered = [];
    for (var i = 0; i < allPackets.length; i++) {
      var pkt = allPackets[i];
      if (packetMatchesProtocol(pkt, activeProto) && packetMatchesQuery(pkt, queryLower)) {
        filtered.push(pkt);
      }
    }

    App.state.filteredPackets = filtered;
    updatePacketCountLabel(filtered.length, allPackets.length);
    renderPacketTable(filtered);

    if (filtered.length === 0) {
      if (allPackets.length > 0) {
        App.state.selectedPacketNo = null;
        renderDetailEmptyState("Filtreyle eşleşen paket yok");
        clearHexView();
      }
      return;
    }

    var keepSelection = false;
    if (App.state.selectedPacketNo !== null) {
      for (var j = 0; j < filtered.length; j++) {
        if (filtered[j].no === App.state.selectedPacketNo) {
          keepSelection = true;
          break;
        }
      }
    }

    if (!keepSelection) {
      selectPacket(filtered[0].no, false);
    }
  }

  /* ------------------------------------------------------------------------
     PCAP İşleme, Demo Yükleme ve Sıfırlama
     ------------------------------------------------------------------------ */

  function updateHeaderAndKpis(bufferSize, format, packets) {
    var badge = getEl("file-status-badge");
    if (badge) {
      badge.textContent = App.state.fileName + " (" + format + ")";
      badge.classList.add("loaded");
    }

    var resetBtn = getEl("btn-reset");
    if (resetBtn) {
      resetBtn.disabled = false;
    }

    setText("kpi-packets", packets.length.toLocaleString("tr-TR"));
    setText("kpi-bytes", formatBytes(bufferSize));
    setText("kpi-ips", countUniqueIps(packets).toLocaleString("tr-TR"));
    setText("kpi-alerts", "0");
    setText("kpi-creds", "0");

    setStatus("Analiz tamamlandı • " + packets.length + " paket çözümlendi", "ready");
  }

  function processBuffer(buffer, fileName) {
    if (!App.Parser || typeof App.Parser.parse !== "function") {
      showToast("PCAP çözümleyici modülü (pcapParser.js) yüklenemedi.", "error");
      setStatus("Hata • Çözümleyici modül eksik", "error");
      return;
    }

    var parsed;
    try {
      setStatus("Dosya çözümleniyor: " + fileName + "...", "busy");
      parsed = App.Parser.parse(buffer);
    } catch (err) {
      var errMsg = err && err.message ? err.message : "PCAP dosyası çözümlenirken bilinmeyen bir hata oluştu.";
      showToast(errMsg, "error", 5200);
      setStatus("Hata • " + errMsg, "error");
      return;
    }

    var packets = Array.isArray(parsed && parsed.packets) ? parsed.packets : [];
    var format = (parsed && parsed.format) || "PCAP";
    var totalBytes = buffer && typeof buffer.byteLength === "number" ? buffer.byteLength : 0;

    App.state.fileName = fileName || "yakalama.pcap";
    App.state.fileSize = totalBytes;
    App.state.format = format;
    App.state.packets = packets;
    App.state.filteredPackets = [];
    App.state.selectedPacketNo = null;
    App.state.activeProtocol = "ALL";
    App.state.searchQuery = "";

    var filterInput = getEl("packet-filter-input");
    if (filterInput) {
      filterInput.value = "";
    }
    syncChipUI("ALL");

    updateHeaderAndKpis(totalBytes, format, packets);

    if (packets.length === 0) {
      updatePacketCountLabel(0, 0);
      renderTableEmptyState(
        getEl("packet-table-body"),
        "Dosyada paket kaydı bulunamadı",
        "Geçerli başlık okundu ancak içinde çözümlenebilir paket verisi yok."
      );
      renderDetailEmptyState("Detayları görmek için bir paket seçin");
      clearHexView();
      showToast("\"" + App.state.fileName + "\" yüklendi ancak paket kaydı bulunamadı.", "warning");
    } else {
      applyFilters();
      showToast(
        App.state.fileName + " başarıyla analiz edildi (" + packets.length + " paket).",
        "success"
      );
    }

    document.dispatchEvent(new CustomEvent("pcap:loaded", { detail: App.state }));
  }

  function readAndProcessFile(file) {
    if (!file) return;

    if (!hasValidExtension(file.name)) {
      showToast(
        "Desteklenmeyen dosya türü: \"" + file.name + "\". Lütfen .pcap, .cap veya .pcapng dosyası seçin.",
        "warning"
      );
      return;
    }

    var reader = new FileReader();
    setStatus("Dosya okunuyor: " + file.name + "...", "busy");

    reader.onload = function (ev) {
      var buffer = ev.target && ev.target.result;
      if (!(buffer instanceof ArrayBuffer)) {
        showToast("Dosya ikili veri olarak okunamadı.", "error");
        setStatus(DEFAULT_STATUS_TEXT, "error");
        return;
      }
      processBuffer(buffer, file.name);
    };

    reader.onerror = function () {
      showToast("Dosya okuma sırasında hata oluştu: " + file.name, "error");
      setStatus("Hata • Dosya okunamadı", "error");
    };

    reader.readAsArrayBuffer(file);
  }

  function resetAll() {
    App.state.fileName = null;
    App.state.fileSize = 0;
    App.state.format = null;
    App.state.packets = [];
    App.state.filteredPackets = [];
    App.state.selectedPacketNo = null;
    App.state.activeProtocol = "ALL";
    App.state.searchQuery = "";

    var fileInput = getEl("file-input");
    if (fileInput) {
      fileInput.value = "";
    }

    var badge = getEl("file-status-badge");
    if (badge) {
      badge.textContent = "Dosya yüklenmedi";
      badge.classList.remove("loaded");
    }

    var resetBtn = getEl("btn-reset");
    if (resetBtn) {
      resetBtn.disabled = true;
    }

    setText("kpi-packets", "0");
    setText("kpi-bytes", "0 B");
    setText("kpi-ips", "0");
    setText("kpi-alerts", "0");
    setText("kpi-creds", "0");

    var filterInput = getEl("packet-filter-input");
    if (filterInput) {
      filterInput.value = "";
    }
    syncChipUI("ALL");
    updatePacketCountLabel(0, 0);

    renderTableEmptyState(
      getEl("packet-table-body"),
      "Henüz analiz edilecek paket yok",
      "Bir .pcap / .cap / .pcapng dosyası yükleyin veya Demo PCAP seçeneğini deneyin."
    );
    renderDetailEmptyState("Detayları görmek için bir paket seçin");
    clearHexView();

    setStatus(DEFAULT_STATUS_TEXT, "ready");
    document.dispatchEvent(new CustomEvent("pcap:reset"));
    showToast("Analiz verileri temizlendi.", "info");
  }

  /* ------------------------------------------------------------------------
     Olay Bağlantıları (Init)
     ------------------------------------------------------------------------ */

  function initTabs() {
    var tabButtons = document.querySelectorAll(".tab-btn[data-tab]");
    var tabPanels = document.querySelectorAll(".tab-panel");

    App.switchTab = function switchTab(tabId) {
      var targetPanel = getEl("tab-" + tabId);
      if (!targetPanel) return;

      tabButtons.forEach(function (btn) {
        var isActive = btn.getAttribute("data-tab") === tabId;
        btn.classList.toggle("active", isActive);
        btn.setAttribute("aria-selected", isActive ? "true" : "false");
      });

      tabPanels.forEach(function (panel) {
        var isTarget = panel.id === "tab-" + tabId;
        panel.classList.toggle("active", isTarget);
        panel.hidden = !isTarget;
      });

      document.dispatchEvent(new CustomEvent("pcap:tabchange", { detail: { tab: tabId } }));
    };

    tabButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var tabId = btn.getAttribute("data-tab");
        if (tabId) {
          App.switchTab(tabId);
        }
      });
    });
  }

  function initDropZone() {
    var dropZone = getEl("drop-zone");
    var fileInput = getEl("file-input");
    var selectBtn = getEl("btn-select-file");
    if (!dropZone || !fileInput) return;

    // Dosya seçicide .pcapng uzantısını da görünür kıl
    fileInput.accept = ".pcap,.cap,.pcapng";

    var dragDepth = 0;

    function clearDragState() {
      dragDepth = 0;
      dropZone.classList.remove("drag-over");
    }

    window.addEventListener("dragover", function (e) {
      e.preventDefault();
    });
    window.addEventListener("drop", function (e) {
      e.preventDefault();
    });

    if (selectBtn) {
      selectBtn.addEventListener("click", function (e) {
        e.stopPropagation();
        fileInput.click();
      });
    }

    dropZone.addEventListener("click", function (e) {
      if (e.target.closest("#btn-select-file")) {
        return;
      }
      fileInput.click();
    });

    dropZone.addEventListener("keydown", function (e) {
      if (e.target !== dropZone) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });

    fileInput.addEventListener("change", function () {
      var file = fileInput.files && fileInput.files[0];
      if (file) {
        readAndProcessFile(file);
      }
      fileInput.value = "";
    });

    dropZone.addEventListener("dragenter", function (e) {
      e.preventDefault();
      e.stopPropagation();
      dragDepth += 1;
      dropZone.classList.add("drag-over");
    });

    dropZone.addEventListener("dragover", function (e) {
      e.preventDefault();
      e.stopPropagation();
      if (e.dataTransfer) {
        e.dataTransfer.dropEffect = "copy";
      }
      dropZone.classList.add("drag-over");
    });

    dropZone.addEventListener("dragleave", function (e) {
      e.preventDefault();
      e.stopPropagation();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0 || (e.relatedTarget && !dropZone.contains(e.relatedTarget))) {
        clearDragState();
      }
    });

    dropZone.addEventListener("drop", function (e) {
      e.preventDefault();
      e.stopPropagation();
      clearDragState();

      var files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length > 0) {
        readAndProcessFile(files[0]);
      }
    });
  }

  function initHeaderButtons() {
    var demoBtn = getEl("btn-load-demo");
    var resetBtn = getEl("btn-reset");

    if (demoBtn) {
      demoBtn.addEventListener("click", function () {
        if (!App.DemoGenerator || typeof App.DemoGenerator.generate !== "function") {
          showToast("Demo üretici modülü (demoGenerator.js) yüklenemedi.", "error");
          return;
        }
        try {
          var demo = App.DemoGenerator.generate();
          if (!demo || !(demo.buffer instanceof ArrayBuffer)) {
            showToast("Demo PCAP verisi üretilemedi.", "error");
            return;
          }
          processBuffer(demo.buffer, demo.fileName || "demo_dfir_senaryo.pcap");
        } catch (err) {
          showToast(
            err && err.message ? err.message : "Demo PCAP oluşturulurken hata oluştu.",
            "error"
          );
        }
      });
    }

    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        resetAll();
      });
    }
  }

  function initFilterBar() {
    var filterInput = getEl("packet-filter-input");
    var chips = document.querySelectorAll(".filter-chip");

    chips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        var raw = String(chip.getAttribute("data-filter") || "").trim().toUpperCase();
        App.state.activeProtocol = raw === "" || raw === "ALL" ? "ALL" : raw;
        syncChipUI(App.state.activeProtocol);
        applyFilters();
      });
    });

    if (filterInput) {
      filterInput.addEventListener("input", function () {
        App.state.searchQuery = filterInput.value;
        applyFilters();
      });

      filterInput.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && filterInput.value !== "") {
          e.preventDefault();
          filterInput.value = "";
          App.state.searchQuery = "";
          applyFilters();
        }
      });
    }
  }

  function initPacketInteractions() {
    var tbody = getEl("packet-table-body");
    var detailEl = getEl("packet-detail-tree");
    var hexEl = getEl("packet-hex-dump");

    if (tbody) {
      tbody.addEventListener("click", function (e) {
        var row = e.target && e.target.closest ? e.target.closest(".packet-row") : null;
        if (!row) return;
        var pktNo = row.getAttribute("data-no");
        if (pktNo) {
          selectPacket(pktNo, false);
        }
      });
    }

    if (detailEl) {
      detailEl.addEventListener("click", function (e) {
        var header = e.target && e.target.closest ? e.target.closest(".layer-header") : null;
        if (!header || !detailEl.contains(header)) return;

        var activeHeaders = detailEl.querySelectorAll(".layer-header.active-layer");
        for (var i = 0; i < activeHeaders.length; i++) {
          activeHeaders[i].classList.remove("active-layer");
        }
        header.classList.add("active-layer");

        var offset = parseInt(header.getAttribute("data-offset"), 10);
        var length = parseInt(header.getAttribute("data-length"), 10);

        if (
          hexEl &&
          App.HexViewer &&
          typeof App.HexViewer.highlight === "function" &&
          isFinite(offset) &&
          offset >= 0 &&
          isFinite(length) &&
          length > 0
        ) {
          App.HexViewer.highlight(hexEl, { offset: offset, length: length });
        }
      });
    }
  }

  // Global yardımcı API dışa aktarımları (Faz 3 & Faz 4 uyumluluğu için)
  App.showToast = showToast;
  App.formatBytes = formatBytes;
  App.setStatus = setStatus;
  App.processBuffer = processBuffer;
  App.applyFilters = applyFilters;
  App.selectPacket = selectPacket;
  App.resetAll = resetAll;

  function init() {
    initTabs();
    initDropZone();
    initHeaderButtons();
    initFilterBar();
    initPacketInteractions();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();