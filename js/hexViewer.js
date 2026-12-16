/* ==========================================================================
   PCAP Ağ Trafiği Analizörü (pcap-inspector) — Etkileşimli Hex & ASCII Görüntüleyici
   Saf Vanilla JS • file:// uyumlu • Harici bağımlılık yok
   ========================================================================== */

(function () {
  "use strict";

  window.PcapInspector = window.PcapInspector || {};

  var BYTES_PER_ROW = 16;
  var GAP_AFTER_COL = 7;
  var EMPTY_MESSAGE = "Ham bayt görünümü burada listelenir";
  var INDEX_PATTERN = /^\d+$/;

  // Her konteyner için aktif ham bayt dizisini sızıntısız sakla
  var containerBytes = typeof WeakMap === "function" ? new WeakMap() : null;

  /* ------------------------------------------------------------------------
     Yardımcı Fonksiyonlar
     ------------------------------------------------------------------------ */

  function padHex(num, width, uppercase) {
    var s = (num >>> 0).toString(16);
    if (uppercase) {
      s = s.toUpperCase();
    }
    while (s.length < width) {
      s = "0" + s;
    }
    return s;
  }

  function toPrintableAscii(byteVal) {
    return byteVal >= 0x20 && byteVal <= 0x7e
      ? String.fromCharCode(byteVal)
      : ".";
  }

  function getStoredBytes(containerEl) {
    if (containerBytes) {
      return containerBytes.get(containerEl) || null;
    }
    return containerEl._pcapHexBytes || null;
  }

  function setStoredBytes(containerEl, bytes) {
    if (containerBytes) {
      if (bytes) {
        containerBytes.set(containerEl, bytes);
      } else {
        containerBytes.delete(containerEl);
      }
      return;
    }
    containerEl._pcapHexBytes = bytes || null;
  }

  function normalizeBytes(rawBytes) {
    if (!rawBytes) {
      return null;
    }
    if (rawBytes instanceof Uint8Array) {
      return rawBytes;
    }
    if (Array.isArray(rawBytes)) {
      return rawBytes;
    }
    return null;
  }

  function getCellFromEventTarget(target, containerEl) {
    if (!target || target.nodeType !== 1) {
      return null;
    }
    var el = target;
    while (el && el !== containerEl) {
      if (
        (el.classList.contains("hex-byte") || el.classList.contains("hex-char")) &&
        el.hasAttribute("data-index")
      ) {
        return el;
      }
      el = el.parentNode;
    }
    return null;
  }

  function findRowAncestor(el, containerEl) {
    var cur = el;
    while (cur && cur !== containerEl) {
      if (cur.classList && cur.classList.contains("hex-row")) {
        return cur;
      }
      cur = cur.parentNode;
    }
    return null;
  }

  function clearClass(containerEl, className) {
    var nodes = containerEl.querySelectorAll("." + className);
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.remove(className);
    }
  }

  function setPairClass(containerEl, indexStr, className, shouldAdd) {
    if (!INDEX_PATTERN.test(indexStr)) {
      return;
    }
    var selector =
      '.hex-byte[data-index="' +
      indexStr +
      '"], .hex-char[data-index="' +
      indexStr +
      '"]';
    var pair = containerEl.querySelectorAll(selector);
    for (var i = 0; i < pair.length; i++) {
      if (shouldAdd) {
        pair[i].classList.add(className);
      } else {
        pair[i].classList.remove(className);
      }
    }
  }

  function readByteValue(containerEl, indexNum, indexStr) {
    var bytes = getStoredBytes(containerEl);
    if (bytes && indexNum >= 0 && indexNum < bytes.length) {
      return bytes[indexNum] & 0xff;
    }
    var hexNode = containerEl.querySelector('.hex-byte[data-index="' + indexStr + '"]');
    if (hexNode && hexNode.textContent) {
      var parsed = parseInt(hexNode.textContent.trim(), 16);
      if (isFinite(parsed)) {
        return parsed & 0xff;
      }
    }
    return null;
  }

  function formatByteDetail(offset, byteVal) {
    var hexOffset = padHex(offset, 4, true);
    var hexByte = padHex(byteVal, 2, true);
    var asciiChar = toPrintableAscii(byteVal);
    return (
      "Offset: 0x" +
      hexOffset +
      " (" +
      offset +
      ") | Hex: 0x" +
      hexByte +
      " | Dec: " +
      byteVal +
      " | ASCII: '" +
      asciiChar +
      "'"
    );
  }

  /* ------------------------------------------------------------------------
     Tek Seferlik Event Delegation Bağlantıları
     ------------------------------------------------------------------------ */

  function bindEvents(containerEl) {
    if (!containerEl || containerEl.dataset.bound === "true") {
      return;
    }
    containerEl.dataset.bound = "true";

    containerEl.addEventListener("mouseover", function (e) {
      var cell = getCellFromEventTarget(e.target, containerEl);
      if (!cell) {
        return;
      }
      var idxStr = cell.getAttribute("data-index");
      clearClass(containerEl, "hex-hover");
      setPairClass(containerEl, idxStr, "hex-hover", true);
    });

    containerEl.addEventListener("mouseout", function (e) {
      var cell = getCellFromEventTarget(e.target, containerEl);
      if (!cell) {
        return;
      }
      var idxStr = cell.getAttribute("data-index");
      setPairClass(containerEl, idxStr, "hex-hover", false);
    });

    containerEl.addEventListener("mouseleave", function () {
      clearClass(containerEl, "hex-hover");
    });

    containerEl.addEventListener("click", function (e) {
      var cell = getCellFromEventTarget(e.target, containerEl);
      if (!cell) {
        return;
      }
      var idxStr = cell.getAttribute("data-index");
      var idxNum = parseInt(idxStr, 10);
      if (!isFinite(idxNum) || idxNum < 0) {
        return;
      }

      clearClass(containerEl, "hex-active");
      setPairClass(containerEl, idxStr, "hex-active", true);

      var byteVal = readByteValue(containerEl, idxNum, idxStr);
      if (byteVal !== null) {
        containerEl.setAttribute("title", formatByteDetail(idxNum, byteVal));
      }
    });
  }

  /* ------------------------------------------------------------------------
     Genel API: clear, highlight, render
     ------------------------------------------------------------------------ */

  /**
   * Hex görüntüleyici içeriğini temizler ve Türkçe boş durum mesajını gösterir.
   * @param {HTMLElement} containerEl
   */
  function clear(containerEl) {
    if (!containerEl) {
      return;
    }
    setStoredBytes(containerEl, null);
    containerEl.removeAttribute("title");
    containerEl.textContent = "";

    var emptyDiv = document.createElement("div");
    emptyDiv.className = "hex-empty";
    emptyDiv.textContent = EMPTY_MESSAGE;
    containerEl.appendChild(emptyDiv);
  }

  /**
   * Belirtilen bayt aralığını hem Hex hem ASCII tarafında vurgular ve ilk satıra kaydırır.
   * @param {HTMLElement} containerEl
   * @param {{ offset: number, length: number }|null} range
   */
  function highlight(containerEl, range) {
    if (!containerEl) {
      return;
    }

    clearClass(containerEl, "hex-highlight");

    if (
      !range ||
      typeof range.offset !== "number" ||
      typeof range.length !== "number" ||
      !isFinite(range.offset) ||
      !isFinite(range.length) ||
      range.offset < 0 ||
      range.length <= 0
    ) {
      return;
    }

    var start = Math.floor(range.offset);
    var length = Math.floor(range.length);
    if (length <= 0) {
      return;
    }
    var end = start + length - 1;

    var cells = containerEl.querySelectorAll(".hex-byte[data-index], .hex-char[data-index]");
    var firstHighlighted = null;

    for (var i = 0; i < cells.length; i++) {
      var el = cells[i];
      var idx = parseInt(el.getAttribute("data-index"), 10);
      if (idx >= start && idx <= end) {
        el.classList.add("hex-highlight");
        if (!firstHighlighted) {
          firstHighlighted = el;
        }
      }
    }

    if (firstHighlighted) {
      var row = findRowAncestor(firstHighlighted, containerEl);
      if (row && typeof row.scrollIntoView === "function") {
        try {
          row.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (_err) {
          row.scrollIntoView();
        }
      }
    }
  }

  /**
   * Ham bayt verisini 16 baytlık satırlar halinde Hex & ASCII dökümü olarak çizer.
   * @param {HTMLElement} containerEl
   * @param {Uint8Array|number[]} rawBytes
   * @param {{ offset: number, length: number }|null} [highlightRange=null]
   */
  function render(containerEl, rawBytes, highlightRange) {
    if (!containerEl) {
      return;
    }

    bindEvents(containerEl);

    var bytes = normalizeBytes(rawBytes);
    if (!bytes || bytes.length === 0) {
      clear(containerEl);
      return;
    }

    setStoredBytes(containerEl, bytes);
    containerEl.removeAttribute("title");

    var totalLen = bytes.length;
    var fragment = document.createDocumentFragment();

    for (var rowStart = 0; rowStart < totalLen; rowStart += BYTES_PER_ROW) {
      var rowEl = document.createElement("div");
      rowEl.className = "hex-row";

      var offsetSpan = document.createElement("span");
      offsetSpan.className = "hex-offset";
      offsetSpan.textContent = padHex(rowStart, 4, false);

      var bytesSpan = document.createElement("span");
      bytesSpan.className = "hex-bytes";

      var asciiSpan = document.createElement("span");
      asciiSpan.className = "hex-ascii";

      for (var col = 0; col < BYTES_PER_ROW; col++) {
        var idx = rowStart + col;

        if (idx < totalLen) {
          var byteVal = bytes[idx] & 0xff;
          var idxStr = String(idx);

          var hexByteEl = document.createElement("span");
          hexByteEl.className = "hex-byte";
          hexByteEl.setAttribute("data-index", idxStr);
          hexByteEl.textContent = padHex(byteVal, 2, false);
          bytesSpan.appendChild(hexByteEl);

          var asciiCharEl = document.createElement("span");
          asciiCharEl.className = "hex-char";
          asciiCharEl.setAttribute("data-index", idxStr);
          asciiCharEl.textContent = toPrintableAscii(byteVal);
          asciiSpan.appendChild(asciiCharEl);
        } else {
          var padEl = document.createElement("span");
          padEl.className = "hex-byte hex-pad";
          padEl.setAttribute("aria-hidden", "true");
          padEl.textContent = "  ";
          bytesSpan.appendChild(padEl);
        }

        if (col === GAP_AFTER_COL) {
          var gapEl = document.createElement("span");
          gapEl.className = "hex-gap";
          gapEl.setAttribute("aria-hidden", "true");
          bytesSpan.appendChild(gapEl);
        }
      }

      rowEl.appendChild(offsetSpan);
      rowEl.appendChild(bytesSpan);
      rowEl.appendChild(asciiSpan);
      fragment.appendChild(rowEl);
    }

    containerEl.textContent = "";
    containerEl.appendChild(fragment);

    if (highlightRange) {
      highlight(containerEl, highlightRange);
    }
  }

  window.PcapInspector.HexViewer = {
    render: render,
    clear: clear,
    highlight: highlight
  };
})();