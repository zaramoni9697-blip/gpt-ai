/* Minimal, dependency-free ZIP writer (STORE method).
 *
 * Runs inside the Android WebView so the phone can produce a real .zip with no
 * server round-trip. Output is a standards-compliant archive: unzip, Windows
 * Explorer, macOS Archive Utility and Android's Files app all open it.
 */
(function (root) {
  'use strict';

  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[i] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    }
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function dosTime(d) {
    return ((d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() / 2)) & 0xFFFF;
  }
  function dosDate(d) {
    return (((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()) & 0xFFFF;
  }

  /**
   * @param {Array<{path: string, content: string}|[string, string]>} files
   * @returns {Uint8Array} the .zip bytes
   */
  function makeZip(files) {
    const enc = new TextEncoder();
    const now = new Date();
    const time = dosTime(now);
    const date = dosDate(now);

    const entries = files.map((f) => {
      const path = Array.isArray(f) ? f[0] : f.path;
      const content = Array.isArray(f) ? f[1] : f.content;
      const nameBytes = enc.encode(path);
      const dataBytes = enc.encode(content == null ? '' : content);
      return { nameBytes, dataBytes, crc: crc32(dataBytes) };
    });

    // ---- sizes -----------------------------------------------------------
    const LOCAL = 30;
    const CENTRAL = 46;
    const EOCD = 22;
    let localSize = 0;
    let centralSize = 0;
    for (const e of entries) {
      localSize += LOCAL + e.nameBytes.length + e.dataBytes.length;
      centralSize += CENTRAL + e.nameBytes.length;
    }
    const total = localSize + centralSize + EOCD;

    const out = new Uint8Array(total);
    const view = new DataView(out.buffer);
    let off = 0;
    const offsets = [];

    // ---- local file headers + data --------------------------------------
    for (const e of entries) {
      offsets.push(off);
      view.setUint32(off, 0x04034b50, true); off += 4;   // signature
      view.setUint16(off, 20, true); off += 2;           // version needed
      view.setUint16(off, 0x0800, true); off += 2;       // flags: UTF-8 names
      view.setUint16(off, 0, true); off += 2;            // method: store
      view.setUint16(off, time, true); off += 2;
      view.setUint16(off, date, true); off += 2;
      view.setUint32(off, e.crc, true); off += 4;
      view.setUint32(off, e.dataBytes.length, true); off += 4;
      view.setUint32(off, e.dataBytes.length, true); off += 4;
      view.setUint16(off, e.nameBytes.length, true); off += 2;
      view.setUint16(off, 0, true); off += 2;            // extra length
      out.set(e.nameBytes, off); off += e.nameBytes.length;
      out.set(e.dataBytes, off); off += e.dataBytes.length;
    }

    // ---- central directory ----------------------------------------------
    const centralStart = off;
    entries.forEach((e, i) => {
      view.setUint32(off, 0x02014b50, true); off += 4;   // signature
      view.setUint16(off, 20, true); off += 2;           // version made by
      view.setUint16(off, 20, true); off += 2;           // version needed
      view.setUint16(off, 0x0800, true); off += 2;
      view.setUint16(off, 0, true); off += 2;
      view.setUint16(off, time, true); off += 2;
      view.setUint16(off, date, true); off += 2;
      view.setUint32(off, e.crc, true); off += 4;
      view.setUint32(off, e.dataBytes.length, true); off += 4;
      view.setUint32(off, e.dataBytes.length, true); off += 4;
      view.setUint16(off, e.nameBytes.length, true); off += 2;
      view.setUint16(off, 0, true); off += 2;            // extra
      view.setUint16(off, 0, true); off += 2;            // comment
      view.setUint16(off, 0, true); off += 2;            // disk
      view.setUint16(off, 0, true); off += 2;            // internal attrs
      view.setUint32(off, 0o100644 * 0x10000, true); off += 4; // unix mode
      view.setUint32(off, offsets[i], true); off += 4;   // local header offset
      out.set(e.nameBytes, off); off += e.nameBytes.length;
    });

    // ---- end of central directory ---------------------------------------
    view.setUint32(off, 0x06054b50, true); off += 4;      // signature
    view.setUint16(off, 0, true); off += 2;               // this disk
    view.setUint16(off, 0, true); off += 2;               // disk w/ central dir
    view.setUint16(off, entries.length, true); off += 2;  // entries on this disk
    view.setUint16(off, entries.length, true); off += 2;  // entries total
    view.setUint32(off, centralSize, true); off += 4;     // central dir size
    view.setUint32(off, centralStart, true); off += 4;    // central dir offset
    view.setUint16(off, 0, true); off += 2;               // comment length

    return out;
  }

  function toBase64(bytes) {
    let bin = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(bin);
  }

  const api = { makeZip, crc32, toBase64 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SentinelZip = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
