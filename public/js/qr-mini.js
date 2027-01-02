/**
 * PanelKu Minimal Self-Contained QR Code Encoder (CSP-safe, zero dependencies).
 * Implements ISO/IEC 18004 QR Code Model 2, Byte Mode, ECC Level L (versions 1-15).
 * Exposes window.PanelKuQR.toSvgDataUrl(text, cellSize, margin) -> data:image/svg+xml;base64,...
 */
(function (root) {
  'use strict';

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  function gfMul(a, b) {
    return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
  }

  function rsGeneratorPoly(ecLen) {
    let g = [1];
    for (let i = 0; i < ecLen; i++) {
      const next = new Array(g.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < g.length; j++) {
        next[j] ^= g[j];
        next[j + 1] ^= gfMul(g[j], factor);
      }
      g = next;
    }
    return g;
  }

  function rsCompute(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const res = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ res[0];
      for (let j = 0; j < ecLen - 1; j++) res[j] = res[j + 1];
      res[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) {
          res[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return res;
  }

  // Version table for ECC Level L: [version]: { ecPerBlock, blocks: [[count, dataCodewords], ...], align: [...] }
  const VERSIONS_L = [
    null,
    { ec: 7,  blocks: [[1, 19]],  align: [] },
    { ec: 10, blocks: [[1, 34]],  align: [6, 18] },
    { ec: 15, blocks: [[1, 55]],  align: [6, 22] },
    { ec: 20, blocks: [[1, 80]],  align: [6, 26] },
    { ec: 26, blocks: [[1, 108]], align: [6, 30] },
    { ec: 18, blocks: [[2, 68]],  align: [6, 34] },
    { ec: 20, blocks: [[2, 78]],  align: [6, 22, 38] },
    { ec: 24, blocks: [[2, 97]],  align: [6, 24, 42] },
    { ec: 30, blocks: [[2, 116]], align: [6, 26, 46] },
    { ec: 18, blocks: [[2, 68], [2, 69]], align: [6, 28, 50] },
    { ec: 20, blocks: [[4, 81]],  align: [6, 30, 54] },
    { ec: 24, blocks: [[2, 92], [2, 93]], align: [6, 32, 58] },
    { ec: 26, blocks: [[4, 107]], align: [6, 34, 62] },
    { ec: 30, blocks: [[3, 115], [1, 116]], align: [6, 26, 46, 66] },
    { ec: 22, blocks: [[5, 87], [1, 88]], align: [6, 26, 48, 70] },
  ];

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        const c2 = str.charCodeAt(++i);
        const cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function totalDataBytes(ver) {
    const spec = VERSIONS_L[ver];
    return spec.blocks.reduce((sum, [cnt, dc]) => sum + cnt * dc, 0);
  }

  function selectVersion(byteLen) {
    for (let v = 1; v < VERSIONS_L.length; v++) {
      const lenBits = v <= 9 ? 8 : 16;
      const capBits = totalDataBytes(v) * 8;
      if (4 + lenBits + byteLen * 8 <= capBits) return v;
    }
    return -1;
  }

  function buildDataCodewords(bytes, ver) {
    const capacity = totalDataBytes(ver);
    const lenBits = ver <= 9 ? 8 : 16;
    const bits = [];
    const pushBits = (val, n) => {
      for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, lenBits);
    for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
    // Terminator
    const termLen = Math.min(4, capacity * 8 - bits.length);
    pushBits(0, termLen);
    // Pad to byte boundary
    while (bits.length % 8 !== 0) bits.push(0);
    const out = new Uint8Array(capacity);
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      out[i >> 3] = b;
    }
    const padBytes = [0xec, 0x11];
    let p = 0;
    for (let i = bits.length >> 3; i < capacity; i++) {
      out[i] = padBytes[p++ & 1];
    }
    return out;
  }

  function interleaveBlocks(data, ver) {
    const spec = VERSIONS_L[ver];
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    let maxData = 0;
    for (const [count, dc] of spec.blocks) {
      for (let b = 0; b < count; b++) {
        const slice = data.subarray(offset, offset + dc);
        dataBlocks.push(slice);
        ecBlocks.push(rsCompute(slice, spec.ec));
        offset += dc;
        if (dc > maxData) maxData = dc;
      }
    }
    const result = [];
    for (let i = 0; i < maxData; i++) {
      for (const blk of dataBlocks) if (i < blk.length) result.push(blk[i]);
    }
    for (let i = 0; i < spec.ec; i++) {
      for (const blk of ecBlocks) result.push(blk[i]);
    }
    return new Uint8Array(result);
  }

  function bchFormatInfo(mask) {
    // ECC L = 01 (binary)
    const data = (0b01 << 3) | mask;
    let d = data << 10;
    const poly = 0b10100110111;
    for (let i = 14; i >= 10; i--) {
      if ((d >> i) & 1) d ^= poly << (i - 10);
    }
    return ((data << 10) | d) ^ 0b101010000010010;
  }

  function bchVersionInfo(ver) {
    let d = ver << 12;
    const poly = 0b1111100100101;
    for (let i = 17; i >= 12; i--) {
      if ((d >> i) & 1) d ^= poly << (i - 12);
    }
    return (ver << 12) | d;
  }

  function createMatrix(ver) {
    const size = 17 + 4 * ver;
    const modules = Array.from({ length: size }, () => new Int8Array(size)); // 0=empty, 1=white, 2=black
    const reserved = Array.from({ length: size }, () => new Uint8Array(size));

    const setMod = (r, c, black, isFunc) => {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      modules[r][c] = black ? 2 : 1;
      if (isFunc) reserved[r][c] = 1;
    };

    const drawFinder = (tr, tc) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
          const isBlack =
            inOuter &&
            (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
          setMod(tr + r, tc + c, isBlack, true);
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    // Alignment patterns
    const pos = VERSIONS_L[ver].align;
    for (let i = 0; i < pos.length; i++) {
      for (let j = 0; j < pos.length; j++) {
        const cr = pos[i];
        const cc = pos[j];
        if (reserved[cr][cc]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const black = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setMod(cr + dr, cc + dc, black, true);
          }
        }
      }
    }

    // Reserve format info areas
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        if (!reserved[8][i]) setMod(8, i, false, true);
        if (!reserved[i][8]) setMod(i, 8, false, true);
      }
    }
    for (let i = 0; i < 8; i++) {
      if (!reserved[8][size - 1 - i]) setMod(8, size - 1 - i, false, true);
      if (i < 7 && !reserved[size - 1 - i][8]) setMod(size - 1 - i, 8, false, true);
    }
    // Dark module
    setMod(size - 8, 8, true, true);

    // Version info (v >= 7)
    if (ver >= 7) {
      const vinfo = bchVersionInfo(ver);
      for (let i = 0; i < 18; i++) {
        const bit = ((vinfo >> i) & 1) === 1;
        const r = Math.floor(i / 3);
        const c = size - 11 + (i % 3);
        setMod(r, c, bit, true);
        setMod(c, r, bit, true);
      }
    }

    return { size, modules, reserved };
  }

  function applyFormatInfo(modules, size, mask) {
    const info = bchFormatInfo(mask);
    for (let i = 0; i < 15; i++) {
      const bit = ((info >> i) & 1) === 1 ? 2 : 1;
      // Vertical copy (left)
      if (i < 6) modules[i][8] = bit;
      else if (i < 8) modules[i + 1][8] = bit;
      else modules[size - 15 + i][8] = bit;
      // Horizontal copy (top)
      if (i < 8) modules[8][size - 1 - i] = bit;
      else if (i < 9) modules[8][15 - i] = bit;
      else modules[8][14 - i] = bit;
    }
  }

  function maskCondition(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function placeData(modules, reserved, size, codewords, mask) {
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let i = 0; i < size; i++) {
        const r = upward ? size - 1 - i : i;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          if (reserved[r][c]) continue;
          let dark = false;
          if (bitIdx < totalBits) {
            dark = ((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) === 1;
            bitIdx++;
          }
          if (maskCondition(mask, r, c)) dark = !dark;
          modules[r][c] = dark ? 2 : 1;
        }
      }
      upward = !upward;
    }
  }

  function penaltyScore(modules, size) {
    let score = 0;
    // Rule 1: runs of same color >= 5
    for (let r = 0; r < size; r++) {
      let run = 1;
      for (let c = 1; c < size; c++) {
        if (modules[r][c] === modules[r][c - 1]) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else run = 1;
      }
    }
    for (let c = 0; c < size; c++) {
      let run = 1;
      for (let r = 1; r < size; r++) {
        if (modules[r][c] === modules[r - 1][c]) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else run = 1;
      }
    }
    // Rule 2: 2x2 blocks
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = modules[r][c];
        if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
          score += 3;
        }
      }
    }
    // Rule 4: balance
    let dark = 0;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) if (modules[r][c] === 2) dark++;
    }
    const pct = (dark * 100) / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }

  function encodeMatrix(text) {
    const bytes = utf8Bytes(String(text || ''));
    const ver = selectVersion(bytes.length);
    if (ver < 0) throw new Error('QR payload too large (max ~520 bytes)');
    const data = buildDataCodewords(bytes, ver);
    const codewords = interleaveBlocks(data, ver);

    let bestModules = null;
    let bestScore = Infinity;
    let size = 17 + 4 * ver;
    for (let mask = 0; mask < 8; mask++) {
      const m = createMatrix(ver);
      size = m.size;
      placeData(m.modules, m.reserved, size, codewords, mask);
      applyFormatInfo(m.modules, size, mask);
      const sc = penaltyScore(m.modules, size);
      if (sc < bestScore) {
        bestScore = sc;
        bestModules = m.modules;
      }
    }
    return { size, modules: bestModules };
  }

  function toSvg(text, cellSize, margin) {
    const cell = cellSize || 4;
    const quiet = margin != null ? margin : 4;
    const { size, modules } = encodeMatrix(text);
    const dim = (size + quiet * 2) * cell;
    let path = '';
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (modules[r][c] === 2) {
          path += `M${(c + quiet) * cell},${(r + quiet) * cell}h${cell}v${cell}h-${cell}z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${path}" fill="#0f172a"/></svg>`;
  }

  function toSvgDataUrl(text, cellSize, margin) {
    const svg = toSvg(text, cellSize, margin);
    let b64;
    if (typeof btoa === 'function') {
      b64 = btoa(unescape(encodeURIComponent(svg)));
    } else if (typeof Buffer !== 'undefined') {
      b64 = Buffer.from(svg, 'utf8').toString('base64');
    } else {
      return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    }
    return 'data:image/svg+xml;base64,' + b64;
  }

  const api = { encodeMatrix, toSvg, toSvgDataUrl };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.PanelKuQR = api;
})(typeof window !== 'undefined' ? window : globalThis);
