#!/usr/bin/env node
/**
 * PanelKu Rust — Automated Frontend/Backend Contract & Security Gate
 *
 * Verifies:
 *  1. Syntax validity of every custom JS file in public/js/
 *  2. Zero CSP-blocking inline HTML event attributes (onclick=, onchange=, etc.)
 *  3. Runtime VM resolution of all data-lp-*, LP.call*, and registerInlineHandler bindings
 *  4. Alignment of all frontend API calls against backend Axum .route(...) definitions
 *  5. Zero duplicate Axum route paths across crates/
 *
 * Usage: node scripts/audit-contracts.js
 */

'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');

function walk(dir, ext) {
  let out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out = out.concat(walk(full, ext));
    else if (ent.name.endsWith(ext)) out.push(full);
  }
  return out;
}

function makeSandbox() {
  const noop = () => {};
  const dummyEl = () =>
    new Proxy(
      {
        style: new Proxy({ setProperty: noop }, { get: (t, p) => (p in t ? t[p] : ''), set: () => true }),
        classList: { add: noop, remove: noop, toggle: () => false, contains: () => false },
        dataset: {},
        addEventListener: noop,
        removeEventListener: noop,
        setAttribute: noop,
        getAttribute: () => '',
        hasAttribute: () => false,
        querySelector: () => dummyEl(),
        querySelectorAll: () => [],
        appendChild: noop,
        remove: noop,
        focus: noop,
        click: noop,
        closest: () => null,
        getBoundingClientRect: () => ({ width: 800, height: 400, left: 0, top: 0 }),
        innerHTML: '',
        textContent: '',
        value: '',
      },
      {
        get(t, p) {
          return p in t ? t[p] : noop;
        },
        set(t, p, v) {
          t[p] = v;
          return true;
        },
      }
    );

  const storage = new Map();
  const sandbox = {
    console: { log: noop, warn: noop, error: noop, info: noop },
    setTimeout: () => 1,
    clearTimeout: noop,
    setInterval: () => 1,
    clearInterval: noop,
    requestAnimationFrame: () => 1,
    cancelAnimationFrame: noop,
    addEventListener: noop,
    removeEventListener: noop,
    innerWidth: 1280,
    innerHeight: 800,
    fetch: () =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve({ success: true, data: {} }),
        text: () => Promise.resolve(''),
      }),
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    sessionStorage: { getItem: () => null, setItem: noop, removeItem: noop },
    location: {
      origin: 'http://127.0.0.1:54321',
      pathname: '/dashboard',
      search: '',
      hash: '',
      href: 'http://127.0.0.1:54321/dashboard',
      reload: noop,
    },
    history: { pushState: noop, replaceState: noop },
    navigator: { clipboard: { writeText: () => Promise.resolve() }, userAgent: 'NodeAudit' },
    document: {
      readyState: 'loading',
      documentElement: dummyEl(),
      body: dummyEl(),
      head: dummyEl(),
      addEventListener: noop,
      removeEventListener: noop,
      getElementById: () => dummyEl(),
      querySelector: () => dummyEl(),
      querySelectorAll: () => [],
      createElement: () => dummyEl(),
      createTextNode: () => dummyEl(),
    },
    bootstrap: {
      Modal: function () {
        return { show: noop, hide: noop };
      },
      Offcanvas: { getOrCreateInstance: () => ({ show: noop, hide: noop }) },
      Tab: function () {
        return { show: noop };
      },
      Tooltip: function () {},
    },
    Chart: function () {
      return { destroy: noop, update: noop };
    },
    io: () => ({ on: noop, off: noop, emit: noop, disconnect: noop }),
    Terminal: function () {
      return { loadAddon: noop, open: noop, onData: noop, write: noop, dispose: noop };
    },
    FitAddon: {
      FitAddon: function () {
        return { fit: noop };
      },
    },
    CodeMirror: {
      fromTextArea: () => ({ setValue: noop, getValue: () => '', on: noop, setOption: noop, refresh: noop }),
    },
    URLSearchParams,
    URL,
    Blob: function () {},
    FormData: function () {
      return { append: noop };
    },
    FileReader: function () {},
    MutationObserver: function () {
      return { observe: noop, disconnect: noop };
    },
    ResizeObserver: function () {
      return { observe: noop, disconnect: noop };
    },
    IntersectionObserver: function () {
      return { observe: noop, disconnect: noop };
    },
    CustomEvent: function () {},
    Event: function () {},
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  return vm.createContext(sandbox);
}

function stripComments(js) {
  return js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

function getTemplateScripts(htmlContent) {
  const srcs = [];
  const inlines = [];
  for (const m of htmlContent.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"'?]+)/i);
    if (srcMatch) {
      let s = srcMatch[1];
      if (s.startsWith('/public/')) s = s.slice(7);
      if (s.startsWith('/js/') && !s.endsWith('.min.js') && !s.includes('codemirror')) {
        srcs.push(path.join(ROOT, 'public', s.slice(1)));
      }
    } else if (body.trim()) {
      const cleanJs = body.replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, '""');
      inlines.push(cleanJs);
    }
  }
  return { srcs, inlines };
}

function routeToRegex(routePat) {
  let p = routePat.trim();
  if (p.startsWith('/api/')) p = p.slice(4);
  else if (p === '/api') p = '/';
  p = p
    .replace(/\{\*[^}]+\}/g, '@@WILDCARD@@')
    .replace(/\{[^}]+\}/g, '@@SEG@@')
    .replace(/:\*[a-zA-Z_][\w]*/g, '@@WILDCARD@@')
    .replace(/:[a-zA-Z_][\w]*/g, '@@SEG@@');
  const escaped = p.replace(/[.+?^$()|[\]\\]/g, '\\$&');
  return new RegExp('^' + escaped.replace(/@@WILDCARD@@/g, '.+').replace(/@@SEG@@/g, '[^/]+') + '$');
}

function normalizeFrontendPath(rawUrl) {
  let u = rawUrl.replace(/\$\{[^}]+\}/g, '__SEG__').split('?')[0].trim();
  if (u.startsWith('/api/')) u = u.slice(4);
  if (!u.startsWith('/')) return null;
  if (u.length > 1 && u.endsWith('/')) u = u.slice(0, -1);
  return u;
}

const errors = [];

const allJs = walk(path.join(ROOT, 'public', 'js'), '.js').filter(
  (f) => !f.endsWith('.min.js') && !f.includes('codemirror')
);
const customJs = allJs.filter((f) => !f.endsWith('world-map-data.js'));
const allHtml = walk(path.join(ROOT, 'templates'), '.html');
const rsFiles = walk(path.join(ROOT, 'crates'), '.rs');

// ── Check 1: JS Syntax ───────────────────────────────────────────────────
let syntaxFail = 0;
for (const f of allJs) {
  try {
    new vm.Script(fs.readFileSync(f, 'utf8'), { filename: f });
  } catch (e) {
    syntaxFail++;
    errors.push(`[JS SYNTAX] ${path.relative(ROOT, f)}: ${e.message}`);
  }
}
console.log(`[1/5] JS syntax checked (${allJs.length} files): ${syntaxFail} errors`);

// ── Check 2: CSP Inline Event Attributes ─────────────────────────────────
const inlineRe =
  /\s(on(?:click|change|submit|input|keyup|keydown|keypress|focus|blur|load|error|mouseover|mouseout|mousedown|mouseup|dblclick|contextmenu))\s*=/gi;
let cspFail = 0;
for (const f of allHtml) {
  const rel = path.relative(ROOT, f);
  fs.readFileSync(f, 'utf8')
    .split(/\r?\n/)
    .forEach((line, idx) => {
      for (const m of line.matchAll(inlineRe)) {
        cspFail++;
        errors.push(`[CSP INLINE] ${rel}:L${idx + 1}: ${m[1]}`);
      }
    });
}
console.log(`[2/5] CSP inline HTML attributes (${allHtml.length} templates): ${cspFail} errors`);

// ── Check 3: VM Handler Resolution (data-lp-*, LP.call, inline callbacks) ─
const layoutHtml = fs.readFileSync(path.join(ROOT, 'templates', 'layout.html'), 'utf8');
const layoutScripts = getTemplateScripts(layoutHtml);
const dataAttrRe = /\bdata-lp-(click|change|input|submit|enter|ctrl-enter)\s*=\s*["']([^"']+)["']/g;
const lpCallRe = /\bLP\.call(?:Raw)?\s*\(\s*['"]([^'"]+)['"]/g;
const builtins = new Set([
  'LP', 'Math', 'JSON', 'Date', 'Object', 'Array', 'Number', 'String', 'Boolean',
  'Promise', 'URL', 'URLSearchParams', 'RegExp', 'Error', 'Map', 'Set',
  'window', 'document', 'localStorage', 'sessionStorage', 'location', 'history',
  'console', 'bootstrap', 'Chart',
]);

const handlerFailSet = new Set();
let totalHandlersChecked = 0;

for (const tplPath of allHtml) {
  const relTpl = path.relative(ROOT, tplPath);
  const html = fs.readFileSync(tplPath, 'utf8');
  const usesLayout = html.includes('extends "layout.html"') || html.includes("extends 'layout.html'");
  const tplScripts = getTemplateScripts(html);

  const ctx = makeSandbox();
  const appJsPath = path.join(ROOT, 'public', 'js', 'app.js');
  const filesToLoad =
    relTpl === path.join('templates', 'layout.html')
      ? [...layoutScripts.srcs]
      : usesLayout
        ? [...layoutScripts.srcs, ...tplScripts.srcs]
        : [...tplScripts.srcs];
  if (!filesToLoad.includes(appJsPath) && fs.existsSync(appJsPath)) {
    filesToLoad.unshift(appJsPath);
  }

  for (const jsFile of filesToLoad) {
    if (!fs.existsSync(jsFile)) {
      handlerFailSet.add(`[MISSING JS] ${relTpl} -> ${path.relative(ROOT, jsFile)}`);
      continue;
    }
    try {
      vm.runInContext(fs.readFileSync(jsFile, 'utf8'), ctx, { filename: jsFile });
    } catch (e) {
      handlerFailSet.add(`[VM LOAD] ${relTpl} -> ${path.relative(ROOT, jsFile)}: ${e.message}`);
    }
  }
  const inlinesToLoad =
    relTpl === path.join('templates', 'layout.html')
      ? [...layoutScripts.inlines]
      : usesLayout
        ? [...layoutScripts.inlines, ...tplScripts.inlines]
        : [...tplScripts.inlines];
  for (const code of inlinesToLoad) {
    try {
      vm.runInContext(code, ctx, { filename: relTpl + '#inline' });
    } catch (e) {
      handlerFailSet.add(`[VM INLINE] ${relTpl}: ${e.message}`);
    }
  }

  html.split(/\r?\n/).forEach((line, idx) => {
    for (const m of line.matchAll(dataAttrRe)) {
      const expr = m[2].trim();
      if (expr.includes('{{') || expr.includes('${')) continue;
      totalHandlersChecked++;
      const resolved = ctx.LP && ctx.LP._resolveFn ? ctx.LP._resolveFn(expr) : null;
      if (typeof resolved !== 'function') {
        handlerFailSet.add(`[UNRESOLVED] ${relTpl}:L${idx + 1} data-lp-${m[1]}="${expr}"`);
      }
    }
  });

  const sourcesToInspect = tplScripts.srcs
    .filter((f) => fs.existsSync(f))
    .map((f) => ({ name: path.relative(ROOT, f), code: stripComments(fs.readFileSync(f, 'utf8')) }));
  for (const srcObj of sourcesToInspect) {
    srcObj.code.split(/\r?\n/).forEach((line, idx) => {
      for (const m of line.matchAll(lpCallRe)) {
        const expr = m[1].trim();
        if (expr.includes('${')) continue;
        totalHandlersChecked++;
        const resolved = ctx.LP._resolveFn(expr);
        if (typeof resolved !== 'function') {
          handlerFailSet.add(`[UNRESOLVED LP.call] ${srcObj.name}:L${idx + 1} "${expr}"`);
        }
      }
    });
    let pos = 0;
    while ((pos = srcObj.code.indexOf('registerInlineHandler(', pos)) !== -1) {
      let start = pos + 'registerInlineHandler('.length;
      let depth = 1,
        i = start,
        inS = null,
        esc = false;
      for (; i < srcObj.code.length && depth > 0; i++) {
        const ch = srcObj.code[i];
        if (inS) {
          if (esc) {
            esc = false;
            continue;
          }
          if (ch === '\\') {
            esc = true;
            continue;
          }
          if (ch === inS) inS = null;
          continue;
        }
        if (ch === '"' || ch === "'" || ch === '`') {
          inS = ch;
          continue;
        }
        if (ch === '(') depth++;
        else if (ch === ')') depth--;
      }
      const body = srcObj.code.slice(start, i - 1);
      const lineNo = srcObj.code.slice(0, pos).split(/\r?\n/).length;
      for (const dm of body.matchAll(/\b([A-Z][A-Za-z0-9_]*)\.([a-zA-Z_$][\w$]*)\s*\(/g)) {
        const [, objName, methName] = dm;
        if (builtins.has(objName)) continue;
        totalHandlersChecked++;
        const obj = ctx[objName];
        if (!obj || typeof obj[methName] !== 'function') {
          handlerFailSet.add(`[UNRESOLVED CALLBACK] ${srcObj.name}:L${lineNo} ${objName}.${methName}()`);
        }
      }
      pos = i;
    }
  }
}
for (const e of handlerFailSet) errors.push(e);
console.log(`[3/5] VM handler resolution (${totalHandlersChecked} bindings): ${handlerFailSet.size} errors`);

// ── Check 4: Duplicate Axum Routes & Route Map ───────────────────────────
const backendRoutes = [];
const seenRoutes = new Map();
let dupCount = 0;

for (const f of rsFiles) {
  const src = fs.readFileSync(f, 'utf8');
  const rel = path.relative(ROOT, f);
  let idx = 0;
  while ((idx = src.indexOf('.route(', idx)) !== -1) {
    let start = idx + 7,
      depth = 1,
      inStr = false,
      esc = false,
      i = start;
    for (; i < src.length && depth > 0; i++) {
      const ch = src[i];
      if (inStr) {
        if (esc) {
          esc = false;
          continue;
        }
        if (ch === '\\') {
          esc = true;
          continue;
        }
        if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') {
        inStr = true;
        continue;
      }
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
    }
    const callBody = src.slice(start, i - 1);
    const pm = callBody.match(/^\s*"([^"]+)"\s*,([\s\S]+)$/);
    if (pm) {
      const pat = pm[1];
      const chain = pm[2];
      if (!seenRoutes.has(pat)) seenRoutes.set(pat, []);
      seenRoutes.get(pat).push(rel);
      const methods = new Set();
      for (const mm of chain.matchAll(/\b(get|post|put|delete|patch|any)\s*\(/g)) {
        const verb = mm[1].toUpperCase();
        if (verb === 'ANY') ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'].forEach((v) => methods.add(v));
        else methods.add(verb);
      }
      if (methods.size === 0) methods.add('GET');
      for (const verb of methods) {
        backendRoutes.push({ verb, pat, regex: routeToRegex(pat), file: rel });
      }
    }
    idx = i;
  }
}

for (const [pat, files] of seenRoutes.entries()) {
  if (files.length > 1) {
    dupCount++;
    errors.push(`[DUP ROUTE] "${pat}" registered ${files.length}x: ${files.join(', ')}`);
  }
}
console.log(`[4/5] Unique Axum routes (${seenRoutes.size} paths, ${backendRoutes.length} method pairs): ${dupCount} duplicates`);

// ── Check 5: Frontend API Calls <-> Backend Axum Routes ──────────────────
const apiCalls = [];
for (const f of [...customJs, ...allHtml]) {
  const rel = path.relative(ROOT, f);
  fs.readFileSync(f, 'utf8')
    .split(/\r?\n/)
    .forEach((line, idx) => {
      if (/^\s*\/\//.test(line)) return;
      for (const m of line.matchAll(/\bLP\.(get|post|put|patch|del|delete)\s*\(\s*(['"`])([^'"`]+)\2/g)) {
        const verbMap = { get: 'GET', post: 'POST', put: 'PUT', patch: 'PATCH', del: 'DELETE', delete: 'DELETE' };
        const u = normalizeFrontendPath(m[3]);
        if (u) apiCalls.push({ file: rel, line: idx + 1, verb: verbMap[m[1]], url: u });
      }
      for (const m of line.matchAll(/\._req\s*\(\s*['"](GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*(['"`])([^'"`]+)\2/gi)) {
        const u = normalizeFrontendPath(m[3]);
        if (u) apiCalls.push({ file: rel, line: idx + 1, verb: m[1].toUpperCase(), url: u });
      }
      for (const m of line.matchAll(/\bLP\.api\s*\(\s*['"](GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*(['"`])([^'"`]+)\2/gi)) {
        const u = normalizeFrontendPath(m[3]);
        if (u) apiCalls.push({ file: rel, line: idx + 1, verb: m[1].toUpperCase(), url: u });
      }
      for (const m of line.matchAll(/\bLP\.api\s*\(\s*(['"`])(\/[^'"`]+)\1\s*,\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/gi)) {
        const u = normalizeFrontendPath(m[2]);
        if (u) apiCalls.push({ file: rel, line: idx + 1, verb: m[3].toUpperCase(), url: u });
      }
    });
}

let apiFail = 0;
for (const c of apiCalls) {
  if (c.url.startsWith('/__SEG__')) continue;
  const matched = backendRoutes.some((r) => r.verb === c.verb && r.regex.test(c.url));
  if (!matched) {
    apiFail++;
    errors.push(`[API MISMATCH] ${c.file}:L${c.line}: ${c.verb} /api${c.url}`);
  }
}
console.log(`[5/5] API contract alignment (${apiCalls.length} frontend calls): ${apiFail} errors`);

if (errors.length > 0) {
  console.error('\n=== AUDIT FAILED ===');
  for (const e of errors) console.error('  ' + e);
  process.exit(1);
}

console.log('\n=== ALL 5 CONTRACT & SECURITY CHECKS PASSED (0 ERRORS) ===');
process.exit(0);
