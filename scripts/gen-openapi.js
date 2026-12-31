#!/usr/bin/env node
/**
 * PanelKu Rust — OpenAPI 3.1 Generator (Fase v8-2)
 *
 * Single source of truth: the Rust code itself.
 * Scans every Axum `.route("path", verb(module::handler)...)` registration in crates/,
 * resolves each handler's signature (AuthUser, Path, Query<T>, Json<T>, Multipart),
 * the serde request structs (rename_all, rename, default, Option<T>, Vec<T>),
 * and RBAC `require_permission("resource", "action")` calls inside the handler body,
 * then emits a deterministic OpenAPI 3.1 document to:
 *
 *   crates/panelku-server/openapi/openapi.json
 *
 * The server embeds this file (include_str!) and serves it at /api/api-docs/spec.json.
 *
 * Usage:
 *   node scripts/gen-openapi.js           # regenerate
 *   node scripts/gen-openapi.js --check   # CI drift gate (exit 1 if out of date)
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const CRATES = path.join(ROOT, 'crates');
const OUT_FILE = path.join(CRATES, 'panelku-server', 'openapi', 'openapi.json');
const CHECK = process.argv.includes('--check');

// ── File helpers ──────────────────────────────────────────────────────────
function walk(dir, ext) {
  let out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (ent.name === 'target' || ent.name === 'tests') continue;
      out = out.concat(walk(full, ext));
    } else if (ent.name.endsWith(ext)) out.push(full);
  }
  return out;
}

const rsFiles = walk(CRATES, '.rs');
const srcCache = new Map();
function readSrc(f) {
  if (!srcCache.has(f)) srcCache.set(f, fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n'));
  return srcCache.get(f);
}
function crateOf(file) {
  return path.relative(CRATES, file).split(path.sep)[0];
}
function rel(file) {
  return path.relative(ROOT, file).split(path.sep).join('/');
}

/** Scan forward from `start` (just after an opening bracket) to its matching close. */
function matchClose(src, start, open, close) {
  let depth = 1;
  let i = start;
  while (i < src.length && depth > 0) {
    const ch = src[i];
    // line comment
    if (ch === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      i = nl === -1 ? src.length : nl + 1;
      continue;
    }
    // block comment
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    // raw string r"..." / r#"..."#
    const isRawStart =
      ch === 'r' &&
      !/[A-Za-z0-9_]/.test(src[i - 1] || '') &&
      (src[i + 1] === '"' || (src[i + 1] === '#' && /^#+"/.test(src.slice(i + 1, i + 6))));
    if (isRawStart) {
      const hashes = (src.slice(i + 1).match(/^#*/) || [''])[0];
      const terminator = '"' + hashes;
      const bodyStart = i + 1 + hashes.length + 1;
      const end = src.indexOf(terminator, bodyStart);
      i = end === -1 ? src.length : end + terminator.length;
      continue;
    }
    // normal string
    if (ch === '"') {
      i++;
      while (i < src.length) {
        if (src[i] === '\\') { i += 2; continue; }
        if (src[i] === '"') { i++; break; }
        i++;
      }
      continue;
    }
    // char literal ('x', '\n', '\'', '\u{..}') vs lifetime ('a)
    if (ch === "'") {
      const m = src.slice(i, i + 12).match(/^'(\\u\{[0-9a-fA-F]+\}|\\.|[^\\'])'/);
      if (m) { i += m[0].length; continue; }
      i++;
      continue;
    }
    if (ch === open) depth++;
    else if (ch === close) depth--;
    i++;
  }
  return i; // index just after the closing bracket
}

// ── 1. Collect route registrations ────────────────────────────────────────
const VERBS = ['get', 'post', 'put', 'delete', 'patch'];
const routes = []; // { path, method, handler: 'mod::fn', file }

for (const f of rsFiles) {
  const src = readSrc(f);
  let idx = 0;
  while ((idx = src.indexOf('.route(', idx)) !== -1) {
    const start = idx + '.route('.length;
    const end = matchClose(src, start, '(', ')');
    const body = src.slice(start, end - 1);
    idx = end;
    const pm = body.match(/^\s*"([^"]+)"\s*,([\s\S]+)$/);
    if (!pm) continue;
    const routePath = pm[1];
    const chain = pm[2];
    const verbRe = /\b(get|post|put|delete|patch|any)\s*\(\s*([A-Za-z_][\w:]*)\s*\)/g;
    let found = false;
    for (const vm of chain.matchAll(verbRe)) {
      found = true;
      const verbs = vm[1] === 'any' ? VERBS : [vm[1]];
      for (const v of verbs) routes.push({ path: routePath, method: v, handler: vm[2], file: f });
    }
    if (!found && /get_service|ServeFile|ServeDir/.test(chain)) continue;
  }
}

// Only document the JSON API surface (+ health/metrics probes).
function isApiPath(p) {
  return p.startsWith('/api/') || p === '/health' || p === '/metrics';
}
const apiRoutes = routes.filter((r) => isApiPath(r.path));

// ── 2. Handler resolution ─────────────────────────────────────────────────
const fnIndex = new Map(); // name -> [{file, sigStart}]
for (const f of rsFiles) {
  const src = readSrc(f);
  for (const m of src.matchAll(/(?:pub(?:\([^)]*\))?\s+)?async\s+fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(/g)) {
    if (!fnIndex.has(m[1])) fnIndex.set(m[1], []);
    fnIndex.get(m[1]).push({ file: f, at: m.index + m[0].length });
  }
}

function resolveHandler(route) {
  const parts = route.handler.split('::').filter((p) => p && p !== 'crate' && p !== 'self' && p !== 'super');
  const fnName = parts[parts.length - 1];
  const modName = parts.length > 1 ? parts[parts.length - 2] : null;
  const candidates = fnIndex.get(fnName) || [];
  if (candidates.length === 0) return null;
  const crate = crateOf(route.file);
  const score = (c) => {
    let s = 0;
    if (crateOf(c.file) === crate) s += 4;
    if (modName && path.basename(c.file, '.rs') === modName) s += 8;
    if (!modName && c.file === route.file) s += 8;
    return s;
  };
  return [...candidates].sort((a, b) => score(b) - score(a) || a.file.localeCompare(b.file))[0];
}

/** Extract the body of a fn whose `(` signature opener is at `at`. */
function fnBody(src, at) {
  const sigEnd = matchClose(src, at, '(', ')');
  const braceAt = src.indexOf('{', sigEnd);
  if (braceAt === -1) return { sigEnd, body: '' };
  const bodyEnd = matchClose(src, braceAt + 1, '{', '}');
  return { sigEnd, body: src.slice(braceAt + 1, bodyEnd - 1) };
}

/**
 * RBAC permissions enforced by a handler body, following thin delegating
 * wrappers such as `get_s3_config(user, ..) -> get_remote_config(user, ..)`.
 */
function permissionsIn(body, file, depth, visited) {
  const perms = [];
  for (const pm of body.matchAll(/require_permission\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)/g)) {
    const key = `${pm[1]}:${pm[2]}`;
    if (!perms.includes(key)) perms.push(key);
  }
  if (perms.length || depth >= 3) return perms;
  for (const cm of body.matchAll(/\b([a-z_][a-z0-9_]*)\s*\(\s*(?:&\s*)?user\b/g)) {
    const callee = cm[1];
    if (visited.has(callee)) continue;
    visited.add(callee);
    const cands = (fnIndex.get(callee) || []).slice().sort(
      (a, b) => (b.file === file) - (a.file === file) || (crateOf(b.file) === crateOf(file)) - (crateOf(a.file) === crateOf(file))
    );
    if (!cands.length) continue;
    const csrc = readSrc(cands[0].file);
    const { body: cbody } = fnBody(csrc, cands[0].at);
    for (const p of permissionsIn(cbody, cands[0].file, depth + 1, visited)) {
      if (!perms.includes(p)) perms.push(p);
    }
  }
  return perms;
}

function handlerDetails(route) {
  const loc = resolveHandler(route);
  const out = {
    fnName: route.handler.split('::').pop(),
    module: route.handler.includes('::') ? route.handler.split('::').slice(-2, -1)[0] : path.basename(route.file, '.rs'),
    auth: false,
    apiKey: false,
    jsonType: null,
    queryType: null,
    multipart: false,
    permissions: [],
    doc: '',
    file: loc ? loc.file : route.file,
  };
  if (!loc) return out;
  const src = readSrc(loc.file);
  const { sigEnd, body: handlerBody } = fnBody(src, loc.at);
  const sig = src.slice(loc.at, sigEnd - 1).replace(/\s+/g, ' ');

  out.auth = /\bAuthUser\b/.test(sig);
  out.apiKey = /\b(AgentAuth|ApiKeyAuth|HeaderMap)\b/.test(sig) && route.path.startsWith('/api/agent');
  out.multipart = /\bMultipart\b/.test(sig);
  const jm = sig.match(/\bJson\s*<\s*([A-Za-z_][\w:]*(?:<[^>]*>)?)\s*>/);
  if (jm) out.jsonType = jm[1].split('::').pop();
  const qm = sig.match(/\bQuery\s*<\s*([A-Za-z_][\w:]*(?:<[^>]*>)?)\s*>/);
  if (qm) out.queryType = qm[1].split('::').pop();

  out.permissions = permissionsIn(handlerBody, loc.file, 0, new Set([out.fnName]));
  if (!out.auth && /\bAuthUser\b/.test(handlerBody)) out.auth = true;

  // rustdoc `///` lines directly above the fn
  const fnLineStart = src.lastIndexOf('\n', src.lastIndexOf('fn ' + out.fnName, loc.at)) + 1;
  const before = src.slice(0, fnLineStart).split('\n');
  const docs = [];
  for (let i = before.length - 2; i >= 0; i--) {
    const line = before[i].trim();
    if (line.startsWith('///')) docs.unshift(line.replace(/^\/\/\/\s?/, ''));
    else if (line.startsWith('#[')) continue;
    else break;
  }
  out.doc = docs.join(' ').trim();
  return out;
}

// ── 3. Serde struct → JSON Schema ─────────────────────────────────────────
const structIndex = new Map(); // name -> [{file, start, end, attrs}]
for (const f of rsFiles) {
  const src = readSrc(f);
  for (const m of src.matchAll(/((?:[ \t]*#\[[^\n]*\]\s*\n)*)[ \t]*pub(?:\([^)]*\))?\s+struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*\{/g)) {
    const start = m.index + m[0].length;
    const end = matchClose(src, start, '{', '}');
    if (!structIndex.has(m[2])) structIndex.set(m[2], []);
    structIndex.get(m[2]).push({ file: f, attrs: m[1] || '', body: src.slice(start, end - 1) });
  }
}

function caseConvert(name, rule) {
  if (!rule) return name;
  const words = name.split('_').filter(Boolean);
  switch (rule) {
    case 'camelCase':
      return words.map((w, i) => (i === 0 ? w : w[0].toUpperCase() + w.slice(1))).join('');
    case 'PascalCase':
      return words.map((w) => w[0].toUpperCase() + w.slice(1)).join('');
    case 'kebab-case':
      return words.join('-');
    case 'SCREAMING_SNAKE_CASE':
      return name.toUpperCase();
    case 'lowercase':
      return name.toLowerCase();
    default:
      return name;
  }
}

const components = {};
const PRIMITIVES = {
  String: { type: 'string' }, str: { type: 'string' }, '&str': { type: 'string' }, char: { type: 'string' },
  Uuid: { type: 'string', format: 'uuid' },
  bool: { type: 'boolean' },
  i8: { type: 'integer' }, i16: { type: 'integer' }, i32: { type: 'integer', format: 'int32' },
  i64: { type: 'integer', format: 'int64' }, isize: { type: 'integer' },
  u8: { type: 'integer', minimum: 0 }, u16: { type: 'integer', minimum: 0 },
  u32: { type: 'integer', format: 'int32', minimum: 0 }, u64: { type: 'integer', format: 'int64', minimum: 0 },
  usize: { type: 'integer', minimum: 0 },
  f32: { type: 'number', format: 'float' }, f64: { type: 'number', format: 'double' },
  Value: {}, 'serde_json::Value': {},
};

function splitGenerics(s) {
  const parts = [];
  let depth = 0, cur = '';
  for (const ch of s) {
    if (ch === '<' || ch === '(' || ch === '[') depth++;
    if (ch === '>' || ch === ')' || ch === ']') depth--;
    if (ch === ',' && depth === 0) { parts.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function typeToSchema(rawType, ctxFile, depth) {
  let t = rawType.trim().replace(/\s+/g, ' ');
  if (PRIMITIVES[t] !== undefined) return { ...PRIMITIVES[t] };
  const short = t.split('::').pop();
  if (PRIMITIVES[short] !== undefined) return { ...PRIMITIVES[short] };
  const gm = t.match(/^([\w:]+)\s*<([\s\S]+)>$/);
  if (gm) {
    const outer = gm[1].split('::').pop();
    const args = splitGenerics(gm[2]);
    if (outer === 'Option' || outer === 'Box' || outer === 'Arc') return typeToSchema(args[0], ctxFile, depth);
    if (outer === 'Vec' || outer === 'HashSet' || outer === 'BTreeSet' || outer === 'VecDeque') {
      return { type: 'array', items: typeToSchema(args[0], ctxFile, depth) };
    }
    if (outer === 'HashMap' || outer === 'BTreeMap' || outer === 'Map') {
      return { type: 'object', additionalProperties: typeToSchema(args[args.length - 1] || 'Value', ctxFile, depth) };
    }
    return {};
  }
  if (t.startsWith('(')) return { type: 'array' };
  if (structIndex.has(short) && depth < 6) {
    ensureComponent(short, ctxFile, depth + 1);
    return { $ref: `#/components/schemas/${short}` };
  }
  return {};
}

function pickStruct(name, ctxFile) {
  const list = structIndex.get(name);
  if (!list || list.length === 0) return null;
  const crate = ctxFile ? crateOf(ctxFile) : null;
  return (
    list.find((s) => s.file === ctxFile) ||
    list.find((s) => crate && crateOf(s.file) === crate) ||
    list[0]
  );
}

function ensureComponent(name, ctxFile, depth = 0) {
  if (components[name]) return true;
  const st = pickStruct(name, ctxFile);
  if (!st) return false;
  components[name] = { type: 'object' }; // reserve (recursion guard)
  const renameAll = (st.attrs.match(/rename_all\s*=\s*"([^"]+)"/) || [])[1];
  const structDefault = /#\[serde\([^\]]*\bdefault\b/.test(st.attrs);
  const properties = {};
  const required = [];
  let pendingAttrs = [];
  let pendingDoc = [];
  for (const rawLine of st.body.split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('///')) { pendingDoc.push(line.replace(/^\/\/\/\s?/, '')); continue; }
    if (line.startsWith('//')) continue;
    if (line.startsWith('#[')) { pendingAttrs.push(line); continue; }
    const fm = line.match(/^(?:pub(?:\([^)]*\))?\s+)?(r#)?([A-Za-z_]\w*)\s*:\s*(.+?),?\s*$/);
    if (!fm) { pendingAttrs = []; pendingDoc = []; continue; }
    const attrs = pendingAttrs.join(' ');
    pendingAttrs = [];
    const doc = pendingDoc.join(' ');
    pendingDoc = [];
    if (/serde\([^)]*\bskip(_deserializing)?\b/.test(attrs) || /serde\([^)]*\bflatten\b/.test(attrs)) continue;
    const fieldName = fm[2];
    const rustType = fm[3].replace(/,$/, '').trim();
    const renamed = (attrs.match(/rename\s*=\s*"([^"]+)"/) || [])[1];
    const jsonName = renamed || caseConvert(fieldName, renameAll);
    const schema = typeToSchema(rustType, st.file, depth);
    const aliases = [...attrs.matchAll(/alias\s*=\s*"([^"]+)"/g)].map((a) => a[1]);
    if (aliases.length) schema['x-aliases'] = aliases;
    if (doc) schema.description = doc;
    properties[jsonName] = schema;
    const optional = /^(std::option::)?Option\s*</.test(rustType) || /serde\([^)]*\bdefault\b/.test(attrs) || structDefault;
    if (!optional) required.push(jsonName);
  }
  const schema = { type: 'object', properties };
  if (required.length) schema.required = required;
  schema['x-rust-type'] = `${rel(st.file)}::${name}`;
  components[name] = schema;
  return true;
}

// ── 4. Build document ─────────────────────────────────────────────────────
const TAG_DESCRIPTIONS = {
  auth: 'Authentication, sessions, 2FA, Passkey/WebAuthn, SSO & LDAP',
  users: 'User accounts & profiles',
  roles: 'RBAC roles & granular permissions',
  updater: 'Auto-updater, rollback & update history',
  waf: 'Web Application Firewall, Threat Map & CrowdSec',
  xdr: 'Unified XDR & stateful SIEM correlation',
  gateway: 'Anti-DDoS edge gateway, nftables & threat feeds',
  vulnerabilities: 'Vulnerability scanner, CISA KEV & virtual patching',
  autoheal: 'Auto-heal incidents & AI decisions',
  cluster: 'Zero-trust mTLS cluster fleet',
  agent: 'Cluster agent API (X-API-Key)',
  filemanager: 'File manager operations',
  database: 'Database credentials, explorer & backups',
  docker: 'Docker containers, images & app store',
  websites: 'Websites, vhosts & deployment',
};

function tagFor(p) {
  if (p === '/health' || p === '/metrics') return 'system-probes';
  const seg = p.replace(/^\/api\//, '').split('/')[0] || 'root';
  return seg.replace(/[{}*]/g, '') || 'root';
}

function humanize(fnName) {
  const s = fnName.replace(/_/g, ' ').trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

const errorResponses = {
  400: { $ref: '#/components/responses/BadRequest' },
  401: { $ref: '#/components/responses/Unauthorized' },
  403: { $ref: '#/components/responses/Forbidden' },
  404: { $ref: '#/components/responses/NotFound' },
  500: { $ref: '#/components/responses/InternalError' },
};

const paths = {};
const tagSet = new Map();
const opIds = new Set();
const stats = { operations: 0, authenticated: 0, rbac: 0, withBody: 0, unresolved: 0 };

const sortedRoutes = [...apiRoutes].sort(
  (a, b) => a.path.localeCompare(b.path) || VERBS.indexOf(a.method) - VERBS.indexOf(b.method)
);

for (const r of sortedRoutes) {
  const specPath = r.path.replace(/\{\*([A-Za-z_]\w*)\}/g, '{$1}');
  const d = handlerDetails(r);
  if (!resolveHandler(r)) stats.unresolved++;
  const tag = tagFor(r.path);
  tagSet.set(tag, (tagSet.get(tag) || 0) + 1);

  let opId = `${d.module}_${d.fnName}`.replace(/[^A-Za-z0-9_]/g, '_');
  if (opIds.has(opId)) opId = `${opId}_${r.method}`;
  let n = 2;
  while (opIds.has(opId)) opId = `${d.module}_${d.fnName}_${r.method}_${n++}`;
  opIds.add(opId);

  const op = {
    tags: [tag],
    operationId: opId,
    summary: d.doc ? d.doc.split(/(?<=\.)\s/)[0].slice(0, 120) : humanize(d.fnName),
  };
  const descParts = [];
  if (d.doc) descParts.push(d.doc);
  descParts.push(`Handler: \`${d.module}::${d.fnName}\` (${rel(d.file)})`);
  if (d.permissions.length) descParts.push(`RBAC: ${d.permissions.map((p) => '`' + p + '`').join(' or ')}`);
  op.description = descParts.join('\n\n');

  const params = [];
  for (const pm of r.path.matchAll(/\{(\*?)([A-Za-z_]\w*)\}/g)) {
    params.push({
      name: pm[2],
      in: 'path',
      required: true,
      schema: { type: 'string' },
      ...(pm[1] ? { description: 'Wildcard path segment (may contain "/")' } : {}),
    });
  }
  if (d.queryType) {
    const qName = d.queryType.replace(/<.*$/, '');
    if (ensureComponent(qName, d.file)) {
      const q = components[qName];
      for (const [pname, pschema] of Object.entries(q.properties || {})) {
        const { description, ...rest } = pschema;
        params.push({
          name: pname,
          in: 'query',
          required: (q.required || []).includes(pname),
          schema: Object.keys(rest).length ? rest : { type: 'string' },
          ...(description ? { description } : {}),
        });
      }
    } else if (/HashMap|Value/.test(d.queryType)) {
      params.push({ name: 'params', in: 'query', required: false, style: 'form', explode: true, schema: { type: 'object', additionalProperties: { type: 'string' } } });
    }
  }
  if (params.length) op.parameters = params;

  if (d.multipart) {
    op.requestBody = {
      required: true,
      content: { 'multipart/form-data': { schema: { type: 'object', additionalProperties: true } } },
    };
    stats.withBody++;
  } else if (d.jsonType) {
    const jName = d.jsonType.replace(/<.*$/, '');
    let schema;
    if (jName === 'Value' || jName === 'serde_json') schema = { type: 'object', additionalProperties: true };
    else if (/^(Vec|HashMap|BTreeMap)$/.test(jName)) schema = typeToSchema(d.jsonType, d.file, 0);
    else if (ensureComponent(jName, d.file)) schema = { $ref: `#/components/schemas/${jName}` };
    else schema = { type: 'object', additionalProperties: true };
    op.requestBody = { required: true, content: { 'application/json': { schema } } };
    stats.withBody++;
  }

  op.responses = {
    200: {
      description: 'Successful response (standard PanelKu envelope)',
      content: { 'application/json': { schema: { $ref: '#/components/schemas/ApiResponse' } } },
    },
  };
  if (op.requestBody || params.length) op.responses[400] = errorResponses[400];
  if (d.auth || d.apiKey) {
    op.responses[401] = errorResponses[401];
    stats.authenticated++;
  }
  if (d.permissions.length) {
    op.responses[403] = errorResponses[403];
    op['x-rbac'] = d.permissions;
    stats.rbac++;
  }
  if (r.path.includes('{')) op.responses[404] = errorResponses[404];
  op.responses[500] = errorResponses[500];

  if (d.apiKey) op.security = [{ apiKeyAuth: [] }, { bearerAuth: [] }];
  else if (d.auth) op.security = [{ bearerAuth: [] }];
  else op.security = [];

  op['x-handler'] = `${rel(d.file)}::${d.fnName}`;

  if (!paths[specPath]) paths[specPath] = {};
  if (!paths[specPath][r.method]) {
    paths[specPath][r.method] = op;
    stats.operations++;
  }
}

const sortedComponents = {};
const baseSchemas = {
  ApiResponse: {
    type: 'object',
    description: 'Standard PanelKu JSON envelope returned by every API handler (panelku_core::response::ok).',
    required: ['success'],
    properties: {
      success: { type: 'boolean' },
      message: { type: 'string' },
      data: { description: 'Endpoint-specific payload' },
    },
  },
  ErrorResponse: {
    type: 'object',
    description: 'Error envelope produced by panelku_core::AppError.',
    required: ['success', 'message'],
    properties: {
      success: { type: 'boolean', const: false },
      message: { type: 'string' },
      error: { type: 'string' },
    },
  },
};
for (const k of Object.keys(baseSchemas)) sortedComponents[k] = baseSchemas[k];
for (const k of Object.keys(components).sort()) sortedComponents[k] = components[k];

function errResp(desc) {
  return { description: desc, content: { 'application/json': { schema: { $ref: '#/components/schemas/ErrorResponse' } } } };
}

const doc = {
  openapi: '3.1.0',
  info: {
    title: 'PanelKu Rust Engine API',
    version: '0.0.0',
    summary: 'Self-hosted Linux server control panel — REST API',
    description:
      'Auto-generated from Rust source by `scripts/gen-openapi.js` (single source of truth: Axum route ' +
      'registrations, handler signatures, serde request structs, and RBAC `require_permission` calls). ' +
      'CI fails on drift (`node scripts/gen-openapi.js --check`). `info.version` is patched at runtime ' +
      'with the running binary version.',
    license: { name: 'MIT', identifier: 'MIT' },
  },
  servers: [{ url: '/', description: 'Current PanelKu instance' }],
  security: [{ bearerAuth: [] }],
  tags: [...tagSet.keys()].sort().map((t) => ({
    name: t,
    description: TAG_DESCRIPTIONS[t] || `${t} endpoints (${tagSet.get(t)} operations)`,
  })),
  paths,
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT', description: 'Access token from POST /api/auth/login' },
      apiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key', description: 'Per-user / agent API key' },
    },
    responses: {
      BadRequest: errResp('Invalid request payload or parameters'),
      Unauthorized: errResp('Missing, invalid or expired credentials'),
      Forbidden: errResp('Authenticated but missing the required RBAC permission'),
      NotFound: errResp('Resource not found'),
      InternalError: errResp('Unexpected server error'),
    },
    schemas: sortedComponents,
  },
  'x-panelku-stats': {
    paths: Object.keys(paths).length,
    operations: stats.operations,
    authenticated: stats.authenticated,
    rbacGuarded: stats.rbac,
    withRequestBody: stats.withBody,
    schemas: Object.keys(sortedComponents).length,
    unresolvedHandlers: stats.unresolved,
  },
};

const output = JSON.stringify(doc, null, 1) + '\n';

if (CHECK) {
  const existing = fs.existsSync(OUT_FILE) ? fs.readFileSync(OUT_FILE, 'utf8').replace(/\r\n/g, '\n') : '';
  if (existing !== output) {
    console.error('ERROR: crates/panelku-server/openapi/openapi.json is out of date with the Rust sources.');
    console.error('Run `node scripts/gen-openapi.js` and commit the result.');
    process.exit(1);
  }
  console.log(
    `OpenAPI spec up to date: ${doc['x-panelku-stats'].paths} paths, ${stats.operations} operations, ` +
      `${Object.keys(sortedComponents).length} schemas.`
  );
  process.exit(0);
}

fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
fs.writeFileSync(OUT_FILE, output);
console.log(`Wrote ${rel(OUT_FILE)} (${(output.length / 1024).toFixed(1)} KB)`);
console.log(JSON.stringify(doc['x-panelku-stats']));
