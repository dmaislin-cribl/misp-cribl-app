var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key2 of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key2) && key2 !== except)
        __defProp(to, key2, { get: () => from[key2], enumerable: !(desc = __getOwnPropDesc(from, key2)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// backend/sync.ts
var sync_exports = {};
__export(sync_exports, {
  onRequest: () => onRequest
});
module.exports = __toCommonJS(sync_exports);

// shared/types.ts
var BUCKETS = ["ip", "domain", "url", "hash", "email"];
var TLP_LEVELS = ["clear", "green", "amber", "amber+strict", "red"];
var IOC_COLUMNS = [
  "indicator",
  "ioc_type",
  "misp_type",
  "misp_category",
  "misp_score",
  "misp_tlp",
  "misp_tags",
  "misp_galaxies",
  "misp_event",
  "misp_event_uuid",
  "misp_attr_uuid",
  "misp_org",
  "misp_first_seen",
  "misp_last_seen",
  "misp_expires",
  "misp_source"
];
function isStixSource(s) {
  return s.kind === "taxii" || s.kind === "stix-url" || s.kind === "demo-taxii" || s.kind === "demo-stix";
}
var PREFIX_PATTERN = /^[a-z][a-z0-9_]{0,39}$/;
function sanitizePrefix(input) {
  const s = input.toLowerCase().replace(/[^a-z0-9_]/g, "_").slice(0, 40);
  return /^[a-z]/.test(s) ? s : `p_${s}`.slice(0, 40);
}
function isValidPrefix(prefix) {
  return PREFIX_PATTERN.test(prefix);
}
function tlpRank(t) {
  const i = TLP_LEVELS.indexOf(t);
  return i < 0 ? 0 : i;
}
function lookupFile(prefix, bucket) {
  return `${prefix}_${bucket}.csv`;
}
var HOUR = 36e5;
var TICK_SLACK = 5 * 6e4;
function dailySlot(hourUtc, now) {
  const d = new Date(now);
  d.setUTCHours(hourUtc, 0, 0, 0);
  if (d.getTime() > now)
    d.setUTCDate(d.getUTCDate() - 1);
  return d.getTime();
}
function isDue(p, st, now) {
  if (!p.enabled)
    return false;
  const last2 = st?.lastRunAt ?? 0;
  switch (p.schedule.mode) {
    case "hourly":
      return now - last2 >= HOUR - TICK_SLACK;
    case "every4h":
      return now - last2 >= 4 * HOUR - TICK_SLACK;
    case "daily":
      if ((st?.lastScheduledAt ?? last2) >= dailySlot(p.schedule.hourUtc, now))
        return false;
      return st?.lastStatus !== "failed" || now - last2 >= HOUR - TICK_SLACK;
    default:
      return false;
  }
}

// shared/keys.ts
var SEARCH_GROUP = "default_search";
var APP_NAME = "MISP Intel Bridge";
var PRODUCER = `Cribl ${APP_NAME}`;
var LOOKUP_TAG = "misp-intel-bridge";
var K = {
  sources: "cfg/sources",
  profiles: "cfg/profiles",
  hunts: "cfg/hunts",
  /** Indicators added to or removed from a feed's lookups by hand (see shared/edits.ts). */
  edits: (pid) => `cfg/edits/${pid}`,
  /** Values never published by any feed (see shared/exclusions.ts). */
  exclusions: "cfg/exclusions",
  state: (pid) => `state/${pid}`,
  snapIndex: (pid) => `snap/${pid}/index`,
  snapChunk: (pid, n) => `snap/${pid}/${n}`,
  hashChunk: (pid, n) => `snaphash/${pid}/${n}`,
  runIndex: "runs/index",
  run: (id) => `runs/${id}`,
  audit: "audit",
  /** Stream/Edge lookups saved but not deployed yet (survives Factory reset). */
  pending: "deploy/pending",
  /** Short lease so two runs of one profile never overlap. */
  lock: (pid) => `lock/${pid}`,
  onboarding: (userKey) => `onboarding/${userKey}`,
  /** Latest automatic retro-hunt for a feed (see backend/retro.ts). */
  retro: (pid) => `retro/${pid}`,
  /** Latest daily Lake history snapshot for a feed (see backend/history.ts). */
  history: (pid) => `history/${pid}`,
  /** Latest Stream-hits-to-sightings window for a feed (see backend/streamHits.ts). */
  streamHits: (pid) => `streamhits/${pid}`,
  /** Indicator-day pairs already sent as sightings to a source, so retries never count twice. */
  sightings: (sourceId) => `sightings/${sourceId}`,
  /** KV schema version and the last upgrade-hook migration (see shared/migrate.ts). */
  schema: "meta/schema"
};
var RESET_FIXED = [K.sources, K.profiles, K.hunts, K.runIndex, K.audit];
var RUN_INDEX_MAX = 60;

// shared/schema.ts
var LOOKUP_SCHEMA_VERSION = 1;
var SCHEMA_TAG = `misp-intel-schema-v${LOOKUP_SCHEMA_VERSION}`;
var DESCRIPTIONS = {
  indicator: { type: "string", description: "The value to match: an IP, domain, URL, hash or email address. Domains, emails, hashes and IPv6 are lower-case. The lookup key." },
  ioc_type: { type: "enum", values: BUCKETS, description: "Indicator family. Each family also has its own lookup (<prefix>_<type>)." },
  misp_type: { type: "string", description: 'Original type at the source, e.g. ip-dst, domain, sha256, or "manual" for a hand edit.' },
  misp_category: { type: "string", description: "Source category, e.g. Network activity, Payload delivery." },
  misp_score: { type: "number", description: "Confidence from 0 to 100 (decay score, or the app\u2019s score). Use it for severity: 85+ high, 70+ medium." },
  misp_tlp: { type: "enum", values: TLP_LEVELS, description: "Traffic Light Protocol, lower-case. Keep restricted intel (amber, red) out of widely shared alerts." },
  misp_tags: { type: "list", description: "Source tags, separated by |." },
  misp_galaxies: { type: "list", description: "MISP galaxies such as MITRE ATT&CK techniques and threat actors, separated by |." },
  misp_event: { type: "string", description: "Event or report title (for a hand edit: its note)." },
  misp_event_uuid: { type: "string", description: "Event UUID at the source." },
  misp_attr_uuid: { type: "string", description: 'Attribute UUID: always set on a match, so `isnotempty(misp_attr_uuid)` means "matched". Hand edits start with manual-.' },
  misp_org: { type: "string", description: "Creating organization (for a hand edit: who added it)." },
  misp_first_seen: { type: "timestamp", description: "First seen, ISO 8601 UTC." },
  misp_last_seen: { type: "timestamp", description: "Last seen, ISO 8601 UTC." },
  misp_expires: { type: "timestamp", description: "When the app stops publishing it, ISO 8601 UTC; empty for no expiry." },
  misp_source: { type: "string", description: "Connection or feed the indicator came from." }
};
var LOOKUP_COLUMNS = IOC_COLUMNS.map((name) => ({ name, ...DESCRIPTIONS[name] }));

// shared/kvlimits.ts
var KV_MAX_VALUE = 100 * 1024;
var KV_SAFE_VALUE = 90 * 1024;
var KV_BULK_MAX_ENTRIES = 1e4;
var KV_BULK_SAFE_BODY = 20 * 1024 * 1024;
function byteLen(s) {
  return new TextEncoder().encode(s).length;
}
function fitList(list, maxBytes = KV_SAFE_VALUE) {
  let out = list;
  while (out.length > 1 && byteLen(JSON.stringify(out)) > maxBytes)
    out = out.slice(0, Math.max(1, Math.floor(out.length * 0.85)));
  return out;
}
function clip(s, max) {
  if (s == null)
    return s;
  return s.length > max ? `${s.slice(0, max - 1)}\u2026` : s;
}

// shared/targets.ts
function limitRows(iocs, max) {
  if (!max || max <= 0 || iocs.length <= max)
    return iocs;
  const ranked = iocs.map((ioc, i) => ({ ioc, i })).sort((a, b) => b.ioc.misp_score - a.ioc.misp_score || b.ioc.misp_last_seen.localeCompare(a.ioc.misp_last_seen) || a.i - b.i);
  const keep = new Set(ranked.slice(0, max).map((x) => x.i));
  return iocs.filter((_, i) => keep.has(i));
}
function allLookupFile(prefix) {
  return `${prefix}_all.csv`;
}
function lookupTargets(p) {
  const perBucket = p.filters.buckets.map((bucket) => ({ bucket, file: lookupFile(p.prefix, bucket) }));
  const per = perBucket.map((x) => x.file);
  const auto = new Set(p.targets.autoDeploy ?? []);
  const out = [];
  if (p.targets.search) {
    const allFile = allLookupFile(p.prefix);
    out.push({ kind: "search", group: SEARCH_GROUP, maxTlp: p.filters.maxTlp, perBucket, allFile, files: [...per, allFile], storage: p.targets.searchStorage ?? "memory", autoDeploy: false });
  }
  const node = (kind, group, maxTlp) => {
    const lim = p.targets.groupLimits?.[group];
    const allowed = lim?.buckets ? new Set(lim.buckets) : void 0;
    const mine = allowed ? perBucket.filter((x) => allowed.has(x.bucket)) : perBucket;
    return { kind, group, maxTlp, perBucket: mine, files: mine.map((x) => x.file), storage: "memory", autoDeploy: auto.has(group), ...lim?.maxRows ? { maxRows: lim.maxRows } : {} };
  };
  for (const group of p.targets.stream)
    out.push(node("stream", group, p.targets.streamMaxTlp));
  for (const group of p.targets.edge)
    out.push(node("edge", group, p.targets.edgeMaxTlp));
  return out;
}

// shared/deploy.ts
var PENDING_KEY = K.pending;
var COMMIT_PREFIX = "MISP Intel Bridge";
var EMPTY_PENDING = { groups: {} };
function lookupPaths(group, file) {
  const base = `groups/${group}/data/lookups/`;
  const meta = `${file.replace(/\.csv$/i, "")}.yml`;
  return [`${base}${file}`, `${base}${meta}`];
}
function configLabel(path) {
  if (path.endsWith("/pipelines/route.yml"))
    return "Routes";
  const m = /\/pipelines\/([^/]+)\/conf\.yml$/.exec(path);
  return m ? `Pipeline ${m[1]}` : path;
}
function mergePending(prev, group, kind, files, reason, now, config = []) {
  const groups = { ...prev?.groups ?? {} };
  const cur = groups[group];
  const paths = [.../* @__PURE__ */ new Set([...cur?.config ?? [], ...config])].sort();
  groups[group] = {
    kind,
    files: [.../* @__PURE__ */ new Set([...cur?.files ?? [], ...files])].sort(),
    ...paths.length ? { config: paths } : {},
    reasons: [reason, ...(cur?.reasons ?? []).filter((r) => r !== reason)].slice(0, 10),
    updatedAt: now
  };
  return { groups };
}
function dropPending(prev, group) {
  const groups = { ...prev?.groups ?? {} };
  delete groups[group];
  return { groups };
}
function dropDeployedLookups(prev, group) {
  const g = prev?.groups?.[group];
  if (!g?.config?.length)
    return dropPending(prev, group);
  return { groups: { ...prev?.groups ?? {}, [group]: { ...g, files: [] } } };
}
function needsCommit(s) {
  return s.appChanges.length > 0;
}
function ourUndeployed(s) {
  return s.undeployed.find((c) => c.ours);
}
function othersIncluded(s) {
  if (needsCommit(s))
    return s.undeployed.filter((c) => !c.ours);
  const target = ourUndeployed(s);
  if (!target)
    return [];
  const at = s.undeployed.indexOf(target);
  return s.undeployed.slice(at + 1).filter((c) => !c.ours);
}
function stateOf(f) {
  const code = `${f.index ?? ""}${f.working_dir ?? ""}`;
  if (code.includes("?") || code.includes("A"))
    return "added";
  if (code.includes("D"))
    return "deleted";
  if (code.includes("R"))
    return "renamed";
  if (code.includes("M"))
    return "modified";
  return "changed";
}
function analyzeGroup(group, kind, files, status, info, record) {
  const out = { group, kind, workerCount: info?.workerCount, appChanges: [], otherChanges: [], undeployed: [], record, deployedVersion: info?.configVersion };
  const owner = /* @__PURE__ */ new Map();
  for (const f of files)
    for (const p of lookupPaths(group, f))
      owner.set(p, f);
  for (const p of record?.config ?? [])
    owner.set(p, configLabel(p));
  for (const f of status) {
    const lookup = owner.get(f.path);
    const change = { path: f.path, lookup: lookup ?? "", state: stateOf(f) };
    if (lookup)
      out.appChanges.push(change);
    else
      out.otherChanges.push(change);
  }
  const deployed = (info?.configVersion ?? "").split("-")[0];
  for (const c of info?.git?.log ?? []) {
    if (deployed && c.hash.startsWith(deployed))
      break;
    out.undeployed.push({ hash: c.hash, date: c.date ?? "", message: c.message ?? "", author: c.author_name ?? "", ours: (c.message ?? "").startsWith(COMMIT_PREFIX) });
  }
  out.undeployed = out.undeployed.slice(0, 50);
  return out;
}

// shared/cribl.ts
function errorStatus(err) {
  const s = err?.status;
  return typeof s === "number" ? s : void 0;
}
var enc = encodeURIComponent;
function lookupsPath(group) {
  return `/m/${enc(group)}/system/lookups`;
}
function lookupPath(group, file) {
  return `${lookupsPath(group)}/${enc(file)}`;
}
async function listLookups(t, group) {
  return (await t.get(lookupsPath(group)))?.items ?? [];
}
async function getLookup(t, group, file) {
  try {
    return ((await t.get(lookupPath(group, file)))?.items ?? []).find((i) => i.id === file);
  } catch (err) {
    if (errorStatus(err) === 404)
      return void 0;
    throw err;
  }
}
async function deleteLookup(t, group, file) {
  try {
    await t.send("DELETE", lookupPath(group, file), void 0, { idempotent: true });
  } catch (err) {
    if (errorStatus(err) !== 404)
      throw err;
  }
}
async function readGroupState(t, group, files, record) {
  const g = enc(group.id);
  const [status, info] = await Promise.all([
    t.get(`/version/status?group=${g}`),
    t.get(`/master/groups/${g}?fields=configVersion,workerCount,git.log`)
  ]);
  const gi = info?.items?.[0];
  return analyzeGroup(group.id, group.kind, files, status?.items?.[0]?.files ?? [], { ...gi, workerCount: gi?.workerCount ?? group.workerCount }, record);
}
function commitMessage(message) {
  return message.startsWith(COMMIT_PREFIX) ? message : `${COMMIT_PREFIX}: ${message}`;
}
async function commitAndDeploy(t, s, message, deploy) {
  let version;
  if (needsCommit(s)) {
    const res = await t.send("POST", "/version/commit", { message: commitMessage(message), group: s.group, files: s.appChanges.map((c) => c.path) });
    version = res?.items?.[0]?.commit;
    if (!version)
      throw new Error("The commit did not return a version. Nothing was deployed.");
  } else {
    version = ourUndeployed(s)?.hash;
  }
  if (deploy && version)
    await t.send("PATCH", `/master/groups/${enc(s.group)}/deploy`, { version });
  return version;
}

// backend/errors.ts
var UpstreamError = class extends Error {
  constructor(message, status = 0) {
    super(message);
    this.status = status;
    this.name = new.target.name;
  }
};
var HttpError = class extends UpstreamError {
};
var MispError = class extends UpstreamError {
};
var TaxiiError = class extends UpstreamError {
};
var FeedError = class extends UpstreamError {
};

// backend/platform.ts
var API = "/api/v1";
function readableBody(body) {
  const pre = /<pre>([\s\S]*?)<\/pre>/i.exec(body)?.[1];
  const text = (pre ?? body).replace(/<br\s*\/?>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
  return text.split(" at ")[0].slice(0, 240);
}
function errorMessage(err) {
  return err instanceof Error ? err.message : String(err);
}
var sleep = (ms) => new Promise((r) => setTimeout(r, ms));
var NOT_SENT = /* @__PURE__ */ new Set(["ECONNREFUSED", "ENETUNREACH", "EHOSTUNREACH", "ERR_APP_BROKER_REQUEST"]);
var MAYBE_SENT = /* @__PURE__ */ new Set(["ECONNRESET", "ETIMEDOUT", "ERR_APP_BROKER_RESPONSE"]);
var IDEMPOTENT = /* @__PURE__ */ new Set(["GET", "HEAD", "PUT", "DELETE"]);
var TRANSPORT_RETRIES = 2;
var TRANSPORT_BACKOFF_MS = 1500;
var RATE_LIMIT_RETRIES = 3;
function retryable(code, init) {
  if (code && NOT_SENT.has(code))
    return true;
  const repeatable = init.idempotent || IDEMPOTENT.has((init.method ?? "GET").toUpperCase());
  return repeatable && (!code || MAYBE_SENT.has(code));
}
async function send(path, init) {
  const { idempotent: _ignored, ...req } = init;
  for (let attempt = 0; ; attempt++) {
    try {
      return await fetch(`${API}${path}`, req);
    } catch (err) {
      const code = err?.code;
      if (attempt < TRANSPORT_RETRIES && retryable(code, init)) {
        await sleep(TRANSPORT_BACKOFF_MS * (attempt + 1));
        continue;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new HttpError(`${init.method ?? "GET"} ${path.split("?")[0]} \u2192 ${msg}${code ? ` [${code}]` : ""}`, 0);
    }
  }
}
async function call(path, init = {}) {
  let res = await send(path, init);
  for (let attempt = 0; res.status === 429 && attempt < RATE_LIMIT_RETRIES; attempt++) {
    const ra = Number(res.headers.get("retry-after"));
    await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra, 20) * 1e3 : 3e3 * (attempt + 1));
    res = await send(path, init);
  }
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    const hint = res.status === 403 ? " (not allowed by the app policies)" : res.status === 413 ? " (request too large)" : "";
    throw new HttpError(`${init.method ?? "GET"} ${path.split("?")[0]} \u2192 ${res.status}${hint} ${readableBody(body)}`.trim(), res.status);
  }
  return res;
}
async function getJson(path) {
  const res = await call(path);
  return await res.json();
}
async function sendJson(method, path, body, opts = {}) {
  const init = body === void 0 ? { method, idempotent: opts.idempotent } : { method, headers: { "content-type": "application/json" }, body: JSON.stringify(body), idempotent: opts.idempotent };
  const res = await call(path, init);
  const text = await res.text();
  return text ? JSON.parse(text) : void 0;
}
var cribl = {
  get: getJson,
  getText: async (path) => (await call(path, { headers: { accept: "application/x-ndjson, application/json" } })).text(),
  send: (method, path, body, opts) => sendJson(method, path, body, opts)
};
function kvPath(key2) {
  return `/kvstore/${key2.split("/").map(encodeURIComponent).join("/")}`;
}
async function kvGetJson(key2, fallback) {
  try {
    const res = await call(kvPath(key2));
    const text = await res.text();
    if (!text)
      return fallback;
    return JSON.parse(text);
  } catch (err) {
    if (err instanceof HttpError && err.status === 404)
      return fallback;
    throw err;
  }
}
async function kvScanJson(prefix) {
  const out = [];
  let cursor;
  for (let page = 0; page < 1e3; page++) {
    const res = await sendJson("POST", "/kvstore/scan", { prefix, limit: 1e3, ...cursor ? { cursor } : {} }, { idempotent: true });
    for (const it of res?.items ?? []) {
      if (it.value === "" || it.value == null)
        continue;
      out.push({ key: it.key, value: typeof it.value === "string" ? JSON.parse(it.value) : it.value });
    }
    if (!res?.nextCursor)
      break;
    cursor = res.nextCursor;
  }
  return out;
}
async function kvPutJson(key2, value) {
  await call(kvPath(key2), { method: "PUT", headers: { "content-type": "text/plain" }, body: JSON.stringify(value) });
}
async function kvDelete(key2) {
  try {
    await call(kvPath(key2), { method: "DELETE" });
  } catch (err) {
    if (err instanceof HttpError && err.status === 404)
      return;
    throw err;
  }
}
async function kvBulkPutJson(entries) {
  if (!entries.length)
    return;
  const items = entries.map((e) => ({ key: e.key, value: JSON.stringify(e.value) }));
  const sizes = items.map((it) => byteLen(it.value));
  items.forEach((it, i) => {
    if (sizes[i] > KV_MAX_VALUE)
      throw new HttpError(`KV value ${it.key} is ${Math.round(sizes[i] / 1024)} KB, over the ${KV_MAX_VALUE / 1024} KB limit`, 413);
  });
  const batches = [];
  let cur = [];
  let size = 0;
  for (const [i, it] of items.entries()) {
    const n = byteLen(it.key) + sizes[i] + 32;
    if (cur.length && (cur.length >= KV_BULK_MAX_ENTRIES || size + n > KV_BULK_SAFE_BODY)) {
      batches.push(cur);
      cur = [];
      size = 0;
    }
    cur.push(it);
    size += n;
  }
  if (cur.length)
    batches.push(cur);
  for (const b of batches) {
    try {
      await sendJson("POST", "/kvstore/bulk", b);
    } catch (err) {
      if (err instanceof HttpError && (err.status === 404 || err.status === 405)) {
        for (const e of b)
          await call(kvPath(e.key), { method: "PUT", headers: { "content-type": "text/plain" }, body: e.value });
        continue;
      }
      throw err;
    }
  }
}
async function listLookups2(group) {
  return new Map((await listLookups(cribl, group)).map((i) => [i.id, i]));
}
function getLookup2(group, file) {
  return getLookup(cribl, group, file);
}
var DISK_INDICES = [{ fields: ["indicator"], caseSensitive: true }];
async function upsertLookup(group, file, csv, description, existing, storage = "memory") {
  const base = lookupsPath(group);
  const up = await call(`${base}?filename=${encodeURIComponent(file)}`, { method: "PUT", headers: { "content-type": "text/csv" }, body: csv });
  const { filename } = await up.json();
  const conf = { id: file, fileInfo: { filename }, description, tags: `misp,threat-intel,${LOOKUP_TAG},${SCHEMA_TAG}`, mode: storage, ...storage === "disk" ? { indices: DISK_INDICES } : {} };
  const one = lookupPath(group, file);
  let prev = existing ? existing.get(file) : await getLookup2(group, file);
  let recreated = false;
  if (prev && prev.mode === "disk" && storage === "memory") {
    await deleteLookup(cribl, group, file);
    prev = void 0;
    recreated = true;
  }
  let res;
  try {
    res = prev ? await sendJson("PATCH", one, conf, { idempotent: true }) : await sendJson("POST", base, conf);
  } catch (err) {
    if (!(err instanceof HttpError && (err.status === 404 || err.status === 409)))
      throw err;
    res = prev ? await sendJson("POST", base, conf) : await sendJson("PATCH", one, conf, { idempotent: true });
  }
  const item = res?.items?.[0];
  existing?.set(file, item ?? { id: file, mode: storage });
  return { version: item?.version, size: item?.size, pending: item?.pendingTask?.type, recreated };
}
function publishOk(kind, group, file, rows, version) {
  return { target: `${kind}:${group}`, kind, group, file, rows, ok: true, version, at: Date.now() };
}
function publishFail(kind, group, file, rows, message) {
  return { target: `${kind}:${group}`, kind, group, file, rows, ok: false, message: clip(message, 300), at: Date.now() };
}
function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

// backend/config.ts
async function loadConfig() {
  const [sources, profiles] = await Promise.all([kvGetJson(K.sources, []), kvGetJson(K.profiles, [])]);
  return { sources, profiles };
}

// shared/normalize.ts
var TYPE_BUCKET = {
  "ip-src": "ip",
  "ip-dst": "ip",
  "ip-src|port": "ip",
  "ip-dst|port": "ip",
  domain: "domain",
  hostname: "domain",
  "hostname|port": "domain",
  url: "url",
  uri: "url",
  md5: "hash",
  sha1: "hash",
  sha224: "hash",
  sha256: "hash",
  sha384: "hash",
  sha512: "hash",
  imphash: "hash",
  "filename|md5": "hash",
  "filename|sha1": "hash",
  "filename|sha256": "hash",
  "filename|sha512": "hash",
  "email-src": "email",
  "email-dst": "email",
  email: "email",
  "email-reply-to": "email"
};
function mispTypesFor(buckets) {
  const out = Object.entries(TYPE_BUCKET).filter(([, b]) => buckets.includes(b)).map(([t]) => t);
  if (buckets.includes("ip") || buckets.includes("domain"))
    out.push("domain|ip");
  return out;
}
function normalizeIp(raw) {
  let v = String(raw ?? "").trim();
  if (/^\[.*\]$/.test(v))
    v = v.slice(1, -1);
  const m = /^(.+)\/(\d{1,3})$/.exec(v);
  if (m) {
    const full = m[1].includes(":") ? 128 : 32;
    if (Number(m[2]) !== full)
      return { ip: v.toLowerCase(), range: v };
    v = m[1];
  }
  if (v.includes(":")) {
    v = v.toLowerCase();
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);
    if (mapped)
      v = mapped[1];
  }
  return { ip: v };
}
function isIpv6(raw) {
  const v = String(raw ?? "").trim().replace(/^\[|\]$/g, "");
  if (!v.includes(":") || !/^[0-9a-f:.]+$/i.test(v))
    return false;
  try {
    return new URL(`http://[${v}]/`).hostname.length > 2;
  } catch {
    return false;
  }
}
function normalizeDomain(raw) {
  return String(raw ?? "").trim().toLowerCase().replace(/\.+$/, "");
}
function explode(type, value) {
  const v = String(value ?? "").trim();
  if (!v)
    return [];
  const ipPair = (raw) => {
    const n = normalizeIp(raw);
    return { bucket: "ip", indicator: n.ip, ...n.range ? { issue: `CIDR range ${n.range}: lookups match exact values` } : {} };
  };
  if (type === "domain|ip") {
    const [d, ip2] = v.split("|");
    const dom = d ? normalizeDomain(d) : "";
    return [...dom ? [{ bucket: "domain", indicator: dom }] : [], ...ip2?.trim() ? [ipPair(ip2)] : []];
  }
  const bucket = TYPE_BUCKET[type];
  if (!bucket)
    return [];
  let ind = v;
  if (type.endsWith("|port"))
    ind = v.split("|")[0];
  else if (type.startsWith("filename|"))
    ind = v.split("|")[1] ?? "";
  ind = ind.trim();
  if (!ind)
    return [];
  if (bucket === "ip")
    return [ipPair(ind)];
  if (bucket === "domain")
    ind = normalizeDomain(ind);
  else if (bucket === "email" || bucket === "hash")
    ind = ind.toLowerCase();
  return ind ? [{ bucket, indicator: ind }] : [];
}
var WARNINGLIST_NAMES = {
  rfc: "RFC 1918 / RFC 5735 special-use ranges",
  dns: "Public DNS resolvers",
  top: "Top 1000 popular domains (Tranco subset)",
  cloud: "Cloud and CDN provider domains",
  empty: "Hashes of empty / well-known files"
};
var PUBLIC_DNS = /* @__PURE__ */ new Set(["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.2"]);
var TOP_DOMAINS = [
  "google.com",
  "youtube.com",
  "facebook.com",
  "microsoft.com",
  "microsoftonline.com",
  "office.com",
  "office365.com",
  "live.com",
  "windowsupdate.com",
  "apple.com",
  "icloud.com",
  "amazon.com",
  "wikipedia.org",
  "github.com",
  "linkedin.com",
  "twitter.com",
  "x.com",
  "zoom.us",
  "slack.com",
  "cribl.io",
  "cribl.cloud"
];
var CLOUD_DOMAINS = ["amazonaws.com", "cloudfront.net", "akamai.net", "akamaiedge.net", "cloudflare.com", "azureedge.net", "googleusercontent.com", "gstatic.com", "fastly.net"];
var EMPTY_HASHES = /* @__PURE__ */ new Set([
  "d41d8cd98f00b204e9800998ecf8427e",
  "da39a3ee5e6b4b0d3255bfef95601890afd80709",
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
]);
function ipv4ToInt(ip2) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip2);
  if (!m)
    return null;
  const p = m.slice(1).map(Number);
  if (p.some((n) => n > 255))
    return null;
  return (p[0] << 24 >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
var SPECIAL_CIDRS = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4]
];
function inSpecialRange(ip2) {
  const n = ipv4ToInt(ip2);
  if (n === null)
    return ip2 === "::1" || ip2.toLowerCase().startsWith("fe80:") || ip2.toLowerCase().startsWith("fc") || ip2.toLowerCase().startsWith("fd");
  return SPECIAL_CIDRS.some(([base, bits]) => {
    const b = ipv4ToInt(base);
    const mask = bits === 0 ? 0 : ~0 << 32 - bits >>> 0;
    return (n & mask) >>> 0 === (b & mask) >>> 0;
  });
}
function domainOf(bucket, indicator) {
  if (bucket === "domain")
    return indicator;
  if (bucket === "url") {
    const m = /^[a-z]+:\/\/([^/:?#]+)/i.exec(indicator);
    return m ? m[1].toLowerCase().replace(/\.+$/, "") : null;
  }
  if (bucket === "email")
    return indicator.split("@")[1] ?? null;
  return null;
}
function matchesSuffix(domain2, list) {
  return list.find((d) => domain2 === d || domain2.endsWith(`.${d}`));
}
function warninglistHit(bucket, indicator) {
  if (bucket === "ip") {
    if (inSpecialRange(indicator))
      return WARNINGLIST_NAMES.rfc;
    if (PUBLIC_DNS.has(indicator))
      return WARNINGLIST_NAMES.dns;
    return void 0;
  }
  if (bucket === "hash")
    return EMPTY_HASHES.has(indicator) ? WARNINGLIST_NAMES.empty : void 0;
  const d = domainOf(bucket, indicator);
  if (!d)
    return void 0;
  if (matchesSuffix(d, TOP_DOMAINS))
    return WARNINGLIST_NAMES.top;
  if (matchesSuffix(d, CLOUD_DOMAINS))
    return WARNINGLIST_NAMES.cloud;
  return void 0;
}
function truthy(v) {
  return v === true || v === 1 || v === "1" || v === "true";
}
function toEpochMs(v) {
  if (v === null || v === void 0 || v === "")
    return void 0;
  if (typeof v === "number")
    return v < 1e12 ? v * 1e3 : v;
  const s = String(v);
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return n < 1e12 ? n * 1e3 : n;
  }
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : void 0;
}
function tlpFromTags(tags) {
  let best;
  for (const t of tags) {
    const m = /^tlp:(clear|white|green|amber\+strict|amber|red)$/i.exec(t.trim());
    if (!m)
      continue;
    const lvl = m[1].toLowerCase() === "white" ? "clear" : m[1].toLowerCase();
    if (!best || tlpRank(lvl) > tlpRank(best))
      best = lvl;
  }
  return best ?? "green";
}
function galaxiesFromTags(tags) {
  const out = [];
  for (const t of tags) {
    const m = /^misp-galaxy:([a-z0-9-]+)="(.+)"$/i.exec(t.trim());
    if (m)
      out.push(`${m[1]}:${m[2]}`);
  }
  return out;
}
function confidenceFromTags(tags) {
  for (const t of tags) {
    const m = /estimative-language:confidence-in-analytic-judgment="(high|moderate|low)"/i.exec(t);
    if (m)
      return m[1].toLowerCase() === "high" ? 85 : m[1].toLowerCase() === "moderate" ? 60 : 35;
    const a = /admiralty-scale:information-credibility="(\d)"/i.exec(t);
    if (a)
      return [0, 95, 80, 60, 40, 20, 10][Number(a[1])] ?? void 0;
  }
  return void 0;
}
function emptyBuckets() {
  return Object.fromEntries(BUCKETS.map((b) => [b, 0]));
}
function curate(attrs, opts) {
  const { profile, now } = opts;
  const f = profile.filters;
  const DAY = 864e5;
  const suppressed = [];
  const bySuppress = {};
  const merged = /* @__PURE__ */ new Map();
  const tagsIncl = f.tagsInclude.map((t) => t.toLowerCase());
  const tagsExcl = f.tagsExclude.map((t) => t.toLowerCase());
  const cutoff = f.publishedWithinDays > 0 ? now - f.publishedWithinDays * DAY : 0;
  const drop = (indicator, misp_type, reason, detail) => {
    bySuppress[reason] = (bySuppress[reason] ?? 0) + 1;
    if (suppressed.length < 2e3)
      suppressed.push({ indicator, misp_type, reason, detail });
  };
  for (const a of attrs) {
    if (truthy(a.deleted))
      continue;
    if (a._unsupported) {
      drop(a.value, a.type, "pattern", a._unsupported);
      continue;
    }
    const tags = (a.Tag ?? []).map((t) => t.name);
    const lower = tags.map((t) => t.toLowerCase());
    const pairs = explode(a.type, a.value);
    if (!pairs.length)
      continue;
    const label = pairs[0].indicator;
    if (f.publishedOnly && a.Event && a.Event.published !== void 0 && !truthy(a.Event.published)) {
      drop(label, a.type, "unpublished", "Event is not published");
      continue;
    }
    if (cutoff && a.Event?.publish_timestamp !== void 0) {
      const pt = toEpochMs(a.Event.publish_timestamp) ?? 0;
      if (pt < cutoff) {
        drop(label, a.type, "expired", `Event published before the ${f.publishedWithinDays}-day window`);
        continue;
      }
    }
    if (f.toIdsOnly && !truthy(a.to_ids)) {
      drop(label, a.type, "not_ids", "Attribute is not flagged for detection (to_ids is off)");
      continue;
    }
    const ex = tagsExcl.find((t) => lower.includes(t));
    if (ex) {
      drop(label, a.type, "excluded_tag", `Has excluded tag ${ex}`);
      continue;
    }
    if (tagsIncl.length && !tagsIncl.some((t) => lower.includes(t))) {
      drop(label, a.type, "excluded_tag", "Has none of the required tags");
      continue;
    }
    const tlp = tlpFromTags(tags);
    if (tlpRank(tlp) > tlpRank(f.maxTlp)) {
      drop(label, a.type, "tlp", `TLP:${tlp.toUpperCase()} is above the profile limit TLP:${f.maxTlp.toUpperCase()}`);
      continue;
    }
    const serverWlFor = (indicator) => {
      const w = (a.warnings ?? []).find((x) => !x.value || x.value.trim().toLowerCase().replace(/\.+$/, "") === indicator || normalizeIp(x.value).ip === indicator);
      return w ? w.warninglist_name ?? w.name ?? "MISP warning list" : void 0;
    };
    const ts = toEpochMs(a.timestamp) ?? now;
    const firstSeen = toEpochMs(a.first_seen) ?? ts;
    const lastSeen = toEpochMs(a.last_seen) ?? ts;
    const galaxies = galaxiesFromTags(tags);
    const conf = typeof a.confidence === "number" ? a.confidence : confidenceFromTags(tags);
    const validUntil = toEpochMs(a.valid_until);
    if (validUntil && validUntil < now) {
      drop(pairs[0].indicator, a.type, "expired", `Valid until ${new Date(validUntil).toISOString().slice(0, 10)} (set by the source)`);
      continue;
    }
    for (const { bucket, indicator, issue } of pairs) {
      if (!f.buckets.includes(bucket)) {
        drop(indicator, a.type, "type", `${bucket} indicators are not selected in this profile`);
        continue;
      }
      if (issue) {
        drop(indicator, a.type, "pattern", issue);
        continue;
      }
      if (f.enforceWarninglist) {
        const wl = serverWlFor(indicator) ?? warninglistHit(bucket, indicator);
        if (wl) {
          drop(indicator, a.type, "warninglist", wl);
          continue;
        }
      }
      const ttl = profile.lifecycle.ttlDays[bucket] ?? 0;
      const ttlExpires = ttl > 0 ? lastSeen + ttl * DAY : 0;
      const expires = validUntil && (!ttlExpires || validUntil < ttlExpires) ? validUntil : ttlExpires;
      if (expires && expires < now) {
        drop(indicator, a.type, "expired", `Last seen ${new Date(lastSeen).toISOString().slice(0, 10)}, past its ${ttl}-day lifetime`);
        continue;
      }
      let score;
      const decays = (a.decay_score ?? []).map((d) => Number(d?.score)).filter(Number.isFinite);
      const decay = decays.length ? Math.max(...decays) : void 0;
      if (decay !== void 0)
        score = Math.round(Math.max(0, Math.min(100, decay)));
      else {
        const base = conf ?? 55;
        const ids = truthy(a.to_ids) ? 15 : 0;
        const ageFrac = ttl > 0 ? Math.min(1, (now - lastSeen) / (ttl * DAY)) : 0;
        score = Math.round(Math.max(0, Math.min(100, base + ids - ageFrac * 35)));
      }
      if (score < f.minScore) {
        drop(indicator, a.type, "low_score", `Score ${score} is below the minimum ${f.minScore}`);
        continue;
      }
      const key2 = `${bucket}|${indicator}`;
      const ioc = {
        indicator,
        ioc_type: bucket,
        misp_type: a.type,
        misp_category: a.category ?? "",
        misp_score: score,
        misp_tlp: tlp,
        misp_tags: tags.filter((t) => !t.startsWith("misp-galaxy:")).join("|"),
        misp_galaxies: galaxies.join("|"),
        misp_event: a.Event?.info ?? "",
        misp_event_uuid: a.Event?.uuid ?? a.event_uuid ?? "",
        misp_attr_uuid: a.uuid,
        misp_org: a.Event?.Orgc?.name ?? a.Event?.org ?? "",
        misp_first_seen: new Date(firstSeen).toISOString(),
        misp_last_seen: new Date(lastSeen).toISOString(),
        misp_expires: expires ? new Date(expires).toISOString() : "",
        misp_source: opts.sourceName
      };
      const prev = merged.get(key2);
      merged.set(key2, prev ? mergeIoc(prev, ioc) : ioc);
    }
  }
  const iocs = [...merged.values()].sort((a, b) => a.ioc_type.localeCompare(b.ioc_type) || b.misp_score - a.misp_score || a.indicator.localeCompare(b.indicator));
  const byBucket = emptyBuckets();
  for (const i of iocs)
    byBucket[i.ioc_type]++;
  return { iocs, suppressed, fetched: attrs.length, byBucket, bySuppress };
}
function union(a, b) {
  return [...new Set([...a.split("|"), ...b.split("|")].filter(Boolean))].join("|");
}
function mergeIoc(a, b) {
  const top = b.misp_score > a.misp_score ? b : a;
  return {
    ...top,
    misp_score: Math.max(a.misp_score, b.misp_score),
    misp_tlp: tlpRank(a.misp_tlp) >= tlpRank(b.misp_tlp) ? a.misp_tlp : b.misp_tlp,
    misp_tags: union(a.misp_tags, b.misp_tags),
    misp_galaxies: union(a.misp_galaxies, b.misp_galaxies),
    misp_first_seen: a.misp_first_seen < b.misp_first_seen ? a.misp_first_seen : b.misp_first_seen,
    misp_last_seen: a.misp_last_seen > b.misp_last_seen ? a.misp_last_seen : b.misp_last_seen,
    misp_expires: !a.misp_expires || !b.misp_expires ? "" : a.misp_expires > b.misp_expires ? a.misp_expires : b.misp_expires
  };
}
function filterTlp(iocs, max) {
  return iocs.filter((i) => tlpRank(i.misp_tlp) <= tlpRank(max));
}
function csvCell(v) {
  const s = v === null || v === void 0 ? "" : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
var TEXT_COLUMNS = /* @__PURE__ */ new Set(["misp_category", "misp_tags", "misp_galaxies", "misp_event", "misp_org", "misp_source"]);
function neutralizeFormula(s) {
  return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
}
function toCsv(rows) {
  const lines = [IOC_COLUMNS.join(",")];
  for (const r of rows)
    lines.push(IOC_COLUMNS.map((c) => csvCell(TEXT_COLUMNS.has(c) && typeof r[c] === "string" ? neutralizeFormula(r[c]) : r[c])).join(","));
  return `${lines.join("\n")}
`;
}
function groupByBucket(iocs) {
  const out = Object.fromEntries(BUCKETS.map((b) => [b, []]));
  for (const i of iocs)
    out[i.ioc_type].push(i);
  return out;
}
function restSearchBody(profile, page, limit, cutoffEpochSec, untilEpochSec) {
  const f = profile.filters;
  const body = {
    returnFormat: "json",
    type: mispTypesFor(f.buckets),
    includeEventUuid: true,
    includeEventTags: true,
    includeDecayScore: true,
    includeWarninglistHits: f.enforceWarninglist,
    limit,
    page
  };
  if (f.publishedOnly)
    body.published = true;
  if (f.toIdsOnly)
    body.to_ids = true;
  const tags = {};
  if (f.tagsInclude.length)
    tags.OR = f.tagsInclude;
  if (f.tagsExclude.length)
    tags.NOT = f.tagsExclude;
  if (Object.keys(tags).length)
    body.tags = tags;
  if (cutoffEpochSec)
    body.publish_timestamp = untilEpochSec ? [cutoffEpochSec, untilEpochSec] : cutoffEpochSec;
  return body;
}

// shared/edits.ts
var MANUAL_UUID_PREFIX = "manual-";
var MANUAL_SOURCE = "Manual entry (MISP Intel Bridge)";
function normalizeIndicator(bucket, value) {
  const v = value.trim();
  if (bucket === "ip")
    return normalizeIp(v).ip;
  if (bucket === "domain")
    return normalizeDomain(v);
  return bucket === "email" || bucket === "hash" ? v.toLowerCase() : v;
}
var key = (bucket, indicator) => `${bucket}|${indicator}`;
function hash32(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++)
    h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return (h >>> 0).toString(16).padStart(8, "0");
}
function isManualUuid(uuid) {
  return uuid.startsWith(MANUAL_UUID_PREFIX);
}
function manualIoc(a) {
  const at = new Date(a.at).toISOString();
  return {
    indicator: a.indicator,
    ioc_type: a.bucket,
    misp_type: "manual",
    misp_category: "Manual entry",
    misp_score: 100,
    misp_tlp: "clear",
    misp_tags: a.expiresAt ? "manual|test" : "manual",
    misp_galaxies: "",
    misp_event: a.note || "Added by hand",
    misp_event_uuid: "",
    misp_attr_uuid: `${MANUAL_UUID_PREFIX}${hash32(key(a.bucket, a.indicator))}`,
    misp_org: a.by,
    misp_first_seen: at,
    misp_last_seen: at,
    misp_expires: a.expiresAt ? new Date(a.expiresAt).toISOString() : "",
    misp_source: MANUAL_SOURCE
  };
}
function activeEdits(edits, profile, now) {
  const types = new Set(profile.filters.buckets);
  return {
    add: (edits?.add ?? []).filter((a) => types.has(a.bucket) && !(a.expiresAt && a.expiresAt <= now)),
    remove: edits?.remove ?? []
  };
}
function applyEdits(iocs, edits, profile, now, drop) {
  const live = activeEdits(edits, profile, now);
  const removed = new Map(live.remove.map((r) => [key(r.bucket, r.indicator), r]));
  const out = [];
  let removedCount = 0;
  for (const i of iocs) {
    const r = removed.get(key(i.ioc_type, i.indicator));
    if (r) {
      removedCount++;
      drop?.(i.indicator, i.misp_type, "manual", r.note ? `Removed by ${r.by}: ${r.note}` : `Removed by ${r.by}`);
    } else
      out.push(i);
  }
  const have = new Set(out.map((i) => key(i.ioc_type, i.indicator)));
  let added = 0;
  for (const a of live.add) {
    const k = key(a.bucket, a.indicator);
    if (removed.has(k) || have.has(k))
      continue;
    have.add(k);
    out.push(manualIoc(a));
    added++;
  }
  const byBucket = Object.fromEntries(BUCKETS.map((b) => [b, 0]));
  for (const i of out)
    byBucket[i.ioc_type]++;
  return { iocs: out, added, removed: removedCount, byBucket };
}
function withEdits(cur, edits, profile, now) {
  const suppressed = [...cur.suppressed];
  const r = applyEdits(cur.iocs, edits, profile, now, (indicator, misp_type, reason, detail) => suppressed.push({ indicator, misp_type, reason, detail }));
  const bySuppress = { ...cur.bySuppress };
  if (r.removed)
    bySuppress.manual = (bySuppress.manual ?? 0) + r.removed;
  return { ...cur, iocs: r.iocs, byBucket: r.byBucket, suppressed, bySuppress, manualAdded: r.added, manualRemoved: r.removed };
}

// shared/exclusions.ts
function ipv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m)
    return void 0;
  const p = m.slice(1).map(Number);
  if (p.some((n) => n > 255))
    return void 0;
  return p.reduce((a, n) => a << 8n | BigInt(n), 0n);
}
function ipv6(s) {
  let v = s.toLowerCase();
  if (!v.includes(":") || !/^[0-9a-f:.]+$/.test(v))
    return void 0;
  const tail = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);
  if (tail) {
    const n = ipv4(tail[1]);
    if (n === void 0)
      return void 0;
    v = `${v.slice(0, -tail[1].length)}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const halves = v.split("::");
  if (halves.length > 2)
    return void 0;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || halves.length === 1 && head.length !== 8)
    return void 0;
  const parts = [...head, ...Array(fill).fill("0"), ...rest];
  if (parts.length !== 8 || parts.some((p) => !/^[0-9a-f]{1,4}$/.test(p)))
    return void 0;
  return parts.reduce((a, p) => a << 16n | BigInt(parseInt(p, 16)), 0n);
}
function ipValue(s) {
  const four = ipv4(s);
  if (four !== void 0)
    return { n: four, bits: 32 };
  const six = ipv6(s);
  if (six !== void 0 && six >> 32n === 0xffffn)
    return { n: six & 0xffffffffn, bits: 32 };
  return six !== void 0 ? { n: six, bits: 128 } : void 0;
}
var DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
function parseExclusion(raw) {
  const v = raw.trim();
  if (!v)
    return { error: "Enter a value." };
  if (/\s/.test(v))
    return { error: "One value per entry, without spaces." };
  const cidr = /^([^/]+)\/(\d{1,3})$/.exec(v);
  if (cidr && !v.includes("://")) {
    const ip3 = ipValue(cidr[1]);
    const len = Number(cidr[2]);
    if (!ip3)
      return { error: `${cidr[1]} is not an IP address.` };
    if (len > ip3.bits)
      return { error: `A /${len} range is too long for ${ip3.bits === 32 ? "IPv4" : "IPv6"}.` };
    if (len < (ip3.bits === 32 ? 8 : 16))
      return { error: `A /${len} range is too broad to exclude; use /${ip3.bits === 32 ? 8 : 16} or narrower.` };
    const mask = (1n << BigInt(ip3.bits)) - 1n ^ (1n << BigInt(ip3.bits - len)) - 1n;
    return { kind: "cidr", value: v.toLowerCase(), rule: { kind: "ip", bits: ip3.bits, base: ip3.n & mask, mask } };
  }
  const ip2 = ipValue(v);
  if (ip2)
    return { kind: "ip", value: v.toLowerCase(), rule: { kind: "ip", bits: ip2.bits, base: ip2.n, mask: (1n << BigInt(ip2.bits)) - 1n } };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v))
    return { error: `${v} is not an IP address.` };
  const lower = v.toLowerCase();
  if (lower.startsWith("*.")) {
    const d = lower.slice(2);
    if (!DOMAIN.test(d))
      return { error: `${d} is not a domain.` };
    if (!d.includes(".") || d.split(".").length < 2)
      return { error: "Too broad: name a registered domain, such as *.example.com." };
    return { kind: "subdomains", value: lower, rule: { kind: "domain", domain: d, subdomains: true } };
  }
  if (DOMAIN.test(lower))
    return { kind: "domain", value: lower, rule: { kind: "domain", domain: lower, subdomains: false } };
  if (v.includes("*"))
    return { error: "Wildcards are only supported as a leading *. on a domain." };
  return { kind: "exact", value: /^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : lower, rule: { kind: "exact", value: /^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : lower } };
}
function hostOf(bucket, indicator) {
  if (bucket === "domain")
    return indicator.toLowerCase().replace(/\.+$/, "");
  if (bucket === "email")
    return indicator.split("@")[1]?.toLowerCase();
  if (bucket === "url") {
    const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(indicator);
    return m ? m[1].replace(/^\[|\]$/g, "").toLowerCase().replace(/\.+$/, "") : void 0;
  }
  return void 0;
}
function exclusionMatcher(list) {
  const rules = (list?.entries ?? []).flatMap((e) => {
    const p = parseExclusion(e.value);
    return "error" in p ? [] : [{ e, rule: p.rule }];
  });
  if (!rules.length)
    return () => void 0;
  return (bucket, indicator) => {
    const value = normalizeIndicator(bucket, indicator);
    const host = hostOf(bucket, value);
    const ip2 = bucket === "ip" ? ipValue(value) : host ? ipValue(host) : void 0;
    for (const { e, rule } of rules) {
      if (rule.kind === "ip") {
        if (ip2 && ip2.bits === rule.bits && (ip2.n & rule.mask) === rule.base)
          return e;
      } else if (rule.kind === "domain") {
        if (host && (host === rule.domain || rule.subdomains && host.endsWith(`.${rule.domain}`)))
          return e;
      } else if (value === rule.value || indicator === rule.value)
        return e;
    }
    return void 0;
  };
}
function withExclusions(cur, list) {
  const match = exclusionMatcher(list);
  const kept = [];
  const suppressed = [...cur.suppressed];
  let excluded = 0;
  for (const i of cur.iocs) {
    const e = match(i.ioc_type, i.indicator);
    if (!e)
      kept.push(i);
    else {
      excluded++;
      const reason = "excluded";
      suppressed.push({ indicator: i.indicator, misp_type: i.misp_type, reason, detail: `Matches "${e.value}"${e.note ? ` (${e.note})` : ""}` });
    }
  }
  if (!excluded)
    return { ...cur, excluded };
  const byBucket = { ...cur.byBucket };
  for (const k of Object.keys(byBucket))
    byBucket[k] = 0;
  for (const i of kept)
    byBucket[i.ioc_type]++;
  return { ...cur, iocs: kept, byBucket, suppressed, bySuppress: { ...cur.bySuppress, excluded: (cur.bySuppress.excluded ?? 0) + excluded }, excluded };
}

// shared/stix.ts
var TLP_BY_ID = {
  // TLP 1.0, STIX 2.1 section 7.2.1.4
  "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": "clear",
  "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "green",
  "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "amber",
  "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "red",
  // TLP 2.0
  "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": "clear",
  "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": "green",
  "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": "amber",
  "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": "amber+strict",
  "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": "red"
};
var TLP2_ID = {
  clear: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
  green: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
  amber: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
  "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
  red: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"
};
var TLP2_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d";
function tlpWord(s) {
  const m = /(clear|white|green|amber\+strict|amber|red)/i.exec(s);
  if (!m)
    return void 0;
  const w = m[1].toLowerCase();
  return w === "white" ? "clear" : w;
}
function markingTlp(id, obj) {
  if (TLP_BY_ID[id])
    return TLP_BY_ID[id];
  if (!obj)
    return void 0;
  const def = obj.definition;
  if (obj.definition_type === "tlp" && def?.tlp)
    return tlpWord(def.tlp);
  for (const ext of Object.values(obj.extensions ?? {}))
    if (ext?.tlp_2_0)
      return tlpWord(ext.tlp_2_0);
  if (typeof obj.name === "string" && /^TLP\s*:/i.test(obj.name))
    return tlpWord(obj.name);
  return void 0;
}
var KEYWORDS = /* @__PURE__ */ new Set(["AND", "OR", "NOT", "IN", "LIKE", "MATCHES", "ISSUBSET", "ISSUPERSET", "EXISTS", "FOLLOWEDBY", "WITHIN", "REPEATS", "TIMES", "SECONDS", "START", "STOP"]);
function tokenize(src) {
  const out = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if ("[](),".includes(c)) {
      out.push({ k: "punct", v: c });
      i++;
      continue;
    }
    const op = /^(!=|<=|>=|=|<|>)/.exec(src.slice(i));
    if (op) {
      out.push({ k: "op", v: op[1] });
      i += op[1].length;
      continue;
    }
    const pre = /^[hbt]'/.exec(src.slice(i));
    if (c === "'" || pre) {
      if (pre)
        i++;
      i++;
      let s = "";
      while (i < src.length && src[i] !== "'") {
        if (src[i] === "\\" && i + 1 < src.length) {
          s += src[i + 1];
          i += 2;
        } else
          s += src[i++];
      }
      if (i >= src.length)
        throw new Error("Unterminated string in pattern");
      i++;
      out.push({ k: "str", v: s });
      continue;
    }
    const path = /^[a-z0-9_-]+:(?:[a-z0-9_-]+|'[^']*'|\[(?:\*|\d+)\]|\.)+/i.exec(src.slice(i));
    if (path) {
      out.push({ k: "path", v: path[0] });
      i += path[0].length;
      continue;
    }
    const num = /^-?\d+(?:\.\d+)?/.exec(src.slice(i));
    if (num) {
      out.push({ k: "num", v: num[0] });
      i += num[0].length;
      continue;
    }
    const word = /^[A-Za-z]+/.exec(src.slice(i));
    if (word) {
      const w = word[0];
      if (KEYWORDS.has(w.toUpperCase()))
        out.push({ k: "kw", v: w.toUpperCase() });
      else if (/^(true|false)$/i.test(w))
        out.push({ k: "bool", v: w.toLowerCase() });
      else
        throw new Error(`Unexpected word "${w}" in pattern`);
      i += w.length;
      continue;
    }
    throw new Error(`Unexpected character "${c}" in pattern`);
  }
  return out;
}
function parsePattern(pattern) {
  const toks = tokenize(pattern);
  let p = 0;
  const peek = () => toks[p];
  const isKw = (v) => peek()?.k === "kw" && peek().v === v;
  const isP = (v) => peek()?.k === "punct" && peek().v === v;
  const expect = (v) => {
    if (!isP(v))
      throw new Error(`Expected "${v}" in pattern`);
    p++;
  };
  const value = () => {
    const t = peek();
    if (!t)
      throw new Error("Pattern ends early");
    if (t.k === "punct" && t.v === "(") {
      p++;
      const vals = [];
      while (!isP(")")) {
        vals.push(...value());
        if (isP(","))
          p++;
      }
      p++;
      return vals;
    }
    if (t.k === "str" || t.k === "num" || t.k === "bool") {
      p++;
      return [t.v];
    }
    throw new Error("Expected a value in pattern");
  };
  const cmpUnit = () => {
    if (isP("(")) {
      p++;
      const n = cmpOr();
      expect(")");
      return n;
    }
    if (isKw("EXISTS")) {
      p++;
      const path2 = peek();
      p++;
      return { t: "cmp", path: path2?.v ?? "", op: "EXISTS", neg: false, values: [] };
    }
    let neg = false;
    if (isKw("NOT")) {
      neg = true;
      p++;
    }
    const path = peek();
    if (path?.k !== "path")
      throw new Error("Expected an object path in pattern");
    p++;
    if (isKw("NOT")) {
      neg = !neg;
      p++;
    }
    const opTok = peek();
    if (!opTok || opTok.k !== "op" && opTok.k !== "kw")
      throw new Error("Expected a comparison operator in pattern");
    p++;
    return { t: "cmp", path: path.v, op: opTok.v, neg, values: value() };
  };
  const cmpAnd = () => {
    const a = [cmpUnit()];
    while (isKw("AND")) {
      p++;
      a.push(cmpUnit());
    }
    return a.length === 1 ? a[0] : { t: "cmp-and", a };
  };
  function cmpOr() {
    const a = [cmpAnd()];
    while (isKw("OR")) {
      p++;
      a.push(cmpAnd());
    }
    return a.length === 1 ? a[0] : { t: "cmp-or", a };
  }
  const obsUnit = () => {
    let n;
    if (isP("[")) {
      p++;
      n = cmpOr();
      expect("]");
    } else if (isP("(")) {
      p++;
      n = obsOr();
      expect(")");
    } else
      throw new Error('Expected "[" to start an observation');
    while (isKw("WITHIN") || isKw("REPEATS") || isKw("START")) {
      const q = peek().v;
      p++;
      if (q === "START") {
        p++;
        if (isKw("STOP"))
          p += 2;
      } else
        p += 2;
      n = { t: "qual", q, inner: n };
    }
    return n;
  };
  const obsFollow = () => {
    const a = [obsUnit()];
    while (isKw("FOLLOWEDBY")) {
      p++;
      a.push(obsUnit());
    }
    return a.length === 1 ? a[0] : { t: "follow", a };
  };
  const obsAnd = () => {
    const a = [obsFollow()];
    while (isKw("AND")) {
      p++;
      a.push(obsFollow());
    }
    return a.length === 1 ? a[0] : { t: "obs-and", a };
  };
  function obsOr() {
    const a = [obsAnd()];
    while (isKw("OR")) {
      p++;
      a.push(obsAnd());
    }
    return a.length === 1 ? a[0] : { t: "obs-or", a };
  }
  const root = obsOr();
  if (p < toks.length)
    throw new Error("Unexpected text after the pattern");
  return root;
}
var HASH_TYPES = { md5: "md5", "sha-1": "sha1", sha1: "sha1", "sha-256": "sha256", sha256: "sha256", "sha-512": "sha512", sha512: "sha512", "sha-384": "sha384", sha384: "sha384" };
function looksIp(v) {
  return /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(v) || /^[0-9a-f:]+(\/\d+)?$/i.test(v) && v.includes(":");
}
function normPath(path) {
  return path.replace(/'/g, "").toLowerCase();
}
function mapComparison(path, value) {
  const np = normPath(path);
  const [obj, prop = ""] = np.split(/:(.*)/s);
  const ipItem = (type) => {
    const m = /^(.+)\/(\d+)$/.exec(value);
    if (m) {
      const full = m[1].includes(":") ? 128 : 32;
      if (Number(m[2]) === full)
        return { item: { type, value: m[1] } };
      return { issue: `CIDR range ${value}: lookups match exact values` };
    }
    return { item: { type, value } };
  };
  switch (obj) {
    case "ipv4-addr":
    case "ipv6-addr":
      return prop === "value" ? ipItem("ip-dst") : {};
    case "domain-name":
      if (prop === "value")
        return { item: { type: "domain", value } };
      if (/^resolves_to_refs\[[*\d]+\]\.value$/.test(prop))
        return looksIp(value) ? ipItem("ip-dst") : {};
      return {};
    case "url":
      return prop === "value" ? { item: { type: "url", value } } : {};
    case "file": {
      const m = /^hashes\.(.+)$/.exec(prop);
      if (!m)
        return {};
      const t = HASH_TYPES[m[1]];
      return t ? { item: { type: t, value: value.toLowerCase() } } : { issue: `Hash type ${m[1]} is not published as a lookup` };
    }
    case "email-addr":
      return prop === "value" ? { item: { type: "email-src", value } } : {};
    case "email-message":
      if (prop === "from_ref.value" || prop === "sender_ref.value")
        return { item: { type: "email-src", value } };
      if (/^(to|cc|bcc)_refs\[[*\d]+\]\.value$/.test(prop))
        return { item: { type: "email-dst", value } };
      return {};
    case "network-traffic":
      if (prop === "dst_ref.value")
        return looksIp(value) ? ipItem("ip-dst") : { item: { type: "domain", value } };
      if (prop === "src_ref.value")
        return looksIp(value) ? ipItem("ip-src") : { item: { type: "domain", value } };
      return {};
    default:
      return { issue: `Object type ${obj} is not published as a lookup` };
  }
}
function extract(n) {
  switch (n.t) {
    case "obs-or":
    case "cmp-or": {
      const parts = n.a.map(extract);
      return { items: parts.flatMap((x) => x.items), issues: parts.flatMap((x) => x.issues) };
    }
    case "obs-and":
      return { items: [], issues: ["Needs several observations together (AND between [ ] groups); a single lookup row cannot express it"] };
    case "follow":
      return { items: [], issues: ["Uses FOLLOWEDBY (a sequence of events); a lookup cannot express it"] };
    case "qual":
      return { items: [], issues: [`Uses ${n.q} (a time or repeat condition); a lookup cannot express it`] };
    case "cmp-and": {
      const parts = n.a.map(extract);
      const items = parts.flatMap((x) => x.items);
      return { items, issues: items.length ? [] : parts.flatMap((x) => x.issues) };
    }
    case "cmp": {
      if (n.neg)
        return { items: [], issues: ["Negated comparison"] };
      if (n.op === "=" || n.op === "IN") {
        const out = { items: [], issues: [] };
        for (const v of n.values) {
          const r = mapComparison(n.path, v);
          if (r.item)
            out.items.push(r.item);
          else if (r.issue)
            out.issues.push(r.issue);
        }
        return out;
      }
      return { items: [], issues: [`Uses ${n.op} (not an exact value)`] };
    }
  }
}
function patternToItems(pattern) {
  let ast;
  try {
    ast = parsePattern(pattern);
  } catch (err) {
    return { items: [], unsupported: `Pattern could not be parsed: ${err instanceof Error ? err.message : String(err)}` };
  }
  const ex = extract(ast);
  const seen = /* @__PURE__ */ new Set();
  const items = ex.items.filter((i) => {
    const k = `${i.type}|${i.value}`;
    if (seen.has(k))
      return false;
    seen.add(k);
    return true;
  });
  return items.length ? { items } : { items: [], unsupported: ex.issues[0] ?? "Pattern has no value a lookup can match" };
}
function str(v) {
  return typeof v === "string" && v ? v : void 0;
}
function arr(v) {
  return Array.isArray(v) ? v : [];
}
function galaxyTag(o) {
  const name = str(o.name);
  if (!name)
    return void 0;
  const q = name.replace(/"/g, "'");
  switch (o.type) {
    case "attack-pattern": {
      const ref = arr(o.external_references).find((r) => r.source_name === "mitre-attack" && r.external_id);
      return ref ? `misp-galaxy:mitre-attack-pattern="${q} - ${ref.external_id}"` : `misp-galaxy:attack-pattern="${q}"`;
    }
    case "malware":
      return `misp-galaxy:malware="${q}"`;
    case "threat-actor":
    case "intrusion-set":
      return `misp-galaxy:threat-actor="${q}"`;
    case "tool":
      return `misp-galaxy:tool="${q}"`;
    case "campaign":
      return `misp-galaxy:campaign="${q}"`;
    default:
      return void 0;
  }
}
function mispMeta(labels) {
  const out = { rest: [] };
  for (const l of labels) {
    const m = /^misp:(type|category|to_ids)="(.*)"$/i.exec(l);
    if (!m) {
      out.rest.push(l);
      continue;
    }
    if (m[1].toLowerCase() === "type")
      out.type = m[2];
    else if (m[1].toLowerCase() === "category")
      out.category = m[2];
    else
      out.toIds = /^true$/i.test(m[2]);
  }
  return out;
}
function stixTime(t) {
  const ms = typeof t === "string" ? Date.parse(t) : NaN;
  return Number.isFinite(ms) ? ms : 0;
}
function stixToAttributes(objects, now) {
  const byId = /* @__PURE__ */ new Map();
  const byType = {};
  for (const o of objects) {
    if (!o || typeof o !== "object" || typeof o.id !== "string")
      continue;
    byType[o.type] = (byType[o.type] ?? 0) + 1;
    const prev = byId.get(o.id);
    if (!prev || stixTime(o.modified) >= stixTime(prev.modified))
      byId.set(o.id, o);
  }
  const all = [...byId.values()];
  const identityName = (ref) => {
    const o = typeof ref === "string" ? byId.get(ref) : void 0;
    return o && o.type === "identity" ? str(o.name) : void 0;
  };
  const tlpOf = (o) => {
    let best;
    const rank = ["clear", "green", "amber", "amber+strict", "red"];
    for (const ref of arr(o.object_marking_refs)) {
      const t = markingTlp(ref, byId.get(ref));
      if (t && (!best || rank.indexOf(t) > rank.indexOf(best)))
        best = t;
    }
    return best;
  };
  const container = /* @__PURE__ */ new Map();
  const containerTags = /* @__PURE__ */ new Map();
  for (const c of all) {
    if (c.type !== "report" && c.type !== "grouping")
      continue;
    const refs = arr(c.object_refs);
    const tags = refs.map((r) => byId.get(r)).filter((x) => !!x).map(galaxyTag).filter((x) => !!x);
    containerTags.set(c.id, [...arr(c.labels).filter((l) => typeof l === "string"), ...tags]);
    for (const r of refs)
      if (!container.has(r))
        container.set(r, c);
  }
  const relTags = /* @__PURE__ */ new Map();
  for (const r of all) {
    if (r.type !== "relationship")
      continue;
    const src = str(r.source_ref);
    const tgt = typeof r.target_ref === "string" ? byId.get(r.target_ref) : void 0;
    if (!src || !tgt)
      continue;
    const t = galaxyTag(tgt);
    if (t)
      relTags.set(src, [...relTags.get(src) ?? [], t]);
  }
  const sightedAt = /* @__PURE__ */ new Map();
  for (const s of all) {
    if (s.type !== "sighting")
      continue;
    const ref = str(s.sighting_of_ref);
    const at = str(s.last_seen) ?? str(s.modified);
    if (ref && at && (!sightedAt.has(ref) || stixTime(at) > stixTime(sightedAt.get(ref))))
      sightedAt.set(ref, at);
  }
  const attrs = [];
  const stats = { objects: objects.length, byType, indicators: 0, observables: 0, rows: 0, unsupported: 0 };
  const baseFor = (o) => {
    const c = container.get(o.id);
    const labels = arr(o.labels).filter((l) => typeof l === "string");
    const meta = mispMeta(labels);
    const tlp = tlpOf(o) ?? (c ? tlpOf(c) : void 0);
    const tags = [
      ...meta.rest,
      ...arr(o.indicator_types).map((t) => `stix:indicator-type="${String(t)}"`),
      ...tlp && !meta.rest.some((l) => /^tlp:/i.test(l)) ? [`tlp:${tlp}`] : [],
      ...relTags.get(o.id) ?? [],
      ...c ? containerTags.get(c.id) ?? [] : []
    ];
    const modified = str(o.modified) ?? str(o.created);
    const seen = sightedAt.get(o.id);
    const confidence = typeof o.confidence === "number" ? o.confidence : c && typeof c.confidence === "number" ? c.confidence : void 0;
    return {
      meta,
      tags: [...new Set(tags)].map((name) => ({ name })),
      confidence,
      lastSeen: seen && (!modified || stixTime(seen) > stixTime(modified)) ? seen : modified,
      event: {
        uuid: c?.id ?? o.id,
        info: str(c?.name) ?? str(o.name) ?? str(o.description)?.slice(0, 160) ?? `STIX ${o.type}`,
        published: true,
        publish_timestamp: str(c?.published) ?? str(c?.modified) ?? modified,
        Orgc: { name: identityName(o.created_by_ref) ?? identityName(c?.created_by_ref) ?? "" }
      }
    };
  };
  for (const o of all) {
    if (o.type === "indicator") {
      stats.indicators++;
      const b = baseFor(o);
      const pattern = str(o.pattern) ?? "";
      const ptype = str(o.pattern_type) ?? "stix";
      const res = ptype !== "stix" ? { items: [], unsupported: `Pattern language ${ptype} is not STIX patterning` } : patternToItems(pattern);
      const common = {
        uuid: o.id,
        to_ids: b.meta.toIds ?? true,
        category: b.meta.category,
        timestamp: str(o.modified) ?? str(o.created),
        first_seen: str(o.valid_from) ?? str(o.created),
        last_seen: b.lastSeen,
        deleted: o.revoked === true,
        Event: b.event,
        Tag: b.tags,
        confidence: b.confidence,
        valid_until: str(o.valid_until)
      };
      if (!res.items.length) {
        stats.unsupported++;
        attrs.push({ ...common, type: "stix-pattern", value: pattern.slice(0, 200) || o.id, _unsupported: res.unsupported });
        continue;
      }
      for (const it of res.items) {
        const type = b.meta.type && res.items.length === 1 && (b.meta.type === it.type || b.meta.type.startsWith(`${it.type.split("-")[0]}`)) ? b.meta.type : it.type;
        attrs.push({ ...common, type: type.includes("|") ? it.type : type, value: it.value });
        stats.rows++;
      }
    } else if (o.type === "observed-data") {
      const b = baseFor(o);
      const scos = [];
      const inline = o.objects;
      if (inline && typeof inline === "object")
        scos.push(...Object.values(inline));
      for (const ref of arr(o.object_refs)) {
        const sco2 = byId.get(ref);
        if (sco2)
          scos.push(sco2);
      }
      const resolve = (ref) => typeof ref !== "string" ? void 0 : inline?.[ref] ?? byId.get(ref);
      for (const sco2 of scos) {
        for (const it of scoItems(sco2, resolve)) {
          stats.observables++;
          stats.rows++;
          attrs.push({
            uuid: o.id,
            type: b.meta.type && b.meta.type === it.type ? b.meta.type : it.type,
            value: it.value,
            to_ids: b.meta.toIds ?? false,
            category: b.meta.category,
            timestamp: str(o.modified) ?? str(o.created),
            first_seen: str(o.first_observed) ?? str(o.created),
            last_seen: str(o.last_observed) ?? b.lastSeen,
            deleted: o.revoked === true,
            Event: b.event,
            Tag: b.tags,
            confidence: b.confidence
          });
        }
      }
    }
  }
  return { attrs, stats };
}
function scoItems(sco2, resolve) {
  const v = str(sco2.value);
  switch (sco2.type) {
    case "ipv4-addr":
    case "ipv6-addr":
      return v ? [mapComparison(`${sco2.type}:value`, v).item].filter((x) => !!x) : [];
    case "domain-name":
      return v ? [{ type: "domain", value: v }] : [];
    case "url":
      return v ? [{ type: "url", value: v }] : [];
    case "email-addr":
      return v ? [{ type: "email-src", value: v }] : [];
    case "file":
      return Object.entries(sco2.hashes ?? {}).map(([k, h]) => ({ t: HASH_TYPES[k.toLowerCase()], h })).filter((x) => x.t && typeof x.h === "string").map((x) => ({ type: x.t, value: x.h.toLowerCase() }));
    case "network-traffic": {
      const dst = resolve(sco2.dst_ref);
      return dst ? scoItems(dst, resolve) : [];
    }
    default:
      return [];
  }
}
function objectsFromJson(data) {
  if (Array.isArray(data))
    return data.filter((o) => o && typeof o === "object" && "type" in o);
  if (!data || typeof data !== "object")
    return [];
  const d = data;
  if (Array.isArray(d.objects))
    return d.objects;
  if (typeof d.type === "string" && d.type !== "bundle" && "id" in d)
    return [d];
  return [];
}
function sha1(bytes) {
  const ml = bytes.length * 8;
  const withPad = new Uint8Array(bytes.length + 9 + 63 >> 6 << 6);
  withPad.set(bytes);
  withPad[bytes.length] = 128;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 4, ml >>> 0);
  dv.setUint32(withPad.length - 8, Math.floor(ml / 2 ** 32));
  let h0 = 1732584193, h1 = 4023233417, h2 = 2562383102, h3 = 271733878, h4 = 3285377520;
  const w = new Uint32Array(80);
  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++)
      w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = x << 1 | x >>> 31;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const [f, k] = i < 20 ? [b & c | ~b & d, 1518500249] : i < 40 ? [b ^ c ^ d, 1859775393] : i < 60 ? [b & c | b & d | c & d, 2400959708] : [b ^ c ^ d, 3395469782];
      const t = (a << 5 | a >>> 27) + f + e + k + w[i] >>> 0;
      e = d;
      d = c;
      c = b << 30 | b >>> 2;
      b = a;
      a = t;
    }
    h0 = h0 + a >>> 0;
    h1 = h1 + b >>> 0;
    h2 = h2 + c >>> 0;
    h3 = h3 + d >>> 0;
    h4 = h4 + e >>> 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(i * 4, h));
  return out;
}
var NAMESPACE = "a9b1c6f2-2f7d-4f0e-8d55-6c1f9e3b7a40";
function uuidv5(name, namespace = NAMESPACE) {
  const ns = namespace.replace(/-/g, "").match(/../g).map((h2) => parseInt(h2, 16));
  const nameBytes = new TextEncoder().encode(name);
  const buf = new Uint8Array(ns.length + nameBytes.length);
  buf.set(ns);
  buf.set(nameBytes, ns.length);
  const h = sha1(buf).slice(0, 16);
  h[6] = h[6] & 15 | 80;
  h[8] = h[8] & 63 | 128;
  const hex2 = [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex2.slice(0, 8)}-${hex2.slice(8, 12)}-${hex2.slice(12, 16)}-${hex2.slice(16, 20)}-${hex2.slice(20)}`;
}
function esc(v) {
  return v.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}
var HASH_BY_LEN = { 32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'", 128: "'SHA-512'" };
var HASH_BY_TYPE = { md5: "MD5", sha1: "'SHA-1'", sha256: "'SHA-256'", sha512: "'SHA-512'", "sha3-256": "'SHA3-256'", "sha3-512": "'SHA3-512'", ssdeep: "SSDEEP", tlsh: "TLSH" };
function hashName(indicator, mispType) {
  const t = mispType?.toLowerCase().replace(/^filename\|/, "");
  if (t && /^(md5|sha|ssdeep|tlsh|imphash|impfuzzy|pehash|authentihash|vhash|cdhash|telfhash)/.test(t))
    return HASH_BY_TYPE[t];
  return HASH_BY_LEN[indicator.length];
}
function iocPattern(ioc) {
  const v = esc(ioc.indicator);
  switch (ioc.ioc_type) {
    case "ip":
      return ioc.indicator.includes(":") ? `[ipv6-addr:value = '${v}']` : `[ipv4-addr:value = '${v}']`;
    case "domain":
      return `[domain-name:value = '${v}']`;
    case "url":
      return `[url:value = '${v}']`;
    case "email":
      return `[email-addr:value = '${v}']`;
    case "hash": {
      const h = hashName(ioc.indicator, ioc.misp_type);
      return h ? `[file:hashes.${h} = '${v}']` : void 0;
    }
  }
}
function tlpMarking(t) {
  return {
    type: "marking-definition",
    spec_version: "2.1",
    id: TLP2_ID[t],
    created: "2022-10-01T00:00:00.000Z",
    name: `TLP:${t.toUpperCase()}`,
    extensions: { [TLP2_EXTENSION]: { extension_type: "property-extension", tlp_2_0: t } }
  };
}
function iso(v, fallback) {
  const t = v ? Date.parse(v) : NaN;
  return Number.isFinite(t) ? new Date(t).toISOString() : fallback;
}
function iocsToStixObjects(iocs, opts) {
  const nowIso = new Date(opts.now).toISOString();
  const producer = opts.producer ?? "Cribl MISP Intel Bridge";
  const identityId = `identity--${uuidv5(`identity|${producer}`)}`;
  const identity = { type: "identity", spec_version: "2.1", id: identityId, created: "2024-01-01T00:00:00.000Z", modified: "2024-01-01T00:00:00.000Z", name: producer, identity_class: "system" };
  const usedTlp = /* @__PURE__ */ new Set();
  const indicators = [];
  for (const i of iocs) {
    const pattern = iocPattern(i);
    if (!pattern)
      continue;
    usedTlp.add(i.misp_tlp);
    const first = iso(i.misp_first_seen, nowIso);
    const modified = iso(i.misp_last_seen, first) < first ? first : iso(i.misp_last_seen, first);
    const until = i.misp_expires ? iso(i.misp_expires, "") : "";
    const labels = [...i.misp_tags.split("|"), ...i.misp_galaxies.split("|").map((g) => `misp-galaxy:${g.replace(/^([^:]+):(.*)$/, '$1="$2"')}`)].filter((l) => l && l !== "misp-galaxy:");
    const obj = {
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuidv5(`${i.ioc_type}|${i.indicator}`)}`,
      created: first,
      modified,
      created_by_ref: identityId,
      name: i.misp_event ? `${i.indicator} (${i.misp_event})`.slice(0, 250) : i.indicator,
      indicator_types: ["malicious-activity"],
      pattern,
      pattern_type: "stix",
      pattern_version: "2.1",
      valid_from: first,
      confidence: Math.max(0, Math.min(100, Math.round(i.misp_score))),
      object_marking_refs: [TLP2_ID[i.misp_tlp]]
    };
    if (until && until > first)
      obj.valid_until = until;
    if (labels.length)
      obj.labels = [...new Set(labels)].slice(0, 50);
    if (i.misp_attr_uuid || i.misp_event_uuid)
      obj.external_references = [{ source_name: i.misp_source || "misp", ...i.misp_attr_uuid ? { external_id: i.misp_attr_uuid } : {}, ...i.misp_event ? { description: i.misp_event.slice(0, 500) } : {} }];
    indicators.push(obj);
  }
  return [identity, ...[...usedTlp].map(tlpMarking), ...indicators];
}
function sightingObject(indicatorId, at, producer = "Cribl MISP Intel Bridge", count = 1) {
  const identityId = `identity--${uuidv5(`identity|${producer}`)}`;
  const t = new Date(at).toISOString();
  return [
    { type: "identity", spec_version: "2.1", id: identityId, created: "2024-01-01T00:00:00.000Z", modified: "2024-01-01T00:00:00.000Z", name: producer, identity_class: "system" },
    {
      type: "sighting",
      spec_version: "2.1",
      id: `sighting--${uuidv5(`sighting|${indicatorId}|${at}`)}`,
      created: t,
      modified: t,
      created_by_ref: identityId,
      sighting_of_ref: indicatorId,
      first_seen: t,
      last_seen: t,
      count,
      where_sighted_refs: [identityId]
    }
  ];
}

// shared/demo.ts
var OBSERVED_SCANNERS = [
  "64.205.72.85",
  "64.205.72.182",
  "86.38.187.252",
  "185.216.145.177",
  "193.32.209.247",
  "69.5.169.203",
  "31.14.254.82",
  "194.50.235.142",
  "193.176.31.158",
  "5.226.140.104",
  "81.19.216.76",
  "45.133.173.130",
  "89.21.67.184",
  "89.37.172.151",
  "195.206.182.194",
  "5.252.83.160"
];
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = a + 1831565813 >>> 0;
    let t = a;
    t = Math.imul(t ^ t >>> 15, t | 1);
    t ^= t + Math.imul(t ^ t >>> 7, t | 61);
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}
function uuidFrom(rnd) {
  const h = () => Math.floor(rnd() * 65536).toString(16).padStart(4, "0");
  return `${h()}${h()}-${h()}-4${h().slice(1)}-a${h().slice(1)}-${h()}${h()}${h()}`;
}
function hex(rnd, len) {
  let s = "";
  while (s.length < len)
    s += Math.floor(rnd() * 16).toString(16);
  return s;
}
var WORDS = ["secure", "login", "update", "account", "verify", "cloud", "portal", "drive", "docs", "invoice", "billing", "auth", "cdn", "sync", "mail", "support", "office", "files", "share", "service", "online", "access", "id", "pay", "check"];
var TLDS = ["top", "xyz", "click", "online", "info", "site", "live", "shop", "icu", "buzz", "cyou", "monster"];
function domain(rnd) {
  const w = () => WORDS[Math.floor(rnd() * WORDS.length)];
  const n = Math.floor(rnd() * 900 + 100);
  return `${w()}-${w()}${n}.${TLDS[Math.floor(rnd() * TLDS.length)]}`;
}
function ip(rnd) {
  const firsts = [5, 23, 31, 37, 45, 46, 62, 77, 78, 79, 80, 81, 85, 87, 89, 91, 92, 93, 94, 95, 103, 104, 107, 109, 141, 146, 147, 149, 154, 156, 162, 176, 178, 179, 185, 188, 193, 194, 195, 212, 213, 217];
  const a = firsts[Math.floor(rnd() * firsts.length)];
  return `${a}.${Math.floor(rnd() * 254) + 1}.${Math.floor(rnd() * 254) + 1}.${Math.floor(rnd() * 253) + 2}`;
}
var T = {
  scan: 'misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"',
  vulnScan: 'misp-galaxy:mitre-attack-pattern="Vulnerability Scanning - T1595.002"',
  bruteforce: 'misp-galaxy:mitre-attack-pattern="Brute Force - T1110"',
  phishAttach: 'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"',
  phishLink: 'misp-galaxy:mitre-attack-pattern="Spearphishing Link - T1566.002"',
  web: 'misp-galaxy:mitre-attack-pattern="Web Protocols - T1071.001"',
  ingress: 'misp-galaxy:mitre-attack-pattern="Ingress Tool Transfer - T1105"',
  encrypt: 'misp-galaxy:mitre-attack-pattern="Data Encrypted for Impact - T1486"',
  dos: 'misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"',
  validAccts: 'misp-galaxy:mitre-attack-pattern="Valid Accounts - T1078"'
};
function specs() {
  return [
    {
      info: "MS-ISAC Malicious IP addresses (daily feed)",
      org: "MS-ISAC",
      tags: ["tlp:green", "source:ms-isac", "feed:malicious-ip", T.scan, T.bruteforce, 'estimative-language:confidence-in-analytic-judgment="moderate"'],
      published: true,
      ageDays: 1,
      lastSeenDays: 0.5,
      ids: 1,
      attrs: [{ type: "ip-dst", category: "Network activity", count: 140, gen: (r) => ip(r) }],
      extra: [
        ...OBSERVED_SCANNERS.slice(0, 10).map((v) => ({ type: "ip-src", category: "Network activity", value: v })),
        { type: "ip-dst", category: "Network activity", value: "8.8.8.8" },
        { type: "ip-dst", category: "Network activity", value: "192.168.10.24" }
      ]
    },
    {
      info: "MS-ISAC Malicious Domains (daily feed)",
      org: "MS-ISAC",
      tags: ["tlp:green", "source:ms-isac", "feed:malicious-domain", T.phishLink, T.web, 'estimative-language:confidence-in-analytic-judgment="moderate"'],
      published: true,
      ageDays: 1,
      lastSeenDays: 0.5,
      ids: 1,
      attrs: [{ type: "domain", category: "Network activity", count: 160, gen: (r) => domain(r) }],
      extra: [
        { type: "domain", category: "Network activity", value: "login.microsoftonline.com" },
        { type: "domain", category: "Network activity", value: "www.google.com" },
        { type: "hostname", category: "Network activity", value: "d3x1abc.cloudfront.net" }
      ]
    },
    {
      info: "AlienVault OTX reputation: scanners and brute-forcers",
      org: "AlienVault OTX",
      tags: ["tlp:clear", "source:alienvault-otx", "feed:reputation", T.scan, T.vulnScan, 'estimative-language:confidence-in-analytic-judgment="low"'],
      published: true,
      ageDays: 2,
      lastSeenDays: 1,
      ids: 0.85,
      attrs: [{ type: "ip-src", category: "Network activity", count: 220, gen: (r) => ip(r) }],
      extra: [...OBSERVED_SCANNERS.slice(6).map((v) => ({ type: "ip-src", category: "Network activity", value: v })), { type: "ip-src", category: "Network activity", value: "1.1.1.1" }]
    },
    {
      info: "Emotet epoch 5 infrastructure: C2, payload URLs and loaders",
      org: "CIRCL",
      tags: ["tlp:amber", "malware:emotet", 'misp-galaxy:malpedia="Emotet"', 'misp-galaxy:threat-actor="Mummy Spider"', T.phishAttach, T.web, T.ingress, 'estimative-language:confidence-in-analytic-judgment="high"'],
      published: true,
      ageDays: 4,
      lastSeenDays: 2,
      ids: 1,
      attrs: [
        { type: "ip-dst|port", category: "Network activity", count: 24, gen: (r) => `${ip(r)}|${[443, 8080, 7080, 8443][Math.floor(r() * 4)]}` },
        { type: "url", category: "Payload delivery", count: 30, gen: (r) => `https://${domain(r)}/wp-content/${hex(r, 8)}/` },
        { type: "sha256", category: "Payload delivery", count: 28, gen: (r) => hex(r, 64) },
        { type: "filename|md5", category: "Payload delivery", count: 12, gen: (r) => `invoice_${Math.floor(r() * 9e3 + 1e3)}.xlsm|${hex(r, 32)}` }
      ]
    },
    {
      info: "Phishing kit targeting Microsoft 365 users (AiTM)",
      org: "CERT-EU",
      tags: ["tlp:amber", "phishing:aitm", T.phishLink, T.validAccts, 'estimative-language:confidence-in-analytic-judgment="high"'],
      published: true,
      ageDays: 3,
      lastSeenDays: 1,
      ids: 1,
      attrs: [
        { type: "url", category: "Network activity", count: 26, gen: (r) => `https://${domain(r)}/common/oauth2/${hex(r, 10)}` },
        { type: "domain|ip", category: "Network activity", count: 14, gen: (r) => `${domain(r)}|${ip(r)}` },
        { type: "email-src", category: "Payload delivery", count: 18, gen: (r) => `${WORDS[Math.floor(r() * WORDS.length)]}.${hex(r, 4)}@${domain(r)}` }
      ]
    },
    {
      info: "LockBit 3.0 affiliate toolkit: hashes and staging domains",
      org: "CIRCL",
      tags: ["tlp:amber", "ransomware:lockbit", 'misp-galaxy:ransomware="LockBit"', T.encrypt, T.ingress, 'estimative-language:confidence-in-analytic-judgment="high"'],
      published: true,
      ageDays: 6,
      lastSeenDays: 3,
      ids: 1,
      attrs: [
        { type: "sha256", category: "Payload delivery", count: 36, gen: (r) => hex(r, 64) },
        { type: "sha1", category: "Payload delivery", count: 14, gen: (r) => hex(r, 40) },
        { type: "domain", category: "Network activity", count: 12, gen: (r) => domain(r) }
      ],
      extra: [{ type: "md5", category: "Payload delivery", value: "d41d8cd98f00b204e9800998ecf8427e" }]
    },
    {
      info: "Mirai variant botnet: telnet/SSH brute-force sources",
      org: "Shadowserver",
      tags: ["tlp:green", "malware:mirai", 'misp-galaxy:malpedia="Mirai"', T.bruteforce, T.dos, 'estimative-language:confidence-in-analytic-judgment="moderate"'],
      published: true,
      ageDays: 2,
      lastSeenDays: 0.3,
      ids: 1,
      attrs: [{ type: "ip-src", category: "Network activity", count: 120, gen: (r) => ip(r) }],
      extra: OBSERVED_SCANNERS.slice(10, 14).map((v) => ({ type: "ip-src", category: "Network activity", value: v }))
    },
    {
      info: "APT29 cloud credential theft infrastructure (restricted)",
      org: "Partner CERT",
      tags: ["tlp:red", 'misp-galaxy:threat-actor="APT29"', T.validAccts, T.web, 'estimative-language:confidence-in-analytic-judgment="high"'],
      published: true,
      ageDays: 5,
      lastSeenDays: 2,
      ids: 1,
      attrs: [
        { type: "ip-dst", category: "Network activity", count: 12, gen: (r) => ip(r) },
        { type: "domain", category: "Network activity", count: 10, gen: (r) => domain(r) }
      ]
    },
    {
      info: "QakBot takedown leftovers (2024 campaign, historic)",
      org: "CIRCL",
      tags: ["tlp:green", "malware:qakbot", 'misp-galaxy:malpedia="QakBot"', T.web],
      published: true,
      ageDays: 420,
      lastSeenDays: 400,
      ids: 1,
      attrs: [
        { type: "ip-dst", category: "Network activity", count: 40, gen: (r) => ip(r) },
        { type: "url", category: "Network activity", count: 20, gen: (r) => `http://${domain(r)}/${hex(r, 6)}.php` }
      ]
    },
    {
      info: "Analyst draft: suspicious OAuth consent apps (unpublished)",
      org: "Internal SOC",
      tags: ["tlp:amber", 'workflow:state="draft"'],
      published: false,
      ageDays: 0.2,
      lastSeenDays: 0.1,
      ids: 1,
      attrs: [{ type: "domain", category: "Network activity", count: 8, gen: (r) => domain(r) }]
    }
  ];
}
var cache = null;
function demoCorpus(now) {
  const day2 = Math.floor(now / 864e5);
  if (cache && cache.day === day2)
    return cache;
  const DAY = 864e5;
  const attrs = [];
  const events = [];
  const all = specs();
  all.push({
    info: `Daily brute-force sources ${new Date(day2 * DAY).toISOString().slice(0, 10)}`,
    org: "Shadowserver",
    tags: ["tlp:green", "feed:daily-bruteforce", T.bruteforce],
    published: true,
    ageDays: 0.1,
    lastSeenDays: 0.05,
    ids: 1,
    attrs: [{ type: "ip-src", category: "Network activity", count: 30, gen: (r) => ip(r) }]
  });
  all.forEach((s, ei) => {
    const isDaily = ei === all.length - 1;
    const rnd = mulberry32(isDaily ? 1e3 + day2 : 7919 * (ei + 1));
    const evUuid = uuidFrom(rnd);
    const publishTs = Math.floor((now - s.ageDays * DAY) / 1e3);
    const lastSeen = now - s.lastSeenDays * DAY;
    const firstSeen = now - (s.ageDays + 10) * DAY;
    const ev = { uuid: evUuid, info: s.info, published: s.published, publish_timestamp: publishTs, Orgc: { name: s.org } };
    const before = attrs.length;
    const push = (type, category, value, toIds, extraTags = []) => {
      const ar = mulberry32(Math.floor(rnd() * 1e9));
      attrs.push({
        uuid: uuidFrom(ar),
        type,
        category,
        value,
        to_ids: toIds,
        timestamp: String(Math.floor((lastSeen - ar() * DAY * 0.5) / 1e3)),
        first_seen: new Date(firstSeen + ar() * DAY * 3).toISOString(),
        last_seen: new Date(lastSeen - ar() * DAY * 0.4).toISOString(),
        Event: ev,
        Tag: [...s.tags, ...extraTags].map((name) => ({ name }))
      });
    };
    for (const a of s.attrs)
      for (let i = 0; i < a.count; i++)
        push(a.type, a.category, a.gen(rnd, i), rnd() < s.ids);
    for (const x of s.extra ?? [])
      push(x.type, x.category, x.value, x.to_ids ?? true, x.tags);
    events.push({ uuid: evUuid, info: s.info, org: s.org, tags: s.tags, published: s.published, publishTimestamp: publishTs * 1e3, attributeCount: attrs.length - before });
  });
  cache = { day: day2, attrs, events };
  return cache;
}
function asList(v) {
  if (v === void 0 || v === null)
    return [];
  return Array.isArray(v) ? v.map(String) : [String(v)];
}
function demoRestSearch(body, now) {
  const { attrs } = demoCorpus(now);
  const types = new Set(asList(body.type));
  const tags = body.tags ?? {};
  const or = (tags.OR ?? []).map((t) => t.toLowerCase());
  const not = (tags.NOT ?? []).map((t) => t.toLowerCase());
  const pubRange = Array.isArray(body.publish_timestamp) ? body.publish_timestamp : [body.publish_timestamp ?? 0];
  const pubCut = Number(pubRange[0] ?? 0);
  const pubUntil = pubRange.length > 1 ? Number(pubRange[1]) : Infinity;
  let rows = attrs.filter((a) => {
    if (types.size && !types.has(a.type))
      return false;
    if (body.published === true && !a.Event?.published)
      return false;
    if (body.to_ids === true && !a.to_ids)
      return false;
    if (pubCut && Number(a.Event?.publish_timestamp ?? 0) < pubCut)
      return false;
    if (Number(a.Event?.publish_timestamp ?? 0) > pubUntil)
      return false;
    const tn = (a.Tag ?? []).map((t) => t.name.toLowerCase());
    if (or.length && !or.some((t) => tn.includes(t)))
      return false;
    if (not.length && not.some((t) => tn.includes(t)))
      return false;
    return true;
  });
  if (body.includeWarninglistHits) {
    rows = rows.map((a) => {
      for (const p of explode(a.type, a.value)) {
        const wl = warninglistHit(p.bucket, p.indicator);
        if (wl)
          return { ...a, warnings: [{ warninglist_name: wl }] };
      }
      return a;
    });
  }
  const limit = Number(body.limit ?? 0);
  const page = Number(body.page ?? 1);
  if (limit > 0)
    rows = rows.slice((page - 1) * limit, page * limit);
  return { response: { Attribute: rows } };
}

// backend/neterr.ts
function netReason(err) {
  if (!(err instanceof Error))
    return String(err);
  const e = err;
  const code = e.code ?? e.cause?.code ?? "";
  switch (code) {
    case "ERR_APP_BROKER_REDIRECT":
      return "the server answered with a redirect, and the Cribl app platform does not follow redirects; use the final URL";
    case "ERR_APP_BROKER_ENCODING":
      return "the server sent a compressed response, which the Cribl app platform does not accept";
    case "ERR_APP_BROKER_TLS":
      return "TLS handshake or certificate check failed";
    case "ENOTFOUND":
    case "EAI_AGAIN":
      return "host name could not be resolved";
    case "ECONNREFUSED":
      return "connection refused";
    case "ECONNRESET":
      return "connection reset by the server";
    case "ETIMEDOUT":
      return "timed out";
    default:
      return code ? `${e.message}, ${code}${e.syscall ? ` ${e.syscall}` : ""}` : e.message;
  }
}

// backend/misp.ts
var HEADERS = { accept: "application/json", "content-type": "application/json" };
function explain(status, body) {
  if (status === 403)
    return "MISP refused the request (403). Check the API key, its expiry, IP restrictions and the account role.";
  if (status === 404)
    return "MISP route not found (404). Check the base URL.";
  if (status === 405)
    return `MISP rejected the request (405): ${body.slice(0, 200)}`;
  if (status === 429)
    return "MISP rate limit reached (429). The next run will retry.";
  if (status === 0)
    return "Could not reach MISP. Is the host authorized in App Settings > External API Access, and is it reachable from Cribl.Cloud?";
  return `MISP returned ${status}: ${body.slice(0, 200)}`;
}
async function mispFetch(src, path, init = {}) {
  if (!src.url)
    throw new MispError("Source has no URL", 400);
  let res;
  try {
    res = await fetch(`${src.url.replace(/\/$/, "")}${path}`, { ...init, headers: HEADERS });
  } catch (err) {
    throw new MispError(`${explain(0, "")} (${netReason(err)})`, 0);
  }
  const text = await res.text();
  if (!res.ok)
    throw new MispError(explain(res.status, text), res.status);
  try {
    return JSON.parse(text);
  } catch {
    throw new MispError("MISP returned non-JSON. Is the URL the MISP base URL?", res.status);
  }
}
async function searchAttributes(src, body, now) {
  const data = src.kind === "demo" ? demoRestSearch(body, now) : await mispFetch(src, "/attributes/restSearch", { method: "POST", body: JSON.stringify(body) });
  const r = data?.response;
  if (Array.isArray(r))
    return r;
  if (r && typeof r === "object")
    return Array.isArray(r.Attribute) ? r.Attribute : [];
  throw new Error("MISP answered restSearch without a response list; lookups were left unchanged. Check the URL and the API key.");
}
async function addSighting(src, attrUuid, source, timestampSec, type = 0) {
  if (src.kind === "demo")
    return;
  await mispFetch(src, `/sightings/add/${encodeURIComponent(attrUuid)}`, { method: "POST", body: JSON.stringify({ type, source, timestamp: timestampSec }) });
}

// shared/demoTaxii.ts
var TLP2 = {
  clear: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
  white: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
  green: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
  amber: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
  "amber+strict": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
  red: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1"
};
function esc2(v) {
  return v.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}
function patternFor(type, value) {
  const v = esc2(value);
  switch (type) {
    case "ip-src":
    case "ip-dst":
      return value.includes(":") ? `[ipv6-addr:value = '${v}']` : `[ipv4-addr:value = '${v}']`;
    case "ip-dst|port": {
      const [ip2, port] = value.split("|");
      return `[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '${esc2(ip2)}' AND network-traffic:dst_port = ${Number(port) || 443}]`;
    }
    case "domain":
    case "hostname":
      return `[domain-name:value = '${v}']`;
    case "domain|ip": {
      const [d, ip2] = value.split("|");
      return `[domain-name:value = '${esc2(d)}' AND domain-name:resolves_to_refs[*].value = '${esc2(ip2)}']`;
    }
    case "url":
      return `[url:value = '${v}']`;
    case "md5":
      return `[file:hashes.MD5 = '${v}']`;
    case "sha1":
      return `[file:hashes.'SHA-1' = '${v}']`;
    case "sha256":
      return `[file:hashes.'SHA-256' = '${v}']`;
    case "filename|sha256": {
      const [name, h] = value.split("|");
      return `[file:name = '${esc2(name)}' AND file:hashes.'SHA-256' = '${esc2(h)}']`;
    }
    case "email-src":
    case "email":
      return `[email-message:from_ref.value = '${v}']`;
    default:
      return void 0;
  }
}
function sco(type, value) {
  if (type.startsWith("ip"))
    return { type: value.includes(":") ? "ipv6-addr" : "ipv4-addr", spec_version: "2.1", id: `${value.includes(":") ? "ipv6-addr" : "ipv4-addr"}--${uuidv5(value)}`, value };
  if (type === "domain" || type === "hostname")
    return { type: "domain-name", spec_version: "2.1", id: `domain-name--${uuidv5(value)}`, value };
  if (type === "url")
    return { type: "url", spec_version: "2.1", id: `url--${uuidv5(value)}`, value };
  return void 0;
}
var cache2 = null;
function demoStixObjects(now) {
  const day2 = Math.floor(now / 864e5);
  if (cache2 && cache2.day === day2)
    return cache2.objects;
  const { attrs } = demoCorpus(now);
  const objects = [];
  const identities = /* @__PURE__ */ new Map();
  const reports = /* @__PURE__ */ new Map();
  const attackPatterns = /* @__PURE__ */ new Map();
  const created = (iso3) => iso3 ?? new Date(now - 864e5).toISOString();
  const identityFor = (org) => {
    let id = identities.get(org);
    if (!id) {
      id = `identity--${uuidv5(`org|${org}`)}`;
      identities.set(org, id);
      objects.push({ type: "identity", spec_version: "2.1", id, created: "2024-01-01T00:00:00.000Z", modified: "2024-01-01T00:00:00.000Z", name: org, identity_class: "organization", _added: now - 30 * 864e5 });
    }
    return id;
  };
  const attackFor = (tag) => {
    const m = /mitre-attack-pattern="(.+) - (T\d{4}(?:\.\d{3})?)"/.exec(tag);
    if (!m)
      return void 0;
    let id = attackPatterns.get(m[2]);
    if (!id) {
      id = `attack-pattern--${uuidv5(`attack|${m[2]}`)}`;
      attackPatterns.set(m[2], id);
      objects.push({
        type: "attack-pattern",
        spec_version: "2.1",
        id,
        created: "2024-01-01T00:00:00.000Z",
        modified: "2024-01-01T00:00:00.000Z",
        name: m[1],
        external_references: [{ source_name: "mitre-attack", external_id: m[2], url: `https://attack.mitre.org/techniques/${m[2].replace(".", "/")}/` }],
        _added: now - 30 * 864e5
      });
    }
    return id;
  };
  for (const a of attrs) {
    const ev = a.Event;
    if (!ev?.uuid || !ev.published)
      continue;
    const tags = (a.Tag ?? []).map((t) => t.name);
    const tlp = /^tlp:(.+)$/i.exec(tags.find((t) => /^tlp:/i.test(t)) ?? "tlp:green")?.[1]?.toLowerCase() ?? "green";
    const org = ev.Orgc?.name ?? "Demo ISAC";
    const createdBy = identityFor(org);
    const pubIso = new Date(Number(ev.publish_timestamp ?? 0) * 1e3).toISOString();
    let rep = reports.get(ev.uuid);
    if (!rep) {
      const conf = tags.some((t) => /confidence-in-analytic-judgment="high"/.test(t)) ? 85 : tags.some((t) => /="moderate"/.test(t)) ? 60 : void 0;
      rep = {
        obj: {
          type: "report",
          spec_version: "2.1",
          id: `report--${ev.uuid}`,
          created: pubIso,
          modified: pubIso,
          published: pubIso,
          name: ev.info ?? "Demo report",
          report_types: ["threat-report"],
          created_by_ref: createdBy,
          object_marking_refs: [TLP2[tlp] ?? TLP2.green],
          labels: tags.filter((t) => !/^tlp:|^misp-galaxy:|estimative-language/.test(t)),
          ...conf !== void 0 ? { confidence: conf } : {},
          _added: Date.parse(pubIso)
        },
        refs: []
      };
      for (const t of tags) {
        const ap = attackFor(t);
        if (ap)
          rep.refs.push(ap);
      }
      reports.set(ev.uuid, rep);
    }
    const lastSeen = created(typeof a.last_seen === "string" ? a.last_seen : void 0);
    const firstSeen = created(typeof a.first_seen === "string" ? a.first_seen : void 0);
    const modified = lastSeen > firstSeen ? lastSeen : firstSeen;
    if (a.to_ids === true || a.to_ids === "1") {
      const pattern = patternFor(a.type, a.value);
      if (!pattern)
        continue;
      const id = `indicator--${a.uuid}`;
      objects.push({
        type: "indicator",
        spec_version: "2.1",
        id,
        created: firstSeen,
        modified,
        created_by_ref: createdBy,
        name: `${a.type}: ${a.value}`.slice(0, 200),
        indicator_types: ["malicious-activity"],
        pattern,
        pattern_type: "stix",
        pattern_version: "2.1",
        valid_from: firstSeen,
        object_marking_refs: [TLP2[tlp] ?? TLP2.green],
        labels: [`misp:type="${a.type}"`, `misp:category="${a.category ?? "Network activity"}"`, 'misp:to_ids="True"'],
        _added: Date.parse(modified)
      });
      rep.refs.push(id);
    } else {
      const s = sco(a.type, a.value);
      if (!s)
        continue;
      const od = `observed-data--${a.uuid}`;
      objects.push({ ...s, _added: Date.parse(modified) });
      objects.push({
        type: "observed-data",
        spec_version: "2.1",
        id: od,
        created: firstSeen,
        modified,
        created_by_ref: createdBy,
        first_observed: firstSeen,
        last_observed: lastSeen,
        number_observed: 1,
        object_refs: [s.id],
        object_marking_refs: [TLP2[tlp] ?? TLP2.green],
        _added: Date.parse(modified)
      });
      rep.refs.push(od);
    }
  }
  const isac = identityFor("Demo ISAC");
  const t0 = new Date(now - 2 * 864e5).toISOString();
  const special = [
    { type: "indicator", spec_version: "2.1", id: `indicator--${uuidv5("demo|cidr")}`, created: t0, modified: t0, created_by_ref: isac, name: "Bulletproof hosting range", pattern: "[ipv4-addr:value = '198.51.100.0/24']", pattern_type: "stix", valid_from: t0, confidence: 70, object_marking_refs: [TLP2.green], _added: now - 2 * 864e5 },
    {
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuidv5("demo|sequence")}`,
      created: t0,
      modified: t0,
      created_by_ref: isac,
      name: "Credential spray then download",
      pattern: "([network-traffic:dst_port = 22] REPEATS 50 TIMES) FOLLOWEDBY [url:value LIKE '%/payload.sh'] WITHIN 600 SECONDS",
      pattern_type: "stix",
      valid_from: t0,
      confidence: 60,
      object_marking_refs: [TLP2.green],
      _added: now - 2 * 864e5
    },
    { type: "indicator", spec_version: "2.1", id: `indicator--${uuidv5("demo|sigma")}`, created: t0, modified: t0, created_by_ref: isac, name: "Suspicious PowerShell download cradle", pattern: "title: PowerShell download cradle\ndetection: ...", pattern_type: "sigma", valid_from: t0, object_marking_refs: [TLP2.green], _added: now - 2 * 864e5 },
    { type: "indicator", spec_version: "2.1", id: `indicator--${uuidv5("demo|revoked")}`, created: t0, modified: t0, created_by_ref: isac, name: "Withdrawn: shared CDN address", pattern: "[ipv4-addr:value = '203.0.113.77']", pattern_type: "stix", valid_from: t0, revoked: true, object_marking_refs: [TLP2.green], _added: now - 864e5 },
    {
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuidv5("demo|expired")}`,
      created: new Date(now - 40 * 864e5).toISOString(),
      modified: new Date(now - 40 * 864e5).toISOString(),
      created_by_ref: isac,
      name: "Phishing kit host (campaign over)",
      pattern: "[domain-name:value = 'invoice-portal-update.top']",
      pattern_type: "stix",
      valid_from: new Date(now - 40 * 864e5).toISOString(),
      valid_until: new Date(now - 10 * 864e5).toISOString(),
      confidence: 80,
      object_marking_refs: [TLP2.amber],
      _added: now - 40 * 864e5
    },
    {
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuidv5("demo|registry")}`,
      created: t0,
      modified: t0,
      created_by_ref: isac,
      name: "Persistence run key",
      pattern: "[windows-registry-key:key = 'HKEY_CURRENT_USER\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\updater']",
      pattern_type: "stix",
      valid_from: t0,
      object_marking_refs: [TLP2.green],
      _added: now - 2 * 864e5
    }
  ];
  objects.push(...special);
  for (const { obj, refs } of reports.values()) {
    objects.push({ ...obj, object_refs: refs });
    for (const r of refs) {
      if (!r.startsWith("indicator--"))
        continue;
      const ap = refs.find((x) => x.startsWith("attack-pattern--"));
      if (ap)
        objects.push({ type: "relationship", spec_version: "2.1", id: `relationship--${uuidv5(`${r}|${ap}`)}`, created: obj.created, modified: obj.modified, relationship_type: "indicates", source_ref: r, target_ref: ap, _added: obj._added });
    }
  }
  objects.sort((a, b) => Number(a._added) - Number(b._added));
  cache2 = { day: day2, objects };
  return objects;
}
function demoTaxiiPage(now, opts) {
  const after = opts.addedAfter ? Date.parse(opts.addedAfter) : 0;
  const rows = demoStixObjects(now).filter((o) => Number(o._added) > after);
  const start = opts.next ? Number(opts.next) || 0 : 0;
  const slice = rows.slice(start, start + opts.limit).map(({ _added: _a, ...o }) => o);
  const more = start + opts.limit < rows.length;
  return { more, ...more ? { next: String(start + opts.limit) } : {}, objects: slice };
}
function demoStixBundle(now) {
  let n = 0;
  const objects = demoStixObjects(now).filter((o) => o.type !== "indicator" || n++ % 3 !== 1).map(({ _added: _a, ...o }) => o);
  return { type: "bundle", id: `bundle--${uuidv5(`demo-stix-${Math.floor(now / 864e5)}`)}`, objects };
}

// backend/taxii.ts
var ACCEPT_21 = "application/taxii+json;version=2.1";
var STIX_20 = "application/vnd.oasis.stix+json; version=2.0";
function explain2(status, body, what) {
  if (status === 401 || status === 403)
    return `${what} refused the request (${status}). Check the credentials and that this account can read the collection.`;
  if (status === 404)
    return `${what} returned 404. Check the URL (discovery URL such as https://host/taxii2/, or an API root).`;
  if (status === 406)
    return `${what} returned 406: it does not speak this TAXII version. Switch between TAXII 2.1 and 2.0.`;
  if (status === 429)
    return `${what} rate limit reached (429). The next run will retry.`;
  if (status === 0)
    return `Could not reach ${what.replace(/^The /, "the ")}. Is the host authorized in App Settings > External API Access, and reachable from Cribl.Cloud over HTTPS?`;
  return `${what} returned ${status}: ${body.slice(0, 200)}`;
}
var slash = (u) => u.endsWith("/") ? u : `${u}/`;
async function tfetch(url, init, what = "The TAXII server") {
  let res;
  const headers = { accept: init.accept, ...init.headers ?? {} };
  try {
    res = await fetch(url, { ...init, headers });
  } catch (err) {
    throw new TaxiiError(`${explain2(0, "", what)} (${netReason(err)})`, 0);
  }
  const text = await res.text();
  if (!res.ok && res.status !== 206)
    throw new TaxiiError(explain2(res.status, text, what), res.status);
  if (!text.trim())
    return { data: {}, headers: res.headers, status: res.status };
  try {
    return { data: JSON.parse(text), headers: res.headers, status: res.status };
  } catch {
    throw new TaxiiError(`${what} returned something that is not JSON. Is the URL right?`, res.status);
  }
}
var pause = (ms) => new Promise((r) => setTimeout(r, ms));
async function fetchStixObjects(src, opts) {
  const limit = Math.max(50, Math.min(src.taxii?.pageSize ?? 1e3, 5e3));
  if (src.kind === "demo-taxii") {
    const objects2 = [];
    let next2;
    let pages2 = 0;
    do {
      const page = demoTaxiiPage(opts.now, { addedAfter: opts.addedAfter, limit, next: next2 });
      objects2.push(...page.objects);
      next2 = page.more ? page.next : void 0;
      pages2++;
    } while (next2 && pages2 < opts.maxPages);
    return { objects: objects2, pages: pages2, complete: !next2 };
  }
  if (src.kind === "demo-stix")
    return { objects: demoStixBundle(opts.now).objects, pages: 1, complete: true };
  if (!src.url)
    throw new TaxiiError("The connection has no URL", 400);
  if (src.kind === "stix-url") {
    const r = await tfetch(src.url, { accept: "application/stix+json;version=2.1, application/json" }, "The STIX URL");
    return { objects: objectsFromJson(r.data), pages: 1, complete: true };
  }
  const t = src.taxii;
  if (!t?.apiRoot || !t.collectionId)
    throw new TaxiiError("Choose a collection for this TAXII connection (Connections \u203A edit \u203A Discover collections).", 400);
  const objectsUrl = `${slash(t.apiRoot)}collections/${encodeURIComponent(t.collectionId)}/objects/`;
  const objects = [];
  let pages = 0;
  if (t.version === "2.0") {
    let start = 0;
    for (; pages < opts.maxPages; pages++) {
      if (Date.now() > opts.deadline)
        return { objects, pages, complete: false, reason: "The time budget ran out; narrow the profile's time window or raise the page size." };
      const q = opts.addedAfter ? `?added_after=${encodeURIComponent(opts.addedAfter)}` : "";
      const r = await tfetch(`${objectsUrl}${q}`, { accept: STIX_20, headers: { range: `items ${start}-${start + limit - 1}` } });
      const got = objectsFromJson(r.data);
      objects.push(...got);
      const cr = /items\s+(\d+)-(\d+)\/(\d+|\*)/i.exec(r.headers.get("content-range") ?? "");
      const total = cr && cr[3] !== "*" ? Number(cr[3]) : void 0;
      start += got.length;
      const done = !got.length || r.status !== 206 || (total !== void 0 ? start >= total : got.length < limit);
      if (done)
        return { objects, pages: pages + 1, complete: true };
      await pause(400);
    }
    return { objects, pages, complete: false, reason: `Stopped at the page limit (${opts.maxPages}).` };
  }
  let next;
  let addedAfter = opts.addedAfter;
  for (; pages < opts.maxPages; pages++) {
    if (Date.now() > opts.deadline)
      return { objects, pages, complete: false, reason: "The time budget ran out; narrow the profile's time window or raise the page size." };
    const params = new URLSearchParams({ limit: String(limit) });
    if (addedAfter)
      params.set("added_after", addedAfter);
    if (next)
      params.set("next", next);
    const r = await tfetch(`${objectsUrl}?${params.toString()}`, { accept: ACCEPT_21 });
    const env = r.data;
    objects.push(...env.objects ?? []);
    if (!env.more)
      return { objects, pages: pages + 1, complete: true };
    if (env.next)
      next = env.next;
    else {
      const last2 = r.headers.get("x-taxii-date-added-last");
      if (!last2 || last2 === addedAfter)
        return { objects, pages: pages + 1, complete: false, reason: "The server reported more objects but gave no next page or a later X-TAXII-Date-Added-Last, so paging could not continue." };
      addedAfter = last2;
      next = void 0;
    }
    await pause(300);
  }
  return { objects, pages, complete: false, reason: `Stopped at the page limit (${opts.maxPages}).` };
}
async function pushObjects(src, objects, log) {
  const totals = { success: 0, failure: 0, pending: 0 };
  if (src.kind === "demo-taxii")
    return { ...totals, success: objects.length };
  const t = src.taxii;
  if (src.kind !== "taxii" || !t?.apiRoot || !t.collectionId)
    throw new TaxiiError("Sharing needs a TAXII connection with a collection", 400);
  if (t.version === "2.0")
    throw new TaxiiError("Sharing is supported for TAXII 2.1 collections", 400);
  const url = `${slash(t.apiRoot)}collections/${encodeURIComponent(t.collectionId)}/objects/`;
  const BATCH = 250;
  for (let i = 0; i < objects.length; i += BATCH) {
    const r = await tfetch(url, { method: "POST", accept: ACCEPT_21, headers: { "content-type": ACCEPT_21 }, body: JSON.stringify({ objects: objects.slice(i, i + BATCH) }) });
    const st = r.data;
    totals.success += st.success_count ?? 0;
    totals.failure += st.failure_count ?? 0;
    totals.pending += st.pending_count ?? (st.success_count === void 0 ? Math.min(BATCH, objects.length - i) : 0);
    if (i + BATCH < objects.length)
      await pause(400);
  }
  log?.(`TAXII: sent ${objects.length} object(s): ${totals.success} accepted, ${totals.pending} pending, ${totals.failure} failed`);
  return totals;
}

// shared/feeds.ts
var BOTVRIJ = ["ip-dst", "domain", "hostname", "url", "md5", "sha1", "sha256", "email-src"];
var FEED_PRESETS = [
  { id: "circl-osint", name: "CIRCL OSINT feed", provider: "CIRCL", about: "Curated MISP events from public reports (malware, campaigns, phishing)", format: "misp-feed", urls: ["https://www.circl.lu/doc/misp/feed-osint/"], confidence: 75, size: "newest events in the time window", homepage: "https://www.circl.lu/doc/misp/feed-osint/", recommended: true },
  { id: "botvrij", name: "Botvrij.eu", provider: "Botvrij.eu", about: "OSINT indicators from public reports, by type", format: "botvrij", urls: BOTVRIJ.map((t) => `https://www.botvrij.eu/data/ioclist.${t}`), confidence: 70, size: "~100 recent indicators", homepage: "https://www.botvrij.eu/", recommended: true },
  { id: "feodo", name: "Feodo Tracker botnet C2", provider: "abuse.ch", about: "Botnet command-and-control servers (Emotet, QakBot, Pikabot \u2026)", format: "feodo", urls: ["https://feodotracker.abuse.ch/downloads/ipblocklist.json"], confidence: 85, size: "hundreds of IPs", homepage: "https://feodotracker.abuse.ch/", recommended: true },
  { id: "openphish", name: "OpenPhish", provider: "OpenPhish", about: "Live phishing URLs (community feed)", format: "lines", urls: ["https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"], confidence: 75, size: "~300 URLs", homepage: "https://openphish.com/", recommended: true },
  { id: "et-compromised", name: "Emerging Threats compromised IPs", provider: "Proofpoint ET", about: "Hosts seen compromised or attacking", format: "lines", urls: ["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"], confidence: 70, size: "~2k IPs", homepage: "https://rules.emergingthreats.net/", recommended: true },
  { id: "c2intel", name: "C2IntelFeeds (30 days)", provider: "C2IntelFeeds", about: "Cobalt Strike and other C2 servers found by scanning", format: "c2intel", urls: ["https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv", "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2s-30day-filter-abused.csv"], confidence: 70, size: "~1-3k IPs and domains", homepage: "https://github.com/drb-ra/C2IntelFeeds", recommended: true },
  { id: "binarydefense", name: "Binary Defense banlist", provider: "Binary Defense", about: "Attacking IPs from their honeypots", format: "lines", urls: ["https://binarydefense.com/banlist.txt"], confidence: 65, size: "~700 IPs", homepage: "https://www.binarydefense.com/" },
  { id: "cins", name: "CINS Army", provider: "Sentinel IPS", about: "IPs with poor reputation across their sensors", format: "lines", urls: ["https://cinsscore.com/list/ci-badguys.txt"], confidence: 60, size: "15k IPs", homepage: "https://cinsscore.com/" },
  { id: "ipsum", name: "IPsum (level 3+)", provider: "stamparm", about: "IPs listed on at least 3 public blocklists", format: "lines", urls: ["https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"], confidence: 60, size: "~15-20k IPs", homepage: "https://github.com/stamparm/ipsum" },
  { id: "blocklistde", name: "blocklist.de (all)", provider: "blocklist.de", about: "IPs reported for SSH, mail, web and other attacks in the last 48 hours", format: "lines", urls: ["https://lists.blocklist.de/lists/all.txt"], confidence: 50, size: "~25k IPs", homepage: "https://www.blocklist.de/" },
  { id: "phishingarmy", name: "Phishing Army", provider: "Phishing Army", about: "Phishing domains merged from several sources", format: "lines", urls: ["https://phishing.army/download/phishing_army_blocklist.txt"], confidence: 60, size: "~150k domains (large)", homepage: "https://phishing.army/" },
  { id: "urlhaus", name: "URLhaus recent URLs", provider: "abuse.ch", about: "Malware distribution URLs", format: "urlhaus", urls: ["https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"], confidence: 80, needsKey: true, size: "1,000 newest URLs", homepage: "https://urlhaus.abuse.ch/" },
  { id: "threatfox", name: "ThreatFox IOCs", provider: "abuse.ch", about: "C2 IPs, domains, URLs and hashes tagged by malware family", format: "threatfox", urls: ["https://threatfox-api.abuse.ch/api/v1/"], confidence: 75, needsKey: true, size: "IOCs from the time window (max 7 days)", homepage: "https://threatfox.abuse.ch/" },
  { id: "malwarebazaar", name: "MalwareBazaar recent samples", provider: "abuse.ch", about: "Hashes of malware samples submitted in the last hour", format: "malwarebazaar", urls: ["https://mb-api.abuse.ch/api/v1/"], confidence: 85, needsKey: true, size: "newest samples", homepage: "https://bazaar.abuse.ch/" }
];
var FEED_BY_ID = Object.fromEntries(FEED_PRESETS.map((f) => [f.id, f]));
var RECOMMENDED_FEEDS = FEED_PRESETS.filter((f) => f.recommended).map((f) => f.id);
var FEED_MAX_ROWS = 5e4;
var IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
var DOMAIN2 = /^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;
var EMAIL = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i;
var HEX = /^[0-9a-f]+$/i;
function detectType(v) {
  if (!v)
    return void 0;
  if (/^https?:\/\//i.test(v))
    return "url";
  const ipPort = v.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/);
  if (ipPort)
    return IPV4.test(ipPort[1]) ? "ip-dst|port" : void 0;
  if (IPV4.test(v))
    return v.startsWith("0.") ? void 0 : "ip-dst";
  if (isIpv6(v))
    return "ip-dst";
  if (HEX.test(v))
    return v.length === 32 ? "md5" : v.length === 40 ? "sha1" : v.length === 64 ? "sha256" : void 0;
  if (EMAIL.test(v))
    return "email-src";
  if (DOMAIN2.test(v))
    return "domain";
  return void 0;
}
var iso2 = (v) => {
  if (v === null || v === void 0 || v === "")
    return null;
  const s = String(v).trim().replace(" UTC", "Z").replace(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)Z?$/, "$1T$2Z");
  const t = Date.parse(s);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
};
var slug = (s) => s.toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^-|-$/g, "");
function toAttributes(preset, rows, ctx) {
  const max = ctx.maxRows ?? FEED_MAX_ROWS;
  const seen = /* @__PURE__ */ new Set();
  const attrs = [];
  let truncated = 0;
  const nowIso = new Date(ctx.now).toISOString();
  for (const r of rows) {
    const value = r.value.trim();
    if (!value)
      continue;
    const k = `${r.type}|${value}`;
    if (seen.has(k))
      continue;
    seen.add(k);
    if (attrs.length >= max) {
      truncated++;
      continue;
    }
    const event = r.event || preset.name;
    attrs.push({
      uuid: uuidv5(`feed|${preset.id}|${k}`),
      type: r.type,
      category: "Network activity",
      value,
      to_ids: true,
      timestamp: iso2(r.last) ?? nowIso,
      first_seen: iso2(r.first),
      last_seen: iso2(r.last) ?? nowIso,
      confidence: r.confidence ?? preset.confidence,
      Event: { uuid: uuidv5(`feed-event|${preset.id}|${event}`), info: event, published: true, publish_timestamp: Math.floor(ctx.now / 1e3), Orgc: { name: preset.provider } },
      Tag: [{ name: "tlp:clear" }, { name: `feed:${preset.id}` }, ...(r.tags ?? []).filter(Boolean).map((name) => ({ name }))]
    });
  }
  return { attrs, truncated };
}
function parseLines(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";") || line.startsWith("//"))
      continue;
    const v = line.split(/[\s,;#]+/)[0];
    const type = detectType(v);
    if (type)
      out.push({ type, value: type === "domain" || type === "email-src" || /^(md5|sha)/.test(type) ? v.toLowerCase() : v });
  }
  return out;
}
function parseBotvrij(text, listType) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#"))
      continue;
    const [v, comment = ""] = line.split(/\s+#\s+/, 2);
    const value = v.trim();
    const m = comment.match(/^\S+\s+-\s+(.+?)\s*(?:\(\d+\))?$/);
    const type = listType === "hostname" ? "hostname" : listType;
    const known = detectType(value);
    if (!known)
      continue;
    out.push({ type, value: type === "url" || type.startsWith("ip") ? value : value.toLowerCase(), event: m?.[1] });
  }
  return out;
}
function parseC2Intel(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#"))
      continue;
    const [v, desc = ""] = line.split(",", 2);
    const type = detectType(v.trim());
    if (!type)
      continue;
    const fam = desc.match(/Possible\s+(.+?)\s+C2/i)?.[1];
    out.push({ type, value: type === "domain" ? v.trim().toLowerCase() : v.trim(), tags: fam ? [`malware:${slug(fam)}`] : [], event: fam ? `${fam} C2 servers (C2IntelFeeds)` : void 0 });
  }
  return out;
}
function parseFeodo(data) {
  if (!Array.isArray(data))
    throw new Error("Feodo Tracker did not return a JSON list");
  return data.filter((r) => r.ip_address && detectType(r.ip_address) === "ip-dst").map((r) => ({
    type: "ip-dst",
    value: r.ip_address,
    first: r.first_seen,
    last: r.last_online || r.first_seen,
    tags: [r.malware ? `malware:${slug(r.malware)}` : "", "threat:botnet_cc"],
    event: r.malware ? `${r.malware} botnet C2 (Feodo Tracker)` : void 0,
    confidence: r.status === "online" ? 90 : void 0
  }));
}
function abuseStatus(data, what) {
  const d = data ?? {};
  const s = d.query_status;
  if (s && s !== "ok" && s !== "no_results")
    throw new Error(`${what} answered "${String(s)}". Check the abuse.ch Auth-Key in Connections.`);
  return d;
}
function parseUrlhaus(data) {
  const d = abuseStatus(data, "URLhaus");
  return (d.urls ?? []).filter((r) => r.url && /^https?:\/\//i.test(r.url)).map((r) => ({
    type: "url",
    value: r.url,
    first: r.date_added,
    last: r.date_added,
    tags: [...(r.tags ?? []).map((t) => `malware:${slug(t)}`), r.threat ? `threat:${r.threat}` : ""],
    confidence: r.url_status === "online" ? 85 : void 0
  }));
}
var TF_TYPE = { "ip:port": "ip-dst|port", domain: "domain", url: "url", md5_hash: "md5", sha1_hash: "sha1", sha256_hash: "sha256" };
function parseThreatfox(data) {
  const d = abuseStatus(data, "ThreatFox");
  const rows = Array.isArray(d.data) ? d.data : [];
  const out = [];
  for (const r of rows) {
    const type = r.ioc_type ? TF_TYPE[r.ioc_type] : void 0;
    if (!type || !r.ioc)
      continue;
    const value = type === "ip-dst|port" ? r.ioc.replace(/^\[?(.*?)\]?:(\d{1,5})$/, "$1|$2") : type === "url" ? r.ioc : r.ioc.toLowerCase();
    out.push({
      type,
      value,
      first: r.first_seen,
      last: r.last_seen || r.first_seen,
      tags: [r.malware_printable && r.malware_printable !== "Unknown malware" ? `malware:${slug(r.malware_printable)}` : "", r.threat_type ? `threat:${r.threat_type}` : "", ...(r.tags ?? []).map((t) => `threatfox:${slug(t)}`)],
      event: r.malware_printable ? `${r.malware_printable} (ThreatFox)` : void 0,
      confidence: typeof r.confidence_level === "number" ? r.confidence_level : void 0
    });
  }
  return out;
}
function parseMalwareBazaar(data) {
  const d = abuseStatus(data, "MalwareBazaar");
  const rows = Array.isArray(d.data) ? d.data : [];
  const out = [];
  for (const r of rows) {
    const tags = [r.signature ? `malware:${slug(r.signature)}` : "", ...(r.tags ?? []).map((t) => `bazaar:${slug(t)}`)];
    const event = r.signature ? `${r.signature} samples (MalwareBazaar)` : void 0;
    for (const [type, v] of [["sha256", r.sha256_hash], ["md5", r.md5_hash], ["sha1", r.sha1_hash]]) {
      if (v && detectType(v) === type)
        out.push({ type, value: v.toLowerCase(), first: r.first_seen, last: r.first_seen, tags, event });
    }
  }
  return out;
}
function pickManifest(data, cutoffSec, max) {
  if (!data || typeof data !== "object" || Array.isArray(data))
    throw new Error("The MISP feed manifest is not a JSON object");
  return Object.entries(data).map(([uuid, e]) => ({ uuid, info: String(e?.info ?? ""), timestamp: Number(e?.timestamp ?? 0) })).filter((e) => /^[0-9a-f-]{36}$/i.test(e.uuid) && (!cutoffSec || e.timestamp >= cutoffSec)).sort((a, b) => b.timestamp - a.timestamp).slice(0, max);
}
function parseMispFeedEvent(data, preset) {
  const ev = data?.Event ?? data;
  if (!ev || typeof ev !== "object" || !ev.uuid)
    throw new Error("The MISP feed event is not a MISP event");
  const evTags = (ev.Tag ?? []).filter((t) => t?.name);
  const attrs = [...ev.Attribute ?? [], ...(ev.Object ?? []).flatMap((o) => o.Attribute ?? [])];
  const evTlp = evTags.some((t) => t.name.toLowerCase().startsWith("tlp:"));
  return attrs.filter((a) => a.type && a.value).map((a) => ({
    uuid: a.uuid ?? uuidv5(`feed|${preset.id}|${ev.uuid}|${a.type}|${a.value}`),
    type: a.type,
    category: a.category,
    value: a.value,
    to_ids: a.to_ids,
    timestamp: a.timestamp,
    first_seen: a.first_seen ?? null,
    last_seen: a.last_seen ?? null,
    deleted: a.deleted,
    confidence: preset.confidence,
    Event: { uuid: ev.uuid, info: ev.info, published: ev.published ?? true, publish_timestamp: Math.max(Number(ev.publish_timestamp ?? 0), Number(ev.timestamp ?? 0)) || void 0, Orgc: { name: ev.Orgc?.name ?? preset.provider } },
    Tag: [...evTlp ? [] : [{ name: "tlp:clear" }], { name: `feed:${preset.id}` }, ...evTags, ...a.Tag ?? []]
  }));
}

// backend/feeds.ts
var GAP_MS = 650;
var last = 0;
async function pace() {
  const wait = last + GAP_MS - Date.now();
  if (wait > 0)
    await new Promise((r) => setTimeout(r, wait));
  last = Date.now();
}
function explain3(status, body, preset) {
  const who = `${preset.name} (${preset.provider})`;
  if (status === 0)
    return `Could not reach ${who}. Is its host allowed in App Settings > External API Access?`;
  if (status === 401 || status === 403)
    return preset.needsKey ? `${who} refused the request (${status}). Save a valid abuse.ch Auth-Key in Connections (free at https://auth.abuse.ch/).` : `${who} refused the request (${status}).`;
  if (status === 404)
    return `${who} returned 404; the feed may have moved.`;
  if (status === 429)
    return `${who} rate limit reached (429). The next run will retry.`;
  return `${who} returned ${status}: ${body.slice(0, 160)}`;
}
async function get(url, preset, init = {}) {
  await pace();
  let res;
  try {
    res = await fetch(url, init);
  } catch (err) {
    throw new FeedError(`${explain3(0, "", preset)} (${netReason(err)})`);
  }
  const text = await res.text();
  if (!res.ok)
    throw new FeedError(explain3(res.status, text, preset));
  if (!text.trim())
    throw new FeedError(`${preset.name} returned an empty response; lookups were left unchanged.`);
  if (/^\s*<(?:!doctype\s+html|html)[\s>]/i.test(text))
    throw new FeedError(`${preset.name} returned a web page instead of its feed; lookups were left unchanged.`);
  return text;
}
async function getJson2(url, preset, init = {}) {
  const text = await get(url, preset, { ...init, headers: { accept: "application/json", ...init.headers ?? {} } });
  try {
    return JSON.parse(text);
  } catch {
    throw new FeedError(`${preset.name} returned something that is not JSON.`);
  }
}
async function readOne(p, src, o) {
  let requests = 0;
  let partial = false;
  const rows = (fn) => fn().then((r) => toAttributes(p, r, { now: o.now }));
  const stat = (attrs, truncated = 0) => ({ attrs, stat: { id: p.id, name: p.name, attributes: attrs.length, requests, truncated: truncated || void 0, partial: partial || void 0 } });
  switch (p.format) {
    case "lines": {
      requests++;
      const r = await rows(async () => parseLines(await get(p.urls[0], p)));
      return stat(r.attrs, r.truncated);
    }
    case "botvrij": {
      const all = [];
      for (const u of p.urls) {
        requests++;
        all.push(...parseBotvrij(await get(u, p), u.split(".").pop() ?? ""));
      }
      const r = toAttributes(p, all, { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "c2intel": {
      const all = [];
      for (const u of p.urls) {
        requests++;
        all.push(...parseC2Intel(await get(u, p)));
      }
      const r = toAttributes(p, all, { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "feodo": {
      requests++;
      const r = toAttributes(p, parseFeodo(await getJson2(p.urls[0], p)), { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "urlhaus": {
      requests++;
      const r = toAttributes(p, parseUrlhaus(await getJson2(p.urls[0], p)), { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "threatfox": {
      requests++;
      const days = o.cutoff ? Math.max(1, Math.min(7, Math.ceil((o.now / 1e3 - o.cutoff) / 86400))) : 7;
      const data = await getJson2(p.urls[0], p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "get_iocs", days }) });
      const r = toAttributes(p, parseThreatfox(data), { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "malwarebazaar": {
      requests++;
      const data = await getJson2(p.urls[0], p, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "query=get_recent&selector=time" });
      const r = toAttributes(p, parseMalwareBazaar(data), { now: o.now });
      return stat(r.attrs, r.truncated);
    }
    case "misp-feed": {
      const base = p.urls[0];
      requests++;
      const max = o.maxEvents ?? src.feeds?.maxEvents ?? 40;
      const events = pickManifest(await getJson2(`${base}manifest.json`, p), o.cutoff, max);
      const attrs = [];
      for (const e of events) {
        if (Date.now() + 5e3 > o.deadline) {
          if (o.partialOk) {
            partial = true;
            break;
          }
          throw new FeedError(`Time budget reached while reading ${p.name} (${attrs.length} attributes from ${requests - 1} event(s)); lookups were left unchanged. Lower "events per run".`);
        }
        requests++;
        attrs.push(...parseMispFeedEvent(await getJson2(`${base}${e.uuid}.json`, p), p));
      }
      o.log?.(`${p.name}: ${events.length} event(s) changed in the window, read ${requests - 1}`);
      return stat(attrs);
    }
  }
}
async function fetchFeeds(src, o) {
  const ids = src.feeds?.presets ?? [];
  if (!ids.length)
    throw new FeedError("No feeds are selected for this connection. Pick at least one in Connections.");
  const attrs = [];
  const stats = [];
  for (const id of ids) {
    const p = FEED_BY_ID[id];
    if (!p) {
      o.log?.(`Unknown feed "${id}" skipped`);
      continue;
    }
    if (p.needsKey && !src.feeds?.abuseKeySet) {
      o.log?.(`${p.name} skipped: it needs the free abuse.ch Auth-Key (save it in Connections)`);
      stats.push({ id: p.id, name: p.name, attributes: 0, requests: 0, partial: true });
      continue;
    }
    if (Date.now() + 3e3 > o.deadline) {
      if (o.partialOk) {
        stats.push({ id: p.id, name: p.name, attributes: 0, requests: 0, partial: true });
        continue;
      }
      throw new FeedError(`Time budget reached before ${p.name}; lookups were left unchanged.`);
    }
    const r = await readOne(p, src, o);
    attrs.push(...r.attrs);
    stats.push(r.stat);
    o.log?.(`${p.name}: ${r.stat.attributes} indicator(s)${r.stat.truncated ? `, ${r.stat.truncated} over the per-feed cap left out` : ""}`);
  }
  return { attrs, stats };
}

// backend/deploy.ts
async function autoCommitDeploy(group, kind, files, message) {
  const s = await readGroupState(cribl, { id: group, kind }, files);
  const others = othersIncluded(s);
  if (others.length) {
    return { skipped: `${others.length} commit(s) by others in ${group} are not deployed yet and would go live too (newest: "${others[0].message}" by ${others[0].author || "unknown"}). Review and deploy it in the app.` };
  }
  const deployed = await commitAndDeploy(cribl, s, message, true);
  return deployed ? { deployed } : {};
}

// backend/publish.ts
async function existingIn(group) {
  return listLookups2(group).catch(() => void 0);
}
async function publishLookup(kind, group, file, rows, desc, existing, storage = "memory") {
  try {
    const r = await upsertLookup(group, file, toCsv(rows), desc, existing, storage);
    const res = publishOk(kind, group, file, rows.length, r.version);
    return { ...res, ...r.recreated ? { message: "Recreated as a memory lookup (a disk lookup cannot convert back)" } : {}, pending: r.pending };
  } catch (err) {
    return publishFail(kind, group, file, rows.length, errorMessage(err));
  }
}
var DISK_WAIT_MS = 2e4;
var DISK_POLL_MS = 5e3;
async function settleDiskLookups(results, ctx) {
  let waiting = results.filter((r) => r.ok && r.pending);
  const until = Date.now() + DISK_WAIT_MS;
  while (waiting.length && Date.now() < until) {
    await sleep(DISK_POLL_MS);
    const next = [];
    for (const r of waiting) {
      const item = await getLookup2(SEARCH_GROUP, r.file).catch(() => void 0);
      if (item?.pendingTask?.error)
        Object.assign(r, { ok: false, message: `Search could not index this disk lookup: ${item.pendingTask.error}` });
      else if (item?.pendingTask)
        next.push(r);
      else
        r.version = item?.version ?? r.version;
    }
    waiting = next;
  }
  for (const r of waiting)
    r.message = "Still indexing in Search; the lookup answers once indexing finishes.";
  if (waiting.length)
    ctx.log(`Search: ${waiting.length} disk lookup(s) still indexing`);
  for (const r of results)
    delete r.pending;
}
async function shareToTaxii(profile, iocs, ctx) {
  const share = profile.targets.taxii?.sourceId;
  if (!share)
    return void 0;
  const { sources } = await loadConfig();
  const dest = sources.find((s) => s.id === share);
  const rows = filterTlp(iocs, profile.targets.taxiiMaxTlp ?? "green");
  const label = dest ? `${dest.name}${dest.taxii?.collectionTitle ? ` \u203A ${dest.taxii.collectionTitle}` : ""}` : share;
  try {
    if (!dest)
      throw new Error("The TAXII connection for sharing no longer exists");
    const r = await pushObjects(dest, iocsToStixObjects(rows, { now: ctx.now }), ctx.log);
    const res = publishOk("taxii", label, "STIX 2.1 indicators", rows.length, void 0);
    return r.failure ? { ...res, ok: false, message: `${r.failure} object(s) rejected by the server` } : res;
  } catch (err) {
    return publishFail("taxii", label, "STIX 2.1 indicators", rows.length, errorMessage(err));
  }
}
async function publishSearch(t, iocs, desc, ctx) {
  const byB = groupByBucket(iocs);
  const existing = await existingIn(t.group);
  const res = [];
  for (const { bucket, file } of t.perBucket)
    res.push(await publishLookup("search", t.group, file, byB[bucket], desc, existing, t.storage));
  if (t.allFile)
    res.push(await publishLookup("search", t.group, t.allFile, iocs, desc, existing, t.storage));
  const prefix = t.allFile?.replace(/_all\.csv$/, "");
  if (prefix)
    for (const bucket of BUCKETS) {
      const file = lookupFile(prefix, bucket);
      if (!t.perBucket.some((x) => x.bucket === bucket) && existing?.has(file) && (existing.get(file)?.size ?? 0) > toCsv([]).length + 2)
        res.push(await publishLookup("search", t.group, file, [], `${desc} \xB7 type no longer published`, existing, t.storage));
    }
  if (t.storage === "disk")
    await settleDiskLookups(res, ctx);
  ctx.log(`Search: ${res.filter((r) => r.ok).length}/${res.length} ${t.storage} lookup(s) published`);
  return res;
}
async function maybeAutoDeploy(profile, t, files, deploys, ctx) {
  const { group } = t;
  const kind = t.kind === "edge" ? "edge" : "stream";
  const where = `${kind === "edge" ? "Edge fleet" : "Stream group"} ${group}`;
  if (!files.length)
    return;
  if (!t.autoDeploy) {
    ctx.log(`${where}: ${files.length} lookup(s) saved; not live until someone reviews and deploys them in the app (Distribution)`);
    return;
  }
  try {
    const waiting = (await kvGetJson(K.pending, EMPTY_PENDING)).groups[group]?.files ?? [];
    const r = await autoCommitDeploy(group, kind, [.../* @__PURE__ */ new Set([...files, ...waiting])], `${COMMIT_PREFIX}: ${profile.name} sync (${files.length} lookup(s), automatic)`);
    if (r.skipped) {
      deploys.skipped[group] = r.skipped;
      ctx.log(`${where}: lookups saved, automatic deploy skipped: ${r.skipped}`);
      return;
    }
    deploys.deployed.push(group);
    ctx.log(r.deployed ? `${where}: committed the app's lookup files and deployed ${r.deployed.slice(0, 8)} (automatic deploy is on)` : `${where}: lookups unchanged, nothing to deploy`);
  } catch (err) {
    const msg = errorMessage(err);
    deploys.skipped[group] = `Automatic commit/deploy failed: ${msg}`;
    ctx.log(`${where}: lookups saved, automatic commit/deploy failed: ${msg}`);
  }
}
async function publishTargets(profile, iocs, ctx, deploys) {
  const out = [];
  const shared = await shareToTaxii(profile, iocs, ctx);
  if (shared)
    out.push(shared);
  const desc = `${APP_NAME} \xB7 ${profile.name} \xB7 ${new Date(ctx.now).toISOString()}`;
  for (const t of lookupTargets(profile)) {
    if (t.kind === "search") {
      out.push(...await publishSearch(t, iocs, desc, ctx));
      continue;
    }
    const scoped = groupByBucket(limitRows(filterTlp(iocs, t.maxTlp).filter((i) => t.perBucket.some((x) => x.bucket === i.ioc_type)), t.maxRows));
    const results = [];
    const existing = await existingIn(t.group);
    for (const { bucket, file } of t.perBucket)
      results.push(await publishLookup(t.kind, t.group, file, scoped[bucket], desc, existing));
    for (const bucket of BUCKETS) {
      const file = lookupFile(profile.prefix, bucket);
      if (!t.perBucket.some((x) => x.bucket === bucket) && existing?.has(file) && (existing.get(file)?.size ?? 0) > toCsv([]).length + 2)
        results.push(await publishLookup(t.kind, t.group, file, [], `${desc} \xB7 type not published to this group`, existing));
    }
    await maybeAutoDeploy(profile, t, results.filter((r) => r.ok).map((r) => r.file), deploys, ctx);
    out.push(...results);
  }
  return out;
}
function publishShape(profile) {
  const { targets, filters, prefix } = profile;
  return JSON.stringify({ prefix, buckets: filters.buckets, maxTlp: filters.maxTlp, targets });
}

// backend/snapshot.ts
var SNAP_MAX_ROWS = 3e4;
var HASHES_PER_CHUNK = 6e3;
function fnv(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h;
}
function indicatorHashes(iocs) {
  return iocs.map(indicatorHash).sort((a, b) => a - b);
}
function indicatorHash(i) {
  return fnv(`${i.ioc_type}|${i.indicator}`);
}
function contentHash(iocs) {
  return fnv(iocs.map((r) => IOC_COLUMNS.map((c) => r[c] ?? "").join("")).join("\n"));
}
function packChunks(rows, maxBytes = KV_SAFE_VALUE) {
  const out = [];
  let cur = [];
  let size = 2;
  for (const r of rows) {
    const t = IOC_COLUMNS.map((c) => r[c]);
    const n = byteLen(JSON.stringify(t)) + 1;
    if (cur.length && size + n > maxBytes) {
      out.push(cur);
      cur = [];
      size = 2;
    }
    cur.push(t);
    size += n;
  }
  if (cur.length)
    out.push(cur);
  return out;
}
async function loadHashes(pid, index) {
  if (!index)
    return [];
  if (index.hashes)
    return index.hashes;
  const count = index.hashChunks ?? 0;
  if (!count)
    return [];
  const prefix = `${K.hashChunk(pid, 0).replace(/0$/, "")}`;
  const parts = Array.from({ length: count }, () => []);
  for (const e of await kvScanJson(prefix)) {
    const n = Number(e.key.slice(prefix.length));
    if (Number.isInteger(n) && n >= 0 && n < count && Array.isArray(e.value))
      parts[n] = e.value;
  }
  return parts.flat();
}
function snapshotEntries(pid, iocs, hashes, index) {
  const chunks = packChunks(iocs.slice(0, SNAP_MAX_ROWS)).map((value, n) => ({ key: K.snapChunk(pid, n), value }));
  const hashChunks = [];
  for (let n = 0; n * HASHES_PER_CHUNK < hashes.length; n++)
    hashChunks.push({ key: K.hashChunk(pid, n), value: hashes.slice(n * HASHES_PER_CHUNK, (n + 1) * HASHES_PER_CHUNK) });
  const full = { ...index, chunks: chunks.length, total: iocs.length, hashChunks: hashChunks.length };
  return { entries: [...chunks, ...hashChunks, { key: K.snapIndex(pid), value: full }], chunks: chunks.length };
}

// backend/runrecord.ts
var MAX_MESSAGE = 500;
var MAX_LOG_LINE = 400;
var KEEP_HEAD = 15;
var MIN_LOG_LINES = 40;
var TAIL_SHARE = 0.7;
var SLIM_MESSAGE = 300;
var SLIM_TARGET_MESSAGE = 160;
function emptyBuckets2() {
  return Object.fromEntries(BUCKETS.map((b) => [b, 0]));
}
function newRun(id, profile, trigger) {
  return {
    id,
    profileId: profile.id,
    profileName: profile.name,
    trigger,
    startedAt: Date.now(),
    status: "running",
    fetched: 0,
    published: 0,
    suppressed: 0,
    byBucket: emptyBuckets2(),
    bySuppress: {},
    added: 0,
    removed: 0,
    targets: [],
    log: []
  };
}
function boundRun(run) {
  const r = {
    ...run,
    message: clip(run.message, MAX_MESSAGE),
    log: run.log.map((l) => clip(l, MAX_LOG_LINE) ?? ""),
    targets: run.targets.map((t) => ({ ...t, message: clip(t.message, MAX_MESSAGE) }))
  };
  while (r.log.length > MIN_LOG_LINES && byteLen(JSON.stringify(r)) > KV_SAFE_VALUE) {
    const tail = Math.floor((r.log.length - KEEP_HEAD - 1) * TAIL_SHARE);
    r.log = [...r.log.slice(0, KEEP_HEAD), "\u2026 (log shortened)", ...r.log.slice(-tail)];
  }
  return r;
}
function slimRun(run) {
  return { ...run, message: clip(run.message, SLIM_MESSAGE), log: [], targets: run.targets.map((t) => ({ ...t, message: clip(t.message, SLIM_TARGET_MESSAGE) })) };
}

// backend/lock.ts
async function acquireRunLock(pid, runId, until) {
  const cur = await kvGetJson(K.lock(pid), null);
  if (cur && cur.until > Date.now() && cur.runId !== runId)
    return cur.runId;
  await kvPutJson(K.lock(pid), { runId, until });
  return void 0;
}
async function releaseRunLock(pid, runId) {
  const cur = await kvGetJson(K.lock(pid), null).catch(() => null);
  if (!cur || cur.runId === runId)
    await kvDelete(K.lock(pid)).catch(() => void 0);
}

// backend/retention.ts
var PRUNE_BATCH = 25;
var RUN_PREFIX = "runs/";
var PRUNE_MIN_AGE_MS = 24 * 36e5;
function orphanRunKeys(keys, keep, now = Date.now()) {
  return keys.filter((k) => k.startsWith(RUN_PREFIX) && k !== K.runIndex && !keep.has(k.slice(RUN_PREFIX.length))).filter((k) => {
    const started = Number(/^(\d{12,})-/.exec(k.slice(RUN_PREFIX.length))?.[1]);
    return !Number.isFinite(started) || now - started >= PRUNE_MIN_AGE_MS;
  }).sort();
}
async function listKeys(prefix) {
  const r = await sendJson("POST", "/kvstore/keys", { prefix }, { idempotent: true });
  const o = r;
  const raw = Array.isArray(r) ? r : o?.items ?? o?.keys ?? [];
  return raw.map((x) => typeof x === "string" ? x : String(x?.key ?? "")).filter(Boolean);
}
async function dropFallenRuns(before, after, log) {
  const kept = new Set(after.map((r) => r.id));
  const fallen = before.map((r) => r.id).filter((id) => !kept.has(id));
  for (const id of fallen)
    await kvDelete(K.run(id)).catch((err) => log(`Could not remove the old run record ${id}: ${errorMessage(err)}`));
}
async function pruneRunRecords(stateIds, log, max = PRUNE_BATCH) {
  try {
    const keys = await listKeys(RUN_PREFIX);
    const [index, states] = await Promise.all([
      kvGetJson(K.runIndex, []),
      Promise.all(stateIds.map((id) => kvGetJson(K.state(id), null).catch(() => null)))
    ]);
    const keep = /* @__PURE__ */ new Set([...index.map((r) => r.id), ...states.flatMap((s) => s?.lastRunId ? [s.lastRunId] : [])]);
    const orphans = orphanRunKeys(keys, keep).slice(0, max);
    for (const k of orphans)
      await kvDelete(k);
    if (orphans.length)
      log(`retention: removed ${orphans.length} old run record(s)`);
    return orphans.length;
  } catch (err) {
    log(`retention skipped: ${errorMessage(err)}`);
    return 0;
  }
}

// shared/hits.ts
function toHits(rows) {
  const num = (v) => typeof v === "number" ? v : Number(v) || 0;
  const ts = (v) => {
    const n = num(v);
    return n > 0 && n < 1e11 ? n * 1e3 : n;
  };
  return rows.map((r) => ({
    indicator: String(r.indicator ?? ""),
    dataset: String(r.dataset ?? ""),
    ioc_type: String(r.ioc_type ?? ""),
    misp_event: String(r.misp_event ?? ""),
    misp_score: num(r.misp_score),
    misp_tlp: String(r.misp_tlp ?? ""),
    misp_tags: String(r.misp_tags ?? ""),
    misp_attr_uuid: String(r.misp_attr_uuid ?? ""),
    hits: num(r.hits),
    first_hit: ts(r.first_hit),
    last_hit: ts(r.last_hit),
    ...r.misp_known_then === "known" || r.misp_known_then === "before" || r.misp_known_then === "after" ? { misp_known_then: r.misp_known_then, first_known: ts(r.first_known), last_known: ts(r.last_known) } : {}
  }));
}

// shared/kql.ts
function kqlString(s) {
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}
var IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
function ident(s) {
  return IDENT.test(s) ? s : `['${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}']`;
}
function fieldPath(field) {
  const s = field.trim().replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"');
  const segs = [];
  let i = 0;
  const lead = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(s);
  if (lead) {
    segs.push(lead[0]);
    i = lead[0].length;
  }
  while (i < s.length) {
    const rest = s.slice(i);
    let m;
    if (segs.length && (m = /^\.([A-Za-z_$][A-Za-z0-9_$]*)/.exec(rest)))
      segs.push(m[1]);
    else if ((m = /^\[\s*'((?:[^'\\]|\\.)*)'\s*\]/.exec(rest)) || (m = /^\[\s*"((?:[^"\\]|\\.)*)"\s*\]/.exec(rest)))
      segs.push(m[1].replace(/\\(.)/g, "$1"));
    else if (segs.length && (m = /^\[\s*(\d+)\s*\]/.exec(rest)))
      segs.push(Number(m[1]));
    else
      return [s];
    i += m[0].length;
  }
  return segs.length ? segs : [s];
}
function kqlField(field) {
  return fieldPath(field).map((seg, n) => typeof seg === "number" ? `[${seg}]` : n === 0 ? ident(seg) : IDENT.test(seg) ? `.${seg}` : `['${seg.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}']`).join("");
}
function safePrefix(prefix) {
  return isValidPrefix(prefix) ? prefix : sanitizePrefix(prefix);
}
var MAX_INLINE_INDICATORS = 500;
var HISTORY_JOIN_MAX = 5e4;
function historyLet(dataset, feed) {
  return [
    `let misp_known = dataset=${kqlString(dataset)}`,
    ...feed ? [`  | where misp_feed == ${kqlString(feed)}`] : [],
    "  | extend _misp_day=_time - _time % 86400",
    "  | summarize first_known=min(_misp_day), last_known=max(_misp_day), misp_score=max(toint(misp_score)), ioc_type=max(ioc_type), misp_event=max(misp_event), misp_tlp=max(misp_tlp), misp_tags=max(misp_tags), misp_attr_uuid=max(misp_attr_uuid) by indicator",
    "  | order by misp_score desc",
    `  | limit ${HISTORY_JOIN_MAX};`
  ].join("\n");
}
function allFields(fields) {
  return [...new Set(BUCKETS.flatMap((b) => fields[b] ?? []))];
}
function candidateLines(exprs) {
  const n = exprs.map((_, i) => `_misp_c${i + 1}`);
  if (n.length < 2)
    return [`| extend _misp_cands=pack_array(${exprs.join(", ")})`, "| mv-expand indicator=_misp_cands", "| extend indicator=tostring(indicator)", "| where isnotempty(indicator)"];
  const packed = n.map((c, i) => i ? `iff(${n.slice(0, i).map((p) => `${c} == ${p}`).join(" or ")}, "", ${c})` : c);
  return [
    `| extend ${n.map((c, i) => `${c}=${exprs[i]}`).join(", ")}`,
    `| extend _misp_cands=pack_array(${packed.join(", ")})`,
    `| project-away ${n.join(", ")}`,
    "| mv-expand indicator=_misp_cands",
    "| extend indicator=tostring(indicator)",
    "| where isnotempty(indicator)"
  ];
}
var DETAIL_LIMIT = 1e3;
function huntBody(o, raw) {
  const f = allFields(o.fields);
  const lines = candidateLines(f.length ? f.map((x) => `tostring(${kqlField(x)})`) : ["tostring(host)"]);
  if (o.onlyIndicators?.length)
    lines.push(`| where indicator in (${o.onlyIndicators.slice(0, MAX_INLINE_INDICATORS).map(kqlString).join(", ")})`);
  const pit = o.history ? ", misp_known_then, first_known, last_known" : "";
  if (o.history)
    lines.push("| join kind=inner misp_known on indicator", '| extend misp_known_then=case(_time < first_known, "before", _time < last_known + 86400, "known", "after")');
  else
    lines.push(`| lookup ${safePrefix(o.prefix)}_all on indicator`, "| where isnotempty(misp_attr_uuid)");
  if (o.matchesOnly)
    return lines;
  if (o.detail) {
    lines.push(`| project _time, dataset, indicator, ioc_type, misp_event, misp_score, misp_tlp, misp_tags, misp_attr_uuid${pit}${raw ? ", _raw" : ""}`, "| sort by _time desc", `| limit ${DETAIL_LIMIT}`);
  } else {
    lines.push(`| summarize hits=count(), first_hit=min(_time), last_hit=max(_time) by indicator, dataset, ioc_type, misp_event, misp_score, misp_tlp, misp_tags, misp_attr_uuid${pit}`, "| sort by hits desc");
  }
  return lines;
}
var VIEW_MATCH_CAP = 5e4;
function huntKql(o) {
  const q = liveHuntKql(o);
  return o.history ? `${historyLet(o.history, o.historyFeed)}
${q}` : q;
}
function liveHuntKql(o) {
  const isView = new Set(o.views ?? []);
  const plain = o.datasets.filter((d) => !isView.has(d));
  const views = o.datasets.filter((d) => isView.has(d));
  const source = (ds) => ds.length === 1 ? `dataset=${kqlString(ds[0])}` : `dataset in (${ds.map(kqlString).join(", ")})`;
  if (!views.length) {
    const ds = plain.length ? `dataset in (${plain.map(kqlString).join(", ")})` : 'dataset="main"';
    return [ds, ...huntBody(o, true)].join("\n");
  }
  const [mainSrc, mainRaw, rest] = plain.length ? [source(plain), true, views] : [source([views[0]]), false, views.slice(1)];
  if (!rest.length)
    return [mainSrc, ...huntBody(o, mainRaw)].join("\n");
  const lets = rest.map((v, i) => `let misp_view_${i + 1} = ${[source([v]), ...huntBody(o, false), ...o.matchesOnly ? [`| limit ${VIEW_MATCH_CAP}`] : []].join("\n  ")};`);
  const tail = o.matchesOnly ? [] : o.detail ? ["| sort by _time desc", `| limit ${DETAIL_LIMIT}`] : ["| sort by hits desc"];
  return [...lets, mainSrc, ...huntBody(o, mainRaw), `| union ${rest.map((_, i) => `misp_view_${i + 1}`).join(", ")}`, ...tail].join("\n");
}

// shared/retro.ts
var RETRO_KEEP = 200;
var RETRO_GIVE_UP_MS = 6 * 36e5;
var RETRO_MAX_DAYS = 365;
function clampRetroDays(days) {
  return Math.min(Math.max(1, Math.round(days || 1)), RETRO_MAX_DAYS);
}
function retroSettings(p) {
  const r = p.retroHunt;
  if (!r?.enabled || !r.datasets.length || !p.targets.search)
    return void 0;
  return { ...r, days: clampRetroDays(r.days) };
}
function retroQuery(p, r, fresh) {
  const values = [...new Set([...fresh].sort((a, b) => b.misp_score - a.misp_score).map((i) => i.indicator))];
  const used = values.slice(0, MAX_INLINE_INDICATORS);
  return { query: huntKql({ prefix: p.prefix, datasets: r.datasets, fields: r.fields, onlyIndicators: used }), indicators: used.length, leftOut: values.length - used.length };
}

// shared/searchJob.ts
var TERMINAL = ["completed", "failed", "canceled"];
function jobsPath(rest = "") {
  return `/m/${SEARCH_GROUP}/search/jobs${rest}`;
}
function parseStatus(raw) {
  const r = raw;
  const obj = Array.isArray(r?.items) ? r.items[0] : raw;
  const status = String(obj?.status ?? "new").toLowerCase();
  return { ...obj, status: status === "cancelled" ? "canceled" : status };
}
function parseResults(text) {
  let meta = null;
  const rows = [];
  let skipped = 0;
  text.split("\n").filter((l) => l.trim()).forEach((line, i) => {
    try {
      const obj = JSON.parse(line);
      if (i === 0 && "isFinished" in obj && ("job" in obj || "totalEventCount" in obj))
        meta = obj;
      else
        rows.push(obj);
    } catch {
      skipped++;
    }
  });
  return { rows, meta, skipped };
}
async function createSearchJob(t, query, earliest, latest = "now", appId) {
  const res = await t.send("POST", jobsPath(), { query, earliest, latest, ...appId ? { appId } : {} });
  const id = res?.items?.[0]?.id ?? res?.id;
  if (!id)
    throw new Error("Search job was created but no job id came back.");
  return id;
}
async function searchJobStatus(t, jobId) {
  return parseStatus(await t.get(jobsPath(`/${encodeURIComponent(jobId)}/status`)));
}
function resultsPath(jobId, limit) {
  return jobsPath(`/${encodeURIComponent(jobId)}/results?limit=${limit}&offset=0`);
}

// backend/sightings.ts
var SIGHTINGS_BATCH = 25;
var MISP_PACE_MS = 650;
var MAX_ERRORS = 5;
var LEDGER_MAX = 1500;
var day = (ms) => new Date(ms).toISOString().slice(0, 10);
var entry = (it) => `${it.uuid}@${day(it.timestamp ?? Date.now())}`;
function validItems(raw) {
  if (!Array.isArray(raw))
    return [];
  return raw.filter((x) => !!x && typeof x === "object" && typeof x.uuid === "string" && x.uuid.length > 0 && !isManualUuid(x.uuid)).map((x) => ({ uuid: x.uuid, timestamp: Number.isFinite(x.timestamp) ? x.timestamp : void 0, type: x.type === 1 || x.type === 2 ? x.type : 0 })).slice(0, SIGHTINGS_BATCH);
}
async function sendStix(src, items, label, errors) {
  if (src.kind === "taxii" && !src.taxii?.canWrite)
    throw new Error(`The collection of ${src.name} is read-only for this account, so sightings cannot be written to it.`);
  const objs = [];
  const identities = /* @__PURE__ */ new Set();
  const sent = items.filter((it) => it.uuid.startsWith("indicator--") || it.uuid.startsWith("observed-data--"));
  for (const it of sent) {
    const [identity, sighting] = sightingObject(it.uuid, it.timestamp ?? Date.now(), label);
    if (!identities.has(identity.id)) {
      identities.add(identity.id);
      objs.push(identity);
    }
    objs.push(sighting);
  }
  if (!objs.length)
    return [];
  const r = await pushObjects(src, objs);
  if (r.failure) {
    errors.push(`${r.failure} sighting(s) rejected by the server`);
    return [];
  }
  return sent;
}
async function sendMisp(src, items, label, errors, checkpoint) {
  const sent = [];
  for (const it of items) {
    try {
      await addSighting(src, it.uuid, label, Math.floor((it.timestamp ?? Date.now()) / 1e3), it.type ?? 0);
      sent.push(it);
      if (sent.length % 5 === 0)
        await checkpoint(sent).catch(() => void 0);
    } catch (err) {
      errors.push(`${it.uuid}: ${errorMessage(err)}`);
      if (errors.length > MAX_ERRORS)
        break;
    }
    await sleep(MISP_PACE_MS);
  }
  return sent;
}
function sightingsRefusal(src) {
  if (src.kind === "feeds")
    return "Public feeds are read-only; sightings cannot be sent back to them.";
  if (src.kind === "stix-url" || src.kind === "demo-stix")
    return "A STIX bundle is read-only; sightings cannot be sent back to it.";
  return void 0;
}
async function recordSightings(src, rawItems, label = PRODUCER) {
  const items = validItems(rawItems);
  const ledger = await kvGetJson(K.sightings(src.id), []);
  const already = new Set(ledger);
  const fresh = items.filter((it) => !already.has(entry(it)));
  const errors = [];
  let sent = [];
  const stix = src.kind === "taxii" || src.kind === "demo-taxii";
  const save = async (done) => {
    const latest = await kvGetJson(K.sightings(src.id), []);
    const mine = done.map(entry);
    const have = new Set(mine);
    await kvPutJson(K.sightings(src.id), fitList([...mine, ...latest.filter((e) => !have.has(e))].slice(0, LEDGER_MAX)));
  };
  try {
    sent = stix ? await sendStix(src, fresh, label, errors) : await sendMisp(src, fresh, label, errors, save);
  } catch (err) {
    errors.push(errorMessage(err));
  }
  if (sent.length)
    await save(sent);
  return { sent: sent.length, skipped: items.length - fresh.length, requested: items.length, errors, demo: src.kind === "demo" || src.kind === "demo-taxii", stix };
}

// backend/retro.ts
async function startRetroHunt(profile, fresh, runId, now, log) {
  const r = retroSettings(profile);
  if (!r || !fresh.length)
    return;
  const prev = await kvGetJson(K.retro(profile.id), null).catch(() => null);
  if (prev?.status === "running" && prev.jobId) {
    const sources = await loadConfig().then((c) => c.sources).catch(() => []);
    await finish(prev, profile, sources, log).catch(() => void 0);
    const still = await kvGetJson(K.retro(profile.id), null).catch(() => null);
    if (still?.status === "running" && still.jobId) {
      await cribl.send("PATCH", jobsPath(`/${encodeURIComponent(still.jobId)}/cancel`)).catch(() => void 0);
      log("Retro-hunt: the previous one was still running and was canceled; this one covers the indicators just added");
    }
  }
  const q = retroQuery(profile, r, fresh);
  const rec = { profileId: profile.id, runId, status: "running", startedAt: now, days: r.days, datasets: r.datasets, indicators: q.indicators, leftOut: q.leftOut, query: q.query, hits: [] };
  try {
    rec.jobId = await createSearchJob(cribl, q.query, `-${r.days}d`, "now");
    log(`Retro-hunt: searching the last ${r.days} day(s) of ${r.datasets.join(", ")} for ${q.indicators} new indicator(s)${q.leftOut ? ` (${q.leftOut} lower-scored left out)` : ""}; results on the next scheduler tick`);
  } catch (err) {
    rec.status = "failed";
    rec.error = `Could not start the search: ${errorMessage(err)}`;
    rec.finishedAt = Date.now();
    log(`Retro-hunt not started: ${rec.error}`);
  }
  await kvPutJson(K.retro(profile.id), rec).catch((err) => log(`Retro-hunt record not saved: ${errorMessage(err)}`));
}
async function finish(rec, profile, sources, log) {
  const st = await searchJobStatus(cribl, rec.jobId);
  if (!TERMINAL.includes(st.status)) {
    if (Date.now() - rec.startedAt < RETRO_GIVE_UP_MS)
      return;
    await cribl.send("PATCH", jobsPath(`/${encodeURIComponent(rec.jobId)}/cancel`)).catch(() => void 0);
    Object.assign(rec, { status: "failed", error: "The search did not finish within 6 hours and was canceled. Narrow the datasets or the look-back.", finishedAt: Date.now() });
  } else if (st.status !== "completed") {
    Object.assign(rec, { status: "failed", error: `The search ended as ${st.status}.`, finishedAt: Date.now() });
  } else {
    const { rows, meta } = parseResults(await cribl.getText(resultsPath(rec.jobId, RETRO_KEEP)));
    rec.hits = toHits(rows);
    rec.matches = Number(meta?.totalEventCount ?? rows.length) || rows.length;
    rec.status = "done";
    rec.finishedAt = Date.now();
    log(`Retro-hunt for ${profile?.name ?? rec.profileId}: ${rec.matches} match(es) across ${new Set(rec.hits.map((h) => h.indicator)).size} indicator(s)`);
    const src = profile?.retroHunt?.autoSightings ? sources.find((s) => s.id === profile.sourceId) : void 0;
    if (src && rec.hits.length && !sightingsRefusal(src)) {
      const items = rec.hits.filter((h) => h.misp_attr_uuid).slice(0, SIGHTINGS_BATCH).map((h) => ({ uuid: h.misp_attr_uuid, timestamp: h.last_hit || Date.now() }));
      const out = await recordSightings(src, items, `${PRODUCER} retro-hunt`);
      rec.sightings = { sent: out.sent, skipped: out.skipped, errors: out.errors.slice(0, 5) };
      log(`Retro-hunt sightings to ${src.name}: ${out.sent} sent, ${out.skipped} already reported${out.errors.length ? `, ${out.errors.length} error(s)` : ""}`);
    }
  }
  await kvPutJson(K.retro(rec.profileId), rec);
}
async function collectRetroHunts(profiles, sources, log) {
  for (const p of profiles) {
    try {
      const rec = await kvGetJson(K.retro(p.id), null);
      if (rec?.status === "running" && rec.jobId)
        await finish(rec, p, sources, log);
    } catch (err) {
      log(`Retro-hunt check for ${p.name} skipped: ${errorMessage(err)}`);
    }
  }
}

// shared/history.ts
var HISTORY_GIVE_UP_MS = 3 * 36e5;
function validDatasetId(id) {
  return /^[A-Za-z][A-Za-z0-9_]{0,511}$/.test(id);
}
function historySettings(p) {
  const h = p.lakeHistory;
  if (!h?.enabled || !validDatasetId(h.dataset) || !p.targets.search)
    return void 0;
  return h;
}
function utcDay(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}
function snapshotDue(rec, now) {
  return !rec || rec.day !== utcDay(now) || rec.status === "failed";
}
function snapshotQuery(p, dataset, now) {
  return [
    `dataset="$vt_lookups" lookupFile=${kqlString(`${p.prefix}_all`)}`,
    "| project-away dataset, lookupFile",
    `| extend _time=${Math.floor(now / 1e3)}, snapshot_day=${kqlString(utcDay(now))}, misp_feed=${kqlString(p.id)}, misp_feed_name=${kqlString(p.name)}`,
    `| export suppressPreviews=true to lake ${dataset}`
  ].join("\n");
}
function exportedRows(rows) {
  const n = Math.max(...rows.map((r) => Number(r.totalEventsOut ?? r.eventsOut)).filter(Number.isFinite), -1);
  return n >= 0 ? n : void 0;
}
function exportFailure(message) {
  if (/not allowed to export/i.test(message))
    return `Search refused to write to Lake: the app's identity lacks the export-to-Lake permission (/m/default_search/search/srr/exportToLake). Check the app's Permissions tab, or ask an admin. Details: ${message}`;
  return `Could not start the export: ${message}`;
}

// backend/history.ts
async function startSnapshot(profile, now, log) {
  const h = historySettings(profile);
  if (!h)
    return;
  try {
    let prev = await kvGetJson(K.history(profile.id), null);
    if (prev?.status === "running" && prev.jobId) {
      await finish2(prev, profile.name, log).catch(() => void 0);
      prev = await kvGetJson(K.history(profile.id), null);
      if (prev?.status === "running")
        return;
    }
    if (!snapshotDue(prev, now))
      return;
    const query = snapshotQuery(profile, h.dataset, now);
    const rec = { profileId: profile.id, day: utcDay(now), dataset: h.dataset, status: "running", startedAt: now, query };
    try {
      rec.jobId = await createSearchJob(cribl, query, "-1h", "now");
      log(`Lake history: exporting today's ${profile.prefix}_all snapshot to ${h.dataset}; result on the next scheduler tick`);
    } catch (err) {
      Object.assign(rec, { status: "failed", error: exportFailure(errorMessage(err)), finishedAt: Date.now() });
      log(`Lake history not started: ${rec.error}`);
    }
    await kvPutJson(K.history(profile.id), rec);
  } catch (err) {
    log(`Lake history skipped: ${errorMessage(err)}`);
  }
}
async function finish2(rec, name, log) {
  const st = await searchJobStatus(cribl, rec.jobId);
  if (!TERMINAL.includes(st.status)) {
    if (Date.now() - rec.startedAt < HISTORY_GIVE_UP_MS)
      return;
    await cribl.send("PATCH", jobsPath(`/${encodeURIComponent(rec.jobId)}/cancel`)).catch(() => void 0);
    Object.assign(rec, { status: "failed", error: "The export did not finish within 3 hours and was canceled. The next sync tries again.", finishedAt: Date.now() });
  } else if (st.status !== "completed") {
    Object.assign(rec, { status: "failed", error: `The export ended as ${st.status}. Check that the dataset exists and that the app has the export-to-Lake permission.`, finishedAt: Date.now() });
  } else {
    rec.status = "done";
    rec.finishedAt = Date.now();
    const rows = parseResults(await cribl.getText(resultsPath(rec.jobId, 20)).catch(() => "")).rows;
    const n = exportedRows(rows);
    if (n !== void 0)
      rec.rows = n;
    log(`Lake history for ${name}: snapshot of ${rec.day} exported to ${rec.dataset}${rec.rows ? ` (${rec.rows} indicator(s))` : ""}`);
  }
  await kvPutJson(K.history(rec.profileId), rec);
}
async function collectSnapshots(profiles, log) {
  for (const p of profiles) {
    try {
      const rec = await kvGetJson(K.history(p.id), null);
      if (rec?.status === "running" && rec.jobId)
        await finish2(rec, p.name, log);
    } catch (err) {
      log(`Lake history check for ${p.name} skipped: ${errorMessage(err)}`);
    }
  }
}

// backend/engine.ts
var PAGE_SIZE = 1e3;
var MAX_PAGES = 200;
var IncompleteReadError = class extends Error {
};
async function fetchAll(src, profile, ctx, opts = {}) {
  const maxPages = opts.maxPages ?? MAX_PAGES;
  const preview = !!opts.preview;
  const cutoff = profile.filters.publishedWithinDays > 0 ? Math.floor((ctx.now - profile.filters.publishedWithinDays * 864e5) / 1e3) : void 0;
  if (src.kind === "feeds") {
    const r = await fetchFeeds(src, { now: ctx.now, cutoff, deadline: ctx.deadline, log: ctx.log, maxEvents: preview ? Math.min(maxPages, src.feeds?.maxEvents ?? 40) : void 0, partialOk: preview });
    ctx.log(`Fetched ${r.attrs.length} indicator(s) from ${r.stats.filter((s) => s.requests).length} public feed(s) in ${r.stats.reduce((n, s) => n + s.requests, 0)} request(s)`);
    return r.attrs;
  }
  if (isStixSource(src)) {
    const r = await fetchStixObjects(src, { addedAfter: cutoff ? new Date(cutoff * 1e3).toISOString() : void 0, maxPages, deadline: ctx.deadline, now: ctx.now, log: ctx.log });
    if (!r.complete && !preview) {
      throw new IncompleteReadError(`Read ${r.pages} page(s) (${r.objects.length} objects) but the collection has more; lookups were left unchanged. ${r.reason ?? "Narrow the profile's time window."}`);
    }
    const { attrs, stats } = stixToAttributes(r.objects, ctx.now);
    ctx.log(`Fetched ${stats.objects} STIX object(s) in ${r.pages} page(s) from ${src.name}: ${stats.indicators} indicator(s), ${stats.observables} observable(s), ${stats.unsupported} pattern(s) a lookup cannot express`);
    return attrs;
  }
  const all = [];
  for (let page = 1; ; page++) {
    if (page > maxPages) {
      if (preview)
        break;
      throw new IncompleteReadError(`MISP returned more than ${maxPages * PAGE_SIZE} attributes; lookups were left unchanged. Narrow the profile (time window, types or tags).`);
    }
    if (Date.now() > ctx.deadline)
      throw new IncompleteReadError(`Time budget reached after ${page - 1} page(s); lookups were left unchanged and the next run rebuilds in full.`);
    const rows = await searchAttributes(src, restSearchBody(profile, page, PAGE_SIZE, cutoff, Math.floor(ctx.now / 1e3)), ctx.now);
    all.push(...rows);
    if (rows.length < PAGE_SIZE)
      break;
  }
  ctx.log(`Fetched ${all.length} attribute(s) from ${src.name}`);
  return all;
}
async function nextPending(run, profile, deploys, now) {
  const saved = run.targets.filter((t) => (t.kind === "stream" || t.kind === "edge") && t.ok && !deploys.deployed.includes(t.group));
  if (!saved.length && !deploys.deployed.length)
    return null;
  let pending = await kvGetJson(K.pending, EMPTY_PENDING);
  for (const t of saved) {
    const skipped = deploys.skipped[t.group];
    pending = mergePending(pending, t.group, t.kind, [t.file], skipped ? `Sync: ${profile.name} (automatic deploy skipped: ${skipped})` : `Sync: ${profile.name}`, now);
  }
  for (const g of deploys.deployed)
    pending = dropDeployedLookups(pending, g);
  return pending;
}
function runIndexEntry(run, index) {
  return { key: K.runIndex, value: fitList([slimRun(run), ...index.filter((r) => r.id !== run.id)].slice(0, RUN_INDEX_MAX)) };
}
async function runProfile(profile, src, trigger, ctx, force = false) {
  const runId = `${ctx.now}-${profile.id}`;
  const run = newRun(runId, profile, trigger);
  const say = (m) => {
    run.log.push(`${(/* @__PURE__ */ new Date()).toISOString().slice(11, 19)} ${m}`);
    ctx.log(m);
  };
  let prevState = null;
  let published = false;
  let locked = false;
  try {
    const holder = await acquireRunLock(profile.id, runId, ctx.deadline + 18e4);
    if (holder) {
      run.status = "skipped";
      run.message = `Another run of this feed is in progress (${holder}); this one was skipped.`;
      run.finishedAt = Date.now();
      say(run.message);
      return run;
    }
    locked = true;
    if (!isValidPrefix(profile.prefix))
      throw new Error(`"${profile.prefix}" is not a valid lookup prefix (lowercase letters, digits and _, starting with a letter). Fix it in the feed's settings.`);
    prevState = await kvGetJson(K.state(profile.id), null);
    const prevIndex = await kvGetJson(K.snapIndex(profile.id), null);
    say(`Run started (${trigger}) for "${profile.name}" from ${src.name}`);
    const attrs = await fetchAll(src, profile, { ...ctx, log: say });
    const [edits, exclusions] = await Promise.all([kvGetJson(K.edits(profile.id), null), kvGetJson(K.exclusions, null)]);
    const cur = withExclusions(withEdits(curate(attrs, { profile, now: ctx.now, sourceName: src.name }), edits, profile, ctx.now), exclusions);
    if (cur.manualAdded || cur.manualRemoved)
      say(`Manual edits: +${cur.manualAdded} added by hand / -${cur.manualRemoved} removed by hand`);
    if (cur.excluded)
      say(`Absolute exclusion list: held back ${cur.excluded} indicator(s)`);
    Object.assign(run, {
      fetched: cur.fetched,
      published: cur.iocs.length,
      suppressed: Object.values(cur.bySuppress).reduce((a, b) => a + (b ?? 0), 0),
      byBucket: cur.byBucket,
      bySuppress: cur.bySuppress
    });
    say(`Curated ${cur.iocs.length} indicator(s); held back ${run.suppressed}`);
    const hashes = indicatorHashes(cur.iocs);
    const setHash = contentHash(cur.iocs);
    const targetsHash = fnv(publishShape(profile));
    const prev = new Set(await loadHashes(profile.id, prevIndex));
    const next = new Set(hashes);
    run.added = hashes.filter((h) => !prev.has(h)).length;
    run.removed = [...prev].filter((h) => !next.has(h)).length;
    say(`Changes since last run: +${run.added} / -${run.removed}`);
    const deploys = { deployed: [], skipped: {} };
    const unchanged = !force && prevIndex?.setHash === setHash && prevIndex?.targetsHash === targetsHash && prevState?.lastStatus === "success";
    if (unchanged) {
      say("No changes: lookups already current, nothing to publish");
      run.targets = prevState?.published ?? [];
    } else {
      run.targets = await publishTargets(profile, cur.iocs, { now: ctx.now, log: say }, deploys);
      published = true;
    }
    const failed = run.targets.filter((t) => !t.ok).length;
    run.status = failed === 0 ? "success" : failed === run.targets.length ? "failed" : "partial";
    run.finishedAt = Date.now();
    const state = {
      profileId: profile.id,
      lastRunId: runId,
      lastRunAt: ctx.now,
      lastScheduledAt: trigger === "schedule" ? ctx.now : prevState?.lastScheduledAt,
      lastStatus: run.status,
      lastSuccessAt: run.status === "success" ? ctx.now : prevState?.lastSuccessAt,
      count: cur.iocs.length,
      byBucket: cur.byBucket,
      snapshotChunks: 0,
      published: run.targets
    };
    const snap = unchanged ? void 0 : snapshotEntries(profile.id, cur.iocs, hashes, { setHash, targetsHash, at: ctx.now });
    const snapshot = snap?.entries ?? [];
    state.snapshotChunks = snap ? snap.chunks : prevState?.snapshotChunks ?? 0;
    const pending = published ? await nextPending(run, profile, deploys, ctx.now) : null;
    const runIndex = await kvGetJson(K.runIndex, []);
    const nextIndex = runIndexEntry(run, runIndex);
    const essentials = [...pending ? [{ key: K.pending, value: pending }] : [], { key: K.state(profile.id), value: state }, { key: K.run(runId), value: boundRun(run) }, nextIndex];
    try {
      await kvBulkPutJson([...essentials, ...snapshot]);
    } catch (err) {
      say(`Could not save the indicator snapshot (${errorMessage(err)}); the lookups are published.`);
      const keep = { ...state, snapshotChunks: prevState?.snapshotChunks ?? 0 };
      await kvBulkPutJson(essentials.map((e) => e.key === K.state(profile.id) ? { ...e, value: keep } : e));
    }
    await dropFallenRuns(runIndex, nextIndex.value, ctx.log);
    if (run.added && prevIndex && run.status !== "failed")
      await startRetroHunt(profile, cur.iocs.filter((i) => !prev.has(indicatorHash(i))), runId, ctx.now, say);
    if (run.targets.some((t) => t.kind === "search" && t.file === allLookupFile(profile.prefix) && t.ok))
      await startSnapshot(profile, ctx.now, say);
    say(`Run finished: ${run.status}`);
    return run;
  } catch (err) {
    run.status = "failed";
    run.message = errorMessage(err);
    run.finishedAt = Date.now();
    say(`Run failed: ${run.message}${published ? " (after publishing; the lookups are updated, run history may be incomplete)" : ""}`);
    const runIndex = await kvGetJson(K.runIndex, []).catch(() => []);
    const state = {
      ...prevState ?? { profileId: profile.id, count: 0, byBucket: emptyBuckets2(), snapshotChunks: 0, published: [] },
      lastRunId: runId,
      lastRunAt: ctx.now,
      lastStatus: "failed",
      // A scheduled daily run that fails stays due (retried hourly); 0 keeps a first-ever failure due too.
      ...trigger === "schedule" ? { lastScheduledAt: prevState?.lastScheduledAt ?? 0 } : {}
    };
    const nextIndex = runIndexEntry(run, runIndex);
    const saved = await kvBulkPutJson([{ key: K.state(profile.id), value: state }, { key: K.run(runId), value: boundRun(run) }, nextIndex]).then(
      () => true,
      () => false
    );
    if (saved)
      await dropFallenRuns(runIndex, nextIndex.value, ctx.log);
    return run;
  } finally {
    if (locked)
      await releaseRunLock(profile.id, runId);
  }
}

// shared/streamHits.ts
var STREAM_LAG_SEC = 300;
var STREAM_FIRST_WINDOW_SEC = 3600;
var STREAM_MAX_WINDOW_SEC = 86400;
var STREAM_MIN_WINDOW_SEC = 60;
var STREAM_GIVE_UP_MS = 36e5;
var STREAM_HITS_LIMIT = 200;
var STREAM_SIGHTINGS_PER_CHECK = 25;
function canTakeSightings(src) {
  return !!src && !["feeds", "stix-url", "demo-stix"].includes(src.kind) && !(src.kind === "taxii" && !src.taxii?.canWrite);
}
function streamSightingsSettings(p) {
  const s = p.streamSightings;
  return s?.enabled && s.datasets.length && p.targets.search ? s : void 0;
}
function nextWindow(prev, nowMs) {
  const to = Math.floor(nowMs / 1e3) - STREAM_LAG_SEC;
  const start = !prev ? to - STREAM_FIRST_WINDOW_SEC : prev.status === "done" && !prev.more ? prev.to : prev.from;
  const from = Math.max(start, to - STREAM_MAX_WINDOW_SEC);
  return to - from >= STREAM_MIN_WINDOW_SEC ? { from, to } : void 0;
}
function streamHitsKql(p, datasets) {
  const ds = datasets.length === 1 ? `dataset=${kqlString(datasets[0])}` : `dataset in (${datasets.map(kqlString).join(", ")})`;
  return [
    ds,
    '| where tostring(misp_hit) == "true"',
    "| mv-expand misp_m=misp_matches",
    "| extend misp_attr_uuid=tostring(misp_m.uuid)",
    "| where isnotempty(misp_attr_uuid)",
    "| summarize hits=count(), last_hit=max(_time) by misp_attr_uuid",
    `| lookup ${safePrefix(p.prefix)}_all on misp_attr_uuid`,
    "| where isnotempty(indicator)",
    "| project misp_attr_uuid, indicator, ioc_type, hits, last_hit",
    "| order by hits desc",
    `| limit ${STREAM_HITS_LIMIT}`
  ].join("\n");
}
function toStreamHits(rows) {
  return rows.filter((r) => typeof r.misp_attr_uuid === "string" && r.misp_attr_uuid && typeof r.indicator === "string").map((r) => {
    const t = Number(r.last_hit);
    return {
      misp_attr_uuid: r.misp_attr_uuid,
      indicator: r.indicator,
      ...typeof r.ioc_type === "string" ? { ioc_type: r.ioc_type } : {},
      hits: Number(r.hits) || 0,
      last_hit: Number.isFinite(t) && t > 0 ? Math.round(t < 1e11 ? t * 1e3 : t) : Date.now()
    };
  });
}

// backend/streamHits.ts
async function finish3(rec, profile, src, log) {
  const st = await searchJobStatus(cribl, rec.jobId);
  if (!TERMINAL.includes(st.status)) {
    if (Date.now() - rec.startedAt < STREAM_GIVE_UP_MS)
      return false;
    await cribl.send("PATCH", jobsPath(`/${encodeURIComponent(rec.jobId)}/cancel`)).catch(() => void 0);
    Object.assign(rec, { status: "failed", error: "The search did not finish within an hour and was canceled. The next tick retries the same window.", finishedAt: Date.now() });
  } else if (st.status !== "completed") {
    Object.assign(rec, { status: "failed", error: `The search ended as ${st.status}. The next tick retries the same window.`, finishedAt: Date.now() });
  } else {
    rec.hits = toStreamHits(parseResults(await cribl.getText(resultsPath(rec.jobId, STREAM_HITS_LIMIT))).rows);
    rec.status = "done";
    rec.finishedAt = Date.now();
    if (rec.hits.length) {
      const total = { sent: 0, skipped: 0, errors: [] };
      for (let i = 0; i < rec.hits.length; i += SIGHTINGS_BATCH) {
        if (total.sent >= STREAM_SIGHTINGS_PER_CHECK) {
          rec.more = true;
          break;
        }
        const out = await recordSightings(src, rec.hits.slice(i, i + SIGHTINGS_BATCH).map((h) => ({ uuid: h.misp_attr_uuid, timestamp: h.last_hit })), `${PRODUCER} Stream hits`);
        total.sent += out.sent;
        total.skipped += out.skipped;
        total.errors.push(...out.errors);
        if (out.errors.length && !out.sent)
          break;
      }
      rec.sightings = { sent: total.sent, skipped: total.skipped, errors: total.errors.slice(0, 5) };
      rec.lastFound = { at: Date.now(), from: rec.from, to: rec.to, hits: rec.hits, sightings: rec.sightings };
      if (total.errors.length && !total.sent && total.skipped < rec.hits.length) {
        Object.assign(rec, { status: "failed", error: `No sightings could be sent to ${src.name}: ${total.errors[0]}. The next tick retries the same window.` });
      }
      log(`Stream hits for ${profile.name}: ${rec.hits.length} attribute(s) seen; sightings to ${src.name}: ${total.sent} sent, ${total.skipped} already reported${total.errors.length ? `, ${total.errors.length} error(s)` : ""}${rec.more ? "; the rest on the next tick" : ""}`);
      rec.hits = rec.hits.slice(0, 50);
      rec.lastFound.hits = rec.lastFound.hits.slice(0, 50);
    }
  }
  await kvPutJson(K.streamHits(profile.id), rec);
  return true;
}
async function collectStreamHits(profiles, sources, now, log) {
  for (const p of profiles) {
    const s = streamSightingsSettings(p);
    const src = sources.find((x) => x.id === p.sourceId);
    if (!p.enabled || !s || !canTakeSightings(src))
      continue;
    try {
      const prev = await kvGetJson(K.streamHits(p.id), null);
      if (prev?.status === "running" && prev.jobId && !await finish3(prev, p, src, log))
        continue;
      const w = nextWindow(prev, now);
      if (!w)
        continue;
      const query = streamHitsKql(p, s.datasets);
      const rec = { profileId: p.id, status: "running", ...w, datasets: s.datasets, startedAt: now, query, ...prev?.lastFound ? { lastFound: prev.lastFound } : {} };
      try {
        rec.jobId = await createSearchJob(cribl, query, w.from, w.to);
      } catch (err) {
        Object.assign(rec, { status: "failed", error: `Could not start the search: ${errorMessage(err)}`, finishedAt: Date.now() });
        log(`Stream hits for ${p.name} not searched: ${rec.error}`);
      }
      await kvPutJson(K.streamHits(p.id), rec);
    } catch (err) {
      log(`Stream hits for ${p.name} skipped: ${errorMessage(err)}`);
    }
  }
}

// backend/sync.ts
var RUN_BUDGET_MS = 78e4;
var MIN_START_MS = 18e4;
async function onRequest(request) {
  const started = Date.now();
  const deadline = started + RUN_BUDGET_MS;
  const body = await request.json().catch(() => ({}));
  const now = Date.now();
  const log = (m) => console.log(`[sync] ${m}`);
  const { sources, profiles } = await loadConfig();
  if (body.profileId) {
    const p = profiles.find((x) => x.id === body.profileId);
    if (!p)
      return json({ error: `Unknown profile ${body.profileId}` }, 404);
    const src = sources.find((s) => s.id === p.sourceId);
    if (!src)
      return json({ error: `Profile ${p.name} points at a missing source` }, 400);
    return json({ runs: [await runProfile(p, src, "manual", { now, log, deadline }, !!body.force)] });
  }
  const reconcile = body.scheduleId === "nightly-reconcile";
  const results = [];
  const errors = [];
  const due = [];
  for (const p of profiles) {
    if (!p.enabled || p.schedule.mode === "manual")
      continue;
    const src = sources.find((s) => s.id === p.sourceId);
    if (!src)
      continue;
    try {
      const st = await kvGetJson(K.state(p.id), null);
      if (reconcile || isDue(p, st, now))
        due.push({ p, src, last: st?.lastRunAt ?? 0 });
    } catch (err) {
      errors.push(`${p.name}: ${errorMessage(err)}`);
      log(`profile ${p.id} failed before its run started: ${errorMessage(err)}`);
    }
  }
  due.sort((a, b) => a.last - b.last);
  for (const { p, src } of due) {
    if (deadline - Date.now() < MIN_START_MS) {
      log(`${p.name}: left for the next tick (less than ${MIN_START_MS / 6e4} minutes of this tick's budget left)`);
      continue;
    }
    try {
      results.push(await runProfile(p, src, "schedule", { now, log, deadline }, reconcile));
    } catch (err) {
      errors.push(`${p.name}: ${errorMessage(err)}`);
      log(`profile ${p.id} failed before its run started: ${errorMessage(err)}`);
    }
  }
  if (Date.now() < deadline)
    await collectRetroHunts(profiles, sources, log);
  if (Date.now() < deadline)
    await collectSnapshots(profiles, log);
  if (Date.now() < deadline)
    await collectStreamHits(profiles, sources, now, log);
  if (Date.now() < deadline)
    await pruneRunRecords(profiles.map((p) => p.id), log);
  log(`tick ${body.scheduleId ?? "manual"}: ran ${results.length} profile(s) in ${Date.now() - started} ms`);
  return json({ runs: results.map((r) => ({ ...r, log: [] })), errors });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  onRequest
});
//# sourceMappingURL=sync.js.map
