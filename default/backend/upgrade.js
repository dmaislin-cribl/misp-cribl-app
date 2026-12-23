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
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// backend/upgrade.ts
var upgrade_exports = {};
__export(upgrade_exports, {
  onRequest: () => onRequest
});
module.exports = __toCommonJS(upgrade_exports);

// shared/keys.ts
var APP_NAME = "MISP Intel Bridge";
var PRODUCER = `Cribl ${APP_NAME}`;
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
var DEFAULT_TTL = { ip: 14, url: 30, domain: 90, hash: 0, email: 60 };
function defaultProfile(id, sourceId, now) {
  return {
    id,
    name: "Detection feed",
    description: "Published, IDS-flagged attributes with warning lists applied.",
    sourceId,
    enabled: true,
    prefix: "misp",
    filters: {
      publishedOnly: true,
      toIdsOnly: true,
      enforceWarninglist: true,
      buckets: ["ip", "domain", "url", "hash", "email"],
      tagsInclude: [],
      tagsExclude: [],
      publishedWithinDays: 0,
      minScore: 30,
      maxTlp: "amber"
    },
    lifecycle: { ttlDays: { ...DEFAULT_TTL } },
    targets: { search: true, stream: [], edge: [], edgeMaxTlp: "green", streamMaxTlp: "amber" },
    schedule: { mode: "hourly", hourUtc: 2 },
    createdAt: now,
    updatedAt: now
  };
}
var TICK_SLACK = 5 * 6e4;

// shared/history.ts
var HISTORY_GIVE_UP_MS = 3 * 36e5;
function validDatasetId(id) {
  return /^[A-Za-z][A-Za-z0-9_]{0,511}$/.test(id);
}

// shared/retro.ts
var RETRO_GIVE_UP_MS = 6 * 36e5;
var RETRO_MAX_DAYS = 365;
function clampRetroDays(days) {
  return Math.min(Math.max(1, Math.round(days || 1)), RETRO_MAX_DAYS);
}

// shared/migrate.ts
var KV_SCHEMA_VERSION = 2;
function migrateProfile(p) {
  const d = defaultProfile(p.id, p.sourceId, p.createdAt ?? 0);
  const out = {
    ...d,
    ...p,
    filters: { ...d.filters, ...p.filters },
    lifecycle: { ...d.lifecycle, ...p.lifecycle, ttlDays: { ...d.lifecycle.ttlDays, ...p.lifecycle?.ttlDays } },
    targets: { ...d.targets, ...p.targets },
    schedule: { ...d.schedule, ...p.schedule }
  };
  const t = out.targets;
  const nodes = /* @__PURE__ */ new Set([...t.stream ?? [], ...t.edge ?? []]);
  if (t.autoDeploy) {
    const auto = t.autoDeploy.filter((g) => nodes.has(g));
    if (auto.length !== t.autoDeploy.length)
      t.autoDeploy = auto;
  }
  if (t.groupLimits) {
    const limits = {};
    for (const [g, lim] of Object.entries(t.groupLimits)) {
      if (!nodes.has(g))
        continue;
      const buckets = lim.buckets ? [...new Set(lim.buckets)].filter((b) => out.filters.buckets.includes(b)) : void 0;
      const next = { ...buckets && buckets.length < new Set(out.filters.buckets).size ? { buckets } : {}, ...lim.maxRows && lim.maxRows > 0 ? { maxRows: Math.round(lim.maxRows) } : {} };
      if (Object.keys(next).length)
        limits[g] = next;
    }
    t.groupLimits = Object.keys(limits).length ? limits : void 0;
    if (!t.groupLimits)
      delete t.groupLimits;
  }
  if (out.retroHunt)
    out.retroHunt = { ...out.retroHunt, days: clampRetroDays(out.retroHunt.days) };
  if (out.lakeHistory && !validDatasetId(out.lakeHistory.dataset))
    out.lakeHistory = { ...out.lakeHistory, enabled: false };
  if (out.streamSightings)
    out.streamSightings = { enabled: !!out.streamSightings.enabled, datasets: Array.isArray(out.streamSightings.datasets) ? [...new Set(out.streamSightings.datasets.filter((d2) => typeof d2 === "string" && d2))] : [] };
  return out;
}
function canonical(v) {
  return JSON.stringify(v, (_k, x) => x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a.localeCompare(b))) : x);
}
function migrateProfiles(profiles) {
  const changed = [];
  const next = profiles.map((p) => {
    const m = migrateProfile(p);
    if (canonical(m) !== canonical(p))
      changed.push(p.id);
    return m;
  });
  return { profiles: next, changed };
}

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
var KV_BULK_SAFE_BODY = 20 * 1024 * 1024;

// shared/deploy.ts
var PENDING_KEY = K.pending;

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
function kvPath(key) {
  return `/kvstore/${key.split("/").map(encodeURIComponent).join("/")}`;
}
async function kvGetJson(key, fallback) {
  try {
    const res = await call(kvPath(key));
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
async function kvPutJson(key, value) {
  await call(kvPath(key), { method: "PUT", headers: { "content-type": "text/plain" }, body: JSON.stringify(value) });
}
function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

// backend/upgrade.ts
async function onRequest(request) {
  const body = await request.json().catch(() => ({}));
  const log = (m) => console.log(`[upgrade] ${m}`);
  try {
    const profiles = await kvGetJson(K.profiles, []);
    const { profiles: next, changed } = migrateProfiles(profiles);
    if (changed.length)
      await kvPutJson(K.profiles, next);
    const record = { version: KV_SCHEMA_VERSION, fromAppVersion: body.fromVersion, toAppVersion: body.toVersion, migratedAt: (/* @__PURE__ */ new Date()).toISOString(), changed };
    await kvPutJson(K.schema, record);
    log(`${body.fromVersion ?? "?"} \u2192 ${body.toVersion ?? "?"}: schema v${KV_SCHEMA_VERSION}, ${changed.length} of ${profiles.length} feed(s) migrated`);
    return json(record);
  } catch (err) {
    log(`failed: ${errorMessage(err)}`);
    return json({ error: errorMessage(err) }, 500);
  }
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  onRequest
});
//# sourceMappingURL=upgrade.js.map
