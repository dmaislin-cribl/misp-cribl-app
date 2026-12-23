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

// backend/sightings.ts
var sightings_exports = {};
__export(sightings_exports, {
  SIGHTINGS_BATCH: () => SIGHTINGS_BATCH,
  onRequest: () => onRequest,
  recordSightings: () => recordSightings,
  sightingsRefusal: () => sightingsRefusal
});
module.exports = __toCommonJS(sightings_exports);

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

// shared/kvlimits.ts
var KV_MAX_VALUE = 100 * 1024;
var KV_SAFE_VALUE = 90 * 1024;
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

// shared/stix.ts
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
  const hex = [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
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
var TICK_SLACK = 5 * 6e4;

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
var MispError = class extends UpstreamError {
};
var TaxiiError = class extends UpstreamError {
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

// backend/config.ts
async function loadConfig() {
  const [sources, profiles] = await Promise.all([kvGetJson(K.sources, []), kvGetJson(K.profiles, [])]);
  return { sources, profiles };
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
async function addSighting(src, attrUuid, source, timestampSec, type = 0) {
  if (src.kind === "demo")
    return;
  await mispFetch(src, `/sightings/add/${encodeURIComponent(attrUuid)}`, { method: "POST", body: JSON.stringify({ type, source, timestamp: timestampSec }) });
}

// backend/taxii.ts
var ACCEPT_21 = "application/taxii+json;version=2.1";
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

// shared/edits.ts
var MANUAL_UUID_PREFIX = "manual-";
function isManualUuid(uuid) {
  return uuid.startsWith(MANUAL_UUID_PREFIX);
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
async function onRequest(request) {
  const body = await request.json().catch(() => ({}));
  const { sources } = await loadConfig();
  const src = sources.find((s) => s.id === body.sourceId);
  if (!src)
    return json({ error: "Unknown source" }, 400);
  const refusal = sightingsRefusal(src);
  if (refusal)
    return json({ error: refusal }, 400);
  const label = typeof body.label === "string" && body.label ? body.label.slice(0, 120) : PRODUCER;
  return json(await recordSightings(src, body.items, label));
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  SIGHTINGS_BATCH,
  onRequest,
  recordSightings,
  sightingsRefusal
});
//# sourceMappingURL=sightings.js.map
