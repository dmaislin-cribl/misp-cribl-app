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
  onRequest: () => onRequest
});
module.exports = __toCommonJS(sightings_exports);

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
var MispError = class extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
};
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

// backend/taxii.ts
var ACCEPT_21 = "application/taxii+json;version=2.1";
var TaxiiError = class extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
};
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

// backend/platform.ts
var API = "/api/v1";
var HttpError = class extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
};
function readableBody(body) {
  const pre = /<pre>([\s\S]*?)<\/pre>/i.exec(body)?.[1];
  const text = (pre ?? body).replace(/<br\s*\/?>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
  return text.split(" at ")[0].slice(0, 240);
}
var TRANSIENT = /* @__PURE__ */ new Set(["ECONNRESET", "ETIMEDOUT", "ECONNREFUSED", "ENETUNREACH", "EHOSTUNREACH", "ERR_APP_BROKER_REQUEST", "ERR_APP_BROKER_RESPONSE"]);
async function send(path, init) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fetch(`${API}${path}`, init);
    } catch (err) {
      const code = err?.code;
      if (attempt < 2 && (!code || TRANSIENT.has(code))) {
        await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
        continue;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new HttpError(`${init.method ?? "GET"} ${path.split("?")[0]} \u2192 ${msg}${code ? ` [${code}]` : ""}`, 0);
    }
  }
}
async function call(path, init = {}) {
  let res = await send(path, init);
  for (let attempt = 0; res.status === 429 && attempt < 3; attempt++) {
    const ra = Number(res.headers.get("retry-after"));
    await new Promise((r) => setTimeout(r, Number.isFinite(ra) && ra > 0 ? Math.min(ra, 20) * 1e3 : 3e3 * (attempt + 1)));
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

// backend/engine.ts
var K = {
  sources: "cfg/sources",
  profiles: "cfg/profiles",
  state: (pid) => `state/${pid}`,
  snapIndex: (pid) => `snap/${pid}/index`,
  snapChunk: (pid, n) => `snap/${pid}/${n}`,
  hashChunk: (pid, n) => `snaphash/${pid}/${n}`,
  runIndex: "runs/index",
  run: (id) => `runs/${id}`,
  audit: "audit"
};
async function loadConfig() {
  const [sources, profiles] = await Promise.all([kvGetJson(K.sources, []), kvGetJson(K.profiles, [])]);
  return { sources, profiles };
}

// backend/sightings.ts
async function onRequest(request) {
  const body = await request.json().catch(() => ({}));
  const { sources } = await loadConfig();
  const src = sources.find((s) => s.id === body.sourceId);
  if (!src)
    return json({ error: "Unknown source" }, 400);
  const items = (body.items ?? []).slice(0, 200);
  let ok = 0;
  const errors = [];
  if (src.kind === "feeds")
    return json({ error: "Public feeds are read-only; sightings cannot be sent back to them." }, 400);
  if (src.kind === "stix-url" || src.kind === "demo-stix")
    return json({ error: "A STIX bundle is read-only; sightings cannot be sent back to it." }, 400);
  if (src.kind === "taxii" || src.kind === "demo-taxii") {
    if (src.kind === "taxii" && !src.taxii?.canWrite)
      return json({ error: `The collection of ${src.name} is read-only for this account, so sightings cannot be written to it.` }, 400);
    const objs = [];
    const ids = /* @__PURE__ */ new Set();
    for (const it of items) {
      if (!it.uuid.startsWith("indicator--") && !it.uuid.startsWith("observed-data--"))
        continue;
      const [identity, sighting] = sightingObject(it.uuid, it.timestamp ?? Date.now(), body.label ?? "Cribl MISP Intel Bridge");
      if (!ids.has(identity.id)) {
        ids.add(identity.id);
        objs.push(identity);
      }
      objs.push(sighting);
    }
    try {
      const r = await pushObjects(src, objs);
      ok = objs.length - ids.size - r.failure;
      if (r.failure)
        errors.push(`${r.failure} sighting(s) rejected by the server`);
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }
  for (const it of src.kind === "demo" || src.kind === "misp" ? items : []) {
    try {
      await addSighting(src, it.uuid, body.label ?? "Cribl MISP Intel Bridge", Math.floor((it.timestamp ?? Date.now()) / 1e3), it.type ?? 0);
      ok++;
    } catch (err) {
      errors.push(`${it.uuid}: ${err instanceof Error ? err.message : String(err)}`);
      if (errors.length > 5)
        break;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  const audit = await kvGetJson("audit", []);
  audit.unshift({ at: Date.now(), who: body.who ?? "app", action: "sightings", detail: `${ok}/${items.length} sighting(s) sent to ${src.name}${src.kind === "demo" || src.kind === "demo-taxii" ? " (demo, not stored)" : src.kind === "taxii" ? " as STIX sightings" : ""}` });
  await kvPutJson("audit", fitList(audit.slice(0, 300)));
  return json({ sent: ok, requested: items.length, errors, demo: src.kind === "demo" || src.kind === "demo-taxii" });
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  onRequest
});
//# sourceMappingURL=sightings.js.map
