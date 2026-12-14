# MISP Intel Bridge

Curated MISP and STIX/TAXII threat intelligence, kept in sync as lookups in every Cribl product you run, with guided hunts, scheduled alerts and sightings sent back to the source.

## Summary

MISP Intel Bridge is a Cribl app for operationalising threat intelligence from MISP and from any STIX 2.x / TAXII 2.x feed. It helps security teams turn raw MISP events or STIX objects into detection-grade indicators, publish them as lookups to Cribl Search, Stream and Edge on a schedule, and find those indicators in their data. It works with any product mix: Search alone, Stream alone, or Search, Stream, Edge and Lake together. Cribl Detect is optional.

## What This App Does

* Primary purpose: bring MISP indicators to every place Cribl can use them, curated and always current.
* Key capabilities:
  * Guided setup that detects your Cribl products, connects a source (MISP, a TAXII collection, a STIX bundle URL, or a built-in Demo MISP or Demo TAXII feed), previews curation and launches the first sync.
  * STIX and TAXII: TAXII 2.1 and 2.0 clients with discovery, collection choice, paging and sign-in (Basic, token or API-key header); a STIX 2.0/2.1 pattern parser that turns indicators into lookup rows and holds back what a lookup cannot express, with the reason; reports, ATT&CK relationships, TLP 1.0/2.0 markings, confidence, valid_until and revocation honoured.
  * STIX out: export the curated set as a STIX 2.1 bundle with stable ids, share it to a writable TAXII collection on every sync, and send hunt sightings to TAXII as STIX sighting objects.
  * STIX Lab: paste or open a bundle and see exactly what it would publish, before connecting a feed.
  * Explainable curation: published events and detection attributes only, warninglists, TLP ceilings, confidence scores and per-type indicator lifetimes. Every held-back indicator has a visible reason.
  * Scheduled, reconciled sync: per-profile schedules (hourly, every 4 hours, daily) plus a nightly full rebuild, so expired or withdrawn indicators disappear everywhere.
  * Distribution to Cribl Search (live immediately), Stream Worker Groups and Edge Fleets (commit and deploy of the app's own lookup files only), with separate TLP ceilings per target.
  * Threat Pulse overview: live indicators, changes per run, noise held back, freshness, top events, tags, ATT&CK techniques, TLP and confidence mix, and product coverage.
  * Indicator explorer with filters and full MISP context.
  * Hunts: scheduled sweeps, retro-hunts and single-indicator lookups generated as KQL, run in place, scheduled as Cribl Search saved searches with notifications, and sightings sent back to MISP.
  * Pipeline Kit: generated Stream and Edge pipeline and route JSON that flags MISP hits in flight.
  * Built-in learning: an introduction wizard on first launch, Help on every page, twelve hands-on tutorials with saved progress, and full in-app documentation.
* Intended users:
  * Security engineers, detection engineers, threat-intel analysts and Cribl platform owners.
* Works with:
  * Search, Stream, Edge, Lake. Cribl.Cloud and hybrid Worker Groups.

## When To Use This App

* You run MISP (or receive MISP feeds) and want those indicators usable in Cribl without scripts.
* You receive STIX/TAXII feeds (an ISAC, CISA AIS, OpenCTI, a commercial TIP, MISP behind TAXII) and want them curated into the same lookups.
* You have Cribl Search and want to know whether any MISP indicator appeared in your data, on a schedule, with alerts.
* You have Cribl Stream or Edge and want events that match MISP indicators flagged and kept, even when other routes sample or drop.
* You want to show the value of MISP intel to a customer quickly with the built-in Demo MISP.

## Before You Install

* Required Cribl product or deployment type: Cribl.Cloud with the App Platform on an Enterprise plan (backend functions and outbound access).
* Required permissions or roles: an admin installs and shares the app. Strict mode is off: the app calls the Cribl API paths listed below, plus `GET /api/v1/apps` with the signed-in user's own permissions to check whether Cribl Detect is installed.
* Required external systems or APIs: a MISP instance reachable from Cribl.Cloud over HTTPS. Not needed for the Demo MISP.
* Required configuration values: MISP base URL and an API key for a MISP user with read access (and sightings permission if you send sightings).
* Known limits or prerequisites: private IP addresses are blocked for outbound calls. The IOC explorer shows up to 30,000 indicators per profile; lookups hold the full set.

## Installation

### Install From Marketplace or URL
1. Go to Apps in your Cribl environment.
2. Choose the Marketplace or import from URL option.
3. Install MISP Intel Bridge and share it with the people who will use it.

### If The App Is Not Yet In The Cribl Marketplace
1. Get the `.tgz` app package for the version you want.
2. In Cribl, go to Apps and choose import from file.
3. Upload the `.tgz` file, review the requested permissions and complete installation.

## Configuration

Sources (MISP, TAXII, STIX bundle URLs and the demos) are managed on the Connections page; everything else is configured in Guided setup.

| Setting | Required | Description | Example | Scope |
|---|---|---|---|---|
| Source | Yes | Demo MISP, Demo TAXII feed, a MISP base URL, a TAXII discovery URL or API root, or a STIX bundle URL | `https://misp.example.org`, `https://taxii.example.org/taxii2/` | shared |
| Credentials | For real sources | MISP API key; for TAXII and STIX URLs none, username and password, API token or a named API-key header. Stored in the app's encrypted KV; never readable by the browser | (secret) | shared |
| TAXII collection | For TAXII | Chosen from the collections discovery lists; writable collections can receive sightings and shares | `Indicators` | shared |
| Curation rules | Yes | Published only, to_ids only, warninglists, types, minimum confidence, highest TLP, tags, lifetimes | defaults are safe | per profile |
| Targets | Yes | Search, Stream Worker Groups, Edge Fleets, an optional TAXII collection to share to, TLP ceilings | Search only | per profile |
| Lookup prefix | Yes | Name prefix for lookups | `misp` → `misp_ip.csv`, `misp_all.csv` | per profile |
| Schedule | Yes | Hourly, every 4 hours, daily at an hour, or manual | Hourly | per profile |

For a real MISP, an admin adds one entry under the app's Settings > External API Access. Connections (and the setup wizard) generate the exact entry: it allows only `/servers/getVersion`, `/attributes/restSearch` and `/sightings/add/`, and injects the stored key as the `Authorization` header.

For a TAXII server or STIX URL, Connections generates the entry the same way: it allows only the discovery and API root paths (or the bundle path), forwards `accept`, `content-type` and `range`, and injects the stored credentials into `Authorization` or the named header.

## How To Use

### Introduction, Help And Tutorials
* Introduction: on your first visit, a five-step introduction explains what the app does, shows the Cribl products it found in your organization, walks through a sync, and explains the safety rules. You can then go to Guided setup, Tutorials or Threat Pulse. Replay it any time from Help or Tutorials.
* Help: every page has a Help button in its header. It explains what the page shows, gives tips, links to the related tutorials and opens the right section of the documentation.
* Tutorials: short, hands-on walkthroughs with links that take you to the right page for each step. Your progress is saved per user, and some tutorials complete themselves when the app sees the result.
* Documentation: the last item in the navigation. It covers getting started, what each page is for, the lookup schema, scoring, scheduling, hunting KQL, connecting MISP, using the intel in Cribl Detect, security, FAQ, troubleshooting and a glossary.

### Tutorials
| Tutorial | Level | Time | Needs |
| --- | --- | --- | --- |
| Take the introduction | Start here | 2 min | Nothing |
| Run your first sync with Demo MISP | Start here | 5 min | Search |
| Explore and triage indicators | Core | 5 min | Search |
| Hunt for MISP indicators in your data | Core | 10 min | Search |
| Schedule a nightly sweep with an alert | Core | 5 min | Search |
| Enrich data in flight with Stream or Edge | Advanced | 15 min | Stream or Edge |
| Sync a STIX/TAXII feed | Core | 10 min | Search |
| Check a STIX feed in STIX Lab | Core | 5 min | Nothing |
| Connect your own MISP | Advanced | 15 min | A MISP instance |
| Share curated intel as STIX | Advanced | 5 min | Search |
| Send sightings back to the source | Advanced | 5 min | Search and a MISP instance or writable TAXII collection |
| Use MISP intel in Cribl Detect rules | Advanced | 10 min | Search and Detect |

Tutorials that need a product you do not have are still shown, marked with what they need.

### Typical Workflow
1. Open the app and start the Guided setup.
2. Review the products the app detected and turn on the ones that should receive intel.
3. Choose Demo MISP or connect your MISP and test the connection. To add or edit a MISP source at any time, open Connections in the menu.
4. Adjust curation rules and run the live preview.
5. Pick targets and a schedule, review, and run the first sync.
6. Open Hunts, run a sweep against your datasets, schedule it with a notification, and send sightings for real hits.

### First-Run Checklist
* Take the introduction (it opens automatically the first time).
* Run the Guided setup with the Demo MISP to see the full flow in a few minutes.
* Check Threat Pulse after the first sync.
* Run a Scheduled sweep hunt over your main dataset.
* Open Tutorials to see what to try next.

## Permissions

Strict mode is off, so calls use the declared policies plus the user's own role. If a call is not allowed, the page explains what is missing and the rest of the app keeps working.

### Cribl API Endpoints Used

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/master/groups` | Detect Search, Stream Worker Groups and Edge Fleets |
| GET, PUT, POST | `/api/v1/m/{group}/system/lookups` | Upload and create MISP lookups |
| GET, PATCH | `/api/v1/m/{group}/system/lookups/{id}` | Read and replace MISP lookups |
| POST | `/api/v1/version/commit` | Commit only the app's lookup files (Stream and Edge targets) |
| PATCH | `/api/v1/master/groups/{group}/deploy` | Deploy that commit (Stream and Edge targets) |
| GET | `/api/v1/m/default_search/search/datasets` | List datasets for hunts |
| GET, POST | `/api/v1/m/default_search/search/jobs` | Run hunts |
| GET, PATCH | `/api/v1/m/default_search/search/jobs/{id}` | Hunt status, results and cancel |
| GET, POST | `/api/v1/m/default_search/search/saved` | Schedule hunts as saved searches |
| GET, PATCH | `/api/v1/m/default_search/search/saved/{id}` | Update scheduled hunts |
| GET, POST | `/api/v1/m/default_search/notifications` | Alert on hunt hits |
| GET, PATCH | `/api/v1/m/default_search/notifications/{id}` | Update hunt alerts |
| GET | `/api/v1/notification-targets` | List notification targets |

Every action that creates or replaces something (lookups, saved searches, notifications, sightings, deletes) asks for confirmation first and names exactly what will change.

## External API Access

### Default Configuration
* `config/proxies.yml`: no hosts are packaged, because MISP and TAXII hosts are customer-specific. An admin authorizes each host under External API Access.
* `config/policies.yml`: the Cribl API paths listed above.
* `config/backend.yml`: four backend functions (sync, preview, test-source, sightings).
* `config/schedules.yml`: a 15-minute sync tick and a nightly reconcile at 02:20 UTC.

### External Endpoints
* MISP `/servers/getVersion`: connection test.
* MISP `/attributes/restSearch`: indicator retrieval.
* MISP `/sightings/add/{uuid}`: optional sightings for hunt hits.
* TAXII discovery (`GET <discovery>/`), API root collections (`GET <api-root>/collections/`) and objects (`GET <api-root>/collections/<id>/objects/`): indicator retrieval.
* TAXII objects (`POST <api-root>/collections/<id>/objects/`): optional sightings and sharing, only for writable collections you choose.
* STIX bundle URL (`GET`): indicator retrieval.

The Demo MISP and the Demo TAXII feed make no external calls.

## Data And Storage

* App KV store: sources, profiles, hunts, run history (last 60 runs), audit trail (last 300 entries), per-profile state and a bounded indicator snapshot for the explorer.
* Per-user onboarding state in the app KV store: whether the introduction was seen and which tutorials are complete.
* Encrypted KV: one credential per MISP, TAXII or STIX URL connection (the full header value the proxy injects).
* Cribl lookups: `<prefix>_<type>.csv` per indicator type and `<prefix>_all.csv` (Search only).
* Data is shared by everyone the app is shared with. Uninstalling removes the app's KV store; published lookups and scheduled saved searches stay until you remove them.

## Support

### Internal Only
This app is a proof of concept for demos and evaluations, including the Cribl Detect integration discussion. It is not a supported production app. Owner: Cribl Solutions Engineering (app author dmaislin-cribl).

## Known Limitations

* The native Cribl Detect threat-intel feed is a proposed integration and is not enabled.
* Deleting a hunt in the app does not delete its saved search in Cribl Search.
* Very large MISP instances and TAXII collections are bounded by the 13-minute backend run budget per sync and the 100 requests/minute proxy limit; use a profile time window (sent to TAXII as added_after) for very large feeds. The nightly reconcile rebuilds from scratch.
* STIX patterns a lookup cannot express exactly (CIDR ranges, LIKE/MATCHES, sequences, time windows, Sigma/YARA) are held back, not converted.
* Indicators withdrawn from a shared TAXII collection are not revoked there; shared indicators carry valid_until so they expire.
* TAXII sharing needs TAXII 2.1. The STIX export uses TAXII-independent TLP 2.0 marking definitions, included in each bundle.

## Troubleshooting

### The App Opens But Some Features Do Not Work
Possible causes:
* A call was blocked: check the user's role, and whether an admin turned Strict mode on in the app's Permissions tab. With Strict mode on, Detect status shows as unknown.
* No sync has run yet: hunts need the `<prefix>_all` lookup in default_search.

### The App Cannot Connect To A TAXII Server
Check:
* The External API Access entry includes both the discovery path and the API root path (Connections shows the updated entry after you choose a collection).
* The TAXII version matches the server (a 406 means switch between 2.1 and 2.0).
* The account can read the collection; for sightings or sharing it must also be writable.

### The App Cannot Connect To MISP
Check:
* The MISP host is in External API Access with the generated entry (Connections › edit the source shows it).
* Connections › Test shows the latest connection result.
* The key is valid, not expired, and not restricted by IP on the MISP side.
* The host is public and reachable from Cribl.Cloud over HTTPS.

### A Sync Failed
The previous lookups stay in place. Open Activity for the run log.

## Development

```bash
npm install
npm run dev      # Live Preview
npm run build    # type-check, bundle UI and backend functions
npm run package  # versioned .tgz
```

Main sources: `src/` (UI), `backend/` (sync, preview, test-source, sightings), `shared/` (types, curation, demo MISP, KQL and pipeline generators, used by both UI and backend).

## Project Layout

```text
src/        UI: pages, components, API/KV/search clients
backend/    backend functions bundled by apps build
shared/     curation rules, STIX parser and export, demo MISP and demo TAXII, KQL and pipeline generators
config/     backend.yml, policies.yml, proxies.yml, schedules.yml
README.md
```

## Versioning And Releases

Semantic versioning. `npm run package` bumps the patch version.

## License

Internal proof of concept.
