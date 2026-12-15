# MISP Intel Bridge

Curated MISP, STIX/TAXII and public OSINT threat intelligence, kept in sync as lookups in every Cribl product you run, with guided hunts, scheduled alerts and sightings sent back to the source.

## Summary

MISP Intel Bridge is a Cribl app for operationalizing threat intelligence from MISP and from any STIX 2.x / TAXII 2.x feed. It helps security teams turn raw MISP events or STIX objects into detection-grade indicators, publish them as lookups to Cribl Search, Stream and Edge on a schedule, and find those indicators in their data. It works with any product mix: Search alone, Stream alone, or Search, Stream, Edge and Lake together. Cribl Detect is optional.

## What This App Does

* Primary purpose: bring MISP, STIX/TAXII and public-feed indicators to every place Cribl can use them, curated and always current.
* Key capabilities:
  * Guided setup that detects your Cribl products, connects a source (MISP, a TAXII collection, a STIX bundle URL, or the built-in Demo MISP, Demo TAXII feed or Demo STIX bundle), previews curation and launches the first sync.
  * Public threat feeds, no MISP server needed: read 14 well-known open feeds directly — CIRCL OSINT (MISP feed format, with events, galaxies and ATT&CK), Botvrij.eu, abuse.ch Feodo Tracker, OpenPhish, Emerging Threats compromised IPs, C2IntelFeeds, Binary Defense, CINS Army, IPsum, blocklist.de and Phishing Army with no key, plus abuse.ch URLhaus, ThreatFox and MalwareBazaar with a free abuse.ch Auth-Key. They curate into one feed (`osint_*` lookups) and every indicator keeps the feed it came from.
  * Several feeds at once: set up MISP, TAXII and STIX sources in one pass. Each becomes its own feed with its own lookups (`misp_*`, `taxii_*`, `stix_*`), schedule and history.
  * STIX and TAXII: TAXII 2.1 and 2.0 clients with discovery, collection choice, paging and sign-in (Basic, token or API-key header); a STIX 2.0/2.1 pattern parser that turns indicators into lookup rows and holds back what a lookup cannot express, with the reason; reports, ATT&CK relationships, TLP 1.0/2.0 markings, confidence, valid_until and revocation honored.
  * STIX out: export the curated set as a STIX 2.1 bundle with stable ids, share it to a writable TAXII collection on every sync, and send hunt sightings to TAXII as STIX sighting objects.
  * STIX Lab: paste or open a bundle and see exactly what it would publish, before connecting a feed.
  * Explainable curation: published events and detection attributes only, warning lists, TLP ceilings, confidence scores and per-type indicator lifetimes. Every held-back indicator has a visible reason.
  * Scheduled, reconciled sync: per-profile schedules (hourly, every 4 hours, daily) plus a nightly full rebuild, so expired or withdrawn indicators disappear everywhere.
  * Distribution to Cribl Search (live immediately), Stream Worker Groups and Edge Fleets, with separate TLP ceilings per target. Stream and Edge lookups are saved each sync and go live when you review, commit and deploy them in the app (see Committing and Deploying to Stream and Edge).
  * Threat Pulse overview: live indicators, changes per run, noise held back, freshness, top events, tags, ATT&CK techniques, TLP and confidence mix, and product coverage. With several feeds, All feeds counts each indicator once, lists every feed with its status, and shows how many indicators more than one source reports.
  * Indicator explorer with filters and full MISP context.
  * Hunts: scheduled sweeps, retro-hunts and single-indicator lookups generated as KQL, run in place, scheduled as Cribl Search saved searches with notifications, and sightings sent back to MISP.
  * Pipeline Kit: generated Stream and Edge pipeline and route JSON that flags MISP hits in flight.
  * Built-in learning: an introduction wizard on first launch, Help on every page, fifteen hands-on tutorials with saved progress, and full in-app documentation.
* Intended users:
  * Security engineers, detection engineers, threat-intel analysts and Cribl platform owners.
* Works with:
  * Search, Stream, Edge, Lake. Cribl.Cloud and hybrid Worker Groups.

## When To Use This App

* You run MISP (or receive MISP feeds) and want those indicators usable in Cribl without scripts.
* You receive STIX/TAXII feeds (an ISAC, CISA AIS, OpenCTI, a commercial TIP, MISP behind TAXII) and want them curated into the same lookups.
* You have Cribl Search and want to know whether any MISP indicator appeared in your data, on a schedule, with alerts.
* You have Cribl Stream or Edge and want events that match MISP indicators flagged and kept, even when other routes sample or drop.
* You have no MISP yet and want real, current open-source intel (CIRCL OSINT, abuse.ch, OpenPhish, Emerging Threats …) as lookups, with no server to run.
* You want to show the value of MISP and STIX/TAXII intel to a customer quickly with the built-in demo feeds, side by side.

## Before You Install

* Required Cribl product or deployment type: Cribl.Cloud with the App Platform on an Enterprise plan (backend functions and outbound access).
* Required permissions or roles: an admin installs and shares the app. The app calls only the Cribl API paths listed below, so it works with Strict mode on or off. It recognizes Cribl Detect by Detect's detection datasets (`sec_ocsf_detection_*`) in Search.
* Required external systems or APIs: none for the demo feeds. Public threat feeds need outbound HTTPS to the feed hosts, which ship with the app. For your own intel, a MISP instance, TAXII server or STIX bundle URL reachable from Cribl.Cloud over HTTPS.
* Required configuration values: for MISP, the base URL and an API key for a user with read access (and sightings permission if you send sightings). For TAXII, the discovery URL or API root and the sign-in the server needs.
* Known limits or prerequisites: private IP addresses are blocked for outbound calls. The IOC explorer shows up to 30,000 indicators per profile; lookups hold the full set.

## Installation

An admin installs the app once and shares it with the people who use it. Every method below installs the same app.

| Method | Use it when | Where it comes from |
|---|---|---|
| Import from Git | You want the latest release with nothing to download | The app repository `https://github.com/dmaislin-cribl/misp-cribl-app` |
| Upload a release file | You need a specific version or an offline copy | A `.tgz` on that repository's Releases page |
| Build from source | You changed the app or want to build it yourself | The source repository `dmaislin-cribl/misp-cribl` |
| Live Preview | You are developing the app | Your machine, with `npm run dev` |

The app repository holds only the ready-to-install app: its root is the unpacked app package (`package.json`, `default/`, `static/`), and each version is also attached to a release as a `.tgz`. The source code lives in the separate source repository. Both repositories are private, so anyone installing needs read access, or the app repository needs to be made public.

### Option 1: Import From Git
1. In Cribl, go to Apps and choose to add an app from Git.
2. Enter `https://github.com/dmaislin-cribl/misp-cribl-app`. If Cribl asks for credentials, use an account or token that can read the repository.
3. Review the requested permissions, complete the installation and share the app with its users.

Import from Git installs whatever is on the repository's main branch, which is always the latest release. To install an older version, use Option 2.

### Option 2: Upload A Release File
1. Open the app repository's Releases page and download `misp-intel-bridge-<version>.tgz` from the release you want.
2. Optionally check the file: `shasum -a 256 misp-intel-bridge-<version>.tgz` should match the SHA-256 in the release notes.
3. In Cribl, go to Apps and import the `.tgz` file.
4. Review the requested permissions, complete the installation and share the app with its users.

### Option 3: Build From Source
Needs git and Node.js 20.19 or later (22 recommended).

```bash
git clone https://github.com/dmaislin-cribl/misp-cribl.git
cd misp-cribl
npm ci
npm run package -- --version X.Y.Z   # or plain `npm run package` to bump the patch version
```

The package is written to `build/misp-intel-bridge-<version>.tgz`. Import it as in Option 2.

### Option 4: Live Preview (Development)
From the source repository, run `npm install` and then `npm run dev`. Cribl loads the app from your machine without installing it, and reloads it when you change `config/` or `package.json`.

### Upgrading
Install the newer version with any method above. Feeds, connections, hunts, run history, tutorial progress and saved keys are kept in the app's KV store, and the lookups already published keep working. The next sync rebuilds them with the new version. Version 1.3.0 adds the public threat feed hosts to the packaged External API Access list; they are only contacted when you add a Public threat feeds connection.

### After Installing
* Share the app with its users. The demo feeds work straight away.
* For a real MISP, TAXII server or STIX bundle URL, an admin authorizes the host once under the app's Settings > External API Access. The Connections page generates the exact entry (see Configuration).
* Strict mode is off by default when the app is installed. You can turn it on in the app's Permissions settings: the app needs only the paths it declares.

### Committing and Deploying to Stream and Edge
Search lookups are live as soon as a sync uploads them. Stream Worker Groups and Edge Fleets work differently: workers only use a lookup after it is committed and deployed. By default the app does not do that on its own: each sync only **saves** the lookups in the group, and the app then reminds you on every page with a **Stream and Edge lookups are not live yet** banner until they are deployed. **Distribution** marks each file as Live, Saved (not committed) or Committed (not deployed).

**Review Stream…** and **Review Edge…** (in the banner, on Distribution or in Settings) open separate reviews for Stream Worker Groups and Edge Fleets, so you can deploy one product without the other. The review lists every group with waiting changes; tick the ones to deploy and choose **Commit & Deploy selected**, or open **Review files** on a group to see exactly what is committed, which works like Stream's own Commit & Deploy screen:
* **Changes the app will commit:** each of the app's changed files, added, modified or deleted, with its diff. Every lookup is two files, the `.csv` and a `.yml` with its description and tags; both are committed.
* **Other uncommitted changes in this group are not included:** anything else saved in the group (pipelines, routes, other lookups) is listed and left alone. The commit names only the app's files.
* **Commits by others that a deploy makes live too:** a Cribl deploy sends the group everything committed up to that commit, so if someone committed changes there and never deployed them, they would go live as well. The review lists those commits (hash, date, author, message) and the deploy button stays disabled until you tick that you checked them. If you are not sure, use **Commit only** and let the owner deploy the group.

Then choose **Commit & Deploy** (or **Commit only**, then **Deploy** later). The app's commits start with `MISP Intel Bridge`. Scheduled syncs keep saving fresh lookups, so after each sync that changed indicators the banner appears again until you deploy.

**Automatic deploy (opt-in, per group).** In **Guided setup › Distribute**, under each feed's Stream and Edge targets, tick **Commit and deploy <group> automatically after each sync** for the Worker Groups and Fleets you want automated. After every sync the app then commits only its own lookup files in those groups and deploys them, with no review. It never includes other saved changes, and it skips the deploy (leaving it for your review, with the reason in the banner and the run log) when the group has commits by others that are not deployed yet, because a deploy would make those live too. Groups you do not tick keep the review flow above. **Settings › Stream and Edge deploys** lists which groups are automated.

### Removing the Demo Data
While any built-in demo feed (Demo MISP, Demo TAXII feed, Demo STIX bundle) is set up, a **Demo intel is active** banner on every page reminds you that hunts and pipelines match sample data. **Remove demo data…** (in the banner, or **Settings › Demo data**) lists exactly what it will remove and then removes the demo connections, their feeds and hunts (with the hunts' scheduled searches and notifications), the demo feeds' lookups in Search, Stream and Edge, and their stored state. It matches the demo feeds' exact lookup file names, so other feeds (for example `misp_2_*` or `osint_*`) are never touched. Search deletions are live at once. For Stream and Edge, the confirmation lists each group with deletions and a **commit and deploy the deletions right after** checkbox (ticked for groups where the feed had automatic deploy on, and unavailable where others' undeployed commits would go live too); unticked groups keep the deletions saved for you to review and deploy. Run history and the audit trail are kept.

### Starting Over (Factory Reset)
To start again from nothing, open **Settings › Factory reset**. The app scans for everything it created and lists it, and nothing is deleted until you type `RESET`. It then:
* stops every scheduled sync;
* deletes its lookups in Search, and in every Stream Worker Group and Edge Fleet. Search deletions are live at once; for Stream and Edge, groups you tick in the confirmation (**commit and deploy the deletions right after**; pre-ticked where a feed had automatic deploy on) get a commit of only the app's deleted files, deployed at once; the rest stay saved and the reset ends with **Review and deploy Stream/Edge deletions**. It finds the lookups by the `misp-intel-bridge` tag the app puts on every lookup it writes, plus the files its run history says it published;
* deletes the scheduled hunt saved searches (`misp_hunt_*`) and their notifications in Cribl Search;
* erases all app data: feeds, connections, hunts, run history, audit trail, snapshots, tutorial progress and the encrypted credentials (MISP and TAXII keys, abuse.ch Auth-Key).

Lookups, searches and notifications the app did not create are never touched, and nothing changes on your MISP, TAXII servers or the public feeds. If a step fails (for example, a group is offline), the result lists what was not removed; run Factory reset again to finish. Detections or pipelines that use the deleted lookups stop matching until a new feed publishes them again.

If you only want to replace demo data with a live source and keep your lookup names, edit the feed in Guided setup and choose the live source instead. The next sync replaces every demo indicator. Then remove the demo connections (Remove demo data) so the banner goes away.

### Uninstalling
Uninstalling removes the app's KV store: feeds, connections, saved keys, run history and tutorial progress. Lookups and scheduled saved searches the app created stay in Cribl until you remove them, so run **Settings › Factory reset** first for a clean removal.

## Configuration

Sources (MISP, TAXII, STIX bundle URLs, Public threat feeds and the demos) are managed on the Connections page; everything else is configured in Guided setup. Each feed (sync profile) reads one source; set up several feeds to combine sources.

| Setting | Required | Description | Example | Scope |
|---|---|---|---|---|
| Source | Yes | Demo MISP, Demo TAXII feed, Demo STIX bundle, Public threat feeds (tick the feeds you want), a MISP base URL, a TAXII discovery URL or API root, or a STIX bundle URL | `https://misp.example.org`, `https://taxii.example.org/taxii2/` | shared |
| Credentials | For real sources | MISP API key; for TAXII and STIX URLs none, username and password, API token or a named API-key header. Stored in the app's encrypted KV; never readable by the browser | (secret) | shared |
| abuse.ch Auth-Key | For URLhaus, ThreatFox, MalwareBazaar | Free key from auth.abuse.ch, saved once in the Public threat feeds connection; encrypted, injected only on the abuse.ch API hosts | (secret) | shared |
| CIRCL events per run | For CIRCL OSINT | Newest MISP events changed in the profile's time window (or newest overall), read per sync (1–200) | `40` | shared |
| TAXII collection | For TAXII | Chosen from the collections discovery lists; writable collections can receive sightings and shares | `Indicators` | shared |
| Curation rules | Yes | Published only, to_ids only, warning lists, types, minimum confidence, highest TLP, tags, lifetimes | defaults are safe | per profile |
| Targets | Yes | Search, Stream Worker Groups, Edge Fleets, an optional TAXII collection to share to, TLP ceilings | Search only | per profile |
| Lookup prefix | Yes | Name prefix for lookups, unique per feed. New feeds get `misp`, `taxii`, `stix` or `osint` (with `_2`, `_3` if taken) | `misp` → `misp_ip.csv`, `misp_all.csv` | per profile |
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
| Set up MISP, TAXII and STIX feeds at once | Core | 5 min | Search |
| Move from the demo feeds to live intel | Core | 5 min | Search |
| Sync public threat feeds without a MISP server | Start here | 5 min | Search |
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
3. Choose a source: Demo MISP, the Demo TAXII feed, Public threat feeds (real open intel, no server), the Demo STIX bundle, your MISP, a TAXII server or a STIX bundle URL. Under Also set up these feeds, add more sources to create several feeds in one pass (Add all demo feeds picks all three demos). To add or edit a source at any time, open Connections in the menu.
4. Adjust curation rules and run the live preview.
5. Pick targets and a schedule, review, and run the first sync.
6. Open Hunts, run a sweep against your datasets, schedule it with a notification, and send sightings for real hits.

### First-Run Checklist
* Take the introduction (it opens automatically the first time).
* Run the Guided setup with the Demo MISP to see the full flow in a few minutes, or with Public threat feeds for real, current indicators.
* Check Threat Pulse after the first sync. With several feeds, All feeds shows them together.
* Run a Scheduled sweep hunt over your main dataset.
* Open Tutorials to see what to try next.

## Permissions

Calls use the declared policies. If a call is not allowed, the page explains what is missing and the rest of the app keeps working.

### Cribl API Endpoints Used

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/master/groups` | Detect Search, Stream Worker Groups and Edge Fleets |
| GET, PUT, POST | `/api/v1/m/{group}/system/lookups` | Upload and create MISP lookups |
| GET, PATCH, DELETE | `/api/v1/m/{group}/system/lookups/{id}` | Read and replace the app's lookups; delete them only in Remove demo data and Factory reset |
| GET | `/api/v1/version/status`, `/api/v1/version/diff` | Review: list a group's uncommitted files and show the diff of the app's files |
| POST | `/api/v1/version/commit` | Commit only the app's lookup files (`.csv` and `.yml`) in a Stream or Edge group, when you choose Commit in the review |
| PATCH | `/api/v1/master/groups/{group}/deploy` | Deploy that commit, when you choose Deploy in the review |
| GET | `/api/v1/m/default_search/search/datasets` | List datasets for hunts |
| GET, POST | `/api/v1/m/default_search/search/jobs` | Run hunts |
| GET, PATCH | `/api/v1/m/default_search/search/jobs/{id}` | Hunt status, results and cancel |
| GET, POST | `/api/v1/m/default_search/search/saved` | Schedule hunts as saved searches |
| GET, PATCH, DELETE | `/api/v1/m/default_search/search/saved/{id}` | Update scheduled hunts; delete them only in Remove demo data and Factory reset |
| GET, POST | `/api/v1/m/default_search/notifications` | Alert on hunt hits |
| GET, PATCH, DELETE | `/api/v1/m/default_search/notifications/{id}` | Update hunt alerts; delete them only in Remove demo data and Factory reset |
| GET | `/api/v1/notification-targets` | List notification targets |

Every action that creates or replaces something (lookups, saved searches, notifications, sightings, deletes) asks for confirmation first and names exactly what will change.

## External API Access

### Default Configuration
* `config/proxies.yml`: the public threat feed hosts are packaged, each limited to its read-only feed paths (listed below). MISP and TAXII hosts are customer-specific, so an admin authorizes each one under External API Access.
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

Public threat feeds (`GET` unless noted; packaged in `config/proxies.yml`):

| Feed | Host and path | Key |
|---|---|---|
| CIRCL OSINT | `www.circl.lu/doc/misp/feed-osint/` (manifest plus one JSON per event) | none |
| Botvrij.eu | `www.botvrij.eu/data/ioclist.*` | none |
| Feodo Tracker | `feodotracker.abuse.ch/downloads/ipblocklist.json` | none |
| OpenPhish | `raw.githubusercontent.com/openphish/public_feed/…/feed.txt` | none |
| Emerging Threats | `rules.emergingthreats.net/blockrules/compromised-ips.txt` | none |
| C2IntelFeeds, IPsum | `raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/`, `/stamparm/ipsum/master/levels/` | none |
| Binary Defense | `binarydefense.com/banlist.txt` | none |
| CINS Army | `cinsscore.com/list/ci-badguys.txt` | none |
| blocklist.de | `lists.blocklist.de/lists/all.txt` | none |
| Phishing Army | `phishing.army/download/phishing_army_blocklist.txt` | none |
| URLhaus | `urlhaus-api.abuse.ch/v1/urls/recent/` | abuse.ch Auth-Key |
| ThreatFox | `POST threatfox-api.abuse.ch/api/v1/` | abuse.ch Auth-Key |
| MalwareBazaar | `POST mb-api.abuse.ch/api/v1/` | abuse.ch Auth-Key |

The abuse.ch Auth-Key is stored in encrypted KV (`abusech_auth_key`) and injected by the platform only on the three abuse.ch API hosts. Only the feeds you tick are contacted.

The Demo MISP, the Demo TAXII feed and the Demo STIX bundle make no external calls.

## Data And Storage

* App KV store: sources, profiles, hunts, run history (last 60 runs), audit trail (last 300 entries, append-only: it can be cleared as a whole, which is itself recorded, but entries cannot be deleted one by one), per-profile state and a bounded indicator snapshot for the explorer.
* Per-user onboarding state in the app KV store: whether the introduction was seen and which tutorials are complete.
* Encrypted KV: one credential per MISP, TAXII or STIX URL connection (the full header value the proxy injects), and the optional abuse.ch Auth-Key shared by Public threat feeds connections.
* Cribl lookups: `<prefix>_<type>.csv` per indicator type and `<prefix>_all.csv` (Search only), one set per feed.
* Data is shared by everyone the app is shared with. Uninstalling removes the app's KV store; published lookups and scheduled saved searches stay until you remove them.

## Support

### Internal Only
This app is a proof of concept for demos and evaluations, including the Cribl Detect integration discussion. It is not a supported production app. Owner: Cribl Solutions Engineering (app author David Maislin, Cribl).

## Known Limitations

* The native Cribl Detect threat-intel feed is a proposed integration and is not enabled.
* Deleting a single hunt in the app does not delete its saved search in Cribl Search (Factory reset does).
* Very large MISP instances and TAXII collections are bounded by the 13-minute backend run budget per sync and the 100 requests/minute proxy limit; use a profile time window (sent to TAXII as added_after) for very large feeds. The nightly reconcile rebuilds from scratch.
* Public threat feeds: each feed is capped at 50,000 indicators per run (Phishing Army has about 150,000), CIRCL OSINT reads the newest events changed in the time window (40 per run by default), and a feed that cannot be read fails the run so its indicators are never withdrawn by mistake. Untick a feed that keeps failing. Lists without dates (OpenPhish, ET, CINS …) count as seen at each sync; per-type lifetimes still apply.
* STIX patterns a lookup cannot express exactly (CIDR ranges, LIKE/MATCHES, sequences, time windows, Sigma/YARA) are held back, not converted.
* Indicators withdrawn from a shared TAXII collection are not revoked there; shared indicators carry valid_until so they expire.
* TAXII sharing needs TAXII 2.1. The STIX export uses TAXII-independent TLP 2.0 marking definitions, included in each bundle.

## Troubleshooting

### The App Opens But Some Features Do Not Work
Possible causes:
* A call was blocked: check that the app's declared permissions were approved at install, and the user's access to the app.
* Detect shows as not set up although it is installed: the app looks for Detect's `sec_ocsf_detection_*` datasets in Search, which Detect creates when you link a Lakehouse engine in Detect. Until then there is nothing for the app to see.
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

### Stream Or Edge Pipelines Do Not See New Indicators
The lookups are saved but not deployed yet. Open **Review and deploy…** from the banner or Distribution and choose **Commit & Deploy**. If the deploy button is disabled, the group has commits by others that were never deployed: check them and tick the confirmation, or use **Commit only** and ask their owner to deploy the group.

### Upgrading From 1.4.x Leaves `.yml` Lookup Files Uncommitted
Versions before 1.5.0 committed only each lookup's `.csv`, so its `.yml` metadata file stayed uncommitted in the group. The review now lists those `.yml` files with the app's changes; Commit & Deploy commits them.

### A Public Threat Feed Fails
The run log names the feed. Public feeds move or go offline now and then; a failing feed fails the whole run so its indicators are not withdrawn. Untick it in Connections › Public threat feeds and sync again. A 401 or "unknown_auth_key" from URLhaus, ThreatFox or MalwareBazaar means the abuse.ch Auth-Key is missing or wrong: replace it in the same connection. A 403 from the platform proxy means an admin removed the feed host from External API Access.

### Import From Git Fails With "ENOENT ... package.json"
The URL points at a repository whose root is not an app package, such as the source repository. Use the app repository `https://github.com/dmaislin-cribl/misp-cribl-app`, or upload the `.tgz` from its Releases page.

### A Second Feed Replaced The First Feed's Lookups
Two feeds used the same lookup prefix. This cannot happen with feeds created in version 1.1.2 or later. Give each feed its own prefix in Guided setup › Distribute & schedule, then sync both.

## Development

```bash
npm install
npm run dev      # Live Preview
npm run build    # type-check, bundle UI and backend functions
npm run lint
npm run package  # versioned .tgz in build/
```

Main sources: `src/` (UI), `backend/` (sync, preview, test-source, sightings, plus the MISP, TAXII and public feed clients), `shared/` (types, curation, demo MISP, STIX parser, public feed catalog and parsers, KQL and pipeline generators, used by both UI and backend).

## Project Layout

```text
src/        UI: pages, components, API/KV/search clients
backend/    backend functions bundled by apps build
shared/     curation rules, STIX parser and export, demo MISP, TAXII and STIX feeds, public feed catalog, KQL and pipeline generators
config/     backend.yml, policies.yml, proxies.yml, schedules.yml
README.md
```

## Versioning And Releases

Semantic versioning. `npm run package` bumps the patch version; `-- --minor`, `-- --major` or `-- --version X.Y.Z` choose another.

Releases are published to the app repository `dmaislin-cribl/misp-cribl-app`:
1. Commit and push the source to `dmaislin-cribl/misp-cribl` and tag it `vX.Y.Z`.
2. Run `npm run package`.
3. In the app repository, delete `default/` and `static/`, unpack the package into the root (`tar -xzf build/misp-intel-bridge-X.Y.Z.tgz -C <app-repo>`), update `CHANGELOG.md`, commit, tag `vX.Y.Z` and push.
4. Create a GitHub release `vX.Y.Z` in the app repository with the `.tgz` attached and its SHA-256 in the notes.

## License

Internal proof of concept.
