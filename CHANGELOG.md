# Changelog

## 1.12.3
Documentation, in-app help, tutorials and the introduction now describe the 1.12.1 and 1.12.2 changes. No change to how the app behaves.

- **Guide (Docs page and `docs/GUIDE.md`):** how values are normalized (trailing dots, bracketed and IPv4-mapped IPv6, host CIDRs) and why CIDR ranges are held back; formula-safe text columns; the never-synced health alert; scheduler order, the 3-minute start rule and the hourly retry of a failed daily feed; hunt schedule times (hourly at :07, every 4 hours, nightly 03:35 UTC); the 50,000 matched-event cap per extra Dataset view on dashboards; STIX hash naming; the MISP fetch window ending at the run's start; public feeds that answer with a web page; changes made in another tab on the Lookups page; run records under a day old are kept; new troubleshooting entries for slow previews and tests.
- **Help drawer:** new tips on Threat Pulse (health alerts), Guided setup (50-second preview), Lookups (CIDR ranges go on the exclusion list; changes from another tab), Hunts (schedule times, dashboard cap), Connections (confirmed key replacement, missing-credentials warning, 50-second test) and STIX Lab (parses after a pause in typing).
- **Tutorials:** "Schedule a nightly sweep with an alert" lists the schedule choices and the confirmation wording.
- **Introduction:** the Fetch and Curate stages mention the time window, web-page responses, normalization and held-back CIDR ranges.
- **Lookup contract (`docs/LOOKUP_SCHEMA.md`), README and `docs/ARCHITECTURE.md`:** the same rules, plus the paged KV scan for snapshots, `withTimeout`, the prune age and the Lookups stale-write guard.

## 1.12.2
The remaining fixes from the full review.

**Reading intel**
- A public feed that answers with an empty response or a web page (a maintenance or captive-portal page) now fails the read and leaves its lookups unchanged, instead of withdrawing every indicator from that feed.
- MISP reads with a time window are bounded by the run's start time, so an event published while the pages are read cannot shift later pages.
- Feed previews and connection tests answer within 50 seconds with a reason, instead of being cut off by the endpoint timeout when a server is slow.
- Loading the previous snapshot uses one paged KV scan instead of a burst of requests, which keeps large feeds further from the callback rate limit.

**Safety**
- Event titles, tags and organization names that start like a spreadsheet formula (`=`, `+`, `-`, `@`) are written with a leading `'` in the lookup files, so a downloaded lookup cannot run a formula. Indicators and IDs are unchanged.
- Lookups: a hand edit or exclusion is not saved over a change made in another tab or by another user since the page loaded; the page reloads and asks you to check again. Re-adding an existing exclusion or hand-added indicator says so.
- Run history cleanup never removes a run record less than a day old, closing a window where a run that had just finished could lose its record.

**UI**
- STIX Lab parses after a pause in typing, so editing a large bundle no longer stalls on every keystroke.
- Quick add explains that CIDR ranges cannot be added by hand and points to the exclusion list.
- Saving a connection without its credentials warns that a feed cannot read from it yet.
- Dashboards over several Dataset views say that each view after the first counts up to 50,000 matched events.
- Detect rules use the same lookup prefix cleanup as hunts.

## 1.12.1
Fixes from a full review of the backend, shared logic and UI.

**Indicators and matching**
- CIDR ranges (`10.0.0.0/8`) are held back as "Pattern or range a lookup cannot express" instead of being published as a value no event equals. Host CIDRs (`/32`, `/128`), bracketed and upper-case IPv6, and IPv4-mapped IPv6 (`::ffff:1.2.3.4`) are normalized to the value events carry. Domains lose a trailing dot.
- A MISP warning list hit on one half of a composite (`domain|ip`) suppresses only that half.
- Compressed IPv6 (`fe80::1`) is recognized in feeds, manual edits and exclusions.
- ThreatFox `[ipv6]:port` indicators are split correctly.
- Hunt hits and the dashboard's "Matched events" count an event once when several fields hold the same indicator.
- STIX export names hashes by their MISP type, so an imphash is no longer exported as an MD5. STIX sighting times with different precision are compared as times.

**Scheduling and sync**
- A daily feed that fails retries an hour later instead of on every tick.
- The scheduler starts the feeds that waited longest first and leaves a feed for the next tick when too little time remains, instead of being cut off mid-run.
- TAXII 2.0 paging stops at the server's total.
- Stream and Edge clear the lookups of types a feed no longer publishes; Search clears unselected type lookups too.
- A group whose lookups were deployed but whose Pipeline Kit config is still waiting stays listed under Distribution.
- A new retro-hunt or Lake snapshot first collects or cancels the one still running.
- Stream hits: a busy window is re-read until every hit is sent (25 per check).
- Sightings are saved as they are sent, so a timeout no longer resends them.
- A failed snapshot write keeps the previous snapshot count; the run lease covers the full run.
- A MISP server that answers restSearch without a list now fails the run with a clear message.

**Health and UI**
- Threat Pulse flags a feed that has never synced successfully.
- Replacing a saved API key or password asks for confirmation first.
- Settings: duplicating a feed gives the copy a free prefix, and resuming a paused feed is refused while another feed uses its prefix.
- Links between pages keep the selected feed; switching feeds resets the page's filters and paging.
- The app no longer saves feeds, sources or hunts before they have loaded, which could overwrite them with an empty list after a slow load.
- Deleting a hunt, refreshing Activity and checking Pipeline Kit coverage report failures instead of failing silently. Lookups' undo and delete buttons are disabled while busy.
- The Expires column shows how long remains. Activity's live-indicator total and trend use each feed's latest count.
- Internal links in the in-app guide open inside the app; anchor links scroll without reloading.
- Hunts: a saved single-indicator hunt keeps its indicator (it reopened as a sweep of every indicator). **New hunt** starts from the defaults instead of copying the open hunt, a double-click saves once, and the schedule dialog reads "nightly 03:35 UTC over the last 24 hours".
- Guided setup: a new feed reuses the built-in demo connection instead of adding a second one, and is numbered ("Detection feed 2") when its name is taken. The lookup prefix can be cleared and retyped; it is fixed up when you leave the field, and Next waits for a valid one.
- STIX Lab's sample publishes indicators again (every sample indicator came from a year-old demo event and was held back as past its lifetime).
- Removing an exclusion is confirmed with **Delete**, not **Save**.
- Wide tables, the setup stepper and Distribution's file lists stay inside their cards on narrower windows instead of scrolling the whole page sideways.
- Guide anchor links work when copied or opened in a new tab, and Ctrl/Cmd-click opens guide links in a new tab.
- The exclusion list rejects dotted quads that are not IPv4 addresses (`300.1.1.1`), and STIX Lab counts a bundle with no objects as empty.


## 1.12.0
- **Stream hits as sightings** (opt-in per feed, Guided setup › Distribute): events the Pipeline Kit tags in Stream or Edge, once they land in a dataset Cribl Search can read (a Cribl Lake dataset, for example), are reported back to MISP or a writable TAXII collection. Every 15-minute scheduler tick searches the time since its last check, keeps only attributes still in the feed, and sends up to 25, each at most once a day through the same ledger as hunt sightings. Hits reach MISP within about 20 minutes.
- Threat Pulse shows the last check and the latest Stream hits found, with the query one click away in Search.
- The sightings tutorial covers the Stream path.

## 1.11.3
- **Open in Search** works again in installed apps, along with **Ask Billy**, dashboard links and other links that leave the app. The app's router had rewritten their URLs under the app's own path, so they opened a broken page instead of Cribl Search.
- Lake history was verified live under the app's own identity: four feeds exported their daily snapshot (580 to 2,640 indicators each) after 1.11.2 added the export-to-Lake permission.

## 1.11.2
- Lake history: the app now declares Search's export-to-Lake permission (`/m/default_search/search/srr/exportToLake`, GET). On 1.11.1 the daily snapshot could fail with "Not allowed to export data to lake dataset" when the app's backend ran it.
- A refused export now says which permission is missing.

## 1.11.1
- Lake history: the Threat Pulse card now shows how many indicators each daily snapshot exported (read from the export's own result; the Search job status does not carry it).
- Health alerts on Threat Pulse also flag a Lake history snapshot that failed, or none for two days while the feed kept syncing.
- The Lake history setting estimates rows a day and the size over a year.
- The indicator detail panel refreshes the retro-hunt result after each sync.
- Lake history and the Known at the time hunt were verified live on a Cribl.Cloud workspace: dataset creation, the export, the history query, and matches split exactly at the snapshot day.

## 1.11.0
- **Known at the time** hunt: with Lake history on, match past data against the daily intel snapshots instead of the live lookup, so indicators that have since expired count too. Each match is labeled **Already known** (the indicator was in the intel that day: a detection should have fired), **Before the intel** (what a retro-hunt finds) or **After withdrawn**. Matching is by UTC day; the 50,000 highest-scored indicators in the history are compared (a Cribl Search join limit). It can be scheduled with a notification like the other hunts.
- Hunts shows a **Known then?** column and a summary of matches by label.

## 1.10.0
- **Intel history in Cribl Lake** (opt-in per feed): the first sync of each UTC day copies the feed's live Search lookup into a Cribl Lake dataset, one row per indicator per day with `snapshot_day` and the feed. Ask later whether an indicator was in your intel on any past day, long after it expired. Cribl Search does the copy itself (`$vt_lookups` and `export`), so nothing is added to your Stream groups and no proxy is needed.
- Turn it on in Guided setup › Distribute. **Check dataset** looks up `misp_intel_history` (or a name you choose); **Create dataset…** creates it (JSON, 365 days) after a confirmation that names it. The app never changes or deletes it, and Factory reset keeps it.
- Threat Pulse shows the latest snapshot with **Query the history**; each indicator's detail panel has the point-in-time query for that indicator. A failed snapshot says why (exporting to Lake needs a Search Admin or Editor) and is retried by the next sync.
- New tutorial: Keep a daily history of your intel in Lake.

## 1.9.0
- **Pipeline Kit install**: install the generated pipeline and its hit route in a Stream group or Edge fleet in one click, after a confirmation that names both. The hit route goes at the top; other routes are never edited or moved. The install then shows in Review and deploy like the lookups. **Check coverage** lists which pipelines and routes already use the feed's lookups. Choose **Hit route** (drop non-hits, send hits to a destination) or **Pre-processing** mode.
- **Per-group limits**: for each Stream group or Edge fleet, choose which indicator types it gets and a row cap that keeps the highest-scored indicators, with a memory estimate and a warning for large Edge lookups.
- **Automatic retro-hunt** (opt-in): after each sync that adds indicators, one Search job looks back up to 365 days for just the new ones. Threat Pulse shows the matches, and they can be sent as sightings automatically.
- **Search dashboard**: one click on Hunts creates a Cribl Search dashboard for the feed. Factory reset and feed removal delete it.
- **Detect page**: a readiness check, ready-made Detect rules per OCSF class tuned to your score and TLP, and a versioned lookup schema (`docs/LOOKUP_SCHEMA.md`).
- **Where it is live**: the Indicators drawer shows, for each Search, Stream and Edge target, whether the indicator is live, waiting for deploy, live only within a row cap, or not sent (and why), plus whether the last retro-hunt saw it in your data.
- **Health alerts** on Threat Pulse: a feed that stopped syncing, a sharp drop in live indicators, or a Search lookup that failed or is still indexing.
- **Corroborated by several feeds** on Threat Pulse › All feeds, ranked by a combined score.
- Upgrades now migrate saved feed settings automatically (an upgrade hook), without overwriting your values.
- Two new tutorials (retro-hunt, dashboard); documentation now comes from one source, `docs/GUIDE.md`.
- Internal: shared modules for the browser and backend, smaller page files, and a browser test sweep in CI.

## 1.8.0
- New **Lookups** page: add an IP, domain, URL, hash or email address to a feed's lookups for a quick test (with an expiry of 1 hour, 24 hours, 7 days or never), or remove one. Hand edits are applied after curation on every sync and every full refresh, so they are never lost when MISP or a feed sends new data. **Check in Search** confirms the value answers from the lookup. The Indicators drawer has **Remove from lookups**.
- **Absolute exclusion list**: values no feed ever publishes, whatever MISP, TAXII or a feed sends, and even when added by hand. Accepts IPs, CIDR ranges, domains, `*.domain` (with subdomains) and exact values. For example, add 8.8.8.8 and it never lands in a threat lookup.
- **Full refresh** (on the Lookups page and each feed) refetches the feed's whole window and republishes, keeping hand edits, expiries and exclusions.
- **Disk-based Search lookups**: each feed can publish Search lookups in memory (default) or stored on disk, indexed on `indicator`. A disk lookup cannot convert back, so switching to memory recreates it.
- **Open in Search** on every generated query (hunts, samples, Distribution), and **Ask Billy** prompts on Threat Pulse, Hunts, Indicators and Lookups. Each prompt carries a briefing on your feeds, lookup names, columns and how to join them.
- Hunts: fields to match accept **nested paths** such as OCSF's `dst_endpoint.ip`, written with dots or brackets (`dst_endpoint['ip']`, `answers[0].rdata`). Previously a bracketed path was treated as a single field name and matched nothing. The default IP fields now include `src_endpoint.ip` and `dst_endpoint.ip`. The Pipeline Kit reads the same paths in Stream and Edge.
- Hunts: the dataset picker lists **Dataset views** (Cribl Search 4.21.1 and later).
- Fix: run records beyond the newest 60 were never deleted and could pile up in the app's storage. Each run now deletes the record it pushes out, and the scheduler removes old leftovers in batches of 25, so existing backlogs clear on their own.
- An interactive seven-step introduction with an explorable sync diagram, three new tutorials (test a lookup, exclusion list, investigate with Billy), and a new **Under the covers** section in the documentation.

## 1.7.3
- Fix: after **Remove demo data** or **Factory reset**, the result could say that Stream and Edge workers still had the lookups until you reviewed and deployed, even when nothing was waiting (for example, when the lookups had never been committed). The app now checks Stream and Edge before showing the result. The reminder and the **Review and deploy Stream/Edge deletions** button appear only for groups that still have deletions waiting, and the reminder names those groups.

## 1.7.2
- Fix: after **Remove demo data** finished, the dialog reopened as if nothing had happened. It showed "Plus 0 stored item(s)", a disabled Remove demo data button and Cancel. It now shows "Demo data removed" with what was removed, and an **OK** button. If there is nothing left to remove, it says so and offers only OK.

## 1.7.1
- Fix: the guided setup's "Save and run the first sync" confirmation could push Cancel and Save and sync off-screen when several feeds were set up. It and the Sync now / Rebuild confirmations are now wider, scroll their lookup list, and always show both buttons. Lookups are grouped by feed.
- US spelling throughout the README, documentation and app (operationalizing, warning lists, honored, canceled, organization).

## 1.7.0
- **Strict mode is off by default** on new installs. The app still declares every Cribl API path it uses, so it also works when an admin turns Strict mode on.
- **Cribl Detect** is now recognized from its `sec_ocsf_detection_*` datasets in Cribl Search. The `cribl-siem` pack check is gone; Detect uses the app's Search lookups.
- **Audit trail is append-only.** Entries can no longer be deleted one by one. Clearing the trail leaves an entry recording who cleared it. Sightings are recorded once per send, under the signed-in user.
- **Safer syncs.** Two runs of the same feed can no longer overlap (the second is skipped). A TAXII collection that stops paging early never replaces the published lookups. Changing a feed's targets always republishes. Sending sightings again is safe: indicators already sighted that day are skipped.
- Fix: the guided setup and Sync confirmations ran the group name into the lookup file names.
- Fix: Hunts offered to send sightings when no hit had a MISP attribute.
- Fix: Factory reset and Remove demo data could report the wrong number of removed items.
- Faster loading: the app's own code is now a small download, and shared libraries are cached across updates.
- Permission removed on upgrade: GET `/m/default_search/packs/cribl-siem`.

## 1.6.0
- **Automatic deploy (opt-in, per group).** In Guided setup › Distribute, tick "Commit and deploy … automatically after each sync" for the Stream Worker Groups and Edge Fleets you want automated. After each sync the app commits only its own lookup files there and deploys them. Other saved changes are never included, and the deploy is skipped (left for your review, with the reason) when the group has commits by others that are not deployed yet.
- **Separate Stream and Edge reviews.** Review Stream… and Review Edge… (banner, Distribution, Settings) list every group with waiting changes; tick several and choose Commit & Deploy selected, or open Review files on one group for the full diff view.
- **Factory reset and Remove demo data** can commit and deploy the Stream/Edge deletions right away: one checkbox per group, pre-ticked where automatic deploy was on, unavailable where others' undeployed commits would go live too. Only the app's deleted `.csv` and `.yml` files are committed.
- Fix: **Cribl Detect showed "Status unknown" / "Not in this org"** even when installed. Cribl does not let apps call `/apps`, so the app now finds Detect through its `cribl-siem` security pack and `sec_ocsf_detection_*` datasets in `default_search`. This works with Strict mode on or off.
- New permission for admin review on upgrade: GET `/m/default_search/packs/cribl-siem` (read-only).
- Publisher shown as David Maislin (Cribl). Docs, README and tutorials updated.

## 1.5.0
- **Stream and Edge: you review, commit and deploy in the app.** Syncs (and demo removal and Factory reset) now only save lookups in Stream Worker Groups and Edge Fleets; nothing is committed or deployed automatically. A "Stream and Edge lookups are not live yet" banner stays on every page until they are deployed, and Distribution marks each file Live, Saved or Committed.
- **Review and deploy** works like Stream's Commit & Deploy screen, per group: the app's changed files with diffs, other people's uncommitted changes (listed and left out), and commits by others that a deploy would make live too (deploy stays disabled until you confirm them). Commit & Deploy, Commit only, or Deploy. Only the app's own files are committed.
- Fix: each Stream/Edge lookup is a `.csv` plus a `.yml` metadata file; earlier versions committed only the `.csv`. The review now lists and commits the leftover `.yml` files.
- **Demo intel is active** banner while any demo feed is set up, with **Remove demo data**: removes the demo connections, their feeds, hunts (with scheduled searches and alerts), lookups and stored state. Exact file names only, so other feeds are never touched. Also in Settings › Demo data.
- Guided setup: Demo STIX bundle, TAXII server and STIX bundle URL are now separate source tiles (seven in all); each remote kind lists only its own saved connections and opens the editor preset to that kind.
- New permissions for admin review on upgrade: GET `/version/status` and `/version/diff` (read-only, for the review).
- Docs, README, tutorials and page help updated.

## 1.4.1
- Fix: **OpenPhish** and **Binary Defense** failed with "private broker request failed". Both sites now redirect, and the Cribl app platform does not follow redirects. The app now reads their final addresses: OpenPhish from `raw.githubusercontent.com/openphish/public_feed/`, Binary Defense from `binarydefense.com`.
- External API Access changes for admin review on upgrade: `openphish.com` removed, `www.binarydefense.com` replaced by `binarydefense.com`, `/openphish/public_feed/` path added for `raw.githubusercontent.com`.
- Connection errors now give the real reason (redirect, compressed response, TLS, DNS, refused, timeout) instead of only "private broker request failed". This applies to MISP, TAXII and public feeds.

## 1.4.0
- **Factory reset** (Settings): scans for everything the app created and lists it. After you type RESET it stops all syncs; deletes the app's hunt saved searches and notifications; deletes its lookups in Search, Stream and Edge (committing and deploying only those deletions); and erases every feed, connection, hunt, run record, tutorial progress and saved credential. Things the app did not create are never touched. Run it again to finish an interrupted reset.
- New permissions for admin review on upgrade: DELETE on the app's lookups, saved searches and notifications (used only by Factory reset).
- Docs: "Moving from demo to live, and starting over", a new tutorial "Move from the demo feeds to live intel", FAQ and README updates.

## 1.3.0
- **Public threat feeds, no MISP server needed:** a new source that reads well-known open feeds directly. No key: CIRCL OSINT (MISP events with galaxies and ATT&CK), Botvrij.eu, abuse.ch Feodo Tracker, OpenPhish, Emerging Threats compromised IPs, C2IntelFeeds, Binary Defense, CINS Army, IPsum, blocklist.de, Phishing Army. With a free abuse.ch Auth-Key: URLhaus, ThreatFox, MalwareBazaar.
- Tick any mix in Connections or Guided setup (also under "Also set up these feeds"). They curate into one feed with `osint_*` lookups; each indicator keeps the feed it came from (`feed:<id>` tag, event name).
- The feed hosts ship in the app's External API Access list with read-only paths; the abuse.ch key is stored encrypted and sent only to the abuse.ch APIs.
- A feed that cannot be read fails the run, so its indicators are never withdrawn by mistake. Each feed is capped at 50,000 indicators per run.
- Docs, README, tutorials (new: "Sync public threat feeds without a MISP server"), help and the introduction updated.

## 1.2.0
- **Several feeds at once:** in guided setup, "Also set up these feeds" adds more sources in the same pass (Add all demo feeds picks Demo MISP, Demo TAXII feed and Demo STIX bundle). Each source becomes its own feed with its own lookups.
- **Threat Pulse › All feeds:** unique indicators across feeds, every feed side by side, overlap between feeds, and combined top events, tags and ATT&CK techniques.
- **Demo STIX bundle:** a built-in STIX 2.1 bundle that overlaps the other demo feeds.
- **Docs:** installing and upgrading (Import from Git, release file, build from source, Live Preview), several feeds at once, a new tutorial and updated help.

## 1.1.2
- Each new feed gets its own lookup prefix (misp_2, taxii, stix), and guided setup blocks a prefix another feed already uses, so adding a second feed no longer overwrites the first feed's lookups.
- Guided setup shows whether you are editing an existing feed or adding another, with a **Set up another feed** button.

## 1.1.1
- **STIX and TAXII**: connect a TAXII 2.1/2.0 server or a STIX bundle URL, or try the built-in Demo TAXII feed. STIX patterns become lookup rows; anything a lookup can't express is held back with a reason.
- **STIX Lab**: paste or open a STIX bundle and see what it would publish under any profile.
- **STIX 2.1 export** from Indicators, **sharing to a TAXII collection** after each sync, and **sightings over TAXII**.
- Fix: Indicators no longer goes blank after guided setup. A page that hits an error now shows a message instead of blanking the app.
- Guided setup: all steps visible across the top, scheduled-sync switch in step 4, a fuller review step.

## 1.0.8
- Connections page, product On/Off/Live switches, intro wizard, help, docs and tutorials.
