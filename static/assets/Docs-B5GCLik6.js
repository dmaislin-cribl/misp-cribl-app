import{r as e}from"./rolldown-runtime-BLXQ4ufn.js";import{d as t,o as n,s as r,t as i}from"./vendor-react-CocOqLSv.js";import{A as a,B as o,x as s}from"./vendor-capra-CQ9qhzsV.js";import{r as c}from"./Bits-tMILjTl0.js";import{G as l,L as u,w as d}from"./index-BG81MiPT.js";var f=e(t(),1),p=`# MISP Intel Bridge

MISP Intel Bridge turns MISP instances, TAXII collections, STIX bundles and well-known public threat feeds into curated, always-current lookups for every Cribl product you run. You can run several feeds side by side. It works with Search alone, Stream alone, or any mix of Search, Stream, Edge and Lake. Cribl Detect is optional.

## Getting started {#getting-started}

You can see the whole app working in about five minutes, with nothing to connect:

1. Take the [introduction](#tour). It opens on your first visit, and you can replay it from Help or Tutorials.
2. Open [Guided setup](/setup), keep Demo MISP, preview the curation and choose **Save and run first sync**.
3. Open [Threat Pulse](/) to see what was published and what was held back.
4. Open [Hunts](/hunts) and run a Scheduled sweep against your Search datasets.
5. To compare sources, set up the Demo TAXII feed and the Demo STIX bundle too (see [Several feeds at once](#multiple-feeds)).
6. For real intel with no server, add [Public threat feeds](#public-feeds). When you are ready, connect your own MISP (see [Connect a real MISP](#connect-misp)) or a TAXII server (see [STIX and TAXII](#stix-taxii)).

## Installing and upgrading {#install}

An admin installs the app once and shares it with the people who use it. There are four ways to install it; all of them give the same app.

| Method | Use it when | How |
|---|---|---|
| Import from Git | You want the latest release with nothing to download. | In Cribl, open Apps, add an app from Git and enter \`https://github.com/dmaislin-cribl/misp-cribl-app\`. That repository holds the ready-to-install app, not the source code. It is private, so Cribl needs access to read it. |
| Upload a release file | You need a specific version, an offline copy, or the Git option is not available. | Download \`misp-intel-bridge-<version>.tgz\` from the Releases page of that repository, check its SHA-256 against the release notes, then in Cribl open Apps and import the file. |
| Build from source | You changed the app or want to build it yourself. | Clone the source repository (\`dmaislin-cribl/misp-cribl\`), run \`npm ci\` and \`npm run package\`, then import \`build/misp-intel-bridge-<version>.tgz\`. |
| Live Preview | You are developing the app. | From the source repository, run \`npm run dev\`. Cribl loads the app from your machine without installing it. |

- **Upgrade:** install the newer version the same way. Feeds, connections, hunts, run history and saved keys are kept, and existing lookups keep working. Right after an upgrade the app brings its saved feeds up to the current format once (an upgrade hook; the app's endpoints wait for it), for example dropping per-group settings for groups a feed no longer targets. Running it again changes nothing.
- **After installing:** share the app with its users. Demo feeds work straight away. For a real MISP or TAXII server, an admin authorizes the host once in the app's Settings › External API Access, using the entry the Connections page generates.
- **Uninstall:** removes the app's saved configuration and keys. Lookups, scheduled saved searches, dashboards and Pipeline Kit installs it created stay in Cribl, so run Settings › Factory reset first for a clean removal (it removes the lookups, saved searches, notifications and dashboards; pipelines and routes you installed are yours to remove in Stream).

## Several feeds at once {#multiple-feeds}

Each source is its own **feed** (a sync profile) with its own lookups, schedule and history, so a MISP instance, a TAXII collection and a STIX bundle never overwrite each other. Cribl Search gets \`misp_all\`, \`taxii_all\`, \`stix_all\` and so on.

1. Open [Guided setup for a new feed](/setup?profile=new). In Connect a source, choose the main source.
2. Under **Also set up these feeds**, tick the other sources, or choose **Add all demo feeds** for Demo MISP, the Demo TAXII feed and the Demo STIX bundle. Saved connections from the Connections page are listed too.
3. Choose the rules, targets and schedule once; every feed in this pass shares them. Review lists each feed with its lookup prefix.
4. Choose Save and run first sync. The feeds sync one after another, and each shows its own result.
5. Open [Threat Pulse](/). **All feeds** counts each indicator once, lists every feed with its status, and shows how many indicators more than one source reports. Pick a single feed in the menu at the top to see just that one.

To add a feed later, choose **Add a feed** on Threat Pulse or New profile in Settings. Opening Guided setup from the menu when a feed already exists edits that feed; the banner at the top says which one and offers Set up another feed. Change one feed's rules afterwards by editing it alone.

## Public threat feeds {#public-feeds}

A **Public threat feeds** connection reads well-known open feeds directly, so you get real, current indicators without running MISP. Tick any mix; they curate into one feed (lookup prefix \`osint\`). Each indicator keeps where it came from: the event is the feed or, for CIRCL, the original MISP event; the tag \`feed:<id>\` names the feed; malware families become \`malware:<name>\` tags. All are TLP:CLEAR.

{{feed-table}}

- **No admin entry needed.** The feed hosts ship in the app's External API Access list, each limited to its feed path. Only the feeds you tick are contacted.
- **abuse.ch Auth-Key.** URLhaus, ThreatFox and MalwareBazaar need a free key from auth.abuse.ch. Save it once in the connection; it is stored encrypted and the platform adds it only to requests to the three abuse.ch API hosts. Without a key those feeds are skipped.
- **CIRCL OSINT** is a MISP feed: the app reads its manifest and the newest events changed inside the profile's time window, or the newest overall when it has none (40 per run by default), with their galaxies, ATT&CK and IDS flags. Many are older reports, so per-type lifetimes hold back stale network indicators.
- **Limits.** Each feed is capped at 50,000 indicators per run. A feed that cannot be read, or that answers with an empty response or a web page (a maintenance or captive-portal page) instead of its list, fails the run and the previous lookups stay, so a feed outage never withdraws its indicators. Untick a feed that keeps failing. Requests are paced under the platform's 100 per minute.
- Sightings cannot be sent back to public feeds; report real hits to the feed's maintainer.

## Moving from demo to live, and starting over {#starting-over}

There are two ways, depending on whether you want to keep your lookup names.

- **Keep the names (simplest).** Add the live source in [Connections](/connections), open Guided setup for the demo feed, choose the live source in Connect a source and save and sync. Each sync rebuilds the whole set, so every demo indicator is withdrawn and the same lookups now hold live intel; hunts keep working. Then remove the demo connections with Remove demo data.
- **Remove only the demo data.** While a demo feed is set up, a *Demo intel is active* banner shows on every page. Its **Remove demo data…** (also in Settings › Demo data) lists, then removes, the demo connections, their feeds, hunts, lookups and stored state. It matches the demo feeds' exact lookup names, so other feeds are never touched. For each Stream group or Edge Fleet with deletions you can tick *commit and deploy the deletions right after* (pre-ticked where automatic deploy was on); the rest wait for your review and deploy.
- **Start from nothing.** [Settings](/settings) › **Factory reset** scans for everything the app created and lists it. When you type RESET it stops all syncs; deletes the app's lookups in Search, Stream and Edge (Stream and Edge groups you tick are committed and deployed at once, the rest wait for your review and deploy); deletes the scheduled hunt searches and their notifications; and erases every feed, connection, hunt, run record, tutorial progress and saved credential. Things the app did not create are never touched. If anything cannot be removed, the result lists it; run Factory reset again to finish.

Deleting one profile in Settings keeps its published lookups, so detections do not break without warning. Uninstalling the app also keeps them; run Factory reset first.

## Committing and deploying to Stream and Edge {#deploying}

Workers in a Stream Worker Group or Edge Fleet use a lookup only after it is committed and deployed. Unless you turn on automatic deploy for a group, the app never commits or deploys on its own: syncs only save the lookups, and a *Stream and Edge lookups are not live yet* banner stays on every page until they are deployed. Distribution marks each file Live, Saved (not committed) or Committed (not deployed).

**Review Stream…** and **Review Edge…** (banner, Distribution or Settings) are separate, so you can deploy one product without the other. Tick the groups to deploy and choose Commit & Deploy selected, or open Review files on a group, which works like Stream's Commit & Deploy screen:

- **Changes the app will commit**, each with its diff. A lookup is two files: the \`.csv\` and a \`.yml\` with its description and tags; both are committed. A [Pipeline Kit install](#pipeline-kit) adds its pipeline and, for a hit route, the routes table, but only when nobody else had uncommitted changes in those files.
- **Other uncommitted changes** in the group (pipelines, routes, other lookups) are listed and left out of the commit.
- **Commits by others that a deploy makes live too.** A deploy sends the group everything committed up to that commit, so someone else's committed but undeployed work would go live as well. The review lists those commits and keeps the deploy button disabled until you confirm you checked them. Not sure? Use Commit only and let their owner deploy.

Then choose Commit & Deploy, or Commit only and Deploy later. The app's commits start with "MISP Intel Bridge".

### Limits per group {#group-limits}

Under the feed's Stream and Edge targets, **Limits per group** sets, for each Worker Group or Fleet, which indicator types it receives and the most rows it holds. When there are more indicators than the cap, the highest-scored are kept (ties keep the most recently seen). Each group shows an estimate of the rows and memory at the last sync; Edge Fleets above 250,000 rows get a warning, since every Edge node holds every lookup in memory. A type removed from a group is emptied there at the next sync, so no stale rows stay behind.

**Automatic deploy** is opt-in per group: in Guided setup › Distribute, tick *Commit and deploy … automatically after each sync* under the feed's Stream or Edge targets. After each sync the app commits only its own lookup files there and deploys them. It skips the deploy, and leaves it for your review with the reason, when the group has undeployed commits by others.

## Help and tutorials {#help-and-tutorials}

- **Help** is in the header of every page. It explains what the page shows, gives tips, and links to the related tutorials and to the right section here.
- **[Tutorials](/tutorials)** are short, hands-on walkthroughs, from a first sync to Stream enrichment, sightings and Cribl Detect. Your progress is saved, and tutorials tick themselves off when the app sees the result (for example, a first successful sync).
- **The introduction** is a seven-step, interactive tour: what the app does, the products it found in your organization, an explorable diagram of a sync, how to tune and test your lookups, how to investigate in Search and with Billy, and how it keeps you safe. Move with Next or the arrow keys.

## How it works {#how-it-works}

1. **Fetch.** A backend function calls MISP \`POST /attributes/restSearch\` page by page with one fixed \`publish_timestamp\` window that ends when the run started (so an event published while the pages are read cannot shift later pages), asking MISP to apply warning lists and return decay scores. TAXII collections are paged the same way, STIX bundles and public feeds are downloaded, and everything is converted to the same attribute shape.
2. **Curate.** Unpublished events, non-detection attributes, warning list matches, low-confidence values, anything above the TLP ceiling and anything past its lifetime are held back, each with a reason you can see in the preview.
3. **Apply your changes.** Indicators you added or removed by hand on the Lookups page are applied next (added ones until they expire), then the [absolute exclusion list](#exclusions), which wins over everything: a value on it is never published by any feed.
4. **Reconcile.** The full managed set is rebuilt each run. Indicators that expired or were withdrawn at the source disappear from every lookup. If any page or feed fails, nothing is replaced.
5. **Publish.** Search gets per-type lookups plus \`<prefix>_all\` (for example \`misp_all\`), live immediately, stored in memory or on disk (see [Search lookup storage](#search-storage)). Stream Worker Groups and Edge Fleets get per-type lookups with their own TLP ceiling. These are saved each sync and go live when you review, commit and deploy them in the app; see [Committing and deploying to Stream and Edge](#deploying).
6. **Use.** Hunt with the generated KQL (open any query in Cribl Search with one click), schedule it as a Search saved search with an alert, wire Stream and Edge pipelines with the Pipeline Kit, ask Billy to investigate, and send sightings back to MISP or a writable TAXII collection.

For every component, key and safety rule, see [Under the covers](#under-the-covers).

## Which products do what {#products}

| You have | What you get |
|---|---|
| Search | Lookups for hunts, dashboards and saved searches; scheduled sweeps with notifications; retro-hunts; sightings to MISP. |
| Stream | In-flight enrichment with misp_* fields, a misp_hit flag and a route that keeps hits even when other routes sample or drop. |
| Edge | Matching at the source with a tighter TLP ceiling and optional per-fleet types and row caps, so endpoints only receive what they are allowed, and can afford, to hold. |
| Lake | Retro-hunts over months of retained data through Search, and an optional daily history of the intel itself (see [Intel history in Lake](#lake-history)). |
| Detect | Ready-made rules per OCSF class on the Detect page, a readiness check, and a versioned lookup contract. A native threat-intel feed into Detect is a proposed integration. |

## What each page is for {#pages}

| Page | Use it to |
|---|---|
| Threat Pulse | See live indicators by type, coverage across Cribl, governance, top events, tags and ATT&CK techniques, and why indicators were held back. With several feeds, All feeds shows them together with their overlap and the indicators several feeds corroborate. Health alerts appear at the top. |
| Guided setup | Create or edit a feed in five steps: products, source, curation, distribution and schedule, review and launch. A new setup can create several feeds at once. |
| Indicators | Browse, filter and inspect every published indicator, hunt for one, remove one from the lookups, or ask Billy about it. The detail panel says where the indicator is live (each Search, Stream and Edge target, or why not) and whether the last retro-hunt saw it in your data. |
| Lookups | Add an indicator for a quick test (with an expiry) and check it in Search, hold indicators back, undo hand edits, manage the absolute exclusion list, and run a full refresh. |
| Distribution | Check what each Search, Stream and Edge target holds and when it was last published. |
| Hunts | Run sweeps and retro-hunts, save them, schedule them with alerts, create a Search dashboard, and send sightings to MISP or a writable TAXII collection. |
| Detect | Check that Detect can use the intel, and copy a rule per OCSF class (network, DNS, HTTP, files, email) tuned to your score and TLP. |
| Pipeline Kit | Generate Stream and Edge pipelines and a hit route for common data shapes, install them in a group after a confirmation, and check which pipelines already use the lookups. |
| Activity | Read every run log and the audit trail of changes. |
| Tutorials | Learn the app hands-on, with saved progress. |
| STIX Lab | Paste or open a STIX bundle and see which lookup rows it gives and why anything is held back. |
| Connections | Add, edit, test and remove sources (MISP, TAXII, STIX bundle URLs, Public threat feeds, demos): URL, credentials, collection, feed choice and the host access entry. |
| Settings | Manage sync profiles, the scheduler, Detect and the detected environment, and factory-reset the app. |

## Managing lookups by hand {#managing-lookups}

The [Lookups](/lookups) page changes what a feed publishes, beyond what its source sends. Changes are stored in the app and applied by every sync, so a refresh from MISP never undoes them.

- **Quick test.** Enter an IP, domain, URL, hash or email address, pick an expiry (1 hour for a quick test, 24 hours, 7 days or never) and select Add and publish. The feed syncs, and the app then checks Search with a read-only query to show whether the value is in \`{{prefix}}_all\`. Open the check in Search, hunt for the value, or ask Billy about it. Added values carry \`misp_source\` "Manual entry (MISP Intel Bridge)" and are never sent back to MISP as sightings. A CIDR range cannot be added by hand, since a lookup matches exact values; to keep a range out of the lookups, add it to the [exclusion list](#exclusions).
- **Remove.** Hold an indicator back even though the source still sends it (a false positive, your own infrastructure). Activity lists it as "Removed by hand in the app". You can also start from an indicator's details on the Indicators page.
- **Undo.** Every hand edit is listed with who made it, when, and when it expires. Undoing one asks you to confirm, then the feed syncs.
- **Full refresh.** Fetches everything again from the source, applies your hand edits and the exclusion list, and replaces every lookup even if nothing changed. Changes you make in MISP (an attribute no longer flagged for detection, a new tag, a deleted event) appear at the next sync or full refresh.

Every change is confirmed first, naming the indicator and the lookups that will be replaced, and recorded in the audit trail. If someone changed the feed's hand edits or the exclusion list since the page loaded (in another tab, or another user), your change is not saved over theirs: the page reloads the current list and asks you to check again. Adding a value that is already listed says so instead.

## Absolute exclusion list {#exclusions}

Values on this list are never published by any feed, whatever MISP, a TAXII collection or a public feed sends, and even if someone adds them by hand. It is stronger than warning lists, which a feed can turn off. For example, add \`8.8.8.8\` so Google Public DNS never appears in a threat lookup.

| Entry | Matches |
|---|---|
| \`8.8.8.8\`, \`2001:4860:4860::8888\` | That address, and URLs whose host is that address. |
| \`10.0.0.0/8\`, \`2001:db8::/32\` | Every address in the range (IPv4 /8 or narrower, IPv6 /16 or narrower). |
| \`example.com\` | That domain only, and URLs and email addresses on it. |
| \`*.example.com\` | The domain and every subdomain, and URLs and email addresses on them. |
| Anything else | That exact URL, email address or file hash. |

The list is shared by all feeds. Each feed applies it at its next sync; use Full refresh to apply it now. Excluded values show in Activity as "On the absolute exclusion list".

## Search lookup storage {#search-storage}

Each feed chooses how Cribl Search stores its lookups (Guided setup › Distribution, under Cribl Search):

- **Memory** (default): loaded whole, fastest for small and medium feeds.
- **Disk**: queried from disk through an index on \`indicator\`, for large feeds. After uploading, the sync waits up to 20 seconds for Search to import and index the lookups and reports any that are still indexing.

A memory lookup converts to disk in place. A disk lookup cannot convert back, so switching a feed to memory deletes and recreates its own Search lookups at the next sync. Stream and Edge lookups are always in memory (Edge does not support disk lookups).

## Lookup schema {#lookup-schema}

Every lookup is a CSV keyed on \`indicator\`, tagged \`misp-intel-schema-v1\`. The full contract (columns, values, matching rules and how versions change) is in \`docs/LOOKUP_SCHEMA.md\` and on the [Detect](/detect) page. Columns: \`indicator\`, \`ioc_type\` (ip, domain, url, hash, email), \`misp_type\`, \`misp_category\`, \`misp_score\` (0–100), \`misp_tlp\`, \`misp_tags\`, \`misp_galaxies\`, \`misp_event\`, \`misp_event_uuid\`, \`misp_attr_uuid\`, \`misp_org\`, \`misp_first_seen\`, \`misp_last_seen\`, \`misp_expires\` and \`misp_source\`. Multi-valued fields are separated by \`|\`.

Composite MISP types are split: \`ip-dst|port\` becomes the IP, \`domain|ip\` becomes both, \`filename|sha256\` becomes the hash. A warning list match on one half of a composite holds back only that half.

Values are written the way events carry them: domains, emails, hashes and IPv6 are lower-cased, domains lose a trailing dot, IPv6 loses its brackets, IPv4-mapped IPv6 (\`::ffff:1.2.3.4\`) becomes the IPv4 address, and a host CIDR (\`/32\`, \`/128\`) becomes the address. Other CIDR ranges are held back with the reason *Pattern or range a lookup cannot express*, since no event field equals a range; use the exclusion list for ranges you want kept out.

Text columns (\`misp_category\`, \`misp_tags\`, \`misp_galaxies\`, \`misp_event\`, \`misp_org\`, \`misp_source\`) that start like a spreadsheet formula (\`=\`, \`+\`, \`-\`, \`@\`) are written with a leading \`'\`, so a downloaded lookup cannot run a formula. Indicators and ids are never changed.

## Confidence score {#scoring}

When MISP returns a decay score, the app uses it. Otherwise the score starts from the event's estimative-language or admiralty-scale tag (or 55), adds 15 for detection attributes, and loses up to 35 points as the indicator ages towards its lifetime. STIX sources start from the STIX confidence; public feeds from the feed's base confidence (see [Public threat feeds](#public-feeds)), or the value the feed reports, such as ThreatFox's confidence level.

### Combined score across feeds {#combined-score}

When several feeds report the same indicator, Threat Pulse › All feeds lists the strongest of them under **Corroborated by several feeds**. The combined score treats the feeds as independent witnesses: it is the chance that not every one of them is wrong, \`1 − (1 − a/100) × (1 − b/100) × …\`. Two feeds at 50 make 75; one feed keeps its own score. Lookups still carry each feed's own score; the combined score is for triage.

## Health alerts {#health-alerts}

Threat Pulse warns, at the top of the page, when:

- a scheduled feed has not synced successfully for more than two intervals and 30 minutes (red after four intervals), or has never synced successfully that long after it was created;
- the last sync withdrew at least half of what was live, and at least 50 indicators. That is expected after tightening the rules, and worth a look otherwise;
- a Search lookup failed to publish, or was still indexing when the run finished.
- a Lake history snapshot failed, or none has run for more than two days although the feed kept syncing (see [Intel history in Lake](#lake-history)).

Each alert links to Activity, where the run log has the details.

## Scheduling {#scheduling}

The app ships two platform schedules: a 15-minute tick that runs each enabled profile when its own schedule (hourly, every 4 hours, daily) is due, and a nightly reconcile at 02:20 UTC that rebuilds every scheduled profile. Each tick starts the feeds that have waited longest first, and leaves a feed for the next tick when less than three minutes of its budget remain, rather than cutting it off mid-run. A daily feed whose sync failed is retried an hour later until it succeeds that day. Hunts run as Cribl Search saved searches, so they keep running without the app open.

## Hunting in Cribl Search {#hunting}

Hunts expand every candidate field into one \`indicator\` column and join it with \`{{prefix}}_all\`, so one query covers IPs, domains, URLs, hashes and emails. This is the shape the Hunts page generates; you can paste it into Search, a dashboard or a saved search.

\`\`\`sample:huntSample search
\`\`\`

Scheduled hunts are created as Cribl Search saved searches with an optional notification (\`hits > 0\`), so they keep running without the app open. They run hourly (at :07), every 4 hours or nightly at 03:35 UTC, over the look-back you pick; the confirmation spells it out, for example "nightly 03:35 UTC over the last 24 hours". Retro-hunts use the same query over a longer window, including Lake datasets.

### Automatic retro-hunt {#retro-hunt}

Fresh intel is most useful against the past: was this new C2 address already talking to us last week? Turn on **Retro-hunt new indicators** in Guided setup › Distribute (Search must be a target). After each sync that adds indicators, the app starts one Search job over the chosen datasets and look-back (up to 365 days) for just the new indicators (highest-scored first, up to the inline limit). The 15-minute scheduler tick collects the result. Threat Pulse shows it: running, failed, no matches, or the matches with Open in Search and Ask Billy. A job still running after six hours is canceled. Optionally, matches are sent as sightings to the source (MISP or a writable TAXII collection), at most 25 per run and never twice for the same indicator and day.

### Intel history in Lake {#lake-history}

Lookups only hold what is live now, so once an indicator expires there is no record that you ever had it. Turn on **Keep a daily history in Lake** in Guided setup › Distribute (Search must be a target) to keep one. The first sync of each UTC day starts a Cribl Search job that reads the feed's \`{{prefix}}_all\` lookup and exports it to a Cribl Lake dataset, one row per live indicator, with \`snapshot_day\`, \`misp_feed\` and \`misp_feed_name\` added. The scheduler tick collects the outcome, and Threat Pulse shows the latest snapshot.

- **The dataset:** \`misp_intel_history\` by default. **Check dataset** looks it up; if it is missing, **Create dataset…** creates it (JSON, 365 days of retention) after a confirmation that names it. The app never changes or deletes it afterwards, and Factory reset keeps it. Several feeds can share one dataset.
- **Asking the history:** an indicator's detail panel and the Threat Pulse card have **Query the history**, which opens this query in Search:

\`\`\`
dataset="misp_intel_history"
| where indicator == "203.0.113.7"
| summarize first_day=min(snapshot_day), last_day=max(snapshot_day), days=dcount(snapshot_day), max_score=max(toint(misp_score)) by indicator, ioc_type, misp_feed_name
\`\`\`

- **Permissions:** Search checks the export-to-Lake permission (\`/m/default_search/search/srr/exportToLake\`) before it writes. The app declares it from 1.11.2; on 1.11.1 the export fails with "Not allowed to export data to lake dataset". A snapshot that fails says why on Threat Pulse, and the next sync tries again.
- **Cost:** about one row per live indicator per day per feed. Lake storage counts against your plan; set the retention on the dataset in Cribl Lake.

No Stream source, route or proxy is involved: Search reads the lookup and writes to Lake itself.

#### Known at the time {#known-at-the-time}

Once a few days of snapshots exist, the **Known at the time** hunt on [Hunts](/hunts) matches past data against the history instead of the live lookup, so indicators that have since expired count too. Each match says what the intel knew when the event happened:

- **Already known:** the indicator was in the intel that day. A detection should have fired; check why it did not.
- **Before the intel:** the event came first, and the intel arrived later. This is what a retro-hunt finds.
- **After withdrawn:** the indicator had already left the intel.

Matching is by UTC day, since snapshots are daily, and uses the first and last day each indicator was in the history (a gap in between still counts as known). A Cribl Search join reads at most 50,000 rows, so the 50,000 highest-scored indicators in the history are compared. Like the other hunts, it can be scheduled as a saved search with a notification.

### Search dashboard {#dashboard}

On [Hunts](/hunts), **Create dashboard** builds a Cribl Search dashboard for the feed over the hunt's datasets and fields: matched events, indicators seen, high-confidence matches and datasets with matches, matches over time by type, top indicators, matches by TLP and by dataset, and ATT&CK techniques. It has a time range picker. The dashboard id is \`misp_intel_<prefix>\`; creating it again replaces it after a confirmation, and changes made to it in Search are lost. Factory reset and Remove demo data delete it.

### Nested fields

Fields can be nested, as in OCSF data, where the destination IP is \`dst_endpoint.ip\`. Type the path with dots or brackets: \`dst_endpoint.ip\`, \`dst_endpoint['ip']\` and \`dst_endpoint["ip"]\` all generate \`dst_endpoint.ip\`. Array items work too (\`answers[0].rdata\`), and a key that is not a plain name keeps the bracket form (\`http['x-forwarded-for']\`). A name such as \`dest-ip\` stays one field. If a field name really contains a dot, write it as \`['a.b']\`. The Pipeline Kit reads the same paths in Stream and Edge.

### Dataset views

Cribl Search Dataset views (Search 4.21.1 and later) are listed next to datasets in the hunt picker. Search does not allow a view and a dataset in the same dataset filter, so the app searches each additional view in its own part of the query and joins the parts with \`union\`. A view keeps its own time range, has no \`_raw\` field, and \`union\` keeps the first 50,000 events of each part. Hunts summarize inside each part, so they stay well under that. The [dashboard](#dashboard) charts matched events, so there each view after the first counts up to 50,000 matched events, and the dashboard notes it. An event is counted once even when several of its fields hold the same indicator.

### Open in Search

Every query the app shows or tests has Open in Search: it opens the query in the Cribl Search UI in a new tab, with the same time range, and runs it there. Use it to refine a hunt, save it, or add it to a dashboard.

## Connect a real MISP {#connect-misp}

1. Create a MISP user for Cribl with read access to the events you want (and sightings permission if you plan to send them). Create an API key for it.
2. Open Connections in the menu, choose Add connection, then MISP (or choose My MISP instance in Guided setup). Enter the HTTPS URL and the key. The key goes to encrypted KV and is never readable by the browser.
3. Copy the External API Access entry shown in the panel. An admin adds it under the app's Settings › External API Access. It allows only \`/servers/getVersion\`, \`/attributes/restSearch\` and \`/sightings/add/\`, and injects the key as the \`Authorization\` header.
4. Test the connection, preview the curation and launch the first sync.

The MISP host must be reachable from Cribl.Cloud over HTTPS. Private IP addresses are blocked by the platform.

## STIX and TAXII {#stix-taxii}

Besides MISP's own API, the app reads STIX 2.0 and 2.1 from TAXII 2.1 and 2.0 collections and from plain STIX bundle URLs. That covers MISP behind a TAXII server, OpenCTI, ISAC and government feeds such as CISA AIS, and commercial intel platforms. Every source goes through the same curation, lookups, hunts, schedules and Detect join.

### Connect a TAXII feed

1. In [Connections](/connections), choose Add connection, then TAXII server. Enter the discovery URL (often \`https://host/taxii2/\`) or an API root, the TAXII version and the sign-in: none, username and password, an API token, or an API key in a named header.
2. Copy the External API Access entry for an admin. It allows only the discovery and API root paths and adds the stored credentials to each request.
3. Choose Save and discover collections, pick the collection, then Save and test connection. The test reads one page and reports what it found.
4. Use the connection in Guided setup under TAXII server or STIX bundle URL. To try it without a server, use the built-in Demo TAXII feed (a paged TAXII 2.1 collection) or the Demo STIX bundle (one bundle file, like a partner publishes). Add them in Connections or pick them in Guided setup.

### How STIX becomes lookup rows

- Indicator patterns are parsed. Equality comparisons on \`ipv4-addr\`, \`ipv6-addr\`, \`domain-name\`, \`url\`, \`file:hashes\` (MD5, SHA-1, SHA-256, SHA-512), \`email-addr\`, \`email-message\` senders and recipients, and \`network-traffic\` destinations become rows. OR and IN give several rows; extra conditions such as a file name or port narrow the match, so the lookup matches slightly wider.
- Held back with the reason *STIX pattern a lookup cannot express*: CIDR ranges (except /32 and /128), LIKE and MATCHES, AND between observations, FOLLOWEDBY, WITHIN, REPEATS, START/STOP, negations, other object types, and non-STIX pattern languages (Sigma, YARA, Snort).
- Observed-data observables are treated like MISP attributes without the IDS flag: kept only when Indicators only is off.
- Reports and groupings act like MISP events: their name, publisher (\`created_by_ref\`), labels and confidence apply to the objects they contain. Relationships to attack patterns, malware, tools, campaigns, intrusion sets and threat actors become galaxies, so ATT&CK ids work in hunts and on Threat Pulse.
- TLP comes from TLP 1.0 or TLP 2.0 markings; unmarked objects count as TLP:GREEN. The STIX confidence is the score basis; \`valid_until\` sets the expiry; revoked objects are dropped. MISP's own STIX export labels (\`misp:type\`, \`misp:category\`, \`misp:to_ids\`) are read back as attribute metadata.
- When a profile has a time window, it is sent to TAXII as \`added_after\`. Paging follows \`next\` (TAXII 2.1), the \`X-TAXII-Date-Added-Last\` header, or Range (TAXII 2.0). As with MISP, a run that cannot read every page leaves the lookups unchanged.

### Sightings, export and sharing

- **Stream hits as sightings** (Guided setup › Distribute, opt-in): the [Pipeline Kit](#pipeline-kit) tags matching events with \`misp_hit\` and \`misp_matches\`, which names the MISP attribute that matched. Send those events to a dataset Search can read (the hit route to a Cribl Lake destination, for example) and pick it here. Every 15-minute scheduler tick searches the time since its last check (minus five minutes for late writes), keeps only attributes still in this feed, and reports up to 25 to the source as sightings, each at most once a day. A failed check is retried from the same start; after a pause it catches up at most 24 hours. Threat Pulse shows the last check and the latest hits found. Public feeds and STIX bundles are read-only, so the setting is off for them.
- Hunt matches from a writable TAXII collection can be sent back as STIX 2.1 sighting objects, created by the identity "Cribl MISP Intel Bridge".
- [Indicators](/indicators) › Export STIX 2.1 downloads the curated set as a bundle: indicator objects with patterns, confidence, valid_until, labels, galaxies, TLP 2.0 markings and a reference to the source. Ids are UUIDv5 from type and value, so re-imports update rather than duplicate. Hashes are named by their MISP type (MD5, SHA-1, SHA-256, SHA-512, SHA3, SSDEEP, TLSH), so a 32-character imphash is never exported as an MD5; hash types STIX has no name for (imphash, pehash …) are left out.
- A profile can also share its curated set to a writable TAXII 2.1 collection on every sync (Distribute › Share to a TAXII collection), with its own TLP ceiling.
- [STIX Lab](/stix-lab) shows what any bundle or envelope would produce, in your browser, before you connect a feed.

MISP's REST API remains the richest source: server-side warning lists, decay scores and sightings into MISP's own scoring. Prefer it when you run MISP; use TAXII for everything else.

## Using MISP intel in Cribl Detect {#detect}

Cribl Detect rules are KQL over Cribl Search, so a rule can use the published lookups today. The [Detect](/detect) page does the work:

- **Check readiness** runs read-only searches: Detect is present, the Search lookups exist and carry the current schema tag (a full refresh re-tags older ones), a published indicator actually matches, and your datasets have the fields each rule reads in the last 24 hours.
- **Rule templates**, one per OCSF class: network connections (\`dst_endpoint.ip\`, \`src_endpoint.ip\`), DNS queries (\`query.hostname\`), HTTP URLs and hosts, file hashes and email senders. Each applies your minimum score and TLP ceiling, sets severity from \`misp_score\` (85 and up is high) and projects the matched indicator with its event, tags and ATT&CK. Copy a rule, open it in Search, or tune it with Billy.
- **Lookup contract**: the columns a rule can rely on, versioned so a change never breaks a rule silently.

A rule by hand looks like this: Join on the field that holds the indicator, then use \`misp_score\` for severity and \`misp_tlp\` to keep restricted intel out of widely shared alerts.

\`\`\`sample:detectSample search
\`\`\`

Use the per-type lookups (\`{{prefix}}_ip\`, \`{{prefix}}_domain\`, \`{{prefix}}_url\`, \`{{prefix}}_hash\`, \`{{prefix}}_email\`) when the rule knows the field type, and \`{{prefix}}_all\` when it does not. A native threat-intel feed into Detect is a proposed integration; the lookups work without it.

## Pipeline Kit {#pipeline-kit}

The [Pipeline Kit](/pipeline-kit) generates a Stream or Edge pipeline that looks up each mapped field in the per-type lookups and adds \`misp_hit\`, \`misp_score\` and \`misp_matches\` to events that match. Pick how it runs:

- **Hit route** (default): a route at the top of the routes table runs the pipeline on a copy of each event and sends only the matches to a destination (your SIEM). It is not final, so every event also continues down your existing routes unchanged, and hits are kept even when later routes sample or drop.
- **Pre-processing**: attach the pipeline to a source; every event is enriched when it matches, nothing is dropped, and no route is created.

**Install…** creates the pipeline in a Worker Group or Fleet (or replaces it, if one with that id exists) and adds the hit route at the top, or replaces only the app's own route with the same id. The confirmation names both and says whether either is replaced; no other route is edited or moved. Nothing is live until committed and deployed: the files are listed in the app's review, unless someone else already had uncommitted changes in them, in which case you commit those in Stream yourself. Or copy the JSON and import it by hand.

**Check coverage** is read-only: for each Stream group and Edge Fleet the feed publishes to, it lists the pipelines whose Lookup functions read the feed's lookups and the routes that run them, and the lookups no pipeline reads.

## Ask Billy {#billy}

Ask Billy opens a new Billy investigation in Cribl Search, in a new tab, already briefed on this app: your feeds and lookup names, the columns, how to join them, and what manual entries and the exclusion list mean. Billy then answers with its own Search tools, over the data you can read. Find it on Threat Pulse (sweep my data, explain the intel, draft a Detect rule, build dashboard panels), on Hunts (explain this hunt), and on an indicator (investigate it).

Billy reads; it does not change the app. Syncs, hand edits and the exclusion list are made in the app. Cribl lets only Cribl-built Apps share page context with the Billy sidebar, so this app hands Billy its context in the opening prompt instead.

## Under the covers {#under-the-covers}

The app has three parts, all inside your Cribl deployment.

- **The UI** runs in a sandboxed frame in Cribl. It calls the Cribl API through the platform, which adds your session and checks the app's declared permissions. It keeps nothing in the browser.
- **Backend functions** run on Cribl-managed compute: \`sync\` (fetch, curate, publish; also the scheduler), \`preview\` (a dry run that publishes nothing), \`test-source\` (checks a connection) and \`sightings\` (reports hits back to MISP or TAXII), plus an upgrade hook that migrates saved feeds once per upgrade. Calls to MISP, TAXII servers and public feeds leave through the app's proxy, only to hosts an admin allowed in External API Access, with credentials injected from encrypted storage.
- **The app's key-value store** holds all state: connections and feeds (\`cfg/sources\`, \`cfg/profiles\`), saved hunts, hand edits per feed ( \`cfg/edits/<feed>\`), the exclusion list (\`cfg/exclusions\`), each feed's last state and indicator snapshot, its latest retro-hunt (\`retro/<feed>\`), Lake history snapshot (\`history/<feed>\`) and Stream hits check (\`streamhits/<feed>\`), run records, the audit trail, the storage format version (\`meta/schema\`), and lookups or Pipeline Kit files waiting to deploy. Secrets are encrypted and write-only.

One sync of a feed, step by step:

1. Take a short lease on the feed, so two runs never overlap (a second run is skipped and says why).
2. Fetch every page or file the feed selects, with one fixed cutoff for the whole run. Any failed page stops the run before anything is replaced.
3. Normalize everything to one attribute shape and curate it: each held-back value gets a reason.
4. Apply the feed's hand edits (dropping expired additions), then the absolute exclusion list.
5. Hash the result and compare it with the last run. If neither the indicators nor the targets changed, nothing is published (a full refresh publishes anyway).
6. Upload each lookup and create or replace it: Search lookups are live at once (disk lookups after indexing); Stream and Edge lookups are saved and, if you turned it on, committed and deployed with only the app's own files, and only when the group has no undeployed changes by others.
7. If the run added indicators and retro-hunt is on, start one Search job for just those (collected by the next scheduler tick).
8. Save the run record, the feed state, the indicator snapshot and any lookups waiting to deploy in one write, delete the record of the run that left the 60-run history, then release the lease.

Every 15 minutes the scheduler runs each feed whose schedule is due, and at 02:20 UTC a nightly reconcile rebuilds every scheduled feed. Hunts you schedule become Cribl Search saved searches, so they run without the app open. Deletions (removing a feed, demo data or everything) always ask first and name what goes.

## Security and permissions {#security}

- The app calls only the Cribl API paths it declares (groups, lookups, pipelines and routes, version status, diff, commit and deploy, search jobs, saved searches, dashboards and notifications, listing and creating Lake datasets, and Search's export-to-Lake check), so it works with Strict mode on or off.
- Every write that replaces something (lookups, saved searches, sightings, deletes) asks for confirmation and names what will change.
- Every change made through the app is recorded in the audit trail on the Activity page, under the signed-in Cribl user. Entries cannot be deleted one by one; clearing the trail leaves a record of who cleared it. The trail lives in the app's KV store, so for a tamper-proof record use Cribl's own audit logs.

## Frequently asked questions {#faq}

Do I need Cribl Detect?
: No. Search alone gives hunts, scheduled alerts and sightings. Stream and Edge add in-flight enrichment. Detect can use the same lookups.

Does Demo MISP send data anywhere?
: No. Demo MISP, the Demo TAXII feed and the Demo STIX bundle are built into the app and need no network access.

Do I need a MISP server for real data?
: No. [Public threat feeds](#public-feeds) reads CIRCL OSINT, abuse.ch, OpenPhish, Emerging Threats and other open feeds directly. A TAXII server or STIX bundle URL from a partner works too. Your own MISP adds your private events, sightings and decay scores.

Can I use MISP, TAXII and STIX together?
: Yes. Each source is its own feed with its own lookups. Set them up together in Guided setup and compare them on Threat Pulse › All feeds.

Why do the demo feeds share so many indicators?
: They describe the same campaigns, as real sources often do. The STIX bundle carries about two thirds of the indicators, so the overlap view has something to show.

How do I install a specific version?
: Download that version's .tgz from the Releases page and import it. Import from Git installs the latest release.

What happens to an indicator removed from MISP?
: Each run rebuilds the full set, so withdrawn and expired indicators disappear from every lookup on the next run.

Can Edge hold less than Search?
: Yes. Each target kind has its own TLP ceiling, set in Guided setup.

How do I clean up the demo data before going live?
: Use Remove demo data in the Demo intel is active banner (or Settings › Demo data), switch each demo feed to the live source in Guided setup, or use Settings › Factory reset to remove everything the app created. See [Moving from demo to live](#starting-over).

How do I make sure a value is never in a threat lookup?
: Add it to the [absolute exclusion list](#exclusions) on the Lookups page, for example \`8.8.8.8\` or \`*.example.com\`. No feed publishes it again.

I fixed an indicator in MISP. When does Cribl see it?
: At the next sync of the feed, or now with Lookups › Full refresh. Your hand edits and the exclusion list are applied again on top.

Can I test a lookup with an IP of my own?
: Yes. On the Lookups page, add it with a 1-hour expiry, and the app publishes it and checks Search for you. It drops out at the first sync after it expires.

What are the runs/… entries in the app's data, and do they clean themselves up?
: Each is the full record of one sync (its log, counts and per-lookup results), which Activity opens. The app keeps the last 60: each run deletes the record it pushes out of the history, and the scheduler removes older leftovers, 25 every 15 minutes, until only those 60 remain. A record less than a day old is never removed, so a run that just finished never loses its record. You can also delete records yourself in Activity.

What if a sync fails halfway?
: Nothing is replaced. The previous lookups stay in place and the run log in Activity shows what failed.

Where is my progress and configuration stored?
: In the app's own key-value store in Cribl. MISP keys, TAXII credentials and the abuse.ch Auth-Key are encrypted and write-only.

## Troubleshooting {#troubleshooting}

- **403 from MISP:** key wrong or expired, IP allowlist on the MISP side, or the user lacks access.
- **Could not reach MISP:** the host is not in External API Access, uses a private IP, or is not reachable from Cribl.Cloud.
- **A public feed fails:** the run log names it. Untick it in Connections and sync again. A 401 or \`unknown_auth_key\` from an abuse.ch feed means the Auth-Key is missing or wrong.
- **Lookup missing in a hunt:** run a sync first; hunts read \`<prefix>_all\` in default_search.
- **Run failed:** the previous lookups stay in place. Open Activity for the run log.
- **Preview or Test connection says the server took too long:** both answer within 50 seconds with the reason. Retry, or set a shorter time window on the feed; a scheduled sync has a longer budget and pages on its own.
- **A public feed returned an empty response or a web page:** the feed host is down or showing a maintenance page. The run fails for that reason and the lookups stay as they were; the next sync tries again.
- **The Lookups page reloaded and asked you to check again:** someone changed the hand edits or exclusion list since you opened it. Review the current list and make your change again.
- **Is this indicator live in my pipelines?** Open it on Indicators. Where it is live lists each target: live, waiting for deploy, live only if within the group's row cap, or not sent (with the reason: type limit or TLP ceiling).
- **Stream or Edge pipelines do not see new indicators:** the lookups are saved but not deployed. Open Review and deploy from the banner or Distribution. A disabled deploy button means the group has commits by others that were never deployed: confirm them, or use Commit only and let their owner deploy.

## Glossary {#glossary}

Indicator (IOC)
: An IP, domain, URL, file hash or email address that a source associates with malicious activity.

Feed (profile)
: A saved sync: which source (MISP, TAXII, STIX or Public threat feeds), which curation rules, which targets and how often. Each feed has its own lookup prefix.

Curation
: The rules that decide what is published and what is held back, each with a visible reason.

TLP
: Traffic Light Protocol: how widely an indicator may be shared. The app enforces a ceiling per target.

Sighting
: A report back to MISP, or a STIX sighting object in a TAXII collection, that an indicator was seen in your data.

Public threat feeds
: Open intel published on the internet (CIRCL OSINT, abuse.ch, OpenPhish …) that the app reads directly, without a MISP server.

STIX / TAXII
: STIX is the standard format for threat intelligence objects; TAXII is the standard API that serves them in collections.

Warning list
: MISP lists of known-benign values (public DNS, CDNs, top sites). Matches are held back.

Hand edit
: An indicator added to or removed from one feed's lookups on the Lookups page. Every sync applies it again; additions can expire.

Absolute exclusion list
: Values that no feed ever publishes, whatever the sources send. Shared by all feeds.

Dataset view
: A saved Cribl Search query that you can search like a dataset. Hunts can include views.
`,m=i();function h(e,t){return e.map((e,n)=>{switch(e.t){case`text`:return(0,m.jsx)(f.Fragment,{children:e.v},n);case`code`:return(0,m.jsx)(`code`,{children:e.v.replace(/\{\{([\w-]+)\}\}/g,(e,n)=>t.vars?.[n]??`{{${n}}}`)},n);case`var`:return(0,m.jsx)(f.Fragment,{children:t.vars?.[e.name]??`{{${e.name}}}`},n);case`strong`:return(0,m.jsx)(`strong`,{children:h(e.c,t)},n);case`em`:return(0,m.jsx)(`em`,{children:h(e.c,t)},n);case`link`:return e.href.startsWith(`/`)||e.href.startsWith(`#`)?(0,m.jsx)(`a`,{href:e.href.startsWith(`/`)?`${window.CRIBL_BASE_PATH??``}${e.href}`:`${window.location.pathname}${e.href}`,onClick:n=>{!t.onLink||n.metaKey||n.ctrlKey||n.shiftKey||n.altKey||n.button!==0||(n.preventDefault(),t.onLink(e.href))},children:h(e.c,t)},n):(0,m.jsx)(`a`,{href:e.href,target:`_blank`,rel:`noopener noreferrer`,children:h(e.c,t)},n)}})}function g(e,t,n){switch(e.t){case`heading`:{if(e.level===1&&n.skipH1)return null;let r=`h${e.level}`;return(0,m.jsx)(r,{id:e.id,children:h(e.c,n)},t)}case`p`:return(0,m.jsx)(`p`,{children:h(e.c,n)},t);case`list`:{let r=e.ordered?`ol`:`ul`;return(0,m.jsx)(r,{children:e.items.map((e,t)=>(0,m.jsxs)(`li`,{children:[h(e.text,n),e.children.map((e,t)=>g(e,t,n))]},t))},t)}case`table`:return(0,m.jsxs)(`table`,{children:[(0,m.jsx)(`thead`,{children:(0,m.jsx)(`tr`,{children:e.head.map((e,t)=>(0,m.jsx)(`th`,{children:h(e,n)},t))})}),(0,m.jsx)(`tbody`,{children:e.rows.map((e,t)=>(0,m.jsx)(`tr`,{children:e.map((e,t)=>(0,m.jsx)(`td`,{children:h(e,n)},t))},t))})]},t);case`dl`:return(0,m.jsx)(`dl`,{children:e.items.map((e,t)=>(0,m.jsxs)(f.Fragment,{children:[(0,m.jsx)(`dt`,{children:h(e.term,n)}),e.defs.map((e,t)=>(0,m.jsx)(`dd`,{children:h(e,n)},t))]},t))},t);case`code`:{let[r,...i]=e.info.split(/\s+/),a=((r.startsWith(`sample:`)?n.samples?.[r.slice(7)]:void 0)??e.code).replace(/\{\{([\w-]+)\}\}/g,(e,t)=>n.vars?.[t]??`{{${t}}}`);return(0,m.jsx)(`div`,{className:o,children:(0,m.jsx)(c,{code:a,lineNumbers:!0,label:`Copy sample`,search:i.includes(`search`)||r===`kql`})},t)}case`directive`:return(0,m.jsx)(f.Fragment,{children:n.directives?.[e.name]??null},t)}}function _(e){return(0,m.jsx)(m.Fragment,{children:e.blocks.map((t,n)=>g(t,n,e))})}var v=/^(\s*)([-*]|\d+\.)\s+(.*)$/;function y(e){let t=[],n=``,r=()=>{n&&t.push({t:`text`,v:n}),n=``};for(let i=0;i<e.length;){let a=e.slice(i),o;a[0]===`\\`&&a.length>1?(n+=a[1],i+=2):(o=/^`([^`]+)`/.exec(a))?(r(),t.push({t:`code`,v:o[1]}),i+=o[0].length):(o=/^\{\{([\w-]+)\}\}/.exec(a))?(r(),t.push({t:`var`,name:o[1]}),i+=o[0].length):(o=/^\*\*(.+?)\*\*/.exec(a))?(r(),t.push({t:`strong`,c:y(o[1])}),i+=o[0].length):(o=/^\*([^*\s][^*]*?)\*/.exec(a))?(r(),t.push({t:`em`,c:y(o[1])}),i+=o[0].length):(o=/^\[([^\]]+)\]\(([^)\s]+)\)/.exec(a))?(r(),t.push({t:`link`,href:o[2],c:y(o[1])}),i+=o[0].length):(n+=a[0],i+=1)}return r(),t}function b(e){return e.map(e=>e.t===`text`||e.t===`code`?e.v:e.t===`var`?`{{${e.name}}}`:b(e.c)).join(``)}function x(e){let t=[],n=``,r=e.trim().replace(/^\|/,``).replace(/\|$/,``);for(let e=0;e<r.length;e++)r[e]===`\\`&&r[e+1]===`|`?(n+=`\\|`,e++):r[e]===`|`?(t.push(n.trim()),n=``):n+=r[e];return t.push(n.trim()),t}function S(e,t,n){let r=v.exec(e[t]),i=/\d/.test(r[2]),a=[],o=t;for(;o<e.length;){let t=v.exec(e[o]);if(!t||t[1].length!==n||/\d/.test(t[2])!==i)break;let r={text:y(t[3]),children:[]},s=n+t[2].length+1;o++;let c=[];for(;o<e.length&&e[o].trim()&&(e[o].length-e[o].trimStart().length>=s||(v.exec(e[o])?.[1].length??-1)>n);)c.push(e[o++]);if(c.length){let e=Math.min(...c.map(e=>e.length-e.trimStart().length));r.children=C(c.map(t=>t.slice(e)))}a.push(r),o<e.length&&!e[o].trim()&&v.exec(e[o+1]??``)?.[1].length===n&&o++}return{block:{t:`list`,ordered:i,items:a},next:o}}function C(e){let t=[],n=0;for(;n<e.length;){let r=e[n];if(!r.trim()){n++;continue}let i;if(i=/^(#{1,4})\s+(.*?)(?:\s+\{#([\w-]+)\})?\s*$/.exec(r)){let e=y(i[2]);t.push({t:`heading`,level:i[1].length,id:i[3],c:e,text:b(e)}),n++}else if(i=/^```(.*)$/.exec(r)){let r=[];for(n++;n<e.length&&!e[n].startsWith("```");)r.push(e[n++]);n++,t.push({t:`code`,info:i[1].trim(),code:r.join(`
`)})}else if(i=/^\{\{([\w-]+)\}\}\s*$/.exec(r))t.push({t:`directive`,name:i[1]}),n++;else if(v.test(r)){let i=S(e,n,v.exec(r)[1].length);t.push(i.block),n=i.next}else if(r.trim().startsWith(`|`)&&/^\s*\|?\s*:?-{3,}/.test(e[n+1]??``)){let i=x(r).map(y);n+=2;let a=[];for(;n<e.length&&e[n].trim().startsWith(`|`);)a.push(x(e[n++]).map(y));t.push({t:`table`,head:i,rows:a})}else if(e[n+1]?.startsWith(`: `)){let r=[];for(;n<e.length&&e[n+1]?.startsWith(`: `);){let t=y(e[n]),i=[];for(n++;n<e.length&&e[n].startsWith(`: `);)i.push(y(e[n++].slice(2)));for(r.push({term:t,defs:i});n<e.length&&!e[n].trim();)n++}t.push({t:`dl`,items:r})}else{let r=[];for(;n<e.length&&e[n].trim()&&!/^(#{1,4}\s|```|\s*([-*]|\d+\.)\s)/.test(e[n])&&!e[n+1]?.startsWith(`: `);)r.push(e[n++].trim());r.length||r.push(e[n++].trim()),t.push({t:`p`,c:y(r.join(` `))})}}return t}function w(e){return C(e.replace(/\r\n/g,`
`).split(`
`))}var T={huntSample:`dataset in ("firewall", "dns")
| extend _misp_cands=pack_array(tostring(src_ip), tostring(dest_ip), tostring(query))
| mv-expand indicator=_misp_cands
| extend indicator=tostring(indicator)
| where isnotempty(indicator)
| lookup {{prefix}}_all on indicator
| where isnotempty(misp_attr_uuid)
| summarize hits=count(), last_hit=max(_time) by indicator, ioc_type, misp_event, misp_score, misp_tlp
| sort by hits desc`,detectSample:`dataset="firewall"
| extend indicator=tostring(dest_ip)
| lookup {{prefix}}_ip on indicator
| where isnotempty(misp_attr_uuid) and misp_score >= 70
| where misp_tlp in ("clear", "green")
| project _time, src_ip, dest_ip, misp_event, misp_score, misp_tags`};function E(){return(0,m.jsxs)(`table`,{children:[(0,m.jsx)(`thead`,{children:(0,m.jsxs)(`tr`,{children:[(0,m.jsx)(`th`,{children:`Feed`}),(0,m.jsx)(`th`,{children:`What it holds`}),(0,m.jsx)(`th`,{children:`Base confidence`}),(0,m.jsx)(`th`,{children:`Key`})]})}),(0,m.jsx)(`tbody`,{children:d.map(e=>(0,m.jsxs)(`tr`,{children:[(0,m.jsxs)(`td`,{children:[(0,m.jsx)(`a`,{href:e.homepage,target:`_blank`,rel:`noreferrer`,children:e.name}),e.recommended?` (recommended)`:``]}),(0,m.jsx)(`td`,{children:`${e.about}. ${e.size}.`}),(0,m.jsx)(`td`,{children:e.confidence}),(0,m.jsx)(`td`,{children:e.needsKey?`Free abuse.ch Auth-Key`:`None`})]},e.id))})]})}function D(){let e=(0,f.useRef)(null),{hash:t}=n(),i=r(),{openWelcome:o}=u(),c=l().profiles[0]?.prefix??`misp`,d=(0,f.useMemo)(()=>w(p),[]);return(0,f.useEffect)(()=>{t&&window.setTimeout(()=>document.getElementById(t.slice(1))?.scrollIntoView({behavior:`smooth`,block:`start`}),50)},[t]),(0,m.jsxs)(`div`,{className:`docs-page`,children:[(0,m.jsx)(`div`,{className:`docs-page__reading`,children:(0,m.jsx)(s,{ref:e,children:(0,m.jsx)(_,{blocks:d,vars:{prefix:c},samples:T,directives:{"feed-table":(0,m.jsx)(E,{})},onLink:e=>{e===`#tour`?o():e.startsWith(`#`)?(document.getElementById(e.slice(1))?.scrollIntoView({behavior:`smooth`,block:`start`}),i({hash:e},{replace:!0})):i(e)}})})}),(0,m.jsx)(`div`,{className:`docs-page__toc`,children:(0,m.jsx)(`div`,{className:`toc-sticky`,children:(0,m.jsx)(a,{contentRef:e,startingLevel:2,endingLevel:2})})})]})}export{D as default};