# Changelog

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
