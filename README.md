# MISP Intel Bridge for Cribl (app releases)

This repository holds the **installable Cribl App** only. Each version is a `.tgz` file attached to a [release](../../releases). The source code is developed in a separate repository.

MISP Intel Bridge brings curated threat intelligence from **MISP** and **STIX/TAXII** feeds into Cribl as lookups for Search, Stream and Edge, with hunts, sightings and optional Detect integration. It ships with built-in demo feeds, so you can try it with no network access.

## Install

1. Open the [latest release](../../releases/latest) and download `misp-intel-bridge-<version>.tgz`.
2. In Cribl, go to **Apps**, choose **Add App → Import from file**, and select the `.tgz`.
3. Open **MISP Intel Bridge** and follow **Guided setup**. Start with **Demo MISP** or **Demo TAXII feed** to see it work right away.

To upgrade, import the newer `.tgz` the same way. Your profiles, connections and run history are kept.

## Connecting a real MISP or TAXII server

The app reaches external servers through the Cribl proxy. After you add a connection, the app shows the exact **External API Access** entry an admin needs to authorize the host once. API keys and passwords are stored encrypted in the app's KV store and never shown again.

## Versions

See [CHANGELOG.md](CHANGELOG.md) and the [releases](../../releases) page.
