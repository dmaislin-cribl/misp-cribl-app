# Installing MISP Intel Bridge

This repository is the installable app: the repository root is the unpacked app package (`package.json`, `default/`, `static/`).

## Option 1: import from Git
In Cribl, open **Apps**, choose to add an app from Git, and enter this repository's URL. If the repository is private, Cribl needs credentials that can read it.

## Option 2: import the package file
Download `misp-intel-bridge-<version>.tgz` from the [latest release](../../releases/latest) and import it in Cribl under **Apps**.

To upgrade, import the newer version the same way. Profiles, connections and run history are kept.

The source code is developed in a separate repository. Do not edit the files here by hand; each release replaces them.
