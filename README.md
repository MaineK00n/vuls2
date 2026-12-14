# vuls2

vuls2 builds the vulnerability DB (`vuls.db`) from the data that [vuls-data-update](https://github.com/MaineK00n/vuls-data-update) extracts, and detects vulnerabilities in scan results with it. [future-architect/vuls](https://github.com/future-architect/vuls) uses it as a library for detection, and this repository also provides it as a command, `vuls`.

> [!WARNING]
> vuls2 is under active development: its commands, flags, result format and DB schema can change without notice. For a stable scanner, use a release of [future-architect/vuls](https://github.com/future-architect/vuls).

## Install

The command is named `vuls`, like the one future-architect/vuls installs. If you installed future-architect/vuls with `go install`, the command below replaces it: put `GOBIN="$HOME/vuls2/bin"` (or another directory) in front of `go install` to keep both.

```console
$ go install github.com/MaineK00n/vuls2/cmd/vuls@nightly
$ vuls version
```

- Install from the `nightly` branch, as above. `@latest` resolves to `v0.0.1-alpha`, a tag from 2024.
- It needs the Go version that [go.mod](go.mod) names. If your Go is older but at least 1.21, `GOTOOLCHAIN=auto` lets `go install` download that version.

In the rest of this README, `vuls` is the command of vuls2.

## Fetch the DB

```console
$ vuls db fetch
```

This downloads `ghcr.io/vulsio/vuls-nightly-db:nightly` to `vuls.db` in the `vuls` directory of your user cache directory (`~/.cache/vuls` on Linux). `--repository` and `--dbpath` change them; if you change the path, give the same `--dbpath` to the commands that read the DB, such as `vuls detect` and `vuls db search`. That DB is built from the `nightly` branches of the data, while future-architect/vuls uses the DB tagged with the schema version (`:0`), built from the `main` branches. [vulsio/vuls-nightly-db](https://github.com/vulsio/vuls-nightly-db) describes the DBs and how they are built.

`vuls detect` stops with an error when the DB's schema version is not the one the binary expects, so fetch the DB again after you update vuls2.

## Detect

vuls2 does not scan hosts itself: it detects vulnerabilities in the scan results of future-architect/vuls.

1. Scan with future-architect/vuls. It writes each server's result to `results/<timestamp>/<server>.json`.
2. Translate the results into vuls2 scan results. This first deletes `--results-dir` (default: `results` in the same `vuls` cache directory) and everything in it, so keep the results of future-architect/vuls outside it:

   ```console
   $ vuls scan /path/to/results
   ```

   It then writes `<UUID>/<timestamp>/scan.json` there for each server.

3. Detect, with the same `--results-dir` if you changed it:

   ```console
   $ vuls detect
   ```

   For every server in `--results-dir`, or only for the UUIDs given as arguments, this reads the latest `scan.json` and writes `detect.json` next to it.

`vuls detect` stops with an error on two kinds of scan results: those of Windows hosts, whose family `windows` vuls2 does not take, and those of hosts with `cpeNames`, which future-architect/vuls stores as CPE 2.2 URIs (`cpe:/...`) while `vuls detect` takes only CPE 2.3 formatted strings. Report those with future-architect/vuls.

## Search the DB

```console
$ vuls db search vulnerability CVE-2016-6352
$ vuls db search package redhat:9 kernel
$ vuls db search datasources
```

`vuls db search --help` lists the other searches.

## Build a DB

`vuls db build` builds a DB from a lock file, which lists every data source and where its data comes from:

```console
$ vuls db build db-nightly.lock.json --dbpath ./vuls.db
```

`vuls db build --help` describes the lock format, and `vuls db lock` reads and changes a lock. The locks of the published DBs are in [vulsio/vuls-nightly-db](https://github.com/vulsio/vuls-nightly-db).

## Compare

- `vuls diff db <baseline-db> <target-db>` compares the detection data of two DBs.
- `vuls diff detection` runs `report` of two future-architect/vuls binaries, each with its own vuls2 DB, on a directory of future-architect/vuls scan results (`*.json` directly in it), and compares the results.

## License

[Apache License 2.0](LICENSE)
