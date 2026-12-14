# vuls2

vuls2 builds the vulnerability DB (`vuls.db`) from the data that [vuls-data-update](https://github.com/MaineK00n/vuls-data-update) extracts, and detects vulnerabilities in scan results with it. [future-architect/vuls](https://github.com/future-architect/vuls) uses it as a library for detection, and this repository also provides it as a command, `vuls`.

> [!WARNING]
> vuls2 is under active development: its commands, flags, result format and DB schema can change without notice. For a stable scanner, use a release of [future-architect/vuls](https://github.com/future-architect/vuls).

## Install

The command is named `vuls`, like the one future-architect/vuls installs. If you installed future-architect/vuls with `go install`, install vuls2 into a directory of its own, so that it does not replace that one, and run it by its path:

```console
$ GOBIN="$HOME/vuls2/bin" go install github.com/MaineK00n/vuls2/cmd/vuls@nightly
$ "$HOME/vuls2/bin/vuls" version
```

Otherwise:

```console
$ go install github.com/MaineK00n/vuls2/cmd/vuls@nightly
$ vuls version
```

- Install from the `nightly` branch, as above. `@latest` resolves to `v0.0.1-alpha`, a tag from 2024.
- It needs the Go version that [go.mod](go.mod) names. If your Go is older but at least 1.21, `GOTOOLCHAIN=auto` lets `go install` download that version.

In the rest of this README, `vuls` is the command of vuls2. If you installed it as in the first example, run it by its path.

## Fetch the DB

```console
$ vuls db fetch
```

This downloads `ghcr.io/vulsio/vuls-nightly-db:nightly` to `vuls.db` in the `vuls` directory of your user cache directory (`~/.cache/vuls` on Linux). `--repository` and `--dbpath` change them; if you change the path, give the same `--dbpath` to the commands that read the DB, such as `vuls detect` and `vuls db search`. That DB is built from the `nightly` branches of the data, while future-architect/vuls uses the DB tagged with the schema version (`:0`), built from the `main` branches. [vulsio/vuls-nightly-db](https://github.com/vulsio/vuls-nightly-db) describes the DBs and how they are built.

`vuls detect` stops with an error when the DB's schema version is not the one the binary expects, so fetch the DB again after you update vuls2.

## Detect

vuls2 does not scan hosts itself: `vuls scan` translates the scan results of future-architect/vuls, and `vuls detect` detects vulnerabilities in them. This path covers OS packages, with the limits below. For scan results it cannot take, use `report` of future-architect/vuls, which runs vuls2 as a library.

1. Scan with future-architect/vuls. It writes each server's result to `results/<timestamp>/<server>.json`.
2. Translate the results into vuls2 scan results. `vuls scan` first deletes `--results-dir` and everything in it, before it reads anything, so give it a new directory, or one you can empty, that does not hold the future-architect/vuls results:

   ```console
   $ vuls scan /path/to/results --results-dir /path/to/vuls2-results
   ```

   It then writes `<UUID>/<timestamp>/scan.json` there for each server. Without `--results-dir`, it uses `results` in the `vuls` cache directory, or `./results` if there is no user cache directory (on Linux, when neither `HOME` nor `XDG_CACHE_HOME` is set). future-architect/vuls writes to `./results` by default, so keep `--results-dir` explicit.

3. Detect:

   ```console
   $ vuls detect --results-dir /path/to/vuls2-results
   ```

   For every server in `--results-dir`, or only for the UUIDs given as arguments, this reads the latest `scan.json` and writes `detect.json` next to it.

Limits of this path:

- `vuls scan` carries over the family, release, running kernel and OS packages of each scan result, and the `cpeNames` configured for its server (not those of a container), and nothing else: application libraries, for example, get no findings.
- Give `vuls scan` only the results of successful scans. It reads every `*.json` under the directory, so report files such as `*_cyclonedx.json` stop `vuls detect`. It also ignores the `errors` that future-architect/vuls records for a failed scan, and `vuls detect` reads the latest scan of each server, so a failed scan can give a `detect.json` without findings.
- `vuls scan` copies the family and release as future-architect/vuls wrote them. `vuls detect` stops with an error on a family or release that vuls2 names differently, such as `windows`, `macos`, `raspbian`, `suse.linux.enterprise.server` or openSUSE Tumbleweed (family `opensuse`, release `tumbleweed`), and on one that the DB has no data for, such as `freebsd` in the nightly DB.
- future-architect/vuls stores `cpeNames` as CPE 2.2 URIs (`cpe:/...`), even those configured as CPE 2.3 strings, and `vuls detect` stops with an error on them, as it takes only CPE 2.3 formatted strings. A server with `cpeNames` gets no `detect.json`, not even for its OS packages.
- When `vuls detect` stops on one server, the servers after it get no `detect.json`.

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

`vuls db build --help` describes the lock format, and `vuls db lock` reads and changes a lock. A `dotgit` source needs `git` on `PATH`, and the build runs `git` on the dotgits it pulls, so build only from a lock you trust, whose `dotgit` repositories come from publishers you trust. The locks of the published DBs are in [vulsio/vuls-nightly-db](https://github.com/vulsio/vuls-nightly-db).

## Compare

- `vuls diff db <baseline-db> <target-db>` compares the detection data of two DBs.
- `vuls diff detection` runs `report` of two future-architect/vuls binaries, each with its own vuls2 DB, on a directory of future-architect/vuls scan results (`*.json` directly in it, under the names future-architect/vuls gave them), and compares the CVEs that each vuls2 data source gives. It stops on a CVE that `report` attributes to no vuls2 data source, such as one found in application libraries.

## License

[Apache License 2.0](LICENSE)
