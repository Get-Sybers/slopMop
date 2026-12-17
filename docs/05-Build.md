# Build

How the binary is built from source, and what a release carries.

## 1. From source

The module needs Go 1.27.5; the `go` command fetches that toolchain when the installed one is older.

```sh
make build      # writes bin/slopmop
make conform    # the gate CI runs
```

The gate is described in [Conformance](04-Conformance.md).

## 2. A released binary

Each GitHub release carries a Windows x64 binary, `slopmop-<version>-windows-amd64.exe`, and its
SHA-256. The binary is not code-signed. A release after 0.6.2 carries an attestation of its
provenance, and its stamp names its version and its commit:

```sh
gh attestation verify slopmop-<version>-windows-amd64.exe -R Get-Sybers/slopMop
go version -m slopmop-<version>-windows-amd64.exe
```

How a release is built and published is in section 8 of [Conformance](04-Conformance.md).
