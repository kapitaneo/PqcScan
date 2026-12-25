# PqcScan: notes for Claude Code

PqcScan is a .NET 10 CLI built on Roslyn. It finds quantum-vulnerable cryptography in C#, JSON, certificate and
key files, and signing/build scripts, and writes a console report, a CycloneDX 1.6 CBOM and SARIF 2.1.0.
This repository is public: never mention an employer, a work project, its paths or its findings.

## Where things are

- `src/Catalog.cs`: rule data (types, methods, OIDs, aliases, patterns, advice). New detections are data here first.
- `src/Scanner.cs` (C#, JSON), `CertificateScanner.cs`, `ScriptScanner.cs` + `ScriptSecrets.cs`, `TlsConfigScanner.cs`.
- `src/ConsoleReport.cs`, `CbomWriter.cs`, `SarifWriter.cs`, `Profiles.cs` (nist, cnsa2).
- `tests/PqcScan.Tests`: helpers in `TestSupport.cs` (`ScanCode`, `TempDir`, `MatchesSnapshot`).
- `samples/Demo`: seeded demo project; its output is snapshot-tested in both profiles.

## Commands

- Build: `dotnet build PqcScan.slnx`
- Test: `dotnet test PqcScan.slnx`
- Run: `dotnet run --project src -- samples/Demo --profile nist` (and `--profile cnsa2`)
- Update snapshots: `PQCSCAN_UPDATE_SNAPSHOTS=1 dotnet test`, only after reading the diff.

## Rules

- Tests first: a failing test, then the fix. Include negative cases.
- Snapshot changes must be explained. A change not caused by a new rule or a new sample file is a regression.
- Never print key material or secrets. Mask passwords in the line text before any finding is created.
- Do not claim a value the scanner did not read (no guessed defaults when a value is unknown).
- No new NuGet packages in `src/`.
- Comments in English. Follow the existing style and naming.
- Do not change `<Version>` in `src/PqcScan.csproj`. Add a CHANGELOG entry under `[Unreleased]`.

## Workflow

1. Task comes as a GitHub issue (or a prompt). Read it and the code it names; give a short plan; wait for OK.
2. Work on a branch: `feature/<topic>` or `fix/<topic>`. One commit per logical change.
3. Before the PR: `dotnet build`, `dotnet test`, and the tool on `samples/Demo` in both profiles.
4. Push and open a PR with `Fixes #<issue>`. The PR description lists: commits, every snapshot diff and why,
   decisions made without asking, and anything not done.
