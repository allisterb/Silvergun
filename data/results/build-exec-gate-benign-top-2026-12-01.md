# Build-time Exec gate on benign-top.manifest, 2026-12-01

Task S8 §2, ADR 0040: packages whose loaded build files run any package file (an assembly, a script or native code) at build time.

- **Manifest:** `benign-top.manifest`, hash `9e5635c320485af7b86e5656860465e4c1bc5ba753e7771336e7d677ac8838a6`, 100 packages.
- **Cache:** `%LOCALAPPDATA%\Silvergun\benign-corpus` (read only; nothing downloaded). Packages are public nuget.org packages, each under its own licence; none is stored here.
- **Measured:** 100; not cached 0; failed or timed out 0.
- **Execs running package code:** 1 in 1 packages; in loaded files 1.
- **Gating packages: 1.** A recorded rate (ADR 0040); the first bar of 0 was changed after the data.
- **Gate incomplete (MSBuild pass not complete, a loaded Exec unresolved with no run, a loaded import unresolved, or a loaded Exec of a writable or staged path):** 1 packages: `Microsoft.Extensions.ApiDescription.Server` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 12, unresolvedExecs 0, unresolvedImports 0, stagedExecs 0).

Rows: [`build-exec-gate-benign-top-2026-12-01.tsv`](build-exec-gate-benign-top-2026-12-01.tsv).
- `Microsoft.Extensions.ApiDescription.Server 10.0.11`: ok, links 1, loaded 1, gating 1. build/Microsoft.Extensions.ApiDescription.Server.targets:67 runs tools/dotnet-getdocument.dll (Analyzed; UnsafeMemory/FileSystem/ProcessExecution/EnvironmentProbe)
