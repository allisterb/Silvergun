# Build-time Exec gate on benign-top-ext.manifest, 2026-12-04

Task S8 §2, ADR 0040: packages whose loaded build files run any package file (an assembly, a script or native code) at build time.

- **Manifest:** `benign-top-ext.manifest`, hash `7577fbd2ba153b59f43b72c48977ff0f37ecafa7eb576bf1e3dcc6edd9b7c9b9`, 100 packages.
- **Cache:** `%LOCALAPPDATA%\Silvergun\benign-corpus` (read only; nothing downloaded). Packages are public nuget.org packages, each under its own licence; none is stored here.
- **Measured:** 100; not cached 0; failed or timed out 0.
- **Execs running package code:** 0 in 0 packages; in loaded files 0.
- **Gating packages: 0.** A recorded rate (ADR 0040); the first bar of 0 was changed after the data.
- **Gate incomplete (MSBuild pass not complete, a loaded Exec unresolved with no run, a loaded import unresolved, or a loaded Exec that runs no package file):** 3 packages: `Grpc.Tools` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 1, unresolvedExecs 1, unresolvedImports 0, stagedExecs 0), `Microsoft.Testing.Platform` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 0, unresolvedExecs 0, unresolvedImports 3, stagedExecs 0), `Microsoft.VisualStudio.Azure.Containers.Tools.Targets` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 0, unresolvedExecs 2, unresolvedImports 2, stagedExecs 0).

Rows: [`build-exec-gate-benign-top-ext-2026-12-04.tsv`](build-exec-gate-benign-top-ext-2026-12-04.tsv).
