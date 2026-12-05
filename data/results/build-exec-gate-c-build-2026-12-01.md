# Build-time Exec gate on c-build.manifest, 2026-12-01

Task S8 §2, ADR 0040: packages whose loaded build files run any package file (an assembly, a script or native code) at build time.

- **Manifest:** `c-build.manifest`, hash `cd9ade3633e1e3eb87e51a887afd08550769a7043e12b8e10ce148e4b74a6af0`, 50 packages.
- **Cache:** `%LOCALAPPDATA%\Silvergun\benign-corpus` (read only; nothing downloaded). Packages are public nuget.org packages, each under its own licence; none is stored here.
- **Measured:** 50; not cached 0; failed or timed out 0.
- **Execs running package code:** 4 in 1 packages; in loaded files 4.
- **Gating packages: 1.** A recorded rate (ADR 0040); the first bar of 0 was changed after the data.
- **Gate incomplete (MSBuild pass not complete, a loaded Exec unresolved with no run, a loaded import unresolved, or a loaded Exec of a writable or staged path):** 3 packages: `Microsoft.NET.ILLink.Tasks` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 36, unresolvedExecs 0, unresolvedImports 0, stagedExecs 0), `Aspire.Hosting.AppHost` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 6, unresolvedExecs 3, unresolvedImports 0, stagedExecs 0), `Xamarin.AndroidX.Migration` (notParsed 0, budgetSpent False, factsCut 0, valuesCut 594, unresolvedExecs 0, unresolvedImports 0, stagedExecs 0).

Rows: [`build-exec-gate-c-build-2026-12-01.tsv`](build-exec-gate-c-build-2026-12-01.tsv).
- `Microsoft.Net.Compilers 4.2.0`: ok, links 4, loaded 4, gating 4. build/Microsoft.Net.Compilers.props:37 runs tools/csc.exe (Analyzed; EnvironmentProbe/ProcessExecution/RuntimeControl/NativeInterop/Cryptography/FileSystem); build/Microsoft.Net.Compilers.props:39 runs tools/vbc.exe (Analyzed; RuntimeControl/EnvironmentProbe/NativeInterop/Cryptography/ProcessExecution/FileSystem); tools/Microsoft.CSharp.Core.targets:75 runs tools/csc.exe (Analyzed; EnvironmentProbe/ProcessExecution/RuntimeControl/NativeInterop/Cryptography/FileSystem); tools/Microsoft.VisualBasic.Core.targets:42 runs tools/vbc.exe (Analyzed; RuntimeControl/EnvironmentProbe/NativeInterop/Cryptography/ProcessExecution/FileSystem)
