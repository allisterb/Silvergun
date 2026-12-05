namespace Silvergun.CodeAnalysis.IL.Tests.BenignCorpusHarness;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

using Silvergun.PackageAnalysis.NuGet;
using Silvergun.PackageAnalysis.NuGet.MsBuild;

/// <summary>One package's <c>--build-exec</c> result: <paramref name="Status"/> is "ok" or why there is none.</summary>
public sealed record BuildExecPackageResult(string Id, string Version, string Status, int Links, int Loaded, int Gating, string Detail)
{
    /// <summary>The MSBuild pass: "complete", "noBuildFiles", or what it did not read whole.</summary>
    public string Pass { get; init; } = "";
}

/// <summary>
/// <c>--build-exec</c> (task S8 §2, ADR 0040): per cached package, in a child process, the package scan (no YARA), the
/// MSBuild pass and <see cref="BuildExecLinks"/>, as the MCP job runs them; counts the <c>Exec</c>s that run package code,
/// those in loaded files, and those that gate (<see cref="BuildExecLink.Gates"/>). Offline: it never downloads. ADR 0040
/// records the rate; its first bar of 0 was changed after the data (round 3).
/// </summary>
public static class BuildExecMeasure
{
    #region Methods
    /// <summary>
    /// Measures every manifest entry and writes <c>build-exec-gate-&lt;manifest&gt;-&lt;date&gt;.tsv</c> and <c>.md</c> into
    /// <paramref name="outputDirectory"/>. Returns the paths, and the counts of gating, not cached and failed packages.
    /// </summary>
    public static (IReadOnlyList<string> Paths, int Gating, int NotCached, int Failed) Run(CorpusManifest manifest, string cacheRoot, string harness,
        TimeSpan timeout, string outputDirectory, DateOnly date, TextWriter progress)
    {
        var results = new List<BuildExecPackageResult>();
        foreach (var (entry, number) in manifest.Entries.Select((e, i) => (e, i + 1)))
        {
            var nupkg = CachedNupkg.PathOf(cacheRoot, entry);
            if (!File.Exists(nupkg))
            {
                results.Add(new(entry.Id, entry.Version, "notCached", 0, 0, 0, ""));
                continue;
            }
            progress.Write($"[{number}/{manifest.Entries.Count}] {entry.Id} {entry.Version} ... ");
            var result = RunChild(harness, entry, nupkg, timeout);
            progress.WriteLine($"{result.Status} links {result.Links} loaded {result.Loaded} gating {result.Gating}");
            results.Add(result);
        }

        Directory.CreateDirectory(outputDirectory);
        var stem = $"build-exec-gate-{Path.GetFileNameWithoutExtension(manifest.Path)}-{date:yyyy-MM-dd}";
        var tsv = Path.Combine(outputDirectory, stem + ".tsv");
        var md = Path.Combine(outputDirectory, stem + ".md");
        File.WriteAllLines(tsv, ["id\tversion\tstatus\tlinks\tloaded\tgating\tpass\tdetail",
            .. results.Select(r => string.Join('\t', r.Id, r.Version, r.Status, r.Links, r.Loaded, r.Gating, r.Pass, r.Detail))]);

        var gating = results.Count(r => r.Gating > 0);
        var notCached = results.Count(r => r.Status == "notCached");
        var failed = results.Count(r => r.Status is not ("ok" or "notCached"));
        var text = new StringBuilder();
        text.AppendLine($"# Build-time Exec gate on {Path.GetFileName(manifest.Path)}, {date:yyyy-MM-dd}");
        text.AppendLine();
        text.AppendLine("Task S8 §2, ADR 0040: packages whose loaded build files run any package file (an assembly, a script or native code) at build time.");
        text.AppendLine();
        text.AppendLine($"- **Manifest:** `{Path.GetFileName(manifest.Path)}`, hash `{manifest.Hash}`, {manifest.Entries.Count} packages.");
        text.AppendLine($"- **Cache:** `{Program.DisplayPath(cacheRoot)}` (read only; nothing downloaded). Packages are public nuget.org packages, each under its own licence; none is stored here.");
        text.AppendLine($"- **Measured:** {results.Count(r => r.Status == "ok")}; not cached {notCached}; failed or timed out {failed}.");
        text.AppendLine($"- **Execs running package code:** {results.Sum(r => r.Links)} in {results.Count(r => r.Links > 0)} packages; in loaded files {results.Sum(r => r.Loaded)}.");
        text.AppendLine($"- **Gating packages: {gating}.** A recorded rate (ADR 0040); the first bar of 0 was changed after the data.");
        var partial = results.Where(r => r.Status == "ok" && r.Pass is not ("complete" or "noBuildFiles")).ToList();
        text.AppendLine($"- **Gate incomplete (MSBuild pass not complete, a loaded Exec unresolved with no run, a loaded import unresolved, or a loaded Exec that runs no package file):** {partial.Count} packages{(partial.Count == 0 ? "" : ": " + string.Join(", ", partial.Select(r => $"`{r.Id}` ({r.Pass})")))}.");
        text.AppendLine();
        text.AppendLine($"Rows: [`{Path.GetFileName(tsv)}`]({Path.GetFileName(tsv)}).");
        foreach (var r in results.Where(r => r.Links > 0 || r.Status is not ("ok" or "notCached")))
            text.AppendLine($"- `{r.Id} {r.Version}`: {r.Status}, links {r.Links}, loaded {r.Loaded}, gating {r.Gating}. {r.Detail}");
        File.WriteAllText(md, text.ToString());
        return ([tsv, md], gating, notCached, failed);
    }

    // Runs the child for one package; never throws for a failed or timed-out child.
    private static BuildExecPackageResult RunChild(string harness, ManifestEntry entry, string nupkg, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(harness) { RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, UseShellExecute = false };
        psi.ArgumentList.Add(Verb);
        psi.ArgumentList.Add(nupkg);
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start '{harness}'.");
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit((int)timeout.TotalMilliseconds))
        {
            try { process.Kill(entireProcessTree: true); } catch { /* best-effort */ }
            return new(entry.Id, entry.Version, "timedOut", 0, 0, 0, "");
        }
        var lines = stdout.GetAwaiter().GetResult().Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
        if (process.ExitCode != 0 || lines.FirstOrDefault(l => l.StartsWith("COUNTS\t", StringComparison.Ordinal)) is not { } counts || !lines.Contains("DONE"))
            return new(entry.Id, entry.Version, "failed", 0, 0, 0,
                Clean(Program.Redact(stderr.GetAwaiter().GetResult().Split('\n').FirstOrDefault() ?? $"exit {process.ExitCode}")));
        var c = counts.Split('\t');
        var detail = string.Join("; ", lines.Where(l => l.StartsWith("GATES\t", StringComparison.Ordinal)).Select(l => l[6..])
            .Concat(lines.Where(l => l.StartsWith("STAGED\t", StringComparison.Ordinal)).Select(l => "staged: " + l[7..])));
        var pass = lines.FirstOrDefault(l => l.StartsWith("PASS\t", StringComparison.Ordinal))?[5..] ?? "";
        return new(entry.Id, entry.Version, "ok", Number(c[1]), Number(c[2]), Number(c[3]), detail) { Pass = pass };
    }

    /// <summary>
    /// Child entry point: <c>&lt;harness&gt; build-exec &lt;nupkg&gt;</c>. Writes <c>COUNTS links loaded gating</c>, one
    /// <c>GATES</c> line per gating link, then <c>DONE</c>. Exit 0, 1 on a failure, 2 on bad usage.
    /// </summary>
    public static int Execute(string[] args)
    {
        if (args.Length != 2)
        {
            Console.Error.WriteLine("USAGE: <harness> build-exec <nupkg>");
            return 2;
        }
        var dir = Path.Combine(Path.GetTempPath(), "sg-build-exec-" + Guid.NewGuid().ToString("N"));
        try
        {
            Runtime.Initialize("Silvergun", "CORPUS");
            var scanned = PackageScanner.ScanInto(args[1], dir, null, runYara: false);
            if (!scanned.IsSuccess)
            {
                Console.Error.WriteLine($"SCAN-FAILED {scanned.Message}");
                return 1;
            }
            var report = scanned.Value;
            var root = ContentRoot(dir, args[1]);
            var files = Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true });
            var integration = MsBuildAnalysis.Analyze(report.Package.Id, root, report.Scripts, files, packageVersion: report.Package.Version);
            var links = BuildExecLinks.Of(integration, report);
            var p = integration.Pass;
            // Unresolved loaded Execs that run nothing Silvergun saw, and unresolved loaded imports, make the gate incomplete
            // too (review rounds 3 and 7, C2).
            Console.WriteLine("PASS\t" + (p.Files == 0 ? "noBuildFiles" : p.Complete && p.UnresolvedLoadedExecs == 0 && p.UnresolvedLoadedImports == 0
                && p.StagedLoadedExecs == 0 ? "complete"
                : $"notParsed {p.NotParsed}, budgetSpent {p.ExpansionBudgetSpent}, factsCut {p.FactsCut}, valuesCut {p.ValuesCut}, unresolvedExecs {p.UnresolvedLoadedExecs}, "
                    + $"unresolvedImports {p.UnresolvedLoadedImports}, stagedExecs {p.StagedLoadedExecs}"));
            // In a package with staged Execs, each loaded Exec's paths and each staging write, to judge the rule's benign
            // cost (review round 8, W3).
            if (p.StagedLoadedExecs > 0 || p.UnresolvedLoadedImports > 0)
                foreach (var f in integration.Files.Where(f => f.Load != MsBuildLoad.None))
                {
                    foreach (var i in f.Imports.Where(i => i.PackageFiles.Count == 0))
                        Console.WriteLine("STAGED\t" + Clean($"import {f.Name}:{i.Line} {i.ViaProperty} {string.Join(" ", i.Resolved.Select(r => r.Display))}"));
                    foreach (var e in f.Execs)
                        Console.WriteLine("STAGED\t" + Clean($"exec {f.Name}:{e.Line} {string.Join(" ", e.Programs.Select(pr => pr.Display))}"));
                    foreach (var w in f.Writes.Where(w => MsBuildAnalysis.Stagers.ContainsKey(w.Task)))
                        Console.WriteLine("STAGED\t" + Clean($"{w.Task} {f.Name}:{w.Line} own {w.PackageSources.Count} unplaced {w.SourcesUnplaced} to {string.Join(" ", w.Destinations.Select(d => d.Display))}"));
                }
            Console.WriteLine($"COUNTS\t{links.Count}\t{links.Count(l => l.Loaded)}\t{links.Count(l => l.Gates)}");
            foreach (var l in links.Where(l => l.Gates))
                Console.WriteLine("GATES\t" + Clean($"{l.File.Name}:{l.Exec.Line} runs " + string.Join(", ", l.Runs.Select(r =>
                    $"{r.RelativePath ?? "<unlisted>"} ({r.Status}{(r.Unseen ? ", unseen" : "")}; {string.Join("/", r.Reach?.Findings.Select(f => f.Capability).Distinct() ?? [])})"))));
            Console.WriteLine("DONE");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"UNHANDLED {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
        finally
        {
            try
            {
                if (Directory.Exists(dir))
                    Directory.Delete(dir, recursive: true);
            }
            catch (Exception) { /* a temp directory the OS cleans */ }
        }
    }

    // NuGetPackage's content root rule (internal there): the directory named for the package file, else the only one.
    private static string ContentRoot(string dir, string nupkg)
    {
        var expected = Path.Combine(dir, Path.GetFileName(nupkg));
        var directories = Directory.GetDirectories(dir);
        return directories.Contains(expected, StringComparer.Ordinal) ? expected : directories.Length == 1 ? directories[0] : dir;
    }

    private static int Number(string s) => int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;

    // Package text: no tab or newline can break a row.
    private static string Clean(string value) => value.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
    #endregion

    #region Fields
    public const string Verb = "build-exec";
    public const string Flag = "--build-exec";
    #endregion
}
