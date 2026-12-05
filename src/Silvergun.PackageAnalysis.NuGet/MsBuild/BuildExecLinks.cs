namespace Silvergun.PackageAnalysis.NuGet.MsBuild;

using System.Collections.Generic;
using System.Linq;

using Silvergun.CodeAnalysis.IL;

/// <summary>What became of a package file an <c>Exec</c> runs (task S7).</summary>
public enum BuildExecRunStatus
{
    /// <summary>A managed assembly whose capabilities were read.</summary>
    Analyzed,

    /// <summary>An assembly row with no capability report; its skip reason says why.</summary>
    NotAnalyzed,

    /// <summary>Native code (the native pass found no readable CLR metadata).</summary>
    Native,

    /// <summary>A package file that is not an assembly Silvergun inventoried (a script, a renamed file, …).</summary>
    NotAssembly
}

/// <summary>
/// One package file an <c>Exec</c> runs, with the assembly row it is, if any, and what its entry point reaches
/// (<see cref="EntryPointReach"/>; null without a report or an entry point).
/// </summary>
public sealed record BuildExecRun(string FullPath, BuildExecRunStatus Status, AssemblyScanResult? Assembly, EntryPointReach? Reach)
{
    #region Properties
    /// <summary>Its package-relative path when the report lists it (an assembly or a script), else null.</summary>
    public string? RelativePath { get; init; }

    /// <summary>
    /// Code Silvergun was meant to read and did not fully: an assembly not analyzed, native code, or a walk that was cut or
    /// reached unread methods. Not a script (it is no assembly) and not a library with no entry point.
    /// </summary>
    public bool Unseen => Status is BuildExecRunStatus.NotAnalyzed or BuildExecRunStatus.Native || Reach is { Complete: false };
    #endregion
}

/// <summary>An <c>Exec</c> that runs package code, in its file, with each file it runs.</summary>
public sealed record BuildExecLink(MsBuildFileFacts File, MsBuildExecFact Exec, IReadOnlyList<BuildExecRun> Runs)
{
    #region Properties
    /// <summary>A build loads the file the <c>Exec</c> is in.</summary>
    public bool Loaded => File.Load != MsBuildLoad.None;

    /// <summary>
    /// The target element the <c>Exec</c> is in, if Silvergun saw it: the nearest one above it of that name (target names
    /// are case-insensitive), never an earlier definition a later one replaces (review W2).
    /// </summary>
    public MsBuildTargetFact? Target => File.Targets
        .Where(t => t.Line <= Exec.Line && string.Equals(t.Name, Exec.Target, StringComparison.OrdinalIgnoreCase))
        .MaxBy(t => t.Line);

    /// <summary>
    /// Gates strict (task S8, ADR 0040): a build loads the file and the <c>Exec</c> runs a package file. Any one, whatever
    /// it is (an assembly with or without sinks, a script, native code) and whatever it reaches: package code run at build
    /// time is the finding, and a guard does not lift it.
    /// </summary>
    public bool Gates => Loaded && Runs.Count > 0;
    #endregion
}

/// <summary>
/// Joins the MSBuild pass to the IL pass (task S7): every <c>Exec</c> whose command runs a package file
/// (<see cref="MsBuildExecFact.Runs"/>), with what that file's entry point reaches. Static facts, not a record of a build.
/// </summary>
public static class BuildExecLinks
{
    #region Methods
    /// <summary>The links of <paramref name="integration"/>, in file and line order; never throws.</summary>
    public static IReadOnlyList<BuildExecLink> Of(MsBuildIntegration integration, PackageCapabilityReport report)
    {
        // Full paths on disk: case-insensitive only where the file system is, so two case-variant files never alias (review W3).
        var paths = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var byPath = report.Assemblies.Where(a => !a.NotInventoried).GroupBy(a => a.Assembly.FullPath, paths).ToDictionary(g => g.Key, g => g.First(), paths);
        var reaches = new Dictionary<string, EntryPointReach?>(paths);
        var scripts = report.Scripts.GroupBy(s => s.FullPath, paths).ToDictionary(g => g.Key, g => g.First().RelativePath, paths);
        BuildExecRun Run(string full)
        {
            if (!byPath.TryGetValue(full, out var a))
                return new(full, BuildExecRunStatus.NotAssembly, null, null) { RelativePath = scripts.GetValueOrDefault(full) };
            if (a.Report is not { } r)
                return new(full, report.IsNativeCode(a) ? BuildExecRunStatus.Native : BuildExecRunStatus.NotAnalyzed, a, null) { RelativePath = a.Assembly.RelativePath };
            if (!reaches.TryGetValue(full, out var reach))
                reaches[full] = reach = EntryPointReach.Of(r);
            return new(full, BuildExecRunStatus.Analyzed, a, reach) { RelativePath = a.Assembly.RelativePath };
        }

        return [.. integration.Files.SelectMany(f => f.Execs.Where(e => e.Runs.Count > 0).Select(e => new BuildExecLink(f, e, [.. e.Runs.Select(Run)])))];
    }
    #endregion
}
