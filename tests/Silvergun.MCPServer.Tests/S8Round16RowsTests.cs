namespace Silvergun.MCPServer.Tests;

using System;
using System.IO;
using System.Linq;

using Silvergun.MCPServer.Jobs;
using Silvergun.PackageAnalysis.NuGet;

/// <summary>
/// Task S8 review round 16, C1, at the MCP row level: an MSBuild task's <c>Projects</c> is an <c>import</c> row with
/// <c>viaTask: true</c>; an Import element's row has no <c>viaTask</c>. Rows are written without a job
/// (<see cref="MsBuildRows.Write"/>). Fixture text is inert data.
/// </summary>
public sealed class S8Round16RowsTests : IDisposable
{
    #region Methods
    [Fact]
    public void TheImportRow_OfAnMsBuildTasksProjects_HasViaTask_AndAnImportElementsDoesNot()
    {
        tree.Add("tools/x.proj", "<Project>\n</Project>\n");
        tree.Add("build/inner.targets", "<Project>\n</Project>\n");
        tree.Add(AutoTargets, "<Project>\n  <Import Project=\"$(MSBuildThisFileDirectory)inner.targets\" />\n"
            + "  <Target Name=\"Go\" BeforeTargets=\"Build\">\n    <MSBuild Projects=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" />\n  </Target>\n</Project>\n");
        var report = tree.WithScripts(tree.Report([]));
        var paths = new PackagePaths();
        foreach (var file in Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(tree.Root, file).Replace(Path.DirectorySeparatorChar, '/');
            paths.Add(file, rel, rel);
        }
        var dir = Directory.CreateDirectory(Path.Combine(tree.Root, "..", "job-" + Guid.NewGuid().ToString("N")[..8])).FullName;

        var outcome = MsBuildRows.Analyze(report, tree.Root, Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories).ToList());
        MsBuildRows.Write(dir, report, outcome, paths, []);

        var imports = Drill.Lines(dir, JobProtocol.MsBuildFile, r => Drill.Str(r["type"]) == "import");
        Assert.Equal(2, imports.Count);
        var viaTask = Assert.Single(imports, r => r.AsObject().ContainsKey("viaTask"));
        Assert.True(viaTask["viaTask"]!.GetValue<bool>());
        Assert.Contains("x.proj", Drill.U(viaTask, "project"), StringComparison.Ordinal);
        var element = Assert.Single(imports, r => !r.AsObject().ContainsKey("viaTask"));
        Assert.Contains("inner.targets", Drill.U(element, "project"), StringComparison.Ordinal);
    }

    public void Dispose() => tree.Dispose();
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private readonly S7Tree tree = new();
    #endregion
}
