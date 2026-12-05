namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.PackageAnalysis.NuGet.MsBuild;

using Xunit;

/// <summary>
/// Task S8 review round 17 in <see cref="MsBuildAnalysis.Analyze"/> (user decision 2026-12-04). An MSBuild task's
/// <c>Projects</c> is judged one path at a time: at the calling project or solution (or scalar-led) it is the consumer's
/// only with no climb and under no staged destination, or as an item's path Silvergun cannot place; any other anchor counts
/// (C1/C2/W1). Any loaded write (a Stagers destination or a redirect target) to a resolved place outside bin/, obj/ and the
/// package counts in <see cref="MsBuildPass.UnresolvedLoadedImports"/>; one to a place Silvergun cannot place does not. The
/// package is Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound17Tests : IDisposable
{
    #region Methods: C1, an item or a list naming an outside project
    /// <summary>An item naming $(TEMP)\x.proj, or $(TEMP)\x.proj beside @(ProjectReference): the Temp path counts, exactly 1.</summary>
    [Theory]
    [InlineData("<ItemGroup><P Include=\"$(TEMP)\\x.proj\" /></ItemGroup>", "@(P)")]
    [InlineData("", "$(TEMP)\\x.proj;@(ProjectReference)")]
    public void Analyze_AnMsBuildTaskBuildingATempProjectThroughAnItemOrAList_IsCounted(string items, string projects)
    {
        package.Add(AutoTargets, MsBuildTest.Project(items + "\n<Target Name=\"CP\" BeforeTargets=\"Build\"><MSBuild Projects=\"" + projects + "\" /></Target>"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// An item transform to a Temp path (<c>@(ProjectReference-&gt;'$(TEMP)\x.proj')</c>): src reads the transform's literal
    /// Temp path as a path of its own, which is no consumer's place, so it counts: exactly 1.
    /// </summary>
    [Fact]
    public void Analyze_AnItemTransformToATempProject_IsCounted()
    {
        package.Add(AutoTargets, Target("<MSBuild Projects=\"@(ProjectReference->'$(TEMP)\\x.proj')\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.Temp);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The controls: the consumer's own projects, by item or by the calling project's path or file name: 0.</summary>
    [Theory]
    [InlineData("@(ProjectReference)")]
    [InlineData("$(MSBuildProjectFullPath)")]
    [InlineData("$(MSBuildProjectFile)")]
    public void Analyze_AnMsBuildTaskBuildingTheConsumersProject_IsNotCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C2, a project the package writes and then builds
    /// <summary>
    /// The package writes x.proj in the project folder (by WriteLinesToFile, or a Copy of its tools/x.proj), then builds it:
    /// the project path is under a staged destination, so the ViaTask import counts (1), and the write to the project
    /// folder counts itself under the write rule (1): exactly 2.
    /// </summary>
    [Theory]
    [InlineData("<WriteLinesToFile File=\"x.proj\" Lines=\"&lt;Project /&gt;\" />", "x.proj")]
    [InlineData("<WriteLinesToFile File=\"$(MSBuildProjectDirectory)\\obj\\x.proj\" Lines=\"&lt;Project /&gt;\" />", "$(MSBuildProjectDirectory)\\obj\\x.proj")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" DestinationFolder=\"$(MSBuildProjectDirectory)\" />", "$(MSBuildProjectDirectory)\\x.proj")]
    public void Analyze_AProjectThePackageWritesThenBuilds_IsCounted(string write, string projects)
    {
        package.Add("tools/x.proj", MsBuildTest.Project(""));
        package.Add(AutoTargets, Target(write, $"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(2, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W1, a climb out of the project or solution
    /// <summary>A project path that climbs out of the project, the solution or a scalar-led path: counted, exactly 1.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)\\..\\..\\..\\Users\\Public\\x.proj")]
    [InlineData("..\\..\\x.proj")]
    [InlineData("$(SolutionDir)..\\x.proj")]
    [InlineData("$(MSBuildProjectFile)\\..\\..\\x.proj")]
    public void Analyze_AnMsBuildTaskBuildingAProjectByAClimb_IsCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Climbs > 0);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: the write signal
    /// <summary>A write, by WriteLinesToFile or Copy, to a resolved place outside bin/, obj/ and the package, with no Exec and no import: 1.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)\\x.txt")]
    [InlineData("$(TEMP)\\x.txt")]
    [InlineData("$(LOCALAPPDATA)\\x.txt")]
    [InlineData("C:\\x\\x.txt")]
    [InlineData("$(SolutionDir)after.x.sln.targets")]
    [InlineData("$(SolutionDir)NuGet.Config")]
    [InlineData("$(SolutionDir)global.json")]
    public void Analyze_AWriteToAResolvedPlace_CountsOneImport(string destination)
    {
        foreach (var task in new[] { "WriteLinesToFile", "Copy" })
        {
            using var each = new MsBuildPackage();
            each.Add("tools/m.cmd", "echo");
            each.Add(AutoTargets, Target(Write(task, destination)));

            var integration = each.Analyze();

            Assert.Empty(integration.File(AutoTargets).Execs);
            Assert.Empty(integration.File(AutoTargets).Imports);
            Assert.True(1 == integration.Pass.UnresolvedLoadedImports, $"{task} to {destination}: {integration.Pass.UnresolvedLoadedImports}");
        }
    }

    /// <summary>The controls: bin/, obj/, and destinations Silvergun cannot place: 0.</summary>
    [Theory]
    [InlineData("$(OutDir)x.txt")]
    [InlineData("$(IntermediateOutputPath)x.cache")]
    [InlineData("$(PublishDir)%(RecursiveDir)x")]
    [InlineData("@(IntermediateAssembly)")]
    public void Analyze_AWriteToBinObjOrAnUnplacedPlace_IsNotCounted(string destination)
    {
        foreach (var task in new[] { "WriteLinesToFile", "Copy" })
        {
            using var each = new MsBuildPackage();
            each.Add("tools/m.cmd", "echo");
            each.Add(AutoTargets, Target(Write(task, destination)));

            Assert.True(0 == each.Analyze().Pass.UnresolvedLoadedImports, $"{task} to {destination}");
        }
    }

    /// <summary>
    /// A write into the package's own folder is no write the round-17 rule counts, but since review round 13 (W3) it leaves
    /// the auto-imported file unvouched (it may be rewritten for the next build), so that counts: 1.
    /// </summary>
    [Theory]
    [InlineData("WriteLinesToFile")]
    [InlineData("Copy")]
    public void Analyze_AWriteIntoThePackagesFolder_CountsTheAutoImportedFile(string task)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(Write(task, "$(MSBuildThisFileDirectory)x.txt")));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Anchor == MsBuildAnchor.Package);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>A redirect to $(TEMP)\x.txt: the written file counts as an import (1), and the Exec counts as staged (1).</summary>
    [Fact]
    public void Analyze_ARedirectToTemp_CountsAnImport_AndTheExec()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt; $(TEMP)\\x.txt\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Written, p => p.Anchor == MsBuildAnchor.Temp);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string Write(string task, string destination) => task == "Copy"
        ? $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFiles=\"{destination}\" />"
        : $"<WriteLinesToFile File=\"{destination}\" Lines=\"x\" />";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private readonly MsBuildPackage package = new();
    #endregion
}
