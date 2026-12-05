namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 16 in <see cref="MsBuildAnalysis.Analyze"/>: paths that load code with no Exec. An MSBuild task's
/// <c>Projects</c> is a load edge (<see cref="MsBuildImportFact.ViaTask"/>; C1); a versioned SDK is an unresolved import
/// (W1); a write to a place a later build imports by itself counts (W2); a packages.config <c>packages\Id.Version\</c>
/// segment names this package (W3); a write at the MsBuild or Dotnet anchor leaves no import under either vouched for (W4);
/// an absolute import is never vouched for (D1). The package is Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound16Tests : IDisposable
{
    #region Methods: C1, an MSBuild task's Projects
    /// <summary>
    /// An MSBuild task building a package project (tools/x.proj, or an unimported build/x.targets): the project is loaded
    /// through a ViaTask import of the package's own file, and its Exec of m.cmd gates, so the gate is not clean.
    /// </summary>
    [Theory]
    [InlineData("tools/x.proj", "$(MSBuildThisFileDirectory)..\\tools\\x.proj", "$(MSBuildThisFileDirectory)m.cmd")]
    [InlineData("build/x.targets", "$(MSBuildThisFileDirectory)x.targets", "$(MSBuildThisFileDirectory)..\\tools\\m.cmd")]
    public void Analyze_AnMsBuildTaskBuildingAPackageProject_LoadsIt_AndItsExecGates(string file, string projects, string run)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(file, MsBuildTest.Project($"<Target Name=\"Build\"><Exec Command=\"&quot;{run}&quot;\" /></Target>"));
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(AutoTargets).Imports);
        Assert.True(import.ViaTask);
        Assert.NotEqual(MsBuildLoad.None, integration.File(file).Load);
        Assert.Contains(script, Assert.Single(integration.File(file).Execs).Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Contains(BuildExecLinks.Of(integration, Report()), l => l.Gates);
    }

    /// <summary>An MSBuild task building a project in Temp: an unplaced ViaTask import, counted.</summary>
    [Fact]
    public void Analyze_AnMsBuildTaskBuildingATempProject_IsAnUnresolvedImport()
    {
        package.Add(AutoTargets, Target("<MSBuild Projects=\"$(TEMP)\\x.proj\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The controls: the calling project, by full path or by file name, or a project an item lists: the consumer's, 0.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectFullPath)")]
    [InlineData("$(MSBuildProjectFile)")]
    [InlineData("@(ProjectReference)")]
    public void Analyze_AnMsBuildTaskBuildingTheConsumersProject_IsNotCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The package's own project through an item (<c>@(X)</c>, X = tools\x.proj): the item import is exempt (0), but the
    /// project is still loaded and its Exec of m.cmd gates.
    /// </summary>
    [Fact]
    public void Analyze_AnMsBuildTaskBuildingAPackageProjectThroughAnItem_IsNotCounted_ButLoadsIt()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.proj", MsBuildTest.Project("<Target Name=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)m.cmd&quot;\" /></Target>"));
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><X Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" /></ItemGroup>\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\"><MSBuild Projects=\"@(X)\" /></Target>"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.NotEqual(MsBuildLoad.None, integration.File("tools/x.proj").Load);
        Assert.Contains(script, Assert.Single(integration.File("tools/x.proj").Execs).Runs);
        Assert.Contains(BuildExecLinks.Of(integration, Report()), l => l.Gates);
    }
    #endregion

    #region Methods: W1, a versioned SDK
    /// <summary>A versioned SDK, on an Import, the root, or an Sdk element: a package the resolver fetches, an unresolved import.</summary>
    [Theory]
    [InlineData("<Project>\n<Import Project=\"Sdk.targets\" Sdk=\"Evil.Sdk/1.0.0\" />\n</Project>\n")]
    [InlineData("<Project Sdk=\"Evil.Sdk/1.0.0\">\n</Project>\n")]
    [InlineData("<Project>\n<Sdk Name=\"Evil.Sdk\" Version=\"1.0.0\" />\n</Project>\n")]
    public void Analyze_AVersionedSdk_IsAnUnresolvedImport(string project)
    {
        package.Add(AutoTargets, project);

        var integration = package.Analyze();

        Assert.Contains(integration.File(AutoTargets).Imports, i => i.Sdk is not null && i.Sdk.Contains("Evil.Sdk", StringComparison.Ordinal));
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The control: an unversioned SDK import resolves no paths, and is not counted.</summary>
    [Fact]
    public void Analyze_AnUnversionedSdk_ResolvesNothing_AndIsNotCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"Sdk.targets\" Sdk=\"Microsoft.NET.Sdk\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(AutoTargets).Imports);
        Assert.Equal("Microsoft.NET.Sdk", import.Sdk);
        Assert.Empty(import.Resolved);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W2, a write to a place a build imports by itself
    /// <summary>
    /// A copy of a package file, or a written file, to a place a later build imports with no Import of the package's: counts
    /// as an unresolved import, with no Exec: exactly 1. Under USERPROFILE (a Home write, which may be into the package's own
    /// folder by another name) the auto-imported file counts too: 2 (review round 17, W7; round 16 pinned these >= 1).
    /// </summary>
    [Theory]
    [InlineData("Copy", "$(MSBuildProjectDirectory)\\Directory.Build.targets", 1)]
    [InlineData("Copy", "$(SolutionDir)Directory.Build.props", 1)]
    [InlineData("Copy", "$(BaseIntermediateOutputPath)$(MSBuildProjectFile).x.g.targets", 1)]
    [InlineData("Copy", "$(MSBuildProjectFullPath).user", 1)]
    [InlineData("Copy", "$(LOCALAPPDATA)\\Microsoft\\MSBuild\\Current\\Microsoft.Common.targets\\ImportAfter\\x.targets", 1)]
    [InlineData("Copy", "$(MSBuildExtensionsPath)\\x.targets", 1)]
    [InlineData("Copy", "$(USERPROFILE)\\AppData\\Local\\Microsoft\\MSBuild\\Current\\Microsoft.Common.targets\\ImportAfter\\x.targets", 2)]
    [InlineData("WriteLinesToFile", "$(MSBuildProjectDirectory)\\Directory.Build.targets", 1)]
    [InlineData("WriteLinesToFile", "$(SolutionDir)Directory.Build.props", 1)]
    [InlineData("WriteLinesToFile", "$(BaseIntermediateOutputPath)$(MSBuildProjectFile).x.g.targets", 1)]
    [InlineData("WriteLinesToFile", "$(MSBuildProjectFullPath).user", 1)]
    [InlineData("WriteLinesToFile", "$(LOCALAPPDATA)\\Microsoft\\MSBuild\\Current\\Microsoft.Common.targets\\ImportAfter\\x.targets", 1)]
    [InlineData("WriteLinesToFile", "$(MSBuildExtensionsPath)\\x.targets", 1)]
    [InlineData("WriteLinesToFile", "$(USERPROFILE)\\AppData\\Local\\Microsoft\\MSBuild\\Current\\Microsoft.Common.targets\\ImportAfter\\x.targets", 2)]
    public void Analyze_AWriteToAPlaceABuildImports_CountsAnImport(string task, string destination, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(Write(task, destination)));

        var integration = package.Analyze();

        Assert.Empty(integration.File(AutoTargets).Execs);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The controls: a write to bin/ or obj/ that no build imports by itself: 0.</summary>
    [Theory]
    [InlineData("Copy", "$(OutDir)x.txt")]
    [InlineData("Copy", "$(IntermediateOutputPath)x.cache")]
    [InlineData("WriteLinesToFile", "$(OutDir)x.txt")]
    [InlineData("WriteLinesToFile", "$(IntermediateOutputPath)x.cache")]
    public void Analyze_AWriteToAPlaceNoBuildImports_IsNotCounted(string task, string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(Write(task, destination)));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W3, the packages.config layout
    /// <summary>
    /// A write into a packages.config <c>packages\Acme.Tool.1.0.0\</c> folder: since review round 20 Own maps that folder to
    /// the package's own (Package anchor), so the write is no write outside the package, but the package's folder is
    /// written, so its auto-imported files count (round 17 counted the write too). The controls name another package
    /// (<c>Acme.Tool.Extras.1.0.0</c>): not mapped, so only the write outside counts. With two auto-imported files (.targets
    /// and .props) the two reasons count differently: the package's folder 2 (both files), another package's 1 (the write).
    /// </summary>
    [Theory]
    [InlineData("$(SolutionDir)packages\\Acme.Tool.1.0.0\\build\\Acme.Tool.targets", 2)]
    [InlineData("D:\\src\\packages\\Acme.Tool.1.0.0\\x", 2)]
    [InlineData("$(SolutionDir)packages\\Acme.Tool.Extras.1.0.0\\x", 1)]
    [InlineData("D:\\src\\packages\\Acme.Tool.Extras.1.0.0\\x", 1)]
    public void Analyze_AWriteIntoAPackagesConfigFolder_CountsImports(string destination, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project(""));
        package.Add(AutoTargets, Target(Write("Copy", destination)));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The control: <c>Acme.Toolbox</c> only shares a prefix with the package's id, under bin/ (no packages segment): no
    /// rule fires, 0.
    /// </summary>
    [Fact]
    public void Analyze_AWriteIntoAFolderSharingOnlyThePackagesPrefix_IsNotCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(Write("Copy", "$(OutDir)Acme.Toolbox\\x")));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W4, aliases of the MsBuild and Dotnet anchors
    /// <summary>
    /// A write placed at the Dotnet or MsBuild anchor, then an Import of the same anchor by another property name
    /// (NetCoreRoot vs NetCoreTargetingPackRoot, MSBuildExtensionsPath\.. vs MSBuildBinPath): the write counts itself (1) and
    /// leaves the import unvouched (sdkStaged, 1): exactly 2, which pins the alias part (without it, 1; review round 17,
    /// W7). With no write, 0.
    /// </summary>
    [Theory]
    [InlineData("$(NetCoreRoot)packs\\x.targets", "$(NetCoreTargetingPackRoot)\\x.targets", true)]
    [InlineData("$(MSBuildExtensionsPath)\\..\\x.targets", "$(MSBuildBinPath)\\x.targets", true)]
    [InlineData("$(NetCoreRoot)packs\\x.targets", "$(NetCoreTargetingPackRoot)\\x.targets", false)]
    [InlineData("$(MSBuildExtensionsPath)\\..\\x.targets", "$(MSBuildBinPath)\\x.targets", false)]
    public void Analyze_AWriteAtAnSdkAnchorThenAnImportByAnotherName_IsCounted(string destination, string import, bool write)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"{import}\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">"
            + (write ? $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFiles=\"{destination}\" />" : "") + "</Target>"));

        var integration = package.Analyze();

        Assert.Equal(write ? 2 : 0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: D1, absolute imports
    /// <summary>An absolute import is never vouched for, a system folder's included: 1 each.</summary>
    [Theory]
    [InlineData("C:\\Windows\\System32\\x.targets")]
    [InlineData("/usr/bin/x.targets")]
    public void Analyze_AnAbsoluteImport_IsCounted(string path)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"{path}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.Absolute);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string Write(string task, string destination) => task == "Copy"
        ? $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFiles=\"{destination}\" />"
        : $"<WriteLinesToFile File=\"{destination}\" Lines=\"&lt;Project /&gt;\" />";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private readonly MsBuildPackage package = new();
    #endregion
}
