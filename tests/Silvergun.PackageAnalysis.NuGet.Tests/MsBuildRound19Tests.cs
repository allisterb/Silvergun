namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 19 in <see cref="MsBuildAnalysis.Analyze"/>, the reviewer's probe cases (labels as in the review:
/// N, P, X, B, U, C, T). A versioned SDK by a Version attribute, an escaped or climbing SDK path, the item names
/// ResolveProjectReferences builds, a package-defined or task-set item, more names for bin\ and obj\, a write whose file
/// name is unresolved under a known folder, and CreateItem of the consumer's project. The package is Acme.Tool 1.0.0 with
/// tools/m.cmd and tools/m.exe. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound19Tests : IDisposable
{
    public MsBuildRound19Tests()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/m.exe", "MZ");
    }

    #region Methods: C1, W1 and S2, SDK imports
    /// <summary>
    /// A versioned SDK by a Version attribute (N4) or in the name (N4c), an SDK import whose Project climbs by escaped dots
    /// (N1), and an SDK whose name climbs (N3): each counts, exactly 1.
    /// </summary>
    [Theory]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Evil.Sdk\" Version=\"1.0.0\" />")]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Evil.Sdk/1.0.0\" />")]
    [InlineData("<Import Project=\"%2E%2E\\%2E%2E\\%2E%2E\\%2E%2E\\%2E%2E\\%2E%2E\\Users\\Public\\x.targets\" Sdk=\"Microsoft.NET.Sdk\" />")]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"..\\..\\..\\..\\..\\..\\Users\\Public\\evil\" />")]
    public void Analyze_AnSdkImportThatIsNoInstalledSdk_IsCounted(string import)
    {
        package.Add(AutoTargets, MsBuildTest.Project(import));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>The controls: an unversioned SDK's own Sdk.props, with or without a condition: 0.</summary>
    [Theory]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\" />")]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\" Condition=\"'$(X)' == ''\" />")]
    public void Analyze_AnUnversionedSdkImport_IsNotCounted(string import)
    {
        package.Add(AutoTargets, MsBuildTest.Project(import));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W2, the items ResolveProjectReferences builds
    /// <summary>
    /// A package-added item in Silvergun's project-reference list, naming $(TEMP)\x.proj (P1 and its siblings): counted, 1.
    /// <c>AnnotatedProjects</c> is not built by the SDK's MSBuild task (SetRidAgnosticValueForProjects only annotates it;
    /// review round 20, W3), but it stays in the list fail-closed, so it counts the same.
    /// </summary>
    [Theory]
    [InlineData("_MSBuildProjectReferenceExistent")]
    [InlineData("AnnotatedProjects")]
    [InlineData("ProjectReferenceWithConfiguration")]
    public void Analyze_AProjectReferenceItemToTemp_IsCounted(string item)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\"><ItemGroup><{item} Include=\"$(TEMP)\\x.proj\" /></ItemGroup></Target>"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The same naming the package's tools\x.proj (P2): the project is loaded and its Exec gates; 0 imports.</summary>
    [Fact]
    public void Analyze_AProjectReferenceItemToAPackageProject_LoadsIt_AndItsExecGates()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\"><ItemGroup><_MSBuildProjectReferenceExistent "
            + "Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" /></ItemGroup></Target>"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W3, package-defined and task-set items
    /// <summary>
    /// A task-set $(X) (ConvertToAbsolutePath of the package's tools\x.proj) built through a package item P = $(X) (X1), $(X)
    /// directly (X1c), or $(X) beside @(P) with P = $(X) (X3): the package defines the item, so no entry is the consumer's,
    /// and the unresolved path counts, exactly 1.
    /// </summary>
    [Theory]
    [InlineData("<ItemGroup><P Include=\"$(X)\" /></ItemGroup>", "@(P)")]
    [InlineData("", "$(X)")]
    [InlineData("<ItemGroup><P Include=\"$(X)\" /></ItemGroup>", "$(X);@(P)")]
    public void Analyze_AnMsBuildTaskBuildingATaskSetPath_IsCounted(string item, string projects)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target(ToAbsolute("PropertyName=\"X\""), item, $"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The package's own tools\x.proj through ConvertToAbsolutePath's Output item P (X2), then @(P): an accepted fail-closed
    /// limit (review round 19 tests; coordinator decision). A task's Output ItemName other than CreateItem is not read as a
    /// definition, so the task-set item is unseen and its project counts as unplaced rather than being read: a ViaTask
    /// import, tools/x.proj absent from Files (no load, no gating link), and the gate not clean through
    /// UnresolvedLoadedImports 1. (Merged with the round-19 `…_IsCounted` test of the same setup, review round 20 W3.)
    /// </summary>
    [Fact]
    public void Analyze_AnMsBuildTaskBuildingAPackageProjectThroughATaskSetItem_IsNotLoaded_ButCounted()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target(ToAbsolute("ItemName=\"P\""), "<MSBuild Projects=\"@(P)\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.proj");
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The controls: @(ProjectReference), and an item the consumer's own project defines from its full path (as
    /// Microsoft.Testing.Platform.MSBuild's _ProjectToTestWithTFM): 0.
    /// </summary>
    [Theory]
    [InlineData("", "@(ProjectReference)")]
    [InlineData("<ItemGroup><_ProjectToTestWithTFM Include=\"$(MSBuildProjectFullPath)\" /></ItemGroup>", "@(_ProjectToTestWithTFM)")]
    public void Analyze_AnMsBuildTaskBuildingTheConsumersProjects_IsNotCounted(string item, string projects)
    {
        package.Add(AutoTargets, Target(item, $"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W4, more names for bin\
    /// <summary>
    /// After a write to bin/, x.proj built by another name for bin\ (B8 <c>bin.\</c>, B9 through the solution, B10 through a
    /// scalar-led climb): counted, exactly 1.
    /// </summary>
    [Theory]
    [InlineData("bin.\\Debug\\net10.0\\x.proj")]
    [InlineData("$(SolutionDir)$(MSBuildProjectName)\\bin\\Debug\\net10.0\\x.proj")]
    [InlineData("$(MSBuildProjectFile)\\..\\bin\\Debug\\net10.0\\x.proj")]
    public void Analyze_AProjectBuiltByAnotherNameForBinAfterABinWrite_IsCounted(string projects)
    {
        package.Add(AutoTargets, Target("<WriteLinesToFile File=\"$(OutDir)x.proj\" Lines=\"x\" Overwrite=\"true\" />", $"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// B11c, bin\ with no write there: since review round 20 only the calling project itself or an exact item reference is
    /// the consumer's, so this project path counts, 1 (round 19 pinned it 0 as a control).
    /// </summary>
    [Fact]
    public void Analyze_AProjectBuiltFromBinWithNoBinWrite_IsCounted()
    {
        package.Add(AutoTargets, Target("<MSBuild Projects=\"bin\\Debug\\net10.0\\x.proj\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W5, a write with an unresolved name under a known folder
    /// <summary>A write to the solution folder with a property-function (U1) or task-set (U2) file name: counted, exactly 1.</summary>
    [Theory]
    [InlineData("", "$(SolutionDir)$([System.String]::Concat('Directory.Build','.props'))")]
    [InlineData("<ReadLinesFromFile File=\"$(MSBuildThisFileDirectory)n.txt\"><Output TaskParameter=\"Lines\" PropertyName=\"N\" /></ReadLinesFromFile>", "$(SolutionDir)$(N)")]
    public void Analyze_AWriteWithAnUnresolvedNameUnderAKnownFolder_IsCounted(string before, string file)
    {
        package.Add("build/n.txt", "x");
        package.Add(AutoTargets, Target(before, $"<WriteLinesToFile File=\"{file}\" Lines=\"x\" Overwrite=\"true\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>The controls: destinations whose folder Silvergun cannot place: 0.</summary>
    [Theory]
    [InlineData("$(PublishDir)%(RecursiveDir)x")]
    [InlineData("@(IntermediateAssembly)")]
    public void Analyze_AWriteToAnUnplacedFolder_IsNotCounted(string file)
    {
        package.Add(AutoTargets, Target($"<WriteLinesToFile File=\"{file}\" Lines=\"x\" Overwrite=\"true\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W6, CreateItem
    /// <summary>CreateItem of the consumer's own project (C1), or the same as an ItemGroup (C1c), then @(Self): the consumer's, 0.</summary>
    [Theory]
    [InlineData("<CreateItem Include=\"$(MSBuildProjectFullPath)\"><Output TaskParameter=\"Include\" ItemName=\"Self\" /></CreateItem>")]
    [InlineData("<ItemGroup><Self Include=\"$(MSBuildProjectFullPath)\" /></ItemGroup>")]
    public void Analyze_TheConsumersOwnProjectAsAnItem_IsNotCounted(string item)
    {
        package.Add(AutoTargets, Target(item, "<MSBuild Projects=\"@(Self)\" Targets=\"Foo\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>CreateItem of the package's tools\x.proj, then @(P) (C3): the project is loaded and its Exec gates; 0 imports.</summary>
    [Fact]
    public void Analyze_ACreateItemOfAPackageProject_LoadsIt_AndItsExecGates()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target("<CreateItem Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\"><Output TaskParameter=\"Include\" ItemName=\"P\" /></CreateItem>",
            "<MSBuild Projects=\"@(P)\" />"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: S1, a package file with a tilde
    /// <summary>A shipped package file with <c>~</c> in its name (T1) is the package's own: read and loaded, 0.</summary>
    [Fact]
    public void Analyze_AnImportOfAShippedPackageFileWithATilde_IsLoaded_AndNotCounted()
    {
        package.Add("tools/a~b.props", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)..\\tools\\a~b.props\" />"));

        var integration = package.Analyze();

        Assert.NotEqual(MsBuildLoad.None, integration.File("tools/a~b.props").Load);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The control: an unshipped tools/a~c.props may be an 8.3 name for another file: counted, 1.</summary>
    [Fact]
    public void Analyze_AnImportOfAnUnshippedPackagePathWithATilde_IsCounted()
    {
        package.Add("tools/a~b.props", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)..\\tools\\a~c.props\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private void AssertLoadedAndGates(MsBuildIntegration integration)
    {
        var proj = integration.File("tools/x.proj");
        Assert.NotEqual(MsBuildLoad.None, proj.Load);
        Assert.Contains(package.Full("tools/m.cmd"), Assert.Single(proj.Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    private static string ToAbsolute(string output) =>
        $"<ConvertToAbsolutePath Paths=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\"><Output TaskParameter=\"AbsolutePaths\" {output} /></ConvertToAbsolutePath>";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private static readonly string ExecProject = MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>");

    private readonly MsBuildPackage package = new();
    #endregion
}
