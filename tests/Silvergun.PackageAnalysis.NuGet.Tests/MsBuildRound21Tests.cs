namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Diagnostics;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 21 (the freeze review) in <see cref="MsBuildAnalysis.Analyze"/>, the reviewer's probe cases (labels
/// as in the review: CF, AN, SEP, OW, HG, COST). NuGet makes items of the package's own contentFiles/, content/, runtimes/
/// and lib/ files, so when a loaded build task builds such an item every package file there that begins as an MSBuild
/// <c>&lt;Project&gt;</c> is loaded (C1); a task Output ItemName MSBuild expands may be any SDK-built item (C2); Peek has its
/// own budget and counts one cut when spent (W1); a separator holding an expression is no plain separator (S1); item names
/// compare trimmed (S2). The package is Acme.Tool 1.0.0 with tools/m.cmd and tools/m.exe. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound21Tests : IDisposable
{
    public MsBuildRound21Tests()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/m.exe", "MZ");
    }

    #region Methods: C1, NuGet's items of the package's own files
    /// <summary>
    /// A loaded MSBuild task building an item NuGet makes of package assets (CF1 @(None), CF2 @(Content->'%(FullPath)'), CF3
    /// @(RuntimeTargetsCopyLocalItems)): the package's project file there (x.proj, or an x.xml that begins as a Project) is
    /// loaded, and its Exec of tools/m.cmd gates.
    /// </summary>
    [Theory]
    [InlineData("contentFiles/any/any/x.proj", "<MSBuild Projects=\"@(None)\" Condition=\"'%(Extension)' == '.proj'\" />")]
    [InlineData("contentFiles/any/any/x.xml", "<MSBuild Projects=\"@(Content->'%(FullPath)')\" ContinueOnError=\"true\" />")]
    [InlineData("runtimes/win-x64/native/x.proj", "<MSBuild Projects=\"@(RuntimeTargetsCopyLocalItems)\" ContinueOnError=\"true\" />")]
    public void Analyze_ABuildOfAnItemNuGetMakesOfPackageFiles_LoadsTheirProjects_AndTheyGate(string file, string task)
    {
        package.Add(file, ExecProjectThreeUp);
        package.Add(AutoTargets, Target(task));

        AssertLoadedAndGates(package.Analyze(), file);
    }

    /// <summary>The control (CF1c): the same files with no build task building an item: not loaded.</summary>
    [Fact]
    public void Analyze_PackageAssetProjectsWithNoBuildOfAnItem_AreNotLoaded()
    {
        package.Add("contentFiles/any/any/x.proj", ExecProjectThreeUp);
        package.Add("runtimes/win-x64/native/x.proj", ExecProjectThreeUp);
        package.Add(AutoTargets, Target("<Message Text=\"hi\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name.StartsWith("contentFiles/", StringComparison.Ordinal) || f.Name.StartsWith("runtimes/", StringComparison.Ordinal));
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }

    /// <summary>The control: a lib/ documentation XML (no Project) with @(None) built: not read, and the pass is complete.</summary>
    [Fact]
    public void Analyze_ALibDocumentationFile_IsNotLoaded()
    {
        package.Add("lib/net8.0/Foo.xml", "<?xml version=\"1.0\"?>\n<doc><assembly><name>Foo</name></assembly></doc>\n");
        package.Add(AutoTargets, Target("<MSBuild Projects=\"@(None)\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name == "lib/net8.0/Foo.xml");
        Assert.True(integration.Pass.Complete);
    }

    /// <summary>A package asset that begins as a Project after a BOM, an XML declaration and a comment is still loaded, and gates.</summary>
    [Fact]
    public void Analyze_AProjectAfterABomADeclarationAndAComment_IsLoaded()
    {
        var bom = ((char)0xFEFF).ToString();
        package.Add("contentFiles/any/any/x.proj", bom + "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- a comment -->\n" + ExecProjectThreeUp);
        package.Add(AutoTargets, Target("<MSBuild Projects=\"@(None)\" />"));

        AssertLoadedAndGates(package.Analyze(), "contentFiles/any/any/x.proj");
    }
    #endregion

    #region Methods: C2 and S2, an Output ItemName MSBuild expands
    /// <summary>
    /// A task Output into <c>ItemName="$(N)"</c> (N = ProjectReference): each SDK-built item then counts as set by the
    /// package, and an unresolved build edge is added. AN1 CreateItem of the package's x.proj; AN2 ConvertToAbsolutePath
    /// plus MSBuild @(ProjectReference); AN3 CreateItem of a copy in obj/. Exact counts as src gives them.
    /// </summary>
    [Theory]
    [InlineData("<CreateItem Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\"><Output TaskParameter=\"Include\" ItemName=\"$(N)\" /></CreateItem>", 1)]
    [InlineData("<ConvertToAbsolutePath Paths=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\"><Output TaskParameter=\"AbsolutePaths\" ItemName=\"$(N)\" /></ConvertToAbsolutePath>"
        + "<MSBuild Projects=\"@(ProjectReference)\" />", 2)]
    [InlineData(CopyObj + "<CreateItem Include=\"$(IntermediateOutputPath)x.proj\"><Output TaskParameter=\"Include\" ItemName=\"$(N)\" /></CreateItem>", 1)]
    public void Analyze_AnOutputIntoAnExpandedItemName_IsCounted(string tasks, int expected)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup><N>ProjectReference</N></PropertyGroup>"
            + $"<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\">{tasks}</Target>"));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// CreateItem of a copy in obj/ into ProjectReference by its literal name (AN5c, the control) or with a trailing space
    /// (AN4): names compare trimmed, so both are the same ProjectReference edge, and both count the same.
    /// </summary>
    [Theory]
    [InlineData("ProjectReference")]
    [InlineData("ProjectReference ")]
    public void Analyze_AnOutputIntoProjectReferenceByNameOrWithASpace_IsTheSameEdge(string itemName)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\">" + CopyObj
            + $"<CreateItem Include=\"$(IntermediateOutputPath)x.proj\"><Output TaskParameter=\"Include\" ItemName=\"{itemName}\" /></CreateItem></Target>"));

        var integration = package.Analyze();

        Assert.Contains(integration.File(AutoTargets).Imports, i => i.ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W1 and W2, the look's budget
    /// <summary>
    /// 1000 items each peeking <c>$(P)$(P)</c> (P eight definitions of 60K): the looks together pass Peek's own budget
    /// (DefaultBudgetChars), which then counts one cut, so the pass is not complete; and the looks stop, so it is fast (the
    /// review measured 43 s unbudgeted). Flat fixture, built in code, under MaxFileBytes.
    /// </summary>
    [Fact]
    public void Analyze_PeeksPastTheirBudget_CountACut_AndFinishFast()
    {
        var big = new string('a', 60000);
        var defs = string.Concat(Enumerable.Range(0, 8).Select(k => $"<P>{big}{k}</P>"));
        var items = string.Concat(Enumerable.Range(0, 1000).Select(k => $"<I{k} Include=\"$(P)$(P)\" />"));
        package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup>" + defs + "</PropertyGroup><ItemGroup>" + items + "</ItemGroup>"));
        Assert.True(new System.IO.FileInfo(package.Full(AutoTargets)).Length < MsBuildAnalysis.MaxFileBytes);

        var clock = Stopwatch.StartNew();
        var integration = package.Analyze();
        clock.Stop();

        Assert.Equal(1, integration.Pass.ValuesCut);
        Assert.False(integration.Pass.Complete);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }

    /// <summary>
    /// The pass's own budget is restored around each look (review round 21, W5): with a small budgetChars that the looks
    /// together exceed, but under Peek's own budget, nothing is spent or cut, and the pass is complete.
    /// </summary>
    [Fact]
    public void Analyze_PeeksPastAPassBudgetButNotTheirOwn_LeaveThePassComplete()
    {
        var big = new string('a', 10000);
        var items = string.Concat(Enumerable.Range(0, 50).Select(k => $"<I{k} Include=\"$(P)\" />"));
        package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><P>{big}</P></PropertyGroup><ItemGroup>{items}</ItemGroup>"));

        var integration = package.Analyze(budgetChars: 100_000);

        Assert.False(integration.Pass.ExpansionBudgetSpent);
        Assert.Equal(0, integration.Pass.ValuesCut);
        Assert.True(integration.Pass.Complete);
    }

    /// <summary>
    /// 600 distinct glob items (HG1): the hook's globs pass MaxGlobs, and src counts the cuts, so the pass is not complete:
    /// an accepted fail-closed cost (review round 21, W2). The control (HG1c), 600 plain items, is complete.
    /// </summary>
    [Theory]
    [InlineData("\\*.txt", false)]
    [InlineData("\\a.txt", true)]
    public void Analyze_ManyItemsForTheHook_CutOnlyWithGlobs(string tail, bool complete)
    {
        var items = string.Concat(Enumerable.Range(0, 600).Select(n => $"<G{n} Include=\"$(MSBuildThisFileDirectory)..\\tools\\g{n}{tail}\" />"));
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup>" + items + "</ItemGroup>"));

        var integration = package.Analyze();

        Assert.Equal(complete, integration.Pass.ValuesCut == 0);
        Assert.Equal(complete, integration.Pass.Complete);
    }
    #endregion

    #region Methods: S1 and W5, Projects entries
    /// <summary>
    /// A separator holding an expression (SEP1, <c>@(ProjectReference, ';$(MSBuildThisFileDirectory)..\tools\x.proj;')</c>)
    /// is no plain separator, so the reference is not exact: counted 1. The plain <c>';'</c> separator: 0.
    /// </summary>
    [Theory]
    [InlineData("@(ProjectReference, ';$(MSBuildThisFileDirectory)..\\tools\\x.proj;')", 1)]
    [InlineData("@(ProjectReference, ';')", 0)]
    public void Analyze_AnItemSeparator_IsExactOnlyWhenPlain(string projects, int expected)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>An unbalanced parenthesis or quote leaves one non-item entry, which counts, exactly 1.</summary>
    [Theory]
    [InlineData("@(ProjectReference")]
    [InlineData("@(ProjectReference, ';)")]
    public void Analyze_AnUnbalancedProjectsValue_IsOneCountedEntry(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W5, Own
    /// <summary>
    /// The package's folder by a project-relative packages-layout alias (OW4): mapped to the package's own, so x.proj is
    /// loaded and its Exec gates; 0 imports. (A 4-part spelling of the version is another folder: see OW7 below.)
    /// </summary>
    [Theory]
    [InlineData("packages\\acme.tool\\1.0.0\\tools\\x.proj")]
    public void Analyze_ThePackagesFolderByALayoutAlias_IsMapped(string projects)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.proj");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// OW7: NuGet writes the normalized version folder (1.0.0 for this package), so another spelling of the version
    /// (1.0.0.0) is another folder: not mapped, x.proj is not read, and the project counts, exactly 1 (fails closed).
    /// </summary>
    [Fact]
    public void Analyze_AFourPartVersionFolderForAThreePartVersion_IsNotMapped_ButCounted()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target("<MSBuild Projects=\"$(SolutionDir)packages\\acme.tool\\1.0.0.0\\tools\\x.proj\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.proj");
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// Another package sharing only a prefix (OW2 <c>Acme.Tool.Extra.1.0.0</c>), or a climb out of this package's folder into
    /// another (OW5): not mapped, x.proj not loaded, counted 1.
    /// </summary>
    [Theory]
    [InlineData("$(SolutionDir)packages\\Acme.Tool.Extra.1.0.0\\tools\\x.proj")]
    [InlineData("$(SolutionDir)packages\\Acme.Tool.1.0.0\\..\\Evil.1.0.0\\x.proj")]
    public void Analyze_AnotherPackagesFolder_IsNotMapped(string projects)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.proj");
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// OW1, the accepted residual: <c>$(TEMP)\packages\acme.tool\1.0.0\</c> is mapped to the package's own like any packages
    /// layout under any anchor, so with no write there the Import reads the package's db.props: loaded, its Exec gates, 0.
    /// </summary>
    [Fact]
    public void Analyze_APackagesLayoutUnderTemp_IsMapped_AnAcceptedResidual()
    {
        package.Add("tools/db.props", MsBuildTest.Project("<Target Name=\"Z\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>"));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(TEMP)\\packages\\acme.tool\\1.0.0\\tools\\db.props\" />"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/db.props");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private void AssertLoadedAndGates(MsBuildIntegration integration, string file)
    {
        var loaded = integration.File(file);
        Assert.NotEqual(MsBuildLoad.None, loaded.Load);
        Assert.Contains(package.Full("tools/m.cmd"), Assert.Single(loaded.Execs).Runs);
        Assert.Contains(BuildExecLinks.Of(integration, Report()), l => l.Gates);
    }

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";
    private const string CopyObj = "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" DestinationFolder=\"$(IntermediateOutputPath)\" />";

    private static readonly string ExecProject = MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>");
    private static readonly string ExecProjectThreeUp = MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)..\\..\\..\\tools\\m.cmd\" /></Target>");

    private readonly MsBuildPackage package = new();
    #endregion
}
