namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Diagnostics;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 18 in <see cref="MsBuildAnalysis.Analyze"/>, the reviewer's probe cases (labels as in the review:
/// I, A, D, F, B, S, PR, perfB). A package file named another way (trailing dot, <c>::$DATA</c>, a dotted folder) is looked
/// up as Win32 opens it (C1); every Stagers write and redirect is judged where it lands, a pending copy too (C2); the item
/// exemption is per <c>;</c> entry (C3); a Project-anchored bin\/obj\ path counts once the package writes to bin/ or obj/
/// (W1); the path-matching cap is 260 characters (W2); an SDK import with a rooted or climbing Project, a package-added
/// ProjectReference, and a CreateItem Include are load edges (W3/W4). The package is Acme.Tool 1.0.0 with tools/m.cmd and
/// tools/m.exe. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound18Tests : IDisposable
{
    public MsBuildRound18Tests()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/m.exe", "MZ");
    }

    #region Methods: C1, a package file named another way (I0-I5)
    /// <summary>
    /// An Import of tools\db.props by its name (I0, the control) or another name Win32 opens the same file by (I1 trailing
    /// dot, I2 <c>::$DATA</c>, I3 a dotted folder): the file is read and loaded, and its Exec of m.cmd gates; no import counts.
    /// </summary>
    [Theory]
    [InlineData("tools\\db.props")]
    [InlineData("tools\\db.props.")]
    [InlineData("tools\\db.props::$DATA")]
    [InlineData("tools.\\db.props")]
    public void Analyze_AnImportOfAPackageFileByAnyName_LoadsIt_AndItsExecGates(string path)
    {
        var script = package.Full("tools/m.cmd");
        package.Add("tools/db.props", MsBuildTest.Project("<Target Name=\"Z\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>"));
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"$(MSBuildThisFileDirectory)..\\{path}\" />"));

        var integration = package.Analyze();

        var db = integration.File("tools/db.props");
        Assert.NotEqual(MsBuildLoad.None, db.Load);
        Assert.Contains(script, Assert.Single(db.Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>An MSBuild task building tools\x.proj (I5, the control) or tools\x.proj. (I4): loaded, and its Exec gates.</summary>
    [Theory]
    [InlineData("tools\\x.proj")]
    [InlineData("tools\\x.proj.")]
    public void Analyze_AnMsBuildTaskBuildingAPackageProjectByAnyName_LoadsIt_AndItsExecGates(string path)
    {
        var script = package.Full("tools/m.cmd");
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"$(MSBuildThisFileDirectory)..\\{path}\" />"));

        var integration = package.Analyze();

        var proj = integration.File("tools/x.proj");
        Assert.NotEqual(MsBuildLoad.None, proj.Load);
        Assert.Contains(script, Assert.Single(proj.Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C2, every write judged where it lands (A0-A5, D1-D6)
    /// <summary>
    /// A copy of tools\db.props, by its name or another (trailing dot, <c>::$DATA</c>, an 8.3 name, a dotted folder), to
    /// Directory.Build.props or Temp: the write counts where it lands, exactly 1, whether the copy is staged or pending.
    /// </summary>
    [Theory]
    [InlineData("tools\\db.props", "$(SolutionDir)Directory.Build.props")]
    [InlineData("tools\\db.props.", "$(SolutionDir)Directory.Build.props")]
    [InlineData("tools\\db.props::$DATA", "$(SolutionDir)Directory.Build.props")]
    [InlineData("tools\\DBPROP~1.PRO", "$(SolutionDir)Directory.Build.props")]
    [InlineData("tools.\\db.props", "$(SolutionDir)Directory.Build.props")]
    [InlineData("tools\\db.props.", "$(TEMP)\\x.props")]
    public void Analyze_ACopyOfAPackageFileByAnyName_CountsTheWrite(string source, string destination)
    {
        package.Add("tools/db.props", MsBuildTest.Project("<Target Name=\"Z\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>"));
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\{source}\" DestinationFiles=\"{destination}\" />"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A count that depends on the alias (review round 19): tools\db.props, or db.props., copied to $(ProgramFiles)\inc, then
    /// an Import of $(ProgramFiles)\inc\db.props. The source is matched to the package file either way (PackageSources), so
    /// the copy stages $(ProgramFiles)\inc: the write (1) and the import under it (1) count, exactly 2. Were the alias not
    /// matched, the copy would stay pending and the import vouched for: 1.
    /// </summary>
    [Theory]
    [InlineData("tools\\db.props")]
    [InlineData("tools\\db.props.")]
    public void Analyze_ACopyOfAPackageFileByAnyNameIntoASystemFolder_StagesItForAnImport(string source)
    {
        package.Add("tools/db.props", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\inc\\db.props\" />\n"
            + $"<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\{source}\" DestinationFolder=\"$(ProgramFiles)\\inc\" /></Target>"));

        var integration = package.Analyze();

        Assert.NotEmpty(Assert.Single(integration.File(AutoTargets).Writes).PackageSources);
        Assert.Equal(2, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A copy or move of a system file (pending: no package source, a source Silvergun vouches for) to git.exe in the
    /// solution, to Directory.Build.targets, or to an ImportAfter folder (D1, D2, D5), and the control of a package file to
    /// the same git.exe (D6): each write counts where it lands, exactly 1.
    /// </summary>
    [Theory]
    [InlineData("<Copy SourceFiles=\"$(windir)\\System32\\cmd.exe\" DestinationFiles=\"$(SolutionDir)git.exe\" />")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildToolsPath)\\Microsoft.Common.targets\" DestinationFiles=\"$(SolutionDir)Directory.Build.targets\" />")]
    [InlineData("<Move SourceFiles=\"$(MSBuildToolsPath)\\Microsoft.Common.targets\" DestinationFiles=\"$(LOCALAPPDATA)\\Microsoft\\MSBuild\\Current\\Microsoft.Common.targets\\ImportAfter\\x.targets\" />")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.exe\" DestinationFiles=\"$(SolutionDir)git.exe\" />")]
    public void Analyze_ACopyOfASystemOrPackageFile_CountsTheWrite(string copy)
    {
        package.Add(AutoTargets, Target(copy));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C3, the item exemption per entry (F1-F3)
    /// <summary>
    /// A path Silvergun cannot place, from a property function (F1), the same with an <c>'@('</c> in a string literal (F2), a
    /// task-set $(P) (F3c), or $(P) beside @(ProjectReference) (F3): no entry is an item's, so each counts, exactly 1.
    /// </summary>
    [Theory]
    [InlineData("", "$([System.IO.File]::ReadAllText('$(MSBuildThisFileDirectory)p.txt'))")]
    [InlineData("", "$([System.IO.File]::ReadAllText('$(MSBuildThisFileDirectory)p.txt').Replace('@(', ''))")]
    [InlineData(ReadP, "$(P)")]
    [InlineData(ReadP, "$(P);@(ProjectReference)")]
    public void Analyze_AnUnplacedProjectThatIsNoItems_IsCounted(string before, string projects)
    {
        package.Add("build/p.txt", "x");
        package.Add(AutoTargets, Target(before, $"<MSBuild Projects=\"{projects}\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W1, bin\ and obj\ by a project path (B1-B7)
    /// <summary>
    /// The package writes x.proj to bin/ (B1) or copies its tools/x.proj to obj/ (B2), then builds it by a project path
    /// (<c>bin\Debug\…</c>, <c>obj\Debug\…</c>): the Project-anchored bin\/obj\ path counts once the package writes there, 1.
    /// The control B3 builds the copy by $(IntermediateOutputPath), an anchor no import is vouched for: 1 as well.
    /// </summary>
    [Theory]
    [InlineData("<WriteLinesToFile File=\"$(OutDir)x.proj\" Lines=\"x\" Overwrite=\"true\" />", "$(MSBuildProjectDirectory)\\bin\\Debug\\net10.0\\x.proj")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" DestinationFolder=\"$(IntermediateOutputPath)\" />", "obj\\Debug\\net10.0\\x.proj")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" DestinationFolder=\"$(IntermediateOutputPath)\" />", "$(IntermediateOutputPath)x.proj")]
    public void Analyze_AProjectThePackageWritesToBinOrObjThenBuilds_IsCounted(string write, string projects)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target(write, $"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The same bin\ project path with no write to bin/ or obj/: since review round 20 a built project is the consumer's only
    /// when it is the calling project itself or an exact item reference, so any other project path counts, 1 (round 19
    /// pinned this control 0).
    /// </summary>
    [Fact]
    public void Analyze_AProjectBuiltFromBinWithNoBinOrObjWrite_IsCounted()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target("<MSBuild Projects=\"$(MSBuildProjectDirectory)\\bin\\Debug\\net10.0\\x.proj\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>A write that climbs out of bin/ by any name (B4-B7) lands outside bin/ and obj/: counted, exactly 1.</summary>
    [Theory]
    [InlineData("$(OutDir)..\\..\\..\\x.txt")]
    [InlineData("$(TargetPath)\\..\\..\\x.txt")]
    [InlineData("$(OutDir)a\\..\\..\\x.txt")]
    [InlineData("$(OutDir)%2E%2E\\x.txt")]
    public void Analyze_AWriteClimbingOutOfBin_IsCounted(string file)
    {
        package.Add(AutoTargets, Target($"<WriteLinesToFile File=\"{file}\" Lines=\"x\" Overwrite=\"true\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W3 and W4, SDK imports, ProjectReference and CreateItem
    /// <summary>An SDK import with a rooted (S1) or climbing (S2) Project loads that file in this build: counted, exactly 1.</summary>
    [Theory]
    [InlineData("$(TEMP)\\x.targets")]
    [InlineData("..\\..\\..\\..\\..\\..\\Users\\Public\\x.targets")]
    public void Analyze_AnSdkImportWithAnEscapingProject_IsCounted(string project)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"{project}\" Sdk=\"Microsoft.NET.Sdk\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>The control: the SDK's own Sdk.targets: 0.</summary>
    [Fact]
    public void Analyze_AnSdkImportOfSdkTargets_IsNotCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"Sdk.targets\" Sdk=\"Microsoft.NET.Sdk\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>A package-added ProjectReference to $(TEMP)\x.proj (PR1) is an MSBuild-task edge: counted, exactly 1.</summary>
    [Fact]
    public void Analyze_AProjectReferenceToTemp_IsCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><ProjectReference Include=\"$(TEMP)\\x.proj\" /></ItemGroup>"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Imports).ViaTask);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>A package-added ProjectReference to its own tools\x.proj (PR2): the project is loaded and its Exec gates; 0 imports.</summary>
    [Fact]
    public void Analyze_AProjectReferenceToAPackageProject_LoadsIt_AndItsExecGates()
    {
        var script = package.Full("tools/m.cmd");
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><ProjectReference Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" /></ItemGroup>"));

        var integration = package.Analyze();

        var proj = integration.File("tools/x.proj");
        Assert.NotEqual(MsBuildLoad.None, proj.Load);
        Assert.Contains(script, Assert.Single(proj.Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>CreateItem's Include defines its output item (F4): @(P) with P = $(TEMP)\x.proj counts, exactly 1.</summary>
    [Fact]
    public void Analyze_ACreateItemOfATempProjectThenBuilt_IsCounted()
    {
        package.Add(AutoTargets, Target("<CreateItem Include=\"$(TEMP)\\x.proj\"><Output TaskParameter=\"Include\" ItemName=\"P\" /></CreateItem>",
            "<MSBuild Projects=\"@(P)\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.Temp);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W2, the staging rounds' cost (perfB)
    /// <summary>
    /// perfB at a size inside the package budget: a 17-link chain of copies inside the package folder plus 2500 copies of a
    /// 1000-char system path to bin/ (about 2.6 MB, one file under MaxFileBytes). Before the 260-char cap each pending source
    /// was matched prefix by prefix every round (10.6 s, 20 GB in the review's Debug probe). Values are not cut. The writes
    /// into the package folder leave its auto-imported file unvouched (1); the bin/ writes count nothing.
    /// </summary>
    [Fact]
    public void Analyze_AChainBesideManyLongSources_FinishesFast()
    {
        const int heavy = 2500, links = 17;
        var copy = "<Copy SourceFiles=\"$(windir)\\" + string.Concat(Enumerable.Repeat("a\\", 500)) + "x.exe\" DestinationFolder=\"$(OutDir)\" />";
        var chain = Enumerable.Range(0, links).Select(k => k == 0
            ? "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"$(MSBuildThisFileDirectory)s1\" />"
            : $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)s{k}\\m.cmd\" DestinationFolder=\"$(MSBuildThisFileDirectory)s{k + 1}\" />");
        package.Add(AutoTargets, Target([.. chain, .. Enumerable.Repeat(copy, heavy)]));
        Assert.True(new System.IO.FileInfo(package.Full(AutoTargets)).Length < MsBuildAnalysis.MaxFileBytes);

        var clock = Stopwatch.StartNew();
        var integration = package.Analyze();
        clock.Stop();

        Assert.Equal(links + heavy, integration.File(AutoTargets).Writes.Count);
        Assert.False(integration.Pass.ExpansionBudgetSpent);
        Assert.Equal(0, integration.Pass.ValuesCut);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private const string ReadP = "<ReadLinesFromFile File=\"$(MSBuildThisFileDirectory)p.txt\"><Output TaskParameter=\"Lines\" PropertyName=\"P\" /></ReadLinesFromFile>";

    private static readonly string ExecProject = MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>");

    private readonly MsBuildPackage package = new();
    #endregion
}
