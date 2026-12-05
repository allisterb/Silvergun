namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 20 in <see cref="MsBuildAnalysis.Analyze"/> (user decision: structural fix, then freeze), the
/// reviewer's probe cases (labels as in the review: TR, CR, IB, SL, PK). A built project is the consumer's only when it is
/// the calling project itself or an exact item reference (<c>@(Name)</c>, <c>@(Name-&gt;'%(FullPath)')</c>,
/// <c>@(Name, ';')</c>) of an item the package does not define; Own maps the package's folder under any anchor or climb
/// (version-checked); a task's Output into an item the SDK builds is an edge; the SDK import's Project is split as a list;
/// and any package item naming a package .props/.targets/*proj loads it. The package is Acme.Tool 1.0.0 with tools/m.cmd and
/// tools/m.exe. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound20Tests : IDisposable
{
    public MsBuildRound20Tests()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/m.exe", "MZ");
    }

    #region Methods: C1, item transforms
    /// <summary>
    /// An item transform whose body is the package's text: after a copy of tools/x.proj into obj/ (TR1, by MSBuild Projects;
    /// TR6, by a ProjectReference item), or with no write (TR2 a rooted body, TR3 a Replace): no exact item reference, so each
    /// counts, exactly 1.
    /// </summary>
    [Theory]
    [InlineData(CopyToObj + "<MSBuild Projects=\"@(IntermediateAssembly->'%(RootDir)%(Directory)x.proj')\" />")]
    [InlineData(CopyToObj + "<ItemGroup><ProjectReference Include=\"@(IntermediateAssembly->'%(RootDir)%(Directory)x.proj')\" /></ItemGroup>")]
    [InlineData("<MSBuild Projects=\"@(ProjectReference->'%(RootDir)Users\\Public\\x.proj')\" />")]
    [InlineData("<MSBuild Projects=\"@(ProjectReference->Replace('.csproj','.x.proj'))\" />")]
    public void Analyze_AnItemTransformWithPackageText_IsCounted(string tasks)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target(tasks));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>The controls: exact references to the consumer's ProjectReference items: 0.</summary>
    [Theory]
    [InlineData("@(ProjectReference)")]
    [InlineData("@(ProjectReference->'%(FullPath)')")]
    [InlineData("@(ProjectReference, ',')")]
    // Split at ';' only outside parentheses and quotes (Entries), so the ';' separator stays inside the reference.
    [InlineData("@(ProjectReference, ';')")]
    public void Analyze_AnExactReferenceToTheConsumersItems_IsNotCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: splitting a Projects list
    /// <summary>
    /// Entries split at ';' only outside parentheses and quotes: a property function joining two projects with ';' is one
    /// non-item entry (a path Silvergun cannot place), and a real two-entry list still splits, so its $(TEMP) entry counts.
    /// Each counts, exactly 1 (the join pinned as src gives it).
    /// </summary>
    [Theory]
    [InlineData("$([System.String]::Join(';', 'a.proj', 'b.proj'))")]
    [InlineData("$(TEMP)\\x.proj;@(ProjectReference)")]
    public void Analyze_AProjectsValueWithASemicolon_SplitsOnlyOutsideParentheses(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C2, a task's Output into an item the SDK builds
    /// <summary>CreateItem of the package's tools\x.proj into ProjectReference (CR1): loaded, and its Exec gates; 0 imports.</summary>
    [Fact]
    public void Analyze_ACreateItemIntoProjectReferenceOfAPackageProject_LoadsIt_AndItsExecGates()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\"><CreateItem Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\">"
            + "<Output TaskParameter=\"Include\" ItemName=\"ProjectReference\" /></CreateItem></Target>"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.proj");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>ConvertToAbsolutePath's Output into _MSBuildProjectReferenceExistent (CR2): an unseen task-set item the SDK builds, 1.</summary>
    [Fact]
    public void Analyze_ATaskOutputIntoAnSdkBuiltItem_IsCounted()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"ResolveProjectReferences\"><ConvertToAbsolutePath Paths=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\">"
            + "<Output TaskParameter=\"AbsolutePaths\" ItemName=\"_MSBuildProjectReferenceExistent\" /></ConvertToAbsolutePath></Target>"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C3, more items the SDK builds
    /// <summary>
    /// _InnerBuildProjects (in the multi-targeting file, IB1) or _StaticWebAssetProjectReference naming the package's
    /// tools\x.proj: loaded, and its Exec gates; 0 imports.
    /// </summary>
    [Theory]
    [InlineData(MultiTargets, "_InnerBuildProjects")]
    [InlineData(AutoTargets, "_StaticWebAssetProjectReference")]
    public void Analyze_AnSdkBuiltItemNamingAPackageProject_LoadsIt_AndItsExecGates(string file, string item)
    {
        package.Add("tools/x.proj", ExecProject);
        if (file != AutoTargets)
            package.Add(AutoTargets, MsBuildTest.Project(""));
        package.Add(file, MsBuildTest.Project($"<ItemGroup><{item} Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" /></ItemGroup>"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.proj");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The same items naming $(TEMP)\x.proj (IB2): counted, exactly 1.</summary>
    [Theory]
    [InlineData(MultiTargets, "_InnerBuildProjects")]
    [InlineData(AutoTargets, "_StaticWebAssetProjectReference")]
    public void Analyze_AnSdkBuiltItemNamingTemp_IsCounted(string file, string item)
    {
        if (file != AutoTargets)
            package.Add(AutoTargets, MsBuildTest.Project(""));
        package.Add(file, MsBuildTest.Project($"<ItemGroup><{item} Include=\"$(TEMP)\\x.proj\" /></ItemGroup>"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C4, an SDK import's Project as a list
    /// <summary>
    /// <c>Project="Sdk.props;C:\Users\runneradmin\.nuget\packages\acme.tool\1.0.0\tools\x.targets"</c> with an Sdk (SL1): Own
    /// maps the second entry to the package's tools/x.targets, which is loaded, and its Exec gates; 0 imports.
    /// </summary>
    [Fact]
    public void Analyze_AnSdkImportListNamingThePackagesFile_LoadsIt_AndItsExecGates()
    {
        package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"Z\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>"));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"Sdk.props;C:\\Users\\runneradmin\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\x.targets\" Sdk=\"Microsoft.NET.Sdk\" />"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.targets");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>An SDK import list whose second entry is $(TEMP)\x.targets: counted, exactly 1.</summary>
    [Fact]
    public void Analyze_AnSdkImportListNamingTemp_IsCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"Sdk.props;$(TEMP)\\x.targets\" Sdk=\"Microsoft.NET.Sdk\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C5, the package's folder through the solution's packages folder
    /// <summary>
    /// The package's tools\x.proj through packages.config's <c>$(SolutionDir)packages\Acme.Tool.1.0.0\</c> by MSBuild (PK1),
    /// or <c>packages\acme.tool\1.0.0\</c> by a ProjectReference (PK2): Own maps it, so it is loaded and its Exec gates; 0.
    /// </summary>
    [Theory]
    [InlineData("<Target Name=\"CP\" BeforeTargets=\"Build\"><MSBuild Projects=\"$(SolutionDir)packages\\Acme.Tool.1.0.0\\tools\\x.proj\" /></Target>")]
    [InlineData("<ItemGroup><ProjectReference Include=\"$(SolutionDir)packages\\acme.tool\\1.0.0\\tools\\x.proj\" /></ItemGroup>")]
    public void Analyze_APackageProjectThroughTheSolutionsPackagesFolder_LoadsIt_AndItsExecGates(string body)
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project(body));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.proj");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>Another version's folder (<c>Acme.Tool.0.9.0</c>) is not this package's: not mapped, not loaded, counted 1.</summary>
    [Fact]
    public void Analyze_AnotherVersionsFolderThroughTheSolution_IsCounted()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, Target("<MSBuild Projects=\"$(SolutionDir)packages\\Acme.Tool.0.9.0\\tools\\x.proj\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.proj");
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: the item hook
    /// <summary>A plain package item (None) naming the package's tools\x.proj loads it, and its Exec gates; 0 imports.</summary>
    [Fact]
    public void Analyze_APlainItemNamingAPackageProject_LoadsIt_AndItsExecGates()
    {
        package.Add("tools/x.proj", ExecProject);
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><None Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" /></ItemGroup>"));

        var integration = package.Analyze();

        AssertLoadedAndGates(integration, "tools/x.proj");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The control: an item naming a package file MSBuild cannot import or build (x.dll): not loaded, nothing counted.</summary>
    [Fact]
    public void Analyze_AnItemNamingANonMsBuildPackageFile_LoadsNothing()
    {
        package.Add("tools/x.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><None Include=\"$(MSBuildThisFileDirectory)..\\tools\\x.dll\" /></ItemGroup>"));

        var integration = package.Analyze();

        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.dll");
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The hook only peeks: an item whose value expands past MaxExpandedChars (five references to a 4000-char property) is
    /// cut while peeking, but the pass's budget and cut count are restored, so a package with nothing else is complete.
    /// Flat fixture, built in code.
    /// </summary>
    [Fact]
    public void Analyze_AnItemCutWhilePeeking_LeavesThePassComplete()
    {
        var big = new string('a', 4000);
        Assert.True(big.Length * 5 > MsBuildExpander.MaxExpandedChars);
        package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><Big>{big}</Big></PropertyGroup>\n"
            + "<ItemGroup><None Include=\"$(Big)$(Big)$(Big)$(Big)$(Big)\" /></ItemGroup>"));

        var integration = package.Analyze();

        Assert.Equal(0, integration.Pass.ValuesCut);
        Assert.False(integration.Pass.ExpansionBudgetSpent);
        Assert.True(integration.Pass.Complete);
    }
    #endregion

    #region Methods: exact shapes of the calling project
    /// <summary>The calling project itself, by full path or file name: the consumer's, 0.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectFullPath)")]
    [InlineData("$(MSBuildProjectFile)")]
    public void Analyze_TheCallingProjectItself_IsNotCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>Any other project in the project folder, relative or by its directory: no longer exempt, exactly 1.</summary>
    [Theory]
    [InlineData("other.proj")]
    [InlineData("$(MSBuildProjectDirectory)\\other.proj")]
    public void Analyze_AnotherProjectBesideTheCallingProject_IsCounted(string projects)
    {
        package.Add(AutoTargets, Target($"<MSBuild Projects=\"{projects}\" />"));

        Assert.Equal(1, package.Analyze().Pass.UnresolvedLoadedImports);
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
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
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
    private const string MultiTargets = "buildMultiTargeting/Acme.Tool.targets";
    private const string CopyToObj = "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.proj\" DestinationFolder=\"$(IntermediateOutputPath)\" />";

    private static readonly string ExecProject = MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Exec Command=\"$(MSBuildThisFileDirectory)m.cmd\" /></Target>");

    private readonly MsBuildPackage package = new();
    #endregion
}
