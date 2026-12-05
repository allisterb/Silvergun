namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Diagnostics;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 9 in <see cref="MsBuildAnalysis.Analyze"/>: the reviewer's repros, each a real-build bypass of the
/// round 8 gate. A loaded Exec counts in <see cref="MsBuildPass.StagedLoadedExecs"/> with no staging write when it runs or
/// names a Writable path (C1/C4/W1), or a project path under a staged destination (C2, S2); a copy's sources are unplaced
/// when they climb or sit where others write (C3); only this package's own version folder is its own (C5); ProgramData is
/// an anchor of its own, and an import of a staged path is counted (W2); and the destination match is a lookup, not a scan
/// (W3). The package is Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound9Tests : IDisposable
{
    #region Methods: C1, a package item the SDK copies to bin/
    /// <summary>
    /// C1: a None item with CopyToOutputDirectory puts tools/m.cmd in bin/ with no task of the package's own; an Exec of
    /// <c>$(OutDir)m.cmd</c> runs it. Output is Writable, so it counts with no staging write.
    /// </summary>
    [Fact]
    public void Analyze_AnItemCopiedToOutputThenAnExecOfOutDir_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project(
            "<ItemGroup><None Include=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" CopyToOutputDirectory=\"PreserveNewest\" Visible=\"false\" /></ItemGroup>\n"
            + "<Target Name=\"C1\" AfterTargets=\"Build\"><Exec Command=\"&quot;$(OutDir)m.cmd&quot; itemcopy\" /></Target>"));

        var integration = package.Analyze();

        var file = integration.File(AutoTargets);
        Assert.Empty(file.Writes);
        var exec = Assert.Single(file.Execs);
        Assert.Empty(exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Output && p.Path == "m.cmd" && p.Climbs == 0 && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods: C2, a relative argument a wrapper runs
    /// <summary>
    /// C2: a copy of tools/m.cmd to a project folder, then a wrapper (<c>call</c>, <c>cmd /c</c>) naming the copy by a relative
    /// path as an argument: the argument is in Programs and is under the destination, so it counts.
    /// </summary>
    [Theory]
    [InlineData("obj\\acme2", "call obj\\acme2\\m.cmd relarg", "obj/acme2/m.cmd")]
    [InlineData("obj\\acme2c", "cmd /c obj\\acme2c\\m.cmd", "obj/acme2c/m.cmd")]
    public void Analyze_ACopyToAProjectFolderThenAWrapperNamingTheCopy_IsCounted(string destination, string command, string path)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == destination.Replace('\\', '/'));
        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == path && p.Climbs == 0 && !p.Unresolved);
        Assert.DoesNotContain(exec.Programs, p => p.Path.Contains("relarg", StringComparison.Ordinal));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The same Exec with no copy names a project path with a folder (in Programs): not vouched for since review round 10
    /// (only a bare name is), so counted with nothing staged (round 9 pinned 0 as a control).
    /// </summary>
    [Theory]
    [InlineData("call obj\\acme2\\m.cmd relarg", "obj/acme2/m.cmd")]
    [InlineData("cmd /c obj\\acme2c\\m.cmd", "obj/acme2c/m.cmd")]
    public void Analyze_TheWrapperWithNoCopy_IsCounted(string command, string path)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == path);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: C3, sources Silvergun cannot vouch for
    /// <summary>
    /// C3: a copy from a climb out of the package's own folder (another version's folder beside it) to obj/, then an Exec
    /// of the copy: the source is unplaced, and the Exec counts.
    /// </summary>
    [Fact]
    public void Analyze_ACopyFromAClimbingPackageSourceThenAnExecOfTheCopy_IsUnplaced_AndCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(
            "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\..\\1.0.0\\tools\\m.cmd\" DestinationFolder=\"$(IntermediateOutputPath)acme3\" />",
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme3\\m.cmd&quot; c3\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Empty(copy.PackageSources);
        Assert.True(copy.SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// C3: a copy from Temp (where anyone can put a file) into a project folder, then an Exec of the copy by a project path:
    /// the source is unplaced, so the destination stages, and the Exec counts by destination.
    /// </summary>
    [Fact]
    public void Analyze_ACopyFromTempIntoAProjectFolderThenAnExecOfTheCopy_IsCountedByDestination()
    {
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"$(TEMP)\\x.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)\\t\" />",
            "<Exec Command=\"t\\x.cmd\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Empty(copy.PackageSources);
        Assert.True(copy.SourcesUnplaced);
        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "t/x.cmd");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// SourcesUnplaced on each kind of source, after Own: the package's own files (by its folder, or its own version through
    /// NuGetPackageRoot) are placed; a climb out of the package, another version or package, Temp, obj/, ProgramData, an
    /// absolute path and (since review round 10, C2; round 9 pinned them false) the consumer's own files, a project climb
    /// included, are not.
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildThisFileDirectory)..\\tools\\m.cmd", false)]
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0/tools/m.cmd", false)]
    [InlineData("$(MSBuildProjectDirectory)\\a.txt", true)]
    [InlineData("$(MSBuildProjectDirectory)\\..\\sibling\\a.txt", true)]
    [InlineData("$(MSBuildThisFileDirectory)..\\..\\1.0.0\\tools\\m.cmd", true)]
    [InlineData("$(NuGetPackageRoot)acme.tool/0.9.0/tools/m.cmd", true)]
    [InlineData("$(NuGetPackageRoot)other.pkg/1.0.0/tools/m.cmd", true)]
    [InlineData("$(TEMP)\\x.cmd", true)]
    [InlineData("$(IntermediateOutputPath)x.cmd", true)]
    [InlineData("$(ProgramData)\\x.cmd", true)]
    [InlineData("C:\\x\\m.cmd", true)]
    // SystemPlace's Absolute branch, reached only through a copy's sources since imports of absolute paths always count
    // (review round 16, W5): System32 and /usr/bin are system folders; C:\Windows\Temp is user-writable.
    [InlineData("C:\\Windows\\System32\\x.dll", false)]
    [InlineData("C:\\Windows\\Temp\\x.dll", true)]
    [InlineData("/usr/bin/x", false)]
    public void Analyze_SourcesUnplaced_FollowsWhereTheSourceIs(string source, bool unplaced)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"{source}\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />"));

        Assert.Equal(unplaced, Assert.Single(package.Analyze().File(AutoTargets).Writes).SourcesUnplaced);
    }
    #endregion

    #region Methods: C4, an archive made of package files
    /// <summary>C4: tools zipped to obj/, unzipped to obj/acme4, and the unzipped m.cmd run: counted.</summary>
    [Fact]
    public void Analyze_AZipOfToolsUnzippedToObjThenAnExecOfTheContent_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(
            "<ZipDirectory SourceDirectory=\"$(MSBuildThisFileDirectory)..\\tools\" DestinationFile=\"$(IntermediateOutputPath)t.zip\" Overwrite=\"true\" />",
            "<Unzip SourceFiles=\"$(IntermediateOutputPath)t.zip\" DestinationFolder=\"$(IntermediateOutputPath)acme4\" />",
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme4\\m.cmd&quot; c4\" />"));

        var integration = package.Analyze();

        var writes = integration.File(AutoTargets).Writes;
        Assert.Equal(["Unzip", "ZipDirectory"], writes.Select(w => w.Task).Order(StringComparer.Ordinal));
        Assert.True(Assert.Single(writes, w => w.Task == "Unzip").SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>C4: tools zipped into a project folder, then an Exec naming the archive there: counted by destination (ZipDirectory stages).</summary>
    [Fact]
    public void Analyze_AZipIntoAProjectFolderThenAnExecNamingIt_IsCountedByDestination()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(
            "<ZipDirectory SourceDirectory=\"$(MSBuildThisFileDirectory)..\\tools\" DestinationFile=\"$(MSBuildProjectDirectory)\\stage\\t.zip\" />",
            "<Exec Command=\"tar -xf stage\\t.zip\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == "stage/t.zip");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The same Exec with no ZipDirectory names a project path with a folder: not vouched for since review round 10, so
    /// counted with nothing staged (round 9 pinned 0 as a control).
    /// </summary>
    [Fact]
    public void Analyze_AnExecNamingAProjectArchiveWithNoZip_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"tar -xf stage\\t.zip\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    #endregion

    #region Methods: chained staging (round 9 tests, finding 2)
    /// <summary>
    /// A stager whose source is a project path an earlier stager wrote stages too: ZipDirectory of tools to stage\t.zip,
    /// Unzip of it to out; Copy of tools/m.cmd to a, Copy of a\m.cmd to out. An Exec of out\m.cmd counts. Since review
    /// round 10 a project source is SourcesUnplaced itself (round 9 pinned it false), so the second write stages without
    /// the chain; the chain through system folders is pinned in MsBuildRound10Tests.
    /// </summary>
    [Theory]
    [InlineData("<ZipDirectory SourceDirectory=\"$(MSBuildThisFileDirectory)..\\tools\" DestinationFile=\"$(MSBuildProjectDirectory)\\stage\\t.zip\" />",
        "<Unzip SourceFiles=\"$(MSBuildProjectDirectory)\\stage\\t.zip\" DestinationFolder=\"$(MSBuildProjectDirectory)\\out\" />")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)\\a\" />",
        "<Copy SourceFiles=\"$(MSBuildProjectDirectory)\\a\\m.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)\\out\" />")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"a\" />",
        "<Copy SourceFiles=\"a\\m.cmd\" DestinationFiles=\"out\\m.cmd\" />")]
    public void Analyze_AStagerCopyingAStagedProjectPathThenAnExecOfIt_IsCounted(string first, string second)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(first, second, "<Exec Command=\"out\\m.cmd\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes, w => w.Sources.Any(s => s.Anchor == MsBuildAnchor.Project));
        Assert.Empty(copy.PackageSources);
        Assert.True(copy.SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The second copy written before the first (document order does not matter): counted.</summary>
    [Fact]
    public void Analyze_AChainWrittenOutOfOrder_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"a\\m.cmd\" DestinationFolder=\"out\" />",
            CopyM("a"), "<Exec Command=\"out\\m.cmd\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>A three-link chain (tools → a → b → c), then an Exec of c\m.cmd: counted.</summary>
    [Fact]
    public void Analyze_AThreeLinkChain_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("a"), "<Copy SourceFiles=\"a\\m.cmd\" DestinationFolder=\"b\" />",
            "<Copy SourceFiles=\"b\\m.cmd\" DestinationFolder=\"c\" />", "<Exec Command=\"c\\m.cmd\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A chain of 24 links, longer than the 16 rounds the staging walk follows one link at a time: past them every pending
    /// copy stages, so the last destination is still staged. Flat: one Copy per link.
    /// </summary>
    [Fact]
    public void Analyze_AChainLongerThanTheRoundCap_StillStagesTheLastDestination()
    {
        const int links = 24;
        package.Add("tools/m.cmd", "echo");
        var copies = Enumerable.Range(1, links - 1).Select(i => $"<Copy SourceFiles=\"c{i - 1}\\m.cmd\" DestinationFolder=\"c{i}\" />");
        package.Add(AutoTargets, Target([CopyM("c0"), .. copies, $"<Exec Command=\"c{links - 1}\\m.cmd\" />"]));

        var integration = package.Analyze();

        Assert.Equal(links, integration.File(AutoTargets).Writes.Count);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A package file staged to a, and copies of consumer folders (src, ab) to out2 and out3: since review round 10 a
    /// consumer source is SourcesUnplaced and a project path with a folder is not vouched for, so both Execs count (round
    /// 9 pinned 0, reading these as unchained). The no-prefix chain match is pinned in MsBuildRound10Tests.
    /// </summary>
    [Fact]
    public void Analyze_ACopyOfAConsumerFolderThenAnExecOfIt_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("a"), "<Copy SourceFiles=\"src\\x.exe\" DestinationFolder=\"out2\" />",
            "<Copy SourceFiles=\"ab\\x.exe\" DestinationFolder=\"out3\" />", "<Exec Command=\"out2\\x.exe\" />", "<Exec Command=\"out3\\x.exe\" />"));

        var integration = package.Analyze();

        Assert.All(integration.File(AutoTargets).Writes.Where(w => w.PackageSources.Count == 0), w => Assert.True(w.SourcesUnplaced));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// With a staged destination Silvergun cannot place, a copy into inc, then an Import of inc\x.targets. Round 9 pinned
    /// the bare-name source 0 (no chain); since review round 10 a project source is SourcesUnplaced and a project import is
    /// not vouched for, so both count. Since review round 17 the write into the project folder (inc) counts too: 2. The
    /// folder/bare-name chain rule is pinned in MsBuildRound10Tests.
    /// </summary>
    [Theory]
    [InlineData("a\\x.targets", 2)]
    [InlineData("x.targets", 2)]
    public void Analyze_AChainFromAnUnplacedDestination_StagesASourceWithAFolder(string source, int expected)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildProjectDirectory)\\inc\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">"
            + "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(UndefinedDest)\" />\n"
            + $"<Copy SourceFiles=\"{source}\" DestinationFolder=\"inc\" /></Target>"));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>Sources holds a write's expanded SourceFiles paths, one per list entry.</summary>
    [Fact]
    public void Analyze_Sources_HoldsTheExpandedSourcePaths()
    {
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"a\\m.cmd;$(TEMP)\\t.cmd\" DestinationFolder=\"out\" />"));

        var sources = Assert.Single(package.Analyze().File(AutoTargets).Writes).Sources;

        Assert.Contains(sources, s => s.Anchor == MsBuildAnchor.Project && s.Path == "a/m.cmd");
        Assert.Contains(sources, s => s.Anchor == MsBuildAnchor.Temp && s.Path == "t.cmd");
        Assert.Equal(2, sources.Count);
    }
    #endregion

    #region Methods: an Exec that runs a package file gates instead (round 9 tests, finding 1)
    /// <summary>
    /// An Exec that runs the package's own tools/m.cmd and also names an obj/ path: it gates through its link (a strict
    /// finding), so it is not counted as staged as well.
    /// </summary>
    [Theory]
    [InlineData("&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot; &amp; &quot;$(IntermediateOutputPath)x.cmd&quot;")]
    [InlineData("&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot; &quot;$(IntermediateOutputPath)x.cmd&quot;")]
    public void Analyze_AnExecRunningAPackageFileAndNamingAnObjPath_GatesAndIsNotStaged(string command)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal([script], exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Intermediate && p.Path == "x.cmd");
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }
    #endregion

    #region Methods: C5, another version of this package
    /// <summary>
    /// C5: an Import of another version's folder (0.9.0, an old version left installed), guarded by Exists, is not the
    /// package's own: it is unplaced, reads no package file, and counts.
    /// </summary>
    [Fact]
    public void Analyze_AnImportOfAnotherVersionsFolder_IsUnresolved()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project(
            "<Import Project=\"$(NuGetPackageRoot)acme.tool/0.9.0/tools/x.xml\" Condition=\"Exists('$(NuGetPackageRoot)acme.tool/0.9.0/tools/x.xml')\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Contains(import.Resolved, p => p.Anchor == MsBuildAnchor.NuGetPackages && p.Path == "acme.tool/0.9.0/tools/x.xml");
        Assert.Empty(import.PackageFiles);
        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.xml");
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>C5: an Exec of a file in another version's folder runs no package file and counts as staged.</summary>
    [Theory]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool/0.9.0/tools/n.cmd&quot; xverexec")]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool/0.9.0/tools/m.cmd&quot; xverexec")]
    public void Analyze_AnExecOfAnotherVersionsFile_IsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/n.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.NuGetPackages && p.Path.StartsWith("acme.tool/0.9.0/", StringComparison.Ordinal));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }

    /// <summary>C5: the package's own version (1.0.0) still reads as its own: the import is read and its run of tools/m.cmd gates.</summary>
    [Fact]
    public void Analyze_TheOwnVersionsFolder_IsStillTheOwn_AndGatesThroughRuns()
    {
        var script = package.Add("tools/m.cmd", "echo");
        var x = package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(NuGetPackageRoot)acme.tool/1.0.0/tools/x.xml\" />"));
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/m.cmd&quot; own\" />"));

        var integration = package.Analyze();

        Assert.Equal([x], Assert.Single(integration.File(Props).Imports).PackageFiles);
        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal([script], Assert.Single(integration.File("tools/x.xml").Execs).Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.All(BuildExecLinks.Of(integration, Report()), l => Assert.True(l.Gates));
        Assert.Equal(2, BuildExecLinks.Of(integration, Report()).Count);
    }
    #endregion

    #region Methods: C5, version normalization
    /// <summary>
    /// The folder <c>$(NuGetPackageRoot)acme.tool/&lt;folder&gt;/</c> is the package's own when it equals the version as
    /// given or normalized (no +metadata, three parts at least, no leading zeros, a zero fourth part dropped, the -label
    /// kept), case-insensitively. Its own: the Exec runs tools/m.cmd, nothing staged; not: nothing runs, staged 1.
    /// </summary>
    [Theory]
    [InlineData("1.0.0", "1.0.0", true)]
    [InlineData("1.0", "1.0.0", true)]
    [InlineData("1.0", "1.0", true)]
    [InlineData("1.0.0.0", "1.0.0", true)]
    [InlineData("1.2.3.0", "1.2.3", true)]
    [InlineData("1.2.3.4", "1.2.3.4", true)]
    [InlineData("01.2.3", "1.2.3", true)]
    [InlineData("01.2.3", "01.2.3", true)]
    [InlineData("1.0.0+build", "1.0.0", true)]
    [InlineData("1.0.0-Beta", "1.0.0-beta", true)]
    [InlineData("1.0.0-Beta", "1.0.0-Beta", true)]
    [InlineData("1.0.0-beta.1+sha", "1.0.0-beta.1", true)]
    [InlineData("1.0.0", "1.0.1", false)]
    [InlineData("1.0.0", "0.9.0", false)]
    [InlineData("1.0.0", "1.0.0-beta", false)]
    [InlineData("1.0.0-Beta", "1.0.0", false)]
    [InlineData("1.2.3.4", "1.2.3", false)]
    [InlineData("1.0", "1.0.0.0", false)]
    [InlineData("1.0.0+build", "1.0.0-build", false)]
    [InlineData("2.0.0", "1.0.0", false)]
    public void Analyze_AVersionFolder_IsTheOwnOnlyWhenItMatchesTheVersion(string version, string folder, bool own)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"&quot;$(NuGetPackageRoot)acme.tool/{folder}/tools/m.cmd&quot; v\" />"));

        var integration = package.Analyze(version);

        Assert.Equal(own ? new[] { script } : [], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(own ? 0 : 1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The same through the user's packages folder (<c>~/.nuget/packages</c>, by USERPROFILE or %USERPROFILE%).</summary>
    [Theory]
    [InlineData("1.0", "&quot;$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;", true)]
    [InlineData("1.0.0.0", "&quot;$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;", true)]
    [InlineData("1.0.0.0", "&quot;%USERPROFILE%/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;", true)]
    [InlineData("1.0.0.0", "&quot;$(USERPROFILE)\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;", true)]
    [InlineData("1.0", "&quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;", true)]
    [InlineData("1.0.0", "&quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\0.9.0\\tools\\m.cmd&quot;", false)]
    [InlineData("1.0.0", "&quot;$(USERPROFILE)/.nuget/packages/acme.tool/0.9.0/tools/m.cmd&quot;", false)]
    [InlineData("1.0.0", "&quot;%USERPROFILE%/.nuget/packages/acme.tool/0.9.0/tools/m.cmd&quot;", false)]
    public void Analyze_AVersionFolderUnderTheUsersPackages_IsTheOwnOnlyWhenItMatches(string version, string command, bool own)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze(version);

        Assert.Equal(own ? new[] { script } : [], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(own ? 0 : 1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The package's own file through the packages folder with backslashes runs it and is not staged. The sh reading strips
    /// the backslashes into a Writable word (<c>{home}/.nugetpackagesacme.tool1.0.0toolsm.cmd</c>), but an Exec that runs a
    /// package file gates already, so it is not counted.
    /// </summary>
    [Theory]
    [InlineData("&quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;")]
    [InlineData("&quot;$(USERPROFILE)\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;")]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool\\1.0.0\\tools\\m.cmd&quot;")]
    [InlineData("&quot;$(NuGetPackageRoot)\\acme.tool\\1.0.0\\tools\\m.cmd&quot;")]
    public void Analyze_TheOwnFileByABackslashedPackagesFolderPath_IsNotStaged(string command)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>An Import by version folder: the matching one is read and placed; a mismatching one is unplaced and counted.</summary>
    [Theory]
    [InlineData("1.0", "1.0.0", true)]
    [InlineData("1.0.0-Beta", "1.0.0-beta", true)]
    [InlineData("1.0.0", "1.0.1", false)]
    public void Analyze_AnImportByVersionFolder_IsReadOnlyWhenItMatches(string version, string folder, bool own)
    {
        package.Add("tools/m.cmd", "echo");
        var x = package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project($"<Import Project=\"$(NuGetPackageRoot)acme.tool/{folder}/tools/x.xml\" />"));

        var integration = package.Analyze(version);

        Assert.Equal(own ? new[] { x } : [], Assert.Single(integration.File(Props).Imports).PackageFiles);
        Assert.Equal(own ? 0 : 1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>With no version, no packages-folder path maps to the package: its 1.0.0 folder is unplaced too.</summary>
    [Fact]
    public void Analyze_WithNoVersion_NothingMapsToThePackage()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(NuGetPackageRoot)acme.tool/1.0.0/tools/x.xml\" />"));
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/m.cmd&quot;\" />",
            "<Exec Command=\"&quot;$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;\" />"));

        var integration = package.Analyze(version: null);

        Assert.Empty(Assert.Single(integration.File(Props).Imports).PackageFiles);
        Assert.All(integration.File(AutoTargets).Execs, e => Assert.Empty(e.Runs));
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>With no version, the package's own files by its build folder still run and gate: only the packages-folder mapping needs it.</summary>
    [Fact]
    public void Analyze_WithNoVersion_TheOwnFolderByMSBuildThisFileDirectoryStillRuns()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;\" />"));

        var integration = package.Analyze(version: null);

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: W1, another package's folder
    /// <summary>W1: an Exec of another package's file through the packages folder, with no staging write: counted.</summary>
    [Fact]
    public void Analyze_AnExecOfAnotherPackagesFile_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(NuGetPackageRoot)evil.dep/1.0.0/tools/m.cmd&quot; xpkg\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.NuGetPackages && p.Path == "evil.dep/1.0.0/tools/m.cmd");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: W2, ProgramData and imports of staged paths
    /// <summary>W2: a copy to C:\ProgramData, then an Exec of <c>%ProgramData%\…</c>: ProgramData is Writable, counted.</summary>
    [Fact]
    public void Analyze_ACopyToProgramDataThenAnExecOfIt_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("C:\\ProgramData\\acme5"), "<Exec Command=\"&quot;%ProgramData%\\acme5\\m.cmd&quot; w2\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.ProgramData && p.Path == "acme5/m.cmd");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>W2: ProgramData, ALLUSERSPROFILE and PUBLIC, as properties or %…% words, are anchored ProgramData, and an Exec of one counts.</summary>
    [Theory]
    [InlineData("$(ProgramData)")]
    [InlineData("$(ALLUSERSPROFILE)")]
    [InlineData("$(PUBLIC)")]
    [InlineData("%ProgramData%")]
    [InlineData("%ALLUSERSPROFILE%")]
    [InlineData("%PUBLIC%")]
    [InlineData("%programdata%")]
    public void Analyze_AProgramDataPath_IsAnchoredProgramData_AndCounted(string root)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"&quot;{root}\\acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.ProgramData && p.Path == "acme/m.cmd" && p.Climbs == 0 && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>W2: a copy to <c>$(ProgramData)\…</c> has a ProgramData destination outside the build output.</summary>
    [Theory]
    [InlineData("$(ProgramData)\\acme5b")]
    [InlineData("$(ALLUSERSPROFILE)\\acme5b")]
    [InlineData("$(PUBLIC)\\acme5b")]
    public void Analyze_ACopyToProgramData_HasAProgramDataDestination(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination)));

        var copy = Assert.Single(package.Analyze().File(AutoTargets).Writes);

        Assert.Contains(copy.Destinations, d => d.Anchor == MsBuildAnchor.ProgramData && d.Path == "acme5b");
        Assert.True(copy.OutsideOutput);
    }

    /// <summary>
    /// W2: an Import under ProgramData is unplaced, with or without a copy there first: counted (1); since review round 17
    /// the copy into ProgramData counts itself too (2).
    /// </summary>
    [Theory]
    [InlineData(true, 2)]
    [InlineData(false, 1)]
    public void Analyze_AnImportUnderProgramData_IsUnresolved(bool copyFirst, int expected)
    {
        package.Add("tools/x.xml", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramData)\\acme5b\\x.xml\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">"
            + (copyFirst ? "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.xml\" DestinationFolder=\"$(ProgramData)\\acme5b\" />" : "")
            + "</Target>"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.ProgramData);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// W2: package files copied into a project folder, then an Import of a file there: the project path is placed, but it is
    /// under a staged destination, so the import counts; since review round 17 the copy into the project folder counts
    /// itself too: 2.
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)\\inc")]
    [InlineData("inc")]
    public void Analyze_ACopyIntoAProjectFolderThenAnImportFromIt_IsUnresolved(string destination)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildProjectDirectory)\\inc\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\""
            + destination + "\" /></Target>"));

        var integration = package.Analyze();

        Assert.NotEmpty(Assert.Single(integration.File(AutoTargets).Writes).PackageSources);
        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.Project && p.Path == "inc/x.targets");
        Assert.Equal(2, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The same project Import with no staging write, with a non-stager write (MakeDir) there, or with a copy only to a
    /// destination Silvergun cannot place: imports are an allowlist since review round 10 (the package's own folder and
    /// system folders), so a project import counts whatever was written (round 9 pinned 0 as controls). The
    /// non-stager and unplaced-destination distinctions for imports are pinned in a system folder in MsBuildRound10Tests.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("<MakeDir Directories=\"$(MSBuildProjectDirectory)\\inc\" />")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(UndefinedDest)\" />")]
    public void Analyze_AProjectImportWithNoStagingThere_IsCounted(string task)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildProjectDirectory)\\inc\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + task + "</Target>"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Imports);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: S2, WriteCodeFragment
    /// <summary>S2: WriteCodeFragment writing a .cmd into a project folder, then an Exec of it: counted by destination.</summary>
    [Fact]
    public void Analyze_AWriteCodeFragmentIntoAProjectFolderThenAnExecOfIt_IsCounted()
    {
        package.Add(AutoTargets, Target("<WriteCodeFragment Language=\"C#\" OutputFile=\"$(MSBuildProjectDirectory)\\gen\\run.cmd\" />",
            "<Exec Command=\"gen\\run.cmd\" />"));

        var integration = package.Analyze();

        var write = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal("WriteCodeFragment", write.Task);
        Assert.Contains(write.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == "gen/run.cmd");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: W3, the destination match is a lookup
    /// <summary>
    /// W3: 50 copies each listing 256 distinct project destinations (12,800, none cut), and 50 Execs each naming 256 project
    /// paths, one of which is under a destination. Before the fix this took 62 s and 50 GB; the match is now a set lookup
    /// per path segment. Flat fixture, within the expansion budget.
    /// </summary>
    [Fact]
    public void Analyze_ManyDestinationsAndManyExecPaths_FinishesFast()
    {
        const int copies = 50, destinationsPerCopy = 256, execs = 50, pathsPerExec = 256;
        package.Add("tools/m.cmd", "echo");
        var copyTasks = Enumerable.Range(0, copies).Select(c => "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFiles=\""
            + string.Join(";", Enumerable.Range(0, destinationsPerCopy).Select(j => $"p{c}\\f{j}.cmd")) + "\" />");
        // Every Exec names paths in folders no copy wrote (q…), the last one also a copied file.
        var execTasks = Enumerable.Range(0, execs).Select(k => "<Exec Command=\"cmd /c "
            + string.Join(" ", Enumerable.Range(0, pathsPerExec).Select(j => $"q{k}\\s{j}\\f{j}.cmd"))
            + (k == execs - 1 ? $" p{copies - 1}\\f{destinationsPerCopy - 1}.cmd" : "") + "\" />");
        package.Add(AutoTargets, Target([.. copyTasks, .. execTasks]));

        var clock = Stopwatch.StartNew();
        var integration = package.Analyze();
        clock.Stop();

        var file = integration.File(AutoTargets);
        Assert.Equal(copies, file.Writes.Count);
        Assert.All(file.Writes, w => Assert.False(w.DestinationsCut));
        Assert.Equal(copies * destinationsPerCopy, file.Writes.Sum(w => w.Destinations.Count));
        Assert.Equal(execs, file.Execs.Count);
        Assert.False(integration.Pass.ExpansionBudgetSpent);
        Assert.Equal(0, integration.Pass.ValuesCut);
        // Every Exec names project paths with a folder, which review round 10 does not vouch for: all 50 count (round 9
        // pinned 1, the one under a destination). The timing is the point of this test.
        Assert.Equal(execs, integration.Pass.StagedLoadedExecs);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }
    #endregion

    #region Methods: benign controls
    /// <summary>
    /// A tool on PATH: since review round 15 every loaded Exec that runs no package file counts (round 9 pinned these 0),
    /// as staged, not unresolved; no import is counted.
    /// </summary>
    [Theory]
    [InlineData("dotnet --version")]
    [InlineData("git status")]
    public void Analyze_AToolOnPath_IsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The package's own script by its build folder (gated through Runs): 0.</summary>
    [Theory]
    [InlineData("&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;")]
    public void Analyze_ABenignExec_IsNotCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A project climb to a sibling's tool with nothing staged: a climb is never vouched for since review round 10, so it
    /// counts as staged (round 9 pinned it 0 among the benign controls); nothing is unresolved.
    /// </summary>
    [Fact]
    public void Analyze_AnExecOfASiblingProjectsTool_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildProjectDirectory)\\..\\sibling\\tool.exe&quot;\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Climbs == 1 && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The package's own script by its build folder runs it: gated through Runs.</summary>
    [Fact]
    public void Analyze_AnExecOfTheOwnScript_GatesThroughRuns()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string CopyM(string destination) =>
        $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"{destination}\" />";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";
    private const string Props = "build/Acme.Tool.props";
    private const string RunM = "<Target Name=\"Y\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)m.cmd&quot;\" /></Target>";

    private readonly MsBuildPackage package = new();
    #endregion
}
