namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Diagnostics;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 13 in <see cref="MsBuildAnalysis.Analyze"/> (every fix fails closed): an argument anchored by
/// <c>%VAR%</c>, <c>~</c> or a drive is a Program (C1); an unplaced Program makes the Exec unresolved (C2); NamesRunnable
/// reads option forms, path tails and script extensions, but not the command's own program (C3/W1); XmlPoke stages, and a
/// write into a packages folder or home leaves no package import vouched for, the auto-imported files counted (W2/W3);
/// staged-path matching is capped (W4); a single-backslash escape has no <c>?:</c> reading (S1); con and /dev/std* are
/// streams (S3); an NTFS stream segment is no system folder (S4). The package is Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound13Tests : IDisposable
{
    #region Methods: C1, an anchored argument a wrapper runs
    /// <summary>A wrapper naming the package's own file through the user's packages folder: Runs holds it, and it gates.</summary>
    [Theory]
    [InlineData("tools/m.cmd", "cmd /c &quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;")]
    [InlineData("tools/m.sh", "sh ~/.nuget/packages/acme.tool/1.0.0/tools/m.sh")]
    public void Analyze_AWrapperOfTheOwnFileByThePackagesFolder_RunsIt_AndGates(string file, string command)
    {
        package.Add("tools/m.cmd", "echo");
        var script = package.Add(file, "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(script, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>A wrapper naming a file in another version's folder, Temp, AppData, home, /tmp or C:\Users\Public: staged 1.</summary>
    [Theory]
    [InlineData("call &quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\0.9.0\\tools\\m.cmd&quot;")]
    [InlineData("call %TEMP%\\m.cmd")]
    [InlineData("powershell -File %APPDATA%\\x.ps1")]
    [InlineData("sh ~/m.sh")]
    [InlineData("bash /tmp/m.sh")]
    [InlineData("cmd /c C:\\Users\\Public\\m.cmd")]
    public void Analyze_AWrapperOfAnAnchoredArgument_IsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A switch (<c>/c</c>, <c>/p:X=Y</c>) has no folder, so it is no anchored argument: every Program is Project-anchored.
    /// Since review round 15 the Exec counts anyway, 1, as staged, not unresolved (round 13 pinned these 0).
    /// </summary>
    [Theory]
    [InlineData("cmd /c ver")]
    [InlineData("msbuild /p:X=Y")]
    [InlineData("git /c")]
    public void Analyze_ASwitchArgument_AddsNoAnchoredReading_AndIsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.All(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => Assert.Equal(MsBuildAnchor.Project, p.Anchor));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods: C2, a program Silvergun cannot place
    /// <summary>
    /// <c>a%40(b\..\..\x\m.cmd</c> (an item-list character MSBuild unescapes) after a copy to the project's sibling x: the gate
    /// is not clean. Without the copy the unplaced Program makes the Exec unresolved.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Analyze_AnUnplacedProgram_MakesTheGateIncomplete(bool copy)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(copy ? CopyM("$(MSBuildProjectDirectory)\\..\\x") : "", "<Exec Command=\"a%40(b\\..\\..\\x\\m.cmd\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(exec.Runs);
        Assert.Contains(exec.Programs, p => p.Unresolved || p.Anchor == MsBuildAnchor.Unknown);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods: C3, a writer the command line hides
    /// <summary>
    /// A writer the command line hides (Set-Content, tee, copy), then the file run in the same Exec: counted. Since review
    /// round 15 every loaded Exec that runs no package file counts (round 13 counted these through NamesRunnable, removed;
    /// its form and lead tests went with it).
    /// </summary>
    [Theory]
    [InlineData("powershell -Command &quot;Set-Content m.cmd 'x'&quot; &amp;&amp; m.cmd")]
    [InlineData("echo x| tee m.cmd &amp; m.cmd")]
    [InlineData("copy x m.cmd &amp;&amp; m.cmd")]
    [InlineData("echo id | tee m.sh; sh m.sh")]
    public void Analyze_AnExecThatWritesARunnableAndRunsIt_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    #endregion

    #region Methods: W2 and W3, a write into the package's own folder
    /// <summary>An XmlPoke of a package file the package then imports: the import counts (and the auto-imported file).</summary>
    [Fact]
    public void Analyze_AnXmlPokeOfAnImportedPackageFile_CountsTheImport()
    {
        package.Add("build/inner.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)inner.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\"><XmlPoke XmlInputPath=\"$(MSBuildThisFileDirectory)inner.targets\" Query=\"/Project\" Value=\"x\" /></Target>"));

        var integration = package.Analyze();

        Assert.Equal("XmlPoke", Assert.Single(integration.File(AutoTargets).Writes).Task);
        Assert.True(integration.Pass.UnresolvedLoadedImports >= 1);
    }

    /// <summary>
    /// A copy onto the auto-imported file itself, or into this package's folder by another name (a climb through the version
    /// folder): the next build imports what was written, so imports count.
    /// </summary>
    [Theory]
    [InlineData("DestinationFiles=\"$(MSBuildThisFileDirectory)Acme.Tool.targets\"")]
    [InlineData("DestinationFolder=\"$(MSBuildThisFileDirectory)..\\..\\1.0.0\\build\\\"")]
    public void Analyze_ACopyIntoThePackagesOwnFolder_CountsImports(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("build/inner.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)inner.targets\" />\n"
            + $"<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" {destination} /></Target>"));

        Assert.True(package.Analyze().Pass.UnresolvedLoadedImports >= 1);
    }

    /// <summary>
    /// The benign-cost controls: a copy only to bin/ or to a destination Silvergun cannot place, plus an Import of a package
    /// file: imports 0 (an unplaced destination is not counted as a package write: 4 of 250 benign packages, ADR 0040).
    /// </summary>
    [Theory]
    [InlineData("$(OutDir)")]
    [InlineData("$(PublishDir)%(RecursiveDir)")]
    public void Analyze_ACopyElsewherePlusAPackageImport_IsNotCounted(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("build/inner.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)inner.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + CopyM(destination) + "</Target>"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W4, long paths
    /// <summary>
    /// A redirect (so something is staged) and 160 copies whose source is a ~15K-char system path, under MaxExpandedChars
    /// and the package budget, so each source is resolved, placed (SourcesUnplaced false) and pending: each reaches the
    /// staging lookup. Past MaxMatchedPathChars a path counts as under a staged destination, so every copy stages and the
    /// Import of $(ProgramFiles)\d0\x.targets counts. Before the cap (review round 14, W4) the same sources were matched
    /// prefix by prefix, quadratic in the path (about 160 × 55M chars of substrings), and read as under nothing, so that
    /// import was 0. Since review round 17 each staged write outside bin/obj/package counts as an import too: 160 copies into
    /// $(ProgramFiles) + the redirect's r.cmd in the project + the import = 162. Without the cap no copy would stage: 1.
    /// Flat fixture: the long path is one string built in code; the copies are split over the auto-imported props and
    /// targets to stay under MaxFileBytes.
    /// </summary>
    [Fact]
    public void Analyze_ManyCopiesOfALongSourcePath_StageByTheCap_AndFinishFast()
    {
        // 160 × ~15K chars stays inside the package's expansion budget (300 spent it).
        const int copies = 160, segments = 7400;
        var source = "$(windir)\\" + string.Concat(Enumerable.Repeat("a\\", segments)) + "x.targets";
        Assert.True(source.Length < MsBuildExpander.MaxExpandedChars);
        string Copies(int from) => string.Join("\n", Enumerable.Range(from, copies / 2)
            .Select(i => $"<Copy SourceFiles=\"{source}\" DestinationFolder=\"$(ProgramFiles)\\d{i}\" />"));
        package.Add(AutoProps, MsBuildTest.Project("<Target Name=\"CP0\" BeforeTargets=\"Build\">" + Copies(0) + "</Target>"));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\d0\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + Copies(copies / 2) + "\n<Exec Command=\"echo x &gt; r.cmd\" /></Target>"));
        Assert.All(new[] { AutoProps, AutoTargets }, f => Assert.True(new System.IO.FileInfo(package.Full(f)).Length < MsBuildAnalysis.MaxFileBytes));

        var clock = Stopwatch.StartNew();
        var integration = package.Analyze();
        clock.Stop();

        var writes = integration.File(AutoProps).Writes.Concat(integration.File(AutoTargets).Writes).ToList();
        Assert.Equal(copies, writes.Count);
        Assert.False(integration.Pass.ExpansionBudgetSpent);
        Assert.Equal(0, integration.Pass.ValuesCut);
        Assert.All(writes, w =>
        {
            Assert.Empty(w.PackageSources);
            Assert.False(w.SourcesUnplaced);
            Assert.Contains(w.Sources, s => s.Anchor == MsBuildAnchor.System && !s.Unresolved && s.Path.Length > 1024);
        });
        Assert.Equal(copies + 2, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }

    /// <summary>
    /// A 1100-char system-folder import path counts as under a staged destination when anything is staged; with nothing
    /// staged, 0. Since review round 17 the staging copy into $(ProgramFiles)\zz counts itself too: 2.
    /// </summary>
    [Theory]
    [InlineData(true, 2)]
    [InlineData(false, 0)]
    public void Analyze_ALongImportPath_CountsWhenAnythingIsStaged(bool copy, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        var path = "$(ProgramFiles)\\" + string.Concat(Enumerable.Repeat("a\\", 550)) + "x.targets";
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"{path}\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + (copy ? CopyM("$(ProgramFiles)\\zz") : "") + "</Target>"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.System && p.Path.Length > 1024);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: S1, S3 and S4
    /// <summary>The <c>?:</c> root reading needs a second backslash: an escape or a switch has none.</summary>
    [Theory]
    [InlineData("tr '\\n' ' '", false)]
    [InlineData("grep -E '\\d+' x", false)]
    [InlineData("findstr \\c:x y", false)]
    [InlineData("\\bin\\m.cmd", true)]
    public void Analyze_TheRootReading_NeedsASecondBackslash(string command, bool reading)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var programs = Assert.Single(package.Analyze().File(AutoTargets).Execs).Programs;

        Assert.Equal(reading, programs.Any(p => p.Path.StartsWith("?:", StringComparison.Ordinal)));
    }

    /// <summary>con, /dev/stdout, /dev/stderr and /dev/fd/N are streams: no file is written.</summary>
    [Theory]
    [InlineData("echo x &gt; con")]
    [InlineData("echo x &gt; CON")]
    [InlineData("echo x &gt;/dev/stderr")]
    [InlineData("echo x &gt;/dev/stdout")]
    [InlineData("echo x &gt;/dev/fd/3")]
    public void Analyze_ARedirectToAStream_WritesNoFile(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.False(exec.WritesFile);
        Assert.Empty(exec.Written);
    }

    /// <summary>The control: a file named like a stream device's prefix (<c>console.txt</c>) is a file.</summary>
    [Fact]
    public void Analyze_ARedirectToAFileNamedLikeConsole_WritesAFile()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt; console.txt\" />"));

        Assert.True(Assert.Single(package.Analyze().File(AutoTargets).Execs).WritesFile);
    }

    /// <summary>
    /// An NTFS stream of a system folder (<c>Tasks:x.exe</c>, <c>where.exe:x</c>) and the plain file: since review round 15
    /// every loaded Exec that runs no package file counts, so all are 1 (round 13 pinned the plain file 0). The stream check
    /// is pinned through imports by <see cref="Analyze_AnImportOfAnNtfsStreamOfASystemFolder_IsCounted"/>.
    /// </summary>
    [Theory]
    [InlineData("C:/Windows/Tasks:x.exe")]
    [InlineData("C:/Windows/System32/where.exe:x")]
    [InlineData("C:/Windows/System32/where.exe")]
    public void Analyze_AnNtfsStreamOfASystemFolder_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// SystemPlace's stream check through an import of $(windir)\… (vouched for unless it is no system folder): a segment
    /// holding <c>:</c> (an NTFS stream) counts; the plain file does not.
    /// </summary>
    [Theory]
    [InlineData("System32\\x.targets:y", 1)]
    [InlineData("System32:y\\x.targets", 1)]
    [InlineData("System32\\x.targets", 0)]
    public void Analyze_AnImportOfAnNtfsStreamOfASystemFolder_IsCounted(string path, int expected)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"$(windir)\\{path}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.System);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W5, escapes
    /// <summary>
    /// <c>%2540</c>: MSBuild unescapes once and would pass <c>a%40b</c> to the shell; Silvergun reads it twice, <c>a@b</c>.
    /// Pinned as src does it: either reading is no bare name, so it counts the same.
    /// </summary>
    [Fact]
    public void Analyze_ADoubleEscape_IsReadUnescapedTwice()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"a%2540b\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "a@b");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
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
    private const string AutoProps = "build/Acme.Tool.props";

    private readonly MsBuildPackage package = new();
    #endregion
}
