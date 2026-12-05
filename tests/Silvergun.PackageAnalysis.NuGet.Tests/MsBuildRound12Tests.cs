namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 12 in <see cref="MsBuildAnalysis.Analyze"/> (user direction: the allowlist stays, every fix fails
/// closed). Any staging in the package's loaded files (a Stagers write's destination, a copy, a redirect's target) leaves
/// no Exec path vouched for; a bare name is withdrawn when any loaded Exec writes a file or names a runnable one
/// (NamesRunnable); commands are read MSBuild-unescaped; a root-relative <c>\x</c> word is read on an unknown drive; a folder
/// segment ending in <c>.</c> or holding <c>~</c> is no system folder; and only the System variables (windir, SystemRoot,
/// ProgramFiles) make a setter unresolved. Since review round 15 (the strict rule) every loaded Exec that runs no package file
/// counts, so the Exec pins here read 1 per such Exec; NamesRunnable and its tests are removed. The package is Acme.Tool
/// 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound12Tests : IDisposable
{
    #region Methods: C1, MSBuild escapes
    /// <summary><c>%3E</c> and <c>%3E%3E</c> are redirects after unescaping: WritesFile, and the run of <c>r</c> counts (with echo: 2).</summary>
    [Theory]
    [InlineData("echo x %3E r.cmd")]
    [InlineData("echo x %3E%3E r.cmd")]
    public void Analyze_AnEscapedRedirectThenTheBareName_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />", "<Exec Command=\"r\" />"));

        var integration = package.Analyze();

        var writer = integration.File(AutoTargets).Execs[0];
        Assert.True(writer.WritesFile);
        Assert.Contains(writer.Written, p => p.Anchor == MsBuildAnchor.Project && p.Path == "r.cmd");
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// <c>echo x</c> then <c>r</c>, nothing written (WritesFile false): since review round 15 both Execs count anyway, 2
    /// (round 12 pinned this control 0).
    /// </summary>
    [Fact]
    public void Analyze_NoRedirectThenTheBareName_IsCountedAnyway()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x\" />", "<Exec Command=\"r\" />"));

        var integration = package.Analyze();

        Assert.All(integration.File(AutoTargets).Execs, e => Assert.False(e.WritesFile));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary><c>%26%26</c> chains after unescaping: <c>r</c> is a program of its own; unchained it is an argument.</summary>
    [Theory]
    [InlineData("echo a %26%26 r", true)]
    [InlineData("echo a r", false)]
    public void Analyze_AnEscapedChain_ReadsTwoCommands(string command, bool chained)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var programs = Assert.Single(package.Analyze().File(AutoTargets).Execs).Programs;

        Assert.Equal(chained, programs.Any(p => p.Anchor == MsBuildAnchor.Project && p.Path == "r"));
    }
    #endregion

    #region Methods: C2, a wrapper running a bare name beside a copy
    /// <summary>
    /// A package file copied to the project as git.cmd, then a wrapper running a bare name: counted by the strict rule (every
    /// loaded Exec that runs no package file counts, review round 15), whatever was copied; round 12's whole-package staging
    /// of Execs no longer exists. Since review round 17 the copy into the project folder counts as a write, 1 import (round
    /// 16 pinned 0).
    /// </summary>
    [Theory]
    [InlineData("cmd /c git status")]
    [InlineData("call git")]
    [InlineData("call m")]
    public void Analyze_ACopyToTheProjectThenAWrapperOfABareName_IsCountedByTheStrictRule(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo("DestinationFiles=\"$(MSBuildProjectDirectory)\\git.cmd\""), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The same wrappers with no copy: since review round 15 each counts anyway, 1 (round 12 pinned these 0).</summary>
    [Theory]
    [InlineData("cmd /c git status")]
    [InlineData("call git")]
    [InlineData("call m")]
    public void Analyze_AWrapperOfABareNameWithNoStaging_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: C3, other names for the project folder
    /// <summary>
    /// A copy of a package file to another name for the project folder (a property function, a climb back in, obj\.., the
    /// solution), then <c>git status</c>: counted by the strict rule (review round 15), not by resolving the destination to
    /// the project folder; round 12's whole-package staging of Execs no longer exists. Since review round 17 a write to a
    /// resolved place outside bin/, obj/ and the package counts as an import (1: a project climb, obj\.. which climbs out of
    /// obj, the solution); one Silvergun cannot place (the property function) does not (0). Round 16 pinned all 0.
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory.TrimEnd('\\'))", 0)]
    [InlineData("$(MSBuildProjectDirectory)\\..\\$(MSBuildProjectName)", 1)]
    [InlineData("$(BaseIntermediateOutputPath)..\\", 1)]
    [InlineData("$(SolutionDir)", 1)]
    public void Analyze_ACopyToAnotherNameForTheProjectThenGit_IsCountedByTheStrictRule(string destination, int imports)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo($"DestinationFolder=\"{destination}\""), "<Exec Command=\"git status\" />"));

        var integration = package.Analyze();

        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(imports, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C4, a root-relative path
    /// <summary>A package file copied to C:\bin, then <c>\bin\m.cmd</c> (the current drive's root, not /bin): counted.</summary>
    [Fact]
    public void Analyze_ACopyToADriveRootFolderThenARootRelativeRun_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo("DestinationFolder=\"C:\\bin\""), "<Exec Command=\"\\bin\\m.cmd\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A root-relative run with no staging: its <c>?:</c> reading (an unknown drive's root, writable by any user) always
    /// counts.
    /// </summary>
    [Theory]
    [InlineData("\\bin\\m.cmd", "?:/bin/m.cmd")]
    [InlineData("\\usr\\bin\\x", "?:/usr/bin/x")]
    public void Analyze_ARootRelativeRun_IsCounted(string command, string reading)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Path == reading && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// <c>/bin/chmod +x x</c> (a forward-slash absolute path) has no <c>?:</c> reading; since review round 15 it counts anyway,
    /// 1 (round 12 pinned it 0 as a system folder).
    /// </summary>
    [Fact]
    public void Analyze_AForwardSlashSystemRun_HasNoRootReading_AndIsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"/bin/chmod +x x\" />"));

        var integration = package.Analyze();

        Assert.DoesNotContain(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Path.StartsWith("?:", StringComparison.Ordinal));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: W1, other names for a system folder
    /// <summary>A segment ending in <c>.</c> (Win32 drops it) or holding <c>~</c> (an 8.3 name) is no system folder: counted.</summary>
    [Theory]
    [InlineData("C:/Windows/Temp./x.exe")]
    [InlineData("C:/Windows/System32./x.exe")]
    [InlineData("C:/Windows/System32/MICROS~1/x.exe")]
    [InlineData("&quot;C:/Program Files/MICROS~1/x.exe&quot;")]
    [InlineData("&quot;$(windir)\\System32.\\x.exe&quot;")]
    public void Analyze_AnAliasOfASystemFolder_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// System32 itself, a dotted file name, and $(windir)\System32: since review round 15 each counts anyway, 1 (round 12
    /// pinned these 0). The alias distinction is pinned through imports by
    /// <see cref="Analyze_AnImportThroughAnAliasOfASystemFolder_CountsOnlyForTheAlias"/>.
    /// </summary>
    [Theory]
    [InlineData("C:/Windows/System32/where.exe")]
    [InlineData("C:/Windows/System32/x.y.exe")]
    [InlineData("&quot;$(windir)\\System32\\where.exe&quot;")]
    public void Analyze_ASystemFolderRun_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The SystemPlace alias check, through an import of $(windir)\… (vouched for unless an alias or staged): a segment ending
    /// in <c>.</c> or holding <c>~</c> counts; System32 itself and a dotted file name do not.
    /// </summary>
    [Theory]
    [InlineData("System32.\\x.targets", 1)]
    [InlineData("System32\\MICROS~1\\x.targets", 1)]
    [InlineData("System32\\x.targets", 0)]
    [InlineData("System32\\x.y.targets", 0)]
    public void Analyze_AnImportThroughAnAliasOfASystemFolder_CountsOnlyForTheAlias(string path, int expected)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"$(windir)\\{path}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.System);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W2, sh and bash redirect forms
    /// <summary><c>echo x &gt;| r.sh</c> then <c>sh r.sh</c>: WritesFile, r.sh staged, and both Execs count.</summary>
    [Fact]
    public void Analyze_AClobberRedirectThenAnExecOfTheFile_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt;| r.sh\" />", "<Exec Command=\"sh r.sh\" />"));

        var integration = package.Analyze();

        var writer = integration.File(AutoTargets).Execs[0];
        Assert.True(writer.WritesFile);
        Assert.Contains(writer.Written, p => p.Anchor == MsBuildAnchor.Project && p.Path == "r.sh");
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// <c>sh r.sh</c> alone, nothing written: since review round 15 every loaded Exec that runs no package file counts
    /// (round 12 pinned 0; round 13 counted it through NamesRunnable, now removed).
    /// </summary>
    [Fact]
    public void Analyze_AnExecOfAShScriptWithNoWriter_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"sh r.sh\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>WritesFile for the round-12 forms: <c>&gt;|file</c>, <c>&gt;&amp;file</c> and a file named 2 are files; a stream or a close is not.</summary>
    [Theory]
    [InlineData("echo x &gt;| r.sh", true)]
    [InlineData("echo x &gt;|r.sh", true)]
    [InlineData("echo x &gt;&amp;file", true)]
    [InlineData("echo x &gt; 2", true)]
    [InlineData("echo x 2&gt;&amp;1", false)]
    [InlineData("echo x &gt;&amp;-", false)]
    [InlineData("echo x &gt;&amp;2", false)]
    public void Analyze_WritesFile_ForTheRound12RedirectForms(string command, bool writes)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(writes, Assert.Single(package.Analyze().File(AutoTargets).Execs).WritesFile);
    }
    #endregion

    #region Methods: W3, a user dotnet folder
    /// <summary>
    /// A package dll copied into the user's dotnet folder, then a run of <c>"$(NetCoreRoot)x.dll"</c>: counted (NetCoreRoot can
    /// be that folder). The control, with no copy, reads the SDK folder; since review round 15 it counts anyway, 1 (rounds
    /// 12 to 14 pinned it 0, vouched for).
    /// </summary>
    [Theory]
    [InlineData("dotnet", true, 1)]
    [InlineData("dotnet", false, 1)]
    [InlineData("&quot;$(DOTNET_HOST_PATH)&quot;", true, 1)]
    [InlineData("&quot;$(DOTNET_HOST_PATH)&quot;", false, 1)]
    public void Analyze_ACopyIntoTheUsersDotnetFolderThenADotnetRun_IsCounted(string host, bool copy, int expected)
    {
        package.Add("tools/x.dll", "MZ");
        package.Add(AutoTargets, Target(
            copy ? "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.dll\" DestinationFolder=\"$(LOCALAPPDATA)\\Microsoft\\dotnet\" />" : "",
            $"<Exec Command=\"{host} &quot;$(NetCoreRoot)x.dll&quot;\" />"));

        var integration = package.Analyze();

        Assert.Contains(integration.File(AutoTargets).Execs.Single().Programs, p => p.Anchor == MsBuildAnchor.Dotnet && p.Path == "x.dll");
        Assert.Equal(expected, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: W5, AL and Fsc
    /// <summary>AL or Fsc writing git.exe into the project, then <c>git status</c>: counted.</summary>
    [Theory]
    [InlineData("<AL OutputAssembly=\"$(MSBuildProjectDirectory)\\git.exe\" />", "AL")]
    [InlineData("<Fsc Sources=\"$(MSBuildThisFileDirectory)a.fs\" OutputAssembly=\"$(MSBuildProjectDirectory)\\git.exe\" />", "Fsc")]
    public void Analyze_AnAssemblyWriterIntoTheProjectThenGit_IsCounted(string writer, string task)
    {
        package.Add(AutoTargets, Target(writer, "<Exec Command=\"git status\" />"));

        var integration = package.Analyze();

        var write = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(task, write.Task);
        Assert.Contains(write.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == "git.exe");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>Stagers holds AL and Fsc as writers of new content (false), case-insensitively.</summary>
    [Theory]
    [InlineData("AL")]
    [InlineData("al")]
    [InlineData("Fsc")]
    public void Stagers_HoldALAndFscAsNewContent(string task)
    {
        Assert.True(MsBuildAnalysis.Stagers.TryGetValue(task, out var copies));
        Assert.False(copies);
    }
    #endregion

    #region Methods: S1, which setters are unresolved
    /// <summary>Setting a variable that anchors no vouched-for place (TEMP, HOME) leaves the Exec resolved: 0.</summary>
    [Theory]
    [InlineData("echo hi", "TEMP=$(IntermediateOutputPath)")]
    [InlineData("set HOME=x&amp;&amp; echo hi", null)]
    [InlineData("HOME=/tmp echo hi", null)]
    [InlineData("set USERPROFILE=x&amp;&amp; echo hi", null)]
    [InlineData("export TMP=/tmp/x; echo hi", null)]
    public void Analyze_SettingANonSystemVariable_IsNotUnresolved(string command, string? environment)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\"{Environment(environment)} />"));

        var integration = package.Analyze();

        Assert.False(Assert.Single(integration.File(AutoTargets).Execs).Unresolved);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>Setting a System variable still makes the Exec unresolved: 1.</summary>
    [Theory]
    [InlineData("set windir=x&amp;&amp; echo hi", null)]
    [InlineData("echo hi", "SystemRoot=$(MSBuildThisFileDirectory)")]
    [InlineData("export ProgramFiles=/tmp/x; echo hi", null)]
    public void Analyze_SettingASystemVariable_IsUnresolved(string command, string? environment)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\"{Environment(environment)} />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Execs).Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// ProgramW6432 is a System anchor as an MSBuild property only, not as a <c>%NAME%</c> word, so setting it does not make
    /// the Exec unresolved; a <c>%ProgramW6432%\…</c> path is not vouched for anyway, so the run counts as staged.
    /// </summary>
    [Fact]
    public void Analyze_SettingProgramW6432ThenAPercentPathUnderIt_IsCountedAsStaged()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"set ProgramW6432=x&amp;&amp; %ProgramW6432%\\m.exe\" />"));

        var integration = package.Analyze();

        Assert.False(Assert.Single(integration.File(AutoTargets).Execs).Unresolved);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: whole-package staging
    /// <summary>A benign copy of a package file to bin/, plus <c>git status</c>: any staging leaves no Exec vouched for: 1.</summary>
    [Fact]
    public void Analyze_ABenignCopyToOutputPlusGit_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo("DestinationFolder=\"$(OutDir)\""), "<Exec Command=\"git status\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>A copy with no Exec counts nothing.</summary>
    [Fact]
    public void Analyze_ACopyWithNoExec_IsNotCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo("DestinationFolder=\"$(OutDir)\"")));

        var integration = package.Analyze();

        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>An Import of a package file beside staging elsewhere: imports still match per path, so 0.</summary>
    [Fact]
    public void Analyze_AnImportOfAPackageFileWithStaging_IsNotCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("build/other.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)other.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + CopyTo("DestinationFolder=\"$(OutDir)\"") + "</Target>"));

        var integration = package.Analyze();

        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// <c>dotnet</c> beside a package file copied to the project as dotnet.cmd: cmd.exe runs the copy from the working
    /// directory, so it must count like <c>git</c> beside git.cmd (each command's first word is a Program: FirstWords).
    /// </summary>
    [Theory]
    [InlineData("dotnet --version")]
    [InlineData("dotnet build")]
    public void Analyze_ACopyToDotnetCmdThenDotnet_IsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyTo("DestinationFiles=\"$(MSBuildProjectDirectory)\\dotnet.cmd\""), $"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>A bare <c>dotnet</c> command's first word is a Program of its own: <c>Project|dotnet</c>.</summary>
    [Theory]
    [InlineData("dotnet --version")]
    [InlineData("dotnet --info")]
    public void Analyze_ABareDotnetCommand_HasDotnetAsAProgram(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "dotnet" && p.Climbs == 0 && !p.Unresolved);
        Assert.Empty(exec.Runs);
    }

    /// <summary>
    /// <c>dotnet</c> running the package's own tools/x.dll: the first-word reading adds no Run, so Runs is exactly the dll,
    /// the Exec gates through its link and is not counted as staged.
    /// </summary>
    [Fact]
    public void Analyze_DotnetRunningAPackageDll_RunsOnlyTheDll_AndGates()
    {
        var dll = package.Add("tools/x.dll", "MZ");
        package.Add(AutoTargets, Target("<Exec Command=\"dotnet &quot;$(MSBuildThisFileDirectory)..\\tools\\x.dll&quot;\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal([dll], exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "dotnet");
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }
    #endregion

    #region Methods: benign, no staging
    /// <summary>
    /// With nothing staged, tools on PATH and the SDK's own: since review round 15 each counts as staged, 1, and is not
    /// unresolved (round 12 pinned these 0).
    /// </summary>
    [Theory]
    [InlineData("git status")]
    [InlineData("dotnet --info")]
    [InlineData("&quot;$(DOTNET_HOST_PATH)&quot; --info")]
    [InlineData("/usr/bin/env bash -c true")]
    public void Analyze_ABenignExecWithNoStaging_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string CopyTo(string destination) =>
        $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" {destination} />";

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", MsBuildPackage.DefaultVersion, "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, Array.Empty<AssemblyScanResult>(), Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);

    private static string Environment(string? environment) => environment is null ? "" : $" EnvironmentVariables=\"{environment}\"";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private readonly MsBuildPackage package = new();
    #endregion
}
