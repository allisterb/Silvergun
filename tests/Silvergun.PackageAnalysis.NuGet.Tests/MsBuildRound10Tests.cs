namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.PackageAnalysis.NuGet.MsBuild;

using Xunit;

/// <summary>
/// Task S8 review round 10 in <see cref="MsBuildAnalysis.Analyze"/>: the staged-Exec rule is an allowlist (user decision
/// 2026-12-04, option (a)). A loaded Exec that runs no package file counts in <see cref="MsBuildPass.StagedLoadedExecs"/>
/// unless every resolved path it runs or names is vouched for: no climb, and a system folder (System/MsBuild/Dotnet anchor,
/// or C:\Windows, Program Files, /bin, /sbin, /usr/bin, /usr/sbin, /usr/libexec), or, only when no loaded Exec redirects to
/// a file (<see cref="MsBuildExecFact.WritesFile"/>) or names a runnable file (NamesRunnable, removed in round 15),
/// a bare program name. Later rounds narrowed it: the package's own folder is no longer vouched for an Exec (round 11, C2),
/// and any staging in the package leaves no Exec path vouched for at all (round 12), so tests here that relied on a
/// destination being "elsewhere" now go through imports. Since review round 15 no loaded Exec that runs no package file is
/// vouched for at all (the strict rule): each counts, so the Exec pins here read 1 per such Exec, and the vouching they once
/// tested survives only for imports. An import counts in <see cref="MsBuildPass.UnresolvedLoadedImports"/> unless it is the
/// package's own folder or a system folder under no staged destination. The package is Acme.Tool 1.0.0. Fixture text is
/// inert data.
/// </summary>
public sealed class MsBuildRound10Tests : IDisposable
{
    #region Methods: attacks through words Silvergun cannot place
    /// <summary>
    /// An environment variable Silvergun does not know names a folder it cannot vouch for; with no slash (<c>%ZQ%m.cmd</c>)
    /// the word is still not a bare program name. Each counts as staged.
    /// </summary>
    [Theory]
    [InlineData("call %ZQ%\\m.cmd")]
    [InlineData("%ZQ%\\m.cmd")]
    [InlineData("%ZQ%m.cmd")]
    [InlineData("%HOMEDRIVE%%HOMEPATH%\\m.cmd")]
    [InlineData("%SystemDrive%\\m.cmd")]
    [InlineData("sh $HOME/m.sh")]
    [InlineData("sh ${TMPDIR}/m.sh")]
    [InlineData("powershell -File $env:TEMP\\m.ps1")]
    public void Analyze_AnExecThroughAnUnknownOrShellVariable_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// <c>call %ZQ%\m.cmd</c> with <c>EnvironmentVariables="ZQ=$(IntermediateOutputPath)acme"</c>: the Exec must make the
    /// gate incomplete through one of its counters, whichever the EnvironmentVariables reading leads to.
    /// </summary>
    [Fact]
    public void Analyze_AnExecThroughAVariableItsEnvironmentVariablesSet_MakesTheGateIncomplete()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"),
            "<Exec Command=\"call %ZQ%\\m.cmd\" EnvironmentVariables=\"ZQ=$(IntermediateOutputPath)acme\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: attacks by aliasing the build output
    /// <summary>
    /// A package file copied to obj/ or bin/ by its property, then run by the literal project path the property names
    /// (<c>obj\acme\m.cmd</c>, <c>bin\Debug\m.cmd</c>): the project path with a folder is not vouched for, so it counts.
    /// </summary>
    [Theory]
    [InlineData("$(BaseIntermediateOutputPath)acme\\", "call obj\\acme\\m.cmd")]
    [InlineData("$(OutDir)", "call bin\\Debug\\m.cmd")]
    [InlineData("$(OutDir)", "bin\\Debug\\m.cmd")]
    public void Analyze_ACopyToTheBuildOutputThenAnExecByItsLiteralProjectPath_IsCounted(string destination, string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path.Contains('/'));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: attacks through a redirect
    /// <summary>
    /// An Exec writes gen\r.cmd by redirect, another runs it: the project path with a folder counts, and so does the
    /// writer's bare <c>echo</c> (no bare name is vouched for once an Exec redirects to a file): 2.
    /// </summary>
    [Fact]
    public void Analyze_ARedirectToAProjectFolderThenAnExecOfIt_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt; gen\\r.cmd\" />", "<Exec Command=\"gen\\r.cmd\" />"));

        var integration = package.Analyze();

        var execs = integration.File(AutoTargets).Execs;
        Assert.True(execs[0].WritesFile);
        Assert.False(execs[1].WritesFile);
        Assert.Contains(execs[1].Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "gen/r.cmd");
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// An Exec writes r.cmd by redirect (or only echoes), another runs the bare name <c>r.cmd</c>: WritesFile tells them apart,
    /// but since review round 15 every loaded Exec that runs no package file counts, so both Execs count either way, 2
    /// (round 10 pinned the no-redirect control 0).
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Analyze_ARedirectToABareNameThenAnExecOfIt_IsCounted(bool redirect)
    {
        package.Add(AutoTargets, Target((redirect ? "<Exec Command=\"echo x &gt; r.cmd\" />" : "<Exec Command=\"echo x\" />"), "<Exec Command=\"r.cmd\" />"));

        var integration = package.Analyze();

        var run = integration.File(AutoTargets).Execs[1];
        Assert.Contains(run.Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "r.cmd" && p.Climbs == 0 && !p.Unresolved);
        Assert.Equal(redirect, integration.File(AutoTargets).Execs.Any(e => e.WritesFile));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>One Exec that writes r.cmd by redirect and runs it: WritesFile, and counted.</summary>
    [Fact]
    public void Analyze_OneExecThatRedirectsToAFileAndRunsIt_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"cmd /c &quot;echo x &gt; r.cmd &amp;&amp; r.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Execs).WritesFile);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: attacks through the always-staging writers added in round 10
    /// <summary>
    /// XslTransformation, Csc or Vbc writes a program into the project's root (git.cmd, tool.exe), then a bare name without
    /// the extension finds it there (cmd.exe searches the working directory with PATHEXT first): it must count.
    /// </summary>
    [Theory]
    [InlineData(XslToGitCmd, "XslTransformation", "git status")]
    [InlineData(CscToToolExe, "Csc", "tool")]
    [InlineData(VbcToToolExe, "Vbc", "tool")]
    public void Analyze_AnAlwaysStagingWriterIntoTheProjectThenABareName_IsCounted(string writer, string task, string command)
    {
        package.Add(AutoTargets, Target(writer, $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var write = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(task, write.Task);
        Assert.Contains(write.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Climbs == 0);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A package file copied to the project as git.cmd (or gitx.cmd), then <c>git status</c>: counted. Since review round 12
    /// any staging leaves no Exec path vouched for, so the name match no longer matters and the gitx.cmd control counts too
    /// (round 10 pinned it 0 by the PATHEXT match, which the whole-package rule replaced).
    /// </summary>
    [Theory]
    [InlineData("git.cmd", 1)]
    [InlineData("gitx.cmd", 1)]
    public void Analyze_ACopyToAProjectFileThenABareName_IsCounted(string file, int expected)
    {
        package.Add("tools/x.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.cmd\" DestinationFiles=\"$(MSBuildProjectDirectory)\\{file}\" />",
            "<Exec Command=\"git status\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.NotEmpty(copy.PackageSources);
        Assert.Contains(copy.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == file);
        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "git");
        Assert.Equal(expected, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The same writers, then the written file by its full name (git.cmd, tool.exe): staged by destination, counted.</summary>
    [Theory]
    [InlineData(XslToGitCmd, "XslTransformation", "git.cmd status")]
    [InlineData(CscToToolExe, "Csc", "tool.exe")]
    [InlineData(VbcToToolExe, "Vbc", "tool.exe")]
    public void Analyze_AnAlwaysStagingWriterIntoTheProjectThenTheFileByName_IsCounted(string writer, string task, string command)
    {
        package.Add(AutoTargets, Target(writer, $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var write = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(task, write.Task);
        Assert.Contains(write.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Climbs == 0);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>A package file copied into the project's root, then <c>git status</c>: the root is staged, so git counts.</summary>
    [Fact]
    public void Analyze_ACopyIntoTheProjectRootThenGit_IsCounted()
    {
        package.Add("tools/git.cmd", "echo");
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\git.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)\" />",
            "<Exec Command=\"git status\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy of a consumer file (obj\x\m.cmd, where a build or another package may have put it) into the project's root,
    /// then the bare name <c>m</c>: the source is not vouched for, so the root is staged and <c>m</c> counts.
    /// </summary>
    [Fact]
    public void Analyze_ACopyOfAConsumerFileIntoTheProjectRootThenABareName_IsCounted()
    {
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"$(MSBuildProjectDirectory)\\obj\\x\\m.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)\" />",
            "<Exec Command=\"m\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Empty(copy.PackageSources);
        Assert.True(copy.SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary><c>dotnet --info</c> with <c>WorkingDirectory="$(OutDir)"</c>: the program word resolves under bin/, and counts.</summary>
    [Fact]
    public void Analyze_ABareToolInTheOutputWorkingDirectory_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"dotnet --info\" WorkingDirectory=\"$(OutDir)\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: chains through vouched places
    /// <summary>
    /// A copy of a staged copy stages too, seen where the first copy's destination is otherwise vouched for (a system
    /// folder, $(ProgramFiles)): tools/x.targets to $(ProgramFiles)\a, then a\x.targets to $(ProgramFiles)\out, then an
    /// Import of out\x.targets counts. A source under a folder sharing only a name prefix (ab) is not under a: no count.
    /// Through an import since review round 12 (an Exec counts wherever anything is staged; round 10 pinned this by Exec).
    /// Since review round 17 each write into a system folder counts itself too: a stages both copies (2 writes + the import
    /// = 3); ab leaves the second copy pending, so the import is not under a staged destination, but since review round 18
    /// (C2) a pending copy's write counts where it lands too (2 writes, no import = 2; round 17 pinned 1).
    /// </summary>
    [Theory]
    [InlineData("a", 3)]
    [InlineData("ab", 2)]
    public void Analyze_AChainThroughASystemFolder_StagesOnlyFromAStagedSource(string from, int expected)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\out\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">"
            + "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(ProgramFiles)\\a\" />\n"
            + $"<Copy SourceFiles=\"$(ProgramFiles)\\{from}\\x.targets\" DestinationFolder=\"$(ProgramFiles)\\out\" /></Target>"));

        var integration = package.Analyze();

        Assert.False(Assert.Single(integration.File(AutoTargets).Writes, w => w.PackageSources.Count == 0).SourcesUnplaced);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The same chain seen by an Exec of $(ProgramFiles)\out\m.cmd: since review round 12 any staging leaves no Exec path
    /// vouched for, so it counts whether or not the chain reaches out (round 10 pinned ab 0).
    /// </summary>
    [Theory]
    [InlineData("a")]
    [InlineData("ab")]
    public void Analyze_AChainThroughASystemFolderThenAnExec_IsCountedEitherWay(string from)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(ProgramFiles)\\a"),
            $"<Copy SourceFiles=\"$(ProgramFiles)\\{from}\\m.cmd\" DestinationFolder=\"$(ProgramFiles)\\out\" />",
            "<Exec Command=\"&quot;$(ProgramFiles)\\out\\m.cmd&quot;\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// With a staged destination Silvergun cannot place, a pending copy (of a package path the package does not ship) whose
    /// source has a folder stages; one of a bare name does not. Seen through an import of the system folder the copy wrote
    /// to: an Exec would not show it, as the unplaced-destination clause counts every Exec path with a folder. Since review
    /// round 17 the staged copy's write into a system folder counts itself too (import + write = 2); since review round 18
    /// (C2) the unstaged one's write counts where it lands as well, with the import still vouched for (1; round 17 pinned 0).
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildThisFileDirectory)..\\sub\\missing.targets", 2)]
    [InlineData("$(MSBuildThisFileDirectory)..\\missing.targets", 1)]
    public void Analyze_AChainFromAnUnplacedDestination_StagesAPendingSourceWithAFolder(string source, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\inc\\missing.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + CopyM("$(UndefinedDest)")
            + $"<Copy SourceFiles=\"{source}\" DestinationFolder=\"$(ProgramFiles)\\inc\" /></Target>"));

        var integration = package.Analyze();

        var pending = Assert.Single(integration.File(AutoTargets).Writes, w => w.PackageSources.Count == 0);
        Assert.False(pending.SourcesUnplaced);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: imports
    /// <summary>
    /// An Import of a system folder (by property) is vouched for until a stager writes there: no write, a non-stager
    /// (MakeDir) and a copy to a destination Silvergun cannot place (the unplaced-destination clause is for Execs) leave it
    /// at 0; a copy of a package file into the folder counts it, and since review round 17 that write counts itself too: 2.
    /// </summary>
    [Theory]
    [InlineData("", 0)]
    [InlineData("<MakeDir Directories=\"$(ProgramFiles)\\inc\" />", 0)]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(UndefinedDest)\" />", 0)]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(ProgramFiles)\\inc\" />", 2)]
    public void Analyze_ASystemFolderImport_CountsOnlyUnderAStagedDestination(string task, int expected)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\inc\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + task + "</Target>"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.System && p.Path == "inc/x.targets");
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The package's own file and an MSBuild extensions file are vouched-for imports: 0.</summary>
    [Theory]
    [InlineData("<Import Project=\"$(MSBuildThisFileDirectory)other.targets\" />")]
    [InlineData("<Import Project=\"$(MSBuildExtensionsPath)\\x.targets\" />")]
    public void Analyze_AnOwnOrMsBuildImport_IsNotCounted(string import)
    {
        package.Add("build/other.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project(import));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Imports);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: benign shapes
    /// <summary>
    /// Tools on PATH, the SDK's and MSBuild's own, system folders by absolute path or variable, and redirects to nul,
    /// /dev/null or a stream: no file is written (WritesFile false), nothing is unresolved, and no import counts. Since review
    /// round 15 (the strict rule) each still counts as staged, 1 (round 10 pinned these as vouched for, 0).
    /// </summary>
    [Theory]
    [InlineData("git status")]
    [InlineData("dotnet --version")]
    [InlineData("&quot;$(DOTNET_HOST_PATH)&quot; --info")]
    [InlineData("/bin/chmod +x x")]
    [InlineData("/usr/bin/env bash -c true")]
    [InlineData("/usr/libexec/PlistBuddy -h")]
    [InlineData("&quot;$(ProgramFiles)\\Git\\bin\\git.exe&quot; status")]
    [InlineData("&quot;$(windir)\\System32\\where.exe&quot; git")]
    [InlineData("C:/Windows/System32/where.exe git")]
    [InlineData("C:/Windows/x.exe")]
    [InlineData("&quot;$(MSBuildBinPath)\\MSBuild.exe&quot; -version")]
    [InlineData("%windir%\\system32\\cmd.exe /c ver")]
    [InlineData("@echo off")]
    [InlineData("echo hi &gt;nul")]
    [InlineData("git status 2&gt;&amp;1")]
    [InlineData("git status &gt; /dev/null")]
    public void Analyze_ABenignShape_IsCountedByTheStrictRule(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.False(exec.WritesFile);
        Assert.Empty(exec.Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: accepted costs
    // Accepted fail-closed costs of the allowlist (review round 10, user decision option (a)): benign-looking shapes that
    // count because a place, a climb or a redirect is not vouched for. Pinned so a change to them is deliberate. Since
    // review round 15 every loaded Exec that runs no package file counts, so these are no longer special; kept as pins.

    /// <summary>
    /// Counted though benign in practice: codesign of the build output (bin/ is not vouched for), a Windows folder on another
    /// drive (only C:\Windows is), a climb out of a system folder, and a <c>-&gt;</c> read as a redirect to a file. The
    /// forward-slash, unquoted, space-free forms isolate one check each (control: <c>C:/Windows/x.exe</c> is benign); the
    /// backslashed and quoted originals also have the extra readings below.
    ///
    /// A literal absolute Windows path, backslashed or quoted with a space, counts even under a system folder (accepted by
    /// the coordinator): a quoted word with a space is read as a command line of its own by design, for wrapper scripts
    /// (<c>C:/Program</c>, <c>Files/Git/…</c>), and the sh reading of a backslashed literal (<c>C:WindowsSystem32where.exe</c>)
    /// is a file name in the working directory on Unix. The same folders by variable ($(ProgramFiles), $(windir)) do not count.
    /// </summary>
    [Theory]
    [InlineData("/usr/bin/codesign -s - &quot;$(TargetPath)&quot;")]
    [InlineData("D:/Windows/x.exe")]
    [InlineData("C:/Windows/../Users/x.exe")]
    [InlineData("D:\\Windows\\x.exe")]
    [InlineData("&quot;C:\\Program Files\\..\\Users\\x.exe&quot;")]
    [InlineData("node -e &quot;1 -&gt; 2&quot;")]
    [InlineData("&quot;C:\\Windows\\System32\\where.exe&quot; git")]
    [InlineData("&quot;C:\\Program Files\\Git\\bin\\git.exe&quot; status")]
    [InlineData("&quot;C:/Program Files/Git/bin/git.exe&quot; status")]
    public void Analyze_AnAcceptedCost_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The isolating forms have one reading each, an absolute path (another drive; a climb that leaves C:\Windows; and
    /// C:\Windows itself). Since review round 15 every loaded Exec that runs no package file counts, so all three are 1
    /// (round 10 pinned <c>C:/Windows/x.exe</c> 0 as a system folder).
    /// </summary>
    [Theory]
    [InlineData("D:/Windows/x.exe")]
    [InlineData("C:/Windows/../Users/x.exe")]
    [InlineData("C:/Windows/x.exe")]
    public void Analyze_AnUnquotedForwardSlashAbsolutePath_HasOneReading_AndIsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var program = Assert.Single(Assert.Single(integration.File(AutoTargets).Execs).Programs);
        Assert.Equal(MsBuildAnchor.Absolute, program.Anchor);
        Assert.False(program.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// Any file redirect in the package withdraws the bare-name allowance from every loaded Exec: <c>git status</c> counts
    /// beside an Exec that writes out.txt (an accepted cost), as does the writer's own bare <c>echo</c>: 2.
    /// </summary>
    [Fact]
    public void Analyze_GitBesideAFileRedirect_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt; out.txt\" />", "<Exec Command=\"git status\" />"));

        var integration = package.Analyze();

        Assert.Equal([true, false], integration.File(AutoTargets).Execs.Select(e => e.WritesFile));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: facts
    /// <summary>
    /// WritesFile: a redirect to a file (`&gt;`, `&gt;&gt;`, a name starting nul) is set; nul, NUL, /dev/null, $null and a
    /// stream (`2&gt;&amp;1`) are not. A `&gt;` in quotes or in `-&gt;` is set too (fail closed).
    /// </summary>
    [Theory]
    [InlineData("echo x &gt; r.cmd", true)]
    [InlineData("echo x &gt;r.cmd", true)]
    [InlineData("echo x &gt;&gt; log.txt", true)]
    [InlineData("echo x 1&gt; out.txt", true)]
    [InlineData("echo x &gt; nul.txt", true)]
    [InlineData("echo &quot;a &gt; b&quot;", true)]
    [InlineData("node -e &quot;1 -&gt; 2&quot;", true)]
    [InlineData("echo x &gt;nul", false)]
    [InlineData("echo x &gt; NUL", false)]
    [InlineData("echo x &gt;&quot;nul&quot;", false)]
    [InlineData("echo x &gt;nul &amp;&amp; echo y", false)]
    [InlineData("git status 2&gt;&amp;1", false)]
    [InlineData("git status &gt;/dev/null", false)]
    [InlineData("git status &gt; /dev/null 2&gt;&amp;1", false)]
    [InlineData("Write-Output x &gt; $null", false)]
    [InlineData("git status", false)]
    public void Analyze_WritesFile_IsSetForARedirectToAFile(string command, bool writes)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        Assert.Equal(writes, Assert.Single(package.Analyze().File(AutoTargets).Execs).WritesFile);
    }

    /// <summary>Review round 10 added XslTransformation, Csc and Vbc to the stagers, as writers of new content (false).</summary>
    [Theory]
    [InlineData("XslTransformation")]
    [InlineData("Csc")]
    [InlineData("Vbc")]
    public void Stagers_HoldTheRound10WritersAsNewContent(string task)
    {
        Assert.True(MsBuildAnalysis.Stagers.TryGetValue(task, out var copies));
        Assert.False(copies);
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
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private const string XslToGitCmd = "<XslTransformation XmlInputPaths=\"$(MSBuildThisFileDirectory)a.xml\" XslInputPath=\"$(MSBuildThisFileDirectory)a.xsl\" "
        + "OutputPaths=\"$(MSBuildProjectDirectory)\\git.cmd\" />";
    private const string CscToToolExe = "<Csc Sources=\"$(MSBuildThisFileDirectory)a.cs\" OutputAssembly=\"$(MSBuildProjectDirectory)\\tool.exe\" />";
    private const string VbcToToolExe = "<Vbc Sources=\"$(MSBuildThisFileDirectory)a.vb\" OutputAssembly=\"$(MSBuildProjectDirectory)\\tool.exe\" />";


    private readonly MsBuildPackage package = new();
    #endregion
}
