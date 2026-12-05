namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 11 in <see cref="MsBuildAnalysis.Analyze"/>. C1: each redirect target is staged
/// (<see cref="MsBuildExecFact.Written"/>), a system folder too, and the Windows folders any user can write to (Temp, Tasks,
/// System32\spool, …) are not vouched for. C2: an Exec's package path that is no package file is not vouched for (an
/// import's still is). C3: an Exec that sets a variable a <c>%NAME%</c> path is anchored by is unresolved. Since review
/// round 15 (the strict rule) every loaded Exec that runs no package file counts, so the vouching these tested is pinned
/// through imports, which still use it. The package is Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound11Tests : IDisposable
{
    #region Methods: C1, a redirect's target is staged
    /// <summary>
    /// A redirect into a system folder, then an Exec of the written file: both Execs count, 2. Since review round 15 every
    /// loaded Exec that runs no package file counts, so this no longer isolates the staging (with no redirect it is 2 too:
    /// <see cref="Analyze_TheSystemFolderRunWithNoRedirect_IsCounted"/>); the staging of a redirect's target is isolated
    /// through an import by <see cref="Analyze_ARedirectIntoASystemFolder_StagesItForAnImport"/>.
    /// </summary>
    [Theory]
    [InlineData("C:/Windows/System32/m.cmd", "C:/Windows/System32/m.cmd")]
    [InlineData("&quot;$(ProgramFiles)\\acme\\m.cmd&quot;", "&quot;$(ProgramFiles)\\acme\\m.cmd&quot;")]
    public void Analyze_ARedirectThenAnExecOfTheWrittenFile_IsCounted(string target, string run)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"echo x &gt; {target}\" />", $"<Exec Command=\"{run}\" />"));

        var integration = package.Analyze();

        Assert.NotEmpty(integration.File(AutoTargets).Execs[0].Written);
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// Not isolated, kept as end-to-end pins (review round 12, W7): a redirect into %windir%\Temp or a backslashed literal
    /// C:\Windows\System32 path counts 2 with the redirect, and 2 without it too (the second theory).
    /// </summary>
    [Theory]
    [InlineData("%windir%\\Temp\\m.cmd")]
    [InlineData("C:\\Windows\\System32\\m.cmd")]
    public void Analyze_ARedirectThenAnExecOfAPathThatCountsAnyway_IsCounted(string path)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"echo x &gt; {path}\" />", $"<Exec Command=\"{path}\" />"));

        var integration = package.Analyze();

        Assert.NotEmpty(integration.File(AutoTargets).Execs[0].Written);
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The same runs with no redirect: since review round 15 the <c>echo</c> and the run each count, 2 (round 12 pinned 1,
    /// with the bare echo vouched for).
    /// </summary>
    [Theory]
    [InlineData("%windir%\\Temp\\m.cmd")]
    [InlineData("C:\\Windows\\System32\\m.cmd")]
    public void Analyze_ARunOfAPathThatCountsAnyway_WithNoRedirect_IsCounted(string path)
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x\" />", $"<Exec Command=\"{path}\" />"));

        Assert.Equal(2, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The same system-folder runs with no redirect, the writer an <c>echo</c> with no file: nothing Written, but since review
    /// round 15 both Execs count, 2 (round 11 pinned 0, vouched for).
    /// </summary>
    [Theory]
    [InlineData("C:/Windows/System32/m.cmd")]
    [InlineData("&quot;$(ProgramFiles)\\acme\\m.cmd&quot;")]
    public void Analyze_TheSystemFolderRunWithNoRedirect_IsCounted(string run)
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x\" />", $"<Exec Command=\"{run}\" />"));

        var integration = package.Analyze();

        Assert.All(integration.File(AutoTargets).Execs, e => Assert.Empty(e.Written));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The staging of a redirect's target, isolated through an import (still vouched for in a system folder unless staged):
    /// <c>echo x &gt; "$(ProgramFiles)\acme\x.targets"</c> stages it, so an Import of it counts, and since review round 17 the
    /// redirect's write into a system folder counts itself too: 2; with no redirect, 0.
    /// </summary>
    [Theory]
    [InlineData(true, 2)]
    [InlineData(false, 0)]
    public void Analyze_ARedirectIntoASystemFolder_StagesItForAnImport(bool redirect, int expected)
    {
        var exec = redirect ? "<Exec Command=\"echo x &gt; &quot;$(ProgramFiles)\\acme\\x.targets&quot;\" />" : "<Exec Command=\"echo x\" />";
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\acme\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + exec + "</Target>"));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>Written holds the redirect's target, normalized: an absolute path and a System-anchored one.</summary>
    [Theory]
    [InlineData("C:/Windows/System32/m.cmd", MsBuildAnchor.Absolute, "C:/Windows/System32/m.cmd")]
    [InlineData("&quot;$(ProgramFiles)\\acme\\m.cmd&quot;", MsBuildAnchor.System, "acme/m.cmd")]
    public void Analyze_Written_HoldsTheRedirectTarget(string target, MsBuildAnchor anchor, string path)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"echo x &gt; {target}\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.True(exec.WritesFile);
        Assert.Contains(exec.Written, p => p.Anchor == anchor && p.Path.Equals(path, StringComparison.OrdinalIgnoreCase) && p.Climbs == 0 && !p.Unresolved);
    }

    /// <summary>
    /// A relative redirect target is written under the Exec's WorkingDirectory too: <c>echo x &gt; m.cmd</c> in
    /// $(ProgramFiles)\acme stages $(ProgramFiles)\acme\m.cmd, and an Exec of that file counts.
    /// </summary>
    [Fact]
    public void Analyze_ARelativeRedirectInAWorkingDirectory_StagesTheFileThere()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo x &gt; m.cmd\" WorkingDirectory=\"$(ProgramFiles)\\acme\" />",
            "<Exec Command=\"&quot;$(ProgramFiles)\\acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        var writer = integration.File(AutoTargets).Execs[0];
        Assert.Contains(writer.Written, p => p.Anchor == MsBuildAnchor.Project && p.Path == "m.cmd");
        Assert.Contains(writer.Written, p => p.Anchor == MsBuildAnchor.System && p.Path.Equals("acme/m.cmd", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>Written holds each redirect form's target: no space, a quoted name with a space, an append.</summary>
    [Theory]
    [InlineData("echo x &gt;r.cmd", "r.cmd")]
    [InlineData("echo x &gt; &quot;a b.cmd&quot;", "a b.cmd")]
    [InlineData("echo x &gt;&gt;log.txt", "log.txt")]
    public void Analyze_Written_CapturesTheTargetOfEachRedirectForm(string command, string path)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.True(exec.WritesFile);
        Assert.Contains(exec.Written, p => p.Anchor == MsBuildAnchor.Project && p.Path == path);
    }

    /// <summary><c>NUL:</c> is the null device too: no file is written.</summary>
    [Theory]
    [InlineData("echo x &gt; NUL:")]
    [InlineData("echo x &gt;nul:")]
    public void Analyze_ARedirectToNulColon_WritesNoFile(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.False(exec.WritesFile);
        Assert.Empty(exec.Written);
    }
    #endregion

    #region Methods: C1, Windows folders any user can write to
    /// <summary>
    /// A run from a Windows folder any user can write to counts with no write at all, by absolute path or by variable. The
    /// forward-slash forms isolate the check (a backslashed literal counts anyway, an accepted round-10 cost).
    /// </summary>
    [Theory]
    [InlineData("C:\\Windows\\Temp\\x.exe")]
    [InlineData("C:/Windows/Temp/x.exe")]
    [InlineData("%windir%/Tasks/x.exe")]
    [InlineData("C:\\Windows\\System32\\spool\\drivers\\color\\x.exe")]
    [InlineData("C:/Windows/System32/spool/drivers/color/x.exe")]
    [InlineData("&quot;$(windir)\\Temp\\x.exe&quot;")]
    [InlineData("C:/Windows/SysWOW64/Tasks/x.exe")]
    [InlineData("C:/Windows/System32/Microsoft/Crypto/x.exe")]
    public void Analyze_AnExecFromAUserWritableWindowsFolder_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// System32 itself by absolute path or variable, and folders that only share a prefix with Temp or spool: since review
    /// round 15 every loaded Exec that runs no package file counts, so each is 1 (round 11 pinned these 0, vouched for). The
    /// user-writable distinction is pinned through imports by <see cref="Analyze_AnImportFromAWindowsFolder_CountsOnlyWhenUserWritable"/>.
    /// </summary>
    [Theory]
    [InlineData("C:/Windows/System32/where.exe")]
    [InlineData("%windir%\\System32\\where.exe")]
    [InlineData("&quot;$(windir)\\System32\\where.exe&quot;")]
    [InlineData("C:/Windows/Temporal/x.exe")]
    [InlineData("C:/Windows/System32/spoolsv.exe")]
    public void Analyze_AnExecFromAProtectedWindowsFolder_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// The user-writable Windows folders, through an import of $(windir)\… (a System path, vouched for unless user-writable
    /// or staged): Temp, Tasks, System32\spool count; System32 itself and the prefix-only Temporal and spoolsv do not.
    /// </summary>
    [Theory]
    [InlineData("Temp\\x.targets", 1)]
    [InlineData("Tasks\\x.targets", 1)]
    [InlineData("System32\\spool\\x.targets", 1)]
    [InlineData("System32\\Microsoft\\Crypto\\x.targets", 1)]
    [InlineData("System32\\x.targets", 0)]
    [InlineData("Temporal\\x.targets", 0)]
    [InlineData("System32\\spoolsv\\x.targets", 0)]
    public void Analyze_AnImportFromAWindowsFolder_CountsOnlyWhenUserWritable(string path, int expected)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"$(windir)\\{path}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Imports).Resolved, p => p.Anchor == MsBuildAnchor.System);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C2, an Exec's package path that is no package file
    /// <summary>
    /// An archive extracted into the package's own folder (gen), then an Exec of a file there: the package path is no
    /// package file, so it is not vouched for and counts (both Execs name build/gen).
    /// </summary>
    [Fact]
    public void Analyze_AnExtractIntoThePackagesFolderThenAnExecOfIt_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"tar -xf a.tgz -C &quot;$(MSBuildThisFileDirectory)gen&quot;\" />",
            "<Exec Command=\"&quot;$(MSBuildThisFileDirectory)gen\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        var run = integration.File(AutoTargets).Execs[1];
        Assert.Empty(run.Runs);
        Assert.Contains(run.Programs, p => p.Anchor == MsBuildAnchor.Package && p.Path == "build/gen/m.cmd");
        Assert.Equal(2, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The package's tools folder named as an argument by an Exec that runs no package file: counted.</summary>
    [Fact]
    public void Analyze_AnExecNamingThePackagesFolder_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"dir &quot;$(MSBuildThisFileDirectory)..\\tools&quot;\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(exec.Runs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Package && p.Path == "tools");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>An Exec that runs a real package file still gates through its link and is not counted as staged.</summary>
    [Fact]
    public void Analyze_AnExecOfAPackageFile_GatesAndIsNotStaged()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>An Import of the package's own folder, to a file it does not ship, is still vouched for: 0.</summary>
    [Fact]
    public void Analyze_AnImportOfAMissingOwnFile_IsNotCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)missing.targets\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Imports).PackageFiles);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: C3, setting an anchoring variable
    /// <summary>
    /// An Exec whose command or EnvironmentVariables sets a variable a <c>%NAME%</c> path is anchored by: the path leads
    /// wherever the package chose, so the Exec is unresolved and counted (the gate is then incomplete).
    /// </summary>
    [Theory]
    [InlineData("set windir=C:\\x&amp;&amp; %windir%\\system32\\cmd.exe /c ver", null)]
    [InlineData("set &quot;SystemRoot=C:\\x&quot; &amp;&amp; %SystemRoot%\\system32\\cmd.exe /c ver", null)]
    [InlineData("export ProgramFiles=/tmp/x; ls", null)]
    [InlineData("powershell -Command &quot;$env:windir='C:\\x'; ls&quot;", null)]
    [InlineData("powershell -Command &quot;${env:windir}='C:\\x'; ls&quot;", null)]
    [InlineData("windir=x cmd /c ver", null)]
    [InlineData("%windir%\\system32\\cmd.exe /c ver", "windir=$(MSBuildThisFileDirectory)")]
    public void Analyze_AnExecSettingAnAnchoringVariable_IsUnresolved(string command, string? environment)
    {
        var env = environment is null ? "" : $" EnvironmentVariables=\"{environment}\"";
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\"{env} />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.True(exec.Unresolved, exec.Command);
        Assert.Empty(exec.Runs);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>The controls: reading an anchoring variable, or setting an unrelated one, leaves the Exec resolved: 0.</summary>
    [Theory]
    [InlineData("echo %windir%", null)]
    [InlineData("set foo=1", null)]
    [InlineData("echo hi", "foo=1")]
    public void Analyze_AnExecReadingAnAnchoringVariableOrSettingAnother_IsNotUnresolved(string command, string? environment)
    {
        var env = environment is null ? "" : $" EnvironmentVariables=\"{environment}\"";
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\"{env} />"));

        var integration = package.Analyze();

        Assert.False(Assert.Single(integration.File(AutoTargets).Execs).Unresolved);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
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

    private readonly MsBuildPackage package = new();
    #endregion
}
