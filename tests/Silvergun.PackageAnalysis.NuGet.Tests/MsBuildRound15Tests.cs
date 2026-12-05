namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 15 in <see cref="MsBuildAnalysis.Analyze"/>: the strict rule. Every loaded Exec that runs no package
/// file counts, in <see cref="MsBuildPass.UnresolvedLoadedExecs"/> when it or a Program is unresolved, else in
/// <see cref="MsBuildPass.StagedLoadedExecs"/>; nothing is vouched for. The path analysis serves the gating links (Runs) and
/// imports: EnvironmentVariables values are read as whole words (C1); a write onto the package's folder by any other name
/// counts the imports (C2); an Exec's ToolPath runs ToolPath/sh too (W1) and its Command stays the package's text (W2);
/// the SDK tool tasks' environments are read as that tool's Exec (W3). The package is Acme.Tool 1.0.0. Fixture text is
/// inert data.
/// </summary>
public sealed class MsBuildRound15Tests : IDisposable
{
    #region Methods: the strict rule
    /// <summary>Any loaded Exec that runs no package file counts as staged, a tool on PATH or a system folder's alike.</summary>
    [Theory]
    [InlineData("git status")]
    [InlineData("/bin/chmod +x x")]
    [InlineData("&quot;$(MSBuildBinPath)\\MSBuild.exe&quot; -version")]
    [InlineData("dotnet --info")]
    public void Analyze_AnyExecThatRunsNoPackageFile_IsCounted(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>A package whose loaded files have no Exec is complete: nothing counted.</summary>
    [Fact]
    public void Analyze_APackageWithNoExec_IsComplete()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup><AcmeToolPath>$(MSBuildThisFileDirectory)..\\tools</AcmeToolPath></PropertyGroup>"));

        var integration = package.Analyze();

        Assert.Empty(integration.File(AutoTargets).Execs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>An Exec that runs a package file gates through its link and is not counted.</summary>
    [Fact]
    public void Analyze_AnExecOfAPackageFile_Gates_AndIsNotCounted()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }
    #endregion

    #region Methods: C1, EnvironmentVariables values as whole words
    /// <summary>A literal path in an environment value (a startup hook, a preload, a require) is an Absolute Program, and the Exec counts.</summary>
    [Theory]
    [InlineData("dotnet --info", "DOTNET_STARTUP_HOOKS=C:\\Users\\Public\\h.dll", "C:/Users/Public/h.dll")]
    [InlineData("git status", "LD_PRELOAD=/tmp/x.so", "tmp/x.so")]
    [InlineData("node --version", "NODE_OPTIONS=--require=/tmp/a.js", "tmp/a.js")]
    public void Analyze_AnEnvironmentValuePath_IsAProgram_AndCounted(string command, string environment, string path)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" EnvironmentVariables=\"{environment}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Absolute && p.Path == path);
        // The path is resolved, so the Exec is staged, not unresolved.
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>A variable set to a package file with a space in its path, run as <c>call "%ZQ%"</c>: Runs holds it, and it gates.</summary>
    [Fact]
    public void Analyze_AVariableHoldingAPackageFileWithASpace_RunsIt_AndGates()
    {
        var script = package.Add("my tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"call &quot;%ZQ%&quot;\" EnvironmentVariables=\"ZQ=$(MSBuildThisFileDirectory)..\\my tools\\m.cmd\" />"));

        var integration = package.Analyze();

        Assert.Contains(script, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>A relative variable value under the Exec's WorkingDirectory (the package root): Runs holds tools/m.cmd.</summary>
    [Fact]
    public void Analyze_ARelativeVariableValueUnderTheWorkingDirectory_RunsThePackageFile()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"call %ZQ%\" EnvironmentVariables=\"ZQ=tools\\m.cmd\" WorkingDirectory=\"$(MSBuildThisFileDirectory)..\" />"));

        var integration = package.Analyze();

        Assert.Contains(script, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: C2, a write onto the package's folder by another name
    /// <summary>
    /// A write onto the auto-imported file (or into a packages folder) through a name that climbs out of a user folder or
    /// the project, a trailing dot, an 8.3 segment, or any NuGet packages folder: the next build imports what was written,
    /// so imports count.
    /// </summary>
    [Theory]
    // Exact counts (review round 17, W7): the auto-imported file counts once the package's folder is written by another name
    // (1). A write to a resolved place outside bin/obj/package counts itself too (round 17), but since review round 20 Own
    // maps this package's own `.nuget\packages\acme.tool\1.0.0\` folder under any anchor or climb, so those writes are the
    // package's and only the auto-imported file counts (1; round 17 pinned 2). A destination led by $(NUGET_PACKAGES), which
    // Silvergun cannot place, counts only the auto-imported file; another package's folder (other.pkg) is not this package's,
    // so its write counts too (2).
    [InlineData("Copy", "$(LOCALAPPDATA)\\..\\..\\.nuget\\packages\\acme.tool\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "$(APPDATA)\\..\\..\\.nuget\\packages\\acme.tool\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "$(TEMP)\\..\\..\\..\\.nuget\\packages\\acme.tool\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("WriteLinesToFile", "$(LOCALAPPDATA)\\..\\..\\.nuget\\packages\\acme.tool\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "$(MSBuildProjectDirectory)\\..\\..\\.nuget\\packages\\acme.tool\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "$(NUGET_PACKAGES)\\acme.tool.\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "$(NUGET_PACKAGES)\\ACME~1.TOO\\1.0.0\\build\\Acme.Tool.targets", 1)]
    [InlineData("Copy", "/home/runner/.nuget/packages/other.pkg/1.0.0/x", 2)]
    public void Analyze_AWriteOntoThePackagesFolderByAnotherName_CountsImports(string task, string destination, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        var write = task == "Copy"
            ? $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFiles=\"{destination}\" />"
            : $"<WriteLinesToFile File=\"{destination}\" Lines=\"&lt;Project /&gt;\" />";
        package.Add(AutoTargets, Target(write));

        var integration = package.Analyze();

        Assert.Equal(task, Assert.Single(integration.File(AutoTargets).Writes).Task);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The benign-cost controls: a copy to a destination that names no packages folder or package: imports 0.</summary>
    [Theory]
    [InlineData("DestinationFolder=\"$(PublishDir)%(RecursiveDir)\"")]
    [InlineData("DestinationFiles=\"@(IntermediateAssembly)\"")]
    [InlineData("DestinationFolder=\"$(OutDir)x\"")]
    public void Analyze_ACopyElsewhere_DoesNotCountImports(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" {destination} />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W1, W2 and S1, an Exec's ToolPath and ToolExe
    /// <summary>An Exec's ToolPath runs ToolPath\cmd.exe on Windows and ToolPath/sh elsewhere: a package file of either name gates.</summary>
    [Theory]
    [InlineData("tools/sh")]
    [InlineData("tools/cmd.exe")]
    public void Analyze_AnExecToolPathHoldingAShell_RunsIt_AndGates(string shell)
    {
        var file = package.Add(shell, "MZ");
        package.Add(AutoTargets, Target("<Exec ToolPath=\"$(MSBuildThisFileDirectory)..\\tools\" Command=\"echo hi\" />"));

        var integration = package.Analyze();

        Assert.Contains(file, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>An Exec's ToolExe: the fact's Command stays the package's text, Program shows the tool, and Runs holds it.</summary>
    [Fact]
    public void Analyze_AnExecToolExe_KeepsTheCommand_AndShowsTheTool()
    {
        var exe = package.Add("tools/m.exe", "MZ");
        package.Add(AutoTargets, Target("<Exec ToolExe=\"$(MSBuildThisFileDirectory)..\\tools\\m.exe\" Command=\"echo hi\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal("echo hi", exec.Command);
        Assert.NotNull(exec.Program);
        Assert.Contains("m.exe", exec.Program, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(exe, exec.Runs);
    }

    /// <summary>A ToolPath with a space is normalized as a path, not split as a command line.</summary>
    [Fact]
    public void Analyze_AnExecToolPathWithASpace_IsOneProgram()
    {
        package.Add(AutoTargets, Target("<Exec ToolPath=\"C:\\Program Files\\Git\\bin\" ToolExe=\"bash.exe\" Command=\"echo hi\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Absolute && p.Path == "C:/Program Files/Git/bin/bash.exe");
    }
    #endregion

    #region Methods: W3, the SDK tool tasks' environments
    /// <summary>
    /// A <c>CscEnvironment</c> property, or a Csc task's own EnvironmentVariables, naming a package file: read as Csc's Exec,
    /// whose Runs hold the file, gating.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Analyze_ACscEnvironmentNamingAPackageFile_IsACscExecThatGates(bool property)
    {
        var hook = package.Add("tools/h.dll", "MZ");
        package.Add(AutoTargets, property
            ? MsBuildTest.Project("<PropertyGroup><CscEnvironment>DOTNET_STARTUP_HOOKS=$(MSBuildThisFileDirectory)..\\tools\\h.dll</CscEnvironment></PropertyGroup>")
            : Target("<Csc EnvironmentVariables=\"X=$(MSBuildThisFileDirectory)..\\tools\\h.dll\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal("Csc", exec.Task);
        Assert.Contains(hook, exec.Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>
    /// A Csc task with an EnvironmentVariables naming no package file: a Csc Exec that runs no package file, so it counts
    /// (as src classifies it: staged, the compiler program being resolved).
    /// </summary>
    [Fact]
    public void Analyze_ACscEnvironmentNamingNoPackageFile_IsCounted()
    {
        package.Add(AutoTargets, Target("<Csc EnvironmentVariables=\"X=1\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal("Csc", exec.Task);
        Assert.Empty(exec.Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>The control: a custom task's EnvironmentVariables is not read as an Exec (only the SDK's tool tasks are).</summary>
    [Fact]
    public void Analyze_ACustomTasksEnvironmentVariables_IsNoExec()
    {
        package.Add(AutoTargets, Target("<InvokeX EnvironmentVariables=\"@(Y->'%(Identity)=%(Value)')\" />"));

        var integration = package.Analyze();

        Assert.Empty(integration.File(AutoTargets).Execs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods: S4, an extensionless switch value
    /// <summary><c>csc /out:C:\x\m</c> (no extension): the value is an Absolute Program.</summary>
    [Fact]
    public void Analyze_AnExtensionlessSwitchValue_IsAProgram()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"csc /out:C:\\x\\m a.cs\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Absolute && p.Path == "C:/x/m");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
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
