namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 14 in <see cref="MsBuildAnalysis.Analyze"/> (every fix fails closed): an EnvironmentVariables value
/// names a file the command runs through it (C1); an Exec's ToolPath/ToolExe is its program (C2); NamesRunnable excludes the
/// command's own program by position only, and no system-folder file (W1/S1); a destination naming a packages folder or this
/// package by another name leaves no package import vouched for (W2); a switch is read by its value (W3). The package is
/// Acme.Tool 1.0.0. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound14Tests : IDisposable
{
    #region Methods: C1, a file named through EnvironmentVariables
    /// <summary>A variable set to the package's own script, then run through it: Runs holds the file, and the Exec gates.</summary>
    [Theory]
    [InlineData("tools/m.cmd", "call %ZQ%", "ZQ=$(MSBuildThisFileDirectory)..\\tools\\m.cmd")]
    [InlineData("tools/m.cmd", "cmd /c %ZQ%", "ZQ=$(MSBuildThisFileDirectory)..\\tools\\m.cmd")]
    [InlineData("tools/m.sh", "sh $ZQ", "ZQ=$(MSBuildThisFileDirectory)..\\tools\\m.sh")]
    public void Analyze_AnExecRunningAPackageFileThroughAVariable_RunsIt_AndGates(string file, string command, string environment)
    {
        var script = package.Add(file, "echo");
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" EnvironmentVariables=\"{environment}\" />"));

        var integration = package.Analyze();

        Assert.Contains(script, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        var link = Assert.Single(BuildExecLinks.Of(integration, Report()));
        Assert.True(link.Gates);
    }

    /// <summary>
    /// A variable naming a package folder (NODE_PATH) beside <c>echo hi</c>: no Run, but counted. A fail-closed accepted cost
    /// (review round 14 tests; benign corpus cost measured 0): an Exec's package path that is no package file is not vouched
    /// for, and an EnvironmentVariables value is one of its paths.
    /// </summary>
    [Fact]
    public void Analyze_AVariableNamingAFolderBesideEcho_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"echo hi\" EnvironmentVariables=\"NODE_PATH=$(MSBuildThisFileDirectory)..\\node_modules\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// Why the cost above: an EnvironmentVariables value is read as an anchored path, so NODE_PATH's package folder is a
    /// Program of the Exec (no package file, so no Run).
    /// </summary>
    [Fact]
    public void Analyze_AVariableNamingAPackageFolder_IsAProgram()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"echo hi\" EnvironmentVariables=\"NODE_PATH=$(MSBuildThisFileDirectory)..\\node_modules\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Package && p.Path == "node_modules");
        Assert.Empty(exec.Runs);
    }
    #endregion

    #region Methods: C2, an Exec's ToolPath and ToolExe
    /// <summary>An Exec whose ToolExe (or ToolPath and ToolExe) is the package's own m.exe runs it: Runs holds it, and it gates.</summary>
    [Theory]
    [InlineData("ToolExe=\"$(MSBuildThisFileDirectory)..\\tools\\m.exe\"")]
    [InlineData("ToolPath=\"$(MSBuildThisFileDirectory)..\\tools\" ToolExe=\"m.exe\"")]
    public void Analyze_AnExecWithAPackageToolExe_RunsIt_AndGates(string tool)
    {
        var exe = package.Add("tools/m.exe", "MZ");
        package.Add(AutoTargets, Target($"<Exec {tool} Command=\"echo hi\" />"));

        var integration = package.Analyze();

        Assert.Contains(exe, Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>An Exec whose ToolExe is an absolute path outside the system folders: staged 1.</summary>
    [Fact]
    public void Analyze_AnExecWithAnOutsideToolExe_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec ToolExe=\"C:\\x\\evil.exe\" Command=\"echo hi\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The control: the same Exec with no ToolPath or ToolExe: no Run and no link; since review round 15 it counts as staged,
    /// 1 (round 14 pinned 0).
    /// </summary>
    [Fact]
    public void Analyze_APlainExec_RunsNothing_AndIsCounted()
    {
        package.Add("tools/m.exe", "MZ");
        package.Add(AutoTargets, Target("<Exec Command=\"echo hi\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }
    #endregion

    #region Methods: W2, a write into this package's folder by another name
    /// <summary>
    /// A copy onto this package's auto-imported file through the NuGet packages folder by another name: the next build
    /// imports what was written, so imports count.
    /// </summary>
    [Theory]
    [InlineData("$(NUGET_PACKAGES)\\acme.tool\\1.0.0\\build\\Acme.Tool.targets")]
    [InlineData("$(RestorePackagesPath)\\acme.tool\\1.0.0\\build\\Acme.Tool.targets")]
    [InlineData("/home/runner/.nuget/packages/acme.tool/1.0.0/build/Acme.Tool.targets")]
    public void Analyze_ACopyOntoTheAutoImportByAnotherName_CountsImports(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFiles=\"{destination}\" />"));

        Assert.True(package.Analyze().Pass.UnresolvedLoadedImports >= 1);
    }

    /// <summary>The benign-cost controls: unplaced destinations that name no packages folder or package: imports 0.</summary>
    [Theory]
    [InlineData("DestinationFolder=\"$(PublishDir)%(RecursiveDir)\"")]
    [InlineData("DestinationFiles=\"@(IntermediateAssembly)\"")]
    public void Analyze_ACopyToAnUnplacedDestinationNamingNoPackage_DoesNotCountImports(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" {destination} />"));

        Assert.Equal(0, package.Analyze().Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: W3, switches read by their value
    /// <summary>
    /// A switch whose value is a project-relative path, or no path at all: the value adds no reading outside the project
    /// (every Program is Project-anchored). Since review round 15 every loaded Exec that runs no package file counts, so each
    /// is staged 1 (round 14 pinned the first two 0, and the csc rows 1 through NamesRunnable, now removed).
    /// </summary>
    [Theory]
    [InlineData("dotnet build /p:OutDir=bin\\x")]
    [InlineData("dotnet build /p:Configuration=Release")]
    [InlineData("csc /out:obj\\x.dll a.cs")]
    [InlineData("csc /reference:lib\\a.dll a.cs")]
    public void Analyze_ASwitchWithARelativeValue_AddsNoOutsideReading(string command)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.All(exec.Programs, p => Assert.Equal(MsBuildAnchor.Project, p.Anchor));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>A switch whose value is an absolute path, and a path that is no switch: read as an Absolute Program; counted.</summary>
    [Theory]
    [InlineData("csc /out:C:\\x\\m.exe a.cs", "C:/x/m.exe")]
    [InlineData("/tmp/m.sh", "tmp/m.sh")]
    public void Analyze_AnAbsoluteSwitchValueOrPath_IsReadAndCounted(string command, string path)
    {
        package.Add(AutoTargets, Target($"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Absolute && p.Path == path);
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
