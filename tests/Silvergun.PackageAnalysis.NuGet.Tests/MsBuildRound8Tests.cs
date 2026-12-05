namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 8 in <see cref="MsBuildAnalysis.Analyze"/>: a path into the NuGet packages folder (or
/// <c>~/.nuget/packages</c>) that names this package at its own version is a package path (C1/C2; round 9 C5: no other version is); an import under a place a
/// build can write to or another package's folder is counted in <see cref="MsBuildPass.UnresolvedLoadedImports"/>; one
/// set of imported files per file, uncapped, so many imports of one glob cost its matches once (W1); and PowerShell's
/// item cmdlets writing <c>env:PATH</c> in any argument order leave an Exec unresolved (W2). Layouts are the reviewer's
/// R8-* probe rows (measured on real MSBuild). NuGet installs a package under its lowercased id; a mixed-case spelling
/// is tried too.
/// </summary>
public sealed class MsBuildRound8Tests : IDisposable
{
    #region Methods: this package's own folder in the packages folder (C1/C2)
    /// <summary>
    /// R8-1/R8-1c: an Import of the package's own tools/x.xml through the packages folder, by NuGetPackageRoot or the user
    /// profile, at the package's own version (1.0.0): x.xml is read and imported, its Exec's run of tools/m.cmd gates, and nothing is counted.
    /// </summary>
    [Theory]
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0/tools/x.xml")]
    [InlineData("$(NuGetPackageRoot)Acme.Tool/1.0.0/tools/x.xml")]
    [InlineData("$(NuGetPackageRoot)\\acme.tool\\1.0.0\\tools\\x.xml")]
    [InlineData("$(NuGetPackageFolders)acme.tool/1.0.0/tools/x.xml")]
    [InlineData("$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/x.xml")]
    [InlineData("$(USERPROFILE)\\.nuget\\packages\\Acme.Tool\\1.0.0\\tools\\x.xml")]
    [InlineData("$(HOME)/.nuget/packages/acme.tool/1.0.0/tools/x.xml")]
    // A climb that lands back in the package's own folder normalizes to no climb, as MSBuild resolves it.
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0/../1.0.0/tools/x.xml")]
    public void Analyze_AnImportOfTheOwnPackageThroughThePackagesFolder_ReadsIt_AndItsExecGates(string project)
    {
        var script = package.Add("tools/m.cmd", "echo");
        var x = package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project($"<Import Project=\"{project}\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal([x], import.PackageFiles);
        Assert.Equal([x], integration.File(Props).ImportedFiles);
        var file = integration.File("tools/x.xml");
        Assert.Equal(MsBuildFileStatus.Parsed, file.Status);
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([script], Assert.Single(file.Execs).Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        var link = Assert.Single(BuildExecLinks.Of(integration, Report()));
        Assert.Equal("tools/x.xml", link.File.Name);
        Assert.True(link.Gates);
    }

    /// <summary>
    /// R8-1d: a listed hook naming the package's own x.targets through NuGetPackageRoot is an import row; x.targets, handed
    /// in only as a package file, is reached by the hook alone, imported, and its run gates. Nothing is counted.
    /// </summary>
    [Theory]
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0/tools/x.targets")]
    [InlineData("$(NuGetPackageRoot)Acme.Tool/1.0.0/tools/x.targets")]
    public void Analyze_AListedHookThroughNuGetPackageRoot_ImportsTheOwnFile_AndItsExecGates(string value)
    {
        var script = package.Add("tools/m.cmd", "echo");
        var targets = package.Add("tools/x.targets", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project($"<PropertyGroup><CustomAfterMicrosoftCommonTargets>{value}</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props);

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Equal([targets], import.PackageFiles);
        var file = integration.File("tools/x.targets");
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([script], Assert.Single(file.Execs).Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>
    /// R8-1b: an Exec running the package's own file through the packages folder: <c>dotnet "…/tools/run.dll"</c> runs
    /// tools/run.dll, and a program named with no extension runs the PATHEXT match tools/m.cmd. Each gates.
    /// </summary>
    [Theory]
    [InlineData("dotnet &quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/run.dll&quot;", "tools/run.dll")]
    [InlineData("dotnet &quot;$(NuGetPackageRoot)Acme.Tool/1.0.0/tools/run.dll&quot;", "tools/run.dll")]
    [InlineData("dotnet $(NuGetPackageRoot)acme.tool/1.0.0/tools/run.dll", "tools/run.dll")]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/m&quot; x", "tools/m.cmd")]
    [InlineData("&quot;$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;", "tools/m.cmd")]
    [InlineData("&quot;%USERPROFILE%\\.nuget\\packages\\acme.tool\\1.0.0\\tools\\m.cmd&quot;", "tools/m.cmd")]
    public void Analyze_AnExecOfTheOwnPackageThroughThePackagesFolder_RunsTheFile_AndGates(string command, string runs)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal([package.Full(runs)], exec.Runs);
        Assert.False(exec.Unresolved, exec.Command);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }

    /// <summary>Another package's file through the packages folder is not this package's: nothing runs, so no link.</summary>
    [Theory]
    [InlineData("dotnet &quot;$(NuGetPackageRoot)other.pkg/1.0.0/tools/run.dll&quot;")]
    [InlineData("dotnet &quot;$(NuGetPackageRoot)acme.tool.evil/1.0.0/tools/run.dll&quot;")]
    [InlineData("dotnet &quot;$(NuGetPackageRoot)acme/1.0.0/tools/run.dll&quot;")]
    public void Analyze_AnExecOfAnotherPackagesFile_RunsNothing(string command)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }
    #endregion

    #region Methods: unplaced imports (C1)
    /// <summary>
    /// An Import under another package's folder, a place a build can write to, or an absolute path could load a file the
    /// package put there: counted once, and the package's own tools/x.xml (same tail) is not read by it.
    /// </summary>
    [Theory]
    [InlineData("$(NuGetPackageRoot)other.pkg/1.0.0/build/o.targets")]
    [InlineData("$(NuGetPackageRoot)acme.tool.evil/1.0.0/tools/x.xml")]           // a longer id sharing the prefix
    // Another version of this package is not its own (review round 9, C5; round 8 read any version as the own folder).
    [InlineData("$(NuGetPackageRoot)acme.tool/9.9.9-beta/tools/x.xml")]
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0")]                             // the version folder itself: no rest to map
    [InlineData("$(NuGetPackageRoot)acme.tool/../x.targets")]                      // packages-root file (normalizes to no climb, not this package)
    [InlineData("$(NuGetPackageRoot)../x.targets")]                                 // climbs: never mapped
    [InlineData("$(NuGetPackageRoot)acme.tool/1.0.0/../../../tools/x.xml")]          // climbs out of the packages folder
    [InlineData("$(USERPROFILE)/.nuget/packages/other.pkg/1.0.0/build/o.targets")]
    [InlineData("$(USERPROFILE)/x.targets")]
    [InlineData("$(USERPROFILE)/.nuget/acme.tool/1.0.0/tools/x.xml")]               // not under packages/
    [InlineData("$(TEMP)/x.targets")]
    [InlineData("$(TMP)/x.targets")]
    [InlineData("$(LocalAppData)/x.targets")]
    [InlineData("$(APPDATA)/x.targets")]
    [InlineData("$(IntermediateOutputPath)x.targets")]
    [InlineData("$(BaseIntermediateOutputPath)x.targets")]
    [InlineData("$(OutDir)x.targets")]
    [InlineData("C:\\x\\y.targets")]
    [InlineData("/x/y.targets")]
    public void Analyze_AnImportUnderAnUnplacedFolder_IsCounted(string project)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project($"<Import Project=\"{project}\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Empty(import.PackageFiles);
        Assert.Empty(integration.File(Props).ImportedFiles);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/x.xml");
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }

    /// <summary>
    /// The controls: an Import of the SDK's or the package's own folder (by relative path, MSBuildThisFileDirectory, or this
    /// package through NuGetPackageRoot even to a file it does not ship), and an Sdk import, are placed and not counted.
    /// (The project's and the solution's folders were controls here until review round 10: see
    /// <see cref="Analyze_AProjectOrSolutionImport_IsCounted"/>.)
    /// </summary>
    [Theory]
    [InlineData("<Import Project=\"$(MSBuildToolsPath)/Microsoft.Common.targets\" />")]
    [InlineData("<Import Project=\"$(MSBuildExtensionsPath)/x.targets\" />")]
    [InlineData("<Import Project=\"$(NetCoreRoot)x.targets\" />")]
    [InlineData("<Import Project=\"$(windir)/x.targets\" />")]
    [InlineData("<Import Project=\"../tools/x.xml\" />")]
    [InlineData("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />")]
    [InlineData("<Import Project=\"$(NuGetPackageRoot)acme.tool/1.0.0/missing.targets\" />")]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\" />")]
    [InlineData("<Import Sdk=\"Microsoft.NET.Sdk\" />")]
    public void Analyze_APlacedImport_IsNotCounted(string import)
    {
        package.Add("tools/x.xml", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project(import));

        var integration = package.Analyze();

        Assert.Single(integration.File(Props).Imports);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// Review round 10 (user decision, option (a)): imports are an allowlist of the package's own folder and system folders,
    /// so an Import of the project's or the solution's folder, placed but not vouched for, counts.
    /// </summary>
    [Theory]
    [InlineData("<Import Project=\"$(MSBuildProjectDirectory)/x.targets\" />", MsBuildAnchor.Project)]
    [InlineData("<Import Project=\"$(SolutionDir)x.targets\" />", MsBuildAnchor.Solution)]
    public void Analyze_AProjectOrSolutionImport_IsCounted(string import, MsBuildAnchor anchor)
    {
        package.Add("tools/x.xml", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project(import));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(Props).Imports).Resolved, p => p.Anchor == anchor && !p.Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A listed hook under another package's folder or the temp folder is an import row with no package file, and counted;
    /// an unlisted property with the same value is no row at all.
    /// </summary>
    [Theory]
    [InlineData("$(NuGetPackageRoot)other.pkg/1.0.0/build/o.targets")]
    [InlineData("$(TEMP)/x.targets")]
    [InlineData("$(IntermediateOutputPath)x.targets")]
    public void Analyze_AListedHookUnderAnUnplacedFolder_IsAnImportRow_AndIsCounted(string value)
    {
        package.Add(Props, MsBuildTest.Project($"<PropertyGroup><CustomAfterMicrosoftCommonTargets>{value}</CustomAfterMicrosoftCommonTargets>"
            + $"<Unlisted>{value}</Unlisted></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props);

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Empty(import.PackageFiles);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>Unplaced imports count once each, across kinds: another package, TEMP, an absolute path, an unresolved one.</summary>
    [Fact]
    public void Analyze_UnplacedImportsOfEachKind_CountOnceEach()
    {
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(NuGetPackageRoot)other.pkg/1.0.0/build/o.targets\" />\n"
            + "<Import Project=\"$(TEMP)/x.targets\" />\n<Import Project=\"C:\\x\\y.targets\" />\n<Import Project=\"$(SomeConsumerProp)/z.targets\" />\n"
            + "<Import Project=\"$(MSBuildToolsPath)/Microsoft.Common.targets\" />"));

        var integration = package.Analyze();

        Assert.Equal(5, integration.File(Props).Imports.Count);
        Assert.Equal(4, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>An unplaced import in a file no build loads is not counted.</summary>
    [Fact]
    public void Analyze_AnUnplacedImportInAFileNoBuildLoads_IsNotCounted()
    {
        package.Add("tools/orphan.targets", MsBuildTest.Project("<Import Project=\"$(NuGetPackageRoot)other.pkg/1.0.0/build/o.targets\" />\n<Import Project=\"$(TEMP)/x.targets\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.None, integration.File("tools/orphan.targets").Load);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: imported files, uncapped, one set per file (W1)
    /// <summary>
    /// W1: 2,000 identical glob imports over 5,000 package files cost the matches once, not once per import. The file's
    /// ImportedFiles holds all 5,000; each row shows at most eight. The pass completes in seconds and allocates well under
    /// 500 MB (a copy per import would be 10 million entries).
    /// </summary>
    [Fact]
    public void Analyze_ManyImportsOfOneGlobOverManyFiles_GatherTheMatchesOnce()
    {
        const int matches = 5_000, imports = 2_000;
        // Tiny non-project files: each reads cheaply as NotProject (or, past the file cap, is not read at all).
        var files = Enumerable.Range(0, matches).Select(i => package.Add($"d/{i % 50}/f{i}.xml", "<a/>")).ToHashSet(StringComparer.Ordinal);
        package.Add(Props, MsBuildTest.Project(string.Join("\n", Enumerable.Repeat("<Import Project=\"$(MSBuildThisFileDirectory)../d/**/*\" />", imports))));

        var before = GC.GetTotalAllocatedBytes(true);
        var clock = Stopwatch.StartNew();
        var integration = package.Analyze();
        clock.Stop();
        var allocated = GC.GetTotalAllocatedBytes(true) - before;

        var props = integration.File(Props);
        Assert.Equal(matches, props.ImportedFiles.Count);
        Assert.True(files.SetEquals(props.ImportedFiles));
        Assert.Equal(imports, props.Imports.Count);
        Assert.All(props.Imports, i => Assert.Equal(8, i.PackageFiles.Count));
        Assert.True(allocated < 500L * 1024 * 1024, $"allocated {allocated:N0} bytes");
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30), $"took {clock.Elapsed}");
    }

    /// <summary>Imports reaching overlapping globs and a literal path gather the union of their matches, each once.</summary>
    [Fact]
    public void Analyze_ImportedFiles_IsTheUnionOfEveryImportsMatches()
    {
        var a = Enumerable.Range(0, 10).Select(i => package.Add($"tools/a{i}.xml", MsBuildTest.Project(""))).ToList();
        var b = package.Add("other/b.xml", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/*.xml\" />\n"
            + "<Import Project=\"$(MSBuildThisFileDirectory)../tools/a*.xml\" />\n<Import Project=\"../other/b.xml\" />\n"
            + "<Import Project=\"$(NuGetPackageRoot)acme.tool/1.0.0/tools/a0.xml\" />"));

        var integration = package.Analyze();

        Assert.Equal(a.Append(b).Order(StringComparer.Ordinal), integration.File(Props).ImportedFiles.Order(StringComparer.Ordinal));
        Assert.Equal([8, 8, 1, 1], integration.File(Props).Imports.Select(i => i.PackageFiles.Count));
        Assert.All(integration.Files.Where(f => f.Name != Props), f => Assert.Equal(MsBuildLoad.Imported, f.Load));
    }
    #endregion

    #region Methods: PowerShell writing env:PATH (W2)
    /// <summary>
    /// W2: an item cmdlet (or alias) writing env:PATH in any argument order or spelling, quoted inside the wrapper or not:
    /// a bare <c>m</c> after it could be tools/m.cmd, so the Exec is unresolved and counted.
    /// </summary>
    [Theory]
    // R8-4a as the reviewer wrote it: the `;` inside the quoted value '…\tools;' does not end the statement.
    [InlineData("powershell -NoProfile -Command &quot;Set-Item -Value ('$(MSBuildThisFileDirectory)..\\tools;'+$env:PATH) -Path env:PATH; m a&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;Set-Item -Value ('$(MSBuildThisFileDirectory)..\\tools'+$env:PATH) -Path env:PATH; m a2&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;Set-Item -LiteralPath env:PATH ('$(MSBuildThisFileDirectory)..\\tools;'+$env:PATH); m b&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;Set-Item env:/PATH ('$(MSBuildThisFileDirectory)..\\tools;'+$env:PATH); m c&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;New-Item -Path env: -Name PATH -Value ('$(MSBuildThisFileDirectory)..\\tools;'+$env:PATH) -Force; m e&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;Set-Item&#9;env:PATH 'x'; m f&quot;")]
    [InlineData("powershell -Command &quot;Copy-Item env:X env:PATH; m&quot;")]
    [InlineData("powershell -Command &quot;cpi env:X env:PATH; m&quot;")]
    [InlineData("powershell -Command &quot;Move-Item env:X env:PATH; m&quot;")]
    [InlineData("powershell -Command &quot;mv env:X env:PATH; m&quot;")]
    [InlineData("powershell -Command &quot;Rename-Item env:X -NewName PATH; m&quot;")]
    [InlineData("powershell -Command &quot;ren env:X PATH; m&quot;")]
    [InlineData("powershell -Command &quot;ni -Path Env: -Name Path -Value x; m&quot;")]
    [InlineData("pwsh -c &quot;Set-Item -Path 'Env:Path' -Value 'x'; m&quot;")]
    [InlineData("powershell -Command Set-Item -LiteralPath env:PATH x; m")]
    [InlineData("powershell -Command Set-Item env:PATH x")]
    [InlineData("powershell -Command New-Item -Path env: -Name PATH -Value x -Force &amp;&amp; m")]
    public void Analyze_APowerShellItemCmdletWritingEnvPath_IsUnresolvedAndCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.True(fact.Unresolved, fact.Command);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// The controls: a read of env:PATH, a write of another variable (PATHEXT, MYPATH, FOO with a <c>-Path</c> parameter),
    /// a file named PATH off the env: drive, and a write and a read of PATH in different statements stay resolved.
    /// </summary>
    [Theory]
    [InlineData("powershell -Command &quot;Get-Item env:PATH&quot;")]
    [InlineData("powershell -Command &quot;Set-Item env:PATHEXT x&quot;")]
    [InlineData("powershell -Command &quot;Set-Item env:MYPATH x&quot;")]
    [InlineData("powershell -Command &quot;Set-Item -Path env:FOO -Value x&quot;")]
    [InlineData("powershell -Command &quot;Set-Item -Path env:PATH_X -Value x&quot;")]
    [InlineData("copy a.txt PATH.txt")]
    [InlineData("powershell -Command &quot;Copy-Item a.txt PATH&quot;")]
    [InlineData("powershell -Command &quot;Write-Host $env:PATH; Set-Item env:FOO x&quot;")]
    [InlineData("powershell -Command &quot;$p = $env:PATH | Out-String; copy a.txt b.txt&quot;")]
    [InlineData("sc query env:PATHX")]
    public void Analyze_NoItemCmdletWritingEnvPath_LeavesTheExecResolved(string command)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.False(fact.Unresolved, fact.Command);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    // MsBuildAnalysis over the given build files in order; every other package file is reached only by an import.
    private MsBuildIntegration AnalyzeInOrder(params string[] buildFiles) =>
        MsBuildAnalysis.Analyze(package.Id, package.Root, [.. buildFiles.Select(f => new PackageScript(f, package.Full(f), PackageItemRole.Build))],
            Directory.EnumerateFiles(package.Root, "*", SearchOption.AllDirectories).ToList(), packageVersion: package.Version);

    private static PackageCapabilityReport Report() =>
        new(new PackageIdentityInfo("Acme.Tool", "1.0.0", "Author", "desc", Array.Empty<PackageDependencyInfo>()),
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
