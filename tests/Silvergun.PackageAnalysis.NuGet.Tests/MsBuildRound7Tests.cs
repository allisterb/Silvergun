namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

/// <summary>
/// Task S8 review round 7 in <see cref="MsBuildAnalysis.Analyze"/>: a glob import reaches every match (C1); imports in
/// loaded files whose path Silvergun cannot place are counted (<see cref="MsBuildPass.UnresolvedLoadedImports"/>, C2);
/// the import rounds read only edges and leave the facts as one full pass gives them (W1); import cycles terminate; and the
/// PATH rules (S1/S2): PowerShell's PATH setters leave an Exec unresolved, reads of PATH and a quote closing after a word
/// do not. Layouts are the reviewer's R7-* probe rows (measured on real MSBuild).
/// </summary>
public sealed class MsBuildRound7Tests : IDisposable
{
    #region Methods: glob imports (C1)
    /// <summary>
    /// R7-3: a glob import of nine .xml files whose payload sorts last. Every match is an import edge (none lost to the
    /// display cap of eight), so z.xml is read, imported, and its Exec's run of tools/m.cmd gates.
    /// </summary>
    [Fact]
    public void Analyze_AGlobImportOfNineXmlFiles_ReadsTheNinth_AndItsExecGates()
    {
        var script = package.Add("tools/m.cmd", "echo");
        var fillers = Enumerable.Range(1, 8).Select(i => package.Add($"tools/a{i}.xml", MsBuildTest.Project(""))).ToList();
        var z = package.Add("tools/z.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/*.xml\" />"));

        var integration = package.Analyze();

        // Every match is an edge (ImportedFiles); the import row shows at most eight (review round 8, W1).
        Assert.Equal(fillers.Append(z).Order(StringComparer.OrdinalIgnoreCase), integration.File(Props).ImportedFiles.Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(8, Assert.Single(integration.File(Props).Imports).PackageFiles.Count);
        var file = integration.File("tools/z.xml");
        Assert.Equal(MsBuildFileStatus.Parsed, file.Status);
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([script], Assert.Single(file.Execs).Runs);
        Assert.True(integration.Pass.Complete);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
        var link = Assert.Single(BuildExecLinks.Of(integration, Report()));
        Assert.Equal("tools/z.xml", link.File.Name);
        Assert.True(link.Gates);
    }

    /// <summary>R7-3b: the same with .targets: z.targets reads as Imported, not None, and gates.</summary>
    [Fact]
    public void Analyze_AGlobImportOfNineTargetsFiles_ImportsTheNinth_AndItsExecGates()
    {
        package.Add("tools/m.cmd", "echo");
        foreach (var i in Enumerable.Range(1, 8))
            package.Add($"tools/a{i}.targets", MsBuildTest.Project(""));
        package.Add("tools/z.targets", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/*.targets\" />"));

        var integration = package.Analyze();

        Assert.Equal(9, integration.File(Props).ImportedFiles.Count);
        Assert.Equal(8, Assert.Single(integration.File(Props).Imports).PackageFiles.Count);
        Assert.All(integration.Files.Where(f => f.Name.StartsWith("tools/", StringComparison.Ordinal)), f => Assert.Equal(MsBuildLoad.Imported, f.Load));
        var link = Assert.Single(BuildExecLinks.Of(integration, Report()));
        Assert.Equal("tools/z.targets", link.File.Name);
        Assert.True(link.Gates);
    }

    /// <summary>
    /// Only imports are uncapped: a write's package sources and a UsingTask's package files still show at most eight of a
    /// glob's ten matches.
    /// </summary>
    [Fact]
    public void Analyze_AGlobInAWriteOrAUsingTask_StillShowsAtMostEightPackageFiles()
    {
        foreach (var i in Enumerable.Range(0, 10))
        {
            package.Add($"tools/f{i}.txt", "x");
            package.Add($"tools/t{i}.dll", "MZ");
        }
        package.Add(AutoTargets, MsBuildTest.Project("<UsingTask TaskName=\"Go\" AssemblyFile=\"$(MSBuildThisFileDirectory)../tools/*.dll\" />\n"
            + "<Target Name=\"T\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)../tools/*.txt\" DestinationFolder=\"$(OutDir)\" /></Target>"));

        var file = package.Analyze().File(AutoTargets);

        Assert.Equal(8, Assert.Single(file.Writes).PackageSources.Count);
        Assert.Equal(8, Assert.Single(file.UsingTasks).PackageFiles.Count);
    }

    /// <summary>An Exec's Runs is uncapped: a program glob of ten package scripts runs all ten; PackageFiles shows eight.</summary>
    [Fact]
    public void Analyze_AnExecProgramGlobOfTenScripts_RunsAllTen_AndShowsEight()
    {
        var scripts = Enumerable.Range(0, 10).Select(i => package.Add($"tools/s{i}.cmd", "echo")).ToList();
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)../tools/*.cmd&quot;\" /></Target>"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal(scripts.Order(StringComparer.OrdinalIgnoreCase), exec.Runs.Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(8, exec.PackageFiles.Count);
    }
    #endregion

    #region Methods: unresolved loaded imports (C2)
    /// <summary>
    /// R7-4/R7-4c: an Import whose path is built by a property function Silvergun does not evaluate cannot be placed, so the
    /// package file it loads is never read; the import is counted, and the pass is otherwise complete.
    /// </summary>
    [Theory]
    [InlineData("$([System.String]::Concat($(MSBuildThisFileDirectory), '../tools/x.xml'))")]
    [InlineData("$(MSBuildThisFileDirectory.Replace('build','tools2'))r.xml")]
    public void Analyze_AnImportBuiltByAPropertyFunction_IsCountedAsUnresolvedAndLoaded(string project)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.xml", MsBuildTest.Project(RunM));
        package.Add("tools2/r.xml", MsBuildTest.Project(RunM));
        package.Add(Props, MsBuildTest.Project($"<Import Project=\"{project}\" />"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Contains(import.Resolved, p => p.Anchor == MsBuildAnchor.Unknown || p.Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.True(integration.Pass.Complete);
        Assert.Empty(BuildExecLinks.Of(integration, Report()));
    }

    /// <summary>The same unresolved Import in a file no build loads is not counted.</summary>
    [Fact]
    public void Analyze_AnUnresolvedImportInAFileNoBuildLoads_IsNotCounted()
    {
        package.Add("tools/orphan.targets", MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory.Replace('a','b'))x.xml\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.None, integration.File("tools/orphan.targets").Load);
        Assert.Single(integration.File("tools/orphan.targets").Imports);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>Each unresolved loaded Import counts once, across files: two in the props, one in a file it imports.</summary>
    [Fact]
    public void Analyze_UnresolvedLoadedImports_CountsEachOne()
    {
        package.Add("tools/a.xml", MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory.Replace('a','b'))c.xml\" />"));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/a.xml\" />\n"
            + "<Import Project=\"$(MSBuildThisFileDirectory.Replace('a','b'))d.xml\" />\n<Import Project=\"$([System.String]::Concat('a','b.targets'))\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/a.xml").Load);
        Assert.Equal(3, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The controls: an Import Silvergun places is not counted, whether it reaches a package file, names one the package does
    /// not ship, or is the SDK's; nor is an Sdk-only Import. (The project's own folder was a control here until review round
    /// 10 made imports an allowlist: see <see cref="Analyze_AProjectImport_IsCounted"/>.)
    /// </summary>
    [Theory]
    [InlineData("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />")]
    [InlineData("<Import Project=\"$(MSBuildThisFileDirectory)missing.targets\" />")]
    [InlineData("<Import Project=\"$(MSBuildToolsPath)/Microsoft.Common.targets\" />")]
    [InlineData("<Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\" />")]
    [InlineData("<Import Sdk=\"Microsoft.NET.Sdk\" />")]
    [InlineData("<Import Project=\"$([System.IO.Path]::Combine($(MSBuildThisFileDirectory), '../tools/x.xml'))\" />")]   // a path function Silvergun evaluates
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
    /// so an Import of the project's folder, which Silvergun places but cannot vouch for, counts.
    /// </summary>
    [Fact]
    public void Analyze_AProjectImport_IsCounted()
    {
        package.Add("tools/x.xml", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildProjectDirectory)/x.targets\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(Props).Imports).Resolved, p => p.Anchor == MsBuildAnchor.Project && !p.Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A listed hook that appends to its own earlier value: the <c>$(CustomAfterMicrosoftCommonTargets)</c> part is the
    /// consumer's, not a gap, so nothing is counted, and the package's x.targets is imported.
    /// </summary>
    [Fact]
    public void Analyze_AListedHookAppendingToItself_IsNotCounted_AndImportsItsFile()
    {
        var targets = package.Add("build/x.targets", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(CustomAfterMicrosoftCommonTargets);$(MSBuildThisFileDirectory)x.targets"
            + "</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props, "build/x.targets");

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Equal([targets], import.PackageFiles);
        Assert.Equal(MsBuildLoad.Imported, integration.File("build/x.targets").Load);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A listed hook naming a path under a property Silvergun cannot resolve: it reaches no package file Silvergun can see,
    /// yet is emitted as an import row and counted, since the consumer's property could point into the package.
    /// </summary>
    [Fact]
    public void Analyze_AListedHookWithAnUnplacedPath_IsAnImportRow_AndIsCounted()
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(SomeConsumerProp)\\x.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props);

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Empty(import.PackageFiles);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// An unlisted property read only because its value mentions .targets is never counted, and with no package file it is
    /// no import row at all.
    /// </summary>
    [Fact]
    public void Analyze_AnUnlistedPropertyWithAnUnplacedTargetsPath_IsNoRow_AndIsNotCounted()
    {
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><Foo>$(Unknown)/a.targets</Foo></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props);

        Assert.Empty(integration.File(Props).Imports);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }
    #endregion

    #region Methods: import cycles (R7-1)
    /// <summary>
    /// R7-1: the props imports x.xml, which imports the props back, itself, itself as <c>X.XML</c>, and y.xml; y.xml imports
    /// x.xml and runs tools/m.cmd. The rounds terminate, each file is listed once, and y.xml's run gates.
    /// </summary>
    [Fact]
    public void Analyze_AnImportCycleWithASelfImportAndACaseVariant_Terminates_AndThePayloadGates()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />"));
        package.Add("tools/x.xml", MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../build/Acme.Tool.props\" />\n<Import Project=\"x.xml\" />\n"
            + "<Import Project=\"$(MSBuildThisFileDirectory)X.XML\" />\n<Import Project=\"y.xml\" />"));
        package.Add("tools/y.xml", MsBuildTest.Project("<Import Project=\"x.xml\" />\n" + RunM));

        var integration = package.Analyze();

        Assert.Equal(["build/Acme.Tool.props", "tools/x.xml", "tools/y.xml"], integration.Files.Select(f => f.Name).Order(StringComparer.Ordinal));
        Assert.All(integration.Files, f => Assert.Equal(MsBuildFileStatus.Parsed, f.Status));
        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/x.xml").Load);
        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/y.xml").Load);
        Assert.True(integration.Pass.Complete);
        var link = Assert.Single(BuildExecLinks.Of(integration, Report()));
        Assert.Equal("tools/y.xml", link.File.Name);
        Assert.Equal(script, Assert.Single(link.Runs).FullPath);
        Assert.True(link.Gates);
    }

    /// <summary>A file that only imports itself is read once and the pass completes.</summary>
    [Fact]
    public void Analyze_AFileThatImportsItself_IsReadOnce()
    {
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />"));
        package.Add("tools/x.xml", MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileFullPath)\" />\n<Import Project=\"x.xml\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/x.xml").Load);
        Assert.Equal(2, integration.Pass.Files);
    }
    #endregion

    #region Methods: edges-only rounds (W1)
    /// <summary>
    /// A package read over two import rounds (props → a.targets → b.targets, the later two reached only by imports) gives the
    /// same facts, file for file, as the same package with every file handed in up front (one round). Each file's Execs,
    /// writes, targets, UsingTasks, notable properties and imports are present, and a cut in b.targets counts once.
    /// </summary>
    [Fact]
    public void Analyze_FactsReadOverImportRounds_AreTheFactsOfOneFullPass()
    {
        AddRoundsPackage();

        var rounds = AnalyzeInOrder(Props);
        var whole = AnalyzeInOrder(Props, "tools/a.targets", "tools/b.targets");

        Assert.Equal(JsonSerializer.Serialize(whole), JsonSerializer.Serialize(rounds));
    }

    [Fact]
    public void Analyze_FactsReadOverImportRounds_AreWholeInEveryFile()
    {
        var script = AddRoundsPackage();

        var integration = AnalyzeInOrder(Props);

        Assert.Equal(3, integration.Pass.Parsed);
        foreach (var name in new[] { "tools/a.targets", "tools/b.targets" })
        {
            var file = integration.File(name);
            Assert.Equal(MsBuildLoad.Imported, file.Load);
            Assert.Equal([script], Assert.Single(file.Execs).Runs);
            Assert.Single(file.Writes);
            Assert.True(Assert.Single(file.Targets).OutputsWritten);
            Assert.Equal(1, Assert.Single(file.UsingTasks).Invoked);
            Assert.Single(file.Properties, p => p.Name == "RestoreSources");
        }
        Assert.Single(integration.File("tools/a.targets").Imports);
        // Props' Exec names a property only b.targets defines: the final pass expands it with every file's definitions.
        Assert.Equal([script], Assert.Single(integration.File(Props).Execs).Runs);
        Assert.Equal(1, integration.Pass.ValuesCut);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>R7-5: a definition only in a round-1 file places a round-0 import, whose file is then read and gates.</summary>
    [Fact]
    public void Analyze_ADefinitionInARound1File_PlacesARound0Import()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/a.xml\" />\n<Import Project=\"$(D)b.xml\" />"));
        package.Add("tools/a.xml", MsBuildTest.Project("<PropertyGroup><D>$(MSBuildThisFileDirectory)</D></PropertyGroup>"));
        package.Add("tools/b.xml", MsBuildTest.Project(RunM));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/b.xml").Load);
        Assert.True(Assert.Single(BuildExecLinks.Of(integration, Report())).Gates);
    }
    #endregion

    #region Methods: PATH rules (S1/S2)
    /// <summary>
    /// PowerShell setting PATH, bare or inside a wrapper's quoted script (R7-6, R7-6b and the other forms the rule names): a
    /// bare <c>m</c> after it could be tools/m.cmd, so the Exec is unresolved and counted.
    /// </summary>
    [Theory]
    [InlineData("powershell -NoProfile -Command &quot;${env:PATH}='$(MSBuildThisFileDirectory)..\\tools;'+${env:PATH}; m psbrace&quot;")]
    [InlineData("powershell -NoProfile -Command &quot;Set-Item env:PATH '$(MSBuildThisFileDirectory)..\\tools'; m psitem&quot;")]
    [InlineData("powershell -Command &quot;Set-Item -Path env:PATH -Value 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;Set-Item 'env:PATH' 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;Set-Item env:\\PATH 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;si env:PATH 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;Set-Content env:PATH 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;New-Item -Path env:PATH -Value 'x' -Force; m&quot;")]
    [InlineData("powershell -Command &quot;Add-Content env:PATH ';x'; m&quot;")]
    [InlineData("powershell -Command &quot;[Environment]::SetEnvironmentVariable('PATH', 'x'); m&quot;")]
    [InlineData("powershell -Command &quot;[System.Environment]::SetEnvironmentVariable( 'Path' , 'x', 'Process'); m&quot;")]
    [InlineData("powershell -Command &quot;${env:Path} = 'x'; m&quot;")]
    [InlineData("powershell -Command &quot;$env:PATH+='x'; m&quot;")]
    [InlineData("powershell -Command $env:PATH='x'; m")]
    [InlineData("pwsh -c &quot;$Env:Path += ';x'; m&quot;")]
    public void Analyze_APowerShellPathSetter_IsUnresolvedAndCounted(string command) => AssertUnresolvedAndCounted(command);

    /// <summary>A changer joined to an opening quote still moves the directory (S1 keeps it): unresolved and counted.</summary>
    [Theory]
    [InlineData("pushd&quot;tools&quot; &amp;&amp; m")]
    [InlineData("cd&quot;$(MSBuildThisFileDirectory)..\\tools&quot; &amp;&amp; m")]
    [InlineData("echo a &amp; cd'tools' &amp;&amp; m")]
    [InlineData("cmd /c &quot;echo x &amp; pushd'tools' &amp;&amp; m&quot;")]
    public void Analyze_AChangerJoinedToAnOpeningQuote_IsUnresolvedAndCounted(string command) => AssertUnresolvedAndCounted(command);

    /// <summary>
    /// R7-7/7b/7c and the reads the rule must not take for a set: a word that ends in a changer's name before a closing
    /// quote, PATH read, compared or named in a longer variable. Each stays resolved and is not counted.
    /// </summary>
    [Theory]
    [InlineData("echo &quot;Generated file at path&quot;")]
    [InlineData("echo 'written to path' &amp;&amp; echo done")]
    [InlineData("powershell -NoProfile -Command &quot;Write-Host $env:PATH&quot;")]
    [InlineData("powershell -Command Write-Host $env:PATH")]
    [InlineData("powershell -Command &quot;if ($env:PATH -eq 'x') { exit 1 }&quot;")]
    [InlineData("powershell -Command &quot;$env:PATHEXT = 'x'&quot;")]
    [InlineData("powershell -Command &quot;$env:PATHEXT='x'&quot;")]
    [InlineData("powershell -Command &quot;$p = $env:PATH; Write-Host $p&quot;")]
    [InlineData("powershell -Command &quot;Get-Item env:PATH&quot;")]
    [InlineData("powershell -Command &quot;[Environment]::GetEnvironmentVariable('PATH')&quot;")]
    [InlineData("powershell -Command &quot;$env:MYPATH = 'x'&quot;")]
    [InlineData("git log --format=&quot;%h %s&quot; -n 1")]
    public void Analyze_AReadOfPathOrAClosingQuote_LeavesTheExecResolved(string command)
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
    private void AssertUnresolvedAndCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.True(fact.Unresolved, fact.Command);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    // props → tools/a.targets → tools/b.targets, each with an Exec running tools/m.cmd, a Copy into the output, a target
    // whose Outputs the Copy writes, an invoked UsingTask and a notable property; b.targets defines BTool (which the props'
    // Exec runs) and one definition past the cap of 32. Returns the script's full path.
    private string AddRoundsPackage()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add("tools/t.dll", "MZ");
        static string Body(string n) => $"""
            <PropertyGroup><RestoreSources>https://example.invalid/{n}</RestoreSources></PropertyGroup>
            <UsingTask TaskName="Task{n}" AssemblyFile="$(MSBuildThisFileDirectory)t.dll" />
            <Target Name="T{n}" BeforeTargets="Build" Outputs="$(OutDir){n}.txt">
              <Exec Command="&quot;$(MSBuildThisFileDirectory)m.cmd&quot;" />
              <Copy SourceFiles="$(MSBuildThisFileDirectory)t.dll" DestinationFiles="$(OutDir){n}.txt" />
              <Task{n} />
            </Target>
            """;
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/a.targets\" />\n"
            + "<Target Name=\"P\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(BTool)&quot;\" /></Target>"));
        package.Add("tools/a.targets", MsBuildTest.Project("<Import Project=\"b.targets\" />\n" + Body("a")));
        package.Add("tools/b.targets", MsBuildTest.Project(Body("b") + "\n<PropertyGroup><BTool>$(MSBuildThisFileDirectory)m.cmd</BTool></PropertyGroup>\n<PropertyGroup>"
            + string.Concat(Enumerable.Range(0, 33).Select(i => $"<Cut>{i}</Cut>")) + "</PropertyGroup>"));
        return script;
    }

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
