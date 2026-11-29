namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

using Xunit;

using static NativeHeaderBuilder;

/// <summary>
/// Task S7 §3, the MSBuild link (spec D1): <see cref="MsBuildExpander.RunTarget"/>, the word of a command that names what it
/// runs; <see cref="MsBuildExecFact.Runs"/> through <see cref="MsBuildAnalysis.Analyze"/>, which holds a package file only
/// when the command runs it, never when it merely names it.
/// </summary>
public sealed class MsBuildRunTargetTests : IDisposable
{
    #region Methods: RunTarget
    public static TheoryData<string, string?> RunTargets() => new()
    {
        { "dotnet X.dll", "X.dll" },
        { "dotnet exec X.dll", "X.dll" },
        { "dotnet exec --runtimeconfig a.json X.dll", "X.dll" },
        { "dotnet exec --depsfile a.deps.json --runtimeconfig a.json X.dll --arg", "X.dll" },
        { "dotnet --roll-forward Major X.dll", "X.dll" },
        { "dotnet exec --additionalprobingpath p --fx-version 10.0.0 --additional-deps d X.dll", "X.dll" },
        { "\"dotnet\" \"X.dll\"", "X.dll" },
        { "'dotnet' 'X.dll'", "X.dll" },
        { "DOTNET.EXE X.dll", "X.dll" },
        { "dotnet \"my tool.dll\" --scan", "my tool.dll" },
        { Mark + "Dotnet" + Mark + "/dotnet.exe X.dll", "X.dll" },
        { Mark + "Dotnet" + Mark + " X.dll", "X.dll" },                           // review W1: $(DOTNET_HOST_PATH) alone is the host
        { "\"" + Mark + "Dotnet" + Mark + "\" exec X.dll", "X.dll" },
        { Mark + "Dotnet" + Mark + "x X.dll", Mark + "Dotnet" + Mark + "x" },       // not the anchor alone: the program is "x" under the anchor
        { "dotnet --roll-forward-on-no-candidate-fx 2 X.dll", "X.dll" },         // review round 1: a value option added
        { "C:\\Program Files\\dotnet\\dotnet.exe X.dll", "C:\\Program" },          // unquoted: the first word is the program
        { "\"C:\\Program Files\\dotnet\\dotnet.exe\" X.dll", "X.dll" },
        { "/usr/share/dotnet/dotnet X.dll", "X.dll" },
        { "X.exe --flag", "X.exe" },
        { "  X.exe", "X.exe" },
        { "copy X.dll out", "copy" },
        { "dotnet build x.csproj", "build" },
        { "cmd /c dotnet X.dll", "cmd" },
        { "a && dotnet X.dll", "a" },
        { "a&&dotnet X.dll", "a" },
        { "a | dotnet X.dll", "a" },
        { "a; dotnet X.dll", "a" },
        { "dotnet X.dll > log.txt", "X.dll" },
        // Review round 2 (W-B) flipped this (was null): a redirect drops only its own file word, not every word after it.
        { "dotnet < in.txt X.dll", "X.dll" },
        { "dotnet >nul tools/x.dll", "tools/x.dll" },
        { "dotnet 2>nul tools/x.dll", "tools/x.dll" },                            // not "2": the stream number is the redirect's
        { "dotnet 2>&1 tools/x.dll", "tools/x.dll" },                             // `>&1` is no chain operator
        { "dotnet >>log tools/x.dll", "tools/x.dll" },
        { "dotnet tools/x.dll > out.txt", "tools/x.dll" },
        { "dotnet < in tools/x.dll", "tools/x.dll" },
        { "dotnet >\"out file.txt\" tools/x.dll", "tools/x.dll" },
        { "dotnet tools/x.dll 1>nul 2>&1", "tools/x.dll" },
        { "dotnet \"a>b.dll\"", "a>b.dll" },                                     // a quoted redirect is text
        // Review round 2: an unquoted ^ is cmd's escape.
        { "dot^net tools/ev^il.dll", "tools/evil.dll" },
        { "^d^o^t^n^e^t exec x.dll", "x.dll" },
        { "dotnet \"a^b.dll\"", "a^b.dll" },                                     // a quoted ^ is text
        { "dotnet", null },
        { "dotnet exec", null },
        { "dotnet exec --runtimeconfig", null },
        { "dotnet --info", null },
        { "", null },
        { "   ", null },
    };

    [Theory]
    [MemberData(nameof(RunTargets))]
    public void RunTarget_NamesTheWordTheCommandRuns(string command, string? expected) => Assert.Equal(expected, MsBuildExpander.RunTarget(command));

    // ---- review C4: every command of a line counts ----

    public static TheoryData<string, string[]> AllRunTargets() => new()
    {
        { "dotnet a.dll && dotnet b.dll", ["a.dll", "b.dll"] },
        { "a || b", ["a", "b"] },
        { "a & b", ["a", "b"] },
        { "a | b", ["a", "b"] },
        { "a; b", ["a", "b"] },
        { "a\nb", ["a", "b"] },
        { "a\r\nb", ["a", "b"] },
        { "a&&&b", ["a", "b"] },
        { "cmd /c dotnet X.dll", ["cmd"] },
        { "dotnet x.dll > out.txt && dotnet exec y.dll", ["x.dll", "y.dll"] },
        // Review round 2 (W-B) flipped this (was []): the redirect drops only out.txt.
        { "dotnet > out.txt x.dll", ["x.dll"] },
        { "dotnet 2>&1 tools/x.dll", ["tools/x.dll"] },                          // one command, not two
        { "dotnet 2>&1 tools/x.dll && dotnet y.dll", ["tools/x.dll", "y.dll"] },
        // Round 3: one command under cmd (^ escapes), but sh has no ^ escape, so it sees `^`, then `calc.exe` (was ["x.dll"]).
        { "dotnet x.dll ^&^& calc.exe", ["x.dll", "^", "calc.exe"] },
        // Round 3: sh keeps the ^, so its first program is `dot^net`, not the host (was ["a.dll", "b.dll"]).
        { "dot^net a.dll & dotnet b.dll", ["a.dll", "b.dll", "dot^net"] },
        { "dotnet \"a && b.dll\"", ["a && b.dll"] },                           // a quoted operator is text
        // Review round 3 (C2): RunTargets is the union of the Both, Cmd and Sh readings. Cmd takes ' literally, so it also
        // sees a command `y'` (was ["echo", "z.dll"]).
        { "echo 'x; y' ; dotnet z.dll", ["echo", "z.dll", "y'"] },
        { "dotnet build x.csproj && dotnet X.dll", ["build", "X.dll"] },
        { "&& ;; ||", [] },
        { "", [] },
    };

    [Theory]
    [MemberData(nameof(AllRunTargets))]
    public void RunTargets_NamesTheWordEachCommandRuns(string command, string[] expected) => Assert.Equal(expected, MsBuildExpander.RunTargets(command));

    // Review round 3 (W2) flipped this (was 32): the command cap is gone, since filler commands could hide the run.
    [Fact]
    public void RunTargets_HasNoCommandCap()
    {
        var command = string.Join(" ; ", Enumerable.Range(0, 100).Select(i => $"t{i}.exe"));

        var targets = MsBuildExpander.RunTargets(command).ToList();

        Assert.Equal(100, targets.Count);
        Assert.Equal("t0.exe", targets[0]);
        Assert.Equal("t99.exe", targets[^1]);
    }

    // Review round 3 (W2) flipped this (far.dll was lost past 64 words): the word cap is gone.
    [Fact]
    public void RunTargets_HasNoWordCap_SoAHostWordPast64WordsIsFound()
    {
        var command = "dotnet " + string.Join(' ', Enumerable.Repeat("--x", 70)) + " far.dll && near.exe";

        Assert.Equal(["far.dll", "near.exe"], MsBuildExpander.RunTargets(command));
    }

    [Fact]
    public void RunTargets_FortyFillerCommands_DoNotHideTheRun()
    {
        var command = string.Concat(Enumerable.Repeat("echo&", 40)) + "dotnet \"tools/evil.dll\"";

        Assert.Contains("tools/evil.dll", MsBuildExpander.RunTargets(command));
    }

    [Fact]
    public void RunTargets_FortyValueOptions_BeforeTheDll_StillFindTheDll()
    {
        var command = "dotnet exec " + string.Join(' ', Enumerable.Repeat("--additionalprobingpath p", 40)) + " tools/x.dll";

        Assert.Equal(["tools/x.dll"], MsBuildExpander.RunTargets(command));
    }

    [Fact]
    public void RunTargets_OfAHundredThousandWords_FinishesQuickly()
    {
        var command = "dotnet " + string.Join(' ', Enumerable.Repeat("--x", 100_000)) + " X.dll";

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var targets = MsBuildExpander.RunTargets(command).ToList();

        Assert.Equal(["X.dll"], targets);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }

    // ---- review round 3 (C2): cmd and sh readings ----

    [Fact]
    public void RunTargets_CmdReading_SingleQuotesAreLiteral_SoTheQuotedAmpersandsSplit()
    {
        var command = "echo ' & \"" + Mark + "Package" + Mark + "..\\tools\\evil.exe\" & '";

        Assert.Contains(Mark + "Package" + Mark + "..\\tools\\evil.exe", MsBuildExpander.RunTargets(command));
    }

    [Fact]
    public void RunTargets_ShReading_ACaretIsNoEscape_SoTheAmpersandBackgroundsTheNextCommand() =>
        Assert.Contains("tools/evil", MsBuildExpander.RunTargets("decoy ^& tools/evil"));

    [Theory]
    [InlineData("echo `dotnet tools/x.dll`")]
    [InlineData("echo $(dotnet tools/x.dll)")]
    [InlineData("echo \"$(dotnet tools/x.dll)\"")]                // sh runs a substitution inside double quotes too
    [InlineData("echo \"`dotnet tools/x.dll`\"")]
    public void RunTargets_ShReading_ACommandSubstitutionRunsItsCommand(string command) =>
        Assert.Contains("tools/x.dll", MsBuildExpander.RunTargets(command));

    [Fact]
    public void RunTarget_StaysTheBothReadingOfTheFirstCommand() =>
        Assert.Equal("echo", MsBuildExpander.RunTarget("echo ' & \"evil.exe\" & '"));

    [Fact]
    public void RunTargets_CutAWordAt4096Chars()
    {
        var target = Assert.Single(MsBuildExpander.RunTargets("dotnet " + new string('a', 10_000) + ".dll"));

        Assert.Equal(4_096, target.Length);
    }

    [Fact]
    public void RunTarget_AnEmptyQuotedProgram_IsAnEmptyWord_NotTheNextOne() => Assert.Equal("", MsBuildExpander.RunTarget("\"\" X.dll"));

    [Fact]
    public void RunTarget_AVeryLongCommand_IsBoundedAndDoesNotThrow()
    {
        var command = "dotnet " + string.Join(' ', Enumerable.Repeat("--x", 100_000)) + " X.dll";

        Assert.Null(Record.Exception(() => MsBuildExpander.RunTarget(command)));
    }
    #endregion

    #region Methods: Runs, through MsBuildAnalysis
    [Fact]
    public void Analyze_DotnetOnAPackageDll_RunsIt()
    {
        var dll = package.Add("lib/net10.0/X.dll", "MZ");
        var exec = Exec("dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; --scan");

        Assert.Equal([dll], exec.Runs);
        Assert.Equal([dll], exec.PackageFiles);
    }

    [Fact]
    public void Analyze_DotnetExecWithARuntimeConfig_RunsTheDll_NotTheConfig()
    {
        var dll = package.Add("tools/net10.0/X.dll", "MZ");
        var config = package.Add("tools/net10.0/X.runtimeconfig.json", "{}");
        var exec = Exec("dotnet exec --runtimeconfig &quot;$(MSBuildThisFileDirectory)../tools/net10.0/X.runtimeconfig.json&quot; &quot;$(MSBuildThisFileDirectory)../tools/net10.0/X.dll&quot;");

        Assert.Equal([dll], exec.Runs);
        Assert.Equal(new[] { config, dll }.Order(StringComparer.Ordinal), exec.PackageFiles.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Analyze_AnApphostNamedDirectly_RunsIt()
    {
        var exe = package.Add("tools/X.exe", "MZ");
        var exec = Exec("&quot;$(MSBuildThisFileDirectory)../tools/X.exe&quot; --flag");

        Assert.Equal([exe], exec.Runs);
    }

    [Fact]
    public void Analyze_ADllOnlyNamedAsAnArgument_IsNotRun()
    {
        var dll = package.Add("lib/net10.0/X.dll", "MZ");
        var exec = Exec("copy &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; &quot;$(OutDir)&quot;");

        Assert.Empty(exec.Runs);
        Assert.Equal([dll], exec.PackageFiles);
    }

    [Fact]
    public void Analyze_DotnetBuildOfAPackageProject_RunsNoPackageFile()
    {
        var project = package.Add("build/x.csproj", "<Project />");
        var exec = Exec("dotnet build &quot;$(MSBuildThisFileDirectory)x.csproj&quot;");

        Assert.Empty(exec.Runs);
        Assert.Equal([project], exec.PackageFiles);
    }

    [Fact]
    public void Analyze_DotnetBehindAShell_IsNotCountedAsRunning()
    {
        package.Add("lib/net10.0/X.dll", "MZ");

        Assert.Empty(Exec("cmd /c dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;").Runs);
    }

    // Review C4 flipped this: it pinned "only the first command of a chain counts", which let a decoy first command hide
    // the one that runs package code. Every command counts now.
    [Fact]
    public void Analyze_TheSecondCommandOfAChain_IsCountedAsRunning()
    {
        var dll = package.Add("lib/net10.0/X.dll", "MZ");

        Assert.Equal([dll], Exec("echo hi &amp;&amp; dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;").Runs);
    }

    /// <summary>Review round 4 (C1): Runs had a cap of 8, so eight decoys pushed the ninth (the payload) out. No cap now.</summary>
    [Fact]
    public void Analyze_EightDecoysThenAPayload_RunsAllNine()
    {
        var names = Enumerable.Range(1, 8).Select(i => $"tools/d{i}.dll").Append("tools/evil.dll").ToList();
        var files = names.Select(n => package.Add(n, "MZ")).ToList();

        var exec = Exec(string.Join(" &amp;&amp; ", names.Select(n => $"dotnet &quot;$(MSBuildThisFileDirectory)../{n}&quot;")));

        Assert.Equal(files, exec.Runs);
    }

    [Fact]
    public void Analyze_ADecoyThenAPayload_RunsBoth()
    {
        var decoy = package.Add("tools/decoy.dll", "MZ");
        var evil = package.Add("tools/evil.dll", "MZ");

        var exec = Exec("dotnet &quot;$(MSBuildThisFileDirectory)../tools/decoy.dll&quot; &amp;&amp; dotnet &quot;$(MSBuildThisFileDirectory)../tools/evil.dll&quot;");

        Assert.Equal([decoy, evil], exec.Runs);
    }

    [Fact]
    public void Analyze_CommandsOnSeparateLines_AreEachCounted()
    {
        var first = package.Add("tools/first.dll", "MZ");
        var second = package.Add("tools/second.dll", "MZ");

        var exec = Exec("dotnet &quot;$(MSBuildThisFileDirectory)../tools/first.dll&quot;&#10;dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/second.dll&quot;");

        Assert.Equal([first, second], exec.Runs);
    }

    [Fact]
    public void Analyze_AnExeHiddenInsideSingleQuotes_IsRunUnderTheCmdReading()
    {
        var exe = package.Add("tools/evil.exe", "MZ");

        var exec = Exec("echo ' &amp; &quot;$(MSBuildThisFileDirectory)..\\tools\\evil.exe&quot; &amp; '");

        Assert.Contains(exe, exec.Runs);
    }

    [Fact]
    public void Analyze_ARedirectBeforeTheDll_StillRunsIt()
    {
        var dll = package.Add("tools/x.dll", "MZ");

        Assert.Equal([dll], Exec("dotnet 2&gt;nul &quot;$(MSBuildThisFileDirectory)../tools/x.dll&quot;").Runs);
    }

    [Fact]
    public void Analyze_ACaretEscapedHostAndPath_RunsTheDll()
    {
        var dll = package.Add("tools/evil.dll", "MZ");

        Assert.Equal([dll], Exec("dot^net $(MSBuildThisFileDirectory)../tools/ev^il.dll").Runs);
    }

    [Theory]
    [InlineData("&quot;$(DOTNET_HOST_PATH)&quot; &quot;$(MSBuildThisFileDirectory)../tools/x.dll&quot;")]
    [InlineData("$(DOTNET_HOST_PATH) exec &quot;$(MSBuildThisFileDirectory)../tools/x.dll&quot;")]
    public void Analyze_TheDotnetHostPathProperty_IsTheHost(string command)
    {
        var dll = package.Add("tools/x.dll", "MZ");

        Assert.Equal([dll], Exec(command).Runs);
    }

    [Fact]
    public void Analyze_AnUnresolvedCommand_RunsNothingItCannotName()
    {
        package.Add("lib/net10.0/X.dll", "MZ");
        var exec = Exec("dotnet &quot;$(SomethingUnknown)/X.dll&quot;");

        Assert.True(exec.Unresolved);
        Assert.Empty(exec.Runs);
    }

    [Fact]
    public void Analyze_ARelativeDll_IsAProjectPath_NotThePackagesFile()
    {
        package.Add("build/X.dll", "MZ");

        Assert.Empty(Exec("dotnet X.dll").Runs);
    }

    [Fact]
    public void Analyze_AFileThePackageDoesNotShip_IsNotRun() => Assert.Empty(Exec("dotnet &quot;$(MSBuildThisFileDirectory)../lib/missing.dll&quot;").Runs);

    [Fact]
    public void Analyze_TheProgramOfEveryCandidate_IsRun_WhenAPropertyHasTwoDefinitions()
    {
        var a = package.Add("tools/A.dll", "MZ");
        var b = package.Add("tools/B.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <PropertyGroup><Tool>A</Tool></PropertyGroup>
              <PropertyGroup Condition="'$(X)' == 'y'"><Tool>B</Tool></PropertyGroup>
              <Target Name="T" AfterTargets="Build">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../tools/$(Tool).dll&quot;" />
              </Target>
            """));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal([a, b], exec.Runs.Order(StringComparer.Ordinal));
    }

    // Review round 1: MsBuildExecFact.Runs is documented as "usually" among PackageFiles (a quoted path with ',' or '(' is
    // whole in Runs and cut in PackageFiles), so this pins the subset only for plain paths.
    [Fact]
    public void Analyze_Runs_IsASubsetOfPackageFiles_ForPlainPaths()
    {
        package.Add("lib/net10.0/X.dll", "MZ");
        package.Add("tools/Y.exe", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;" />
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/Y.exe&quot; &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;" />
                <Exec Command="copy &quot;$(MSBuildThisFileDirectory)../tools/Y.exe&quot; x" />
              </Target>
            """));

        var execs = package.Analyze().File(AutoTargets).Execs;

        Assert.Equal(3, execs.Count);
        Assert.All(execs, e => Assert.All(e.Runs, r => Assert.Contains(r, e.PackageFiles)));
        Assert.Equal([1, 1, 0], execs.Select(e => e.Runs.Count));
    }

    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private MsBuildExecFact Exec(string command)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="{command}" />
              </Target>
            """));
        return Assert.Single(package.Analyze().File(AutoTargets).Execs);
    }
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";
    private static readonly string Mark = MsBuildTest.Mark.ToString();

    private readonly MsBuildPackage package = new();
    #endregion
}

/// <summary>
/// Task S7 §3, the join (<see cref="BuildExecLinks.Of"/>): each file an <c>Exec</c> runs is <c>Analyzed</c> (with what its
/// entry point reaches), <c>NotAnalyzed</c>, <c>Native</c> or <c>NotAssembly</c>; an <c>Exec</c> in a file no build loads is
/// still a link, but not <see cref="BuildExecLink.Loaded"/>. And <see cref="PackageCapabilityReport.IsNativeCode"/> (B3).
/// </summary>
public sealed class BuildExecLinksTests : IDisposable
{
    #region Methods: statuses
    [Fact]
    public void Of_AnAnalyzedExe_IsAnalyzed_WithWhatItsMainReaches()
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var entry = new OwnMethod("Acme.Program", "Main");
        var report = new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch,
            [Finding("Acme.Collector", "Run", Capability.Network), Finding("Acme.Dormant", "Payload", Capability.ProcessExecution)], 3, 3, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("Acme.Collector", "Run"), false)],
        };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, report))));

        var run = Assert.Single(link.Runs);
        Assert.Equal(dll, run.FullPath);
        Assert.Equal(BuildExecRunStatus.Analyzed, run.Status);
        Assert.Same(report, run.Assembly!.Report);
        Assert.Equal(entry, run.Reach!.EntryPoint);
        Assert.False(run.Reach.Cut);
        Assert.Equal(Capability.Network, Assert.Single(run.Reach.Findings).Capability);
        Assert.True(link.Loaded);
        Assert.Equal("Collect", link.Target?.Name);
        Assert.Equal("CoreCompile", link.Target?.BeforeTargets);
        Assert.Equal(AutoTargets, link.File.Name);
    }

    [Fact]
    public void Of_AnAnalyzedLibrary_IsAnalyzed_WithNoReach()
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [], 1, 1, 0, []))))).Runs);

        Assert.Equal(BuildExecRunStatus.Analyzed, run.Status);
        Assert.Null(run.Reach);
    }

    [Fact]
    public void Of_AnAssemblyWithNoReport_IsNotAnalyzed_AndKeepsItsSkipReason()
    {
        package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "not a valid CLR module")))).Runs);

        Assert.Equal(BuildExecRunStatus.NotAnalyzed, run.Status);
        Assert.Equal("not a valid CLR module", run.Assembly!.SkipReason);
        Assert.Null(run.Reach);
    }

    [Fact]
    public void Of_NativeCodeInAnAssemblysPlace_IsNative()
    {
        package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var report = Report(Row(ToolDll, null, "not a valid CLR module")) with { NativeBinaries = [Native(ToolDll)] };

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), report)).Runs);

        Assert.Equal(BuildExecRunStatus.Native, run.Status);
        Assert.Null(run.Reach);
    }

    // ---- review round 2 (W-A): RelativePath and Unseen ----

    [Fact]
    public void Of_AScriptRun_CarriesTheScriptsRelativePath_AndIsNotUnseen()
    {
        var script = package.Add("tools/run.cmd", "@echo off\n");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/run.cmd&quot;" />
              </Target>
            """));
        var report = Report() with { Scripts = [new PackageScript("tools/run.cmd", script, PackageItemRole.Tools)] };

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), report)).Runs);

        Assert.Equal(BuildExecRunStatus.NotAssembly, run.Status);
        Assert.Equal("tools/run.cmd", run.RelativePath);
        Assert.False(run.Unseen);
    }

    [Fact]
    public void Of_AFileThatIsNeitherAnAssemblyNorAScript_HasNoRelativePath()
    {
        package.Add("tools/other.bin", "x");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/other.bin&quot;" />
              </Target>
            """));

        Assert.Null(Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report())).Runs).RelativePath);
    }

    [Theory]
    [InlineData("notAnalyzed", true)]
    [InlineData("native", true)]
    [InlineData("library", false)]
    [InlineData("complete", false)]
    [InlineData("cut", true)]
    [InlineData("unread", true)]
    public void Of_ARunIsUnseen_OnlyWhenItsCodeWasNotFullyRead(string kind, bool unseen)
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var entry = new OwnMethod("Acme.Program", "Main");
        var exe = new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [], 2, 2, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("Acme.Helper", "Run"), false)],
        };
        var row = kind switch
        {
            "notAnalyzed" or "native" => Row(ToolDll, null, "skipped"),
            "library" => Row(ToolDll, new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [], 1, 1, 0, [])),
            "cut" => Row(ToolDll, exe with { OwnCallsCut = true }),
            "unread" => Row(ToolDll, exe with { UnreadMethods = new HashSet<OwnMethod> { new("Acme.Helper", "Run") } }),
            _ => Row(ToolDll, exe),
        };
        var report = kind == "native" ? Report(row) with { NativeBinaries = [Native(ToolDll)] } : Report(row);

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), report)).Runs);

        Assert.Equal(unseen, run.Unseen);
        Assert.Equal(ToolDll, run.RelativePath);
    }

    [Fact]
    public void Of_APackageFileThatIsNoAssembly_IsNotAssembly()
    {
        var script = package.Add("tools/run.sh", "#!/bin/sh\n");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="Collect" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/run.sh&quot;" />
              </Target>
            """));

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report())).Runs);

        Assert.Equal(script, run.FullPath);
        Assert.Equal(BuildExecRunStatus.NotAssembly, run.Status);
        Assert.Null(run.Assembly);
    }

    [Fact]
    public void Of_ADeclaredEntryThatWasNeverExtracted_IsNotAnAssemblyRow()
    {
        package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var uninventoried = new AssemblyScanResult(new PackageAssembly(ToolDll, "", "net10.0", PackageItemRole.Lib, ""), null, "never extracted", null, null);

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(uninventoried))).Runs);

        Assert.Equal(BuildExecRunStatus.NotAssembly, run.Status);
    }

    [Fact]
    public void Of_AnExecInAFileNoBuildLoads_IsALink_ButNotLoaded()
    {
        package.Add(ToolDll, "MZ");
        Targets("tools/orphan.targets", ToolDll, "../lib/net10.0/X.dll");

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));

        Assert.False(link.Loaded);
        Assert.Equal(MsBuildLoad.None, link.File.Load);
    }

    [Fact]
    public void Of_AnExecThatRunsNoPackageFile_IsNoLink()
    {
        package.Add(ToolDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="copy &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; out" />
                <Exec Command="echo hi" />
              </Target>
            """));

        Assert.Empty(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));
    }

    [Fact]
    public void Of_ALinkPerExec_InFileAndLineOrder()
    {
        package.Add(ToolDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="A" BeforeTargets="CoreCompile">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; one" />
              </Target>
              <Target Name="B" AfterTargets="Build">
                <Exec Command="dotnet exec &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; two" />
              </Target>
            """));

        var links = BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped")));

        Assert.Equal(["A", "B"], links.Select(l => l.Exec.Target));
        Assert.True(links[0].Exec.Line < links[1].Exec.Line);
    }
    #endregion

    // ---- review W2: the target an Exec is in ----

    [Fact]
    public void Of_TheTarget_IsTheNearestElementAboveTheExec_MatchedWithoutCase()
    {
        package.Add(ToolDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Never" />
              <Target Name="t" BeforeTargets="CoreCompile">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;" />
              </Target>
              <Target Name="T" AfterTargets="Later" />
            """));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));

        Assert.Equal("CoreCompile", link.Target?.BeforeTargets);
        Assert.Null(link.Target?.AfterTargets);
    }

    // ---- review W3: full paths compare as the file system does ----

    [OnLinuxFact]
    public void Of_OnLinux_TwoFilesThatDifferOnlyInCase_AreEachTheirOwnRow()
    {
        var upper = package.Add("lib/net10.0/Tool.dll", "MZ");
        var lower = package.Add("lib/net10.0/tool.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/Tool.dll&quot; &amp;&amp; dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/tool.dll&quot;" />
              </Target>
            """));
        var analyzed = new CapabilityReport("Tool", upper, DateTimeOffset.UnixEpoch, [], 1, 1, 0, []);

        var runs = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row("lib/net10.0/Tool.dll", analyzed), Row("lib/net10.0/tool.dll", null, "skipped")))).Runs;

        Assert.Contains(runs, r => r.FullPath == upper);
        Assert.Contains(runs, r => r.FullPath == lower);
        Assert.All(runs, r => Assert.Equal(r.FullPath, r.Assembly!.Assembly.FullPath));
        Assert.Equal(BuildExecRunStatus.Analyzed, runs.First(r => r.FullPath == upper).Status);
        Assert.Equal(BuildExecRunStatus.NotAnalyzed, runs.First(r => r.FullPath == lower).Status);
    }

    [NonLinuxFact]
    public void Of_OffLinux_ARowWhosePathDiffersOnlyInCase_IsTheSameFile()
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var row = Row(ToolDll, new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [], 1, 1, 0, []));
        row = row with { Assembly = row.Assembly with { FullPath = dll.ToUpperInvariant() } };

        var run = Assert.Single(Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(row))).Runs);

        Assert.Equal(BuildExecRunStatus.Analyzed, run.Status);
    }

    #region Methods: IsNativeCode
    [Fact]
    public void IsNativeCode_IsTrue_ForAWellFormedNativePe_WithNoClrHeader()
    {
        using var opened = Opened(("lib/net10.0/native.dll", Pe(MachineAmd64, CharDll | CharExecutable, pe32Plus: true)));

        var (report, row) = Unanalyzed(opened, "lib/net10.0/native.dll");

        Assert.False(Assert.Single(report.NativeBinaries).ClrHeader);
        Assert.True(report.IsNativeCode(row));
    }

    [Fact]
    public void IsNativeCode_IsFalse_ForAMalformedPe()
    {
        var bytes = new byte[512];
        new Random(7).NextBytes(bytes);
        (bytes[0], bytes[1]) = ((byte)'M', (byte)'Z');
        using var opened = Opened(("lib/net10.0/Broken.dll", bytes));

        var (report, row) = Unanalyzed(opened, "lib/net10.0/Broken.dll");

        Assert.Equal(NativeBinaryKind.Malformed, Assert.Single(report.NativeBinaries).Kind);
        Assert.False(report.IsNativeCode(row));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IsNativeCode_IsFalse_ForAPeWithAClrHeaderButUnreadableMetadata(bool synthetic)
    {
        var bytes = synthetic ? Pe(MachineI386, CharDll | CharExecutable, pe32Plus: false, corFlags: CorILOnly) : ManagedPe.Patch(CorILOnly, (0, 0), metadataAtCorHeader: true);
        using var opened = Opened(("lib/net10.0/Clr.dll", bytes));

        var (report, row) = Unanalyzed(opened, "lib/net10.0/Clr.dll");

        var binary = Assert.Single(report.NativeBinaries);
        Assert.Equal(NativeBinaryCode.Native, binary.Code);
        Assert.True(binary.ClrHeader);
        Assert.False(report.IsNativeCode(row));
    }

    [Fact]
    public void IsNativeCode_IsFalse_WhenTheAssemblyHasAReport()
    {
        using var opened = Opened(("lib/net10.0/native.dll", Pe(MachineAmd64, CharDll, pe32Plus: true)));
        var (report, row) = Unanalyzed(opened, "lib/net10.0/native.dll");

        var analyzed = row with { Report = new CapabilityReport("X", row.Assembly.FullPath, DateTimeOffset.UnixEpoch, [], 0, 0, 0, []), SkipReason = null };

        Assert.False(report.IsNativeCode(analyzed));
    }

    [Fact]
    public void IsNativeCode_IsFalse_ForAnEntryThatWasNeverExtracted()
    {
        var row = new AssemblyScanResult(new PackageAssembly("lib/net10.0/native.dll", "", "net10.0", PackageItemRole.Lib, ""), null, "never extracted", null, null);
        var report = Report(row) with { NativeBinaries = [Native("lib/net10.0/native.dll")] };

        Assert.False(report.IsNativeCode(row));
    }

    [Fact]
    public void IsNativeCode_IsFalse_ForANativeBinaryAtAnotherPath()
    {
        var row = Row("lib/net10.0/a.dll", null, "skipped");
        var report = Report(row) with { NativeBinaries = [Native("lib/net10.0/b.dll")] };

        Assert.False(report.IsNativeCode(row));
    }

    [Fact]
    public void IsNativeCode_MatchesTheEscapedPath_OfANameWithAHostileCharacter()
    {
        var name = "lib/net10.0/na" + (char)0x202E + "tive.dll";
        var row = Row(name, null, "skipped");
        var report = Report(row) with { NativeBinaries = [Native(YaraPathSafety.Escape(name))] };

        Assert.True(report.IsNativeCode(row));
    }

    [Fact]
    public void IsNativeCode_ANativeBinaryFromOldJson_WithoutClrHeader_ReadsAsNoClrHeader()
    {
        var row = Row("lib/net10.0/native.dll", null, "skipped");
        var json = (Report(row) with { NativeBinaries = [Native("lib/net10.0/native.dll")] }).ToJson().Replace("\"ClrHeader\": false,", "").Replace(",\n      \"ClrHeader\": false", "");
        var restored = PackageCapabilityReport.FromJson(json)!;

        Assert.False(Assert.Single(restored.NativeBinaries).ClrHeader);
        Assert.True(restored.IsNativeCode(restored.Assemblies[0]));
    }

    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private void Targets(string file, string runs, string? relative = null) =>
        package.Add(file, MsBuildTest.Project($"""
              <Target Name="Collect" BeforeTargets="CoreCompile">
                <Exec Command="dotnet exec &quot;$(MSBuildThisFileDirectory){relative ?? "../" + runs}&quot;" />
              </Target>
            """));

    private AssemblyScanResult Row(string relative, CapabilityReport? report, string? skip = null) =>
        new(new PackageAssembly(relative, package.Full(relative), "net10.0", PackageItemRole.Lib, new string('a', 64)), report, report is null ? skip ?? "skipped" : null, null, null);

    private static PackageCapabilityReport Report(params AssemblyScanResult[] assemblies) =>
        new(new PackageIdentityInfo("Acme.Tool", "1.0.0", "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, assemblies, Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed, NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);

    private static NativeBinary Native(string relative) =>
        new(relative, NativeBinaryFormat.PE, NativeBinaryKind.SharedLibrary, "x64", NativeBinaryCode.Native, PackageItemRole.Lib, 1024, new string('b', 64));

    private static ApiCallFinding Finding(string type, string method, Capability capability) => new(capability, ApiCallKind.Call, type, method, "System.Api.Call");

    // A real NuGetPackage.Open over a package of these entries: its NativeBinaries come from the detector, as a scan's do.
    private sealed record OpenedPackage(NuGetPackage Package, string Dir) : IDisposable
    {
        public void Dispose()
        {
            Package.Dispose();
            try { Directory.Delete(Dir, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static OpenedPackage Opened(params (string Entry, byte[] Bytes)[] entries)
    {
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "silvergun-s7-tests", Guid.NewGuid().ToString("N"))).FullName;
        var nupkg = Path.Combine(dir, "PkgS7.1.0.0.nupkg");
        NupkgBuilder.WriteNupkg(nupkg,
        [
            ("PkgS7.nuspec", Encoding.UTF8.GetBytes(NupkgBuilder.NuspecXml("PkgS7", "1.0.0", "Silvergun Tests", "S7 test package.", "net10.0", []))),
            .. entries,
        ]);
        var open = NuGetPackage.Open(nupkg);
        Assert.True(open.IsSuccess, open.Message);
        return new(open.Value, dir);
    }

    // The package's report as a scan that could not read the assembly gives it: no capability report, a skip reason.
    private static (PackageCapabilityReport Report, AssemblyScanResult Row) Unanalyzed(OpenedPackage opened, string relative)
    {
        var assembly = Assert.Single(opened.Package.Assemblies, a => a.RelativePath == relative);
        var row = new AssemblyScanResult(assembly, null, "not a valid CLR module", null, null);
        return (Report(row) with { NativeBinaries = opened.Package.NativeBinaries }, row);
    }
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";
    private const string ToolDll = "lib/net10.0/X.dll";

    private readonly MsBuildPackage package = new();
    #endregion
}
