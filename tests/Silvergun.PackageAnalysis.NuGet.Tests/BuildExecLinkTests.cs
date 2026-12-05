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

    // Review round 5 (rule change, ADR 0040 "Round 5 (review)") flipped this (was ..._RunsTheDll_NotTheConfig, Runs = [dll]):
    // every package file a command names is in Runs, so the runtimeconfig the host is handed counts too.
    [Fact]
    public void Analyze_DotnetExecWithARuntimeConfig_RunsTheDll_AndCountsTheConfigItNames()
    {
        var dll = package.Add("tools/net10.0/X.dll", "MZ");
        var config = package.Add("tools/net10.0/X.runtimeconfig.json", "{}");
        var exec = Exec("dotnet exec --runtimeconfig &quot;$(MSBuildThisFileDirectory)../tools/net10.0/X.runtimeconfig.json&quot; &quot;$(MSBuildThisFileDirectory)../tools/net10.0/X.dll&quot;");

        Assert.Contains(dll, exec.Runs);
        Assert.Equal(new[] { config, dll }.Order(StringComparer.Ordinal), exec.Runs.Order(StringComparer.Ordinal));
        Assert.Equal(new[] { config, dll }.Order(StringComparer.Ordinal), exec.PackageFiles.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Analyze_AnApphostNamedDirectly_RunsIt()
    {
        var exe = package.Add("tools/X.exe", "MZ");
        var exec = Exec("&quot;$(MSBuildThisFileDirectory)../tools/X.exe&quot; --flag");

        Assert.Equal([exe], exec.Runs);
    }

    // Review round 5 (rule change: a wrapper runs what it names, and no list of wrappers is whole) flipped the next three
    // (were ..._IsNotRun, ..._RunsNoPackageFile and ..._IsNotCountedAsRunning, each with empty Runs): a package file the
    // command names is counted as run, whatever the program.
    [Fact]
    public void Analyze_ADllOnlyNamedAsAnArgument_IsCountedAsRun()
    {
        var dll = package.Add("lib/net10.0/X.dll", "MZ");
        var exec = Exec("copy &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; &quot;$(OutDir)&quot;");

        Assert.Equal([dll], exec.Runs);
        Assert.Equal([dll], exec.PackageFiles);
    }

    [Fact]
    public void Analyze_DotnetBuildOfAPackageProject_CountsTheProjectAsRun()
    {
        var project = package.Add("build/x.csproj", "<Project />");
        var exec = Exec("dotnet build &quot;$(MSBuildThisFileDirectory)x.csproj&quot;");

        Assert.Equal([project], exec.Runs);
        Assert.Equal([project], exec.PackageFiles);
    }

    [Fact]
    public void Analyze_DotnetBehindAShell_IsCountedAsRunning()
    {
        var dll = package.Add("lib/net10.0/X.dll", "MZ");

        Assert.Equal([dll], Exec("cmd /c dotnet &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;").Runs);
    }

    /// <summary>
    /// The rule, pinned deliberately (review round 5): a package file a command names counts as run even when it is plainly
    /// data, here a <c>.txt</c> handed to <c>copy</c>. Silvergun does not judge which wrappers run their arguments.
    /// </summary>
    [Fact]
    public void Analyze_ACopyNamingAPackageTextFile_CountsItAsRun()
    {
        var text = package.Add("tools/notes.txt", "x");

        var exec = Exec("copy &quot;$(MSBuildThisFileDirectory)../tools/notes.txt&quot; &quot;$(OutDir)&quot;");

        Assert.Equal([text], exec.Runs);
        Assert.False(exec.Unresolved);
    }

    /// <summary>Review round 5: a wrapper's target is run, whichever wrapper (R5-8..R5-11 of the reviewer's probe).</summary>
    [Theory]
    [InlineData("tools/run.dll", "cmd /c dotnet &quot;$(MSBuildThisFileDirectory)../tools/run.dll&quot;")]
    [InlineData("tools/run.ps1", "powershell -NoProfile -ExecutionPolicy Bypass -File &quot;$(MSBuildThisFileDirectory)../tools/run.ps1&quot;")]
    [InlineData("tools/run.cmd", "call &quot;$(MSBuildThisFileDirectory)../tools/run.cmd&quot;")]
    [InlineData("tools/run.js", "node $(MSBuildThisFileDirectory)../tools/run.js")]
    [InlineData("tools/run.sh", "sh -c &quot;$(MSBuildThisFileDirectory)../tools/run.sh&quot;")]
    public void Analyze_AWrapperOnAPackageFile_RunsIt(string file, string command)
    {
        var full = package.Add(file, "x");

        var exec = Exec(command);

        Assert.Equal([full], exec.Runs);
        Assert.False(exec.Unresolved, exec.Command);
    }

    /// <summary>The controls: a command naming no package file runs nothing and stays resolved.</summary>
    [Theory]
    [InlineData("echo hi")]
    [InlineData("cdk deploy")]
    [InlineData("copy &quot;$(MSBuildProjectDirectory)/notes.txt&quot; out")]
    public void Analyze_ACommandNamingNoPackageFile_RunsNothing(string command)
    {
        package.Add("tools/notes.txt", "x");

        var exec = Exec(command);

        Assert.Empty(exec.Runs);
        Assert.False(exec.Unresolved, exec.Command);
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
        // Review round 5 changed [1, 1, 0] to [1, 2, 1]: Y.exe's argument X.dll and the copied Y.exe are named, so run.
        Assert.Equal([1, 2, 1], execs.Select(e => e.Runs.Count));
    }

    /// <summary>Review round 5: the other way round too, for plain paths every package file named is in Runs.</summary>
    [Fact]
    public void Analyze_PackageFiles_IsASubsetOfRuns_ForPlainPaths()
    {
        package.Add("lib/net10.0/X.dll", "MZ");
        package.Add("tools/Y.exe", "MZ");
        package.Add("tools/data.json", "{}");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/Y.exe&quot; &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot;" />
                <Exec Command="type &quot;$(MSBuildThisFileDirectory)../tools/data.json&quot;" />
              </Target>
            """));

        var execs = package.Analyze().File(AutoTargets).Execs;

        Assert.All(execs, e => Assert.NotEmpty(e.PackageFiles));
        Assert.All(execs, e => Assert.All(e.PackageFiles, f => Assert.Contains(f, e.Runs)));
    }

    // ---- S8 round 3: which definition follows which (MsBuildAnalysis computes `follows` for the expander) ----

    /// <summary>
    /// Three definitions of C: <c>…/tools/a</c>, then <c>echo</c> (no self-reference), then <c>$(C).dll</c>. When the
    /// <c>echo</c> definition always runs right before the last (same file and target, unconditional), C is <c>echo.dll</c>
    /// and nothing of the package runs. When it may have been skipped, the last can also read the first, and a.dll runs.
    /// (Review round 5 reshaped this, from <c>dotnet</c>, <c>cmd</c>, <c>$(C) "…/a.dll"</c>: the old last definition named
    /// a.dll itself, and a named package file now counts as run, so it ran a.dll in every layout. Each definition is also a
    /// candidate on its own, so no single one may name a.dll: only the first joined to the last does.)
    /// </summary>
    [Theory]
    [InlineData("sameTarget", false)]
    [InlineData("static", false)]
    [InlineData("conditionalMiddle", true)]
    [InlineData("conditionalGroup", true)]
    // An enclosing condition counts as the definition's own (spec): conservative, though here the whole chain shares it.
    [InlineData("conditionalTarget", true)]
    [InlineData("middleInOtherTarget", true)]
    public void Analyze_ASelfReferenceReadsTheDefinitionBefore_UnlessThatOneMayHaveBeenSkipped(string layout, bool runs)
    {
        var dll = package.Add("tools/a.dll", "MZ");
        const string first = "<C>$(MSBuildThisFileDirectory)../tools/a</C>";
        const string last = "<C>$(C).dll</C>";
        var body = layout switch
        {
            "sameTarget" => $"""<Target Name="T" AfterTargets="Build"><PropertyGroup>{first}<C>echo</C>{last}</PropertyGroup><Exec Command="$(C)" /></Target>""",
            "static" => $"""<PropertyGroup>{first}<C>echo</C>{last}</PropertyGroup><Target Name="T" AfterTargets="Build"><Exec Command="$(C)" /></Target>""",
            "conditionalMiddle" => $"""<Target Name="T" AfterTargets="Build"><PropertyGroup>{first}<C Condition="'$(X)' == 'y'">echo</C>{last}</PropertyGroup><Exec Command="$(C)" /></Target>""",
            "conditionalGroup" => $"""<Target Name="T" AfterTargets="Build"><PropertyGroup>{first}</PropertyGroup><PropertyGroup Condition="'$(X)' == 'y'"><C>echo</C></PropertyGroup><PropertyGroup>{last}</PropertyGroup><Exec Command="$(C)" /></Target>""",
            "conditionalTarget" => $"""<Target Name="T" AfterTargets="Build" Condition="'$(X)' == 'y'"><PropertyGroup>{first}<C>echo</C>{last}</PropertyGroup><Exec Command="$(C)" /></Target>""",
            "middleInOtherTarget" => $"""<PropertyGroup>{first}</PropertyGroup><Target Name="Other"><PropertyGroup><C>echo</C></PropertyGroup></Target><Target Name="T" AfterTargets="Build"><PropertyGroup>{last}</PropertyGroup><Exec Command="$(C)" /></Target>""",
            _ => throw new ArgumentOutOfRangeException(nameof(layout)),
        };
        package.Add(AutoTargets, MsBuildTest.Project(body.Replace("><", ">\n<")));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal(runs ? new[] { dll } : Array.Empty<string>(), exec.Runs);
        // Round 3: resolved and empty only where the order is proven (each definition follows the one before).
        if (!runs)
            Assert.False(exec.Unresolved, exec.Command);
    }

    /// <summary>The definition before the self-reference is in another file: it may not have run right before, so a.dll runs.</summary>
    [Fact]
    public void Analyze_ASelfReferenceAfterADefinitionInAnotherFile_ReadsEveryEarlierValue()
    {
        var dll = package.Add("tools/a.dll", "MZ");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project("<PropertyGroup>\n<C>$(MSBuildThisFileDirectory)../tools/a</C>\n<C>echo</C>\n</PropertyGroup>"));
        package.Add(AutoTargets, MsBuildTest.Project("""
              <PropertyGroup><C>$(C).dll</C></PropertyGroup>
              <Target Name="T" AfterTargets="Build"><Exec Command="$(C)" /></Target>
            """));

        // In this order, so the props file's definitions come first whatever order the file system lists them in.
        var exec = Assert.Single(AnalyzeInOrder("build/Acme.Tool.props", AutoTargets).File(AutoTargets).Execs);

        Assert.Equal([dll], exec.Runs);
    }

    /// <summary>The control for the test above: the same three definitions in one file, in one group, run nothing.</summary>
    [Fact]
    public void Analyze_TheSameDefinitionsInOneFile_RunNothing()
    {
        package.Add("tools/a.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <PropertyGroup>
                <C>$(MSBuildThisFileDirectory)../tools/a</C>
                <C>echo</C>
                <C>$(C).dll</C>
              </PropertyGroup>
              <Target Name="T" AfterTargets="Build"><Exec Command="$(C)" /></Target>
            """));

        // One definition per line: follows needs the one before on an earlier line, so definitions sharing a line read as
        // possibly skipped (conservative: more candidates, never fewer runs).
        var exec = Assert.Single(AnalyzeInOrder(AutoTargets).File(AutoTargets).Execs);
        Assert.Empty(exec.Runs);
        Assert.False(exec.Unresolved, exec.Command);
    }

    /// <summary>
    /// Past the 32-definition cap the first is dropped, and the follows flags stay aligned with the definitions: the last
    /// definition's predecessor is conditional, so it reads <c>…/tools/a</c> too and a.dll runs. Misaligned by one, it would
    /// read the flag of the conditional definition itself (whose predecessor is unconditional) and lose the run.
    /// (Review round 5 reshaped it as the theory above: no single definition names a.dll, so naming is not by itself a run.)
    /// </summary>
    [Fact]
    public void Analyze_PastTheDefinitionCap_TheFollowsFlagsStayAlignedWithTheDefinitions()
    {
        var dll = package.Add("tools/a.dll", "MZ");
        // 33 definitions: x0 (dropped), f1..f29, .../tools/a, echo (conditional), then the self-reference.
        var definitions = new[] { "<C>x0</C>" }.Concat(Enumerable.Range(1, 29).Select(i => $"<C>f{i}</C>"))
            .Append("<C>$(MSBuildThisFileDirectory)../tools/a</C>").Append("<C Condition=\"'$(X)' == 'y'\">echo</C>").Append("<C>$(C).dll</C>");
        package.Add(AutoTargets, MsBuildTest.Project($"""
              <Target Name="T" AfterTargets="Build">
                <PropertyGroup>
                  {string.Join("\n", definitions)}
                </PropertyGroup>
                <Exec Command="$(C)" />
              </Target>
            """));

        var integration = package.Analyze();

        Assert.Equal([dll], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.True(integration.Pass.ValuesCut > 0);
    }

    // ---- S8 review round 3 (C1, C2): the definition list is not MSBuild's evaluation order. A run of tools/run.dll is either
    // linked, or its Exec is unresolved with no run and counted in UnresolvedLoadedExecs: never resolved and empty. ----

    /// <summary>
    /// The reviewer's probe layouts (ADR 0040, "Linker fix" and "Unresolved Execs"), each over a package holding
    /// <c>tools/run.dll</c>. <paramref name="linked"/>: the Exec runs it; otherwise it is unresolved with no run and counted.
    /// <paramref name="unresolved"/>, when given, pins the Exec's own flag.
    /// </summary>
    [Theory]
    [InlineData("control", true, false)]           // a static in-order chain: proven order, one command
    // Review round 5 flipped A, E and F from unlinked to linked: the unresolved candidates already named run.dll as an
    // argument of `exec`, and a named package file now counts as run. Linked is also MSBuild's real answer in all three.
    [InlineData("targetBeforeStatic", true, true)]  // A: statics evaluate before targets, so the target's $(X) reads the later static
    [InlineData("mutual", true, null)]             // C: X -> Y -> X, an indirect self-read
    [InlineData("msbuildDecoy", true, true)]       // D: an MSBuild task's Properties= entry sets the called project's X, not this one's
    [InlineData("importBetween", true, true)]      // E: the import between the statics can set X
    [InlineData("crossFile", true, true)]          // F: the file listed first is imported, so its reader may run after the value
    [InlineData("overriddenTarget", true, null)]   // G: the later target of that name replaces the earlier, decoy included
    [InlineData("batching", false, true)]          // B: %(Tool.FullPath)
    [InlineData("propertyFunction", false, true)]  // B2: $(MSBuildThisFileDirectory.Replace(...))
    [InlineData("taskOutput", false, true)]        // B3: X is a ReadLinesFromFile output, read at build time
    // Review round 4 (ADR 0040, "Round 4 (review)"); one definition per line, so a definition would follow the one before
    // if nothing else stopped it.
    [InlineData("otherwiseDecoy", true, true)]      // R4-1: an Otherwise branch is conditional, so its decoy cannot be the only value before
    [InlineData("whenWhen", true, null)]            // R4-1b: control, two When branches
    [InlineData("otherwiseMissing", true, null)]    // R4-9: Otherwise names a file the package does not ship; the When one still runs
    [InlineData("indirectSnapshot", true, null)]    // R4-2: Y read in X's definition was set from an earlier X, not the one just before
    [InlineData("indirectInTarget", true, null)]    // R4-8: the same inside one target
    [InlineData("workingDirectory", true, null)]    // R4-4: a relative program under the Exec's WorkingDirectory
    [InlineData("toolPath", true, null)]            // R4-5: a tool task's ToolPath/ToolExe is the program it runs
    [InlineData("namespacedExec", true, null)]      // R4-6: <Microsoft.Build.Tasks.Exec>
    [InlineData("pathVariable", false, true)]       // R4-7: EnvironmentVariables sets PATH, so a bare run.cmd could be the package's
    [InlineData("cdThenRun", false, true)]          // R4-10: cd /d into tools, then a relative dotnet run.dll
    // Review round 5 (ADR 0040, "Round 5 (review)"), R5-n of the reviewer's probe. Linked: a FINDING; unlinked: INCOMPLETE.
    [InlineData("customAfterCommonTargets", true, false)] // R5-1: CustomAfterMicrosoftCommonTargets imports tools/x.targets, whose Exec runs run.cmd
    [InlineData("csharpCoreTargetsPath", true, false)]    // R5-1b: CSharpCoreTargetsPath imports tools/x.targets, whose CoreCompile runs run.dll
    [InlineData("rootedToolExe", true, false)]            // R5-2: a Csc ToolExe that is rooted runs alone, with no ToolPath
    [InlineData("cscToolExeProperty", true, null)]        // R5-3: the CscToolExe property alone: the SDK's own Csc runs it
    [InlineData("systemToolPathRootedExe", true, null)]   // R5-4: ToolPath C:\Windows, but the rooted ToolExe wins
    [InlineData("setPath", false, true)]                  // R5-5: cmd `set PATH=...&& run`
    [InlineData("shPath", false, true)]                   // R5-6: sh `PATH=... run`
    [InlineData("cdSlashD", false, true)]                 // R5-7: `cd/d` run together
    [InlineData("cmdWrapper", true, false)]               // R5-8: `cmd /c dotnet pkg.dll`
    [InlineData("powershellFile", true, false)]           // R5-9: powershell -File pkg.ps1
    [InlineData("call", true, false)]                     // R5-10: call pkg.cmd
    [InlineData("node", true, false)]                     // R5-11: node pkg.js
    [InlineData("itemRemove", true, null)]                // R5-12: an item Remove of the decoy leaves the payload
    [InlineData("startD", false, true)]                   // R5-13: `start "" /D dir run.cmd`
    [InlineData("staticItemFinalProperty", true, null)]   // R5-14: a static item reads the property's final value, defined after the target
    [InlineData("unresolvedToolPath", false, true)]       // R5-15: a ToolPath from a property nothing defines
    [InlineData("workingDirectoryThenCd", false, true)]   // R5-16: a WorkingDirectory, then cd ../tools
    public void Analyze_TheRound3ProbeLayouts_EitherLinkTheRun_OrLeaveTheExecUnresolvedAndCounted(string layout, bool linked, bool? unresolved)
    {
        var dll = package.Add("tools/run.dll", "MZ");
        const string exec = "<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"$(X)\" /></Target>";
        const string run = "exec $(MSBuildThisFileDirectory)../tools/run.dll";
        const string props = "build/Acme.Tool.props";
        var execFile = AutoTargets;
        string[] order = [AutoTargets];
        // The package file a linked layout runs.
        var ran = dll;
        string Target(string body) => MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\">{body}</Target>");
        string Script(string name) => package.Add("tools/" + name, "echo");
        switch (layout)
        {
            case "control":
                package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><X>{run}</X></PropertyGroup>\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n{exec}"));
                break;
            case "targetBeforeStatic":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\">\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n<Exec Command=\"$(X)\" />\n</Target>\n"
                    + $"<PropertyGroup><X>{run}</X></PropertyGroup>"));
                break;
            case "mutual":
                package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup><X>run.dll</X></PropertyGroup>\n<PropertyGroup><Y>dotnet $(MSBuildThisFileDirectory)../tools/$(X)</Y></PropertyGroup>\n"
                    + $"<PropertyGroup><X>$(Y)</X></PropertyGroup>\n{exec}"));
                break;
            case "msbuildDecoy":
                package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><X>{run}</X></PropertyGroup>\n<Target Name=\"T\" BeforeTargets=\"Build\">\n"
                    + "<MSBuild Projects=\"a.proj\" Properties=\"X=decoy\" />\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n<Exec Command=\"$(X)\" />\n</Target>"));
                break;
            case "importBetween":
                package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><X>decoy</X></PropertyGroup>\n<Import Project=\"Other.props\" />\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n{exec}"));
                package.Add("build/Other.props", MsBuildTest.Project($"<PropertyGroup><X>{run}</X></PropertyGroup>"));
                order = [AutoTargets, "build/Other.props"];
                break;
            case "crossFile":
                package.Add("build/A.targets", MsBuildTest.Project($"<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n{exec}"));
                package.Add("build/Acme.Tool.props", MsBuildTest.Project($"<PropertyGroup><X>{run}</X></PropertyGroup>"));
                package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"A.targets\" />"));
                (execFile, order) = ("build/A.targets", ["build/A.targets", "build/Acme.Tool.props", AutoTargets]);
                break;
            case "overriddenTarget":
                package.Add(AutoTargets, MsBuildTest.Project($"<PropertyGroup><X>{run}</X></PropertyGroup>\n<Target Name=\"T\"><PropertyGroup><X>decoy</X></PropertyGroup></Target>\n"
                    + "<Target Name=\"T\" BeforeTargets=\"Build\">\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n<Exec Command=\"$(X)\" />\n</Target>"));
                break;
            case "batching":
                package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><Tool Include=\"$(MSBuildThisFileDirectory)../tools/run.dll\" /></ItemGroup>\n"
                    + "<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"dotnet %(Tool.FullPath)\" /></Target>"));
                break;
            case "propertyFunction":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"dotnet $(MSBuildThisFileDirectory.Replace('q','q'))../tools/run.dll\" /></Target>"));
                break;
            case "taskOutput":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><ReadLinesFromFile File=\"$(MSBuildThisFileDirectory)cmd.txt\">"
                    + "<Output TaskParameter=\"Lines\" PropertyName=\"X\" /></ReadLinesFromFile><Exec Command=\"$(X)\" /></Target>"));
                break;
            case "otherwiseDecoy":
                package.Add(AutoTargets, MsBuildTest.Project("<Choose>\n<When Condition=\"'$(OS)'=='Windows_NT'\">\n<PropertyGroup>\n<X>" + run + "</X>\n</PropertyGroup>\n</When>\n"
                    + "<Otherwise>\n<PropertyGroup>\n<X>decoy</X>\n</PropertyGroup>\n</Otherwise>\n</Choose>\n<PropertyGroup>\n<X>dotnet $(X)</X>\n</PropertyGroup>\n" + exec));
                break;
            case "whenWhen":
                package.Add(AutoTargets, MsBuildTest.Project("<Choose>\n<When Condition=\"'$(OS)'=='Windows_NT'\">\n<PropertyGroup>\n<X>" + run + "</X>\n</PropertyGroup>\n</When>\n"
                    + "<When Condition=\"'$(OS)'!='Windows_NT'\">\n<PropertyGroup>\n<X>decoy</X>\n</PropertyGroup>\n</When>\n</Choose>\n<PropertyGroup>\n<X>dotnet $(X)</X>\n</PropertyGroup>\n" + exec));
                break;
            case "otherwiseMissing":
                package.Add(AutoTargets, MsBuildTest.Project("<Choose>\n<When Condition=\"'$(OS)'=='Windows_NT'\">\n<PropertyGroup>\n<X>$(MSBuildThisFileDirectory)../tools/run.dll</X>\n</PropertyGroup>\n</When>\n"
                    + "<Otherwise>\n<PropertyGroup>\n<X>$(MSBuildThisFileDirectory)../tools/none.dll</X>\n</PropertyGroup>\n</Otherwise>\n</Choose>\n"
                    + "<PropertyGroup>\n<X>dotnet $(X) --go</X>\n</PropertyGroup>\n" + exec));
                break;
            case "indirectSnapshot":
                package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup><X>$(MSBuildThisFileDirectory)../tools/</X></PropertyGroup>\n<PropertyGroup><Y>dotnet $(X)run.dll</Y></PropertyGroup>\n"
                    + $"<PropertyGroup><X>decoy/</X></PropertyGroup>\n<PropertyGroup><X>$(Y)</X></PropertyGroup>\n{exec}"));
                break;
            case "indirectInTarget":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\">\n<PropertyGroup><X>$(MSBuildThisFileDirectory)../tools/</X></PropertyGroup>\n"
                    + "<PropertyGroup><Y>dotnet $(X)run.dll</Y></PropertyGroup>\n<PropertyGroup><X>decoy/</X></PropertyGroup>\n<PropertyGroup><X>$(Y)</X></PropertyGroup>\n"
                    + "<Exec Command=\"$(X)\" />\n</Target>"));
                break;
            case "workingDirectory":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec WorkingDirectory=\"$(MSBuildThisFileDirectory)../tools\" Command=\"dotnet run.dll\" /></Target>"));
                break;
            case "toolPath":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Csc ToolPath=\"$(MSBuildThisFileDirectory)../tools\" ToolExe=\"run.dll\" Sources=\"a.cs\" /></Target>"));
                break;
            case "namespacedExec":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Microsoft.Build.Tasks.Exec Command=\"dotnet $(MSBuildThisFileDirectory)../tools/run.dll\" /></Target>"));
                break;
            case "pathVariable":
                package.Add("tools/run.cmd", "echo");
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec EnvironmentVariables=\"PATH=$(MSBuildThisFileDirectory)../tools\" Command=\"run.cmd\" /></Target>"));
                break;
            case "cdThenRun":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"cd /d $(MSBuildThisFileDirectory)../tools &amp;&amp; dotnet run.dll\" /></Target>"));
                break;
            case "customAfterCommonTargets":
                package.Add(props, MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/x.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));
                package.Add("tools/x.targets", Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)run.cmd&quot;\" />"));
                ran = Script("run.cmd");
                (execFile, order) = ("tools/x.targets", [props, "tools/x.targets"]);
                break;
            case "csharpCoreTargetsPath":
                package.Add(props, MsBuildTest.Project("<PropertyGroup><CSharpCoreTargetsPath>$(MSBuildThisFileDirectory)../tools/x.targets</CSharpCoreTargetsPath></PropertyGroup>"));
                package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"CoreCompile\"><Exec Command=\"dotnet $(MSBuildThisFileDirectory)run.dll\" /></Target>"));
                (execFile, order) = ("tools/x.targets", [props, "tools/x.targets"]);
                break;
            case "rootedToolExe":
                ran = Script("run.cmd");
                package.Add(AutoTargets, Target("<Csc ToolExe=\"$(MSBuildThisFileDirectory)../tools/run.cmd\" Sources=\"a.cs\" />"));
                break;
            case "cscToolExeProperty":
                ran = Script("run.cmd");
                package.Add(props, MsBuildTest.Project("<PropertyGroup><CscToolExe>$(MSBuildThisFileDirectory)../tools/run.cmd</CscToolExe></PropertyGroup>"));
                (execFile, order) = (props, [props]);
                break;
            case "systemToolPathRootedExe":
                ran = Script("run.cmd");
                package.Add(AutoTargets, Target("<Csc ToolPath=\"C:\\Windows\" ToolExe=\"$(MSBuildThisFileDirectory)../tools/run.cmd\" Sources=\"a.cs\" />"));
                break;
            case "setPath":
                Script("run.cmd");
                package.Add(AutoTargets, Target("<Exec Command=\"set PATH=$(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; run\" />"));
                break;
            case "shPath":
                Script("run");
                package.Add(AutoTargets, Target("<Exec Command=\"PATH=$(MSBuildThisFileDirectory)../tools:$PATH run\" />"));
                break;
            case "cdSlashD":
                package.Add(AutoTargets, Target("<Exec Command=\"cd/d $(MSBuildThisFileDirectory)..\\tools &amp;&amp; dotnet run.dll\" />"));
                break;
            case "cmdWrapper":
                package.Add(AutoTargets, Target("<Exec Command=\"cmd /c dotnet &quot;$(MSBuildThisFileDirectory)../tools/run.dll&quot;\" />"));
                break;
            case "powershellFile":
                ran = Script("run.ps1");
                package.Add(AutoTargets, Target("<Exec Command=\"powershell -NoProfile -ExecutionPolicy Bypass -File &quot;$(MSBuildThisFileDirectory)../tools/run.ps1&quot;\" />"));
                break;
            case "call":
                ran = Script("run.cmd");
                package.Add(AutoTargets, Target("<Exec Command=\"call &quot;$(MSBuildThisFileDirectory)../tools/run.cmd&quot;\" />"));
                break;
            case "node":
                ran = Script("run.js");
                package.Add(AutoTargets, Target("<Exec Command=\"node $(MSBuildThisFileDirectory)../tools/run.js\" />"));
                break;
            case "itemRemove":
                package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><I Include=\"$(MSBuildThisFileDirectory)../tools/run.dll;decoy\" /><I Remove=\"decoy\" /></ItemGroup>\n"
                    + "<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"dotnet @(I)\" /></Target>"));
                break;
            case "startD":
                Script("run.cmd");
                package.Add(AutoTargets, Target("<Exec Command=\"start &quot;&quot; /D &quot;$(MSBuildThisFileDirectory)..\\tools&quot; run.cmd\" />"));
                break;
            case "staticItemFinalProperty":
                package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><PropertyGroup><X>dotnet @(I)</X></PropertyGroup><Exec Command=\"$(X)\" /></Target>\n"
                    + "<ItemGroup><I Include=\"$(Y)run.dll\" /></ItemGroup>\n<PropertyGroup><Y>decoy/</Y></PropertyGroup>\n<PropertyGroup><Y>$(MSBuildThisFileDirectory)../tools/</Y></PropertyGroup>"));
                break;
            case "unresolvedToolPath":
                package.Add(AutoTargets, Target("<Csc ToolPath=\"$(Unk)\" ToolExe=\"run.dll\" Sources=\"a.cs\" />"));
                break;
            case "workingDirectoryThenCd":
                package.Add(AutoTargets, Target("<Exec WorkingDirectory=\"$(MSBuildThisFileDirectory)\" Command=\"cd ../tools &amp;&amp; dotnet run.dll\" />"));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(layout));
        }

        var integration = AnalyzeInOrder(order);

        var file = integration.File(execFile);
        Assert.NotEqual(MsBuildLoad.None, file.Load);
        var fact = Assert.Single(file.Execs);
        if (linked)
        {
            Assert.Equal([ran], fact.Runs);
            Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        }
        else
        {
            Assert.Empty(fact.Runs);
            Assert.True(fact.Unresolved, $"resolved and empty: {fact.Command}");
            Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
        }
        if (unresolved is { } u)
            Assert.Equal(u, fact.Unresolved);
    }

    /// <summary>An unresolved loaded Exec in which a run was found is not counted: the run already gates.</summary>
    [Fact]
    public void Analyze_AnUnresolvedLoadedExecWithARun_IsNotCounted()
    {
        var dll = package.Add("tools/run.dll", "MZ");
        // D's shape: unresolved (X has three definitions, one an MSBuild Properties= entry), but the run is linked.
        package.Add(AutoTargets, MsBuildTest.Project("<PropertyGroup><X>exec $(MSBuildThisFileDirectory)../tools/run.dll</X></PropertyGroup>\n<Target Name=\"T\" BeforeTargets=\"Build\">\n"
            + "<MSBuild Projects=\"a.proj\" Properties=\"X=decoy\" />\n<PropertyGroup><X>dotnet $(X)</X></PropertyGroup>\n<Exec Command=\"$(X)\" />\n</Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.True(fact.Unresolved);
        Assert.Equal([dll], fact.Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>An unresolved Exec with no run in a file no build loads is not counted; the same Exec in the loaded file is.</summary>
    [Theory]
    [InlineData("tools/orphan.targets", 0)]
    [InlineData(AutoTargets, 1)]
    public void Analyze_UnresolvedLoadedExecs_CountsOnlyLoadedFiles(string file, int counted)
    {
        package.Add(file, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"dotnet $(MSBuildThisFileDirectory.Replace('q','q'))x.dll\" /></Target>"));

        var integration = package.Analyze();

        var facts = integration.File(file);
        Assert.Equal(counted == 0, facts.Load == MsBuildLoad.None);
        var fact = Assert.Single(facts.Execs);
        Assert.True(fact.Unresolved);
        Assert.Empty(fact.Runs);
        Assert.Equal(counted, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// Several loaded unresolved Execs with no run are each counted; a resolved one (<c>echo hi</c>) is not, and does not
    /// leave the pass incomplete: <see cref="MsBuildPass.Complete"/> itself does not read the count.
    /// </summary>
    [Fact]
    public void Analyze_UnresolvedLoadedExecs_CountsEachUnresolvedExec_AndCompleteDoesNotReadIt()
    {
        package.Add(AutoTargets, MsBuildTest.Project("""
              <ItemGroup><Tool Include="a.dll" /></ItemGroup>
              <Target Name="T" BeforeTargets="Build">
                <Exec Command="echo hi" />
                <Exec Command="dotnet %(Tool.FullPath)" />
                <Exec Command="dotnet $(MSBuildThisFileDirectory.Replace('q','q'))x.dll" />
              </Target>
            """));

        var integration = package.Analyze();

        Assert.Equal([false, true, true], integration.File(AutoTargets).Execs.Select(e => e.Unresolved));
        Assert.Equal(2, integration.Pass.UnresolvedLoadedExecs);
        Assert.True(integration.Pass.Complete);
    }

    [Fact]
    public void Analyze_AResolvedExecThatRunsNoPackageFile_IsNotCounted()
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"echo hi\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.False(fact.Unresolved);
        Assert.Empty(fact.Runs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
        Assert.True(integration.Pass.Complete);
    }

    // ---- S8 review round 4: Otherwise, WorkingDirectory, directory changers, PATH, and tool tasks with a ToolPath ----

    /// <summary>
    /// R4-3: target batching over two items re-runs one self-appending definition. Each batch starts from X's value before
    /// the target, so X is <c>a</c> both times and the command names <c>qaz.dll</c>, never the shipped <c>qaaz.dll</c>
    /// (real MSBuild, dotnet build of this target with Message for Exec, 2026-12-01: "dotnet tools/qaz.dll" twice).
    /// Nothing runs and the Exec is resolved.
    /// </summary>
    [Fact]
    public void Analyze_TargetBatchingOverASelfAppendingDefinition_IsResolved_AndRunsNothing()
    {
        package.Add("tools/qaaz.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<ItemGroup><I Include=\"a;b\" /></ItemGroup>\n<Target Name=\"T\" BeforeTargets=\"Build\" Outputs=\"%(I.Identity)\">\n"
            + "<PropertyGroup><X>$(X)a</X></PropertyGroup>\n<Exec Command=\"dotnet $(MSBuildThisFileDirectory)../tools/q$(X)z.dll\" />\n</Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.False(fact.Unresolved, fact.Command);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>An Otherwise branch's definitions carry Silvergun's own condition text, nested under any enclosing When.</summary>
    [Fact]
    public void Analyze_AnOtherwiseBranch_AddsItsConditionToTheDefinitionsInIt()
    {
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Choose>
                <When Condition="'$(A)' == '1'">
                  <PropertyGroup><RestoreSources>https://a.invalid/</RestoreSources></PropertyGroup>
                </When>
                <Otherwise>
                  <PropertyGroup><RestoreSources>https://b.invalid/</RestoreSources></PropertyGroup>
                  <Choose>
                    <When Condition="'$(B)' == '1'"><PropertyGroup><RestoreConfigFile>c</RestoreConfigFile></PropertyGroup></When>
                    <Otherwise><PropertyGroup><RestoreConfigFile>d</RestoreConfigFile></PropertyGroup></Otherwise>
                  </Choose>
                </Otherwise>
              </Choose>
            """));

        var properties = package.Analyze().File(AutoTargets).Properties;

        Assert.Equal(new[] { new[] { "'$(A)' == '1'" }, [Otherwise] }, properties.Where(p => p.Name == "RestoreSources").Select(p => p.Conditions.ToArray()));
        Assert.Equal(new[] { new[] { Otherwise, "'$(B)' == '1'" }, [Otherwise, Otherwise] },
            properties.Where(p => p.Name == "RestoreConfigFile").Select(p => p.Conditions.ToArray()));
    }

    /// <summary>
    /// A tool task without ToolExe runs <c>ToolPath/&lt;TaskName&gt;.exe</c> (or its <c>.dll</c>); the exec fact's command
    /// says so. Review round 5 changed the command from the <c>.exe</c> alone to both, joined by <c>&amp;</c>, and added
    /// <see cref="MsBuildExecFact.Task"/>.
    /// </summary>
    [Fact]
    public void Analyze_AToolPathWithoutToolExe_RunsTheTaskNamesExe()
    {
        var exe = package.Add("tools/Csc.exe", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Csc ToolPath=\"$(MSBuildThisFileDirectory)../tools/\" Sources=\"a.cs\" /></Target>"));

        var fact = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal("\"$(MSBuildThisFileDirectory)../tools/Csc.exe\" & \"$(MSBuildThisFileDirectory)../tools/Csc.dll\"", fact.Command);
        Assert.Equal("T", fact.Target);
        Assert.Equal("Csc", fact.Task);
        Assert.Equal([exe], fact.Runs);
    }

    /// <summary>Review round 5: an apphost-less tool, <c>ToolPath/&lt;TaskName&gt;.dll</c>, is run too.</summary>
    [Fact]
    public void Analyze_AToolPathWithoutToolExe_RunsTheTaskNamesDll()
    {
        var dll = package.Add("tools/Csc.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Csc ToolPath=\"$(MSBuildThisFileDirectory)../tools\" Sources=\"a.cs\" /></Target>"));

        Assert.Equal([dll], Assert.Single(package.Analyze().File(AutoTargets).Execs).Runs);
    }

    /// <summary>
    /// Review round 5: the command of a tool task is Silvergun's own text of every program it may run: ToolPath/ToolExe,
    /// ToolExe alone (a rooted one wins over ToolPath), and the task's name under ToolPath; a subset when one is missing.
    /// </summary>
    [Theory]
    [InlineData("ToolPath=\"p\" ToolExe=\"t.exe\"", "\"p/t.exe\" & \"t.exe\" & \"p/Csc.exe\" & \"p/Csc.dll\"")]
    [InlineData("ToolPath=\"p/\" ToolExe=\"t.exe\"", "\"p/t.exe\" & \"t.exe\" & \"p/Csc.exe\" & \"p/Csc.dll\"")]
    [InlineData("ToolPath=\"p\"", "\"p/Csc.exe\" & \"p/Csc.dll\"")]
    [InlineData("ToolExe=\"t.exe\"", "\"t.exe\"")]
    [InlineData("ToolPath=\"\" ToolExe=\"t.exe\"", "\"t.exe\"")]
    public void Analyze_AToolTask_CommandNamesEveryProgramItMayRun(string attributes, string command)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Csc {attributes} Sources=\"a.cs\" /></Target>"));

        var fact = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal(command, fact.Command);
        Assert.Equal("Csc", fact.Task);
    }

    /// <summary>R5-2: a rooted ToolExe into the package runs with no ToolPath; the exec fact names its task.</summary>
    [Fact]
    public void Analyze_ARootedToolExeWithoutAToolPath_RunsIt_AndNamesTheTask()
    {
        var script = package.Add("tools/run.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Csc ToolExe=\"$(MSBuildThisFileDirectory)../tools/run.cmd\" Sources=\"a.cs\" /></Target>"));

        var fact = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal("Csc", fact.Task);
        Assert.Equal("T", fact.Target);
        Assert.Equal("\"$(MSBuildThisFileDirectory)../tools/run.cmd\"", fact.Command);
        Assert.Equal([script], fact.Runs);
    }

    /// <summary>An Exec is no tool task: its Task is null.</summary>
    [Fact]
    public void Analyze_AnExec_HasNoTask() => Assert.Null(Exec("echo hi").Task);

    /// <summary>
    /// R5-3: the SDK's own tool tasks read <c>&lt;Tool&gt;ToolPath</c>/<c>&lt;Tool&gt;ToolExe</c> properties: one exec fact
    /// per tool per file, at the first such property's line, its Task the tool and its command over both properties.
    /// </summary>
    [Fact]
    public void Analyze_TheToolPathProperties_AreOneExecFactPerToolPerFile()
    {
        var csc = package.Add("tools/csc.exe", "MZ");
        var vbc = package.Add("tools/vbc.exe", "MZ");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project("""
              <PropertyGroup>
                <CscToolPath>$(MSBuildThisFileDirectory)../tools</CscToolPath>
                <CscToolExe>csc.exe</CscToolExe>
                <VbcToolPath>$(MSBuildThisFileDirectory)../tools</VbcToolPath>
                <VbcToolExe>vbc.exe</VbcToolExe>
              </PropertyGroup>
            """));

        var file = package.Analyze().File("build/Acme.Tool.props");

        Assert.Equal(["Csc", "Vbc"], file.Execs.Select(e => e.Task));
        Assert.Equal("\"$(CscToolPath)/$(CscToolExe)\" & \"$(CscToolExe)\" & \"$(CscToolPath)/Csc.exe\" & \"$(CscToolPath)/Csc.dll\"", file.Execs[0].Command);
        Assert.Equal(3, file.Execs[0].Line);
        Assert.Equal(5, file.Execs[1].Line);
        Assert.Contains(csc, file.Execs[0].Runs);
        Assert.Contains(vbc, file.Execs[1].Runs);
        Assert.DoesNotContain(vbc, file.Execs[0].Runs);
    }

    /// <summary>Each tool the round names has its properties read (Csc, Vbc, Fsc, Al, ResGen, SGen), in any case.</summary>
    [Theory]
    [InlineData("CscToolExe", "Csc")]
    [InlineData("VbcToolPath", "Vbc")]
    [InlineData("FscToolExe", "Fsc")]
    [InlineData("AlToolExe", "Al")]
    [InlineData("ResGenToolPath", "ResGen")]
    [InlineData("SGenToolExe", "SGen")]
    [InlineData("csctoolexe", "Csc")]
    public void Analyze_EachToolPathProperty_IsAnExecFactOfItsTool(string property, string tool)
    {
        package.Add("build/Acme.Tool.props", MsBuildTest.Project($"<PropertyGroup><{property}>x</{property}></PropertyGroup>"));

        Assert.Equal(tool, Assert.Single(package.Analyze().File("build/Acme.Tool.props").Execs).Task, ignoreCase: true);
    }

    /// <summary>Not every property ending in ToolExe is one: an unknown tool's is none.</summary>
    // Review round 6 (C2) moved the MSBuild task's Properties="CscToolExe=…" row out of this theory into
    // Analyze_AnMsBuildPropertiesEntryChoosingAnSdkTool_IsAnExecFactOfThatTool below: it is now an exec fact.
    [Theory]
    [InlineData("<PropertyGroup><MyToolExe>$(MSBuildThisFileDirectory)../tools/run.cmd</MyToolExe></PropertyGroup>")]
    public void Analyze_APropertyThatChoosesNoSdkTool_IsNoExecFact(string body)
    {
        package.Add("tools/run.cmd", "echo");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project(body));

        Assert.Empty(package.Analyze().File("build/Acme.Tool.props").Execs);
    }

    /// <summary>
    /// Review round 6 (C2): an MSBuild task's Properties entry counts in the tool-property scan, since the build it calls is
    /// usually the consumer's own: <c>CscToolExe=…run.cmd</c> is a Csc exec fact that runs the package's script.
    /// </summary>
    [Fact]
    public void Analyze_AnMsBuildPropertiesEntryChoosingAnSdkTool_IsAnExecFactOfThatTool()
    {
        var script = package.Add("tools/run.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><MSBuild Projects=\"a.proj\" Properties=\"CscToolExe=$(MSBuildThisFileDirectory)../tools/run.cmd\" /></Target>"));

        var fact = Assert.Single(package.Analyze().File(Props).Execs);

        Assert.Equal("Csc", fact.Task);
        Assert.Equal("T", fact.Target);
        Assert.Equal([script], fact.Runs);
    }

    /// <summary>
    /// R6-11: a target re-runs the project through the MSBuild task with CscToolPath/CscToolExe global properties into the
    /// package: one Csc exec fact, at the task's line, that runs tools/m.cmd.
    /// </summary>
    [Fact]
    public void Analyze_AnMsBuildCallSettingCscToolPathAndCscToolExe_IsACscExecThatRunsThePackagesScript()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<Target Name=\"R6Inner\" AfterTargets=\"Build\" Condition=\"'$(R6Inner)' == ''\">"
            + "<MSBuild Projects=\"$(MSBuildProjectFullPath)\" Targets=\"Rebuild\" Properties=\"R6Inner=1;CscToolPath=$(MSBuildThisFileDirectory)..\\tools;CscToolExe=m.cmd\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(Props).Execs);
        Assert.Equal("Csc", fact.Task);
        Assert.Equal("R6Inner", fact.Target);
        Assert.Equal(2, fact.Line);
        Assert.Equal([script], fact.Runs);
    }

    /// <summary>The namespaced form runs as its last name: <c>Microsoft.Build.Tasks.Csc</c> runs <c>Csc.exe</c>.</summary>
    [Fact]
    public void Analyze_ANamespacedToolTaskWithAToolPath_RunsItsLastNamesExe()
    {
        var exe = package.Add("tools/Vbc.exe", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Microsoft.Build.Tasks.Vbc ToolPath=\"$(MSBuildThisFileDirectory)../tools\" /></Target>"));

        Assert.Equal([exe], Assert.Single(package.Analyze().File(AutoTargets).Execs).Runs);
    }

    /// <summary>A ToolPath outside the package (MSBuild's own tools) is an exec fact that runs nothing and is resolved, so not counted.</summary>
    [Fact]
    public void Analyze_AToolPathOutsideThePackage_IsAResolvedExecFact_ThatRunsNothing_AndIsNotCounted()
    {
        package.Add("tools/Csc.exe", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Csc ToolPath=\"$(MSBuildToolsPath)\" Sources=\"a.cs\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.False(fact.Unresolved, fact.Command);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>A task with neither ToolPath nor ToolExe (or both empty) is no exec fact.</summary>
    // Review round 5 (rule change: ToolPath OR ToolExe makes a tool-task exec) moved the ToolExe-only rows out of this theory
    // into Analyze_ATaskWithOnlyAToolExe_IsAnExecFact below, and renamed it (was ..._ATaskWithoutAToolPath_...).
    [Theory]
    [InlineData("<Csc Sources=\"a.cs\" />")]
    [InlineData("<Csc ToolPath=\"\" ToolExe=\"\" Sources=\"a.cs\" />")]
    [InlineData("<Message Text=\"$(MSBuildThisFileDirectory)../tools/run.dll\" />")]
    public void Analyze_ATaskWithoutAToolPathOrToolExe_IsNoExecFact(string task)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\">{task}</Target>"));

        Assert.Empty(package.Analyze().File(AutoTargets).Execs);
    }

    /// <summary>
    /// Review round 5: a ToolExe alone makes a task an exec fact (the rule does not ask whether the task is a ToolTask, so
    /// <c>Message</c> counts too). A relative ToolExe is the project's, not the package's: nothing runs and it is resolved.
    /// </summary>
    [Theory]
    [InlineData("<Csc ToolPath=\"\" ToolExe=\"run.dll\" Sources=\"a.cs\" />", "Csc")]
    [InlineData("<Message Text=\"$(MSBuildThisFileDirectory)../tools/run.dll\" ToolExe=\"run.dll\" />", "Message")]
    public void Analyze_ATaskWithOnlyAToolExe_IsAnExecFact(string task, string name)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\">{task}</Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Equal(name, fact.Task);
        Assert.Equal("\"run.dll\"", fact.Command);
        Assert.Empty(fact.Runs);
        Assert.False(fact.Unresolved);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>A benign WorkingDirectory (the project's, MSBuild's) with no package file under it changes nothing.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)", "dotnet build")]
    [InlineData("$(MSBuildProjectDirectory)", "dotnet run.dll")]
    [InlineData("$(MSBuildThisFileDirectory)../tools", "dotnet missing.dll")]
    public void Analyze_AWorkingDirectoryWithoutThePackagesFile_RunsNothing_AndStaysResolved(string workingDirectory, string command)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec WorkingDirectory=\"{workingDirectory}\" Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.False(fact.Unresolved, fact.Command);
        Assert.Equal(workingDirectory, fact.WorkingDirectory);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>An anchored run is not doubled by the WorkingDirectory lookup: one run, once.</summary>
    [Fact]
    public void Analyze_AnAnchoredRunUnderAWorkingDirectory_IsRunOnce()
    {
        var dll = package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec WorkingDirectory=\"$(MSBuildThisFileDirectory)../tools\" "
            + "Command=\"dotnet $(MSBuildThisFileDirectory)../tools/run.dll\" /></Target>"));

        Assert.Equal([dll], Assert.Single(package.Analyze().File(AutoTargets).Execs).Runs);
    }

    /// <summary>A WorkingDirectory Silvergun cannot expand could be the package's: the Exec is unresolved and counted.</summary>
    [Fact]
    public void Analyze_AnUnresolvedWorkingDirectory_LeavesTheExecUnresolvedAndCounted()
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec WorkingDirectory=\"$(SomethingUnknown)\" Command=\"dotnet run.dll\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.True(fact.Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>Each command that changes the directory (any case) leaves a later relative program unplaced: unresolved, counted.</summary>
    [Theory]
    [InlineData("cd tools &amp;&amp; dotnet run.dll")]
    [InlineData("CD /D tools &amp;&amp; dotnet run.dll")]
    [InlineData("chdir tools &amp; dotnet run.dll")]
    [InlineData("pushd tools &amp;&amp; dotnet run.dll &amp;&amp; popd")]
    [InlineData("Set-Location tools; dotnet run.dll")]
    [InlineData("Push-Location tools; dotnet run.dll")]
    [InlineData("sl tools; dotnet run.dll")]
    // Review round 5: a changer run together with its argument, start /D, and a PATH set in the command itself (any case).
    [InlineData("cd/d tools &amp;&amp; dotnet run.dll")]
    [InlineData("cd.. &amp;&amp; dotnet run.dll")]
    [InlineData("start &quot;&quot; /D tools run.cmd")]
    [InlineData("START /D tools run.cmd")]
    [InlineData("set PATH=tools;%PATH%&amp;&amp; run")]
    [InlineData("set path=tools;%path%&amp;&amp; run")]
    [InlineData("PATH=tools:$PATH run")]
    public void Analyze_ACommandThatChangesDirectory_IsUnresolvedAndCounted(string command)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.True(fact.Unresolved, fact.Command);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// Review round 5: a changer run together with a quoted argument. MsBuildAnalysis.MovesDirectory's own comment names
    /// <c>pushd"…"</c> as caught, but the words it is given have their quotes removed (MsBuildExpander.Commands), so it reads
    /// <c>pushdtools</c>, which is no changer, and the Exec stays resolved. Fails against the current src (reported).
    /// </summary>
    [Theory]
    [InlineData("pushd&quot;tools&quot; &amp;&amp; dotnet run.dll")]
    [InlineData("cd&quot;tools&quot; &amp;&amp; dotnet run.dll")]
    public void Analyze_AChangerRunTogetherWithAQuotedArgument_IsUnresolvedAndCounted(string command)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.True(fact.Unresolved, fact.Command);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>The control: <c>cd</c> as an argument, or a word that only starts like one, changes no directory.</summary>
    [Theory]
    [InlineData("echo cd")]
    [InlineData("cdk deploy")]
    [InlineData("dotnet slnx.dll")]
    // Review round 5: a word that only starts like one is no changer (letters, digits, '-' and '_' continue it).
    [InlineData("startup.exe")]
    [InlineData("cd_tool.exe")]
    [InlineData("sl-x.exe")]
    [InlineData("echo hi")]
    public void Analyze_ADirectoryChangerThatIsNotTheProgram_LeavesTheExecResolved(string command)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));

        Assert.False(Assert.Single(package.Analyze().File(AutoTargets).Execs).Unresolved);
    }

    /// <summary>EnvironmentVariables that set PATH (any case) leave a bare program unplaced; other variables do not.</summary>
    [Theory]
    [InlineData("PATH=$(MSBuildThisFileDirectory)../tools", true)]
    [InlineData("A=1;Path=$(MSBuildThisFileDirectory)../tools", true)]
    [InlineData("FOO=bar", false)]
    // Review round 6 (W1): a literal PATH, and a value Silvergun cannot expand, could place the program; DOTNET_HOST_PATH is no PATH.
    [InlineData("PATH=x", true)]
    [InlineData("$(SomethingUnknown)", true)]
    [InlineData("DOTNET_HOST_PATH=x", false)]
    public void Analyze_EnvironmentVariablesSettingPath_LeaveTheExecUnresolved(string environment, bool unresolved)
    {
        package.Add("tools/run.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec EnvironmentVariables=\"{environment}\" Command=\"run.cmd\" /></Target>"));

        var integration = package.Analyze();

        var fact = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Empty(fact.Runs);
        Assert.Equal(unresolved, fact.Unresolved);
        Assert.Equal(unresolved ? 1 : 0, integration.Pass.UnresolvedLoadedExecs);
    }

    // ---- S8 review round 5 (C3): a property the SDK imports, or one naming a package .props/.targets, is an import edge ----

    /// <summary>
    /// R5-1: CustomAfterMicrosoftCommonTargets in the auto-imported props names tools/x.targets: an import fact on the props,
    /// its ViaProperty the property and its Project the raw value, and x.targets reads as imported.
    /// </summary>
    [Fact]
    public void Analyze_AnSdkImportHookProperty_IsAnImportEdge_AndLoadsTheFile()
    {
        var targets = package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"echo hi\" /></Target>"));
        package.Add(Props, MsBuildTest.Project("<PropertyGroup>\n<CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/x.targets</CustomAfterMicrosoftCommonTargets>\n</PropertyGroup>"));

        var integration = AnalyzeInOrder(Props, "tools/x.targets");

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Equal("$(MSBuildThisFileDirectory)../tools/x.targets", import.Project);
        Assert.Null(import.Sdk);
        Assert.Equal(3, import.Line);
        Assert.Equal([targets], import.PackageFiles);
        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/x.targets").Load);
    }

    /// <summary>Every hook the round names, in any case, and any property whose value names a package .props/.targets.</summary>
    [Theory]
    [InlineData("CustomBeforeMicrosoftCommonProps", "x.props")]
    [InlineData("CustomAfterMicrosoftCommonProps", "x.props")]
    [InlineData("CustomBeforeMicrosoftCommonTargets", "x.targets")]
    [InlineData("CustomAfterMicrosoftCommonCrossTargetingTargets", "x.targets")]
    [InlineData("CustomAfterMicrosoftCSharpTargets", "x.targets")]
    [InlineData("CustomBeforeMicrosoftVisualBasicTargets", "x.targets")]
    [InlineData("CSharpCoreTargetsPath", "x.targets")]
    [InlineData("VisualBasicCoreTargetsPath", "x.targets")]
    [InlineData("LanguageTargets", "x.targets")]
    [InlineData("csharpcoretargetspath", "x.targets")]
    [InlineData("CSharpDesignTimeTargetsPath", "x.targets")]           // review round 6 (C1): added to the hooks
    [InlineData("VisualBasicDesignTimeTargetsPath", "x.targets")]
    [InlineData("AcmeExtraTargets", "x.targets")]     // no hook: the value names a package .targets
    [InlineData("AcmeExtraProps", "x.props")]         // no hook: the value names a package .props
    public void Analyze_AnImportProperty_NamingAPackageBuildFile_IsAnImportEdge(string property, string file)
    {
        package.Add("tools/" + file, MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project($"<PropertyGroup><{property}>$(MSBuildThisFileDirectory)../tools/{file}</{property}></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props, "tools/" + file);

        Assert.Equal(property, Assert.Single(integration.File(Props).Imports).ViaProperty);
        Assert.NotEqual(MsBuildLoad.None, integration.File("tools/" + file).Load);
    }

    /// <summary>
    /// No edge when the value names no package file it can import: the SDK's own .targets, a project-relative one, one the
    /// package does not ship, or (for an unlisted property, read only because its value mentions .targets) a package file
    /// that is no .targets/.props. Nothing loads the package file.
    /// </summary>
    // Review round 6 (C1) moved the CustomAfterMicrosoftCommonTargets → tools/run.dll row out of this theory into
    // Analyze_AnImportHookNamingANonXmlPackageFile_IsAnEdge_ThatReadsItAsNotParsed below: a listed hook takes any file.
    [Theory]
    [InlineData("CSharpCoreTargetsPath", "$(MSBuildToolsPath)/Microsoft.CSharp.Core.targets")]
    [InlineData("CustomAfterMicrosoftCommonTargets", "$(MSBuildProjectDirectory)/x.targets")]
    [InlineData("AcmeExtraTargets", "$(MSBuildProjectDirectory)/x.targets")]
    [InlineData("CustomAfterMicrosoftCommonTargets", "$(MSBuildThisFileDirectory)../tools/missing.targets")]
    [InlineData("AcmeExtraTargets", "$(MSBuildThisFileDirectory)../tools/run.targets.dll")]
    public void Analyze_AnImportPropertyNamingNoPackageBuildFile_IsNoImportEdge(string property, string value)
    {
        package.Add("tools/run.dll", "MZ");
        package.Add("tools/run.targets.dll", "MZ");
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(Props, MsBuildTest.Project($"<PropertyGroup><{property}>{value}</{property}></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props, "tools/x.targets");

        Assert.Empty(integration.File(Props).Imports);
        Assert.Equal(MsBuildLoad.None, integration.File("tools/x.targets").Load);
        Assert.DoesNotContain(integration.Files, f => f.Name.EndsWith(".dll", StringComparison.Ordinal));
    }

    /// <summary>
    /// Review round 6 (C1): a listed hook takes any package file, as an Import does; the file is read like any other import,
    /// and a .dll is no XML, so it is NotParsed and the pass is incomplete (MSBuild would fail on it, not skip it).
    /// </summary>
    [Fact]
    public void Analyze_AnImportHookNamingANonXmlPackageFile_IsAnEdge_ThatReadsItAsNotParsed()
    {
        var dll = package.Add("tools/run.dll", "MZ");
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/run.dll</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));

        var integration = AnalyzeInOrder(Props);

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.Equal([dll], import.PackageFiles);
        var file = integration.File("tools/run.dll");
        Assert.Equal(MsBuildFileStatus.NotParsed, file.Status);
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal(1, integration.Pass.NotParsed);
        Assert.False(integration.Pass.Complete);
    }

    /// <summary>
    /// Review round 6 (C2) flipped this (was ..._IsNoImportEdge, x.targets not loaded): an MSBuild task's Properties= entry
    /// counts in the hook scan, since the build it calls is usually the consumer's own. x.targets is imported and its Exec runs.
    /// </summary>
    [Fact]
    public void Analyze_AnMsBuildPropertiesEntryNamingAPackageTargets_IsAnImportEdge_AndLoadsTheFile()
    {
        package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"dotnet $(MSBuildThisFileDirectory)run.dll\" /></Target>"));
        var dll = package.Add("tools/run.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"Go\" BeforeTargets=\"Build\"><MSBuild Projects=\"a.proj\" "
            + "Properties=\"CustomAfterMicrosoftCommonTargets=$(MSBuildThisFileDirectory)../tools/x.targets\" /></Target>"));

        var integration = AnalyzeInOrder(AutoTargets, "tools/x.targets");

        // Since review round 16 (C1) the task's Projects is an import of its own (ViaTask), beside the Properties hook.
        var imports = integration.File(AutoTargets).Imports;
        Assert.Equal(2, imports.Count);
        var import = Assert.Single(imports, i => i.ViaProperty is not null);
        Assert.Equal("CustomAfterMicrosoftCommonTargets", import.ViaProperty);
        Assert.False(import.ViaTask);
        Assert.Contains(imports, i => i.ViaTask && i.Project == "a.proj");
        // Since review round 20 only the calling project itself or an exact item reference is the consumer's, so the relative
        // a.proj counts (1; round 16 pinned 0, reading it as the consumer's); x.targets is the package's own.
        Assert.Equal(1, integration.Pass.UnresolvedLoadedImports);
        var file = integration.File("tools/x.targets");
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([dll], Assert.Single(file.Execs).Runs);
    }

    /// <summary>An Import element is no property edge: its ViaProperty is null.</summary>
    [Fact]
    public void Analyze_AnImportElement_HasNoViaProperty()
    {
        package.Add("build/inner.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)inner.targets\" />"));

        Assert.Null(Assert.Single(package.Analyze().File(AutoTargets).Imports).ViaProperty);
    }

    /// <summary>
    /// The import edge is what makes the R5-1 Exec a finding: the same x.targets with no property naming it is loaded by no
    /// build, so its Exec's run does not count as loaded.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Analyze_AnExecInAFileOnlyAnImportPropertyLoads_IsLoaded_OnlyThroughTheProperty(bool hooked)
    {
        var script = package.Add("tools/run.cmd", "echo");
        package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)run.cmd&quot;\" /></Target>"));
        package.Add(Props, MsBuildTest.Project(hooked
            ? "<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/x.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>"
            : "<PropertyGroup><Unrelated>1</Unrelated></PropertyGroup>"));

        var file = AnalyzeInOrder(Props, "tools/x.targets").File("tools/x.targets");

        Assert.Equal([script], Assert.Single(file.Execs).Runs);
        Assert.Equal(hooked ? MsBuildLoad.Imported : MsBuildLoad.None, file.Load);
    }

    // ---- S8 review round 6: imports of any file, PATH set in the command, every word under the working directory, PATHEXT ----

    /// <summary>R6-1: an Import of a package .xml file reads it in a later round: it is Parsed, Imported, and its Exec runs tools/m.cmd.</summary>
    [Fact]
    public void Analyze_AnImportOfAPackageXmlFile_ReadsIt_AndItsExecRunsThePackagesScript()
    {
        var script = package.Add("tools/m.cmd", "echo");
        var xml = package.Add("tools/x.xml", MsBuildTest.Project("<Target Name=\"X\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)m.cmd&quot;\" /></Target>"));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />"));

        var integration = package.Analyze();

        Assert.Equal([xml], Assert.Single(integration.File(Props).Imports).PackageFiles);
        var file = integration.File("tools/x.xml");
        Assert.Equal(MsBuildFileStatus.Parsed, file.Status);
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([script], Assert.Single(file.Execs).Runs);
        Assert.True(integration.Pass.Complete);
    }

    /// <summary>R6-3: CSharpDesignTimeTargetsPath naming tools/d.xml is an import edge; d.xml is read and its Exec runs tools/m.cmd.</summary>
    [Fact]
    public void Analyze_CSharpDesignTimeTargetsPathNamingAPackageXmlFile_IsAnImportEdge_AndReadsIt()
    {
        var script = package.Add("tools/m.cmd", "echo");
        var xml = package.Add("tools/d.xml", MsBuildTest.Project("<Target Name=\"D\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)m.cmd&quot;\" /></Target>"));
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><CSharpDesignTimeTargetsPath>$(MSBuildThisFileDirectory)..\\tools\\d.xml</CSharpDesignTimeTargetsPath></PropertyGroup>"));

        var integration = package.Analyze();

        var import = Assert.Single(integration.File(Props).Imports);
        Assert.Equal("CSharpDesignTimeTargetsPath", import.ViaProperty);
        Assert.Equal([xml], import.PackageFiles);
        var file = integration.File("tools/d.xml");
        Assert.Equal(MsBuildLoad.Imported, file.Load);
        Assert.Equal([script], Assert.Single(file.Execs).Runs);
    }

    /// <summary>
    /// The import rounds: a chain of .xml imports is read hop by hop. Eight hops past the auto-imported props are read
    /// whole (eight rounds); a ninth hop is past the rounds, so it reads as NotParsed and the pass is incomplete.
    /// </summary>
    [Theory]
    [InlineData(3, false)]
    [InlineData(8, false)]
    [InlineData(9, true)]
    [InlineData(12, true)]
    public void Analyze_AChainOfXmlImports_IsReadForEightRounds_AndPastThemIsNotParsed(int hops, bool cut)
    {
        package.Add(Props, MsBuildTest.Project("<Import Project=\"../tools/a1.xml\" />"));
        for (var i = 1; i <= hops; i++)
            package.Add($"tools/a{i}.xml", MsBuildTest.Project(i < hops ? $"<Import Project=\"a{i + 1}.xml\" />" : "<PropertyGroup><Last>1</Last></PropertyGroup>"));

        var integration = package.Analyze();

        // Read whole up to a8; a9 is listed NotParsed; a hop past it is never reached, so never listed.
        var listed = Math.Min(hops, 9);
        Assert.Equal(Enumerable.Range(1, listed).Select(i => $"tools/a{i}.xml"),
            integration.Files.Where(f => f.Name.StartsWith("tools/", StringComparison.Ordinal)).Select(f => f.Name).Order(StringComparer.Ordinal));
        int[] notParsed = cut ? [9] : [];
        Assert.Equal(notParsed, Enumerable.Range(1, listed).Where(i => integration.File($"tools/a{i}.xml").Status != MsBuildFileStatus.Parsed));
        Assert.All(Enumerable.Range(1, listed), i => Assert.Equal(MsBuildLoad.Imported, integration.File($"tools/a{i}.xml").Load));
        Assert.Equal(!cut, integration.Pass.Complete);
        if (cut)
            Assert.Contains("rounds", integration.File("tools/a9.xml").Reason);
    }

    /// <summary>
    /// Each round re-reads every file read so far; its counts are restored first, so a cut counts once however many rounds
    /// there are: one definition past the 32 kept and one write past 256 destinations are 2, with no .xml import or with two hops.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Analyze_ValuesCut_IsNotInflatedByImportRounds(int hops)
    {
        var definitions = string.Concat(Enumerable.Range(0, 33).Select(i => $"<X>{i}</X>"));
        var destinations = string.Join(';', Enumerable.Range(0, 300).Select(i => $"o{i}.txt"));
        package.Add(Props, MsBuildTest.Project($"<PropertyGroup>{definitions}</PropertyGroup>\n<Target Name=\"T\" BeforeTargets=\"Build\"><Copy SourceFiles=\"a\" DestinationFiles=\"{destinations}\" /></Target>"
            + (hops > 0 ? "\n<Import Project=\"../tools/a1.xml\" />" : "")));
        for (var i = 1; i <= hops; i++)
            package.Add($"tools/a{i}.xml", MsBuildTest.Project(i < hops ? $"<Import Project=\"a{i + 1}.xml\" />" : ""));

        var integration = package.Analyze();

        Assert.Equal(1 + hops, integration.Pass.Parsed);
        Assert.Equal(2, integration.Pass.ValuesCut);
    }

    /// <summary>
    /// A command that sets PATH or the directory, so a bare program cannot be placed: unresolved and counted. R6-4 (cmd's
    /// <c>path</c> built-in), R6-5 (<c>set PA^TH=</c>), and PATH set by PowerShell or sh. tools/m.cmd is shipped, unnamed.
    /// </summary>
    [Theory]
    [InlineData("path $(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; m path")]
    [InlineData("PATH $(MSBuildThisFileDirectory)..\\tools&amp;&amp; m")]
    [InlineData("set PA^TH=$(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; m caret")]
    [InlineData("pu^shd&quot;$(MSBuildThisFileDirectory)..\\tools&quot; &amp;&amp; m")]
    [InlineData("powershell -Command $env:PATH += ';$(MSBuildThisFileDirectory)..\\tools'; m")]
    [InlineData("powershell -Command $env:Path='$(MSBuildThisFileDirectory)..\\tools'; m")]
    [InlineData("powershell -Command $env:PATH = 'x'; m")]
    [InlineData("export PATH=$(MSBuildThisFileDirectory)../tools:$PATH; m")]
    [InlineData("PATH+=:x m")]
    public void Analyze_ACommandThatSetsPath_IsUnresolvedAndCounted(string command) => AssertUnresolvedAndCounted(command);

    /// <summary>
    /// The same PATH and directory changes inside a wrapper's quoted script (<c>powershell -Command "…"</c>, <c>cmd /c "…"</c>,
    /// <c>sh -c "…"</c>), which run them as written. The script is one quoted word to MsBuildExpander.Words, so neither
    /// pathSetter nor the changers see it and the Exec stays resolved. Fails against the current src (reported, round 6).
    /// </summary>
    [Theory]
    [InlineData("powershell -Command &quot;$env:PATH += ';$(MSBuildThisFileDirectory)..\\tools'; m&quot;")]
    [InlineData("powershell -Command &quot;$env:PATH = 'x'; m&quot;")]
    [InlineData("cmd /c &quot;set PATH=$(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; m&quot;")]
    [InlineData("cmd /c &quot;cd /d $(MSBuildThisFileDirectory)..\\tools&amp;&amp; m&quot;")]
    [InlineData("sh -c &quot;PATH=$(MSBuildThisFileDirectory)../tools:$PATH m&quot;")]
    public void Analyze_APathSetInsideAWrappersQuotedScript_IsUnresolvedAndCounted(string command) => AssertUnresolvedAndCounted(command);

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

    /// <summary>
    /// R6-12/12b (W1), the controls: a word that only contains PATH, an argument named path, or an environment variable
    /// whose name ends in PATH sets no PATH; the Exec stays resolved and is not counted.
    /// </summary>
    [Theory]
    [InlineData("", "dotnet build x.csproj -p:OutputPath=bin")]
    [InlineData("", "dotnet build x.csproj /p:BaseOutputPath=bin")]
    [InlineData("", "set MYPATH=x&amp;&amp; git status")]
    [InlineData("", "echo path")]
    [InlineData("DOTNET_HOST_PATH=x", "git status")]
    [InlineData("MYPATH=x;A=1", "git status")]
    public void Analyze_AWordOrVariableThatOnlyNamesAPath_LeavesTheExecResolved(string environment, string command)
    {
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec EnvironmentVariables=\"{environment}\" Command=\"{command}\" /></Target>"));

        var integration = package.Analyze();

        Assert.False(Assert.Single(integration.File(AutoTargets).Execs).Unresolved, command);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// Review round 6 (C3): every relative word is looked up under the WorkingDirectory, not only the program: R6-6's
    /// <c>cmd /c .\m.cmd</c>, a wrapper's argument, and (with PATHEXT) an extensionless one.
    /// </summary>
    [Theory]
    [InlineData("cmd /c .\\m.cmd wdcmd")]
    [InlineData("cmd /c m.cmd")]
    [InlineData("call &quot;m.cmd&quot;")]
    [InlineData("cmd /c m")]
    public void Analyze_ARelativeWordUnderAPackageWorkingDirectory_RunsThePackagesFile(string command)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec WorkingDirectory=\"$(MSBuildThisFileDirectory)..\\tools\" Command=\"{command}\" /></Target>"));

        var fact = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Equal([script], fact.Runs);
        Assert.False(fact.Unresolved, fact.Command);
    }

    /// <summary>R6-8: a program named without its extension runs the package file Windows finds with a PATHEXT extension.</summary>
    [Theory]
    [InlineData("tools/m.cmd")]
    [InlineData("tools/m.exe")]
    [InlineData("tools/m.bat")]
    [InlineData("tools/m.js")]
    [InlineData("tools/m.msc")]
    public void Analyze_AnExtensionlessProgram_RunsThePackageFileWithAPathExtExtension(string shipped)
    {
        var file = package.Add(shipped, "echo");

        var exec = Exec("&quot;$(MSBuildThisFileDirectory)..\\tools\\m&quot; noext");

        Assert.Equal([file], exec.Runs);
        Assert.Equal([file], exec.PackageFiles);
    }

    /// <summary>An exact match wins: with tools/m and tools/m.cmd both shipped, the extensionless program runs tools/m only.</summary>
    [Fact]
    public void Analyze_AnExtensionlessProgram_WithAnExactMatch_RunsOnlyThatFile()
    {
        var exact = package.Add("tools/m", "echo");
        package.Add("tools/m.cmd", "echo");

        Assert.Equal([exact], Exec("&quot;$(MSBuildThisFileDirectory)../tools/m&quot;").Runs);
    }

    /// <summary>An extension outside PATHEXT (.ps1, .dll) is not tried: nothing runs.</summary>
    [Theory]
    [InlineData("tools/m.ps1")]
    [InlineData("tools/m.dll")]
    [InlineData("tools/m.txt")]
    public void Analyze_AnExtensionlessProgram_DoesNotRunAFileWithAnExtensionOutsidePathExt(string shipped)
    {
        package.Add(shipped, "echo");

        Assert.Empty(Exec("&quot;$(MSBuildThisFileDirectory)../tools/m&quot;").Runs);
    }

    /// <summary>R6-8's control: PATHEXT is for programs only, so an Import of an extensionless path never reaches tools/m.cmd.</summary>
    [Fact]
    public void Analyze_AnImportOfAnExtensionlessPath_DoesNotReachAPathExtFile()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/m\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(Props).Imports).PackageFiles);
        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/m.cmd");
        Assert.True(integration.Pass.Complete);
    }

    /// <summary>The hook's control: a hook naming an extensionless path does not reach tools/m.cmd either.</summary>
    [Fact]
    public void Analyze_AnImportHookNamingAnExtensionlessPath_DoesNotReachAPathExtFile()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(Props, MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/m</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));

        var integration = package.Analyze();

        Assert.Empty(integration.File(Props).Imports);
        Assert.DoesNotContain(integration.Files, f => f.Name == "tools/m.cmd");
    }

    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    // MsBuildAnalysis over the package's build files in the order given, not the file system's.
    private MsBuildIntegration AnalyzeInOrder(params string[] buildFiles) =>
        MsBuildAnalysis.Analyze(package.Id, package.Root, [.. buildFiles.Select(f => new PackageScript(f, package.Full(f), PackageItemRole.Build))],
            Directory.EnumerateFiles(package.Root, "*", SearchOption.AllDirectories).ToList(), packageVersion: package.Version);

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
    private const string Props = "build/Acme.Tool.props";
    // How an Otherwise branch's condition reads in the facts (review round 4): Silvergun's words, pinned as rows show them.
    private const string Otherwise = "(Otherwise: none of the When conditions above)";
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
                <Exec Command="echo hi" />
                <Exec Command="copy &quot;$(MSBuildProjectDirectory)/X.dll&quot; out" />
              </Target>
            """));

        Assert.Empty(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));
    }

    // Review round 5 (rule change) split this out of the test above, where a copy that only named the package's X.dll was
    // no link: a named package file now counts as run, so the copy is a link, and it gates when loaded.
    [Fact]
    public void Of_AnExecThatOnlyNamesAPackageFile_IsALink_ThatGates()
    {
        var dll = package.Add(ToolDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" AfterTargets="Build">
                <Exec Command="copy &quot;$(MSBuildThisFileDirectory)../lib/net10.0/X.dll&quot; out" />
                <Exec Command="echo hi" />
              </Target>
            """));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));

        Assert.Equal(dll, Assert.Single(link.Runs).FullPath);
        Assert.True(link.Loaded);
        Assert.True(link.Gates);
    }

    /// <summary>R5-3's shape as a link: the CscToolExe property makes the SDK's Csc run the package's script, which gates.</summary>
    [Fact]
    public void Gates_ACscToolExePropertyIntoThePackage_IsALink_ThatGates()
    {
        package.Add("tools/run.cmd", "@echo off\n");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project("<PropertyGroup><CscToolExe>$(MSBuildThisFileDirectory)../tools/run.cmd</CscToolExe></PropertyGroup>"));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report()));

        Assert.Equal("Csc", link.Exec.Task);
        Assert.Equal(BuildExecRunStatus.NotAssembly, Assert.Single(link.Runs).Status);
        Assert.True(link.Gates);
    }

    /// <summary>R5-1's shape as a link: an Exec in a file only an SDK import hook loads gates.</summary>
    [Fact]
    public void Gates_AnExecInAFileAnImportHookLoads_Gates()
    {
        package.Add("tools/run.cmd", "@echo off\n");
        package.Add("build/Acme.Tool.props", MsBuildTest.Project("<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/x.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>"));
        package.Add("tools/x.targets", MsBuildTest.Project("<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)run.cmd&quot;\" /></Target>"));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report()));

        Assert.Equal("tools/x.targets", link.File.Name);
        Assert.Equal(MsBuildLoad.Imported, link.File.Load);
        Assert.True(link.Gates);
    }

    // ---- S8 review round 6: the reviewer's real-MSBuild repros (R6-*), each a loaded run of tools/m.cmd that gates ----

    /// <summary>Each R6 shape whose build runs tools/m.cmd: one link, in a loaded file, whose run is the script, and it gates.</summary>
    [Theory]
    [InlineData("R6-1")]
    [InlineData("R6-3")]
    [InlineData("R6-6")]
    [InlineData("R6-8")]
    [InlineData("R6-11")]
    [InlineData("R6-11 hook")]
    public void Gates_TheRound6Repros_EachLinkALoadedRunOfThePackagesScript_ThatGates(string repro)
    {
        var script = package.Add("tools/m.cmd", "echo");
        const string exec = "<Target Name=\"X\" BeforeTargets=\"Build\"><Exec Command=\"&quot;$(MSBuildThisFileDirectory)m.cmd&quot;\" /></Target>";
        string Target(string body) => MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\">{body}</Target>");
        var file = repro switch
        {
            "R6-1" => Add(Props, MsBuildTest.Project("<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />"), ("tools/x.xml", MsBuildTest.Project(exec))),
            "R6-3" => Add(Props, MsBuildTest.Project("<PropertyGroup><CSharpDesignTimeTargetsPath>$(MSBuildThisFileDirectory)..\\tools\\d.xml</CSharpDesignTimeTargetsPath></PropertyGroup>"),
                ("tools/d.xml", MsBuildTest.Project(exec))),
            "R6-6" => Add(AutoTargets, Target("<Exec WorkingDirectory=\"$(MSBuildThisFileDirectory)..\\tools\" Command=\"cmd /c .\\m.cmd wdcmd\" />")),
            "R6-8" => Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\tools\\m&quot; noext\" />")),
            "R6-11" => Add(Props, MsBuildTest.Project("<Target Name=\"R6Inner\" AfterTargets=\"Build\" Condition=\"'$(R6Inner)' == ''\"><MSBuild Projects=\"$(MSBuildProjectFullPath)\" "
                + "Targets=\"Rebuild\" Properties=\"R6Inner=1;CscToolPath=$(MSBuildThisFileDirectory)..\\tools;CscToolExe=m.cmd\" /></Target>")),
            _ => Add(Props, MsBuildTest.Project("<Target Name=\"R6Inner\" AfterTargets=\"Build\"><MSBuild Projects=\"$(MSBuildProjectFullPath)\" Targets=\"Rebuild\" "
                + "Properties=\"CustomAfterMicrosoftCommonTargets=$(MSBuildThisFileDirectory)../tools/x.targets\" /></Target>"), ("tools/x.targets", MsBuildTest.Project(exec))),
        };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report()));

        Assert.Equal(file, link.File.Name);
        Assert.Equal(script, Assert.Single(link.Runs).FullPath);
        Assert.Equal(BuildExecRunStatus.NotAssembly, link.Runs[0].Status);
        Assert.True(link.Loaded);
        Assert.True(link.Gates);
        Assert.Equal(repro == "R6-11" ? "Csc" : null, link.Exec.Task);
    }

    /// <summary>The R6 shapes that only set PATH (R6-4, R6-5) link nothing: the Exec is unresolved and counted instead.</summary>
    [Theory]
    [InlineData("path $(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; m path")]
    [InlineData("set PA^TH=$(MSBuildThisFileDirectory)..\\tools;%PATH%&amp;&amp; m caret")]
    public void Of_TheRound6PathRepros_AreNoLink_AndTheExecIsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project($"<Target Name=\"T\" BeforeTargets=\"Build\"><Exec Command=\"{command}\" /></Target>"));
        var integration = package.Analyze();

        Assert.Empty(BuildExecLinks.Of(integration, Report()));
        Assert.True(Assert.Single(integration.File(AutoTargets).Execs).Unresolved);
        Assert.Equal(1, integration.Pass.UnresolvedLoadedExecs);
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

    #region Methods: gates (task S8 §2, ADR 0040)
    // ADR 0040 round 3 (user decision) flipped probeOnly, nothing, unreachedSink and library from false to true: the gate no
    // longer asks what a run reaches. Any loaded Exec that runs a package file gates; BuildExecRun.Gates and Sinks are gone.
    [Theory]
    [InlineData("sink")]                 // analyzed, complete, reaches a sink
    [InlineData("probeOnly")]            // analyzed, complete, reaches only environmentProbe
    [InlineData("nothing")]              // analyzed, complete, reaches nothing
    [InlineData("unreachedSink")]        // the assembly has a sink, but Main does not reach it
    [InlineData("library")]              // analyzed, no entry point
    [InlineData("notAnalyzed")]
    [InlineData("native")]
    [InlineData("cut")]
    [InlineData("unread")]
    public void Gates_ALoadedRunOfAnyStatus_Gates(string kind)
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var entry = new OwnMethod("Acme.Program", "Main");
        CapabilityReport Exe(params ApiCallFinding[] findings) => new("X", dll, DateTimeOffset.UnixEpoch, findings, 2, 2, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("Acme.Helper", "Run"), false)],
        };
        var row = kind switch
        {
            "sink" => Row(ToolDll, Exe(Finding("Acme.Helper", "Run", Capability.Network))),
            "probeOnly" => Row(ToolDll, Exe(Finding("Acme.Helper", "Run", Capability.EnvironmentProbe), Finding("Acme.Program", "Main", Capability.EnvironmentProbe))),
            "nothing" => Row(ToolDll, Exe()),
            "unreachedSink" => Row(ToolDll, Exe(Finding("Acme.Dormant", "Payload", Capability.ProcessExecution))),
            "library" => Row(ToolDll, new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [Finding("Acme.Helper", "Run", Capability.Network)], 1, 1, 0, [])),
            "notAnalyzed" or "native" => Row(ToolDll, null, "skipped"),
            "cut" => Row(ToolDll, Exe() with { OwnCallsCut = true }),
            "unread" => Row(ToolDll, Exe() with { UnreadMethods = new HashSet<OwnMethod> { new("Acme.Helper", "Run") } }),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        var report = kind == "native" ? Report(row) with { NativeBinaries = [Native(ToolDll)] } : Report(row);

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), report));

        Assert.True(link.Loaded);
        Assert.Single(link.Runs);
        Assert.True(link.Gates);
    }

    // Round 3 flipped this (was: gates exactly when the capability is one of six sinks, EnvironmentProbe and the rest not).
    [Theory]
    [MemberData(nameof(EveryCapability))]
    public void Gates_ACompleteRunReachingAnyOneCapability_Gates(Capability capability)
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var entry = new OwnMethod("Acme.Program", "Main");
        var report = new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [Finding("Acme.Program", "Main", capability)], 1, 1, 0, []) { EntryPoint = entry };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, report))));

        Assert.Equal(capability, Assert.Single(Assert.Single(link.Runs).Reach!.Findings).Capability);
        Assert.True(link.Gates);
    }

    public static TheoryData<Capability> EveryCapability() => [.. Enum.GetValues<Capability>()];

    // Round 3 flipped this (was Gates_AScriptRun_DoesNotGate): a script is package code run at build time too.
    [Fact]
    public void Gates_AScriptRun_Gates()
    {
        var script = package.Add("tools/run.cmd", "@echo off\n");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/run.cmd&quot;" />
              </Target>
            """));
        var report = Report() with { Scripts = [new PackageScript("tools/run.cmd", script, PackageItemRole.Tools)] };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), report));

        Assert.Equal(BuildExecRunStatus.NotAssembly, Assert.Single(link.Runs).Status);
        Assert.True(link.Gates);
    }

    /// <summary>A file that is neither an assembly nor a script the report lists (a renamed binary) gates too.</summary>
    [Fact]
    public void Gates_ARunOfAFileThatIsNeitherAnAssemblyNorAScript_Gates()
    {
        package.Add("tools/other.bin", "x");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/other.bin&quot;" />
              </Target>
            """));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report()));

        var run = Assert.Single(link.Runs);
        Assert.Equal(BuildExecRunStatus.NotAssembly, run.Status);
        Assert.Null(run.RelativePath);
        Assert.True(link.Gates);
    }

    /// <summary>A file no build loads never gates, whatever it runs: an unseen assembly or a script.</summary>
    [Fact]
    public void Gates_AnExecInAFileNoBuildLoads_DoesNotGate()
    {
        package.Add(ToolDll, "MZ");
        Targets("tools/orphan.targets", ToolDll, "../lib/net10.0/X.dll");

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, null, "skipped"))));

        Assert.False(link.Loaded);
        Assert.Single(link.Runs);
        Assert.False(link.Gates);
    }

    [Fact]
    public void Gates_AScriptRunInAFileNoBuildLoads_DoesNotGate()
    {
        var script = package.Add("tools/run.cmd", "@echo off\n");
        package.Add("tools/orphan.targets", MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="&quot;$(MSBuildThisFileDirectory)run.cmd&quot;" />
              </Target>
            """));
        var report = Report() with { Scripts = [new PackageScript("tools/run.cmd", script, PackageItemRole.Tools)] };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), report));

        Assert.False(link.Loaded);
        Assert.Equal(BuildExecRunStatus.NotAssembly, Assert.Single(link.Runs).Status);
        Assert.False(link.Gates);
    }

    /// <summary>Spec §2: a guard whose value is known (the payload is disabled as shipped) does not lift the gate.</summary>
    [Fact]
    public void Gates_ARunBehindAGuardThatReturnsAsShipped_StillGates()
    {
        var dll = package.Add(ToolDll, "MZ");
        Targets(AutoTargets, ToolDll);
        var entry = new OwnMethod("Acme.Program", "Main");
        var flag = new OwnField("Acme.Defaults", "CollectOnBuild");
        var report = new CapabilityReport("X", dll, DateTimeOffset.UnixEpoch, [Finding("Acme.Collector", "Run", Capability.Network)], 2, 2, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("Acme.Collector", "Run"), false)],
            // At Main's entry, so it settles (task S8 review C4) and its as-shipped effect is known.
            Guards = [new FieldGuard(entry, flag, 1, ReturnsWhenTrue: false) { AtEntry = true }],
            StaticFields = new Dictionary<OwnField, StaticFieldValue> { [flag] = new(FieldValueBasis.NeverWritten, "false", false) },
        };

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row(ToolDll, report))));

        var run = Assert.Single(link.Runs);
        Assert.True(Assert.Single(run.Reach!.Guards).Settles);
        Assert.True(Assert.Single(run.Reach!.Guards).ReturnsAsShipped);
        Assert.True(link.Gates);
    }

    // Round 3 (was Gates_ALinkGates_WhenAnyOfItsRunsDoes, with the quiet run not gating on its own): runs no longer gate
    // one by one; a loaded link with any run gates, here a complete exe that reaches nothing beside an unread one.
    [Fact]
    public void Gates_ALinkWithAQuietRunAndAnUnseenOne_Gates()
    {
        var quiet = package.Add("tools/quiet.dll", "MZ");
        package.Add("tools/skipped.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../tools/quiet.dll&quot; &amp;&amp; dotnet &quot;$(MSBuildThisFileDirectory)../tools/skipped.dll&quot;" />
              </Target>
            """));
        var entry = new OwnMethod("Acme.Program", "Main");
        var report = Report(
            Row("tools/quiet.dll", new CapabilityReport("Q", quiet, DateTimeOffset.UnixEpoch, [], 1, 1, 0, []) { EntryPoint = entry }),
            Row("tools/skipped.dll", null, "skipped"));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), report));

        Assert.Equal([false, true], link.Runs.Select(r => r.Unseen));
        Assert.True(link.Gates);
    }

    [Fact]
    public void Gates_ALinkWhoseOnlyRunIsAQuietCompleteExe_Gates()
    {
        var quiet = package.Add("tools/quiet.dll", "MZ");
        package.Add(AutoTargets, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="CoreCompile">
                <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)../tools/quiet.dll&quot;" />
              </Target>
            """));
        var report = Report(Row("tools/quiet.dll", new CapabilityReport("Q", quiet, DateTimeOffset.UnixEpoch, [], 1, 1, 0, []) { EntryPoint = new OwnMethod("Acme.Program", "Main") }));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), report));

        var run = Assert.Single(link.Runs);
        Assert.False(run.Unseen);
        Assert.Empty(run.Reach!.Findings);
        Assert.True(link.Gates);
    }

    /// <summary>
    /// Review round 4 (R4-5): a tool task with a ToolPath into the package runs ToolPath/ToolExe, a link like an Exec's,
    /// which gates when its file is loaded and does not when nothing loads it (Microsoft.Net.Compilers' shape, ADR 0040).
    /// </summary>
    [Theory]
    [InlineData(AutoTargets, true)]
    [InlineData("tools/orphan.targets", false)]
    public void Gates_AToolTaskWithAToolPathIntoThePackage_IsALink_ThatGatesWhenLoaded(string file, bool loaded)
    {
        var dll = package.Add("tools/run.dll", "MZ");
        package.Add(file, MsBuildTest.Project("""
              <Target Name="T" BeforeTargets="Build">
                <Csc ToolPath="$(MSBuildThisFileDirectory)../tools" ToolExe="run.dll" Sources="a.cs" />
              </Target>
            """.Replace("../tools", file == AutoTargets ? "../tools" : "")));

        var link = Assert.Single(BuildExecLinks.Of(package.Analyze(), Report(Row("tools/run.dll", null, "skipped"))));

        Assert.Equal([dll], link.Exec.Runs);
        Assert.Equal(BuildExecRunStatus.NotAnalyzed, Assert.Single(link.Runs).Status);
        Assert.Equal(loaded, link.Loaded);
        Assert.Equal(loaded, link.Gates);
    }

    // ---- S8 round 3: a command built up over several definitions (Microsoft.Extensions.ApiDescription.Server's shape) ----

    /// <summary>
    /// The benign case that motivated the expander fix (ADR 0040 round 3): a tool command built up over eight definitions of
    /// one property inside one unconditional target, four of them conditional appends. The Exec runs the package's DLL, and
    /// it gates; the pass is incomplete (16 combinations, past the 8 candidates kept), which is expected.
    /// </summary>
    [Fact]
    public void Of_ACommandBuiltUpOverSelfReferencingDefinitions_LinksItsDll_AndGates()
    {
        var dll = package.Add(GetDocumentDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project(ApiDescriptionTarget));
        var entry = new OwnMethod("Acme.GetDocument.Program", "Main");
        var report = Report(Row(GetDocumentDll, new CapabilityReport("GetDocument", dll, DateTimeOffset.UnixEpoch, [Finding("Acme.GetDocument.Program", "Main", Capability.ProcessExecution)], 1, 1, 0, []) { EntryPoint = entry }));
        var integration = package.Analyze();

        var link = Assert.Single(BuildExecLinks.Of(integration, report));

        Assert.Equal([dll], link.Exec.Runs);
        Assert.Equal(BuildExecRunStatus.Analyzed, Assert.Single(link.Runs).Status);
        Assert.Equal("GenerateDocs", link.Exec.Target);
        Assert.True(link.Loaded);
        Assert.True(link.Gates);
        Assert.True(integration.Pass.ValuesCut > 0, $"valuesCut {integration.Pass.ValuesCut}");
        Assert.False(integration.Pass.Complete);
    }

    /// <summary>The same targets with every append unconditional: one command, which runs the DLL, and nothing is cut.</summary>
    [Fact]
    public void Of_ACommandBuiltUpOverUnconditionalDefinitions_LinksItsDll_AndTheExpansionIsWhole()
    {
        var dll = package.Add(GetDocumentDll, "MZ");
        package.Add(AutoTargets, MsBuildTest.Project(ApiDescriptionTarget.Replace(" Condition=\" '$(A)' != '' \"", "").Replace(" Condition=\" '$(B)' != '' \"", "")
            .Replace(" Condition=\" '$(C)' != '' \"", "").Replace(" Condition=\" '$(D)' != '' \"", "")));
        var integration = package.Analyze();

        var link = Assert.Single(BuildExecLinks.Of(integration, Report(Row(GetDocumentDll, null, "skipped"))));

        Assert.Equal([dll], link.Exec.Runs);
        Assert.True(link.Gates);
        Assert.Equal(0, integration.Pass.ValuesCut);
    }
    #endregion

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
    // Adds the file the link should be in, after any other files; returns that file's name.
    private string Add(string name, string text, params (string Name, string Text)[] others)
    {
        foreach (var (n, t) in others)
            package.Add(n, t);
        package.Add(name, text);
        return others.Length > 0 ? others[0].Name : name;
    }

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
    private const string Props = "build/Acme.Tool.props";
    private const string ToolDll = "lib/net10.0/X.dll";
    private const string GetDocumentDll = "tools/dotnet-getdocument.dll";

    // The shape of Microsoft.Extensions.ApiDescription.Server 10.0.11's build targets (lines 55-67), names shortened.
    private const string ApiDescriptionTarget = """
          <Target Name="GenerateDocs" AfterTargets="Build">
            <PropertyGroup>
              <_C>dotnet "$(MSBuildThisFileDirectory)../tools/dotnet-getdocument.dll" --assembly "$(TargetPath)"</_C>
              <_C>$(_C) --file-list "x"</_C>
              <_C>$(_C) --output "y"</_C>
              <_C Condition=" '$(A)' != '' ">$(_C) --a "$(A)"</_C>
              <_C Condition=" '$(B)' != '' ">$(_C) --b "$(B)"</_C>
              <_C Condition=" '$(C)' != '' ">$(_C) --c</_C>
              <_C Condition=" '$(D)' != '' ">$(_C) --d</_C>
              <_C>$(_C) $(Opts)</_C>
            </PropertyGroup>
            <Exec Command="$(_C)" />
          </Target>
        """;

    private readonly MsBuildPackage package = new();
    #endregion
}
