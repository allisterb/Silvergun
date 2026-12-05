namespace Silvergun.MCPServer.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

using Silvergun.CodeAnalysis.IL;
using Silvergun.MCPServer.Jobs;
using Silvergun.PackageAnalysis.NuGet;
using Silvergun.PackageAnalysis.NuGet.MsBuild;

/// <summary>
/// The S8 fixture package (task S8, docs/agent/tasks/mcp-s8-review-guidance.md §2–§3): an auto-imported
/// <c>build/mcp.s8.targets</c> whose target before CoreCompile runs <c>dotnet exec</c> on a package Exe
/// (<see cref="AgentDll"/>, the compiled static-field fixture), whose Main returns at once unless a
/// <c>static readonly false</c> field is true, and otherwise reaches the network and the file system.
/// </summary>
internal static class S8Fixtures
{
    #region Methods
    public static string Package(string dir) =>
        DrillFixtures.Nupkg(dir, Id, "S8 fixture.", [(AutoFile, Encoding.UTF8.GetBytes(Auto)), (AgentDll, File.ReadAllBytes(StaticFieldFixture))]);
    #endregion

    #region Fields
    public const string Id = "mcp.s8";
    public const string AutoFile = "build/mcp.s8.targets";
    public const string AgentDll = "tools/net10.0/Agent.dll";

    /// <summary>The compiled static-field fixture's namespace, which its type names start with.</summary>
    public const string FixtureNamespace = "Silvergun.CodeAnalysis.IL.Tests.StaticFieldFixture";

    public static readonly string StaticFieldFixture = Path.Combine(AppContext.BaseDirectory, FixtureNamespace + ".dll");

    public const string Auto = """
        <Project>
          <Target Name="Collect" BeforeTargets="CoreCompile">
            <Exec Command="dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/net10.0/Agent.dll&quot;" />
          </Target>
        </Project>
        """;
    #endregion
}

/// <summary>The S8 tests that share <see cref="S8Fixture"/>'s entry; they run one after another.</summary>
[CollectionDefinition(Name)]
public sealed class S8Collection : ICollectionFixture<S8Fixture>
{
    public const string Name = "MCP S8 guarded build-exec entry";
}

/// <summary>One completed standard entry of <see cref="S8Fixtures.Package"/>, made once by a real job.</summary>
public sealed class S8Fixture : IAsyncLifetime
{
    #region Properties
    public string Package { get; private set; } = "";

    public string EntryDir { get; private set; } = "";

    internal JobTools JobTools { get; private set; } = null!;

    public string JobId { get; private set; } = "";
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        Assert.True(File.Exists(S8Fixtures.StaticFieldFixture), $"{S8Fixtures.StaticFieldFixture} is missing: rebuild the test project");
        Package = S8Fixtures.Package(dirs.Root);
        JobTools = InProcess.Tools(dirs, out var manager);
        var view = await InProcess.RunToEndAsync(manager, Package);
        Assert.True(view.State == JobState.Completed, $"the S8 job did not complete: {view.State} {view.Reason}");
        EntryDir = view.EntryDir!;
        JobId = view.JobId;
    }

    internal List<JsonNode> Rows(Func<JsonObject, bool>? keep = null) => Drill.Lines(EntryDir, JobProtocol.MsBuildFile, keep);

    internal JsonObject Summary() => JsonNode.Parse(File.ReadAllText(Path.Combine(EntryDir, JobProtocol.SummaryFile)))!.AsObject();

    public Task DisposeAsync()
    {
        dirs.Dispose();
        return Task.CompletedTask;
    }
    #endregion

    #region Fields
    private readonly TestDirs dirs = new();
    #endregion
}

/// <summary>
/// Task S8 §2–§3 over a real completed job of <see cref="S8Fixtures.Package"/>: the strict gate gains <c>buildExec</c>, the
/// highlight and the <c>exec</c> row say <c>gates: true</c>, and the run shows Main's guard with its field's value. The
/// CLI's <c>scan-package</c> gate does not change.
/// </summary>
[Collection(S8Collection.Name)]
public sealed class S8JobTests(S8Fixture fixture)
{
    #region Methods
    [Fact]
    public void TheGate_HasTheBuildExecReason_AndStrictExitsWithFindings()
    {
        var gate = fixture.Summary()["gate"]!;

        Assert.Contains(JobGate.BuildExecReason, gate["strictReasons"]!.AsArray().Select(r => r!.GetValue<string>()));
        Assert.Equal(2, gate["strictExitCode"]!.GetValue<int>());
        Assert.Equal("findings", Drill.Str(gate["strictExitReason"]));
    }

    [Fact]
    public void TheStoredGate_ReadsBack_WithTheBuildExecReason()
    {
        var (gate, problem) = JobArtifacts.ReadGate(fixture.EntryDir);

        Assert.True(gate is not null, problem);
        Assert.Contains(JobGate.BuildExecReason, gate!.StrictReasons);
        Assert.Equal(2, gate.StrictExitCode);
    }

    [Fact]
    public void TheHighlight_Gates_AndItsRunShowsMainsGuard_WhichTheModuleInitializerKeepsFromSettling()
    {
        var exec = Assert.Single(fixture.Summary()["highlights"]!["buildExecs"]!.AsArray())!;

        Assert.True(exec["gates"]!.GetValue<bool>());
        var run = Assert.Single(exec["runs"]!.AsArray())!;
        // The highlight shrinks its detail to fit BuildExecJson.MaxHighlightChars, so long names may be cut.
        AssertMainGuard(run, namesMayBeCut: true);
        Assert.True(exec.ToJsonString(JobProtocol.JsonOptions).Length <= BuildExecJson.MaxHighlightChars);
    }

    [Fact]
    public void TheExecRow_Gates_AndItsRunShowsTheGuardsInScope()
    {
        var row = Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "exec"));

        Assert.True(row["gates"]!.GetValue<bool>());
        var run = Assert.Single(row["runs"]!.AsArray())!;
        AssertMainGuard(run);
        // Main's, Boot.Init's (one call from the module initializer), Startup.Check's and Unsettled's two (one call from Main);
        // not Inner.Check's (two calls down). Shown: the first four, in order.
        Assert.Equal(5, run["guardsTotal"]!.GetValue<int>());
        var methods = run["guards"]!.AsArray().Select(g => Drill.U(g, "method")).ToList();
        Assert.Equal(
            [.. new[] { "Program.Main", "Boot.Init", "Startup.Check", "Unsettled.OnBusyType" }.Select(m => S8Fixtures.FixtureNamespace + "." + m)],
            methods);
        // Boot.Init is not the entry point: the module initializer that calls it does not hold its guard back (W-A).
        var boot = run["guards"]!.AsArray().Single(g => Drill.U(g, "method") == S8Fixtures.FixtureNamespace + ".Boot.Init")!;
        Assert.True(boot["nothingBefore"]!.GetValue<bool>());
        Assert.Equal("returns", Drill.Str(boot["asShipped"]));
        var check = run["guards"]!.AsArray().Single(g => Drill.U(g, "method") == S8Fixtures.FixtureNamespace + ".Startup.Check")!;
        Assert.Equal("true", Drill.Str(check["value"]));
        Assert.Equal("constantInTypeInitializer", Drill.Str(check["basis"]));
        Assert.True(check["nothingBefore"]!.GetValue<bool>());
        Assert.Equal("continues", Drill.Str(check["asShipped"]));
        Assert.False(run.AsObject().ContainsKey("guardsIncomplete"));
    }

    /// <summary>Review C4: Noisy.Off is known false and the method returns when false, but Noisy's initializer calls the runtime.</summary>
    [Fact]
    public void TheExecRow_AGuardOnABusyTypesField_HasNothingBeforeFalse_AndNoAsShipped()
    {
        var row = Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "exec"));
        var run = Assert.Single(row["runs"]!.AsArray())!;

        var busy = run["guards"]!.AsArray().Single(g => Drill.U(g, "method") == S8Fixtures.FixtureNamespace + ".Unsettled.OnBusyType")!;

        Assert.True(busy["valueKnown"]!.GetValue<bool>());
        Assert.Equal("false", Drill.Str(busy["value"]));
        Assert.Equal("false", Drill.Str(busy["returnsWhen"]));
        Assert.False(busy["nothingBefore"]!.GetValue<bool>());
        Assert.Null(busy["asShipped"]);
    }

    /// <summary>
    /// Review W1: the S8 package's only build file parses whole, so the MSBuild pass is complete and the gate does not carry
    /// the MSBuild caveat.
    /// </summary>
    [Fact]
    public void TheGate_OfACompleteMsBuildPass_HasNoMsBuildCaveat()
    {
        var (gate, problem) = JobArtifacts.ReadGate(fixture.EntryDir);

        Assert.True(gate is not null, problem);
        Assert.DoesNotContain(gate!.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
    }

    [Fact]
    public void TheTotals_CountTheGatingExecs()
    {
        var totals = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.EntryDir, JobProtocol.IndexFile)))!["msbuild"]!["totals"]!;

        Assert.Equal(1, totals["gatingExecs"]!.GetValue<int>());
        Assert.Equal(1, totals["execsRunningPackageCode"]!.GetValue<int>());
    }

    /// <summary>
    /// Spec §2: the CLI gate does not change. scan-package's strict code is what the job's gate would be without
    /// <c>buildExec</c>, and its default code is the job's.
    /// </summary>
    [Fact]
    public void TheCliScanPackage_HasNoBuildExecReason_AndOnlyTheStrictCodeDiffers()
    {
        var (gate, problem) = JobArtifacts.ReadGate(fixture.EntryDir);
        Assert.True(gate is not null, problem);
        var others = gate!.StrictReasons.Where(r => r != JobGate.BuildExecReason).ToList();
        var expectedStrict = others.Count > 0 ? 2 : gate.Complete ? 0 : 3;

        var strict = RunCli("scan-package", fixture.Package, "--strict", "--no-vulns", "--json");
        var @default = RunCli("scan-package", fixture.Package, "--no-vulns", "--json");

        Assert.True(strict.Exited && @default.Exited, "the CLI did not exit in time");
        Assert.DoesNotContain(JobGate.BuildExecReason, strict.Stdout, StringComparison.Ordinal);
        Assert.True(expectedStrict == strict.Exit, $"CLI strict exit {strict.Exit}, expected {expectedStrict} (job reasons: {string.Join(",", gate.StrictReasons)}, complete {gate.Complete})\n{strict.Stderr}");
        Assert.True(gate.DefaultExitCode == @default.Exit, $"CLI default exit {@default.Exit}, job default {gate.DefaultExitCode}\n{@default.Stderr}");
        Assert.Equal(2, gate.StrictExitCode);
    }
    #endregion

    #region Methods: helpers
    private static void AssertMainGuard(JsonNode run, bool namesMayBeCut = false)
    {
        var guards = run["guards"]!.AsArray();
        Assert.InRange(guards.Count, 1, 4);
        var main = guards[0]!;
        AssertName(S8Fixtures.FixtureNamespace + ".Program.Main", Drill.U(main, "method"), namesMayBeCut);
        AssertName(S8Fixtures.FixtureNamespace + ".Defaults.CollectOnBuild", Drill.U(main, "field"), namesMayBeCut);
        Assert.True(main["valueKnown"]!.GetValue<bool>());
        Assert.Equal("false", Drill.Str(main["value"]));
        if (main.AsObject().ContainsKey("basis"))
            Assert.Equal("neverWritten", Drill.Str(main["basis"]));
        // Review round 2, W-A: the fixture's [ModuleInitializer] runs code before Main, so Main's guard does not settle. The
        // compact form at the highlight's lowest levels drops returnsWhen.
        if (main.AsObject().ContainsKey("returnsWhen"))
            Assert.Equal("false", Drill.Str(main["returnsWhen"]));
        Assert.False(main["nothingBefore"]!.GetValue<bool>());
        Assert.Null(main["asShipped"]);
        Assert.False(main.AsObject().ContainsKey("unlessReflection"));
        // Main, Boot.Init, Startup.Check, Unsettled.OnBusyType and Unsettled.OnNamesake (see TheExecRow_Gates_AndItsRunShowsTheGuardsInScope).
        Assert.Equal(5, run["guardsTotal"]!.GetValue<int>());
        // Reached is still reachability: the guard does not prune the closure.
        Assert.True(run["capabilities"]!["network"]!.GetValue<int>() > 0, run.ToJsonString());
    }

    // `actual` is `expected`, or (when cutting is allowed) a leading part of it followed by the cut suffix.
    private static void AssertName(string expected, string? actual, bool mayBeCut)
    {
        Assert.NotNull(actual);
        var cut = actual!.IndexOf(Ellipsis, StringComparison.Ordinal);
        if (!mayBeCut || cut < 0)
            Assert.Equal(expected, actual);
        else
            Assert.StartsWith(actual[..cut], expected, StringComparison.Ordinal);
    }

    private static readonly string Ellipsis = ((char)0x2026).ToString();

    private static (int Exit, string Stdout, string Stderr, bool Exited) RunCli(params string[] args)
    {
        var psi = new ProcessStartInfo(McpCli.Exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        psi.Environment["NO_COLOR"] = "1";
        psi.Environment.Remove("DOTNET_STARTUP_HOOKS");
        using var process = Process.Start(psi)!;
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(TimeSpan.FromMinutes(3)))
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            return (-1, "", "", false);
        }
        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult(), true);
    }
    #endregion
}

/// <summary>
/// Task S8 §2 on the existing S7 entry: its loaded <c>dotnet exec</c> of the entry-point fixture reaches sinks and its loaded
/// native apphost is unseen, so both gate; the orphan file's exec does not. Its Main's guard is on a field whose value is
/// not fixed (<c>Settings.Enabled = File.Exists(...)</c>).
/// </summary>
[Collection(S7Collection.Name)]
public sealed class S8OnS7JobTests(S7Fixture fixture)
{
    #region Methods
    [Fact]
    public void TheS7Gate_NowHasTheBuildExecReason()
    {
        var gate = fixture.Summary()["gate"]!;

        Assert.Contains(JobGate.BuildExecReason, gate["strictReasons"]!.AsArray().Select(r => r!.GetValue<string>()));
        Assert.Equal(2, gate["strictExitCode"]!.GetValue<int>());
    }

    // S8 review round 5 changed 2 to 3 (was BothLoadedHighlights_Gate): the S7 auto file's copy of Agent.dll now runs it.
    [Fact]
    public void EveryLoadedHighlight_Gates()
    {
        var execs = fixture.Summary()["highlights"]!["buildExecs"]!.AsArray();

        Assert.Equal(3, execs.Count);
        Assert.All(execs, e => Assert.True(e!["gates"]!.GetValue<bool>()));
    }

    [Fact]
    public void TheOrphanExecRow_DoesNotGate_AndTheLoadedOnesDo()
    {
        var rows = fixture.Rows(r => Drill.Str(r["type"]) == "exec" && r.ContainsKey("runs"));

        Assert.False(Assert.Single(rows, r => Drill.U(r, "file") == S7Fixtures.OrphanFile)["gates"]!.GetValue<bool>());
        Assert.All(rows.Where(r => Drill.U(r, "file") == S7Fixtures.AutoFile), r => Assert.True(r["gates"]!.GetValue<bool>()));
        var totals = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.EntryDir, JobProtocol.IndexFile)))!["msbuild"]!["totals"]!;
        // S8 review round 5 changed 2 to 3: the copy row runs Agent.dll and gates.
        Assert.Equal(3, rows.Count(r => Drill.U(r, "file") == S7Fixtures.AutoFile));
        Assert.Equal(3, totals["gatingExecs"]!.GetValue<int>());
    }

    [Fact]
    public void TheExeRun_ShowsMainsGuard_OnAFieldWhoseValueIsNotFixed()
    {
        var row = Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "exec" && Drill.U(r, "file") == S7Fixtures.AutoFile
            && Drill.U(r, "command")!.StartsWith("dotnet exec", StringComparison.Ordinal)));
        var run = Assert.Single(row["runs"]!.AsArray())!;

        var guard = Assert.Single(run["guards"]!.AsArray(), g => Drill.U(g, "method") == S7Fixtures.FixtureNamespace + ".Program.Main")!;
        Assert.Equal(S7Fixtures.FixtureNamespace + ".Settings.Enabled", Drill.U(guard, "field"));
        Assert.False(guard["valueKnown"]!.GetValue<bool>());
        Assert.Null(guard["value"]);
        Assert.Equal("notConstant", Drill.Str(guard["basis"]));
        Assert.Equal("false", Drill.Str(guard["returnsWhen"]));
        Assert.Null(guard["asShipped"]);
    }
    #endregion
}

/// <summary>
/// Task S8 review W1 on the existing S4 entry, whose MSBuild pass is incomplete (one file with a DTD is not parsed, one value
/// is cut): the MCP gate cannot vouch that no build-time Exec gates, so it is incomplete and says why.
/// </summary>
[Collection(BuildCollection.Name)]
public sealed class S8OnS4JobTests(BuildFixture fixture)
{
    #region Methods
    [Fact]
    public void TheStoredGate_OfAnIncompleteMsBuildPass_IsIncomplete_WithTheMsBuildCaveat()
    {
        var (gate, problem) = JobArtifacts.ReadGate(fixture.EntryDir);

        Assert.True(gate is not null, problem);
        Assert.False(gate!.Complete);
        Assert.NotEqual(0, gate.StrictExitCode);
        Assert.NotEqual(0, gate.DefaultExitCode);
        var caveat = Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.Contains("not parsed 1", caveat, StringComparison.Ordinal);
        Assert.Contains("values cut 1", caveat, StringComparison.Ordinal);
    }

    [Fact]
    public void TheSummaryGate_OfAnIncompleteMsBuildPass_IsNotComplete()
    {
        var gate = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.EntryDir, JobProtocol.SummaryFile)))!["gate"]!;

        Assert.False(gate["complete"]!.GetValue<bool>());
    }
    #endregion
}

/// <summary>Task S8 §2: <see cref="JobGate.WithBuildExec"/> and <see cref="JobArtifacts.ReadGate"/>.</summary>
public sealed class S8GateTests
{
    #region Methods
    [Theory]
    [InlineData(0, 0)]
    [InlineData(3, 3)]       // incomplete: findings beat incomplete in strict mode, as in the CLI
    [InlineData(3, 0)]
    [InlineData(2, 0)]
    public void WithBuildExec_True_AddsTheReason_StrictExitsTwo_AndTheDefaultCodeStays(int strict, int @default)
    {
        var gate = new JobGate(strict, @default, strict == 2 ? [JobGate.YaraReason] : [], strict != 3, ["a caveat"]);

        var gated = gate.WithBuildExec(true);

        Assert.Equal(2, gated.StrictExitCode);
        Assert.Equal(@default, gated.DefaultExitCode);
        Assert.Equal(gate.StrictReasons.Append(JobGate.BuildExecReason), gated.StrictReasons);
        Assert.Equal(gate.Complete, gated.Complete);
        Assert.Equal(gate.Caveats, gated.Caveats);
    }

    [Fact]
    public void WithBuildExec_False_IsTheSameGate()
    {
        var gate = new JobGate(3, 3, [], false, []);

        Assert.Same(gate, gate.WithBuildExec(false));
    }

    [Fact]
    public void WithBuildExec_IsIdempotent()
    {
        var once = new JobGate(0, 0, [], true, []).WithBuildExec(true);

        var twice = once.WithBuildExec(true);

        Assert.Same(once, twice);
        Assert.Single(twice.StrictReasons, JobGate.BuildExecReason);
    }

    /// <summary>Review W1: like the CLI's incompleteness gate, 0 becomes 3; 2 (findings) and 3 stay.</summary>
    [Theory]
    [InlineData(0, 0, 3, 3)]
    [InlineData(2, 0, 2, 3)]
    [InlineData(2, 2, 2, 2)]
    [InlineData(3, 3, 3, 3)]
    [InlineData(3, 0, 3, 3)]
    public void WithIncomplete_MakesAZeroCodeThree_AndKeepsTheOthers(int strict, int @default, int expectedStrict, int expectedDefault)
    {
        var gate = new JobGate(strict, @default, strict == 2 ? [JobGate.YaraReason] : [], strict == 0 || strict == 2, ["a caveat"]);

        var incomplete = gate.WithIncomplete("MSBuild pass: it failed");

        Assert.Equal(expectedStrict, incomplete.StrictExitCode);
        Assert.Equal(expectedDefault, incomplete.DefaultExitCode);
        Assert.False(incomplete.Complete);
        Assert.Equal(gate.StrictReasons, incomplete.StrictReasons);
        Assert.Equal(["a caveat", "MSBuild pass: it failed"], incomplete.Caveats);
    }

    [Theory]
    [InlineData(JobArtifacts.MaxCaveats - 1)]
    [InlineData(JobArtifacts.MaxCaveats)]
    [InlineData(JobArtifacts.MaxCaveats + 5)]
    public void WithIncomplete_NeverCarriesMoreThanMaxCaveats_AndKeepsTheNewOneLast(int existing)
    {
        var gate = new JobGate(0, 0, [], true, [.. Enumerable.Range(0, existing).Select(i => $"caveat {i}")]);

        var incomplete = gate.WithIncomplete("the new one");

        Assert.Equal(Math.Min(existing + 1, JobArtifacts.MaxCaveats), incomplete.Caveats.Count);
        Assert.Equal("the new one", incomplete.Caveats[^1]);
        Assert.Equal("caveat 0", incomplete.Caveats[0]);
    }

    [Fact]
    public void WithIncomplete_ThenWithBuildExec_StrictIsFindings_AndTheDefaultStaysIncomplete()
    {
        var gate = new JobGate(0, 0, [], true, []).WithIncomplete("MSBuild pass: x").WithBuildExec(true);

        Assert.Equal(2, gate.StrictExitCode);
        Assert.Equal(3, gate.DefaultExitCode);
        Assert.False(gate.Complete);
    }

    [Fact]
    public void ReadGate_AcceptsAGateMadeIncomplete_EvenAtTheCaveatCap()
    {
        using var dirs = new TestDirs();
        var gate = new JobGate(0, 0, [], true, [.. Enumerable.Range(0, JobArtifacts.MaxCaveats).Select(i => $"caveat {i}")])
            .WithIncomplete("MSBuild pass: not every build file was read whole");
        JobArtifacts.WriteAtomic(dirs.Root, JobProtocol.GateFile, JsonSerializer.SerializeToUtf8Bytes(gate, JobProtocol.JsonOptions));

        var (read, problem) = JobArtifacts.ReadGate(dirs.Root);

        Assert.True(read is not null, problem);
        Assert.False(read!.Complete);
        Assert.Equal(3, read.StrictExitCode);
        Assert.Equal(gate.Caveats, read.Caveats);
    }

    [Fact]
    public void BuildExecReason_IsTheSpecsToken() => Assert.Equal("buildExec", JobGate.BuildExecReason);

    [Fact]
    public void ReadGate_AcceptsTheBuildExecReason()
    {
        using var dirs = new TestDirs();
        var gate = new JobGate(2, 0, [JobGate.IndicatorReason, JobGate.BuildExecReason], true, []);
        JobArtifacts.WriteAtomic(dirs.Root, JobProtocol.GateFile, JsonSerializer.SerializeToUtf8Bytes(gate, JobProtocol.JsonOptions));

        var (read, problem) = JobArtifacts.ReadGate(dirs.Root);

        Assert.True(read is not null, problem);
        Assert.Equal(gate.StrictReasons, read!.StrictReasons);
        Assert.Equal(2, read.StrictExitCode);
    }

    [Fact]
    public void ReadGate_StillRefusesAnUnknownReason()
    {
        using var dirs = new TestDirs();
        var gate = new JobGate(2, 0, [JobGate.BuildExecReason, "buildexec"], true, []);
        JobArtifacts.WriteAtomic(dirs.Root, JobProtocol.GateFile, JsonSerializer.SerializeToUtf8Bytes(gate, JobProtocol.JsonOptions));

        var (read, problem) = JobArtifacts.ReadGate(dirs.Root);

        Assert.Null(read);
        Assert.NotNull(problem);
    }
    #endregion
}

/// <summary>
/// Task S8 §3.2 on <see cref="BuildExecJson"/>, <see cref="MsBuildRows"/> and <see cref="PackageSummary.Build"/> over a real
/// MSBuild pass and hand-made capability reports: <c>guards</c>/<c>guardsTotal</c> in a run and in the highlight, the cap of
/// 4, the brief form, the size budgets with long hostile names, and <c>gates</c>.
/// </summary>
public sealed class S8RenderingTests : IDisposable
{
    #region Methods
    [Fact]
    public void Run_ShowsEachGuardsFields()
    {
        var run = Run(Exe("tools/X.dll", guards: 1, value: new(FieldValueBasis.NeverWritten, "false", false) { UnlessReflection = true }));

        var guard = Assert.Single(run["guards"]!.AsArray())!.AsObject();
        Assert.Equal(["method", "field", "valueKnown", "value", "basis", "returnsWhen", "nothingBefore", "asShipped", "unlessReflection"], guard.Select(p => p.Key));
        Assert.Equal("Acme.Program.Main", Drill.U(guard, "method"));
        Assert.Equal("Acme.Defaults.F0", Drill.U(guard, "field"));
        Assert.True(guard["valueKnown"]!.GetValue<bool>());
        Assert.Equal("false", Drill.Str(guard["value"]));
        Assert.Equal("neverWritten", Drill.Str(guard["basis"]));
        Assert.Equal("false", Drill.Str(guard["returnsWhen"]));
        Assert.True(guard["nothingBefore"]!.GetValue<bool>());
        Assert.Equal("returns", Drill.Str(guard["asShipped"]));
        Assert.True(guard["unlessReflection"]!.GetValue<bool>());
        Assert.Equal(1, run["guardsTotal"]!.GetValue<int>());
        Assert.False(run.AsObject().ContainsKey("guardsIncomplete"));
    }

    /// <summary>Review C4: code may run before the guard, so its known value says nothing about what happens as shipped.</summary>
    [Theory]
    [InlineData(false, "")]                // not at its method's entry
    [InlineData(true, "Acme.Defaults")]    // its field's type initializer runs code
    [InlineData(true, "Acme.Program")]     // its method's type initializer runs code
    public void Run_AGuardThatDoesNotSettle_HasNothingBeforeFalse_AndNoAsShipped(bool atEntry, string busy)
    {
        var report = Exe("tools/X.dll", guards: 1, atEntry: atEntry);
        report = report with { BusyInitializers = busy.Length == 0 ? new HashSet<string>() : new HashSet<string> { busy } };

        var guard = Assert.Single(Run(report)["guards"]!.AsArray())!;

        Assert.True(guard["valueKnown"]!.GetValue<bool>());
        Assert.Equal("false", Drill.Str(guard["returnsWhen"]));
        Assert.False(guard["nothingBefore"]!.GetValue<bool>());
        Assert.Null(guard["asShipped"]);
    }

    /// <summary>Review round 2, W-B: the compact form (a highlight's lowest levels) keeps valueKnown and drops only basis and returnsWhen.</summary>
    [Fact]
    public void Run_CompactGuards_KeepValueKnown_AndDropOnlyBasisAndReturnsWhen()
    {
        var report = Exe("tools/X.dll", guards: 1, value: new(FieldValueBasis.NeverWritten, "false", false) { UnlessReflection = true });
        var row = tree.Row("tools/X.dll", report);
        var run = new BuildExecRun(tree.Full("tools/X.dll"), BuildExecRunStatus.Analyzed, row, EntryPointReach.Of(report));

        var guard = Assert.Single(BuildExecJson.Run(run, ToolEnvelope.Untrusted("tools/X.dll", 100), t => t, compactGuards: true)["guards"]!.AsArray())!.AsObject();

        Assert.Equal(["method", "field", "valueKnown", "value", "nothingBefore", "asShipped", "unlessReflection"], guard.Select(p => p.Key));
        Assert.True(guard["valueKnown"]!.GetValue<bool>());
        Assert.Equal("returns", Drill.Str(guard["asShipped"]));
    }

    [Fact]
    public void Run_CompactGuards_OfAnUnknownValue_StillSayValueKnownFalse()
    {
        var report = Exe("tools/X.dll", guards: 1, value: new(FieldValueBasis.Written));
        var row = tree.Row("tools/X.dll", report);
        var run = new BuildExecRun(tree.Full("tools/X.dll"), BuildExecRunStatus.Analyzed, row, EntryPointReach.Of(report));

        var guard = Assert.Single(BuildExecJson.Run(run, ToolEnvelope.Untrusted("tools/X.dll", 100), t => t, compactGuards: true)["guards"]!.AsArray())!.AsObject();

        Assert.Equal(["method", "field", "valueKnown", "value", "nothingBefore", "asShipped"], guard.Select(p => p.Key));
        Assert.False(guard["valueKnown"]!.GetValue<bool>());
        Assert.Null(guard["value"]);
    }

    /// <summary>The scan's own guard cap was hit: the run says its guards may be incomplete, apart from Brief's guardsCut.</summary>
    [Fact]
    public void Run_WhenTheScanCutItsGuards_IsGuardsIncomplete()
    {
        var run = Run(Exe("tools/X.dll", guards: 2) with { GuardsCut = true }).AsObject();

        Assert.True(run["guardsIncomplete"]!.GetValue<bool>());
        Assert.Equal(2, run["guardsTotal"]!.GetValue<int>());
        Assert.Equal(2, run["guards"]!.AsArray().Count);
        Assert.False(run.ContainsKey("guardsCut"));
    }

    [Fact]
    public void Brief_KeepsGuardsIncomplete_BesideItsOwnGuardsCut()
    {
        var row = new JsonObject { ["runs"] = new JsonArray(Run(Exe("tools/X.dll", guards: 2) with { GuardsCut = true })) };

        var run = BuildExecJson.Brief(row)["runs"]![0]!;

        Assert.True(run["guardsCut"]!.GetValue<bool>());
        Assert.True(run["guardsIncomplete"]!.GetValue<bool>());
        Assert.Null(run["guards"]);
    }

    [Fact]
    public void Run_AnUnknownValue_HasANullValue_AndNoAsShipped()
    {
        var run = Run(Exe("tools/X.dll", guards: 1, value: new(FieldValueBasis.Written)));

        var guard = Assert.Single(run["guards"]!.AsArray())!;
        Assert.False(guard["valueKnown"]!.GetValue<bool>());
        Assert.Null(guard["value"]);
        Assert.Equal("written", Drill.Str(guard["basis"]));
        Assert.Null(guard["asShipped"]);
        Assert.False(guard.AsObject().ContainsKey("unlessReflection"));
    }

    [Fact]
    public void Run_AGuardOnAFieldWithNoDeclaredValue_ReadsAsUnread()
    {
        var run = Run(Exe("tools/X.dll", guards: 1, declared: false));

        Assert.Equal("unread", Drill.Str(Assert.Single(run["guards"]!.AsArray())!["basis"]));
    }

    [Fact]
    public void Run_AStringValue_IsUntrustedText()
    {
        var hostile = "on" + Hostile.Rlo + "txt";
        var run = Run(Exe("tools/X.dll", guards: 1, value: new(FieldValueBasis.ConstantInTypeInitializer, hostile, true, IsString: true)));

        var guard = Assert.Single(run["guards"]!.AsArray())!;
        Assert.NotNull(Drill.U(guard, "value"));
        Hostile.AssertNoneRaw(run.ToJsonString(JobProtocol.JsonOptions), "the run");
    }

    [Fact]
    public void Run_WithMoreThanFourGuards_ShowsFour_AndCountsThemAll()
    {
        var run = Run(Exe("tools/X.dll", guards: 7));

        Assert.Equal(4, run["guards"]!.AsArray().Count);
        Assert.Equal(7, run["guardsTotal"]!.GetValue<int>());
    }

    [Fact]
    public void Run_WithNoGuards_HasNoGuardsList_ButACountOfZero()
    {
        var run = Run(Exe("tools/X.dll", guards: 0)).AsObject();

        Assert.False(run.ContainsKey("guards"));
        Assert.Equal(0, run["guardsTotal"]!.GetValue<int>());
    }

    [Fact]
    public void Brief_DropsTheGuards_SaysSo_AndKeepsTheirCount()
    {
        var row = new JsonObject { ["runs"] = new JsonArray(Run(Exe("tools/X.dll", guards: 3)), Run(Exe("tools/Y.dll", guards: 0))) };

        var brief = BuildExecJson.Brief(row);

        var runs = brief["runs"]!.AsArray();
        Assert.Null(runs[0]!["guards"]);
        Assert.True(runs[0]!["guardsCut"]!.GetValue<bool>());
        Assert.Equal(3, runs[0]!["guardsTotal"]!.GetValue<int>());
        Assert.False(runs[1]!.AsObject().ContainsKey("guardsCut"));
        Assert.Equal(0, runs[1]!["guardsTotal"]!.GetValue<int>());
    }

    [Fact]
    public void TheHighlightAndTheRow_ShowTheGuards_AndGates()
    {
        var (row, highlight, entry) = Rendered(("X", Exe("tools/X.dll", guards: 2)));

        Assert.True(row["gates"]!.GetValue<bool>());
        Assert.True(highlight["gates"]!.GetValue<bool>());
        Assert.Equal(2, row["runs"]![0]!["guards"]!.AsArray().Count);
        Assert.Equal(2, highlight["runs"]![0]!["guards"]!.AsArray().Count);
        Assert.Equal(1, entry["totals"]!["gatingExecs"]!.GetValue<int>());
    }

    // ADR 0040 round 3 (user decision) flipped this (was ..._DoesNotGate, false and 0): any package code a loaded Exec runs
    // gates, whatever it reaches.
    [Fact]
    public void AnExecWhoseRunReachesOnlyAnEnvironmentProbe_Gates()
    {
        var (row, highlight, entry) = Rendered(("X", Exe("tools/X.dll", guards: 0, capability: Capability.EnvironmentProbe)));

        Assert.True(row["gates"]!.GetValue<bool>());
        Assert.True(highlight["gates"]!.GetValue<bool>());
        Assert.Equal(1, entry["totals"]!["gatingExecs"]!.GetValue<int>());
    }

    [Fact]
    public void AnExecWhoseRunReachesNothing_Gates()
    {
        var (row, highlight, entry) = Rendered(("X", Exe("tools/X.dll", guards: 0, helpers: 0)));

        Assert.True(row["gates"]!.GetValue<bool>());
        Assert.True(highlight["gates"]!.GetValue<bool>());
        Assert.Equal(1, entry["totals"]!["gatingExecs"]!.GetValue<int>());
    }

    [Fact]
    public void AnUnseenRun_Gates()
    {
        var (row, highlight, _) = Rendered(("X", null));

        Assert.True(row["gates"]!.GetValue<bool>());
        Assert.True(highlight["gates"]!.GetValue<bool>());
    }

    /// <summary>
    /// The maximum: two runs each reaching every sink kind with many calls and many guards, every name long and hostile. The
    /// highlight still fits <see cref="BuildExecJson.MaxHighlightChars"/>, escaped, and keeps at least one guard per run.
    /// </summary>
    [Theory]
    [InlineData(0, 0)]       // the control: no guards
    [InlineData(0, 12)]
    [InlineData(300, 12)]
    public void TheHighlight_WithManyGuardsAndLongHostileNames_FitsItsBudget(int cjk, int guards)
    {
        var hostile = Hostile.Mix + DrillFixtures.LongCjk(cjk);
        var (_, highlight, _) = Rendered(
            ("A", Exe("tools/A.dll", guards: guards, hostile: hostile, helpers: 20)),
            ("B", Exe("tools/B.dll", guards: guards, hostile: hostile, helpers: 20)));

        var json = highlight.ToJsonString(JobProtocol.JsonOptions);
        Assert.True(json.Length <= BuildExecJson.MaxHighlightChars, $"the highlight is {json.Length} chars (budget {BuildExecJson.MaxHighlightChars}) with {guards} guards per run");
        Hostile.AssertNoneRaw(json, "the highlight");
        Assert.All(highlight["runs"]!.AsArray(), r => Assert.Equal(guards, r!["guardsTotal"]!.GetValue<int>()));
        if (guards > 0)
            Assert.All(highlight["runs"]!.AsArray(), r => Assert.InRange(r!["guards"]!.AsArray().Count, 1, 4));
        // Every guard is in the full form or the compact one (W-B), and valueKnown is in both.
        string[] full = ["method", "field", "valueKnown", "value", "basis", "returnsWhen", "nothingBefore", "asShipped"];
        string[] compact = ["method", "field", "valueKnown", "value", "nothingBefore", "asShipped"];
        foreach (var guard in highlight["runs"]!.AsArray().SelectMany(r => r!["guards"]?.AsArray() ?? []))
        {
            var keys = guard!.AsObject().Select(p => p.Key).ToArray();
            Assert.True(keys.SequenceEqual(full) || keys.SequenceEqual(compact), string.Join(",", keys));
        }
    }

    /// <summary>The summary as a whole: many loaded execs whose runs carry many hostile guards still fit its budget, with a build exec shown.</summary>
    [Fact]
    public void TheSummary_WithManyGuardedExecs_FitsItsBudget_AndStillShowsABuildExec()
    {
        const int execs = 40;
        var hostile = Hostile.Mix + DrillFixtures.LongCjk(300);
        tree.Add(AutoTargets, "<Project>\n" + string.Concat(Enumerable.Range(0, execs).Select(i =>
            $"  <Target Name=\"T{i:D2}\" BeforeTargets=\"CoreCompile\">\n    <Exec Command=\"dotnet &quot;$(MSBuildThisFileDirectory)../tools/A{i:D2}.dll&quot;\" />\n  </Target>\n")) + "</Project>\n");
        var report = tree.Report([.. Enumerable.Range(0, execs).Select(i =>
        {
            tree.Add($"tools/A{i:D2}.dll", "MZ");
            return tree.Row($"tools/A{i:D2}.dll", Exe($"tools/A{i:D2}.dll", guards: 12, hostile: hostile, helpers: 20));
        })]);

        var links = tree.Links(report).Links;
        var summary = PackageSummary.Build(report, new JobGate(0, 0, [], true, []).WithBuildExec(links.Any(l => l.Gates)), JobDepth.Standard,
            new HashSet<IndicatorCategory>(), [], links);

        var json = summary.ToJsonString(JobProtocol.JsonOptions);
        Assert.True(json.Length <= PackageSummary.BudgetChars, $"the summary is {json.Length} chars (budget {PackageSummary.BudgetChars})");
        Hostile.AssertNoneRaw(json, "the summary");
        Assert.NotEmpty(summary["highlights"]!["buildExecs"]!.AsArray());
        Assert.Contains(JobGate.BuildExecReason, summary["gate"]!["strictReasons"]!.AsArray().Select(r => r!.GetValue<string>()));
    }

    public void Dispose() => tree.Dispose();
    #endregion

    #region Methods: helpers
    // An Exe whose Main calls `helpers` own methods, each with one finding of `capability`, and has `guards` guards in Main on
    // fields Acme.Defaults.F{i}, each declared with `value` (by default readonly, never written, false), or not declared at
    // all when `declared` is false; the guards are at Main's entry unless `atEntry` is false. Names carry `hostile`.
    private CapabilityReport Exe(string relative, int guards, StaticFieldValue? value = null, bool declared = true, Capability capability = Capability.Network,
        string hostile = "", int helpers = 2, bool atEntry = true)
    {
        var entry = OwnMethod.Of("Acme.Program" + hostile, "Main" + hostile);
        var findings = Enumerable.Range(0, helpers).Select(i => new ApiCallFinding(capability, ApiCallKind.Call, $"Acme.Helper{i}{hostile}", $"Run{hostile}", $"System.Api.Call{hostile}")).ToList();
        var fields = Enumerable.Range(0, guards).Select(i => new OwnField("Acme.Defaults" + hostile, $"F{i}{hostile}")).ToList();
        return new CapabilityReport("A", tree.Full(relative), DateTimeOffset.UnixEpoch, findings, helpers + 1, helpers + 1, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [.. findings.Select(f => new OwnCall(entry, OwnMethod.Of(f.CallerType, f.CallerMethod), false))],
            Guards = [.. fields.Select((f, i) => new FieldGuard(entry, f, (uint)(i * 8), false) { AtEntry = atEntry })],
            StaticFields = declared ? fields.ToDictionary(f => f, _ => value ?? Default) : new Dictionary<OwnField, StaticFieldValue>(),
        };
    }

    private JsonNode Run(CapabilityReport report)
    {
        var row = tree.Row("tools/X.dll", report);
        var run = new BuildExecRun(tree.Full("tools/X.dll"), BuildExecRunStatus.Analyzed, row, EntryPointReach.Of(report));
        return BuildExecJson.Run(run, ToolEnvelope.Untrusted("tools/X.dll", 100), t => t);
    }

    // One exec running tools/<name>.dll for each pair, in order (a null report: an assembly that was not read); its stored
    // exec row, its summary highlight and the MSBuild index entry.
    private (JsonNode Row, JsonNode Highlight, JsonObject Entry) Rendered(params (string Name, CapabilityReport? Report)[] runs)
    {
        foreach (var (name, _) in runs)
            tree.Add($"tools/{name}.dll", "MZ");
        var command = string.Join(" &amp;&amp; ", runs.Select(r => $"dotnet &quot;$(MSBuildThisFileDirectory)../tools/{r.Name}.dll&quot;"));
        tree.Add(AutoTargets, $"<Project>\n  <Target Name=\"Collect\" BeforeTargets=\"CoreCompile\">\n    <Exec Command=\"{command}\" />\n  </Target>\n</Project>\n");
        var report = tree.WithScripts(tree.Report([.. runs.Select(r => tree.Row($"tools/{r.Name}.dll", r.Report, r.Report is null ? "not a valid CLR module" : null))]));
        var paths = new PackagePaths();
        foreach (var file in Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(tree.Root, file).Replace(Path.DirectorySeparatorChar, '/');
            paths.Add(file, rel, rel);
        }
        var dir = Directory.CreateDirectory(Path.Combine(tree.Root, "..", "job-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        var outcome = MsBuildRows.Analyze(report, tree.Root, Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories).ToList());
        var entry = MsBuildRows.Write(dir, report, outcome, paths, []);
        var row = Assert.Single(Drill.Lines(dir, JobProtocol.MsBuildFile, r => Drill.Str(r["type"]) == "exec"));
        var summary = PackageSummary.Build(report, new JobGate(0, 0, [], true, []), JobDepth.Standard, new HashSet<IndicatorCategory>(), [], outcome.Links);
        var highlight = Assert.Single(summary["highlights"]!["buildExecs"]!.AsArray())!;
        return (row, highlight, entry);
    }
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private static readonly StaticFieldValue Default = new(FieldValueBasis.NeverWritten, "false", false);

    private readonly S7Tree tree = new();
    #endregion
}
