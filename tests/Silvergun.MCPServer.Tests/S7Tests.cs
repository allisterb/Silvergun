namespace Silvergun.MCPServer.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

using Silvergun.CodeAnalysis.IL;
using Silvergun.MCPServer.Jobs;
using Silvergun.PackageAnalysis.NuGet;

/// <summary>
/// Task S7 §3, MCP, over a real completed job of <see cref="S7Fixtures.Package"/>: an <c>exec</c> row's <c>runs</c>, the
/// totals, <c>highlights.buildExecs</c> (loaded execs only), the gate's exit reasons, native code counted apart from failed
/// assemblies (B3), <c>noMethodBodies</c> (B2) and <c>list_files</c> kind <c>native</c>.
/// </summary>
[Collection(S7Collection.Name)]
public sealed class S7JobTests(S7Fixture fixture)
{
    #region Methods: get_build_integration
    [Fact]
    public void TheDotnetExecRow_RunsTheExe_WithWhatItsMainReaches()
    {
        var exec = ExecRow(r => Drill.U(r, "command")!.StartsWith("dotnet exec", StringComparison.Ordinal));

        var run = Assert.Single(exec["runs"]!.AsArray())!;
        Assert.Equal(S7Fixtures.AgentDll, Drill.U(run, "assembly"));
        Assert.Equal("analyzed", Drill.Str(run["status"]));
        Assert.Equal("tools", Drill.Str(run["role"]));
        Assert.Null(run["tfm"]);   // tools/ carries no TFM folder in the package model (NuGetPackage.TargetFrameworkOf)
        Assert.Equal(S7Fixtures.FixtureNamespace + ".Program", Drill.U(run["entryPoint"], "type"));
        Assert.Equal("Main", Drill.U(run["entryPoint"], "method"));
        Assert.Equal("complete", Drill.Str(run["closure"]));
        Assert.True(run["reached"]!.GetValue<int>() >= 10, run.ToJsonString());

        var reached = Counts(run["capabilities"]);
        foreach (var capability in new[] { "environmentProbe", "network", "fileSystem", "dynamicCodeLoading", "processExecution", "cryptography", "nativeInterop" })
            Assert.True(reached.GetValueOrDefault(capability) > 0, $"Main does not reach {capability}: {run["capabilities"]!.ToJsonString()}");

        var calls = run["calls"]!.AsArray();
        Assert.InRange(calls.Count, 1, 8);
        Assert.False(run.AsObject().ContainsKey("callsCut"));   // round 2: only the short form of an oversized row says so
        Assert.Equal(reached.Values.Sum(), run["callsTotal"]!.GetValue<int>());
        Assert.Equal("processExecution", Drill.Str(calls[0]!["capability"]));
        Assert.All(calls, c =>
        {
            Assert.StartsWith(S7Fixtures.FixtureNamespace + ".", Drill.U(c, "method"), StringComparison.Ordinal);
            Assert.False(string.IsNullOrEmpty(Drill.U(c, "api")));
        });
        // Dormant.Payload's Directory.Delete is in the assembly, not under Main.
        Assert.DoesNotContain(calls, c => Drill.U(c, "method")!.Contains("Dormant", StringComparison.Ordinal));
        var inAssembly = Counts(run["capabilitiesInAssembly"]);
        Assert.True(inAssembly["fileSystem"] > reached["fileSystem"], run.ToJsonString());
    }

    [Fact]
    public void TheNativeApphostRow_RunsNativeCode_WithNoEntryPoint()
    {
        var exec = ExecRow(r => Drill.U(r, "command")!.Contains("native.exe", StringComparison.Ordinal));

        var run = Assert.Single(exec["runs"]!.AsArray())!.AsObject();
        Assert.Equal(S7Fixtures.NativeExe, Drill.U(run, "assembly"));
        Assert.Equal("native", Drill.Str(run["status"]));
        Assert.False(run.ContainsKey("entryPoint"));
        Assert.False(run.ContainsKey("capabilities"));
    }

    // S8 review round 5 (rule change: a named package file counts as run) flipped this (was ..._HasNoRuns_ButStillNamesIt,
    // with no `runs` key): the copy row runs Agent.dll, and its file is loaded, so it gates.
    [Fact]
    public void ACommandThatOnlyNamesTheExe_RunsIt_AndStillNamesIt()
    {
        var exec = ExecRow(r => Drill.U(r, "command")!.StartsWith("copy", StringComparison.Ordinal)).AsObject();

        var run = Assert.Single(exec["runs"]!.AsArray())!;
        Assert.Equal(S7Fixtures.AgentDll, Drill.U(run, "assembly"));
        Assert.Equal(1, exec["runsTotal"]!.GetValue<int>());
        Assert.True(exec["gates"]!.GetValue<bool>());
        Assert.Equal([S7Fixtures.AgentDll], exec["packageFiles"]!.AsArray().Select(f => Drill.Str(f!["untrusted"])));
    }

    [Fact]
    public void AnExecInAFileNoBuildLoads_StillHasRuns()
    {
        var exec = Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "exec" && Drill.U(r, "file") == S7Fixtures.OrphanFile));

        Assert.Equal("none", Drill.Str(FileRow(S7Fixtures.OrphanFile)["load"]));
        Assert.Equal("analyzed", Drill.Str(Assert.Single(exec["runs"]!.AsArray())!["status"]));
    }

    [Fact]
    public void TheTotals_CountTheExecsRunningPackageCode_AllAndLoaded()
    {
        var totals = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.EntryDir, JobProtocol.IndexFile)))!["msbuild"]!["totals"]!;

        // S8 review round 5 changed 3 and 2 to 4 and 3: the auto file's copy of Agent.dll now runs it.
        Assert.Equal(4, totals["execsRunningPackageCode"]!.GetValue<int>());
        Assert.Equal(3, totals["loaded"]!["execsRunningPackageCode"]!.GetValue<int>());
    }

    [Fact]
    public void GetBuildIntegration_ServesTheRuns_AsStored_AndEveryPageIsChecked()
    {
        var (rows, _, _) = Drill.PageAll(c => fixture.Tools.GetBuildIntegration(fixture.JobId, type: "exec", cursor: c));

        var expected = fixture.Rows(r => Drill.Str(r["type"]) is "exec" or "file");
        Drill.SameRows(expected, rows, "get_build_integration type exec");
        // S8 review round 5 changed 3 to 4: the copy row runs Agent.dll now.
        Assert.Equal(4, rows.Count(r => r is JsonObject o && o.ContainsKey("runs")));
    }
    #endregion

    #region Methods: get_summary
    [Fact]
    // Review round 4 changed the order again (W7: native first; round 2: the Exe first, past 8 sink calls). An unseen run now
    // weighs 1000, more than any read run can (7 sink kinds x 100 + 99), so the native run is first.
    public void TheSummary_ListsTheLoadedExecsThatRunPackageCode_ByWeight_AndNotTheOrphans()
    {
        var highlights = fixture.Summary()["highlights"]!;

        var execs = highlights["buildExecs"]!.AsArray();
        // S8 review round 5 changed 2 to 3: the copy of Agent.dll now runs it, a second highlight of the same Exe, which
        // weighs as much as the dotnet exec one (their order between them is not pinned).
        Assert.Equal(3, highlights["buildExecsTotal"]!.GetValue<int>());
        Assert.Equal(3, execs.Count);
        Assert.All(execs, e => Assert.Equal(S7Fixtures.AutoFile, Drill.U(e, "file")));
        Assert.All(execs, e => Assert.Equal(1, e!["runsTotal"]!.GetValue<int>()));
        Assert.All(execs.Skip(1), e => Assert.Equal(S7Fixtures.AgentDll, Drill.U(Assert.Single(e!["runs"]!.AsArray()), "assembly")));
        Assert.All(execs.Skip(1), e => Assert.Equal("Collect", Drill.U(e, "target")));

        var exe = execs[1]!;
        Assert.Equal("Collect", Drill.U(exe, "target"));
        Assert.Equal("CoreCompile", Drill.U(exe["when"], "beforeTargets"));
        Assert.Null(exe["when"]!["afterTargets"]);
        Assert.True(exe["line"]!.GetValue<int>() > 1);
        var run = Assert.Single(exe["runs"]!.AsArray())!;
        Assert.Equal(S7Fixtures.AgentDll, Drill.U(run, "assembly"));
        Assert.Equal("Main", Drill.U(run["entryPoint"], "method"));
        Assert.True(Counts(run["capabilities"]).GetValueOrDefault("network") > 0);

        Assert.Equal("complete", Drill.Str(run["closure"]));
        var sinks = new[] { "processExecution", "network", "fileSystem", "registry", "dynamicCodeLoading", "nativeInterop", "environmentProbe" };
        Assert.True(Counts(run["capabilities"]).Where(c => sinks.Contains(c.Key)).Sum(c => c.Value) > 8, run["capabilities"]!.ToJsonString());

        var native = execs[0]!;
        Assert.Equal("Probe", Drill.U(native, "target"));
        Assert.Equal("Build", Drill.U(native["when"], "afterTargets"));
        Assert.Equal("native", Drill.Str(Assert.Single(native["runs"]!.AsArray())!["status"]));
    }

    [Fact]
    public void GetSummary_ServesTheStoredSummary_Checked()
    {
        var result = Drill.Checked(fixture.JobTools.GetSummary(fixture.JobId));

        var served = JsonNode.Parse(Drill.S(result).GetProperty("summary").GetRawText())!;
        Assert.True(JsonNode.DeepEquals(fixture.Summary()["highlights"], served["highlights"]), served["highlights"]!.ToJsonString());
    }

    [Fact]
    public void TheAssembliesPass_CountsTheNativeExeApart_FromTheAssemblyThatFailed()
    {
        var pass = fixture.Summary()["passes"]!["assemblies"]!;

        Assert.Equal(4, pass["files"]!.GetValue<int>());
        Assert.Equal(2, pass["analyzed"]!.GetValue<int>());
        Assert.Equal(1, pass["notAnalyzed"]!.GetValue<int>());
        Assert.Equal(1, pass["native"]!.GetValue<int>());
    }

    [Fact]
    public void EachAssembly_SaysWhetherItIsNative_AndTheReferenceAssembly_HasNoMethodBodies()
    {
        var assemblies = fixture.Summary()["assemblies"]!.AsArray().ToDictionary(a => Drill.U(a, "path")!, a => a!.AsObject());

        Assert.True(assemblies[S7Fixtures.NativeExe]["native"]!.GetValue<bool>());
        Assert.False(assemblies[S7Fixtures.NativeExe]["loaded"]!.GetValue<bool>());
        Assert.False(assemblies[S7Fixtures.BrokenDll]["native"]!.GetValue<bool>());
        Assert.False(assemblies[S7Fixtures.AgentDll]["native"]!.GetValue<bool>());

        var facade = assemblies[S7Fixtures.FacadeDll];
        Assert.True(facade["loaded"]!.GetValue<bool>());
        Assert.Equal("noMethodBodies", Drill.Str(facade["note"]));
        Assert.True(facade["referenceAssembly"]!.GetValue<bool>());
        Assert.Null(assemblies[S7Fixtures.AgentDll]["note"]);
        Assert.Null(assemblies[S7Fixtures.AgentDll]["referenceAssembly"]);
        Assert.Null(assemblies[S7Fixtures.BrokenDll]["note"]);
    }

    [Fact]
    public void TheGate_GivesEachExitCodeItsReason()
    {
        var gate = fixture.Summary()["gate"]!;

        Assert.Equal(Reason(gate["strictExitCode"]!.GetValue<int>()), Drill.Str(gate["strictExitReason"]));
        // Review W4: a default 0 beside a non-zero strict code is notGated, not clean.
        var (strict, @default) = (gate["strictExitCode"]!.GetValue<int>(), gate["defaultExitCode"]!.GetValue<int>());
        Assert.Equal(@default == 0 && strict != 0 ? "notGated" : Reason(@default), Drill.Str(gate["defaultExitReason"]));
    }
    #endregion

    #region Methods: list_files
    [Fact]
    public void ListFiles_TheNativeExe_IsKindNative_AndTheBrokenDll_IsStillAnAssembly()
    {
        var rows = Drill.PageAll(c => fixture.Tools.ListFiles(fixture.JobId, cursor: c)).Rows.ToDictionary(r => Drill.U(r, "path")!, r => Drill.Str(r["kind"]));

        Assert.Equal("native", rows[S7Fixtures.NativeExe]);
        Assert.Equal("assembly", rows[S7Fixtures.BrokenDll]);
        Assert.Equal("assembly", rows[S7Fixtures.AgentDll]);
        Assert.Equal("assembly", rows[S7Fixtures.FacadeDll]);
    }
    #endregion

    #region Methods: over the wire
    [Fact]
    public async Task TheRuns_OverTheSdkClient_AreTheStoredRows()
    {
        using var dirs = new TestDirs();
        var package = S7Fixtures.Package(dirs.Root);
        using var cts = new CancellationTokenSource(InProcess.JobTimeout);
        var stderr = new List<string>();
        await using var client = await ConnectAsync(dirs, stderr, cts.Token);
        var analyzed = await client.CallToolAsync(ToolNames.AnalyzePackage, new Dictionary<string, object?> { ["path"] = package }, cancellationToken: cts.Token);
        Assert.False(analyzed.IsError ?? false, Describe(analyzed));
        var jobId = InProcess.S(analyzed).GetProperty("jobId").GetString()!;
        while (true)
        {
            var wait = InProcess.S(await client.CallToolAsync(ToolNames.WaitForJob,
                new Dictionary<string, object?> { ["jobId"] = jobId, ["maxWaitSeconds"] = 10 }, cancellationToken: cts.Token));
            if (!wait.GetProperty("retry").GetBoolean())
            {
                Assert.True(wait.GetProperty("status").GetString() == "Succeeded", wait.GetRawText());
                break;
            }
        }

        // S8 review round 5: the copy row now runs Agent.dll too, so the exec rows can take more than one page: page them all.
        var served = new List<JsonNode>();
        string? cursor = null;
        do
        {
            var arguments = new Dictionary<string, object?> { ["jobId"] = jobId, ["type"] = "exec" };
            if (cursor is not null)
                arguments["cursor"] = cursor;
            var s = Drill.S(Drill.Checked(await client.CallToolAsync(ToolNames.GetBuildIntegration, arguments, cancellationToken: cts.Token)));
            served.AddRange(s.GetProperty("rows").EnumerateArray().Select(r => JsonNode.Parse(r.GetRawText())!));
            cursor = s.GetProperty("truncated").GetBoolean() ? s.GetProperty("next").GetString() : null;
        }
        while (cursor is not null);
        var summary = Drill.Checked(await client.CallToolAsync(ToolNames.GetSummary, new Dictionary<string, object?> { ["jobId"] = jobId }, cancellationToken: cts.Token));

        AssertSameExecRows(served);
        Assert.True(JsonNode.DeepEquals(fixture.Summary()["highlights"]!["buildExecs"],
            JsonNode.Parse(Drill.S(summary).GetProperty("summary").GetProperty("highlights").GetProperty("buildExecs").GetRawText())));
    }

    [Fact]
    public async Task TheRuns_OverRawJsonRpc_AreTheStoredRows()
    {
        using var dirs = new TestDirs();
        var package = S7Fixtures.Package(dirs.Root);
        using var rpc = await McpRpc.StartAsync(McpCli.Args(dirs), dirs.Root);
        var analyzed = await rpc.AnalyzeAsync(package);
        Assert.False(analyzed.IsError, analyzed.Text);
        var done = await rpc.WaitToEndAsync(analyzed.Str("jobId")!);
        Assert.True(done.Status == "Succeeded", done.Text);

        // S8 review round 5: the exec rows can take more than one page now (see the SDK client test): page them all.
        var served = new List<JsonNode>();
        string? cursor = null;
        do
        {
            var arguments = new JsonObject { ["jobId"] = analyzed.Str("jobId"), ["type"] = "exec" };
            if (cursor is not null)
                arguments["cursor"] = cursor;
            var page = await rpc.CallAsync(ToolNames.GetBuildIntegration, arguments);
            Assert.False(page.IsError, page.Text);
            Assert.True(page.Text.All(c => c < 0x80), "the get_build_integration text block is not ASCII");
            served.AddRange(page.S.GetProperty("rows").EnumerateArray().Select(r => JsonNode.Parse(r.GetRawText())!));
            cursor = page.S.GetProperty("truncated").GetBoolean() ? page.S.GetProperty("next").GetString() : null;
        }
        while (cursor is not null);
        var summary = await rpc.CallAsync(ToolNames.GetSummary, new JsonObject { ["jobId"] = analyzed.Str("jobId") });

        AssertSameExecRows(served);
        Assert.True(JsonNode.DeepEquals(fixture.Summary()["highlights"]!["buildExecs"],
            JsonNode.Parse(summary.S.GetProperty("summary").GetProperty("highlights").GetProperty("buildExecs").GetRawText())));
    }
    #endregion

    #region Methods: helpers
    private JsonNode ExecRow(Func<JsonObject, bool> keep) =>
        Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "exec" && Drill.U(r, "file") == S7Fixtures.AutoFile && keep(r)));

    private JsonNode FileRow(string file) => Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "file" && Drill.U(r, "file") == file));

    // The served exec rows (and the file rows a type filter keeps) are the stored ones of the shared entry: same package text.
    // S8 review round 5 changed 3 to 4 rows with runs: the copy that names Agent.dll now runs it.
    private void AssertSameExecRows(List<JsonNode> rows)
    {
        Drill.SameRows(fixture.Rows(r => Drill.Str(r["type"]) is "exec" or "file"), rows, "exec rows over the wire");
        Assert.Equal(4, rows.Count(r => r is JsonObject o && o.ContainsKey("runs")));
    }

    private static Dictionary<string, int> Counts(JsonNode? counts) =>
        counts!.AsObject().ToDictionary(p => p.Key, p => p.Value!.GetValue<int>());

    private static string Reason(int code) => code switch { 2 => "findings", 3 => "incomplete", 0 => "clean", _ => "other" };

    private static async Task<McpClient> ConnectAsync(TestDirs dirs, List<string> stderr, CancellationToken ct)
    {
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "silvergun-mcp-tests",
            Command = McpCli.Exe,
            Arguments = [.. McpCli.Args(dirs)],
            WorkingDirectory = dirs.Root,
            StandardErrorLines = line => { lock (stderr) stderr.Add(line); },
            EnvironmentVariables = new Dictionary<string, string?> { ["NO_COLOR"] = "1", ["DOTNET_STARTUP_HOOKS"] = null },
        });
        return await McpClient.CreateAsync(transport, cancellationToken: ct);
    }

    private static string Describe(CallToolResult result) => string.Join('\n', result.Content.OfType<TextContentBlock>().Select(t => t.Text));
    #endregion
}

/// <summary>Task S7 D4/B1–B3: the guide tells the agent what the new fields mean.</summary>
public sealed class S7GuideTests
{
    [Theory]
    [InlineData("`runs`")]
    [InlineData("highlights.buildExecs")]
    [InlineData("closure: cut")]
    [InlineData("capabilitiesInAssembly")]
    [InlineData("noMethodBodies")]
    [InlineData("native: true")]
    [InlineData("`incomplete`")]
    [InlineData("`findings`")]
    public void TheGuide_ExplainsTheS7Field(string text) => Assert.Contains(text, GuideResource.Text, StringComparison.Ordinal);
}

/// <summary>
/// Task S7 B3 on the existing <see cref="Fixtures.Unloadable"/> package: an MZ header then garbage is a malformed PE, so it
/// stays an assembly that was not analyzed, never native code.
/// </summary>
public sealed class S7UnloadableTests
{
    [Fact]
    public async Task TheUnloadablePackage_IsNotAnalyzedOne_NativeZero_AndKindAssembly()
    {
        using var dirs = new TestDirs();
        var package = Fixtures.Unloadable(dirs.Root);
        var tools = InProcess.Tools(dirs, out var manager);
        var drill = new DrillTools(manager);
        var done = await InProcess.RunToEndAsync(manager, package);
        Assert.True(done.State == JobState.Completed, $"{done.State} {done.Reason}");

        var summary = InProcess.S(tools.GetSummary(done.JobId)).GetProperty("summary");
        var files = Drill.PageAll(c => drill.ListFiles(done.JobId, cursor: c)).Rows;

        var pass = summary.GetProperty("passes").GetProperty("assemblies");
        Assert.Equal(1, pass.GetProperty("notAnalyzed").GetInt32());
        Assert.Equal(0, pass.GetProperty("native").GetInt32());
        Assert.False(Assert.Single(summary.GetProperty("assemblies").EnumerateArray()).GetProperty("native").GetBoolean());
        Assert.Equal("assembly", Drill.Str(Assert.Single(files, r => Drill.U(r, "path") == "lib/netstandard2.0/Broken.dll")["kind"]));
    }
}

/// <summary>
/// Task S7 D4 and B1–B3 on <see cref="PackageSummary.Build"/> directly, over a real MSBuild pass and a hand-made capability
/// report (own calls do not survive JSON, so this is the only way to stage many reached calls): <c>highlights.buildExecs</c>
/// holds loaded links only, the most sinks first, and stays within <see cref="PackageSummary.BudgetChars"/> with every
/// package string escaped; the exit reasons; native and noMethodBodies.
/// </summary>
public sealed class S7SummaryTests : IDisposable
{
    #region Methods: buildExecs
    [Fact]
    public void BuildExecs_HoldOnlyTheLoadedExecs_AndTheTotalCountsThem()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        tree.Add("tools/orphan.targets", Project(Target("Orphan", "", "dotnet &quot;$(MSBuildThisFileDirectory)X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", Exe("tools/X.dll", Capability.Network, 2))]);

        var (_, links) = tree.Links(report);
        var highlights = Summary(report, links)["highlights"]!;

        Assert.Equal(2, links.Count);
        Assert.Equal(1, highlights["buildExecsTotal"]!.GetValue<int>());
        var exec = Assert.Single(highlights["buildExecs"]!.AsArray())!;
        Assert.Equal(AutoTargets, Drill.U(exec, "file"));
        Assert.Equal("Collect", Drill.U(exec, "target"));
    }

    [Fact]
    public void BuildExecs_PutTheExecWhoseRunsReachTheMostSinksFirst()
    {
        tree.Add("tools/Few.dll", "MZ");
        tree.Add("tools/Many.dll", "MZ");
        tree.Add(AutoTargets, Project(
            Target("First", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Few.dll&quot;")
            + Target("Second", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Many.dll&quot;")));
        var report = tree.Report([tree.Row("tools/Few.dll", Exe("tools/Few.dll", Capability.Network, 1)), tree.Row("tools/Many.dll", Exe("tools/Many.dll", Capability.ProcessExecution, 5))]);

        var execs = Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray();

        Assert.Equal(["Second", "First"], execs.Select(e => Drill.U(e, "target")));
    }

    [Fact]
    public void BuildExecs_AnExecRunningANotAnalyzedAssembly_IsListed_WithItsStatus()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", null, "could not read it")]);

        var run = Assert.Single(Assert.Single(Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray())!["runs"]!.AsArray())!.AsObject();

        Assert.Equal("notAnalyzed", Drill.Str(run["status"]));
        Assert.False(run.ContainsKey("entryPoint"));
    }

    /// <summary>Spec D2: a <c>notAnalyzed</c> run carries the assembly's skip reason, verbatim (escaped).</summary>
    [Fact]
    public void BuildExecs_ANotAnalyzedRun_CarriesTheSkipReason()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", null, "metadata table 0x02 is truncated")]);

        var run = Assert.Single(Assert.Single(Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray())!["runs"]!.AsArray())!;

        Assert.Contains("metadata table 0x02 is truncated", run.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public void BuildExecs_AnAnalyzedLibrary_HasANullEntryPoint_AndClosureNone()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", new CapabilityReport("X", tree.Full("tools/X.dll"), DateTimeOffset.UnixEpoch, [Finding("A.B", "C", Capability.Network)], 1, 1, 0, []))]);

        var run = Assert.Single(Assert.Single(Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray())!["runs"]!.AsArray())!.AsObject();

        Assert.Equal("analyzed", Drill.Str(run["status"]));
        Assert.True(run.ContainsKey("entryPoint"));
        Assert.Null(run["entryPoint"]);
        Assert.Equal("none", Drill.Str(run["closure"]));
        Assert.Equal(1, Counts(run["capabilitiesInAssembly"])["network"]);
    }

    /// <summary>
    /// The maximum: more loaded execs than the highlight cap, each running its own Exe whose Main reaches many sinks, every
    /// package string (file, target, BeforeTargets, entry point, callers, APIs) long and hostile. The summary still fits.
    /// </summary>
    [Fact]
    public void TheSummary_WithManyLoadedExecsRunningHostileCode_FitsTheBudget_WithEveryCharEscaped()
    {
        const int execs = 60;
        var hostile = Hostile.Mix + DrillFixtures.LongCjk(300);
        var targets = string.Concat(Enumerable.Range(0, execs).Select(i =>
            Target($"T{i:D2}_{Xml(hostile)}", $"BeforeTargets=\"CoreCompile;{Xml(hostile)}\"", $"dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/A{i:D2}.dll&quot; {Xml(hostile)}")));
        tree.Add(AutoTargets, Project(targets));
        var rows = Enumerable.Range(0, execs).Select(i =>
        {
            tree.Add($"tools/A{i:D2}.dll", "MZ");
            return tree.Row($"tools/A{i:D2}.dll", Exe($"tools/A{i:D2}.dll", Capability.ProcessExecution, 40, hostile));
        }).ToList();
        var report = tree.Report(rows);

        var (_, links) = tree.Links(report);
        var summary = Summary(report, links);
        var json = summary.ToJsonString(JobProtocol.JsonOptions);

        Assert.Equal(execs, links.Count(l => l.Loaded));
        Assert.True(json.Length <= PackageSummary.BudgetChars, $"the summary is {json.Length} chars (budget {PackageSummary.BudgetChars})");
        Assert.True(json.All(c => c < 0x80), "the summary is not ASCII");
        Hostile.AssertNoneRaw(json, "the summary");
        Assert.DoesNotContain("<<<", json);
        Assert.Equal(execs, summary["highlights"]!["buildExecsTotal"]!.GetValue<int>());
        Walk(summary);
    }

    /// <summary>
    /// Under the same maximum, at least one build exec survives the cut: otherwise long hostile names in the run code empty
    /// the highlight list (and every other list, at cap 0) while <c>buildExecsTotal</c> says they exist.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(300)]
    public void TheSummary_WithManyLoadedExecsRunningHostileCode_StillShowsABuildExec(int cjk)
    {
        const int execs = 60;
        var hostile = Hostile.Mix + DrillFixtures.LongCjk(cjk);
        tree.Add(AutoTargets, Project(string.Concat(Enumerable.Range(0, execs).Select(i =>
            Target($"T{i:D2}_{Xml(hostile)}", "BeforeTargets=\"CoreCompile\"", $"dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/A{i:D2}.dll&quot;")))));
        var report = tree.Report([.. Enumerable.Range(0, execs).Select(i =>
        {
            tree.Add($"tools/A{i:D2}.dll", "MZ");
            return tree.Row($"tools/A{i:D2}.dll", Exe($"tools/A{i:D2}.dll", Capability.ProcessExecution, 40, hostile));
        })]);

        var links = tree.Links(report).Links;
        var summary = Summary(report, links);

        var one = BuildExecJson.Highlight(links[0], links[0].File.Name, t => t).ToJsonString(JobProtocol.JsonOptions).Length;
        Assert.True(summary.ToJsonString(JobProtocol.JsonOptions).Length <= PackageSummary.BudgetChars);
        Assert.True(summary["highlights"]!["buildExecs"]!.AsArray().Count > 0,
            $"no build exec fits: one highlight alone is {one} chars, the summary budget {PackageSummary.BudgetChars}");
    }
    #endregion

    // ---- review round 1 ----

    /// <summary>Review W7: a link whose code Silvergun did not fully see comes before every fully seen one, whatever its sinks.</summary>
    [Fact]
    public void BuildExecs_PutTheUnseenFirst_ThenTheMostSinks()
    {
        foreach (var name in new[] { "Many", "Few", "Skipped", "Unread" })
            tree.Add($"tools/{name}.dll", "MZ");
        tree.Add(AutoTargets, Project(
            Target("Many", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Many.dll&quot;")
            + Target("Few", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Few.dll&quot;")
            + Target("Skipped", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Skipped.dll&quot;")
            + Target("Unread", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Unread.dll&quot;")));
        var unread = Exe("tools/Unread.dll", Capability.Network, 1);
        unread = unread with { UnreadMethods = new HashSet<OwnMethod> { unread.OwnCalls[0].Callee } };
        var report = tree.Report(
        [
            tree.Row("tools/Many.dll", Exe("tools/Many.dll", Capability.ProcessExecution, 6)),
            tree.Row("tools/Few.dll", Exe("tools/Few.dll", Capability.Network, 2)),
            tree.Row("tools/Skipped.dll", null, "could not read it"),
            tree.Row("tools/Unread.dll", unread),
        ]);

        var targets = Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray().Select(e => Drill.U(e, "target")).ToList();

        Assert.Equal(["Skipped", "Unread"], targets.Take(2).Order(StringComparer.Ordinal));
        Assert.Equal(["Many", "Few"], targets.Skip(2));
    }

    /// <summary>Review round 2 (W-A): scripts Silvergun does not read as code are not "unseen" code, so four of them do not
    /// outrank one complete exec that reaches network sinks.</summary>
    [Fact]
    public void BuildExecs_FourScriptExecs_DoNotOutrankACompleteExecWithSinks()
    {
        tree.Add("tools/X.dll", "MZ");
        var scripts = Enumerable.Range(0, 4).Select(i => (Rel: $"tools/s{i}.cmd", Full: tree.Add($"tools/s{i}.cmd", "@echo off\n"))).ToList();
        tree.Add(AutoTargets, Project(
            string.Concat(scripts.Select((x, i) => Target($"Script{i}", "BeforeTargets=\"CoreCompile\"", $"&quot;$(MSBuildThisFileDirectory)../{x.Rel}&quot;")))
            + Target("Exe", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", Exe("tools/X.dll", Capability.Network, 2))])
            with { Scripts = [.. scripts.Select(x => new PackageScript(x.Rel, x.Full, PackageItemRole.Tools))] };

        var execs = Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray();

        Assert.Equal(5, execs.Count);
        Assert.Equal("Exe", Drill.U(execs[0], "target"));
    }

    [Fact]
    public void BuildExecs_AScriptRun_ShowsTheScriptsPath_AndAnUnlistedFileSaysSo()
    {
        var script = tree.Add("tools/run.cmd", "@echo off\n");
        tree.Add("tools/other.bin", "x");
        tree.Add(AutoTargets, Project(
            Target("Script", "BeforeTargets=\"CoreCompile\"", "&quot;$(MSBuildThisFileDirectory)../tools/run.cmd&quot;")
            + Target("Other", "BeforeTargets=\"CoreCompile\"", "&quot;$(MSBuildThisFileDirectory)../tools/other.bin&quot;")));
        var report = tree.Report([]) with { Scripts = [new PackageScript("tools/run.cmd", script, PackageItemRole.Tools)] };

        var runs = Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray()
            .ToDictionary(e => Drill.U(e, "target")!, e => Assert.Single(e!["runs"]!.AsArray())!);

        Assert.Equal("tools/run.cmd", Drill.U(runs["Script"], "assembly"));
        Assert.Equal("notAssembly", Drill.Str(runs["Script"]["status"]));
        Assert.Equal("<unlisted>", Drill.U(runs["Other"], "assembly"));
    }

    /// <summary>Review round 2 (W-A): an analyzed library has no entry point to walk, which is not unseen code (W7 ranked it first).</summary>
    [Fact]
    public void BuildExecs_AnAnalyzedLibrary_DoesNotOutrankAnExeWithASink()
    {
        tree.Add("tools/Lib.dll", "MZ");
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(
            Target("Lib", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/Lib.dll&quot;")
            + Target("Exe", "AfterTargets=\"Build\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report(
        [
            tree.Row("tools/Lib.dll", new CapabilityReport("L", tree.Full("tools/Lib.dll"), DateTimeOffset.UnixEpoch, [], 1, 1, 0, [])),
            tree.Row("tools/X.dll", Exe("tools/X.dll", Capability.Network, 1)),
        ]);

        var execs = Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray();

        Assert.Equal(["Exe", "Lib"], execs.Select(e => Drill.U(e, "target")));
    }

    // Review round 4 replaced "one unseen run weighs 8 sink calls" (round 2, W-A): a run's weight is now 1000 when unseen, plus
    // 100 per distinct sink capability, plus min(sink calls, 99). The three pins below are the round-4 ranking rules.

    /// <summary>An unseen run outranks any read run: the most a read run can reach is every sink kind (7) with many calls.</summary>
    [Fact]
    public void BuildExecs_AnUnseenRun_OutranksAReadRunReachingEverySinkKind()
    {
        var all = new[] { Capability.ProcessExecution, Capability.Network, Capability.FileSystem, Capability.Registry, Capability.DynamicCodeLoading, Capability.NativeInterop, Capability.EnvironmentProbe };
        var report = Ranked(("Skipped", null), ("Everything", ExeOf("tools/Everything.dll", [.. all.Select(c => (c, 20))])));

        Assert.Equal(["Skipped", "Everything"], Order(report));
    }

    /// <summary>The decoy-volume case: two sink kinds with two calls outrank one kind with sixty.</summary>
    [Fact]
    public void BuildExecs_TwoSinkKindsWithTwoCalls_OutrankOneKindWithSixty()
    {
        var report = Ranked(
            ("Volume", ExeOf("tools/Volume.dll", (Capability.FileSystem, 60))),
            ("Kinds", ExeOf("tools/Kinds.dll", (Capability.Network, 1), (Capability.ProcessExecution, 1))));

        Assert.Equal(["Kinds", "Volume"], Order(report));
    }

    [Fact]
    public void BuildExecs_ForEqualSinkKinds_MoreCallsRankHigher()
    {
        var report = Ranked(
            ("Three", ExeOf("tools/Three.dll", (Capability.Network, 3))),
            ("Five", ExeOf("tools/Five.dll", (Capability.Network, 5))));

        Assert.Equal(["Five", "Three"], Order(report));
    }

    [Fact]
    public void BuildExecs_NonSinkCapabilities_AddNoWeight()
    {
        var report = Ranked(
            ("Crypto", ExeOf("tools/Crypto.dll", (Capability.Cryptography, 50), (Capability.ReflectionInvocation, 50))),
            ("One", ExeOf("tools/One.dll", (Capability.Network, 1))));

        Assert.Equal(["One", "Crypto"], Order(report));
    }

    /// <summary>
    /// Review round 4 (C1): eight decoy DLLs that reach nothing, then the payload, in one command. Every run is kept
    /// (no cap of 8), and the payload is rendered first in the row (4 of 9) and in the highlight (2 of 9).
    /// </summary>
    [Fact]
    public void ADecoyChain_KeepsEveryRun_AndShowsThePayloadFirst_InTheRowAndTheHighlight()
    {
        var names = Enumerable.Range(1, 8).Select(i => $"tools/d{i}.dll").Append("tools/evil.dll").ToList();
        foreach (var name in names)
            tree.Add(name, "MZ");
        var command = string.Join(" &amp;&amp; ", names.Select(n => $"dotnet &quot;$(MSBuildThisFileDirectory)../{n}&quot;"));
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", command)));
        var report = tree.WithScripts(tree.Report([.. names.Select(n => tree.Row(n, n.EndsWith("evil.dll", StringComparison.Ordinal)
            ? ExeOf(n, (Capability.Network, 1), (Capability.ProcessExecution, 1))
            : ExeOf(n)))]));
        var paths = new PackagePaths();
        foreach (var file in Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(tree.Root, file).Replace(Path.DirectorySeparatorChar, '/');
            paths.Add(file, rel, rel);
        }
        var dir = Directory.CreateDirectory(Path.Combine(tree.Root, "..", "job-decoys")).FullName;

        var outcome = MsBuildRows.Analyze(report, tree.Root, Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories).ToList());
        MsBuildRows.Write(dir, report, outcome, paths, []);
        var summary = Summary(report, outcome.Links);

        var link = Assert.Single(outcome.Links);
        Assert.Equal(9, link.Exec.Runs.Count);
        var row = Assert.Single(Drill.Lines(dir, JobProtocol.MsBuildFile, r => Drill.Str(r["type"]) == "exec"));
        Assert.Equal(9, row["runsTotal"]!.GetValue<int>());
        Assert.Equal(4, row["runs"]!.AsArray().Count);
        Assert.Equal("tools/evil.dll", Drill.U(row["runs"]![0], "assembly"));
        var highlight = Assert.Single(summary["highlights"]!["buildExecs"]!.AsArray())!;
        Assert.Equal(9, highlight["runsTotal"]!.GetValue<int>());
        Assert.Equal("tools/evil.dll", Drill.U(highlight["runs"]![0], "assembly"));
    }

    /// <summary>
    /// Review round 5 (S1): four unreadable garbage DLLs outweigh the payload (1000 each), but the heaviest read run that
    /// reaches a sink keeps a place in a cut list: it takes the last of the row's 4 slots and the highlight's 2.
    /// </summary>
    [Fact]
    public void FourUnseenDecoysThenAPayload_ThePayloadKeepsAPlace_InTheRowAndTheHighlight()
    {
        var (row, highlight) = Rendered(
            ("g1", null), ("g2", null), ("g3", null), ("g4", null),
            ("evil", ExeOf("tools/evil.dll", (Capability.Network, 2))));

        Assert.Equal(5, row["runsTotal"]!.GetValue<int>());
        Assert.Equal(5, highlight["runsTotal"]!.GetValue<int>());
        var rowRuns = row["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")).ToList();
        var highlightRuns = highlight["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")).ToList();
        Assert.Equal(4, rowRuns.Count);
        Assert.Contains("tools/evil.dll", rowRuns);
        Assert.Equal("tools/evil.dll", rowRuns[^1]);
        Assert.Equal(2, highlightRuns.Count);
        Assert.Contains("tools/evil.dll", highlightRuns);
        Assert.Equal(3, rowRuns.Count(r => r!.StartsWith("tools/g", StringComparison.Ordinal)));
    }

    [Fact]
    public void AllRunsUnseen_TheCutListIsTheHeaviestFirst_Unchanged()
    {
        var (row, highlight) = Rendered(("g1", null), ("g2", null), ("g3", null), ("g4", null), ("g5", null));

        Assert.Equal(["tools/g1.dll", "tools/g2.dll", "tools/g3.dll", "tools/g4.dll"], row["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
        Assert.Equal(["tools/g1.dll", "tools/g2.dll"], highlight["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
    }

    [Fact]
    public void AReadRunReachingNoSink_IsNotPromotedIntoTheCutList()
    {
        var (row, highlight) = Rendered(("g1", null), ("g2", null), ("g3", null), ("g4", null), ("quiet", ExeOf("tools/quiet.dll", (Capability.Cryptography, 3))));

        Assert.DoesNotContain("tools/quiet.dll", row["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
        Assert.DoesNotContain("tools/quiet.dll", highlight["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
    }

    [Fact]
    public void APayloadAlreadyInTheCutList_IsNotRepeated()
    {
        var (row, _) = Rendered(("g1", null), ("evil", ExeOf("tools/evil.dll", (Capability.Network, 2))), ("g2", null));

        Assert.Equal(["tools/g1.dll", "tools/g2.dll", "tools/evil.dll"], row["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
    }

    /// <summary>Review C1: a reached method whose body could not be read makes the closure <c>unread</c>, with its count.</summary>
    [Fact]
    public void ARunThatReachesAnUnreadMethod_HasClosureUnread_AndTheCount()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var exe = Exe("tools/X.dll", Capability.Network, 3);
        exe = exe with { UnreadMethods = new HashSet<OwnMethod> { exe.OwnCalls[0].Callee, exe.OwnCalls[1].Callee } };
        var report = tree.Report([tree.Row("tools/X.dll", exe)]);

        var run = Assert.Single(Assert.Single(Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray())!["runs"]!.AsArray())!;

        Assert.Equal("unread", Drill.Str(run["closure"]));
        Assert.Equal(2, run["unread"]!.GetValue<int>());
    }

    [Fact]
    public void ACompleteRun_HasNoUnreadCount()
    {
        tree.Add("tools/X.dll", "MZ");
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", "dotnet &quot;$(MSBuildThisFileDirectory)../tools/X.dll&quot;")));
        var report = tree.Report([tree.Row("tools/X.dll", Exe("tools/X.dll", Capability.Network, 3))]);

        var run = Assert.Single(Assert.Single(Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray())!["runs"]!.AsArray())!.AsObject();

        Assert.Equal("complete", Drill.Str(run["closure"]));
        Assert.False(run.ContainsKey("unread"));
    }

    /// <summary>
    /// Review C3: one exec whose command runs four analyzed DLLs, each reaching many calls with long hostile names. Whole, the
    /// row is far past <see cref="RowWriter.MaxRowChars"/>; it must still be written (degraded), with its command and runs.
    /// </summary>
    [Fact]
    public void AnExecRowRunningFourHostileExes_IsStillWritten_WithItsCommandAndRuns()
    {
        var hostile = Hostile.Mix + DrillFixtures.LongCjk(300);
        var names = Enumerable.Range(0, 4).Select(i => $"tools/A{i}.dll").ToList();
        foreach (var name in names)
            tree.Add(name, "MZ");
        var command = string.Join(" &amp;&amp; ", names.Select(n => $"dotnet &quot;$(MSBuildThisFileDirectory)../{n}&quot;"));
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", command)));
        var report = tree.WithScripts(tree.Report([.. names.Select(n => tree.Row(n, Exe(n, Capability.ProcessExecution, 40, hostile)))]));
        var paths = new PackagePaths();
        foreach (var file in Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(tree.Root, file).Replace(Path.DirectorySeparatorChar, '/');
            paths.Add(file, rel, rel);
        }
        var dir = Directory.CreateDirectory(Path.Combine(tree.Root, "..", "job")).FullName;

        var outcome = MsBuildRows.Analyze(report, tree.Root, Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories).ToList());
        var entry = MsBuildRows.Write(dir, report, outcome, paths, []);

        var lines = File.ReadAllLines(Path.Combine(dir, JobProtocol.MsBuildFile));
        Assert.All(lines, l => Assert.True(l.Length <= RowWriter.MaxRowChars && l.All(c => c < 0x80), $"a row of {l.Length} chars"));
        var exec = Assert.Single(Drill.Lines(dir, JobProtocol.MsBuildFile, r => Drill.Str(r["type"]) == "exec")).AsObject();
        // The runs are cut to their counts before any fit would cut the command, so the command keeps every DLL it runs.
        Assert.StartsWith("dotnet ", Drill.U(exec, "command"), StringComparison.Ordinal);
        Assert.All(names, n => Assert.Contains(n, Drill.U(exec, "command")!, StringComparison.Ordinal));
        Assert.All(exec["runs"]!.AsArray(), r => Assert.Null(r!["calls"]));
        Assert.Equal(names, exec["runs"]!.AsArray().Select(r => Drill.U(r, "assembly")));
        Assert.Equal(4, exec["runsTotal"]!.GetValue<int>());
        var runs = exec["runs"]!.AsArray();
        Assert.Equal(4, runs.Count);
        Assert.All(runs, r => Assert.Equal("analyzed", Drill.Str(r!["status"])));
        // Review round 2: the short form says what it left out.
        Assert.All(runs, r => Assert.True(r!["callsCut"]?.GetValue<bool>() == true, r.ToJsonString()));
        Assert.All(runs, r => Assert.Null(r!["capabilitiesInAssembly"]));
        Assert.All(runs, r => Assert.NotNull(r!["capabilities"]));
        Assert.Equal(1, entry["totals"]!["execsRunningPackageCode"]!.GetValue<int>());
    }

    #region Methods: gate (B1)
    [Theory]
    // Review W4: default mode exits 0 over findings it does not gate, which is notGated, not clean (was "clean").
    [InlineData(2, 0, "findings", "notGated")]
    [InlineData(3, 0, "incomplete", "notGated")]
    [InlineData(3, 3, "incomplete", "incomplete")]
    [InlineData(2, 3, "findings", "incomplete")]
    [InlineData(0, 0, "clean", "clean")]
    public void TheGate_NamesWhatEachExitCodeMeans(int strict, int @default, string strictReason, string defaultReason)
    {
        var gate = Summary(tree.Report([]), [], new JobGate(strict, @default, strict == 2 ? [JobGate.YaraReason] : [], strict != 3 && @default != 3, []))["gate"]!;

        Assert.Equal(strictReason, Drill.Str(gate["strictExitReason"]));
        Assert.Equal(defaultReason, Drill.Str(gate["defaultExitReason"]));
        Assert.Equal(strict, gate["strictExitCode"]!.GetValue<int>());
    }
    #endregion

    #region Methods: assemblies (B2, B3)
    [Fact]
    public void ThePass_CountsNativeCodeApart_AndEachAssemblySaysWhetherItIsNative()
    {
        var report = tree.Report(
            [tree.Row("lib/net10.0/native.dll", null), tree.Row("lib/net10.0/broken.dll", null), tree.Row("lib/net10.0/ok.dll", Exe("lib/net10.0/ok.dll", Capability.Network, 1))],
            [Native("lib/net10.0/native.dll"), Native("lib/net10.0/broken.dll") with { Kind = NativeBinaryKind.Malformed }]);

        var summary = Summary(report, []);

        var pass = summary["passes"]!["assemblies"]!;
        Assert.Equal(3, pass["files"]!.GetValue<int>());
        Assert.Equal(1, pass["analyzed"]!.GetValue<int>());
        Assert.Equal(1, pass["notAnalyzed"]!.GetValue<int>());
        Assert.Equal(1, pass["native"]!.GetValue<int>());
        Assert.Equal([true, false, false], summary["assemblies"]!.AsArray().Select(a => a!["native"]!.GetValue<bool>()));
    }

    [Fact]
    public void AnAssemblyWithAClrHeaderThatCouldNotBeRead_IsNotNative()
    {
        var report = tree.Report([tree.Row("lib/net10.0/clr.dll", null)], [Native("lib/net10.0/clr.dll") with { ClrHeader = true }]);

        var pass = Summary(report, [])["passes"]!["assemblies"]!;

        Assert.Equal(1, pass["notAnalyzed"]!.GetValue<int>());
        Assert.Equal(0, pass["native"]!.GetValue<int>());
    }

    [Fact]
    public void AnAnalyzedAssemblyWithNoMethodBodies_HasTheNote_AndOneWithBodiesDoesNot()
    {
        var report = tree.Report(
        [
            tree.Row("lib/net10.0/empty.dll", new CapabilityReport("E", tree.Full("lib/net10.0/empty.dll"), DateTimeOffset.UnixEpoch, [], 0, 0, 0, [])),
            tree.Row("lib/net10.0/full.dll", new CapabilityReport("F", tree.Full("lib/net10.0/full.dll"), DateTimeOffset.UnixEpoch, [], 3, 3, 0, [])),
            tree.Row("lib/net10.0/unread.dll", null),
        ]);

        var notes = Summary(report, [])["assemblies"]!.AsArray().Select(a => Drill.Str(a!["note"])).ToList();

        Assert.Equal(["noMethodBodies", null, null], notes);
    }

    [Fact]
    public void AnAssemblyMarkedAsAReferenceAssembly_SaysSo()
    {
        var reference = Metadata(["System.Runtime.CompilerServices.ReferenceAssemblyAttribute"]);
        var report = tree.Report(
        [
            tree.Row("ref/net10.0/r.dll", new CapabilityReport("R", tree.Full("ref/net10.0/r.dll"), DateTimeOffset.UnixEpoch, [], 0, 0, 0, []), metadata: reference),
            tree.Row("lib/net10.0/l.dll", new CapabilityReport("L", tree.Full("lib/net10.0/l.dll"), DateTimeOffset.UnixEpoch, [], 1, 1, 0, []), metadata: Metadata([])),
        ]);

        var assemblies = Summary(report, [])["assemblies"]!.AsArray();

        Assert.True(assemblies[0]!["referenceAssembly"]!.GetValue<bool>());
        Assert.Null(assemblies[1]!["referenceAssembly"]);
    }

    public void Dispose() => tree.Dispose();
    #endregion

    #region Methods: helpers
    private static JsonObject Summary(PackageCapabilityReport report, IReadOnlyList<PackageAnalysis.NuGet.MsBuild.BuildExecLink> links, JobGate? gate = null) =>
        PackageSummary.Build(report, gate ?? new JobGate(0, 0, [], true, []), JobDepth.Standard, new HashSet<IndicatorCategory>(), [], links);

    // An Exe whose Main calls `helpers` own methods, each with one finding of `capability`; names carry `hostile` when given.
    private CapabilityReport Exe(string relative, Capability capability, int helpers, string hostile = "")
    {
        var entry = OwnMethod.Of("Acme.Program" + hostile, "Main" + hostile);
        var findings = Enumerable.Range(0, helpers).Select(i => Finding($"Acme.Helper{i}{hostile}", $"Run{hostile}", capability, $"System.Diagnostics.Process.Start{hostile}")).ToList();
        return new CapabilityReport("A", tree.Full(relative), DateTimeOffset.UnixEpoch, findings, helpers + 1, helpers + 1, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [.. findings.Select(f => new OwnCall(entry, OwnMethod.Of(f.CallerType, f.CallerMethod), false))],
        };
    }

    private static ApiCallFinding Finding(string type, string method, Capability capability, string api = "System.Api.Call") => new(capability, ApiCallKind.Call, type, method, api);

    // An Exe whose Main calls one helper per finding, each finding of the given capability.
    private CapabilityReport ExeOf(string relative, params (Capability Capability, int Calls)[] calls)
    {
        var entry = new OwnMethod("Acme.Program", "Main");
        var findings = calls.SelectMany((c, k) => Enumerable.Range(0, c.Calls).Select(i => Finding($"Acme.H{k}x{i}", "Run", c.Capability))).ToList();
        return new CapabilityReport("A", tree.Full(relative), DateTimeOffset.UnixEpoch, findings, findings.Count + 1, findings.Count + 1, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [.. findings.Select(f => new OwnCall(entry, OwnMethod.Of(f.CallerType, f.CallerMethod), false))],
        };
    }

    // One exec running tools/<name>.dll for each pair, in order (a null report: an assembly that was not read); its stored
    // exec row and its summary highlight.
    private (JsonNode Row, JsonNode Highlight) Rendered(params (string Name, CapabilityReport? Report)[] runs)
    {
        foreach (var (name, _) in runs)
            tree.Add($"tools/{name}.dll", "MZ");
        var command = string.Join(" &amp;&amp; ", runs.Select(r => $"dotnet &quot;$(MSBuildThisFileDirectory)../tools/{r.Name}.dll&quot;"));
        tree.Add(AutoTargets, Project(Target("Collect", "BeforeTargets=\"CoreCompile\"", command)));
        var report = tree.WithScripts(tree.Report([.. runs.Select(r => tree.Row($"tools/{r.Name}.dll", r.Report, r.Report is null ? "not a valid CLR module" : null))]));
        var paths = new PackagePaths();
        foreach (var file in Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(tree.Root, file).Replace(Path.DirectorySeparatorChar, '/');
            paths.Add(file, rel, rel);
        }
        var dir = Directory.CreateDirectory(Path.Combine(tree.Root, "..", "job-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        var outcome = MsBuildRows.Analyze(report, tree.Root, Directory.EnumerateFiles(tree.Root, "*", SearchOption.AllDirectories).ToList());
        MsBuildRows.Write(dir, report, outcome, paths, []);
        var row = Assert.Single(Drill.Lines(dir, JobProtocol.MsBuildFile, r => Drill.Str(r["type"]) == "exec"));
        var highlight = Assert.Single(Summary(report, outcome.Links)["highlights"]!["buildExecs"]!.AsArray())!;
        return (row, highlight);
    }

    // One loaded exec per (target, report) pair, running tools/<target>.dll; a null report is an assembly that was not read.
    private PackageCapabilityReport Ranked(params (string Name, CapabilityReport? Report)[] runs)
    {
        foreach (var (name, _) in runs)
            tree.Add($"tools/{name}.dll", "MZ");
        tree.Add(AutoTargets, Project(string.Concat(runs.Select(r =>
            Target(r.Name, "AfterTargets=\"Build\"", $"dotnet &quot;$(MSBuildThisFileDirectory)../tools/{r.Name}.dll&quot;")))));
        return tree.Report([.. runs.Select(r => tree.Row($"tools/{r.Name}.dll", r.Report, r.Report is null ? "could not read it" : null))]);
    }

    private List<string?> Order(PackageCapabilityReport report) =>
        [.. Summary(report, tree.Links(report).Links)["highlights"]!["buildExecs"]!.AsArray().Select(e => Drill.U(e, "target"))];

    private static NativeBinary Native(string relative) =>
        new(relative, NativeBinaryFormat.PE, NativeBinaryKind.SharedLibrary, "x64", NativeBinaryCode.Native, PackageItemRole.Lib, 1024, new string('b', 64));

    private static AssemblyMetadataInfo Metadata(IReadOnlyList<string> attributes) =>
        new("A", "1.0.0.0", null, null, false, "DynamicallyLinkedLibrary", true, false, false, false, false, false, "v4.0.30319", null, attributes, []);

    private static Dictionary<string, int> Counts(JsonNode? counts) => counts!.AsObject().ToDictionary(p => p.Key, p => p.Value!.GetValue<int>());

    private static string Project(string body) => "<Project>\n" + body + "</Project>\n";

    private static string Target(string name, string when, string command) =>
        $"  <Target Name=\"{name}\" {when}>\n    <Exec Command=\"{command}\" />\n  </Target>\n";

    // Text for an XML attribute: the five specials as entities, a control character as a character reference.
    private static string Xml(string text) => string.Concat(text.Select(c => c switch
    {
        '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", '\'' => "&apos;",
        < ' ' => $"&#x{(int)c:X};",
        _ => c.ToString(),
    }));

    // Every {"untrusted": ...} holds only its string, and no key is anything but camelCase (Drill.Checked's walk, on a node).
    private static void Walk(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject o when o.ContainsKey("untrusted"):
                Assert.Single(o);
                Assert.True(o["untrusted"] is JsonValue v && v.TryGetValue<string>(out _), o.ToJsonString());
                break;
            case JsonObject o:
                foreach (var (key, value) in o)
                {
                    Assert.Matches("^[a-z][A-Za-z0-9]*$", key);
                    Walk(value);
                }
                break;
            case JsonArray a:
                foreach (var item in a)
                    Walk(item);
                break;
        }
    }
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";

    private readonly S7Tree tree = new();
    #endregion
}
