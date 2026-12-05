namespace Silvergun.MCPServer.Tests;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

using Silvergun.MCPServer.Jobs;

/// <summary>
/// Task S8 review round 5 (ADR 0040, "Round 5 (review)"): the auto-imported <c>build/mcp.s8r5.props</c> sets
/// <c>CustomAfterMicrosoftCommonTargets</c> to the package's <c>tools/hook.targets</c>, an import edge through a property
/// (<c>import</c> row <c>viaProperty</c>). That file, loaded only through the property, runs the package's
/// <c>tools/run.cmd</c> twice: from an Exec, and as a Csc task's rooted ToolExe (<c>exec</c> row <c>task</c>).
/// </summary>
internal static class S8Round5Fixtures
{
    #region Methods
    public static string Package(string dir) =>
        DrillFixtures.Nupkg(dir, Id, "S8 round 5 fixture.",
        [
            (PropsFile, Encoding.UTF8.GetBytes(Props)),
            (HookFile, Encoding.UTF8.GetBytes(Hook)),
            (RunCmd, Encoding.UTF8.GetBytes("@echo off\n")),
        ]);
    #endregion

    #region Fields
    public const string Id = "mcp.s8r5";
    public const string PropsFile = "build/mcp.s8r5.props";
    public const string HookFile = "tools/hook.targets";
    public const string RunCmd = "tools/run.cmd";
    public const string HookValue = "$(MSBuildThisFileDirectory)../tools/hook.targets";

    public const string Props = """
        <Project>
          <PropertyGroup>
            <CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)../tools/hook.targets</CustomAfterMicrosoftCommonTargets>
          </PropertyGroup>
        </Project>
        """;

    public const string Hook = """
        <Project>
          <Target Name="Hook" BeforeTargets="CoreCompile">
            <Exec Command="&quot;$(MSBuildThisFileDirectory)run.cmd&quot;" />
            <Csc ToolExe="$(MSBuildThisFileDirectory)run.cmd" Sources="a.cs" />
          </Target>
        </Project>
        """;
    #endregion
}

[CollectionDefinition(Name)]
public sealed class S8Round5Collection : ICollectionFixture<S8Round5Fixture>
{
    public const string Name = "MCP S8 round 5 entry";
}

/// <summary>One completed standard entry of <see cref="S8Round5Fixtures.Package"/>, made once by a real job.</summary>
public sealed class S8Round5Fixture : IAsyncLifetime
{
    #region Properties
    public string Package { get; private set; } = "";

    public string JobId => JobManager.JobId(Fixtures.Sha256Of(Package), JobDepth.Standard);

    public string EntryDir { get; private set; } = "";

    internal DrillTools Tools { get; private set; } = null!;
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        Package = S8Round5Fixtures.Package(dirs.Root);
        _ = InProcess.Tools(dirs, out var manager);
        Tools = new DrillTools(manager);
        var view = await InProcess.RunToEndAsync(manager, Package);
        Assert.True(view.State == JobState.Completed, $"the S8 round 5 job did not complete: {view.State} {view.Reason}");
        EntryDir = view.EntryDir!;
    }

    /// <summary>The stored MSBuild rows that <paramref name="keep"/> accepts.</summary>
    internal System.Collections.Generic.List<JsonNode> Rows(Func<JsonObject, bool>? keep = null) => Drill.Lines(EntryDir, JobProtocol.MsBuildFile, keep);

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

[Collection(S8Round5Collection.Name)]
public sealed class S8Round5JobTests(S8Round5Fixture fixture)
{
    #region Methods
    [Fact]
    public void GetBuildIntegration_TheImportThroughAProperty_IsAnImportRow_WithViaProperty()
    {
        var (rows, _, _) = Drill.PageAll(c => fixture.Tools.GetBuildIntegration(fixture.JobId, type: "import", cursor: c));

        Drill.SameRows(fixture.Rows(r => Drill.Str(r["type"]) is "import" or "file"), rows, "get_build_integration type import");
        var import = Assert.Single(rows, r => Drill.Str(r["type"]) == "import");
        Assert.Equal(S8Round5Fixtures.PropsFile, Drill.U(import, "file"));
        Assert.Equal("CustomAfterMicrosoftCommonTargets", Drill.U(import, "viaProperty"));
        Assert.Equal(S8Round5Fixtures.HookValue, Drill.U(import, "project"));
        Assert.False(import.AsObject().ContainsKey("sdk"));
        Assert.Equal([S8Round5Fixtures.HookFile], import["packageFiles"]!.AsArray().Select(f => Drill.Str(f!["untrusted"])));
    }

    [Fact]
    public void TheFileOnlyThePropertyLoads_ReadsAsImported_ByTheProps()
    {
        var hook = Assert.Single(fixture.Rows(r => Drill.Str(r["type"]) == "file" && Drill.U(r, "file") == S8Round5Fixtures.HookFile));

        Assert.Equal("imported", Drill.Str(hook["load"]));
        Assert.Equal([S8Round5Fixtures.PropsFile], hook["importedBy"]!.AsArray().Select(f => Drill.Str(f!["untrusted"])));
    }

    [Fact]
    public void GetBuildIntegration_TheToolTaskExecRow_NamesItsTask_AndTheExecRowDoesNot()
    {
        var (rows, _, _) = Drill.PageAll(c => fixture.Tools.GetBuildIntegration(fixture.JobId, S8Round5Fixtures.HookFile, "exec", c));

        var execs = rows.Where(r => Drill.Str(r["type"]) == "exec").ToList();
        Assert.Equal(2, execs.Count);
        var exec = Assert.Single(execs, r => !r.AsObject().ContainsKey("task"));
        var csc = Assert.Single(execs, r => r.AsObject().ContainsKey("task"));
        Assert.Equal("Csc", Drill.U(csc, "task"));
        Assert.Equal("Hook", Drill.U(csc, "target"));
        Assert.Equal("\"$(MSBuildThisFileDirectory)run.cmd\"", Drill.U(csc, "command"));
        Assert.All(execs, e =>
        {
            Assert.Equal(1, e["runsTotal"]!.GetValue<int>());
            Assert.True(e["gates"]!.GetValue<bool>(), e.ToJsonString());
        });
        Assert.True(exec["line"]!.GetValue<int>() < csc["line"]!.GetValue<int>());
    }

    [Fact]
    public void TheTotals_CountBothExecsAsGating()
    {
        var totals = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.EntryDir, JobProtocol.IndexFile)))!["msbuild"]!["totals"]!;

        Assert.Equal(2, totals["gatingExecs"]!.GetValue<int>());
        Assert.Equal(2, totals["execsRunningPackageCode"]!.GetValue<int>());
        Assert.Equal(2, totals["loaded"]!["execsRunningPackageCode"]!.GetValue<int>());
    }

    [Fact]
    public void TheGate_HasTheBuildExecReason()
    {
        var (gate, problem) = JobArtifacts.ReadGate(fixture.EntryDir);

        Assert.True(gate is not null, problem);
        Assert.Contains(JobGate.BuildExecReason, gate!.StrictReasons);
    }

    [Fact]
    public void EveryStoredRow_IsAscii()
    {
        foreach (var line in File.ReadAllLines(Path.Combine(fixture.EntryDir, JobProtocol.MsBuildFile)))
            Assert.True(line.All(c => c < 0x80), "a row holds non-ASCII");
    }
    #endregion
}
