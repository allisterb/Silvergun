namespace Silvergun.MCPServer.Tests;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

using Silvergun.MCPServer.Jobs;

/// <summary>
/// Task S8 review round 3, C2 (ADR 0040 decision 6, "Unresolved Execs"): three packages with one build file each, the same
/// but for the Exec. A loaded Exec whose command Silvergun cannot resolve and in which it saw no run makes the job gate
/// incomplete with a caveat; an unresolved one in a file no build loads does not. Since review round 15 (the strict rule) a
/// resolved Exec that runs no package file (<c>echo hi</c>) carries the staged caveat (rounds 3 to 14 pinned it clean), so the
/// clean control is a loaded file with no Exec.
/// </summary>
internal static class S8UnresolvedFixtures
{
    #region Methods
    public static string Package(string dir, string id, string file, string exec) =>
        DrillFixtures.Nupkg(dir, id, "S8 round 3 fixture.", [(file, Encoding.UTF8.GetBytes($"""
            <Project>
              <Target Name="Gen" BeforeTargets="CoreCompile">
                {exec}
              </Target>
            </Project>
            """))]);
    #endregion

    #region Fields
    public const string UnresolvedId = "mcp.s8r3.unresolved";
    public const string ResolvedId = "mcp.s8r3.resolved";
    public const string OrphanId = "mcp.s8r3.orphan";
    public const string CleanId = "mcp.s8r15.clean";

    /// <summary>A property function on the anchor: Silvergun does not evaluate it, so the command is unresolved and no run is seen.</summary>
    public const string UnresolvedExec = "<Exec Command=\"dotnet $(MSBuildThisFileDirectory.Replace('q','q'))../tools/x.dll\" />";
    public const string ResolvedExec = "<Exec Command=\"echo hi\" />";
    /// <summary>No Exec at all: the clean control since review round 15.</summary>
    public const string NoExec = "<Message Text=\"hi\" />";

    public const string UnresolvedCaveatStart = "MSBuild pass: 1 Exec task(s) in loaded build files have a command Silvergun could not resolve whole";
    #endregion
}

[CollectionDefinition(Name)]
public sealed class S8UnresolvedCollection : ICollectionFixture<S8UnresolvedFixture>
{
    public const string Name = "MCP S8 round 3 unresolved Exec entries";
}

/// <summary>The three packages' completed standard entries, made by real jobs.</summary>
public sealed class S8UnresolvedFixture : IAsyncLifetime
{
    #region Properties
    public string UnresolvedEntry { get; private set; } = "";

    public string ResolvedEntry { get; private set; } = "";

    public string OrphanEntry { get; private set; } = "";

    public string CleanEntry { get; private set; } = "";
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        _ = InProcess.Tools(dirs, out var manager);
        async Task<string> Run(string id, string file, string exec)
        {
            var view = await InProcess.RunToEndAsync(manager, S8UnresolvedFixtures.Package(dirs.Root, id, file, exec));
            Assert.True(view.State == JobState.Completed, $"the {id} job did not complete: {view.State} {view.Reason}");
            return view.EntryDir!;
        }
        UnresolvedEntry = await Run(S8UnresolvedFixtures.UnresolvedId, $"build/{S8UnresolvedFixtures.UnresolvedId}.targets", S8UnresolvedFixtures.UnresolvedExec);
        ResolvedEntry = await Run(S8UnresolvedFixtures.ResolvedId, $"build/{S8UnresolvedFixtures.ResolvedId}.targets", S8UnresolvedFixtures.ResolvedExec);
        OrphanEntry = await Run(S8UnresolvedFixtures.OrphanId, "tools/orphan.targets", S8UnresolvedFixtures.UnresolvedExec);
        CleanEntry = await Run(S8UnresolvedFixtures.CleanId, $"build/{S8UnresolvedFixtures.CleanId}.targets", S8UnresolvedFixtures.NoExec);
    }

    internal static JobGate Gate(string entry)
    {
        var (gate, problem) = JobArtifacts.ReadGate(entry);
        Assert.True(gate is not null, problem);
        return gate!;
    }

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

[Collection(S8UnresolvedCollection.Name)]
public sealed class S8UnresolvedExecJobTests(S8UnresolvedFixture fixture)
{
    #region Methods
    [Fact]
    public void TheGate_OfALoadedUnresolvedExecWithNoRun_IsIncomplete_WithTheUnresolvedCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.UnresolvedEntry);

        Assert.False(gate.Complete);
        var caveat = Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.StartsWith(S8UnresolvedFixtures.UnresolvedCaveatStart, caveat, StringComparison.Ordinal);
        Assert.Contains("buildExec gate", caveat, StringComparison.Ordinal);
        Assert.DoesNotContain(JobGate.BuildExecReason, gate.StrictReasons);
    }

    /// <summary>
    /// The unresolved package and the clean one (no Exec) differ only in the Exec, so the gates differ only by the caveat:
    /// the unresolved one's codes are the clean one's with 0 made 3 (ADR 0040 decision 6: a 0 exit code becomes 3). Round 3
    /// compared with the <c>echo hi</c> package, which since review round 15 carries a caveat of its own.
    /// </summary>
    [Fact]
    public void TheGate_OfALoadedUnresolvedExec_IsTheCleanGate_PlusTheCaveat()
    {
        var unresolved = S8UnresolvedFixture.Gate(fixture.UnresolvedEntry);
        var resolved = S8UnresolvedFixture.Gate(fixture.CleanEntry);

        Assert.Equal(resolved.Caveats, unresolved.Caveats.Where(c => !c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.Equal(resolved.StrictReasons, unresolved.StrictReasons);
        Assert.Equal(resolved.StrictExitCode == 0 ? 3 : resolved.StrictExitCode, unresolved.StrictExitCode);
        Assert.Equal(resolved.DefaultExitCode == 0 ? 3 : resolved.DefaultExitCode, unresolved.DefaultExitCode);
    }

    /// <summary>
    /// <c>echo hi</c> resolves and runs no package file: since review round 15 (the strict rule) the MSBuild pass adds the
    /// staged caveat (round 3 pinned no caveat), and nothing gates.
    /// </summary>
    [Fact]
    public void TheGate_OfAResolvedExecThatRunsNoPackageFile_CarriesTheStagedCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.ResolvedEntry);

        Assert.False(gate.Complete);
        Assert.Equal(S8StagedFixtures.StagedCaveat, Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.DoesNotContain(JobGate.BuildExecReason, gate.StrictReasons);
    }

    /// <summary>
    /// The clean control: a loaded file with no Exec adds no MSBuild caveat. (The test jobs run without the vulnerability check
    /// and with YARA unavailable, so their gates carry those caveats and are incomplete whatever the MSBuild pass says; 0
    /// becoming 3 is pinned by <see cref="S8GateTests"/>.)
    /// </summary>
    [Fact]
    public void TheGate_OfALoadedFileWithNoExec_HasNoMsBuildCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.CleanEntry);

        Assert.DoesNotContain(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.DoesNotContain(JobGate.BuildExecReason, gate.StrictReasons);
    }

    [Fact]
    public void TheGate_OfAnUnresolvedExecInAFileNoBuildLoads_HasNoMsBuildCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.OrphanEntry);

        Assert.DoesNotContain(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.Equal(S8UnresolvedFixture.Gate(fixture.CleanEntry).Caveats, gate.Caveats);
        Assert.Equal(S8UnresolvedFixture.Gate(fixture.CleanEntry).Complete, gate.Complete);
    }

    /// <summary>The summary serves the stored gate, caveat included.</summary>
    [Fact]
    public void TheSummaryGate_OfALoadedUnresolvedExec_IsNotComplete_AndCarriesTheCaveat()
    {
        var gate = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.UnresolvedEntry, JobProtocol.SummaryFile)))!["gate"]!;

        Assert.False(gate["complete"]!.GetValue<bool>());
        Assert.NotEqual(0, gate["defaultExitCode"]!.GetValue<int>());
        Assert.Contains("could not resolve whole", gate.ToJsonString(), StringComparison.Ordinal);
    }
    #endregion
}
