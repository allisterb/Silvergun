namespace Silvergun.MCPServer.Tests;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

using Silvergun.MCPServer.Jobs;

/// <summary>
/// Task S8 review round 8, W3 ("copy-then-run"): packages whose auto-imported targets copy tools/m.cmd to obj/ and differ only
/// in the Exec after it. An Exec of the copy (which runs no package file the lookup finds) makes the job gate incomplete with
/// the staged-Exec caveat; since review round 15 (the strict rule) every loaded Exec that runs no package file counts, so an
/// Exec of <c>echo</c> beside the copy does too (round 8 pinned it clean), and the clean control is the copy with no Exec;
/// with an unplaced loaded import too, the import caveat is the one given (it is checked first). Fixture text is inert data.
/// </summary>
internal static class S8StagedFixtures
{
    #region Methods
    public static string Package(string dir, string id, string body) =>
        DrillFixtures.Nupkg(dir, id, "S8 round 8 fixture.",
        [
            ($"build/{id}.targets", Encoding.UTF8.GetBytes($"<Project>\n{body}\n</Project>\n")),
            ("tools/m.cmd", Encoding.UTF8.GetBytes("echo\r\n")),
            ("tools/x.xml", Encoding.UTF8.GetBytes("<Project>\n<PropertyGroup><Quiet>1</Quiet></PropertyGroup>\n</Project>\n")),
        ]);

    public static string Copy(string exec) =>
        "<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />"
        + exec + "</Target>";
    #endregion

    #region Fields
    public const string StagedId = "mcp.s8r8.staged";
    public const string UnstagedId = "mcp.s8r8.unstaged";
    public const string BothId = "mcp.s8r8.both";
    public const string EchoId = "mcp.s8r12.echo";

    /// <summary>The real attack's Exec: the copy in obj/, run.</summary>
    public const string StagedExec = "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot; copyrun\" />";
    public const string EchoExec = "<Exec Command=\"echo hi\" />";

    // Review round 15 (the strict rule): every loaded Exec or tool task that runs no package file Silvergun read counts,
    // whatever it runs; short enough to fit the summary's per-caveat cap whole. Round 12 named places outside system folders.
    public const string StagedCaveat = "MSBuild pass: 1 loaded Exec or tool task(s) run no package file Silvergun read: what they run (a system tool, "
        + "a file the build writes, a path from a variable) is code it did not read; not checked for the buildExec gate.";
    #endregion
}

[CollectionDefinition(Name)]
public sealed class S8StagedCollection : ICollectionFixture<S8StagedFixture>
{
    public const string Name = "MCP S8 round 8 staged Exec entries";
}

/// <summary>The three packages' completed standard entries, made by real jobs.</summary>
public sealed class S8StagedFixture : IAsyncLifetime
{
    #region Properties
    public string StagedEntry { get; private set; } = "";

    public string UnstagedEntry { get; private set; } = "";

    public string BothEntry { get; private set; } = "";

    public string EchoEntry { get; private set; } = "";
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        _ = InProcess.Tools(dirs, out var manager);
        async Task<string> Run(string id, string body)
        {
            var view = await InProcess.RunToEndAsync(manager, S8StagedFixtures.Package(dirs.Root, id, body));
            Assert.True(view.State == JobState.Completed, $"the {id} job did not complete: {view.State} {view.Reason}");
            return view.EntryDir!;
        }
        StagedEntry = await Run(S8StagedFixtures.StagedId, S8StagedFixtures.Copy(S8StagedFixtures.StagedExec));
        // The copy alone (round 12: an Exec of echo beside it counts too, so it is no longer the clean control).
        UnstagedEntry = await Run(S8StagedFixtures.UnstagedId, S8StagedFixtures.Copy(""));
        EchoEntry = await Run(S8StagedFixtures.EchoId, S8StagedFixtures.Copy(S8StagedFixtures.EchoExec));
        BothEntry = await Run(S8StagedFixtures.BothId, S8ImportFixtures.UnplacedImport + "\n" + S8StagedFixtures.Copy(S8StagedFixtures.StagedExec));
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

[Collection(S8StagedCollection.Name)]
public sealed class S8StagedExecJobTests(S8StagedFixture fixture)
{
    #region Methods
    /// <summary>The real attack: the gate is incomplete with the staged-Exec caveat, and no buildExec reason (nothing gates).</summary>
    [Fact]
    public void TheGate_OfACopyThenRun_IsIncomplete_WithTheStagedCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.StagedEntry);

        Assert.False(gate.Complete);
        Assert.Equal(S8StagedFixtures.StagedCaveat, Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.DoesNotContain(JobGate.BuildExecReason, gate.StrictReasons);
    }

    /// <summary>
    /// The copy then run, and the copy alone: they differ only in the Exec, so the gates differ only by the caveat, with 0
    /// made 3 (ADR 0040 decision 6).
    /// </summary>
    [Fact]
    public void TheGate_OfACopyThenRun_IsTheCopyOnlyGate_PlusTheCaveat()
    {
        var staged = S8UnresolvedFixture.Gate(fixture.StagedEntry);
        var unstaged = S8UnresolvedFixture.Gate(fixture.UnstagedEntry);

        Assert.DoesNotContain(unstaged.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.Equal(unstaged.Caveats, staged.Caveats.Where(c => !c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.Equal(unstaged.StrictReasons, staged.StrictReasons);
        Assert.Equal(unstaged.StrictExitCode == 0 ? 3 : unstaged.StrictExitCode, staged.StrictExitCode);
        Assert.Equal(unstaged.DefaultExitCode == 0 ? 3 : unstaged.DefaultExitCode, staged.DefaultExitCode);
    }

    /// <summary>
    /// The copy plus an Exec of <c>echo</c> (round 8's clean control) carries the staged caveat too: since review round 15
    /// every loaded Exec that runs no package file counts, the copy or not. It is the copy-only gate plus the caveat, like
    /// the copy then run.
    /// </summary>
    [Fact]
    public void TheGate_OfACopyPlusEcho_IsIncomplete_WithTheStagedCaveat()
    {
        var echo = S8UnresolvedFixture.Gate(fixture.EchoEntry);
        var copyOnly = S8UnresolvedFixture.Gate(fixture.UnstagedEntry);

        Assert.False(echo.Complete);
        Assert.Equal(S8StagedFixtures.StagedCaveat, Assert.Single(echo.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.Equal(copyOnly.Caveats, echo.Caveats.Where(c => !c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.DoesNotContain(JobGate.BuildExecReason, echo.StrictReasons);
    }

    /// <summary>With an unplaced loaded import as well, the import caveat is the one MSBuild caveat (it is checked first).</summary>
    [Fact]
    public void TheGate_WithAnUnplacedImportAndAStagedExec_CarriesOnlyTheImportCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.BothEntry);

        Assert.False(gate.Complete);
        Assert.Equal(S8ImportFixtures.ImportCaveat, Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
    }

    /// <summary>The summary serves the stored gate, caveat included.</summary>
    [Fact]
    public void TheSummaryGate_OfACopyThenRun_IsNotComplete_AndCarriesTheCaveat()
    {
        var gate = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.StagedEntry, JobProtocol.SummaryFile)))!["gate"]!;

        Assert.False(gate["complete"]!.GetValue<bool>());
        Assert.NotEqual(0, gate["defaultExitCode"]!.GetValue<int>());
        // The whole caveat, uncut by the summary's per-caveat cap (round 9 review, finding 3).
        var caveats = gate["caveats"]!.AsArray().Select(c => c!["untrusted"]!.GetValue<string>()).ToList();
        Assert.Contains(S8StagedFixtures.StagedCaveat, caveats);
        Assert.True(S8StagedFixtures.StagedCaveat.Length <= 300, $"{S8StagedFixtures.StagedCaveat.Length} chars");
    }
    #endregion
}
