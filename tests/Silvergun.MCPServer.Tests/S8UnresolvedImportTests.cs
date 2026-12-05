namespace Silvergun.MCPServer.Tests;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

using Silvergun.MCPServer.Jobs;

/// <summary>
/// Task S8 review round 7, C2: packages whose auto-imported props differ only in one Import. An Import in a loaded file whose
/// path Silvergun cannot place (<c>String.Concat</c>, which it does not evaluate) makes the job gate incomplete with the import
/// caveat; the same Import placed, or unplaced in a file no build loads, does not; and with an unresolved loaded Exec too,
/// the Exec caveat is the one given.
/// </summary>
internal static class S8ImportFixtures
{
    #region Methods
    public static string Package(string dir, string id, string file, string body) =>
        DrillFixtures.Nupkg(dir, id, "S8 round 7 fixture.",
        [
            (file, Encoding.UTF8.GetBytes($"<Project>\n{body}\n</Project>\n")),
            ("tools/x.xml", Encoding.UTF8.GetBytes("<Project>\n<PropertyGroup><Quiet>1</Quiet></PropertyGroup>\n</Project>\n")),
        ]);
    #endregion

    #region Fields
    public const string UnplacedId = "mcp.s8r7.unplaced";
    public const string PlacedId = "mcp.s8r7.placed";
    public const string OrphanId = "mcp.s8r7.orphan";
    public const string BothId = "mcp.s8r7.both";

    public const string UnplacedImport = "<Import Project=\"$([System.String]::Concat($(MSBuildThisFileDirectory), '../tools/x.xml'))\" />";
    public const string PlacedImport = "<Import Project=\"$(MSBuildThisFileDirectory)../tools/x.xml\" />";
    public const string UnresolvedExec = "<Target Name=\"Gen\" BeforeTargets=\"CoreCompile\"><Exec Command=\"dotnet $(MSBuildThisFileDirectory.Replace('q','q'))../tools/x.dll\" /></Target>";

    // Review round 20: the import caveat says writes "go where a build may load them"; round 19 said "outside bin/, obj/ and
    // the package", round 18 led with the writes, round 17 said "write(s) to auto-imported places", round 14 named imports
    // Silvergun cannot vouch for, rounds 7 to 13 only "could not resolve". It must fit the summary's 300-char cap whole.
    public const string ImportCaveat = "MSBuild pass: 1 import(s) in loaded build files have a path Silvergun could not resolve or vouch for, or load a file "
        + "a build may rewrite, or write(s) go where a build may load them; what they load was not read and is not checked for the buildExec gate.";
    public const string ExecCaveatStart = "MSBuild pass: 1 Exec task(s) in loaded build files have a command Silvergun could not resolve whole";
    #endregion
}

[CollectionDefinition(Name)]
public sealed class S8ImportCollection : ICollectionFixture<S8ImportFixture>
{
    public const string Name = "MCP S8 round 7 unresolved import entries";
}

/// <summary>The four packages' completed standard entries, made by real jobs.</summary>
public sealed class S8ImportFixture : IAsyncLifetime
{
    #region Properties
    public string UnplacedEntry { get; private set; } = "";

    public string PlacedEntry { get; private set; } = "";

    public string OrphanEntry { get; private set; } = "";

    public string BothEntry { get; private set; } = "";
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        _ = InProcess.Tools(dirs, out var manager);
        async Task<string> Run(string id, string file, string body)
        {
            var view = await InProcess.RunToEndAsync(manager, S8ImportFixtures.Package(dirs.Root, id, file, body));
            Assert.True(view.State == JobState.Completed, $"the {id} job did not complete: {view.State} {view.Reason}");
            return view.EntryDir!;
        }
        UnplacedEntry = await Run(S8ImportFixtures.UnplacedId, $"build/{S8ImportFixtures.UnplacedId}.props", S8ImportFixtures.UnplacedImport);
        PlacedEntry = await Run(S8ImportFixtures.PlacedId, $"build/{S8ImportFixtures.PlacedId}.props", S8ImportFixtures.PlacedImport);
        OrphanEntry = await Run(S8ImportFixtures.OrphanId, "tools/orphan.props", S8ImportFixtures.UnplacedImport);
        BothEntry = await Run(S8ImportFixtures.BothId, $"build/{S8ImportFixtures.BothId}.props", S8ImportFixtures.UnplacedImport + "\n" + S8ImportFixtures.UnresolvedExec);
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

[Collection(S8ImportCollection.Name)]
public sealed class S8UnresolvedImportJobTests(S8ImportFixture fixture)
{
    #region Methods
    [Fact]
    public void TheGate_OfALoadedUnplacedImport_IsIncomplete_WithTheImportCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.UnplacedEntry);

        Assert.False(gate.Complete);
        Assert.Equal(S8ImportFixtures.ImportCaveat, Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.DoesNotContain(JobGate.BuildExecReason, gate.StrictReasons);
    }

    /// <summary>The import caveat fits the summary's 300-char per-caveat cap whole (review round 14 lengthened it).</summary>
    [Fact]
    public void TheImportCaveat_FitsTheSummaryCap()
    {
        Assert.True(S8ImportFixtures.ImportCaveat.Length <= 300, $"{S8ImportFixtures.ImportCaveat.Length} chars");
    }

    /// <summary>The two packages differ only in the Import, so the gates differ only by the caveat, with 0 made 3 (ADR 0040 decision 6).</summary>
    [Fact]
    public void TheGate_OfALoadedUnplacedImport_IsThePlacedOnesGate_PlusTheCaveat()
    {
        var unplaced = S8UnresolvedFixture.Gate(fixture.UnplacedEntry);
        var placed = S8UnresolvedFixture.Gate(fixture.PlacedEntry);

        Assert.Equal(placed.Caveats, unplaced.Caveats.Where(c => !c.StartsWith("MSBuild pass:", StringComparison.Ordinal)));
        Assert.Equal(placed.StrictReasons, unplaced.StrictReasons);
        Assert.Equal(placed.StrictExitCode == 0 ? 3 : placed.StrictExitCode, unplaced.StrictExitCode);
        Assert.Equal(placed.DefaultExitCode == 0 ? 3 : placed.DefaultExitCode, unplaced.DefaultExitCode);
    }

    [Fact]
    public void TheGate_OfAPlacedImport_HasNoMsBuildCaveat() =>
        Assert.DoesNotContain(S8UnresolvedFixture.Gate(fixture.PlacedEntry).Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));

    [Fact]
    public void TheGate_OfAnUnplacedImportInAFileNoBuildLoads_IsThePlacedOnesGate()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.OrphanEntry);
        var placed = S8UnresolvedFixture.Gate(fixture.PlacedEntry);

        Assert.DoesNotContain(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal));
        Assert.Equal(placed.Caveats, gate.Caveats);
        Assert.Equal(placed.Complete, gate.Complete);
    }

    /// <summary>With an unresolved loaded Exec as well, the Exec caveat is the one MSBuild caveat (it is checked first).</summary>
    [Fact]
    public void TheGate_WithAnUnresolvedExecAndAnUnplacedImport_CarriesOnlyTheExecCaveat()
    {
        var gate = S8UnresolvedFixture.Gate(fixture.BothEntry);

        Assert.False(gate.Complete);
        Assert.StartsWith(S8ImportFixtures.ExecCaveatStart, Assert.Single(gate.Caveats, c => c.StartsWith("MSBuild pass:", StringComparison.Ordinal)), StringComparison.Ordinal);
    }

    /// <summary>The summary serves the stored gate, caveat included.</summary>
    [Fact]
    public void TheSummaryGate_OfALoadedUnplacedImport_IsNotComplete_AndCarriesTheCaveat()
    {
        var gate = JsonNode.Parse(File.ReadAllText(Path.Combine(fixture.UnplacedEntry, JobProtocol.SummaryFile)))!["gate"]!;

        Assert.False(gate["complete"]!.GetValue<bool>());
        Assert.NotEqual(0, gate["defaultExitCode"]!.GetValue<int>());
        Assert.Contains("import(s) in loaded build files have a path Silvergun could not resolve or vouch for", gate.ToJsonString(), StringComparison.Ordinal);
    }
    #endregion
}
