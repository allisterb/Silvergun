namespace Silvergun.MCPServer.Jobs;

using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

using Silvergun.CodeAnalysis.IL;
using Silvergun.PackageAnalysis.NuGet.MsBuild;

/// <summary>
/// How a build-time <c>Exec</c>'s run of package code is shown (task S7): on the <c>exec</c> row of
/// <c>get_build_integration</c> and in <c>get_summary</c>'s <c>highlights.buildExecs</c>. Package strings are
/// <c>{"untrusted": …}</c>.
/// </summary>
public static class BuildExecJson
{
    #region Methods
    /// <summary>
    /// One file the <c>Exec</c> runs, under its served <paramref name="path"/>: up to <paramref name="calls"/> reached calls
    /// and <paramref name="guards"/> guards (task S8), each name at most <paramref name="nameChars"/>. <paramref name="reduce"/>
    /// strips host paths from a skip reason.
    /// </summary>
    public static JsonObject Run(BuildExecRun run, JsonObject path, Func<string?, string?> reduce, int calls = MaxCalls, int nameChars = NameChars,
        int guards = MaxGuards, bool compactGuards = false)
    {
        var result = new JsonObject { ["assembly"] = path, ["status"] = Name(run.Status) };
        if (run.Assembly is { } a)
        {
            result["role"] = Name(a.Assembly.Role);
            result["tfm"] = a.Assembly.TargetFramework is { } tfm ? U(tfm, ShortChars) : null;
            // Why the code was not read, verbatim (spec D2): never paraphrased into a benign reading.
            if (run.Status != BuildExecRunStatus.Analyzed && reduce(a.SkipReason) is { } reason)
                result["reason"] = U(reason, Math.Min(ReasonChars, nameChars + 44));
        }
        if (run.Status != BuildExecRunStatus.Analyzed)
            return result;

        var report = run.Assembly!.Report!;
        if (run.Reach is not { } reach)
        {
            result["entryPoint"] = null;
            result["closure"] = "none";
        }
        else
        {
            result["entryPoint"] = new JsonObject { ["type"] = U(reach.EntryPoint.Type, nameChars), ["method"] = U(reach.EntryPoint.Method, nameChars) };
            // `unread`: a reached method's body could not be read, so what it reaches is unknown (review C1).
            result["closure"] = reach.Cut ? "cut" : reach.Unread > 0 ? "unread" : "complete";
            result["reached"] = reach.Reached;
            if (reach.Unread > 0)
                result["unread"] = reach.Unread;
            result["capabilities"] = Counts(reach.Findings);
            result["calls"] = new JsonArray([.. reach.Findings
                .OrderBy(f => Rank(f.Capability)).ThenBy(f => f.CallerType, StringComparer.Ordinal).ThenBy(f => f.CallerMethod, StringComparer.Ordinal)
                .Take(calls)
                .Select(f => (JsonNode)new JsonObject
                {
                    ["capability"] = Name(f.Capability),
                    ["method"] = U(f.CallerType + "." + f.CallerMethod, nameChars),
                    ["api"] = U(f.CalledApi, nameChars),
                })]);
            result["callsTotal"] = reach.Findings.Count;
            // Reached is not executed: what decides whether the entry point goes on (task S8).
            if (reach.Guards.Count > 0)
                result["guards"] = new JsonArray([.. reach.Guards.Take(guards).Select(g => (JsonNode)Guard(g, nameChars, compactGuards))]);
            result["guardsTotal"] = reach.Guards.Count;
            // The scan's own cap, apart from guardsCut (the row was too long to list them).
            if (reach.GuardsCut)
                result["guardsIncomplete"] = true;
        }
        result["capabilitiesInAssembly"] = Counts(report.Findings);
        return result;
    }

    /// <summary>
    /// The summary's item for one loaded link: where it runs, when, and what its runs reach. Its detail shrinks toward
    /// <see cref="MaxHighlightChars"/> (the last level may be a little over, with every capability counted), so no
    /// package's names can push every build exec out of the summary.
    /// </summary>
    public static JsonObject Highlight(BuildExecLink link, string fileName, Func<string?, string?> reduce)
    {
        foreach (var (calls, nameChars, guards) in highlightDetail)
        {
            var item = Highlight(link, fileName, reduce, calls, nameChars, guards);
            if (item.ToJsonString(JobProtocol.JsonOptions).Length <= MaxHighlightChars || (calls, nameChars, guards) == highlightDetail[^1])
                return item;
        }
        throw new InvalidOperationException("unreachable");
    }

    private static JsonObject Highlight(BuildExecLink link, string fileName, Func<string?, string?> reduce, int calls, int nameChars, int guards) => new()
    {
        ["file"] = U(fileName, Math.Min(PathChars, nameChars)),
        ["line"] = link.Exec.Line,
        // The strict gate's buildExec reason (task S8).
        ["gates"] = link.Gates,
        ["target"] = link.Exec.Target is { } target ? U(target, nameChars) : null,
        ["when"] = link.Target is { } t ? new JsonObject
        {
            ["beforeTargets"] = t.BeforeTargets is { } b ? U(b, nameChars) : null,
            ["afterTargets"] = t.AfterTargets is { } af ? U(af, nameChars) : null,
        } : null,
        ["runs"] = new JsonArray([.. Shown(link, MaxRuns)
            .Select(r => (JsonNode)Run(r, U(r.RelativePath ?? "<unlisted>", Math.Min(PathChars, nameChars)), reduce, calls, nameChars, guards, compactGuards: nameChars <= CompactNameChars))]),
        ["runsTotal"] = link.Runs.Count,
    };

    /// <summary>
    /// The summary's order: the sum of its runs' weights (<see cref="Weight(BuildExecRun)"/>), so code Silvergun did not
    /// fully see (<see cref="BuildExecRun.Unseen"/>) is shown before code that was read (review W7). A script or a library
    /// run earns no bonus: otherwise decoy script execs could push a read exec with sinks out (round 2, W-A).
    /// </summary>
    public static int Weight(BuildExecLink link) => link.Runs.Sum(Weight);

    /// <summary>
    /// One run's weight: a bonus when Silvergun did not fully see it, then the distinct sink capabilities it reaches, then
    /// (capped) how many sink calls, so a decoy's volume of one kind of call cannot outrank a payload's several kinds.
    /// </summary>
    public static int Weight(BuildExecRun run)
    {
        var sinkCalls = run.Reach?.Findings.Where(f => Rank(f.Capability) < sinks.Length).ToList() ?? [];
        return (run.Unseen ? UnseenWeight : 0) + sinkCalls.Select(f => f.Capability).Distinct().Count() * KindWeight + Math.Min(sinkCalls.Count, KindWeight - 1);
    }

    /// <summary>
    /// The <paramref name="take"/> runs of <paramref name="link"/> a list shows, heaviest first (review round 4, C1). The
    /// heaviest read run that reaches a sink always keeps a place, so unread decoys cannot hide what was read (round 5, S1).
    /// </summary>
    public static IEnumerable<BuildExecRun> Shown(BuildExecLink link, int take)
    {
        var ordered = link.Runs.OrderByDescending(Weight).ToList();
        var shown = ordered.Take(take).ToList();
        if (take > 0 && ordered.FirstOrDefault(r => !r.Unseen && Weight(r) > 0) is { } read && !shown.Contains(read))
            shown[^1] = read;
        return shown;
    }

    /// <summary>
    /// <paramref name="row"/> with each run cut to its counts (no <c>calls</c> or <c>guards</c>, no assembly-wide counts): the fallback for an
    /// <c>exec</c> row too big to write whole, so no package can drop its own row with long names (review C3).
    /// </summary>
    public static JsonObject Brief(JsonObject row)
    {
        if (row["runs"] is JsonArray runs)
            foreach (var run in runs.OfType<JsonObject>().Where(r => r.ContainsKey("calls")))
            {
                run.Remove("calls");
                run.Remove("capabilitiesInAssembly");
                run["callsCut"] = true;
                // guardsTotal stays: get_summary's highlight shows the guards themselves.
                if (run.Remove("guards"))
                    run["guardsCut"] = true;
            }
        return row;
    }

    // Compact: the field, its value and what it means as shipped only, for a highlight's lowest levels.
    private static JsonObject Guard(ReachGuard g, int nameChars, bool compact)
    {
        var value = g.Value ?? new StaticFieldValue(FieldValueBasis.Unread);
        var guard = new JsonObject
        {
            ["method"] = U(g.Guard.Method.Type + "." + g.Guard.Method.Method, nameChars),
            ["field"] = U(g.Guard.Field.Type + "." + g.Guard.Field.Name, nameChars),
            ["valueKnown"] = value.Known,
            ["value"] = !value.Known ? null : value.IsString ? U(value.Value!, nameChars) : value.Value,
            ["basis"] = Name(value.Basis),
            ["returnsWhen"] = g.Guard.ReturnsWhenTrue is { } whenTrue ? (whenTrue ? "true" : "false") : null,
            // False: code can run before the guard is read (in its method, or a type initializer), so asShipped is null.
            ["nothingBefore"] = g.Settles,
            ["asShipped"] = g.ReturnsAsShipped is { } returns ? (returns ? "returns" : "continues") : null,
        };
        if (value.UnlessReflection)
            guard["unlessReflection"] = true;
        if (compact)
            foreach (var key in compactDropped)
                guard.Remove(key);
        return guard;
    }

    private static JsonObject Counts(IEnumerable<ApiCallFinding> findings) =>
        new(findings.GroupBy(f => f.Capability).OrderBy(g => g.Key).Select(g => KeyValuePair.Create(Name(g.Key), (JsonNode?)g.Count())));

    // Sinks first, in this order; then the rest by name.
    private static int Rank(Capability c) => Array.IndexOf(sinks, c) is var i and >= 0 ? i : sinks.Length;

    private static JsonObject U(string text, int maxChars) => ToolEnvelope.Untrusted(text, maxChars);

    private static string Name<T>(T value) where T : struct, Enum => JsonNamingPolicy.CamelCase.ConvertName(value.ToString());
    #endregion

    #region Fields
    /// <summary>The most one summary highlight may serialize to, well under <see cref="PackageSummary.BudgetChars"/>.</summary>
    public const int MaxHighlightChars = 2_000;

    private const int MaxCalls = 8;
    private const int MaxGuards = 4;
    // At or below this many name chars, a highlight's guards are compact.
    private const int CompactNameChars = 24;
    // valueKnown stays: without it an unknown value (null) and a known null ("null") differ only by quotes (round 2, W-B).
    private static readonly string[] compactDropped = ["basis", "returnsWhen"];
    private const int MaxRuns = 2;
    private const int ShortChars = 120;
    private const int NameChars = 256;
    private const int PathChars = 200;
    private const int ReasonChars = 300;
    // A run Silvergun did not fully see outranks any read run; a sink kind outranks any count of calls of known kinds.
    private const int KindWeight = 100;
    private const int UnseenWeight = 10 * KindWeight;

    // From full detail down to the bare chain: the sinks come first, so even the last keeps the most telling calls, and the
    // entry point's own guard comes first, so even the last keeps it (task S8).
    private static readonly (int Calls, int NameChars, int Guards)[] highlightDetail =
        [(MaxCalls, NameChars, MaxGuards), (4, 120, 4), (3, 48, 2), (2, 24, 2), (2, 24, 1), (1, 24, 1), (1, 16, 1)];

    private static readonly Capability[] sinks =
        [Capability.ProcessExecution, Capability.Network, Capability.FileSystem, Capability.Registry, Capability.DynamicCodeLoading, Capability.NativeInterop, Capability.EnvironmentProbe];
    #endregion
}
