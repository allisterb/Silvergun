namespace Silvergun.MCPServer.Jobs;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

/// <summary>
/// What <c>--strict</c> and the incompleteness gate decide for a package (task D8), computed by the CLI's own exit-code
/// seam in the job child, then joined by the MCP-only <see cref="BuildExecReason"/> after the MSBuild pass (task S8, ADR
/// 0040). <see cref="StrictReasons"/> are fixed tokens (<see cref="YaraReason"/> and the others); <see cref="Caveats"/> may
/// quote package text and paths: they are bounded but raw here, and the summary strips host paths and escapes them once.
/// </summary>
public sealed record JobGate(int StrictExitCode, int DefaultExitCode, IReadOnlyList<string> StrictReasons, bool Complete, IReadOnlyList<string> Caveats)
{
    #region Methods
    /// <summary>
    /// This gate with <see cref="BuildExecReason"/> when <paramref name="gates"/>: strict exits 2 (findings beat incomplete,
    /// as in the CLI); the default exit code does not change.
    /// </summary>
    public JobGate WithBuildExec(bool gates) =>
        !gates || StrictReasons.Contains(BuildExecReason) ? this : this with { StrictExitCode = FindingsExitCode, StrictReasons = [.. StrictReasons, BuildExecReason] };

    /// <summary>
    /// This gate, incomplete with <paramref name="caveat"/> (task S8 review W1): a 0 exit code becomes 3, as the CLI's
    /// incompleteness gate does; a 2 stays. The caveats stay within what <see cref="JobArtifacts.ReadGate"/> accepts.
    /// </summary>
    public JobGate WithIncomplete(string caveat) => this with
    {
        Complete = false,
        StrictExitCode = StrictExitCode == 0 ? IncompleteExitCode : StrictExitCode,
        DefaultExitCode = DefaultExitCode == 0 ? IncompleteExitCode : DefaultExitCode,
        Caveats = [.. Caveats.Take(JobArtifacts.MaxCaveats - 1), caveat],
    };
    #endregion

    #region Fields
    public const string YaraReason = "yaraFindings";
    public const string VulnerabilityReason = "vulnerabilities";
    public const string IndicatorReason = "gatingIndicators";
    /// <summary>A loaded build file's <c>Exec</c> runs a package file, whatever it is or reaches (task S8, ADR 0040). MCP only.</summary>
    public const string BuildExecReason = "buildExec";

    private const int FindingsExitCode = 2;
    private const int IncompleteExitCode = 3;
    #endregion
}

/// <summary>
/// <c>job.json</c>: a completed entry's provenance (task D4), written by the server after it has checked the child's
/// artifacts, and the last file into the entry before it is renamed into place. Read back only through
/// <see cref="JobArtifacts.ReadRecord"/>, which refuses anything this build did not write.
/// </summary>
public sealed record JobRecord(
    int SchemaVersion,
    string Sha256,
    JobDepth Depth,
    string BuildKey,
    string SilvergunVersion,
    string RulesHash,
    bool Network,
    int BudgetSeconds,
    long MemoryLimitBytes,
    DateTimeOffset StartedAt,
    DateTimeOffset AnalyzedAt,
    long ElapsedMs,
    IReadOnlyList<JobStageTime> Stages,
    long PackageBytes,
    long EntryBytes);

/// <summary>
/// Reads the files a job left on disk. The cache directory is Silvergun's, but its contents are files on disk: every read
/// is size-capped and shape-checked, and anything unexpected is a reason, never an exception (task D4).
/// </summary>
public static class JobArtifacts
{
    #region Methods
    /// <summary><paramref name="entryDir"/>'s <c>job.json</c>, or why it is not one this build wrote for <paramref name="sha256"/>, <paramref name="depth"/> and <paramref name="buildKey"/>.</summary>
    public static (JobRecord? Record, string? Problem) ReadRecord(string entryDir, string sha256, JobDepth depth, string buildKey)
    {
        var (record, problem) = Read<JobRecord>(Path.Combine(entryDir, JobProtocol.JobFile), MaxRecordBytes);
        return record is null ? (null, problem)
            : RecordProblem(record, sha256, depth, buildKey) is { } wrong ? (null, wrong)
            : (MissingArtifact(entryDir) ?? ReadGate(entryDir).Problem ?? ReadSummary(entryDir).Problem ?? ReadIndex(entryDir).Problem ?? ReadIntel(entryDir).Problem) is { } bad ? (null, bad)
            : (record, null);
    }

    /// <summary>
    /// The row files' index a child wrote (tasks S2, S3), or why it is not usable: every list's row count and cut, every finding
    /// kind with its pass, the reachability status, and the members, strings and MSBuild lists with their pass.
    /// </summary>
    public static (JsonObject? Index, string? Problem) ReadIndex(string dir)
    {
        var (bytes, problem) = ReadBounded(Path.Combine(dir, JobProtocol.IndexFile), MaxIndexBytes);
        if (bytes is null)
            return (null, problem);
        try
        {
            static bool List(JsonNode? node) =>
                node is JsonObject list && list["rows"] is JsonValue rows && rows.TryGetValue<int>(out var n) && n >= 0
                && list["truncated"] is JsonValue truncated && truncated.TryGetValue<bool>(out _);
            return JsonNode.Parse(bytes, documentOptions: JobProtocol.DocumentOptions) is JsonObject index
                    && List(index["files"])
                    && index["findings"] is JsonObject findings
                    && Enum.GetValues<FindingKind>().All(k => List(findings[PackageFindings.Name(k)]) && findings[PackageFindings.Name(k)]!["pass"] is JsonObject)
                    && List(index["reachability"])
                    && index["reachability"]!["status"] is JsonValue status && status.TryGetValue<string>(out var s) && s is "notRun" or "completed" or "incomplete"
                    && new[] { "members", "strings", "msbuild" }.All(k => List(index[k]) && index[k]!["pass"] is JsonObject)
                ? (index, null)
                : (null, "index.json does not have the expected shape");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            return (null, "index.json is not valid JSON for its schema");
        }
    }

    /// <summary>
    /// The summary a child wrote, or why it is not usable: an object with <c>package</c> and <c>gate</c> objects, within
    /// the summary budget (with room for the budget's own rounding).
    /// </summary>
    public static (JsonObject? Summary, string? Problem) ReadSummary(string dir)
    {
        var (bytes, problem) = ReadBounded(Path.Combine(dir, JobProtocol.SummaryFile), MaxSummaryBytes);
        if (bytes is null)
            return (null, problem);
        try
        {
            return JsonNode.Parse(bytes, documentOptions: JobProtocol.DocumentOptions) is JsonObject { } summary && summary["package"] is JsonObject && summary["gate"] is JsonObject
                    && bytes.Length <= PackageSummary.BudgetChars * 2
                ? (summary, null)
                : (null, "summary.json does not have the expected shape");
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            return (null, "summary.json is not valid JSON");
        }
    }

    /// <summary>
    /// The intel a child wrote (task S5), or why it is not usable: <c>{"status": "notChecked"}</c>, or a checked object with
    /// <c>vulnerabilities</c>, <c>health</c> and <c>squat</c> objects, each with a status.
    /// </summary>
    public static (JsonObject? Intel, string? Problem) ReadIntel(string dir)
    {
        var (bytes, problem) = ReadBounded(Path.Combine(dir, JobProtocol.IntelFile), MaxIntelBytes);
        if (bytes is null)
            return (null, problem);
        try
        {
            static string? Status(JsonNode? node) => node is JsonObject o && o["status"] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
            return JsonNode.Parse(bytes, documentOptions: JobProtocol.DocumentOptions) is JsonObject intel
                    && (Status(intel) == "notChecked"
                        || (Status(intel) == "checked" && new[] { "vulnerabilities", "health", "squat" }.All(k => Status(intel[k]) is not null)))
                ? (intel, null)
                : (null, "intel.json does not have the expected shape");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            return (null, "intel.json is not valid JSON");
        }
    }

    /// <summary>The gate a child wrote, or why it is not usable.</summary>
    public static (JobGate? Gate, string? Problem) ReadGate(string dir)
    {
        var (gate, problem) = Read<JobGate>(Path.Combine(dir, JobProtocol.GateFile), MaxGateBytes);
        return gate is null ? (null, problem)
            : gate.StrictReasons is null || gate.Caveats is null || gate.StrictReasons.Any(r => r is not (JobGate.YaraReason or JobGate.VulnerabilityReason or JobGate.IndicatorReason or JobGate.BuildExecReason))
                || gate.Caveats.Any(c => c is null || c.Length > MaxCaveatChars) || gate.Caveats.Count > MaxCaveats
                ? (null, "gate.json does not have the expected shape")
            : (gate, null);
    }

    /// <summary>The first artifact the child must have written that is missing or over its size cap, or null.</summary>
    public static string? MissingArtifact(string dir) =>
        caps.Select(c => (c.Name, Info: new FileInfo(Path.Combine(dir, c.Name)), c.Max))
            .Where(c => !c.Info.Exists || c.Info.Length > c.Max || (c.Info.Attributes & FileAttributes.ReparsePoint) != 0)
            .Select(c => c.Info.Exists ? $"{c.Name} is over {c.Max} bytes or is a link" : $"{c.Name} is missing")
            .FirstOrDefault();

    /// <summary><paramref name="path"/>'s bytes, when it is a regular file of at most <paramref name="maxBytes"/>.</summary>
    public static (byte[]? Bytes, string? Problem) ReadBounded(string path, long maxBytes)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return (null, $"{info.Name} is missing");
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length > maxBytes)
                return (null, $"{info.Name} is over {maxBytes} bytes or is a link");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var bytes = new byte[Math.Min(stream.Length, maxBytes + 1)];
            stream.ReadExactly(bytes);
            return stream.ReadByte() < 0 ? (bytes, null) : (null, $"{info.Name} grew past {maxBytes} bytes while it was read");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"{Path.GetFileName(path)} could not be read ({ex.GetType().Name})");
        }
    }

    /// <summary>Writes <paramref name="bytes"/> to <paramref name="dir"/>/<paramref name="name"/> through a temporary sibling and a rename.</summary>
    public static void WriteAtomic(string dir, string name, ReadOnlySpan<byte> bytes)
    {
        var temp = Path.Combine(dir, "." + name + ".tmp");
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temp, Path.Combine(dir, name), overwrite: true);
    }

    private static (T? Value, string? Problem) Read<T>(string path, long maxBytes) where T : class
    {
        var (bytes, problem) = ReadBounded(path, maxBytes);
        if (bytes is null)
            return (null, problem);
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, JobProtocol.JsonOptions) is { } value ? (value, null) : (null, $"{Path.GetFileName(path)} is null");
        }
        catch (JsonException)
        {
            return (null, $"{Path.GetFileName(path)} is not valid JSON for its schema");
        }
    }

    private static string? RecordProblem(JobRecord r, string sha256, JobDepth depth, string buildKey) =>
        r.SchemaVersion != SchemaVersion ? $"job.json is schema {r.SchemaVersion}, not {SchemaVersion}"
        : r.Sha256 != sha256 || r.Depth != depth || r.BuildKey != buildKey ? "job.json names another package, depth or build"
        : r.Stages is null || r.Stages.Count > MaxStages || r.Stages.Any(s => s is null || s.Stage is null || !stageName.IsMatch(s.Stage) || s.ElapsedMs < 0)
            || r.ElapsedMs < 0 || r.EntryBytes < 0 || r.PackageBytes < 0 || r.SilvergunVersion is null || r.RulesHash is null
            ? "job.json does not have the expected shape"
        : null;
    #endregion

    #region Fields
    /// <summary>The artifact schema this build writes and reads. A cache entry of any other version is re-run, never half-read.</summary>
    /// <remarks>
    /// 2: the drill-down row files and their index (task S2). 3: the member and string lists, and caller tokens (S3). 4: the
    /// MSBuild facts (S4). 5: network intel (S5).
    /// </remarks>
    public const int SchemaVersion = 5;

    public const long MaxRecordBytes = 64 * 1024;
    public const long MaxGateBytes = 256 * 1024;
    public const long MaxSummaryBytes = 1024 * 1024;
    public const long MaxReportBytes = 512L * 1024 * 1024;
    public const long MaxInventoryBytes = 128L * 1024 * 1024;
    public const long MaxIndexBytes = 256 * 1024;
    /// <summary>intel.json's cap: what <see cref="JobIntel"/> writes is a few KiB by construction, and the tool serves it whole.</summary>
    public const long MaxIntelBytes = 16 * 1024;
    /// <summary>A finding or reachability row file: the writer's cap, with room.</summary>
    public const long MaxRowFileBytes = RowWriter.DefaultMaxBytes + 16 * 1024 * 1024;

    private const int MaxStages = 16;
    /// <summary>The most caveats a gate may carry.</summary>
    public const int MaxCaveats = 64;
    private const int MaxCaveatChars = 2048;

    private static readonly (string Name, long Max)[] caps =
    [
        (JobProtocol.ReportFile, MaxReportBytes),
        (JobProtocol.GateFile, MaxGateBytes),
        (JobProtocol.SummaryFile, MaxSummaryBytes),
        (JobProtocol.InventoryFile, MaxInventoryBytes),
        (JobProtocol.ReachabilityFile, MaxRowFileBytes),
        (JobProtocol.MembersFile, MaxRowFileBytes),
        (JobProtocol.StringsFile, MaxRowFileBytes),
        (JobProtocol.MsBuildFile, MaxRowFileBytes),
        (JobProtocol.IntelFile, MaxIntelBytes),
        (JobProtocol.IndexFile, MaxIndexBytes),
        .. Enum.GetValues<FindingKind>().Select(k => (PackageFindings.FileName(k), MaxRowFileBytes)),
    ];

    private static readonly Regex stageName = new("^[a-z]{1,16}$", RegexOptions.CultureInvariant);
    #endregion
}
