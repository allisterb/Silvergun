namespace Silvergun.MCPServer.Jobs;

using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

using Silvergun.CodeAnalysis.IL;
using Silvergun.Intel;
using Silvergun.PackageAnalysis.NuGet;
using Silvergun.PackageAnalysis.NuGet.Yara.Worker;

/// <summary>
/// One job's analysis, supplied by the CLI so the report is exactly <c>scan-package --json</c>'s projection. <paramref name="network"/>
/// is the job's one polite client (task S5), or null when the job may not use the network: OSV must go through it.
/// </summary>
public delegate Result<JobScanOutput> JobScan(string nupkgPath, string extractionDir, JobDepth depth, HttpClient? network, IProgress<PackageScanProgress> progress);

/// <summary>
/// What <see cref="JobScan"/> produced: the typed report, its <c>--json</c> text, the gate, and which indicator categories
/// gate (the CLI's own predicate, so the summary never keeps a second copy of it).
/// </summary>
public sealed record JobScanOutput(PackageCapabilityReport Report, string ReportJson, JobGate Gate, IReadOnlySet<IndicatorCategory> GatingIndicators);

/// <summary>
/// The child half of job worker protocol v1 (<see cref="JobProtocol"/>), run by <c>__worker job</c>. It reads one request,
/// runs <see cref="JobScan"/> into <c>files/</c> beside the package, writes the artifacts, and reports. When its stdin ends
/// after the request (the server is gone) it exits at once. Never throws: every failure is one <c>fatal</c> record.
/// </summary>
public static class JobWorker
{
    #region Methods
    /// <summary>Serves one request over the raw streams; returns the process exit code.</summary>
    public static int Run(string? protocol, Stream stdin, Stream stdout, JobScan scan) =>
        Run(protocol, stdin, stdout, scan, () => Environment.Exit(JobProtocol.ExitParentGone));

    /// <summary>One <c>fatal</c> record for a command line that never reached <see cref="Run(string?, Stream, Stream, JobScan)"/>; returns its exit code.</summary>
    public static int Refuse(Stream stdout, string reason) => new Writer(stdout).Fatal(reason);

    /// <summary>
    /// <see cref="Run(string?, Stream, Stream, JobScan)"/> with the parent-gone action and the network handler factory as test
    /// seams. The factory is called only for a request with <c>network</c> (task S5).
    /// </summary>
    public static int Run(string? protocol, Stream stdin, Stream stdout, JobScan scan, Action parentGone, Func<HttpMessageHandler>? network = null)
    {
        var writer = new Writer(stdout);
        if (protocol != JobProtocol.Version.ToString())
            return writer.Fatal($"unsupported protocol; expected __worker job --protocol {JobProtocol.Version}");

        var reader = new WorkerLineReader(stdin, JobProtocol.MaxRequestLineBytes);
        var (status, line) = reader.ReadLine();
        if (status != WorkerLineStatus.Line)
            return writer.Fatal("no request line was read");
        if (RequestProblem(line, out var request) is { } problem)
            return writer.Fatal(problem);

        // Anything after the request, or its end, means the server has gone or given up.
        new Thread(() => { try { reader.ReadLine(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { } parentGone(); })
            { IsBackground = true, Name = "job-worker-stdin-watch" }.Start();

        var clock = new StageClock(writer);
        // One polite client for the whole job, OSV included, seeded with the hosts the server already saw refuse (S5 review C1, W4).
        PoliteHttpHandler? polite = null;
        HttpClient? http = null;
        if (request!.Network)
        {
            var stops = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
            foreach (var host in request.StoppedHosts ?? [])
                stops.TryAdd(host.ToLowerInvariant(), "earlier");
            polite = new PoliteHttpHandler((network ?? NetworkAccess.DefaultHandler)(), TimeSpan.FromMilliseconds(request.MinIntervalMs), stops);
            http = new HttpClient(polite) { Timeout = NetworkAccess.RequestTimeout };
        }
        try
        {
            writer.Write(new JobReady(JobProtocol.Version));
            var nupkg = Path.Combine(request.JobDir, JobProtocol.PackageFile);
            var files = Path.Combine(request.JobDir, JobProtocol.FilesDir);
            var result = scan(nupkg, files, request.Depth, http, clock);
            if (!result.IsSuccess)
                return writer.Fatal(result.Message ?? "the scan failed");

            var output = result.Value;
            JsonObject intel;
            if (http is not null)
            {
                clock.Enter("intel");
                intel = JobIntel.Gather(output.Report, http, polite!, request.StoppedHosts ?? [], Environment.GetEnvironmentVariable(GitHubTokenVariable));
            }
            else
                intel = JobIntel.NotChecked();

            clock.Enter("write");
            JobArtifacts.WriteAtomic(request.JobDir, JobProtocol.IntelFile, Encoding.UTF8.GetBytes(intel.ToJsonString(JobProtocol.JsonOptions)));
            // What agents read never names a host directory (D6.5): the job's own, then the machine's.
            var hostPaths = HostPaths.ForJob(request.JobDir, files, Directory.Exists(files) ? NuGetPackage.ContentRootOf(files, nupkg) : null);
            // Before the summary, which shows the Execs that run package code (task S7); the rows reuse it.
            clock.Enter("msbuild");
            var msbuild = AnalyzeMsBuild(output, files, nupkg);
            // The MCP gate adds what the CLI cannot see yet: a loaded Exec that runs package code (task S8, ADR 0040).
            var gate = output.Gate.WithBuildExec(msbuild.Links.Any(l => l.Gates));
            // The gate now reads the MSBuild pass: one that did not read every build file whole cannot say no Exec gates (review W1).
            if (MsBuildCaveat(msbuild) is { } caveat)
                gate = gate.WithIncomplete(caveat);
            clock.Enter("write");
            JobArtifacts.WriteAtomic(request.JobDir, JobProtocol.ReportFile, Encoding.UTF8.GetBytes(output.ReportJson));
            JobArtifacts.WriteAtomic(request.JobDir, JobProtocol.GateFile, JsonSerializer.SerializeToUtf8Bytes(gate, JobProtocol.JsonOptions));
            JobArtifacts.WriteAtomic(request.JobDir, JobProtocol.SummaryFile,
                Encoding.UTF8.GetBytes(PackageSummary.Build(output.Report, gate, request.Depth, output.GatingIndicators, hostPaths, msbuild.Links)
                    .ToJsonString(JobProtocol.JsonOptions)));
            WriteDrillDown(request.JobDir, output, files, nupkg, hostPaths, msbuild);
            var (elapsed, stages) = clock.Finish();
            writer.Write(new JobDone(elapsed, stages));
            return JobProtocol.ExitDone;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return writer.Fatal($"{ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            http?.Dispose();
        }
    }

    // Why the MSBuild pass cannot vouch that no build-time Exec gates, or null when it read every build file whole and
    // resolved every loaded Exec that runs no package file (review round 3, C2) and every loaded import (round 7, C2).
    private static string? MsBuildCaveat(MsBuildOutcome outcome) => outcome.Integration?.Pass switch
    {
        null => $"MSBuild pass: it failed ({outcome.Failure}), so build-time Exec tasks were not checked for the buildExec gate.",
        { Complete: false } p => $"MSBuild pass: not every build file was read whole (not parsed {p.NotParsed}, expansion budget spent {(p.ExpansionBudgetSpent ? "yes" : "no")}, "
            + $"facts cut {p.FactsCut}, values cut {p.ValuesCut}), so an Exec it did not see is not checked for the buildExec gate.",
        { UnresolvedLoadedExecs: > 0 } p => $"MSBuild pass: {p.UnresolvedLoadedExecs} Exec task(s) in loaded build files have a command Silvergun could not "
            + "resolve whole and run no package file it could see, so whether they run package code is not checked for the buildExec gate.",
        { UnresolvedLoadedImports: > 0 } p => $"MSBuild pass: {p.UnresolvedLoadedImports} import(s) in loaded build files have a path Silvergun "
            + "could not resolve or vouch for, or load a file a build may rewrite, or write(s) go where a build may load them; what they load was not read and is not checked for the buildExec gate.",
        // Short enough for the summary's 300-char cap whole.
        { StagedLoadedExecs: > 0 } p => $"MSBuild pass: {p.StagedLoadedExecs} loaded Exec or tool task(s) run no package file "
            + "Silvergun read: what they run (a system tool, a file the build writes, a path from a variable) is code it did not read; not checked for the buildExec gate.",
        _ => null,
    };

    // The MSBuild pass over the package's content, joined to the IL pass (task S7).
    private static MsBuildOutcome AnalyzeMsBuild(JobScanOutput output, string files, string nupkg)
    {
        var contentRoot = Directory.Exists(files) ? NuGetPackage.ContentRootOf(files, nupkg) : files;
        var packageFiles = Directory.Exists(contentRoot)
            ? Directory.EnumerateFiles(contentRoot, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true })
            : [];
        return MsBuildRows.Analyze(output.Report, contentRoot, packageFiles);
    }

    // The drill-down row files (tasks S2, S3, S4), then their index, last: the inventory first, so the other lists name files as
    // it does; the members before the findings, which carry the caller tokens the members walk found.
    private static void WriteDrillDown(string jobDir, JobScanOutput output, string files, string nupkg, IReadOnlyList<(string Path, string Label)> hostPaths,
        MsBuildOutcome msbuildOutcome)
    {
        PackagePaths paths;
        JsonObject inventory;
        using (var rows = new RowWriter(jobDir, JobProtocol.InventoryFile, PackageInventory.MaxRows, PackageInventory.MaxChars))
        {
            paths = PackageInventory.Write(output.Report, files, nupkg, hostPaths, rows);
            rows.Commit();
            inventory = rows.Index();
        }
        var members = MemberRows.Write(jobDir, output.Report, paths);
        var msbuild = MsBuildRows.Write(jobDir, output.Report, msbuildOutcome, paths, hostPaths);
        var index = new JsonObject
        {
            ["files"] = inventory,
            ["findings"] = PackageFindings.Write(jobDir, output.Report, output.GatingIndicators, paths, hostPaths, members),
            ["reachability"] = ReachabilityRows.Write(jobDir, output.Report, hostPaths),
            ["members"] = members.Members,
            ["strings"] = members.Strings,
            ["msbuild"] = msbuild,
        };
        JobArtifacts.WriteAtomic(jobDir, JobProtocol.IndexFile, Encoding.UTF8.GetBytes(index.ToJsonString(JobProtocol.JsonOptions)));
    }

    // Why `line` is not a usable request, or null with `request` set.
    private static string? RequestProblem(byte[] line, out JobRequest? request)
    {
        request = null;
        try
        {
            request = JsonSerializer.Deserialize<JobRequest>(line, JobProtocol.JsonOptions);
        }
        catch (JsonException)
        {
            return "the request is not valid JSON for the protocol";
        }
        return request is null ? "the request is null"
            : request.Protocol != JobProtocol.Version ? $"the request is for protocol {request.Protocol}"
            : request.JobDir is null || !Path.IsPathFullyQualified(request.JobDir) || !Directory.Exists(request.JobDir) ? "the job directory is not an existing absolute path"
            : !File.Exists(Path.Combine(request.JobDir, JobProtocol.PackageFile)) ? "the job directory holds no package"
            : Path.Exists(Path.Combine(request.JobDir, JobProtocol.FilesDir)) ? "the job directory already has extracted files"
            : !Enum.IsDefined(request.Depth) ? "the depth is not known"
            : request.MinIntervalMs is < 0 or > MaxIntervalMs ? "the request spacing is out of range"
            : request.StoppedHosts is { } hosts && (hosts.Count > NetworkAccess.MaxStops || hosts.Any(h => h is null || h.Length is 0 or > 253))
                ? "the stopped hosts are not usable"
            : null;
    }
    #endregion

    #region Fields
    /// <summary>The optional GitHub token for project health, inherited from the server's environment; never logged.</summary>
    public const string GitHubTokenVariable = "SILVERGUN_GITHUB_TOKEN";

    private const int MaxIntervalMs = 60_000;
    #endregion

    #region Types
    // The stdout writer: one compact JSON record per line, never longer than the protocol allows. Thread-safe. Shared with
    // the inspect worker, which speaks the same records.
    internal sealed class Writer(Stream stdout)
    {
        public void Write(JobMessage message)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(message, JobProtocol.JsonOptions);
            lock (sync)
            {
                stdout.Write(bytes);
                stdout.WriteByte((byte)'\n');
                stdout.Flush();
            }
        }

        public int Fatal(string reason)
        {
            Runtime.Error("job worker: fatal: {0}", WorkerProtocol.Safe(reason, JobProtocol.MaxReasonChars));
            try
            {
                Write(new JobFatal(WorkerProtocol.Safe(reason, JobProtocol.MaxReasonChars)));
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or NotSupportedException)
            {
                Runtime.Error("job worker: cannot write to stdout ({0}).", ex.GetType().Name);
            }
            return JobProtocol.ExitFatal;
        }

        private readonly object sync = new();
    }

    // Receives the scan's progress synchronously, times each stage, and writes a progress record when a stage starts or,
    // within one, at most every ProgressInterval.
    private sealed class StageClock(Writer writer) : IProgress<PackageScanProgress>
    {
        public void Report(PackageScanProgress value)
        {
            var name = value.Stage.ToString().ToLowerInvariant();
            var changed = Enter(name);
            if (changed || Stopwatch.GetElapsedTime(lastWrite) >= ProgressInterval)
            {
                writer.Write(new JobProgress(name, Math.Max(0, value.Done), Math.Max(0, value.Total)));
                lastWrite = Stopwatch.GetTimestamp();
            }
        }

        // Starts `stage` when it is not the current one; true when it started.
        public bool Enter(string stage)
        {
            if (stage == current)
                return false;
            Close();
            (current, stageStart) = (stage, Stopwatch.GetTimestamp());
            return true;
        }

        public (long ElapsedMs, IReadOnlyList<JobStageTime> Stages) Finish()
        {
            Close();
            current = null;
            return ((long)total.Elapsed.TotalMilliseconds, stages);
        }

        private void Close()
        {
            if (current is not null)
                stages.Add(new(current, (long)Stopwatch.GetElapsedTime(stageStart).TotalMilliseconds));
        }

        private static readonly TimeSpan ProgressInterval = TimeSpan.FromMilliseconds(250);
        private readonly Stopwatch total = Stopwatch.StartNew();
        private readonly List<JobStageTime> stages = [];
        private string? current;
        private long stageStart;
        private long lastWrite;
    }
    #endregion
}
