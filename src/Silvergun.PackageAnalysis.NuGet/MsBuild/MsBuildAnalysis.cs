namespace Silvergun.PackageAnalysis.NuGet.MsBuild;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

/// <summary>
/// A package's MSBuild integration facts (MCP task S4): every <c>.targets</c> and <c>.props</c> file parsed with a safe
/// <see cref="XmlReader"/> (no DTD, no resolver, size- and depth-capped), its targets, <c>Exec</c> tasks, file-writing tasks,
/// <c>UsingTask</c>s, imports and notable properties, with values expanded across the package's own files
/// (<see cref="MsBuildExpander"/>). These are facts about text, never a record of what MSBuild would do. Never throws for
/// package content.
/// </summary>
public static class MsBuildAnalysis
{
    #region Methods
    /// <summary>
    /// The facts of <paramref name="scripts"/>' MSBuild files. <paramref name="packageFiles"/> are the full paths of every
    /// extracted file under <paramref name="contentRoot"/>, which references to the package's own files resolve against.
    /// <paramref name="packageVersion"/>: the version whose NuGet folder is this package's own; null for none.
    /// </summary>
    public static MsBuildIntegration Analyze(string packageId, string contentRoot, IReadOnlyList<PackageScript> scripts, IEnumerable<string> packageFiles,
        long budgetChars = MsBuildExpander.DefaultBudgetChars, string? packageVersion = null)
    {
        var files = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var full in packageFiles.Where(f => f.StartsWith(contentRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)))
        {
            var name = NuGetPackage.NuGetName(NuGetPackage.RelativeUnderRoot(contentRoot, full));
            if (!files.TryGetValue(name, out var list))
                files[name] = list = [];
            list.Add(full);
        }

        // Read every MSBuild file, within the package's caps; the element cap is the package's, not each file's (S4 review W7).
        var context = new Context(files, packageId, packageVersion);
        var read = new List<(string FullPath, string Name, Raw? Raw, MsBuildFileStatus Status, string? Reason)>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        long total = 0;
        void ReadFile(string fullPath, string name)
        {
            if (!seen.Add(fullPath))
                return;
            if (read.Count >= MaxFiles)
            {
                read.Add((fullPath, name, null, MsBuildFileStatus.NotParsed, $"past the package's cap of {MaxFiles} MSBuild files"));
                return;
            }
            var (raw, status, reason, bytes) = Read(fullPath, MaxPackageBytes - total, context);
            total += bytes;
            read.Add((fullPath, name, raw, status, reason));
        }
        string NameOf(string fullPath) => NuGetPackage.NuGetName(NuGetPackage.RelativeUnderRoot(contentRoot, fullPath));
        foreach (var s in scripts.Where(s => s.FullPath.StartsWith(contentRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)))
            if (IsBuildFile(NameOf(s.FullPath)))
                ReadFile(s.FullPath, NameOf(s.FullPath));

        // An import reaches a package file whatever its name (MSBuild imports any): each round reads the files the last
        // one's imports reached, until none is new or the rounds run out (review round 6, C1). A round reads only the
        // import edges; every fact is read once, at the end (review round 7, W1).
        for (var round = 0; ; round++)
        {
            var saved = context.Save();
            var (_, edges) = Pass(packageId, read, context, budgetChars, edgesOnly: true);
            var unread = edges.SelectMany(f => f.ImportedFiles).Where(p => !seen.Contains(p)).Distinct(StringComparer.Ordinal).ToList();
            context.Restore(saved);
            if (unread.Count == 0)
            {
                var (expander, facts) = Pass(packageId, read, context, budgetChars, edgesOnly: false);
                return Integration(packageId, facts, expander, context);
            }
            foreach (var u in unread)
                if (round < MaxImportRounds)
                    ReadFile(u, NameOf(u));
                else if (seen.Add(u))
                    read.Add((u, NameOf(u), null, MsBuildFileStatus.NotParsed, $"imported past {MaxImportRounds} rounds of imports"));
        }
    }

    // One reading of the files read so far: the expander over all their definitions, and each file's facts (with
    // `edgesOnly`, only its imports).
    private static (MsBuildExpander Expander, List<MsBuildFileFacts> Facts) Pass(string packageId,
        List<(string FullPath, string Name, Raw? Raw, MsBuildFileStatus Status, string? Reason)> read, Context context, long budgetChars, bool edgesOnly)
    {
        // Every definition in the package, for expansion: the latest kept, as MSBuild keeps the last (S4 review C6).
        var properties = new Dictionary<string, List<(string, string)>>(StringComparer.OrdinalIgnoreCase);
        var items = new Dictionary<string, List<(string, string)>>(StringComparer.OrdinalIgnoreCase);
        // Per definition: it always runs right after the one before (S8, review round 3, C1): the same file and target
        // element (not name: a later target of that name replaces the earlier), a later line with no import between, the
        // one before unconditional, and neither an MSBuild task's Properties entry.
        var follows = new Dictionary<string, List<bool>>(StringComparer.OrdinalIgnoreCase);
        var previous = new Dictionary<string, (string File, RawProperty Property)>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, name, raw, _, _) in read.Where(r => r.Raw is not null))
        {
            int? TargetElement(RawProperty p) => p.Target is null ? null
                : raw!.Targets.Where(t => t.Line <= p.Line && t.Name.Equals(p.Target, StringComparison.OrdinalIgnoreCase)).Select(t => (int?)t.Line).Max() ?? -1;
            foreach (var p in raw!.Properties)
            {
                Add(properties, p.Name, (p.Value, name), context);
                if (!follows.TryGetValue(p.Name, out var list))
                    follows[p.Name] = list = [];
                list.Add(previous.TryGetValue(p.Name, out var before) && before.File == name && !before.Property.FromMsBuildTask && !p.FromMsBuildTask
                    && before.Property.Line < p.Line && before.Property.Conditions.Count == 0 && TargetElement(before.Property) is var t && t == TargetElement(p) && t != -1
                    && !raw.Imports.Any(i => i.Line >= before.Property.Line && i.Line <= p.Line));
                // Kept aligned with the definitions: a dropped first one leaves its successor with nothing known before it.
                if (list.Count > properties[p.Name].Count)
                {
                    list.RemoveAt(0);
                    list[0] = false;
                }
                previous[p.Name] = (name, p);
            }
            foreach (var i in raw.Items)
                Add(items, i.Type, (i.Include, name), context);
        }
        var expander = new MsBuildExpander(packageId, properties, items, budgetChars, context.Dropped, context.AnyProperty, follows);
        var invoked = read.Where(r => r.Raw is not null).SelectMany(r => r.Raw!.Tasks).GroupBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        return (expander, [.. read.Select(r => r.Raw is null
                ? Empty(r.FullPath, r.Name, r.Status, r.Reason)
                : Facts(r.FullPath, r.Name, r.Raw, expander, context, invoked, edgesOnly))]);
    }

    private static MsBuildIntegration Integration(string packageId, List<MsBuildFileFacts> facts, MsBuildExpander expander, Context context)
    {
        // Loaded files first, so a row cap never hides what a build runs behind what it does not (S4 review W2).
        facts = [.. Loads(facts, packageId).OrderBy(f => f.Load)];
        var loaded = facts.Where(f => f.Load != MsBuildLoad.None).ToList();
        var (unvouched, packageStaged, autoImportWrites, staged) = ImportsUnvouched(loaded, context, packageId);
        // An MSBuild task's project path counts unless it is the consumer's: at the calling project with no climb and under
        // no place the package writes (a package-written x.proj is not; review round 17, C2/W1), or an item's path Silvergun
        // cannot place (`@(ProjectReference)`). A path with a known other anchor counts even when part of it is unresolved
        // (`@(P)` with P = `$(TEMP)\x.proj`, review round 17, C1).
        // Exact shapes only (review round 20, structural fix): the calling project itself (`$(MSBuildProjectFullPath)`,
        // `$(MSBuildProjectFile)`, however an item carries it), or an exact reference to an item the package neither
        // defines nor sets. Any other path is judged on where it is, as an import's is.
        bool ViaTaskCounts(MsBuildPath p, bool consumersItem) => !consumersItem && !CallingProject(p)
            && (p.Unresolved || Unplaced(p, null) || unvouched(p) || staged(p));
        bool Unresolved(MsBuildExecFact e) => e.Unresolved || e.Programs.Any(p => p.Unresolved || p.Anchor == MsBuildAnchor.Unknown);
        return new(facts, new MsBuildPass(facts.Count, facts.Count(f => f.Status == MsBuildFileStatus.Parsed), facts.Count(f => f.Status == MsBuildFileStatus.NotParsed),
            facts.Count(f => f.Status == MsBuildFileStatus.NotProject), expander.BudgetSpent)
        {
            FactsCut = facts.Sum(f => f.FactsCut),
            ValuesCut = expander.Cuts + context.ValuesCut,
            AnyPropertySet = context.AnyProperty,
            // A program path Silvergun could not place counts too: `a%40(b\..\..\x\m.cmd` (review round 13, C2).
            UnresolvedLoadedExecs = loaded.Sum(f => f.Execs.Count(e => e.Runs.Count == 0 && Unresolved(e))),
            // An import whose path Silvergun cannot place could load a package file it never read (review round 7, C2),
            // and so could one of a staged copy (review round 9, W2).
            UnresolvedLoadedImports = loaded.Sum(f => f.Imports.Count(i => i.ViaTask
                    // A project the calling project names (`$(MSBuildProjectFullPath)`) or an item lists (`@(ProjectReference)`,
                    // `@(_ProjectToTestWithTFM)`) is the consumer's; a package project an item names is still loaded, so its
                    // Execs count (measured: counting items made Microsoft.Testing.Platform.MSBuild and
                    // Microsoft.Extensions.ApiDescription.Client incomplete).
                    // A resolved path led by a scalar (`$(MSBuildProjectFile)`, read as of unknown anchor) is relative to it too.
                    // Each path is judged on its own (review round 17, C1/C2/W1).
                    ? i.Resolved.Any(p => ViaTaskCounts(context.Own(p), i.ItemPaths.Contains(p)))
                    // A versioned SDK (`Evil.Sdk/1.0.0`) is a package the resolver fetches (review round 16, W1).
                    // A rooted or climbing Project with it escapes the SDK's folder (review round 18, W3).
                    // An SDK name that is a path (`..\..\evil`) leaves the SDK folder (review round 19, S2).
                    : i.Sdk is { } sdk ? sdk.IndexOfAny(['/', '\\', ':']) >= 0 || sdk.Contains("..", StringComparison.Ordinal)
                        || i.Resolved.Select(context.Own).Any(p => Unplaced(p, null) || unvouched(p))
                    : (i.ViaProperty is null || importHooks.Contains(i.ViaProperty))
                        && i.Resolved.Select(context.Own).Any(p => Unplaced(p, i.ViaProperty) || unvouched(p))))
                // An auto-imported file the package's build may rewrite (review round 13, W3), and each write to a place a
                // build imports by itself (Directory.Build.*, ImportAfter, a .user file, obj/*.targets; review round 16, W2).
                + (packageStaged ? loaded.Count(f => f.AutoImport is not null) : 0) + autoImportWrites,
            // Every other loaded Exec that runs no package file: Silvergun vouches for none (review round 15). Rounds 8 to 14
            // vouched for system folders and bare names, and each review found another way to run code through one (an
            // unknown variable, another name for a folder, a redirect, an argument, an environment value, a tool's
            // environment); vouching for none cost no benign package of 250 (ADR 0040). An Exec that runs a package file
            // gates already.
            StagedLoadedExecs = loaded.Sum(f => f.Execs.Count(e => e.Runs.Count == 0 && !Unresolved(e))),
        }, Totals(facts));
    }

    // Loaded imports that could load a file Silvergun did not read: one counts unless it is in the package's own folder or
    // a system folder, under no destination the package's loaded files copy, move, unzip, download, write or redirect to
    // (Stagers, Written) that it can be matched to; the package's own folder not at all when a write may reach it by
    // another name (PackageStaged). Execs are not vouched for here: every loaded one that runs no package file counts.
    private static (Func<MsBuildPath, bool> IsUnvouched, bool PackageStaged, int AutoImportWrites, Func<MsBuildPath, bool> IsStaged) ImportsUnvouched(
        IReadOnlyList<MsBuildFileFacts> loaded, Context context, string packageId)
    {
        // A copying task stages only what it copies from the package or from a place Silvergun cannot vouch for; a
        // download or written file is new content whatever it names.
        var writes = loaded.SelectMany(f => f.Writes).Where(w => Stagers.ContainsKey(w.Task)).ToList();
        var pending = writes.Where(w => Stagers[w.Task] && w.PackageSources.Count == 0 && !w.SourcesUnplaced).ToList();
        // Placed destinations by anchor, climbs and path: a path is under one when it or an ancestor is in the set, a
        // lookup per segment instead of a comparison per destination (review round 9, W3).
        var placed = new HashSet<(MsBuildAnchor, int, string)>();
        var anyUnplaced = false;
        // A destination naming a packages folder or this package, by any anchor or climb (`$(NUGET_PACKAGES)\acme.tool\…`,
        // `$(LOCALAPPDATA)\..\..\.nuget\packages\…`), a trailing dot or space dropped as Win32 does, or with an 8.3 name, is
        // a write into the package's own folder by another name (review rounds 14 and 15, W2/C2).
        var packageNamed = false;
        // Writes to a place a later build imports by itself, or outside bin/, obj/ and the package (review rounds 16 and 17).
        var autoImportWrites = 0;
        // Every write is judged where it lands, a pending copy's too: only the staging chain waits for its source (a copy
        // of `tools\db.props.` or of a system file to Directory.Build.props counts; review round 18, C2).
        foreach (var d in writes.SelectMany(w => w.Destinations).Concat(loaded.SelectMany(f => f.Execs).SelectMany(e => e.Written)).Select(context.Own))
        {
            var segments = d.Path.Split('/').Select(s => Win32(s)).ToList();
            var path = "/" + string.Join('/', segments) + "/";
            // packages.config's `packages\Acme.Tool.1.0.0\` names it too (review round 16, W3).
            packageNamed |= path.Contains("/.nuget/packages/", StringComparison.OrdinalIgnoreCase)
                || path.Contains("/" + packageId + "/", StringComparison.OrdinalIgnoreCase) || segments.Any(s => s.Contains('~')
                    || (s.Length > packageId.Length + 1 && s.StartsWith(packageId + ".", StringComparison.OrdinalIgnoreCase) && char.IsAsciiDigit(s[packageId.Length + 1])));
            // A place a later build imports by itself, or any place Silvergun can name outside bin/, obj/ and the package:
            // what a later build or restore picks up from there is out of scope, so the write itself counts (review
            // round 17; user decision 2026-12-04). One it cannot place does not: counting those cost 4 of 250 benign packages.
            // A named folder counts with an unresolved file name in it (`$(SolutionDir)$(N)`; review round 19, W5): the
            // place is named, only the name in it is not.
            if (AutoImported(d, segments[^1])
                || (d.Anchor != MsBuildAnchor.Unknown && !(d.Climbs == 0 && d.Anchor is MsBuildAnchor.Output or MsBuildAnchor.Intermediate or MsBuildAnchor.Package)))
                autoImportWrites++;
        }
        // bin/ and obj/ are also named relative to the project (`obj\Debug\x.proj`), which the staging set cannot match
        // to `$(IntermediateOutputPath)` (review round 18, W1).
        var binObjWritten = writes.SelectMany(w => w.Destinations).Select(context.Own).Any(d => d.Anchor is MsBuildAnchor.Output or MsBuildAnchor.Intermediate);
        void Stage(IEnumerable<MsBuildPath> destinations)
        {
            foreach (var d in destinations.Select(context.Own))
                if (d.Unresolved || d.Anchor == MsBuildAnchor.Unknown)
                    anyUnplaced = true;
                else
                    placed.Add((d.Anchor, d.Climbs, d.Path.ToLowerInvariant()));
        }
        Stage(writes.Except(pending).SelectMany(w => w.Destinations));
        // A redirect's file is new content wherever it lands, a system folder too (review round 11, C1).
        Stage(loaded.SelectMany(f => f.Execs).SelectMany(e => e.Written));
        // A copy of a staged copy stages too (`Copy tools\m.cmd a\`, then `Copy a\m.cmd out\`), to a bounded chain;
        // past it every remaining copy counts (round 9 tests).
        for (var round = 0; pending.Count > 0; round++)
        {
            var next = round >= MaxStagingRounds ? pending
                : pending.Where(w => w.Sources.Select(context.Own).Any(s => Under(s) || (anyUnplaced && s.Path.Contains('/')))).ToList();
            if (next.Count == 0)
                break;
            Stage(next.SelectMany(w => w.Destinations));
            pending = [.. pending.Except(next)];
        }
        bool Under(MsBuildPath p)
        {
            if (placed.Count == 0)
                return false;
            // Each prefix is a lookup, so a long path is quadratic: past the cap it counts as under one (review round 13, W4).
            if (p.Path.Length > MaxMatchedPathChars)
                return true;
            var path = p.Path.ToLowerInvariant();
            for (var at = 0; at >= 0 && at < path.Length; at = path.IndexOf('/', at + 1))
                if (placed.Contains((p.Anchor, p.Climbs, path[..at])))
                    return true;
            return placed.Contains((p.Anchor, p.Climbs, path));
        }
        // A write placed in a packages folder or Home may be into this package's own folder by another of its names: no
        // package import is vouched for then, and an auto-imported file may be rewritten for the next build (review round
        // 13, W3). A destination Silvergun cannot place counts only when it names one (packageNamed): counting every one
        // cost 4 of 250 benign packages (`$(PublishDir)%(RecursiveDir)`, `@(IntermediateAssembly)`).
        // Every write counts here, a pending copy's too (review round 18, C2).
        var anchors = writes.SelectMany(w => w.Destinations).Concat(loaded.SelectMany(f => f.Execs).SelectMany(e => e.Written)).Select(context.Own)
            .Where(d => !d.Unresolved).Select(d => d.Anchor).ToHashSet();
        var packageStaged = packageNamed || anchors.Overlaps([MsBuildAnchor.Package, MsBuildAnchor.NuGetPackages, MsBuildAnchor.Home]);
        // A write into the SDK or MSBuild (a user-installed one is the user's to write) may reach any of their folders by
        // another anchor (`$(NetCoreRoot)packs` is `$(NetCoreTargetingPackRoot)`): none of them is vouched for then
        // (review round 16, W4).
        var sdkStaged = anchors.Overlaps([MsBuildAnchor.MsBuild, MsBuildAnchor.Dotnet]);
        // Any bin or obj segment, by any spelling (`bin.\`, `$(SolutionDir)$(MSBuildProjectName)\bin`, `$(MSBuildProjectFile)\..\bin`;
        // review round 19, W4).
        bool Staged(MsBuildPath p) => Under(p)
            || (binObjWritten && p.Anchor is MsBuildAnchor.Project or MsBuildAnchor.Solution or MsBuildAnchor.Unknown
                && p.Path.Split('/').Select(Win32).Any(s => s.Equals("bin", StringComparison.OrdinalIgnoreCase) || s.Equals("obj", StringComparison.OrdinalIgnoreCase)));
        return (p => !p.Unresolved && p.Anchor != MsBuildAnchor.Unknown
            // A shipped file named with `~` is matched; only a name no file matches is unmatchable (review round 19, S1).
            && !(p.Climbs == 0 && !Under(p) && ((p.Anchor == MsBuildAnchor.Package && !packageStaged && (context.Lookup(p).Any() || !Unmatchable(p.Path)))
                || (SystemPlace(p) && !(sdkStaged && p.Anchor is MsBuildAnchor.MsBuild or MsBuildAnchor.Dotnet)))), packageStaged, autoImportWrites, Staged);
    }

    // A place a build imports by itself: Directory.Build.{props,targets,rsp}, Directory.Packages.props,
    // Directory.Solution.{props,targets}, a `.user` file, an MSBuild ImportBefore/ImportAfter folder, a .props or .targets
    // under obj/, or anywhere in the SDK or MSBuild (review round 16, W2).
    private static bool AutoImported(MsBuildPath p, string file) =>
        p.Anchor is MsBuildAnchor.MsBuild or MsBuildAnchor.Dotnet
        || autoImportedFile.IsMatch(file)
        || p.Path.Split('/').Any(s => s.TrimEnd('.', ' ') is var t && (t.Equals("ImportBefore", StringComparison.OrdinalIgnoreCase) || t.Equals("ImportAfter", StringComparison.OrdinalIgnoreCase)))
        || (p.Anchor == MsBuildAnchor.Intermediate && (file.EndsWith(".props", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".targets", StringComparison.OrdinalIgnoreCase)));

    // A list value's entries as written, split at `;` outside parentheses and quotes, so `@(ProjectReference, ';')` and
    // `$([System.String]::Join(';', …))` stay whole (round 20 tests).
    private static IEnumerable<string> Entries(string value)
    {
        var (depth, quote, start) = (0, '\0', 0);
        for (var at = 0; at < value.Length; at++)
        {
            var c = value[at];
            if (quote != '\0')
                quote = c == quote ? '\0' : quote;
            else if (c is '\'' or '"' or '`')
                quote = c;
            else if (c == '(')
                depth++;
            else if (c == ')' && depth > 0)
                depth--;
            else if (c == ';' && depth == 0)
            {
                if (value[start..at].Trim().Length > 0)
                    yield return value[start..at];
                start = at + 1;
            }
        }
        if (value[start..].Trim().Length > 0)
            yield return value[start..];
    }

    // The calling project itself: `$(MSBuildProjectFullPath)` reads as `{project}/$(MSBuildProjectFile)`, and
    // `$(MSBuildProjectFile)` alone as of unknown anchor; neither climbs nor holds anything else.
    private static bool CallingProject(MsBuildPath p) => !p.Unresolved && p.Climbs == 0 && p.Anchor is MsBuildAnchor.Project or MsBuildAnchor.Unknown
        && p.Path.Equals("$(MSBuildProjectFile)", StringComparison.OrdinalIgnoreCase);

    // A relative path as Win32 opens it: each segment's trailing dots and spaces dropped, and an NTFS stream (`:$DATA`,
    // `::$DATA`) cut (review round 18, C1). An 8.3 name (`DBPROP~1.PRO`) cannot be matched; see Unmatchable.
    private static string Win32(string path) => path.Length == 0 ? path
        : string.Join('/', path.Split('/').Select(s => (s.IndexOf(':') is var colon and >= 0 ? s[..colon] : s).TrimEnd('.', ' ')));

    // A package path that names a file by a name Silvergun cannot match to one (an 8.3 name, or a segment with nothing
    // left once Win32 trims it): it may be any package file, so it is not the package's own place.
    private static bool Unmatchable(string path) => path.Length > 0 && path.Split('/').Any(s => s.Contains('~') || Win32(s).Length == 0);

    // A system folder (passed through Context.Own) an unelevated build cannot write to, less the Windows folders any user
    // can (review round 11, C1). An elevated build can write anywhere: a stated limit (ADR 0040).
    // A segment ending in `.` or holding `~` is another name for a folder (Win32 drops the dot; an 8.3 name, review
    // round 12, W1), and one holding `:` past a drive an NTFS stream (`Tasks:x.exe`; review round 13, S4): not one.
    private static bool SystemPlace(MsBuildPath p) => p.Climbs == 0
        && !p.Path.Split('/').Skip(p.Anchor == MsBuildAnchor.Absolute ? 1 : 0).Any(s => s.EndsWith('.') || s.Contains('~') || s.Contains(':'))
        && (p.Anchor is MsBuildAnchor.MsBuild or MsBuildAnchor.Dotnet
            || (p.Anchor == MsBuildAnchor.System && !userWritableSystem.IsMatch(p.Path))
            || (p.Anchor == MsBuildAnchor.Absolute && systemDirectory.IsMatch(p.Path) && !userWritableSystem.IsMatch(p.Path)));

    // A switch's value (`/p:OutDir=bin\x` → `bin\x`, `/out:C:\x.exe`, `--output=x`), else the word.
    private static string SwitchValue(string word) => switchValue.Match(word) is { Success: true } m ? m.Groups[1].Value : word;

    // A copy's source holds only the package's own files or a system folder's; any other (the consumer's tree, obj/, an
    // absolute path, a packages folder) could hold a staged or written file (review round 10, C2).
    private static bool OwnOrSystem(MsBuildPath p) => !p.Unresolved && p.Anchor != MsBuildAnchor.Unknown
        && ((p.Anchor == MsBuildAnchor.Package && p.Climbs == 0 && !Unmatchable(p.Path)) || SystemPlace(p));

    /// <summary>
    /// The NuGet folder that imports <paramref name="name"/> (package-relative, as NuGet installs it) for package
    /// <paramref name="packageId"/>, or null: <c>build/[tfm/]id.{props,targets}</c>, the same under <c>buildTransitive/</c>,
    /// and <c>buildMultiTargeting/id.…</c> (or the legacy <c>buildCrossTargeting/</c>), case-insensitively.
    /// </summary>
    public static MsBuildAutoImport? AutoImportOf(string name, string packageId)
    {
        var segments = name.Split('/');
        var file = segments[^1].TrimEnd(' ', '.');
        if (!file.Equals(packageId + ".props", StringComparison.OrdinalIgnoreCase) && !file.Equals(packageId + ".targets", StringComparison.OrdinalIgnoreCase))
            return null;
        var folder = segments[0].ToLowerInvariant() switch
        {
            "build" => "build",
            "buildtransitive" => "buildTransitive",
            "buildmultitargeting" => "buildMultiTargeting",
            "buildcrosstargeting" => "buildCrossTargeting",
            _ => null,
        };
        return folder is null ? null
            : segments.Length == 2 ? new(folder, null)
            : segments.Length == 3 && folder is "build" or "buildTransitive" ? new(folder, segments[1])
            : null;
    }

    // The file's elements, or why it was not read.
    private static (Raw? Raw, MsBuildFileStatus Status, string? Reason, long Bytes) Read(string path, long allowance, Context context)
    {
        byte[] bytes;
        try
        {
            var info = new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                return (null, MsBuildFileStatus.NotParsed, "a link; not followed", 0);
            if (info.Length > MaxFileBytes)
                return (null, MsBuildFileStatus.NotParsed, $"over {MaxFileBytes} bytes", 0);
            if (info.Length > allowance)
                return (null, MsBuildFileStatus.NotParsed, $"past the package's cap of {MaxPackageBytes} bytes of MSBuild files", 0);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            bytes = new byte[Math.Min(stream.Length, MaxFileBytes + 1)];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() >= 0)
                return (null, MsBuildFileStatus.NotParsed, "grew while it was read", bytes.Length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, MsBuildFileStatus.NotParsed, $"could not be read ({ex.GetType().Name})", 0);
        }

        XDocument document;
        try
        {
            // A streaming pass first: a deep tree is refused before a document is built for it (S4 review C3).
            using (var scan = XmlReader.Create(new MemoryStream(bytes), xmlSettings))
                while (scan.Read())
                    if (scan.Depth > MaxXmlDepth)
                        return (null, MsBuildFileStatus.NotParsed, $"nested deeper than {MaxXmlDepth} elements", bytes.Length);
            using var reader = XmlReader.Create(new MemoryStream(bytes), xmlSettings);
            document = XDocument.Load(reader, LoadOptions.SetLineInfo);
        }
        catch (XmlException ex)
        {
            // Told by the bytes, not the exception's (localised) message.
            return (null, MsBuildFileStatus.NotParsed,
                Encoding.UTF8.GetString(bytes).Contains("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) ? "has a DTD, which Silvergun does not process"
                    : $"not well-formed XML (line {ex.LineNumber})", bytes.Length);
        }
        if (document.Root is not { } root || !Is(root, "Project"))
            return (null, MsBuildFileStatus.NotProject, "its root element is not Project", bytes.Length);

        var raw = new Raw(context);
        // An SDK the project names is imported (Sdk.props and Sdk.targets), the root's `Sdk` attribute too (review round 16, W1).
        foreach (var sdk in (Attr(root, "Sdk") ?? "").Split(';').Select(s => s.Trim()).Where(s => s.Length > 0))
            raw.Imports.Add(new(Line(root), "Sdk.props", sdk, []));
        Walk(root, raw, null, [], 0);
        return (raw, MsBuildFileStatus.Parsed, null, bytes.Length);
    }

    // The project-level elements under `container` (Project, When, Otherwise), and their own children.
    private static void Walk(XElement container, Raw raw, string? target, IReadOnlyList<string> conditions, int depth)
    {
        foreach (var e in container.Elements().Where(Msbuild))
        {
            if (!raw.Room())
                return;
            var conds = With(conditions, Attr(e, "Condition"), raw);
            switch (e.Name.LocalName.ToLowerInvariant())
            {
                case "propertygroup" or "itemgroup":
                    Group(e, raw, target, conds);
                    break;
                case "itemdefinitiongroup":
                    // Default metadata: one that carries properties for an MSBuild call could set any (S4 review round 5, C3).
                    if (e.Elements().Where(Msbuild).Any(HasPropertiesMetadata))
                        raw.AnyPropertySet();
                    break;
                case "target" when target is null:
                    var name = Attr(e, "Name") ?? "";
                    raw.Targets.Add(new(Line(e), name, Attr(e, "BeforeTargets"), Attr(e, "AfterTargets"), Attr(e, "DependsOnTargets"), conds, Attr(e, "Inputs"), Attr(e, "Outputs")));
                    foreach (var child in e.Elements().Where(Msbuild))
                    {
                        if (!raw.Room())
                            return;
                        var lower = child.Name.LocalName.ToLowerInvariant();
                        if (lower is "propertygroup" or "itemgroup")
                            Group(child, raw, name, With(conds, Attr(child, "Condition"), raw));
                        else if (lower != "onerror")
                        {
                            var attributes = child.Attributes().Where(a => a.Name.NamespaceName.Length == 0).GroupBy(a => a.Name.LocalName, StringComparer.OrdinalIgnoreCase)
                                .ToDictionary(g => g.Key, g => g.First().Value, StringComparer.OrdinalIgnoreCase);
                            var taskConds = With(conds, Attr(child, "Condition"), raw);
                            // MSBuild runs <Microsoft.Build.Tasks.MakeDir> as MakeDir: tasks are matched by their last name (S4 review round 5, C2).
                            var taskName = child.Name.LocalName[(child.Name.LocalName.LastIndexOf('.') + 1)..];
                            raw.Tasks.Add(new(Line(child), name, taskName, attributes, taskConds));
                            Outputs(child, taskName, attributes, raw, name, taskConds);
                        }
                    }
                    break;
                case "usingtask":
                    var task = e.Elements().Where(Msbuild).FirstOrDefault(c => Is(c, "Task"));
                    var code = task?.Elements().Where(Msbuild).FirstOrDefault(c => Is(c, "Code"));
                    var (body, bodyChars) = code is null ? (null, 0) : Text(code, MaxBodyReadChars);
                    // A body past what is read is not searched whole: the file says so (S4 review round 2, W2).
                    if (bodyChars > MaxBodyReadChars)
                        raw.Cut++;
                    raw.UsingTasks.Add(new(Line(e), Attr(e, "TaskName") ?? "", Attr(e, "AssemblyFile"), Attr(e, "AssemblyName"), Attr(e, "TaskFactory"), conds,
                        task is not null, code is null ? null : Attr(code, "Type"), code is null ? null : Attr(code, "Language"), code is null ? null : Attr(code, "Source"),
                        body, bodyChars));
                    break;
                case "import":
                    raw.Imports.Add(new(Line(e), Attr(e, "Project") ?? "", SdkOf(e), conds));
                    break;
                case "sdk" when raw.Room():
                    raw.Imports.Add(new(Line(e), "Sdk.props", (Attr(e, "Name") ?? "") + (Attr(e, "Version") is { Length: > 0 } v ? "/" + v : ""), conds));
                    break;
                case "importgroup":
                    foreach (var i in e.Elements().Where(c => Msbuild(c) && Is(c, "Import")))
                        if (raw.Room())
                            raw.Imports.Add(new(Line(i), Attr(i, "Project") ?? "", SdkOf(i), With(conds, Attr(i, "Condition"), raw)));
                    break;
                case "choose" when depth < MaxChooseDepth:
                    foreach (var branch in e.Elements().Where(c => Msbuild(c) && (Is(c, "When") || Is(c, "Otherwise"))))
                        // Otherwise has no condition of its own but is one: none of the When conditions held (review round 4, C1).
                        Walk(branch, raw, target, With(conds, Is(branch, "Otherwise") ? OtherwiseCondition : Attr(branch, "Condition"), raw), depth + 1);
                    break;
                case "choose":
                    raw.Cut++;
                    break;
            }
        }
    }

    // Properties and items a task sets (S4 review round 3, C1): CreateProperty's Value is a definition; any other task's
    // <Output PropertyName/ItemName> sets a value Silvergun cannot see, so the name is marked as one whose value may be
    // anything; an MSBuild task's Properties="A=B;…" are definitions. A key MSBuild expands or unescapes is read as it
    // would read it, or, when it holds a reference, as one that could be anything (S4 review round 6).
    private static void Outputs(XElement task, string taskName, Dictionary<string, string> attributes, Raw raw, string target, IReadOnlyList<string> conditions)
    {
        bool Named(string n) => taskName.Equals(n, StringComparison.OrdinalIgnoreCase);
        // CreateItem's metadata can carry properties for a later MSBuild call (S4 review round 5, C3).
        if (Named("CreateItem") && attributes.GetValueOrDefault("AdditionalMetadata") is { } metadata
            // MSBuild splits on raw ';', decodes each entry, then splits at '=': an escaped '=' is a separator (round 7, measured).
            && (HasReference(metadata) || metadata.Split(';').Any(m => MsBuildExpander.Unescape(m).Split('=')[0].Trim() is var key
                && (key.Equals("Properties", StringComparison.OrdinalIgnoreCase) || key.Equals("AdditionalProperties", StringComparison.OrdinalIgnoreCase)))))
            raw.AnyPropertySet();
        foreach (var output in task.Elements().Where(c => Msbuild(c) && Is(c, "Output")))
        {
            if (Attr(output, "PropertyName") is { Length: > 0 } property)
            {
                // MSBuild expands the name: one Silvergun cannot read could be any property (S4 review round 4, C1).
                if (!IsName(property))
                    raw.AnyPropertySet();
                else if (Named("CreateProperty") && string.Equals(Attr(output, "TaskParameter"), "Value", StringComparison.OrdinalIgnoreCase)
                    && attributes.GetValueOrDefault("Value") is { } value && raw.Room())
                    raw.Properties.Add(new(Line(output), target, property, Bound(value), conditions));
                else
                    raw.Unseen.Add(property);
            }
            // CreateItem's Include is a definition of its output item, as CreateProperty's Value is (review round 18, W4).
            // Its value is then known, not unseen: marking it so made `@(Self)` of `$(MSBuildProjectFullPath)` read as
            // unresolved (review round 19, W6).
            // Names compared trimmed (review round 21, S2).
            if (Named("CreateItem") && Attr(output, "ItemName")?.Trim() is { Length: > 0 } created && IsName(created)
                && string.Equals(Attr(output, "TaskParameter"), "Include", StringComparison.OrdinalIgnoreCase)
                && attributes.GetValueOrDefault("Include") is { } createdInclude && raw.Room())
            {
                raw.Items.Add(new(created, createdInclude));
                // Into an item the SDK builds: the projects it names are built (review round 20, C2).
                if (projectReferenceItems.Contains(created))
                    raw.Imports.Add(new(Line(output), createdInclude, null, conditions, ViaTask: true));
            }
            else if (Attr(output, "ItemName")?.Trim() is { Length: > 0 } item)
            {
                if (!IsName(item))
                {
                    // MSBuild expands the name (`$(N)`): it may be any item the SDK builds, so each counts as set by the
                    // package, never the consumer's, and the projects it names are built unseen (review round 21, C2).
                    raw.AnyPropertySet();
                    raw.Unseen.UnionWith(projectReferenceItems);
                    if (raw.Room())
                        raw.Imports.Add(new(Line(output), "@(" + item + ")", null, conditions, ViaTask: true));
                }
                raw.Unseen.Add(item);
                // Any other task's output into an item the SDK builds: projects Silvergun cannot see are built (review round
                // 20, C2). The item is the package's (set unseen), so the edge is never the consumer's.
                if (projectReferenceItems.Contains(item) && raw.Room())
                    raw.Imports.Add(new(Line(output), "@(" + item + ")", null, conditions, ViaTask: true));
            }
        }
        // MSBuild's Properties="A=B;…" are definitions; a reference there, or projects from an item (whose metadata can carry
        // properties), could set any property. CallTarget has no Properties parameter (MSB4064, measured).
        if (Named("MSBuild"))
        {
            if (attributes.GetValueOrDefault("Projects") is { } projects && projects.Contains("@(", StringComparison.Ordinal))
                raw.AnyPropertySet();
            // The projects it builds are loaded as an import's are: a package file it names runs its Execs (review round 16, C1).
            if (attributes.GetValueOrDefault("Projects") is { Length: > 0 } built && raw.Room())
                raw.Imports.Add(new(Line(task), built, null, conditions, ViaTask: true));
            if (attributes.GetValueOrDefault("Properties") is { } assignments)
            {
                if (HasReference(assignments))
                    raw.AnyPropertySet();
                // The definition an entry with no separator continues: MSBuild appends it, with its ';', to the previous
                // value, so "Sub=x/;../y/" sets Sub to "x/;../y/" (S4 review round 9, measured).
                // The continued value is built once, within the cap: appending to a string per entry copied it whole each
                // time (S4 review round 10: 180 s and 1 TB allocated for one 4 MB file).
                int? last = null;
                StringBuilder? continued = null;
                void Close()
                {
                    if (last is { } i && continued is not null)
                        raw.Properties[i] = raw.Properties[i] with { Value = continued.ToString() };
                    (last, continued) = (null, null);
                }
                // MSBuild drops empty entries before it reads them.
                foreach (var assignment in assignments.Split(';').Where(a => a.Trim().Length > 0))
                {
                    // MSBuild splits on raw ';', decodes the entry, then splits at its first '=': Out%44ir is OutDir and
                    // OutDir%3Dx sets OutDir (both measured). The separator is the first raw '=' or "%3D" (one decoding
                    // pass); the name is decoded, the value stays raw, so an escaped %24(X) is never expanded (round 8).
                    if (Separator(assignment) is not ({ } at, var width))
                    {
                        if (last is { } i)
                        {
                            continued ??= new StringBuilder(raw.Properties[i].Value);
                            var room = MsBuildExpander.MaxValueChars + 1 - continued.Length;
                            if (room > 0)
                                continued.Append((";" + assignment).AsSpan(0, Math.Min(room, assignment.Length + 1)));
                        }
                        continue;
                    }
                    Close();
                    if (at == 0)
                        continue;
                    var property = MsBuildExpander.Unescape(assignment[..at]).Trim();
                    var value = assignment[(at + width)..];
                    if (!IsName(property))
                        raw.AnyPropertySet();
                    else if (raw.Room())
                    {
                        raw.Properties.Add(new(Line(task), target, property, Bound(value), conditions) { FromMsBuildTask = true });
                        last = raw.Properties.Count - 1;
                    }
                }
                Close();
            }
        }
    }

    // An Import's SDK as `Name/Version`: its Version attribute is the same as a version in the name (review round 19, C1).
    private static string? SdkOf(XElement import) =>
        Attr(import, "Sdk") is not { } sdk ? null : Attr(import, "Version") is { Length: > 0 } version ? sdk + "/" + version : sdk;

    // An item (or item definition) with Properties or AdditionalProperties metadata, as an attribute or a child element.
    private static bool HasPropertiesMetadata(XElement e) =>
        Attr(e, "Properties") is not null || Attr(e, "AdditionalProperties") is not null
        || e.Elements().Any(m => Msbuild(m) && (Is(m, "Properties") || Is(m, "AdditionalProperties")));

    // Where an MSBuild property assignment's name ends: the first raw '=' or escaped "%3D", and its width; null when none.
    private static (int? At, int Width) Separator(string assignment)
    {
        for (var i = 0; i < assignment.Length; i++)
        {
            if (assignment[i] == '=')
                return (i, 1);
            if (assignment[i] == '%' && i + 2 < assignment.Length && assignment[i + 1] == '3' && assignment[i + 2] is 'D' or 'd')
                return (i, 3);
        }
        return (null, 0);
    }

    private static bool HasReference(string text) =>
        text.Contains("$(", StringComparison.Ordinal) || text.Contains("@(", StringComparison.Ordinal) || text.Contains("%(", StringComparison.Ordinal);

    private static bool IsName(string name) => name.Trim().All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-') && name.Trim().Length > 0;

    // A task-set value, bounded as a PropertyGroup's is (S4 review round 4, C2).
    private static string Bound(string value) => value.Length > MsBuildExpander.MaxValueChars + 1 ? value[..(MsBuildExpander.MaxValueChars + 1)] : value;

    // A PropertyGroup's properties or an ItemGroup's items.
    private static void Group(XElement group, Raw raw, string? target, IReadOnlyList<string> conditions)
    {
        var properties = Is(group, "PropertyGroup");
        foreach (var e in group.Elements().Where(Msbuild))
        {
            if (!raw.Room())
                return;
            if (properties)
                raw.Properties.Add(new(Line(e), target, e.Name.LocalName, Text(e, MsBuildExpander.MaxValueChars + 1).Text, With(conditions, Attr(e, "Condition"), raw)));
            else
            {
                // Item metadata that sets properties for an MSBuild call could set any property (S4 review round 4, C1).
                if (HasPropertiesMetadata(e))
                    raw.AnyPropertySet();
                if (Attr(e, "Include") is { } include)
                {
                    raw.Items.Add(new(e.Name.LocalName, include));
                    // The SDK's ResolveProjectReferences builds a ProjectReference with the MSBuild task (review round 18, W3),
                    // through the items it derives from it (review round 19, W2).
                    if (projectReferenceItems.Contains(e.Name.LocalName) && raw.Room())
                        raw.Imports.Add(new(Line(e), include, null, With(conditions, Attr(e, "Condition"), raw), ViaTask: true));
                }
            }
        }
    }

    private static MsBuildFileFacts Facts(string fullPath, string name, Raw raw, MsBuildExpander expander, Context context, Dictionary<string, int> invoked, bool edgesOnly)
    {
        var dir = name.Contains('/') ? name[..name.LastIndexOf('/')] : "";
        IReadOnlyList<(string Text, bool Unresolved)> Candidates(string value) => expander.Expand(value, name);
        // Every path of a value, to the cap; `relative` resolves a relative path against this file's own directory (S4 review C7).
        (List<MsBuildPath> Paths, bool Cut) PathsOf(string value, bool relative = false)
        {
            // An unresolved candidate that yields no path is a path Silvergun cannot see, never none (S4 review round 5, C1).
            var all = Candidates(value).SelectMany(c => MsBuildExpander.Paths(c.Text, c.Unresolved, relative ? dir : null) is { Count: 0 } && c.Unresolved
                    ? [new MsBuildPath(MsBuildAnchor.Unknown, "", 0, true)]
                    : MsBuildExpander.Paths(c.Text, c.Unresolved, relative ? dir : null))
                .Distinct().Take(MaxDestinations + 1).ToList();
            if (all.Count <= MaxDestinations)
                return (all, false);
            context.ValuesCut++;
            return (all[..MaxDestinations], true);
        }
        IReadOnlyList<string> PackageFilesOf(IEnumerable<MsBuildPath> paths) => [.. paths.SelectMany(context.Lookup).Distinct().Take(MaxPackageFiles)];

        // `tool`: the programs an Exec's ToolPath/ToolExe run, read as paths beside its command.
        MsBuildExecFact ExecOf(int line, string? target, string? task, string command, IReadOnlyDictionary<string, string> attributes, IReadOnlyList<string> conditions,
            string[]? tool = null)
        {
            tool ??= [];
            var expanded = Candidates(command);
            // A relative program runs from the working directory; one Silvergun cannot place (a cd in the command, a
            // PATH set for it, start /D) could be a package file, so the Exec is unresolved (review rounds 4 and 5, C2/C3).
            var workingDirectory = attributes.GetValueOrDefault("WorkingDirectory") is { Length: > 0 } wd ? Candidates(wd) : [];
            // The command line, and each quoted word in it that is a command line of its own: a wrapper's script
            // (`cmd /c "set PATH=…&& m"`, `powershell -Command "…"`), read as commands too, two levels deep (round 6 tests).
            // Unescaped as MSBuild passes it to the shell: `%3E` is a redirect (review round 12, C1).
            var lines = expanded.Select(c => (Text: MsBuildExpander.Unescape(c.Text), c.Unresolved)).ToList();
            for (int level = 0, from = 0; level < MaxScriptLevels; level++)
            {
                var inner = lines.Skip(from).SelectMany(c => MsBuildExpander.Words(c.Text).Where(w => w.IndexOfAny(scriptBreaks) >= 0).Select(w => (Text: w, c.Unresolved))).ToList();
                (from, lines) = (lines.Count, [.. lines, .. inner]);
            }
            // Each command's run target and its program (the `dotnet` host too: a staged dotnet.cmd; round 12 tests).
            var words = lines.SelectMany(c => MsBuildExpander.RunTargets(c.Text).Concat(MsBuildExpander.FirstWords(c.Text)).Distinct(StringComparer.Ordinal)
                .Select(word => (Word: word, c.Unresolved))).ToList();
            // Every word of every command, quotes and cmd's `^` removed: an argument can set PATH or name a file to run.
            var environment = attributes.GetValueOrDefault("EnvironmentVariables") is { Length: > 0 } ev ? Candidates(ev) : [];
            // Each environment value is a word too, whole (no shell splits it): `DOTNET_STARTUP_HOOKS=…\h.dll`,
            // `NODE_OPTIONS=--require=/tmp/a.js`, `ZQ=…\my tools\m.cmd` (review round 15, C1).
            var allWords = lines.SelectMany(c => MsBuildExpander.Words(c.Text).Select(word => (Word: word, c.Unresolved)))
                .Concat(environment.SelectMany(e => MsBuildExpander.Unescape(e.Text).Split(';').Select(entry => (Word: entry[(entry.IndexOf('=') + 1)..], e.Unresolved))))
                .Where(w => w.Word.Length > 0).ToList();
            var moved = words.Any(w => MovesDirectory(w.Word))
                || allWords.Any(w => pathSetter.IsMatch(w.Word.Trim()))
                || lines.Any(c => MsBuildExpander.Display(c.Text).Replace("^", "") is var text
                    && (quotedChanger.IsMatch(text) || envPathSetter.IsMatch(text) || WritesEnvPath(text)))
                || environment.Any(e => e.Unresolved || MsBuildExpander.Display(e.Text).Split(';').Any(pathEntry.IsMatch) || anchorSetter.IsMatch(MsBuildExpander.Display(e.Text)))
                || lines.Any(c => anchorSetter.IsMatch(MsBuildExpander.Display(c.Text).Replace("^", "")));
            // Each redirect's file, and under each working directory when relative: a place the build writes (round 11, C1).
            var redirected = lines.SelectMany(c => fileRedirect.Matches(c.Text).Select(m => (Word: m.Groups[1].Value, c.Unresolved))).ToList();
            var written = redirected.Select(r => MsBuildExpander.Normalize(r.Word, r.Unresolved))
                .Concat(redirected.SelectMany(r => MsBuildExpander.Normalize(r.Word, r.Unresolved) is { Anchor: MsBuildAnchor.Project }
                    ? workingDirectory.Select(d => MsBuildExpander.Normalize(d.Text.TrimEnd('/', '\\') + "/" + r.Word.Trim().Trim('"', '\''), d.Unresolved || r.Unresolved))
                    : []))
                .Distinct().ToList();
            // A variable's value names a file the command runs through it (`call %ZQ%` with `ZQ=…\tools\m.cmd`; review
            // round 14, C1).
            var anchored = expanded.Concat(environment).SelectMany(c => MsBuildExpander.AnchoredPaths(c.Text, c.Unresolved)).Distinct().ToList();
            var packageFiles = (IReadOnlyList<string>)[.. anchored.SelectMany(context.LookupProgram).Distinct().Take(MaxPackageFiles)];
            var programs = words.Select(w => MsBuildExpander.Normalize(w.Word, w.Unresolved))
                .Concat(tool.SelectMany(t => Candidates(t)).Select(c => MsBuildExpander.Normalize(c.Text, c.Unresolved)))
                .Concat(allWords.SelectMany(w => MsBuildExpander.Normalize(w.Word, w.Unresolved) is { Anchor: MsBuildAnchor.Project }
                    ? workingDirectory.Select(d => MsBuildExpander.Normalize(d.Text.TrimEnd('/', '\\') + "/" + w.Word.Trim().Trim('"', '\''), d.Unresolved || w.Unresolved))
                    : []))
                // An argument anchored by `%VAR%`, `~` or a drive is a file a wrapper runs: `cmd /c "%USERPROFILE%\.nuget\…\m.cmd"`
                // (review round 13, C1). A switch (`/c`) has no folder, so it is not one; one with a value (`/p:OutDir=bin\x`,
                // `/out:C:\x.exe`) is read by its value (review round 14, W3).
                .Concat(allWords.Select(w => MsBuildExpander.Normalize(SwitchValue(w.Word.Trim().Trim('"', '\'')), w.Unresolved))
                    .Where(p => p.Anchor is not (MsBuildAnchor.Project or MsBuildAnchor.Unknown) && (p.Anchor != MsBuildAnchor.Absolute || p.Path.Contains('/'))))
                .ToList();
            return new MsBuildExecFact(line, target, command, attributes.GetValueOrDefault("ContinueOnError"), attributes.GetValueOrDefault("IgnoreExitCode"),
                attributes.GetValueOrDefault("IgnoreStandardErrorWarningFormat"), attributes.GetValueOrDefault("WorkingDirectory"), conditions,
                // An Exec's ToolPath/ToolExe program is what runs, not the command's first word.
                tool.Length > 0 && Candidates(tool[0]) is { Count: > 0 } toolRuns ? MsBuildExpander.Program("\"" + toolRuns[0].Text + "\"")
                    : expanded.Count > 0 ? MsBuildExpander.Program(expanded[0].Text) : null, packageFiles,
                // The raw text too: a literal token is never lost to an expansion cap (S4 review round 2, C3).
                [.. expanded.Select(c => c.Text).Append(command).SelectMany(text => AgentConfigPaths.Mentioned(MsBuildExpander.Display(text))).Distinct(StringComparer.Ordinal)],
                expanded.Any(c => c.Unresolved) || workingDirectory.Any(c => c.Unresolved) || moved)
            {
                Task = task,
                // Uncapped (review round 4, C1): a cap in command order would let decoys run first push the payload out.
                // Bounded anyway by the package's own files. A relative word also under each working directory. A package
                // file the command only names counts too: a wrapper (cmd /c, call, powershell -File, node, …) runs it,
                // and no list of wrappers is whole (review round 5, C1). Every relative word, not only the program, is
                // looked up under the working directory: `cmd /c .\m.cmd` (review round 6, C3).
                Runs = [.. programs.SelectMany(context.LookupProgram).Concat(packageFiles).Distinct()],
                // A relative argument with a directory too: a wrapper runs it (`call obj\x\m.cmd`; review round 9, C2).
                Programs = [.. programs.Concat(anchored)
                    .Concat(allWords.Select(w => MsBuildExpander.Normalize(w.Word, w.Unresolved)).Where(p => p.Anchor == MsBuildAnchor.Project && p.Path.Contains('/')))
                    // `\bin\m.cmd` is the current drive's root, which any user can write to on Windows, not /bin: read with
                    // a drive no allowlist names (review round 12, C4).
                    // A switch or escape (`\n`, `\d+`) has no second backslash, so it is not one (review round 13, S1).
                    .Concat(allWords.Select(w => (Word: w.Word.Trim().Trim('"', '\''), w.Unresolved))
                        .Where(w => w.Word.StartsWith('\\') && !w.Word.StartsWith(@"\\", StringComparison.Ordinal) && w.Word.IndexOf('\\', 1) > 0)
                        .Select(w => MsBuildExpander.Normalize("?:" + w.Word, w.Unresolved)))
                    .Distinct()],
                WritesFile = redirected.Count > 0,
                Written = written,
            };
        }

        // Every package file an import reaches, uncapped, is gathered once per file from each distinct path (a glob's
        // ninth match is read as its first: review round 7, C1); each import shows at most MaxPackageFiles. One set per
        // file, not a copy per import, so many imports of one glob cost its matches once (review round 8, W1).
        var edgePaths = new HashSet<(MsBuildPath Path, bool AnyFile)>();
        IReadOnlyList<string> ImportedFilesOf(IReadOnlyList<MsBuildPath> paths, bool anyFile)
        {
            foreach (var p in paths)
                edgePaths.Add((p, anyFile));
            return [.. paths.SelectMany(context.Lookup).Where(f => anyFile || IsBuildFile(f)).Distinct().Take(MaxPackageFiles)];
        }
        // An SDK import's file is the resolver's, not this file's neighbour; an MSBuild task's relative project is the
        // calling project's (review round 16, C1/W1).
        // An SDK import's rooted, anchored or climbing Project escapes the SDK's folder (Path.Combine), so it has paths of its
        // own; a climb from a folder Silvergun cannot name is unplaced (review round 18, W3). Each MSBuild task entry
        // that is an item reference (`@(ProjectReference)`) is marked, path by path (review round 18, C3).
        var imports = raw.Imports.Select(i =>
        {
            // Each `;` entry on its own (review round 20, C4: `Sdk.props;C:\…\x.targets`), read on the normalized path, so an
            // escaped climb (`%2E%2E\`) counts too (review round 19, W1).
            var sdkEntries = i.Sdk is not null ? MsBuildExpander.SplitList(i.Project).Where(e => e.Contains("$(", StringComparison.Ordinal)
                || MsBuildExpander.Normalize(e, false) is { Anchor: not MsBuildAnchor.Project } or { Climbs: > 0 }).ToList() : [];
            // An item is the consumer's only when the package neither defines nor sets it (`@(P)` from the package's own
            // ConvertToAbsolutePath is not), and a path a non-item entry also yields is not (review round 19, W3).
            // Only an exact reference is the consumer's item: `@(Name)`, `@(Name, ';')`, or a transform to `%(FullPath)` or
            // `%(Identity)`; any other transform is the package's own text (review round 20, C1).
            var entries = i.ViaTask ? Entries(i.Project).Select(e => (Text: e, Item: exactItemReference.Match(e.Trim()) is { Success: true } m
                && !expander.DefinesItem(m.Groups[1].Value))).ToList() : [];
            var nonItemPaths = entries.Where(e => !e.Item).SelectMany(e => PathsOf(e.Text).Paths).ToHashSet();
            var itemPaths = entries.Where(e => e.Item).SelectMany(e => PathsOf(e.Text).Paths).Where(p => !nonItemPaths.Contains(p)).ToHashSet();
            var paths = i.Project.Length == 0 ? []
                : i.Sdk is null ? PathsOf(i.Project, relative: !i.ViaTask).Paths
                : sdkEntries.SelectMany(e => PathsOf(e).Paths).Select(p => p.Anchor == MsBuildAnchor.Project ? p with { Anchor = MsBuildAnchor.Unknown, Unresolved = true } : p)
                    .Distinct().ToList();
            return new MsBuildImportFact(i.Line, i.Project, i.Sdk, i.Conditions, paths, ImportedFilesOf(paths, true))
            {
                ViaTask = i.ViaTask,
                ItemPaths = [.. paths.Where(itemPaths.Contains)],
            };
        })
            // A property the SDK imports (CustomAfterMicrosoftCommonTargets, CSharpCoreTargetsPath, …), or any whose value
            // names a package .props/.targets, loads that file as an Import would (review round 5, C3); a listed hook's file
            // whatever its name, and an MSBuild task's Properties entry too (review round 6, C1/C2). A listed hook is an
            // edge with no package file when it has a path Silvergun cannot place, so that path is counted (review round 7, C2).
            .Concat(raw.Properties.Where(p => importHooks.Contains(p.Name)
                    || p.Value.Contains(".targets", StringComparison.OrdinalIgnoreCase) || p.Value.Contains(".props", StringComparison.OrdinalIgnoreCase))
                .Select(p => (Property: p, Paths: PathsOf(p.Value).Paths))
                .Select(x => (x.Property, x.Paths, Files: ImportedFilesOf(x.Paths, importHooks.Contains(x.Property.Name))))
                .Where(x => x.Files.Count > 0 || (importHooks.Contains(x.Property.Name) && x.Paths.Any(p => Unplaced(context.Own(p), x.Property.Name))))
                .Select(x => new MsBuildImportFact(x.Property.Line, x.Property.Value, null, x.Property.Conditions, x.Paths, x.Files) { ViaProperty = x.Property.Name }))
            .ToList();
        var importedFiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (p, anyFile) in edgePaths)
            importedFiles.UnionWith(context.Lookup(p).Where(f => anyFile || IsBuildFile(f)));
        // Any item that names a package MSBuild file (.props, .targets, *proj) loads it: an MSBuild task, or the SDK through
        // an item list Silvergun does not name, can build it (review round 20, structural fix for C2/C3). Load only: an
        // item that names nothing of the package's adds no count. Reading the values spends a budget of its own, not the
        // pass's (spending the pass's made ApiDescription.Client and Maui.Controls.Build.Tasks incomplete); when that runs
        // out the pass counts a cut, and a glob past the package's glob cap counts one too (fails closed). A value cut here
        // is not followed: a residual (ADR 0040).
        foreach (var item in raw.Items)
            importedFiles.UnionWith(expander.Peek(item.Include, name).SelectMany(c => MsBuildExpander.Paths(c.Text, c.Unresolved)).Take(MaxDestinations)
                .SelectMany(context.Lookup).Where(IsProjectFile));
        // NuGet itself makes items of the package's files (contentFiles/ and content/ as None, Content and Compile; runtimes/
        // and lib/ as copy-local items), so an item Silvergun takes for the consumer's may hold them: when a build task builds
        // one, every such file that is an MSBuild project, whatever its name, is loaded (review round 21, C1).
        if (imports.Any(i => i.ViaTask && i.ItemPaths.Count > 0))
            importedFiles.UnionWith(context.NuGetItemProjects());
        if (edgesOnly)
            return new(fullPath, name, MsBuildFileStatus.Parsed, null, null, MsBuildLoad.None, [], [], [], [], [], imports, [], raw.Cut) { ImportedFiles = importedFiles };

        // An Exec; a tool task given a ToolPath or ToolExe (Csc, Vbc, AL, …), which runs Path.Combine(ToolPath, ToolExe)
        // (a rooted ToolExe wins); and the tool-path properties the SDK's own tasks read (CscToolPath, CscToolExe, …): each
        // as an Exec whose command is that program, with the task named (review rounds 4 and 5, W1/C3/C4).
        // Exec is a tool task too: a ToolPath or ToolExe on it runs that program, not the shell (cmd.exe on Windows, sh
        // elsewhere; review rounds 14 and 15, C2/W1), read as paths beside its command, whose text stays the package's.
        // A tool task given EnvironmentVariables, or a <Tool>Environment property the SDK passes to it (CscEnvironment, …),
        // runs with that environment: an Exec of the tool (review round 15, W3).
        var execs = raw.Tasks.Select(t => t.Name.Equals("Exec", StringComparison.OrdinalIgnoreCase)
                ? ExecOf(t.Line, t.Target, null, t.Attributes.GetValueOrDefault("Command") ?? "", t.Attributes, t.Conditions,
                    ToolPrograms(t.Attributes.GetValueOrDefault("ToolPath"), t.Attributes.GetValueOrDefault("ToolExe"), ["cmd.exe", "sh"]))
                : ToolCommand(t.Attributes.GetValueOrDefault("ToolPath"), t.Attributes.GetValueOrDefault("ToolExe"), t.Name) is { } tool
                    ? ExecOf(t.Line, t.Target, t.Name, tool, t.Attributes, t.Conditions)
                // Only the SDK's tool tasks: a custom task's EnvironmentVariables is its own parameter, and the task is package
                // code its UsingTask reports (Microsoft.Testing.Platform.MSBuild's InvokeTestingPlatformTask, benign-top-ext).
                : t.Attributes.ContainsKey("EnvironmentVariables") && toolProperties.Contains(t.Name, StringComparer.OrdinalIgnoreCase)
                    ? ExecOf(t.Line, t.Target, t.Name, t.Name, t.Attributes, t.Conditions)
                : null)
            .OfType<MsBuildExecFact>()
            // An MSBuild task's Properties entry counts too: the build it calls is usually the consumer's own (review round 6, C2).
            .Concat(raw.Properties.Where(p => ToolOfProperty(p.Name) is not null)
                .GroupBy(p => ToolOfProperty(p.Name)!, StringComparer.OrdinalIgnoreCase)
                .Select(g => ExecOf(g.First().Line, g.First().Target, g.Key, ToolCommand("$(" + g.Key + "ToolPath)", "$(" + g.Key + "ToolExe)", g.Key)!,
                    g.Any(p => p.Name.EndsWith("Environment", StringComparison.OrdinalIgnoreCase))
                        ? new Dictionary<string, string> { ["EnvironmentVariables"] = "$(" + g.Key + "Environment)" } : new Dictionary<string, string>(),
                    g.First().Conditions)))
            .ToList();

        var writes = new List<MsBuildWriteFact>();
        foreach (var t in raw.Tasks)
        {
            if (!writers.TryGetValue(t.Name, out var attributes))
                continue;
            var sources = t.Attributes.GetValueOrDefault("SourceFiles") is { } s ? PathsOf(s).Paths : [];
            foreach (var (attribute, isFolder) in attributes)
            {
                if (t.Attributes.GetValueOrDefault(attribute) is not { } value)
                    continue;
                var (destinations, cut) = PathsOf(value);
                // The raw value's own paths too, so a literal token is never lost to an expansion cap (S4 review round 2, C3).
                var named = destinations.SelectMany(d => AgentConfigPaths.Named(AgentConfigPaths.Segments(d.Path), isFolder))
                    .Concat(MsBuildExpander.SplitList(MsBuildExpander.Display(value)).SelectMany(p => AgentConfigPaths.Named(AgentConfigPaths.Segments(p), isFolder)));
                // A folder destination takes each source's file name.
                if (isFolder)
                    named = named.Concat(destinations.SelectMany(d => sources.Where(src => src.Path.Length > 0)
                        .SelectMany(src => AgentConfigPaths.Named([.. AgentConfigPaths.Segments(d.Path), AgentConfigPaths.Segments(src.Path)[^1]], false))));
                writes.Add(new(t.Line, t.Target, writers.Keys.First(k => k.Equals(t.Name, StringComparison.OrdinalIgnoreCase)), attribute, value, t.Conditions,
                    destinations, [.. named.Distinct(StringComparer.Ordinal)], PackageFilesOf(sources))
                {
                    DestinationsCut = cut,
                    SourcesUnplaced = sources.Select(context.Own).Any(src => !OwnOrSystem(src)),
                    Sources = sources,
                });
            }
        }

        var targets = raw.Targets.Select(t => new MsBuildTargetFact(t.Line, t.Name, t.BeforeTargets, t.AfterTargets, t.DependsOnTargets, t.Conditions, t.Inputs, t.Outputs,
            t.Outputs is { Length: > 0 } outputs ? OutputsWritten(outputs, t.Name, Candidates, writes, execs) : null)).ToList();

        var usingTasks = raw.UsingTasks.Select(u =>
        {
            var paths = (u.AssemblyFile is { } file ? PathsOf(file, relative: true).Paths : []).Concat(u.CodeSource is { } source ? PathsOf(source, relative: true).Paths : []);
            var body = u.Body is { Length: > MaxBodyChars } whole ? whole[..MaxBodyChars] : u.Body;
            return new MsBuildUsingTaskFact(u.Line, u.TaskName, u.AssemblyFile, u.AssemblyName, u.TaskFactory, u.Conditions, PackageFilesOf(paths), u.Inline, u.CodeType,
                u.CodeLanguage, u.CodeSource, body, u.BodyChars, invoked.GetValueOrDefault(u.TaskName[(u.TaskName.LastIndexOf('.') + 1)..]))
            {
                AgentConfigMentioned = u.Body is { } all ? AgentConfigPaths.Mentioned(all) : [],
            };
        }).ToList();

        // Restore and build switches, and any redefinition of a place or name Silvergun reads as known (S4 review C5).
        var notable = raw.Properties.Where(p => NotableProperties.Contains(p.Name) || MsBuildExpander.Overrides(p.Name)
                || p.Name.Equals(expander.PkgProperty, StringComparison.OrdinalIgnoreCase))
            .Select(p => new MsBuildPropertyFact(p.Line, p.Target, p.Name, p.Value, p.Conditions)).ToList();
        return new(fullPath, name, MsBuildFileStatus.Parsed, null, null, MsBuildLoad.None, [], targets, execs, writes, usingTasks, imports, notable, raw.Cut)
        {
            ImportedFiles = importedFiles,
        };
    }

    // Whether each of a target's Outputs is named by a write in the same target, by whole path or whole word; null when unknown.
    private static bool? OutputsWritten(string outputs, string target, Func<string, IReadOnlyList<(string Text, bool Unresolved)>> candidates,
        IReadOnlyList<MsBuildWriteFact> writes, IReadOnlyList<MsBuildExecFact> execs)
    {
        var expanded = candidates(outputs);
        if (expanded.Count == 0)
            return null;
        var paths = MsBuildExpander.Paths(expanded[0].Text, expanded[0].Unresolved);
        if (paths.Count == 0 || paths.Any(p => p.Anchor == MsBuildAnchor.Unknown))
            return null;
        var mine = writes.Where(w => w.Target == target).ToList();
        // An Exec's words, each reduced to its last path segment: a word must be the output's file name, not contain it (S4 review W6).
        var words = execs.Where(e => e.Target == target).SelectMany(e => candidates(e.Command))
            .SelectMany(c => MsBuildExpander.Display(c.Text).Split(commandBreaks, StringSplitOptions.RemoveEmptyEntries))
            .Select(w => AgentConfigPaths.Segments(w) is { Count: > 0 } segments ? segments[^1] : "")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool Written(MsBuildPath o) =>
            mine.Any(w => w.Destinations.Any(d => string.Equals(d.Display, o.Display, StringComparison.OrdinalIgnoreCase)
                || (writers[w.Task].Any(a => a.Attribute == w.Attribute && a.IsFolder) && o.Display.StartsWith(d.Display + "/", StringComparison.OrdinalIgnoreCase))))
            || (o.Path.Split('/')[^1] is { Length: > 0 } last && words.Contains(last));
        return paths.All(Written);
    }

    // Each file's load (auto, imported or none) and who imports it, from the auto-imported files along their imports.
    private static List<MsBuildFileFacts> Loads(List<MsBuildFileFacts> facts, string packageId)
    {
        var byPath = facts.ToDictionary(f => f.FullPath, StringComparer.Ordinal);
        var importedBy = facts.SelectMany(f => f.ImportedFiles.Where(byPath.ContainsKey).Select(target => (target, f.FullPath)))
            .GroupBy(e => e.target, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Select(e => e.FullPath).Distinct(StringComparer.Ordinal).ToList(), StringComparer.Ordinal);
        var auto = facts.Where(f => AutoImportOf(f.Name, packageId) is not null).Select(f => f.FullPath).ToList();
        var reached = new HashSet<string>(auto, StringComparer.Ordinal);
        var queue = new Queue<string>(auto);
        while (queue.TryDequeue(out var next))
            foreach (var target in byPath[next].ImportedFiles.Where(byPath.ContainsKey))
                if (reached.Add(target))
                    queue.Enqueue(target);
        return [.. facts.Select(f =>
        {
            var autoImport = AutoImportOf(f.Name, packageId);
            return f with
            {
                AutoImport = autoImport,
                Load = autoImport is not null ? MsBuildLoad.Auto : reached.Contains(f.FullPath) ? MsBuildLoad.Imported : MsBuildLoad.None,
                ImportedBy = importedBy.GetValueOrDefault(f.FullPath) ?? [],
            };
        })];
    }

    private static MsBuildTotals Totals(IReadOnlyList<MsBuildFileFacts> facts)
    {
        (int, int, int, int, int) Count(IEnumerable<MsBuildFileFacts> files) =>
            (files.Sum(f => f.Writes.Count(w => w.AgentConfig.Count > 0)), files.Sum(f => f.Writes.Count(w => w.OutsideOutput == true)),
             files.Sum(f => f.Execs.Count(e => e.PackageFiles.Count > 0)), files.Sum(f => f.UsingTasks.Count(u => u.Inline)),
             files.Sum(f => f.Writes.Count(w => w.OutsideOutput is null)));
        var (agent, outside, execs, inline, unknown) = Count(facts);
        var (loadedAgent, loadedOutside, loadedExecs, loadedInline, loadedUnknown) = Count(facts.Where(f => f.Load != MsBuildLoad.None));
        return new(agent, outside, execs, inline, loadedAgent, loadedOutside, loadedExecs, loadedInline)
        {
            UnknownDestinationWrites = unknown,
            LoadedUnknownDestinationWrites = loadedUnknown,
        };
    }

    private static MsBuildFileFacts Empty(string fullPath, string name, MsBuildFileStatus status, string? reason) =>
        new(fullPath, name, status, reason, null, MsBuildLoad.None, [], [], [], [], [], [], [], 0);

    private static void Add(Dictionary<string, List<(string, string)>> map, string key, (string, string) value, Context context)
    {
        if (!map.TryGetValue(key, out var list))
            map[key] = list = [];
        if (list.Count >= MaxDefinitions)
        {
            list.RemoveAt(0);
            context.ValuesCut++;
            context.Dropped.Add(key);
        }
        list.Add(value);
    }

    // A command word that changes directory: `cd`, also run together with its argument (`cd/d`, `cd..`). Joined to a
    // quoted argument (`pushd"…"`) the word has lost its quotes, so quotedChanger reads the text (round 5 tests).
    private static bool MovesDirectory(string word)
    {
        var w = word.Trim().Trim('"', '\'');
        return directoryChangers.Any(c => w.StartsWith(c, StringComparison.OrdinalIgnoreCase)
            && (w.Length == c.Length || !(char.IsAsciiLetterOrDigit(w[c.Length]) || w[c.Length] is '-' or '_')));
    }

    // What a tool task runs, as a command of quoted programs: Path.Combine(ToolPath, ToolExe), ToolExe alone (a rooted one
    // wins), and the task's own name under ToolPath; null with neither.
    private static string? ToolCommand(string? toolPath, string? toolExe, string name) =>
        ToolPrograms(toolPath, toolExe, [name + ".exe", name + ".dll"]) is { Length: > 0 } programs ? string.Join(" & ", programs.Select(p => "\"" + p + "\"")) : null;

    // The programs a tool task runs: Path.Combine(ToolPath, ToolExe), ToolExe alone (a rooted one wins), and each of the
    // task's own file names under ToolPath; none with neither.
    private static string[] ToolPrograms(string? toolPath, string? toolExe, string[] files)
    {
        var path = toolPath is { Length: > 0 } ? toolPath.TrimEnd('/', '\\') : null;
        return (path, toolExe is { Length: > 0 } ? toolExe : null) switch
        {
            (null, null) => [],
            (null, { } exe) => [exe],
            ({ } p, null) => [.. files.Select(f => p + "/" + f)],
            ({ } p, { } exe) => [p + "/" + exe, exe, .. files.Select(f => p + "/" + f)],
        };
    }

    // A PowerShell statement whose cmdlet writes items (Set-Item, New-Item, Copy-Item, Rename-Item, … or an alias) and that
    // names the env: drive and PATH, in any argument order or spelling (`Set-Item -Value x -Path env:PATH`, `env:/PATH`,
    // `New-Item -Path env: -Name PATH`; review round 8, W2).
    private static bool WritesEnvPath(string text) =>
        // Any word may be the cmdlet: `powershell -Command Set-Item …` unquoted is one statement.
        Statements(text).Any(s => s.Contains("env:", StringComparison.OrdinalIgnoreCase) && wholePath.IsMatch(s)
            && s.Split([' ', '\t', '(', ')', '"', '\''], StringSplitOptions.RemoveEmptyEntries).Any(envWriters.Contains));

    // A PowerShell text's statements: split at `;`, `|`, `&` and line breaks outside single quotes and parentheses, so a
    // quoted value (`'tools;'+$env:PATH`) stays in its statement (round 8 tests). Double quotes do not group: on a command
    // line they wrap the whole script, which is also read as a line of its own.
    private static IEnumerable<string> Statements(string text)
    {
        var start = 0;
        var depth = 0;
        var quote = '\0';
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quote != '\0')
                quote = c == quote ? '\0' : quote;
            else if (c == '\'')
                quote = c;
            else if (c == '(')
                depth++;
            else if (c == ')' && depth > 0)
                depth--;
            else if (depth == 0 && c is ';' or '|' or '&' or '\r' or '\n')
            {
                yield return text[start..i];
                start = i + 1;
            }
        }
        yield return text[start..];
    }

    // An import path Silvergun cannot place (pass it through Context.Own): unresolved, or under a place a build can write
    // to or another package's folder, where a file the package put there could be imported (review round 8, C1). The
    // package's own folder, the SDK's and the project's are placed. A hook's own earlier value
    // (`$(CustomAfterMicrosoftCommonTargets);…`) is the consumer's, not a gap.
    private static bool Unplaced(MsBuildPath path, string? hook) =>
        (path.Unresolved || path.Anchor is not (MsBuildAnchor.Package or MsBuildAnchor.Project or MsBuildAnchor.Solution or MsBuildAnchor.MsBuild
            or MsBuildAnchor.Dotnet or MsBuildAnchor.System))
        && !(hook is not null && path.Anchor == MsBuildAnchor.Unknown && path.Path.Equals("$(" + hook + ")", StringComparison.OrdinalIgnoreCase));

    // A version as NuGet names its folder (`1.0` is `1.0.0`, `1.2.3.0` is `1.2.3`, `1.0.0+abc` is `1.0.0`), or null when
    // its numeric parts do not read as such.
    private static string? NormalizedVersion(string? version)
    {
        if (version is null)
            return null;
        var core = version.Split('+')[0];
        var dash = core.IndexOf('-');
        var (numbers, label) = dash < 0 ? (core, "") : (core[..dash], core[dash..]);
        var parts = numbers.Split('.');
        if (parts.Length is < 1 or > 4 || !parts.All(p => p.Length > 0 && p.All(char.IsAsciiDigit)))
            return null;
        var kept = parts.Select(p => p.TrimStart('0') is { Length: > 0 } t ? t : "0").Concat(Enumerable.Repeat("0", Math.Max(0, 3 - parts.Length))).ToList();
        if (kept.Count == 4 && kept[3] == "0")
            kept.RemoveAt(3);
        return string.Join('.', kept) + label;
    }

    // The SDK tool task a property chooses the program of (CscToolPath, CscToolExe: Csc), or null.
    private static string? ToolOfProperty(string name) =>
        toolProperties.FirstOrDefault(t => name.Equals(t + "ToolPath", StringComparison.OrdinalIgnoreCase) || name.Equals(t + "ToolExe", StringComparison.OrdinalIgnoreCase)
            || name.Equals(t + "Environment", StringComparison.OrdinalIgnoreCase));

    private static IReadOnlyList<string> With(IReadOnlyList<string> conditions, string? condition, Raw raw)
    {
        if (condition is not { Length: > 0 } c)
            return conditions;
        if (conditions.Count < MaxConditions)
            return [.. conditions, c];
        raw.Cut++;
        return conditions;
    }

    // An element MSBuild reads: in no namespace or MSBuild's own.
    private static bool Msbuild(XElement e) => e.Name.NamespaceName is "" or MsbuildNamespace;

    private static bool Is(XElement e, string name) => e.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase);

    private static string? Attr(XElement e, string name) =>
        e.Attributes().FirstOrDefault(a => a.Name.NamespaceName.Length == 0 && a.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value;

    // An element's text (its descendants' text, in order), at most `max` chars: never a re-serialisation of package markup (S4 review C2).
    // Also its whole length, counted without building it.
    private static (string Text, int Chars) Text(XElement e, int max)
    {
        var sb = new StringBuilder();
        long chars = 0;
        foreach (var t in e.DescendantNodes().OfType<XText>())
        {
            chars += t.Value.Length;
            if (sb.Length < max)
                sb.Append(t.Value, 0, Math.Min(t.Value.Length, max - sb.Length));
        }
        return (sb.ToString(), (int)Math.Min(chars, int.MaxValue));
    }

    private static int Line(XElement e) => ((IXmlLineInfo)e).LineNumber;

    // A file whose first bytes, past a BOM, whitespace, an XML declaration and comments, open a `<Project` element: one
    // MSBuild can build, whatever its name. A file that cannot be read is not one.
    private static bool BeginsAsProject(string fullPath)
    {
        try
        {
            using var stream = File.OpenRead(fullPath);
            var head = new byte[4096];
            var read = stream.Read(head, 0, head.Length);
            var text = projectPreamble.Replace(new StreamReader(new MemoryStream(head, 0, read), detectEncodingFromByteOrderMarks: true).ReadToEnd(), "");
            return text.StartsWith("<Project", StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // A package file MSBuild can import or build: a .props, a .targets, or a project (`*.proj`, `*.csproj`, …).
    private static bool IsProjectFile(string fullPath) =>
        IsBuildFile(fullPath) || fullPath.TrimEnd(' ', '.').EndsWith("proj", StringComparison.OrdinalIgnoreCase);

    // A package file MSBuild can import.
    private static bool IsBuildFile(string fullPath) =>
        fullPath.TrimEnd(' ', '.').EndsWith(".targets", StringComparison.OrdinalIgnoreCase) || fullPath.TrimEnd(' ', '.').EndsWith(".props", StringComparison.OrdinalIgnoreCase);
    #endregion

    #region Fields
    public const long MaxFileBytes = 4L * 1024 * 1024;
    public const long MaxPackageBytes = 64L * 1024 * 1024;
    public const int MaxFiles = 2_000;
    public const int MaxBodyChars = 64 * 1024;
    /// <summary>Elements a package reports at most, over all its files; the rest are counted in <see cref="MsBuildFileFacts.FactsCut"/>.</summary>
    public const int MaxElements = 200_000;
    /// <summary>Destinations of one value Silvergun keeps; past it, the write's <see cref="MsBuildWriteFact.DestinationsCut"/>.</summary>
    public const int MaxDestinations = 256;
    /// <summary>A file nested deeper is not parsed.</summary>
    public const int MaxXmlDepth = 64;

    /// <summary>Properties whose assignment changes how the consumer restores or builds.</summary>
    public static readonly IReadOnlySet<string> NotableProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "RestoreAdditionalProjectSources", "RestoreSources", "RestoreConfigFile", "RestoreFallbackFolders", "DisableFastUpToDateCheck", "NuGetAudit",
    };

    private const string MsbuildNamespace = "http://schemas.microsoft.com/developer/msbuild/2003";
    private const int MaxChooseDepth = 16;
    // Commands that change where a later relative program is found: the directory (review rounds 4 and 5, C3/C2), or
    // cmd's PATH, which its `path` built-in sets with no `PATH=` (review round 6, C3).
    private static readonly string[] directoryChangers = ["cd", "chdir", "pushd", "set-location", "push-location", "sl", "start", "path"];

    // A command word that sets PATH: `PATH=…` (set, export, env, sh's prefix; `set PA^TH=` reads so in cmd) or `PATH+=`.
    // The whole name only: `-p:OutputPath=bin` does not (review round 6, C3/W1).
    private static readonly Regex pathSetter = new(@"^(?:\$env:)?PATH\+?=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // PowerShell setting PATH, in a command's text: `$env:PATH =`, `+=`, `${env:PATH}=`, `Set-Item env:PATH`, and
    // `SetEnvironmentVariable('PATH'`. A read (`Write-Host $env:PATH`) does not (review round 7, S1/S2).
    private static readonly Regex envPathSetter = new(
        @"(?<![\w-])(?:\$\{?env:PATH\}?\s*\+?=(?!=)|(?:Set-Item|si|Set-Content|sc|New-Item|ni|Add-Content|ac)\s+(?:-Path\s+)?['""]?env:\\?PATH\b|SetEnvironmentVariable\s*\(\s*['""]PATH['""])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // PowerShell cmdlets and aliases that write items, the env: drive's among them (review round 8, W2).
    private static readonly HashSet<string> envWriters = new(StringComparer.OrdinalIgnoreCase)
    {
        "Set-Item", "si", "New-Item", "ni", "Set-Content", "sc", "Add-Content", "ac", "Copy-Item", "cpi", "copy", "cp",
        "Move-Item", "mi", "move", "mv", "Rename-Item", "rni", "ren",
    };
    private static readonly Regex wholePath = new(@"(?<![\w$-])PATH(?!\w)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // An EnvironmentVariables entry that sets PATH (review round 6, W1).
    private static readonly Regex pathEntry = new(@"^\s*PATH\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // The extensions Windows tries on a program named without one (the default PATHEXT; review round 6, C4).
    private static readonly string[] pathExtensions = [".com", ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msc"];
    // A word holding one of these is read as a command line of its own (a wrapper's quoted script), to this depth.
    private static readonly char[] scriptBreaks = [' ', '\t', '\r', '\n', '&', '|', ';'];
    private const int MaxScriptLevels = 2;

    // Rounds of reading the files the last round's imports reached; past them, a reached file reads as not parsed.
    private const int MaxImportRounds = 8;

    // Links of a chain of copies followed (a copy of a staged copy stages); past them every remaining copy stages.
    private const int MaxStagingRounds = 16;

    // An item reference MSBuild passes as the item's own paths: `@(Name)`, `@(Name, 'sep')`, `@(Name->'%(FullPath)')`,
    // `@(Name->'%(Identity)')` (review round 20, C1).
    private static readonly Regex exactItemReference = new(
        // A separator holding an expression is the package's text, not a plain separator (review round 21, S1).
        @"^@\(\s*([A-Za-z_][\w.-]*?)\s*(?:,\s*'[^'$@%]*'\s*|->\s*'%\((?:FullPath|Identity)\)'\s*)?\)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // What may come before a project's root element: whitespace, an XML declaration, comments.
    private static readonly Regex projectPreamble = new(@"^(?:\s+|<\?xml[^>]*\?>|<!--.*?-->)*", RegexOptions.Singleline | RegexOptions.CultureInvariant);

    // The package folders NuGet makes items of (review round 21, C1).
    private static readonly string[] nuGetItemFolders = ["contentFiles/", "content/", "runtimes/", "lib/"];

    // ProjectReference and the items the SDK derives from it and builds with the MSBuild task (Microsoft.Common.CurrentVersion.targets).
    private static readonly HashSet<string> projectReferenceItems = new(StringComparer.OrdinalIgnoreCase)
    {
        "ProjectReference", "_MSBuildProjectReference", "_MSBuildProjectReferenceExistent", "AnnotatedProjects", "ProjectsWithNearestPlatform",
        "_ProjectReferenceWithConfiguration", "ProjectReferenceWithConfiguration",
        // Multi-targeting's inner builds, Razor's and pack's project lists (review round 20, C3).
        "_InnerBuildProjects", "_StaticWebAssetProjectReference", "_ProjectsWithTFM", "_RidSpecificToolPackageProject",
    };

    // A file name a build imports by itself, wherever it is (Directory.Build.*, a .user file; review round 16, W2).
    private static readonly Regex autoImportedFile = new(
        @"^(?:Directory\.Build\.(?:props|targets|rsp)|Directory\.Packages\.props|Directory\.Solution\.(?:props|targets)|.+\.user)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Characters of a path matched to staged destinations (Windows' MAX_PATH); a longer one counts as under one. 1024 let
    // a 2.6 MB package of 2,500 long sources and a 16-copy chain take 10.6 s and 20 GB (review round 18, W2).
    private const int MaxMatchedPathChars = 260;

    // An output redirect to a file, its target the group: not nul, con, /dev/null, /dev/stdout, /dev/stderr, /dev/fd/N,
    // $null or a stream (`2>&1`, `>&-`; review round 13, S3); sh's `>|file` and bash's `>&file` too (review round 12, W2).
    // A `>` inside quotes counts too.
    private static readonly Regex fileRedirect = new(
        @">(?!&(?:\d+|-)(?:[\s&|;)]|$))[|&]?\s*(?![\s>]|""?(?:nul:?|con:?|/dev/(?:null|stdout|stderr|fd/\d+)|\$null)""?(?:[\s&|;)]|$))(""[^""]*""|[^\s&|;<>()]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // A switch with a value: `/name:`, `/name=`, `-name=`, `--name=`, and MSBuild's `/p:Name=` (review round 14, W3).
    private static readonly Regex switchValue = new(@"^(?:/|--?)[A-Za-z][\w.-]*[:=](?:[A-Za-z_][\w.-]*=)?(.*)$", RegexOptions.CultureInvariant);

    // Absolute system folders an unelevated build cannot write to: C:\Windows, Program Files, /bin, /sbin, /usr/bin,
    // /usr/sbin, /usr/libexec (as normalized: no leading slash), less the Windows folders any user can write to.
    private static readonly Regex systemDirectory = new(@"^(?:(?:usr/)?s?bin|usr/libexec|c:/windows|c:/program files(?: \(x86\))?)/",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Folders under Windows any user can write to (review round 11, C1), relative to the System anchor or absolute.
    private static readonly Regex userWritableSystem = new(
        @"^(?:c:/windows/)?(?:temp|tasks|tracing|debug|registration|servicing/sessions|system32/(?:spool|tasks|tasks_migrated|com/dmp|fxstmp|logfiles|microsoft/crypto)|syswow64/(?:tasks|com/dmp|fxstmp))(?:/|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Setting a variable a `%NAME%` system path is anchored by (`set windir=…`, `export SystemRoot=…`,
    // `$env:ProgramFiles=…`, `windir=… cmd`): the path then leads wherever the package chose (review round 11, C3). Other
    // anchors (TEMP, HOME) are never vouched for, so setting them is benign (review round 12, S1).
    private static readonly Regex anchorSetter = new(
        @"(?:^|[\s&|;(""'])(?:set\s+""?|export\s+|\$\{?env:)?(?:" + string.Join('|', MsBuildExpander.SystemEnvironment.Select(Regex.Escape)) + @")\}?\s*\+?=",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // A directory changer joined to a quoted argument (`pushd"tools"`): the quote opens one, so a closing quote after the
    // word (`echo "at path"`) does not (review round 7, S1).
    private static readonly Regex quotedChanger = new(
        @"(?:^|[\s&|;(@])(?:" + string.Join('|', directoryChangers.Select(Regex.Escape)) + @")[""'](?=[^\s""'])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Properties the SDK's targets import (Microsoft.Common/CSharp/VisualBasic .targets and .props; review round 5, C3).
    private static readonly HashSet<string> importHooks = new(StringComparer.OrdinalIgnoreCase)
    {
        "CustomBeforeMicrosoftCommonProps", "CustomAfterMicrosoftCommonProps", "CustomBeforeMicrosoftCommonTargets", "CustomAfterMicrosoftCommonTargets",
        "CustomBeforeMicrosoftCommonCrossTargetingTargets", "CustomAfterMicrosoftCommonCrossTargetingTargets",
        "CustomBeforeMicrosoftCSharpTargets", "CustomAfterMicrosoftCSharpTargets", "CustomBeforeMicrosoftVisualBasicTargets", "CustomAfterMicrosoftVisualBasicTargets",
        "CSharpCoreTargetsPath", "VisualBasicCoreTargetsPath", "CSharpTargetsPath", "VisualBasicTargetsPath", "LanguageTargets",
        "CSharpDesignTimeTargetsPath", "VisualBasicDesignTimeTargetsPath",
    };

    // SDK tool tasks whose <Name>ToolPath and <Name>ToolExe properties choose the program they run (review round 5, C3).
    private static readonly string[] toolProperties = ["Csc", "Vbc", "Fsc", "Al", "ResGen", "SGen", "LC", "WinMDExp", "ResolveComReference"];

    // How an Otherwise branch's condition reads: Silvergun's words, not package text.
    private const string OtherwiseCondition = "(Otherwise: none of the When conditions above)";
    private const int MaxPackageFiles = 8;
    private const int MaxDefinitions = 32;
    private const int MaxConditions = 8;
    private const int MaxBodyReadChars = 1024 * 1024;
    private const int MaxGlobs = 512;

    private static readonly char[] commandBreaks = [' ', '\t', '\r', '\n', '"', '\'', ';', '>', '<', '|', '&', ',', '(', ')', '='];

    // The writing tasks, and the attributes that name where they write (true: a folder).
    private static readonly Dictionary<string, (string Attribute, bool IsFolder)[]> writers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Copy"] = [("DestinationFolder", true), ("DestinationFiles", false)],
        ["Move"] = [("DestinationFolder", true), ("DestinationFiles", false)],
        ["WriteLinesToFile"] = [("File", false)],
        ["WriteCodeFragment"] = [("OutputFile", false), ("OutputDirectory", true)],
        ["MakeDir"] = [("Directories", true)],
        ["Delete"] = [("Files", false)],
        ["RemoveDir"] = [("Directories", true)],
        ["Touch"] = [("Files", false)],
        ["Unzip"] = [("DestinationFolder", true)],
        ["ZipDirectory"] = [("DestinationFile", false)],
        ["DownloadFile"] = [("DestinationFolder", true)],
        ["XmlPoke"] = [("XmlInputPath", false)],
        ["XslTransformation"] = [("OutputPaths", false)],
        ["Csc"] = [("OutputAssembly", false)],
        ["Vbc"] = [("OutputAssembly", false)],
        ["Fsc"] = [("OutputAssembly", false)],
        ["AL"] = [("OutputAssembly", false)],
    };

    /// <summary>
    /// The writing tasks that can put runnable code where an Exec finds it, and whether each copies its sources (review
    /// round 8, W3): a copy stages package code only when its sources are the package's.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, bool> Stagers = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase)
    {
        ["Copy"] = true, ["Move"] = true, ["Unzip"] = true, ["DownloadFile"] = false, ["WriteLinesToFile"] = false, ["ZipDirectory"] = false,
        ["WriteCodeFragment"] = false, ["XslTransformation"] = false, ["Csc"] = false, ["Vbc"] = false, ["Fsc"] = false, ["AL"] = false, ["XmlPoke"] = false,
    };

    private static readonly XmlReaderSettings xmlSettings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        // Not 0, which XmlReaderSettings reads as "no limit": with DTDs prohibited only the predefined entities exist.
        MaxCharactersFromEntities = 1024,
        MaxCharactersInDocument = MaxFileBytes * 2,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
        CloseInput = true,
    };
    #endregion

    #region Types
    // What the package's files share while they are read: the element budget, the cut values, and the package file lookup.
    private sealed class Context(Dictionary<string, List<string>> files, string packageId, string? packageVersion)
    {
        // A path into the NuGet packages folder that names this package and version as a package path: the package
        // knows its own id, and restore defines NuGetPackageRoot before it imports the package (`$(NuGetPackageRoot)id/1.0.0/
        // tools/x.xml`, `~/.nuget/packages/id/1.0.0/…`; review round 8, C1/C2). Another version's folder is not this
        // package's: an old version left installed can carry what this one runs (review round 9, C5).
        // One canonical name for the package's own folder, for reads and writes alike, under any anchor and climb and as
        // Win32 opens it: `packages/id/1.0.0/` (the global folder, `~/.nuget/packages`, a CI runner's absolute path) and
        // packages.config's `packages/Id.1.0.0/` (review round 20, C5 and its structural fix).
        public MsBuildPath Own(MsBuildPath path)
        {
            if (packageVersion is null || path.Unresolved || path.Anchor is MsBuildAnchor.Package or MsBuildAnchor.Unknown)
                return path;
            var s = path.Path.Split('/').Select(Win32).ToArray();
            bool Id(int at) => s[at].Equals(packageId, StringComparison.OrdinalIgnoreCase);
            bool Packages(int at) => s[at].Equals("packages", StringComparison.OrdinalIgnoreCase);
            bool IdVersion(int at) => s[at].Length > packageId.Length + 1 && s[at].StartsWith(packageId + ".", StringComparison.OrdinalIgnoreCase)
                && IsVersion(s[at][(packageId.Length + 1)..]);
            var skip = path.Anchor == MsBuildAnchor.NuGetPackages && path.Climbs == 0 && s.Length > 2 && Id(0) && IsVersion(s[1]) ? 2 : -1;
            for (var at = 0; skip < 0 && at < s.Length - 1; at++)
                if (Packages(at))
                    skip = at + 3 <= s.Length && Id(at + 1) && IsVersion(s[at + 2]) ? at + 3 : IdVersion(at + 1) ? at + 2 : -1;
            return skip < 0 ? path : path with { Anchor = MsBuildAnchor.Package, Climbs = 0, Path = string.Join('/', s[skip..]) };
        }

        // The version folder NuGet installs this package to: the version as given, or normalized (no build metadata,
        // at least three parts, no leading zeros, a zero fourth part dropped).
        private bool IsVersion(string folder) =>
            folder.Equals(packageVersion, StringComparison.OrdinalIgnoreCase) || folder.Equals(normalized, StringComparison.OrdinalIgnoreCase);

        public int Elements { get; set; }
        public int ValuesCut { get; set; }
        // Property and item names that lost a definition to the cap, or that a task sets unseen; one set serves both, a
        // conservative superset.
        public HashSet<string> Dropped { get; } = new(StringComparer.OrdinalIgnoreCase);

        // A task or item in the package could set a property Silvergun cannot name: every settable one may then be anything.
        public bool AnyProperty { get; set; }

        // The counts a reading of the files adds to, and the globs it matched: saved before it, restored to read again.
        public (int ValuesCut, string[] Dropped, bool AnyProperty) Save() => (ValuesCut, [.. Dropped], AnyProperty);

        public void Restore((int ValuesCut, string[] Dropped, bool AnyProperty) saved)
        {
            (ValuesCut, AnyProperty) = (saved.ValuesCut, saved.AnyProperty);
            Dropped.Clear();
            Dropped.UnionWith(saved.Dropped);
            globs.Clear();
        }

        // The package files a program path names: as Lookup, and, with no exact match, the name with each PATHEXT
        // extension added, which Windows also runs (`tools\m` runs `tools\m.cmd`; review round 6, C4).
        public IEnumerable<string> LookupProgram(MsBuildPath path) =>
            Lookup(path) is var exact && exact.Any() ? exact
            : Own(path) is { Anchor: MsBuildAnchor.Package, Climbs: 0, Path.Length: > 0 } own && !own.Path.Contains('*') && !own.Path.Contains('?')
                ? pathExtensions.SelectMany(e => files.GetValueOrDefault(Win32(own.Path) + e) ?? [])
                : [];

        // The package files a package-anchored path names; a wildcard is matched as MSBuild globs it, once per pattern (S4 review W8).
        // Read as Win32 opens it: `db.props.`, `db.props::$DATA` and `tools.\db.props` name `tools/db.props` (review round 18, C1).
        public IEnumerable<string> Lookup(MsBuildPath path)
        {
            path = Own(path);
            path = path with { Path = Win32(path.Path) };
            if (path.Anchor != MsBuildAnchor.Package || path.Climbs > 0 || path.Path.Length == 0)
                return [];
            if (!path.Path.Contains('*') && !path.Path.Contains('?'))
                return files.GetValueOrDefault(path.Path) ?? [];
            if (globs.TryGetValue(path.Path, out var known))
                return known;
            if (globs.Count >= MaxGlobs)
            {
                ValuesCut++;
                return [];
            }
            var pattern = "^" + Regex.Escape(path.Path).Replace(@"\*\*/", "(?:.*/)?").Replace(@"\*\*", ".*").Replace(@"\*", "[^/]*").Replace(@"\?", "[^/]") + "$";
            List<string> matched;
            try
            {
                var glob = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(200));
                // Every match: an import reads them all (review round 7, C1); callers that only show files cap them.
                matched = [.. files.Where(f => glob.IsMatch(f.Key)).SelectMany(f => f.Value)];
            }
            catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException or NotSupportedException)
            {
                ValuesCut++;
                matched = [];
            }
            return globs[path.Path] = matched;
        }

        // The package files NuGet makes items of (contentFiles/, content/, runtimes/, lib/) that begin as an MSBuild
        // project: read once per package (review round 21, C1).
        public IReadOnlyList<string> NuGetItemProjects() => nuGetItemProjects ??= [.. files
            .Where(f => nuGetItemFolders.Any(d => f.Key.StartsWith(d, StringComparison.OrdinalIgnoreCase)))
            .SelectMany(f => f.Value).Distinct().Where(BeginsAsProject)];

        private IReadOnlyList<string>? nuGetItemProjects;
        private readonly Dictionary<string, List<string>> globs = new(StringComparer.OrdinalIgnoreCase);
        private readonly string? normalized = NormalizedVersion(packageVersion);
    }

    private sealed class Raw(Context context)
    {
        public List<RawProperty> Properties { get; } = [];
        public List<RawItem> Items { get; } = [];
        public List<RawTarget> Targets { get; } = [];
        public List<RawTask> Tasks { get; } = [];
        public List<RawUsingTask> UsingTasks { get; } = [];
        public List<RawImport> Imports { get; } = [];
        public int Cut { get; set; }

        // Names a task sets to a value Silvergun cannot see.
        public HashSet<string> Unseen => context.Dropped;

        // Something sets properties Silvergun cannot name.
        public void AnyPropertySet() => context.AnyProperty = true;

        // Whether another element may be kept, within the package's budget; counts the ones that may not.
        public bool Room()
        {
            if (context.Elements < MaxElements)
            {
                context.Elements++;
                return true;
            }
            Cut++;
            return false;
        }
    }

    // FromMsBuildTask: an MSBuild task's Properties entry, which sets the called project's property, never this one's.
    private sealed record RawProperty(int Line, string? Target, string Name, string Value, IReadOnlyList<string> Conditions)
    {
        public bool FromMsBuildTask { get; init; }
    }
    private sealed record RawItem(string Type, string Include);
    private sealed record RawTarget(int Line, string Name, string? BeforeTargets, string? AfterTargets, string? DependsOnTargets, IReadOnlyList<string> Conditions, string? Inputs, string? Outputs);
    private sealed record RawTask(int Line, string Target, string Name, Dictionary<string, string> Attributes, IReadOnlyList<string> Conditions);
    private sealed record RawUsingTask(int Line, string TaskName, string? AssemblyFile, string? AssemblyName, string? TaskFactory, IReadOnlyList<string> Conditions,
        bool Inline, string? CodeType, string? CodeLanguage, string? CodeSource, string? Body, int BodyChars);
    private sealed record RawImport(int Line, string Project, string? Sdk, IReadOnlyList<string> Conditions, bool ViaTask = false);
    #endregion
}
