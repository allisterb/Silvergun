namespace Silvergun.PackageAnalysis.NuGet.MsBuild;

using System.Collections.Generic;

/// <summary>Whether a package MSBuild file was read (MCP task S4).</summary>
public enum MsBuildFileStatus
{
    Parsed,

    /// <summary>Not read: over a cap, not well-formed XML, a DTD, or unreadable. <see cref="MsBuildFileFacts.Reason"/> says which.</summary>
    NotParsed,

    /// <summary>Well-formed XML whose root is not <c>Project</c>: MSBuild would refuse to import it.</summary>
    NotProject
}

/// <summary>How a file comes into a consumer's build.</summary>
public enum MsBuildLoad
{
    /// <summary>NuGet imports it: <c>build/</c>, <c>buildTransitive/</c> or <c>buildMultiTargeting/</c>, named for the package.</summary>
    Auto,

    /// <summary>An <c>Import</c> in a file that is loaded reaches it.</summary>
    Imported,

    /// <summary>Nothing Silvergun saw loads it.</summary>
    None
}

/// <summary>
/// What a path is relative to, once its properties are expanded (<see cref="MsBuildExpander"/>). A relative path is
/// <see cref="Project"/>'s, as MSBuild tasks run in the project directory.
/// </summary>
public enum MsBuildAnchor
{
    Package,
    Project,
    Solution,
    Home,
    AppData,
    LocalAppData,
    Temp,
    System,

    /// <summary>A shared folder any user can write to: <c>ProgramData</c>, <c>ALLUSERSPROFILE</c>, <c>PUBLIC</c> (review round 9, W2).</summary>
    ProgramData,
    Output,
    Intermediate,
    NuGetPackages,
    MsBuild,
    Dotnet,
    Absolute,

    /// <summary>It starts with something Silvergun could not resolve.</summary>
    Unknown
}

/// <summary>
/// One expanded path: its anchor, the normalized rest (forward slashes, no <c>.</c>, <c>..</c> applied), how many
/// <c>..</c> climbed above the anchor, and whether any part stayed unresolved. A package path is package-relative.
/// </summary>
public sealed record MsBuildPath(MsBuildAnchor Anchor, string Path, int Climbs, bool Unresolved)
{
    #region Properties
    /// <summary>The path as rows show it: <c>{project}/../.claude/skills</c>.</summary>
    public string Display => "{" + Name(Anchor) + "}" + string.Concat(Enumerable.Repeat("/..", Climbs)) + (Path.Length > 0 ? "/" + Path : "");

    /// <summary>
    /// Whether the path is outside the build output: false only under <see cref="MsBuildAnchor.Output"/> or
    /// <see cref="MsBuildAnchor.Intermediate"/> without climbing out; null when the anchor is unknown or a part is unresolved,
    /// which could lead anywhere (S4 review C4).
    /// </summary>
    public bool? OutsideOutput => Anchor == MsBuildAnchor.Unknown || Unresolved ? null : !(Anchor is MsBuildAnchor.Output or MsBuildAnchor.Intermediate && Climbs == 0);
    #endregion

    #region Methods
    /// <summary>An anchor's name as rows show it (camelCase).</summary>
    public static string Name(MsBuildAnchor anchor) => System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(anchor.ToString());
    #endregion
}

/// <summary>The NuGet folder that imports a file automatically, and the TFM folder it sits in, if any.</summary>
public sealed record MsBuildAutoImport(string Folder, string? Tfm);

/// <summary>A target, with the attributes that decide when it runs.</summary>
public sealed record MsBuildTargetFact(int Line, string Name, string? BeforeTargets, string? AfterTargets, string? DependsOnTargets, IReadOnlyList<string> Conditions,
    string? Inputs, string? Outputs, bool? OutputsWritten);

/// <summary>
/// An <c>Exec</c> task. <see cref="Program"/> is the command's first word, expanded, or its <c>ToolPath</c>/<c>ToolExe</c>
/// program when it has one. <see cref="PackageFiles"/> are the package
/// files its command names (full paths); <see cref="AgentConfigMentioned"/> the agent-configuration tokens in its text.
/// </summary>
public sealed record MsBuildExecFact(int Line, string? Target, string Command, string? ContinueOnError, string? IgnoreExitCode, string? IgnoreStandardErrorWarningFormat,
    string? WorkingDirectory, IReadOnlyList<string> Conditions, string? Program, IReadOnlyList<string> PackageFiles, IReadOnlyList<string> AgentConfigMentioned, bool Unresolved)
{
    #region Properties
    /// <summary>
    /// The package files the command runs or may run (full paths, task S7): each command's program, the file the
    /// <c>dotnet</c> host runs (<see cref="MsBuildExpander.RunTargets"/>), and every one of <see cref="PackageFiles"/>,
    /// since a wrapper (<c>cmd /c</c>, <c>powershell -File</c>, <c>node</c>, …) runs a file it names (task S8, review round 5).
    /// </summary>
    public IReadOnlyList<string> Runs { get; init; } = [];

    /// <summary>
    /// Every path the command runs or names, the package files among them matched into <see cref="Runs"/>: each command's
    /// program and run target, an Exec's <c>ToolPath</c>/<c>ToolExe</c> programs, each relative word under the working
    /// directory, each anchored path, each argument, switch value or <c>EnvironmentVariables</c> value anchored by
    /// <c>%VAR%</c>, <c>~</c>, a drive or a leading <c>/</c>, each relative one with a folder, and a root-relative
    /// <c>\x\y</c> read on an unknown drive (<c>?:</c>; review rounds 8 to 15).
    /// </summary>
    public IReadOnlyList<MsBuildPath> Programs { get; init; } = [];

    /// <summary>The command redirects output to a file (<c>&gt; r.cmd</c>; not <c>nul</c>, <c>/dev/null</c> or a stream).</summary>
    public bool WritesFile { get; init; }

    /// <summary>
    /// Where the redirects write: each file, and under each working directory when relative. A staging destination, so an
    /// import of it counts (review round 11, C1).
    /// </summary>
    public IReadOnlyList<MsBuildPath> Written { get; init; } = [];

    /// <summary>
    /// Null for an <c>Exec</c>. Otherwise the tool task (<c>Csc</c>, …) whose <c>ToolPath</c>/<c>ToolExe</c>, as attributes
    /// or as its <c>&lt;Task&gt;ToolPath</c> properties, or whose environment (<c>EnvironmentVariables</c>,
    /// <c>&lt;Task&gt;Environment</c>) choose what it runs; <see cref="Command"/> is then Silvergun's own text naming that
    /// program, not the file's (task S8, review rounds 5 and 15). An Exec's <see cref="Command"/> is always its own.
    /// </summary>
    public string? Task { get; init; }
    #endregion
}

/// <summary>
/// A file-writing task's destination: <see cref="Task"/> (<c>Copy</c>, <c>WriteLinesToFile</c>, …) and the
/// <see cref="Attribute"/> that names where it writes, with its expanded <see cref="Destinations"/>. <see cref="AgentConfig"/>
/// are the agent-configuration tokens a destination names; <see cref="PackageSources"/> the package files it copies.
/// </summary>
public sealed record MsBuildWriteFact(int Line, string? Target, string Task, string Attribute, string Value, IReadOnlyList<string> Conditions,
    IReadOnlyList<MsBuildPath> Destinations, IReadOnlyList<string> AgentConfig, IReadOnlyList<string> PackageSources)
{
    #region Properties
    /// <summary>
    /// True when any destination is outside the build output; null when none is known outside and some is unknown, there
    /// is none at all, or the destinations were cut.
    /// </summary>
    public bool? OutsideOutput => Destinations.Any(d => d.OutsideOutput == true) ? true
        : Destinations.Count == 0 || Destinations.Any(d => d.OutsideOutput is null) || DestinationsCut ? null : false;

    /// <summary>The value had more destinations than Silvergun lists (<see cref="MsBuildAnalysis.MaxDestinations"/>).</summary>
    public bool DestinationsCut { get; init; }

    /// <summary>
    /// A source path Silvergun cannot vouch is not package code: unresolved, of unknown anchor, or where a build, a user or
    /// another package can put a file (review round 9, C3).
    /// </summary>
    public bool SourcesUnplaced { get; init; }

    /// <summary>The expanded source paths (<c>SourceFiles</c>), to the cap: a copy of a staged copy stages too (round 9 tests).</summary>
    public IReadOnlyList<MsBuildPath> Sources { get; init; } = [];
    #endregion
}

/// <summary>
/// A <c>UsingTask</c>. An inline task (<see cref="Inline"/>) carries its <c>Code</c> element's <see cref="Body"/>, at most
/// <see cref="MsBuildAnalysis.MaxBodyChars"/>. <see cref="Invoked"/> counts the package's own calls of the task.
/// </summary>
public sealed record MsBuildUsingTaskFact(int Line, string TaskName, string? AssemblyFile, string? AssemblyName, string? TaskFactory, IReadOnlyList<string> Conditions,
    IReadOnlyList<string> PackageFiles, bool Inline, string? CodeType, string? CodeLanguage, string? CodeSource, string? Body, int BodyChars, int Invoked)
{
    #region Properties
    /// <summary>The agent-configuration tokens anywhere in the whole body, served or not (S4 review W9).</summary>
    public IReadOnlyList<string> AgentConfigMentioned { get; init; } = [];
    #endregion
}

/// <summary>An <c>Import</c>, with the package files it reaches (full paths) and its expanded targets.</summary>
public sealed record MsBuildImportFact(int Line, string Project, string? Sdk, IReadOnlyList<string> Conditions, IReadOnlyList<MsBuildPath> Resolved, IReadOnlyList<string> PackageFiles)
{
    #region Properties
    /// <summary>
    /// Null for an <c>Import</c> element. Otherwise the property whose value (<see cref="Project"/>) names the package build
    /// file the SDK imports through it (<c>CustomAfterMicrosoftCommonTargets</c>, …; task S8, review round 5).
    /// </summary>
    public string? ViaProperty { get; init; }

    /// <summary>
    /// An <c>MSBuild</c> task's <c>Projects</c>, or an item the SDK builds (<c>ProjectReference</c>, the items derived from
    /// it, <c>_InnerBuildProjects</c>, …) that the package adds or sets: the projects the build builds, loaded as an
    /// import's file is (review rounds 16 to 20).
    /// </summary>
    public bool ViaTask { get; init; }

    /// <summary>
    /// The <see cref="Resolved"/> paths of a <see cref="ViaTask"/> entry that is an exact reference (<c>@(Name)</c>,
    /// <c>@(Name, 'sep')</c>, <c>@(Name-&gt;'%(FullPath)')</c>) to an item the package neither defines nor sets, less any a
    /// non-item entry also yields: the consumer's (review rounds 19 and 20).
    /// </summary>
    public IReadOnlyList<MsBuildPath> ItemPaths { get; init; } = [];
    #endregion
}

/// <summary>An assignment to a property that changes restore or build behaviour (<see cref="MsBuildAnalysis.NotableProperties"/>).</summary>
public sealed record MsBuildPropertyFact(int Line, string? Target, string Name, string Value, IReadOnlyList<string> Conditions);

/// <summary>
/// One package MSBuild file's facts. <see cref="FullPath"/> is the extracted file; <see cref="Name"/> its package-relative
/// name as NuGet installs it. <see cref="ImportedBy"/> are the full paths of package files whose imports reach it.
/// <see cref="FactsCut"/>: elements past the per-file cap, not reported.
/// </summary>
public sealed record MsBuildFileFacts(string FullPath, string Name, MsBuildFileStatus Status, string? Reason, MsBuildAutoImport? AutoImport, MsBuildLoad Load,
    IReadOnlyList<string> ImportedBy, IReadOnlyList<MsBuildTargetFact> Targets, IReadOnlyList<MsBuildExecFact> Execs, IReadOnlyList<MsBuildWriteFact> Writes,
    IReadOnlyList<MsBuildUsingTaskFact> UsingTasks, IReadOnlyList<MsBuildImportFact> Imports, IReadOnlyList<MsBuildPropertyFact> Properties, int FactsCut)
{
    #region Properties
    /// <summary>
    /// Every package file this file's imports reach, uncapped: what loads follow. Each import's own
    /// <see cref="MsBuildImportFact.PackageFiles"/> is capped for display (review round 8, W1).
    /// </summary>
    public IReadOnlySet<string> ImportedFiles { get; init; } = new HashSet<string>();
    #endregion
}

/// <summary>
/// The pass over a package's MSBuild files: how many there were, how many were parsed, and whether expansion stopped at
/// its budget (later values stay unexpanded and say so).
/// </summary>
public sealed record MsBuildPass(int Files, int Parsed, int NotParsed, int NotProject, bool ExpansionBudgetSpent)
{
    #region Properties
    /// <summary>Elements past a cap (per file, per package, nesting), not reported.</summary>
    public int FactsCut { get; init; }

    /// <summary>Values cut short (<see cref="MsBuildExpander.Cuts"/>, destinations, definitions, globs): each is unresolved.</summary>
    public int ValuesCut { get; init; }

    /// <summary>
    /// A task or item metadata in the package can set properties Silvergun cannot name (for an MSBuild call, a project
    /// reference, …): every settable property may then be anything, so its writes read as unknown (S4 review round 6, W1).
    /// </summary>
    public bool AnyPropertySet { get; init; }

    /// <summary>
    /// Exec tasks in loaded files whose command Silvergun could not expand whole and in which it found no run of a package
    /// file: each could run one (batching, a value read at build time, a property function), so the buildExec gate cannot
    /// vouch for them (task S8, review round 3, C2); so do those with a program path it could not place (review round 13, C2).
    /// </summary>
    public int UnresolvedLoadedExecs { get; init; }

    /// <summary>
    /// Imports in loaded files (an Import, an SDK, a listed SDK hook property, an MSBuild task's Projects, or a
    /// ProjectReference item the SDK builds) with a path Silvergun could not place: each could load a file it never read.
    /// Only the package's own folder and the System, MsBuild and Dotnet anchors are vouched for (an absolute path never
    /// is), and none under a destination the package writes to (review rounds 7 to 20). A built project is the consumer's
    /// only when it is the calling project itself or an exact reference to an item the package neither defines nor sets;
    /// any other is judged as an import (round 20). A versioned SDK
    /// (<c>Evil.Sdk/1.0.0</c>, or a <c>Version</c> attribute), an SDK name that is a path, and an SDK import whose
    /// <c>Project</c> is rooted, anchored or climbs count. When the package writes into a packages folder or the user's
    /// home, or to a destination naming one or this package, each of its own imports and auto-imported files counts too;
    /// so does each write to a place a build imports by itself (Directory.Build.*, ImportBefore/ImportAfter, a .user file,
    /// obj/*.targets, the SDK) or into any folder Silvergun can name outside bin/, obj/ and the package.
    /// </summary>
    public int UnresolvedLoadedImports { get; init; }

    /// <summary>
    /// Exec tasks (and tool tasks read as Execs) in loaded files that run no package file and are not counted in
    /// <see cref="UnresolvedLoadedExecs"/>: what they run is code no package file lookup finds (a system tool, a file the
    /// build or another package wrote, one named through a variable), so the buildExec gate vouches for none of them
    /// (review round 15; rounds 8 to 14 vouched for system folders and bare names and kept finding ways around it).
    /// </summary>
    public int StagedLoadedExecs { get; init; }

    /// <summary>Every file was parsed, every element reported and every value expanded whole (S4 review W1).</summary>
    public bool Complete => NotParsed == 0 && !ExpansionBudgetSpent && FactsCut == 0 && ValuesCut == 0;
    #endregion
}

/// <summary>
/// Counts over every fact of the package, whatever the row file could hold (S4 review W2): writes naming an agent-configuration
/// path, writes outside the build output, Exec tasks that name a package file, and inline tasks; in loaded files and in all.
/// </summary>
public sealed record MsBuildTotals(int AgentConfigWrites, int OutsideOutputWrites, int PackageFileExecs, int InlineTasks, int LoadedAgentConfigWrites,
    int LoadedOutsideOutputWrites, int LoadedPackageFileExecs, int LoadedInlineTasks)
{
    #region Properties
    /// <summary>Writes whose destination could be anywhere (<see cref="MsBuildWriteFact.OutsideOutput"/> null).</summary>
    public int UnknownDestinationWrites { get; init; }

    public int LoadedUnknownDestinationWrites { get; init; }
    #endregion
}

/// <summary>A package's MSBuild integration facts (MCP task S4).</summary>
public sealed record MsBuildIntegration(IReadOnlyList<MsBuildFileFacts> Files, MsBuildPass Pass, MsBuildTotals Totals);
