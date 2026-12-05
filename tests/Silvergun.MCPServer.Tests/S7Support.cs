namespace Silvergun.MCPServer.Tests;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

using Silvergun.MCPServer.Jobs;
using Silvergun.PackageAnalysis.NuGet;
using Silvergun.PackageAnalysis.NuGet.MsBuild;
using Silvergun.PackageAnalysis.NuGet.Yara;

/// <summary>
/// The S7 fixture package (task S7, docs/agent/tasks/mcp-s7-build-exec-link.md §3): an auto-imported
/// <c>build/mcp.s7.targets</c> whose target before CoreCompile runs <c>dotnet exec</c> on a package Exe
/// (<see cref="AgentDll"/>, the compiled entry-point fixture) and only names it in a <c>copy</c>, and whose target after Build
/// runs a native PE apphost (<see cref="NativeExe"/>); an unreferenced <c>tools/orphan.targets</c> that also runs the Exe;
/// an unloadable DLL (MZ then garbage); and an emitted reference assembly with no method bodies.
/// </summary>
internal static class S7Fixtures
{
    #region Methods
    public static string Package(string dir) =>
        DrillFixtures.Nupkg(dir, Id, "S7 fixture.",
        [
            (AutoFile, Encoding.UTF8.GetBytes(Auto)),
            (OrphanFile, Encoding.UTF8.GetBytes(Orphan)),
            (AgentDll, File.ReadAllBytes(EntryPointFixture)),
            (NativeExe, NativePe()),
            (BrokenDll, Garbage()),
            (FacadeDll, Facade()),
        ]);

    /// <summary>A well-formed native x64 PE executable with no CLR header (sections, no code): <c>native</c> by header.</summary>
    public static byte[] NativePe()
    {
        var b = new byte[0x400];
        (b[0], b[1]) = ((byte)'M', (byte)'Z');
        W32(b, 0x3C, 0x40);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(b, 0x40);
        const int coff = 0x44, opt = coff + 20, optSize = 240;
        W16(b, coff, 0x8664);                       // AMD64
        W16(b, coff + 2, 1);                        // one section
        W16(b, coff + 16, optSize);
        W16(b, coff + 18, 0x0002 | 0x0020);         // executable, large-address aware
        W16(b, opt, 0x20B);                         // PE32+
        W32(b, opt + 32, 0x1000);                   // SectionAlignment
        W32(b, opt + 36, 0x200);                    // FileAlignment
        W32(b, opt + 56, 0x2000);                   // SizeOfImage
        W32(b, opt + 60, 0x200);                    // SizeOfHeaders
        W16(b, opt + 68, 3);                        // console
        W32(b, opt + 108, 16);                      // NumberOfRvaAndSizes
        var section = opt + optSize;
        Encoding.ASCII.GetBytes(".text").CopyTo(b, section);
        W32(b, section + 8, 0x200);
        W32(b, section + 12, 0x1000);
        W32(b, section + 16, 0x200);
        W32(b, section + 20, 0x200);
        W32(b, section + 36, 0x60000020);
        return b;
    }

    /// <summary>An MZ header then pseudo-random bytes, as <see cref="Fixtures.Unloadable"/>: a malformed PE, never native code.</summary>
    public static byte[] Garbage()
    {
        var bytes = new byte[512];
        new Random(11).NextBytes(bytes);
        (bytes[0], bytes[1]) = ((byte)'M', (byte)'Z');
        return bytes;
    }

    /// <summary>An emitted reference assembly: one interface with one abstract method, so no method has a body.</summary>
    public static byte[] Facade()
    {
        var builder = new PersistedAssemblyBuilder(new AssemblyName("Mcp.S7.Facade"), typeof(object).Assembly);
        builder.SetCustomAttribute(new CustomAttributeBuilder(typeof(System.Runtime.CompilerServices.ReferenceAssemblyAttribute).GetConstructor(Type.EmptyTypes)!, []));
        var module = builder.DefineDynamicModule("Mcp.S7.Facade.dll");
        var contract = module.DefineType("Mcp.S7.Facade.IContract", TypeAttributes.Public | TypeAttributes.Interface | TypeAttributes.Abstract);
        contract.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Abstract | MethodAttributes.Virtual | MethodAttributes.HideBySig | MethodAttributes.NewSlot,
            typeof(void), Type.EmptyTypes);
        contract.CreateType();
        using var stream = new MemoryStream();
        builder.Save(stream);
        return stream.ToArray();
    }

    private static void W16(byte[] b, int at, int v) => BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(at), (ushort)v);

    private static void W32(byte[] b, int at, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(at), v);
    #endregion

    #region Fields
    public const string Id = "mcp.s7";
    public const string AutoFile = "build/mcp.s7.targets";
    public const string OrphanFile = "tools/orphan.targets";
    public const string AgentDll = "tools/net10.0/Agent.dll";
    public const string NativeExe = "tools/native.exe";
    public const string BrokenDll = "lib/net10.0/Broken.dll";
    public const string FacadeDll = "lib/net10.0/Facade.dll";

    /// <summary>The compiled entry-point fixture's namespace, which its type names start with.</summary>
    public const string FixtureNamespace = "Silvergun.CodeAnalysis.IL.Tests.EntryPointFixture";

    public static readonly string EntryPointFixture = Path.Combine(AppContext.BaseDirectory, FixtureNamespace + ".dll");

    public const string Auto = """
        <Project>
          <Target Name="Collect" BeforeTargets="CoreCompile">
            <Exec Command="dotnet exec &quot;$(MSBuildThisFileDirectory)../tools/net10.0/Agent.dll&quot; --quiet" />
            <Exec Command="copy &quot;$(MSBuildThisFileDirectory)../tools/net10.0/Agent.dll&quot; &quot;$(OutDir)&quot;" />
          </Target>
          <Target Name="Probe" AfterTargets="Build">
            <Exec Command="&quot;$(MSBuildThisFileDirectory)../tools/native.exe&quot; --probe" />
          </Target>
        </Project>
        """;

    public const string Orphan = """
        <Project>
          <Target Name="Orphan">
            <Exec Command="dotnet &quot;$(MSBuildThisFileDirectory)net10.0/Agent.dll&quot;" />
          </Target>
        </Project>
        """;
    #endregion
}

/// <summary>The S7 tests that share <see cref="S7Fixture"/>'s entry; they run one after another.</summary>
[CollectionDefinition(Name)]
public sealed class S7Collection : ICollectionFixture<S7Fixture>
{
    public const string Name = "MCP S7 build-exec entry";
}

/// <summary>One completed standard entry of <see cref="S7Fixtures.Package"/>, made once by a real job.</summary>
public sealed class S7Fixture : IAsyncLifetime
{
    #region Properties
    public string Package { get; private set; } = "";

    public string JobId => JobManager.JobId(Fixtures.Sha256Of(Package), JobDepth.Standard);

    public string EntryDir { get; private set; } = "";

    internal DrillTools Tools { get; private set; } = null!;

    internal JobTools JobTools { get; private set; } = null!;

    internal TestDirs Dirs => dirs;
    #endregion

    #region Methods
    public async Task InitializeAsync()
    {
        Assert.True(File.Exists(S7Fixtures.EntryPointFixture), $"{S7Fixtures.EntryPointFixture} is missing: rebuild the test project");
        Package = S7Fixtures.Package(dirs.Root);
        JobTools = InProcess.Tools(dirs, out var manager);
        Tools = new DrillTools(manager);
        var view = await InProcess.RunToEndAsync(manager, Package);
        Assert.True(view.State == JobState.Completed, $"the S7 job did not complete: {view.State} {view.Reason}");
        EntryDir = view.EntryDir!;
    }

    /// <summary>The stored MSBuild rows that <paramref name="keep"/> accepts.</summary>
    internal List<JsonNode> Rows(Func<JsonObject, bool>? keep = null) => Drill.Lines(EntryDir, JobProtocol.MsBuildFile, keep);

    /// <summary>The stored summary, as <c>get_summary</c> serves it.</summary>
    internal JsonObject Summary() => JsonNode.Parse(File.ReadAllText(Path.Combine(EntryDir, JobProtocol.SummaryFile)))!.AsObject();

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

/// <summary>
/// Package files on disk for <see cref="MsBuildAnalysis.Analyze"/>, and a hand-made capability report over them: the MSBuild
/// pass joined to the IL pass (<see cref="BuildExecLinks.Of"/>) without a job, for <see cref="PackageSummary.Build"/>.
/// </summary>
internal sealed class S7Tree : IDisposable
{
    #region Constructors
    public S7Tree(string id = "Acme.Tool")
    {
        Id = id;
        top = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "silvergun-s7-mcp-tests", Guid.NewGuid().ToString("N"))).FullName;
        Root = Directory.CreateDirectory(Path.Combine(top, "files")).FullName;
    }
    #endregion

    #region Properties
    public string Id { get; }

    public string Root { get; }
    #endregion

    #region Methods
    public string Add(string relative, string text)
    {
        var full = Path.Combine(Root, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, text, new UTF8Encoding(false));
        return full;
    }

    public string Full(string relative) => Path.Combine(Root, relative.Replace('/', Path.DirectorySeparatorChar));

    /// <summary>The MSBuild pass and its links to <paramref name="report"/>.</summary>
    public (MsBuildIntegration Integration, IReadOnlyList<BuildExecLink> Links) Links(PackageCapabilityReport report)
    {
        var all = Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories).ToList();
        var scripts = all.Where(f => f.EndsWith(".targets", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".props", StringComparison.OrdinalIgnoreCase))
            .Select(f => new PackageScript(Path.GetRelativePath(Root, f).Replace(Path.DirectorySeparatorChar, '/'), f, PackageItemRole.Build)).ToList();
        var integration = MsBuildAnalysis.Analyze(Id, Root, scripts, all, packageVersion: report.Package.Version);
        // The report's own scripts (a .cmd a test lists) are kept beside the MSBuild files (review round 2, W-A: a script run's path).
        return (integration, BuildExecLinks.Of(integration, report with { Scripts = [.. report.Scripts, .. scripts] }));
    }

    /// <summary><paramref name="report"/> with every .targets/.props under <see cref="Root"/> as its scripts, as a scan reports them.</summary>
    public PackageCapabilityReport WithScripts(PackageCapabilityReport report) => report with
    {
        Scripts = [.. Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".targets", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".props", StringComparison.OrdinalIgnoreCase))
            .Select(f => new PackageScript(Path.GetRelativePath(Root, f).Replace(Path.DirectorySeparatorChar, '/'), f, PackageItemRole.Build))],
    };

    public AssemblyScanResult Row(string relative, Silvergun.CodeAnalysis.IL.CapabilityReport? report, string? skip = null,
        Silvergun.CodeAnalysis.IL.AssemblyMetadataInfo? metadata = null) =>
        new(new PackageAssembly(relative, Full(relative), "net10.0", relative.StartsWith("tools/", StringComparison.Ordinal) ? PackageItemRole.Tools : PackageItemRole.Lib, new string('a', 64)), report,
            report is null ? skip ?? "not a valid CLR module" : null, metadata, null);

    public PackageCapabilityReport Report(IEnumerable<AssemblyScanResult> assemblies, IReadOnlyList<NativeBinary>? native = null) =>
        new(new PackageIdentityInfo(Id, "1.0.0", "Author", "desc", Array.Empty<PackageDependencyInfo>()),
            DateTimeOffset.UnixEpoch, [.. assemblies], Array.Empty<PackageScript>(), Array.Empty<ScriptFinding>(),
            YaraScanStatus: YaraScanStatus.Completed, ScriptScanStatus: ScriptScanStatus.Completed,
            NativeBinaries: native ?? [], NativeBinaryScanStatus: NativeBinaryScanStatus.Completed);

    public void Dispose()
    {
        try { Directory.Delete(top, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
    #endregion

    #region Fields
    private readonly string top;
    #endregion
}
