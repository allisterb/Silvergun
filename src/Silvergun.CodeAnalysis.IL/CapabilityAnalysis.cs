namespace Silvergun.CodeAnalysis.IL;

using System;
using System.Collections.Generic;
using System.Linq;

using Microsoft.Cci;

/// <summary>
/// Scans an assembly for references to sensitive BCL APIs (per the data-driven <see cref="CapabilityMap.Default"/>)
/// and produces a serializable <see cref="CapabilityReport"/>. Detection is map-driven and records capability
/// presence, not reachability — see ADR 0002. It reads CCI directly from a <see cref="AssemblyAnalyzer"/>
/// (ADR 0009) — the same bytecode-level view the TAC lifter chokes on for exception-handling-heavy IL (ADR 0005)
/// — so no lifting is involved.
/// <para>Detection has two seams:</para>
/// <list type="number">
/// <item><description><b>Call sites.</b> Each method's <em>CCI IL operations</em> are matched against the map:
/// constructor use (<c>newobj</c>), direct calls (<c>call</c>/<c>callvirt</c>) and method-pointer loads
/// (<c>ldftn</c>/<c>ldvirtftn</c>) are each surfaced with a distinct <see cref="ApiCallKind"/>.</description></item>
/// <item><description><b>Metadata and attributes.</b> <see cref="ScanInteropDeclarations"/> reads the interop
/// declarations that <em>need no call site at all</em>: <c>[DllImport]</c>/<c>[LibraryImport]</c> via CCI's
/// <c>IMethodDefinition.IsPlatformInvoke</c> flag (<see cref="ApiCallKind.NativeImport"/>) and
/// <c>[UnmanagedCallersOnly]</c> via a custom-attribute read (<see cref="ApiCallKind.NativeExport"/>). Both are
/// found from metadata alone, whether or not anything ever calls them.</description></item>
/// </list>
/// </summary>
public sealed class CapabilityAnalysis(AssemblyAnalyzer assembly)
{
    #region Properties
    /// <summary>
    /// The legacy, pre-map sensitive-API catalog. <b>No longer the matcher</b> — call sites are classified by
    /// <see cref="CapabilityMap.Default"/> (capability-map phase 2). It is retained verbatim, and deliberately
    /// frozen, as the fixed reference set the map is checked against: the "no lost findings" guarantee is only
    /// meaningful while this list is independent of <c>capabilities.cm</c>, so projecting it from the map would
    /// make its coverage test vacuous. Public for transparency and tests; immutable.
    /// </summary>
    public static IReadOnlyList<SensitiveApi> Catalog { get; } =
    [
        new(Capability.FileSystem, "System.IO.File"),
        new(Capability.FileSystem, "System.IO.Directory"),
        new(Capability.FileSystem, "System.IO.FileInfo"),
        new(Capability.FileSystem, "System.IO.DirectoryInfo"),
        new(Capability.FileSystem, "System.IO.FileStream"),
        new(Capability.Network, "System.Net.Http.HttpClient"),
        new(Capability.Network, "System.Net.WebClient"),
        new(Capability.Network, "System.Net.WebRequest"),
        new(Capability.Network, "System.Net.Dns"),
        new(Capability.Network, "System.Net.Sockets."),
        new(Capability.ProcessExecution, "System.Diagnostics.Process"),
        new(Capability.Registry, "Microsoft.Win32.Registry"),
        new(Capability.EnvironmentProbe, "System.Environment", "GetEnvironmentVariable"),
        new(Capability.EnvironmentProbe, "System.Environment", "GetEnvironmentVariables"),
        new(Capability.EnvironmentProbe, "System.Environment", "GetFolderPath"),
        new(Capability.EnvironmentProbe, "System.Environment", "get_UserName"),
        new(Capability.EnvironmentProbe, "System.Environment", "get_MachineName"),
        new(Capability.EnvironmentProbe, "System.Environment", "get_UserDomainName"),
        new(Capability.DynamicCodeLoading, "System.Reflection.Assembly", "Load"),
        new(Capability.DynamicCodeLoading, "System.Reflection.Assembly", "LoadFrom"),
        new(Capability.DynamicCodeLoading, "System.Reflection.Assembly", "LoadFile"),
        new(Capability.DynamicCodeLoading, "System.Reflection.Assembly", "UnsafeLoadFrom"),
        new(Capability.DynamicCodeLoading, "System.Activator", "CreateInstance"),
        new(Capability.DynamicCodeLoading, "System.Activator", "CreateInstanceFrom"),
        new(Capability.DynamicCodeLoading, "System.Reflection.Emit."),
        new(Capability.DynamicCodeLoading, "System.Linq.Expressions.Expression", "Compile"),
        new(Capability.ReflectionInvocation, "System.Reflection.MethodBase", "Invoke"),
        new(Capability.ReflectionInvocation, "System.Reflection.MethodInfo", "Invoke"),
        new(Capability.ReflectionInvocation, "System.Delegate", "DynamicInvoke"),
        new(Capability.NativeInterop, "System.Runtime.InteropServices.Marshal"),
        new(Capability.NativeInterop, "System.Runtime.InteropServices.NativeLibrary"),
        new(Capability.Cryptography, "System.Security.Cryptography."),
    ];
    #endregion

    #region Methods
    /// <summary>
    /// Runs both detection seams. First the <b>call-site</b> pass: scans <see cref="AssemblyAnalyzer.Methods"/> by
    /// reading each method's CCI <see cref="IMethodBody.Operations"/> and matching every call site
    /// (<c>call</c>/<c>callvirt</c>/<c>newobj</c>/<c>ldftn</c>/<c>ldvirtftn</c>) against
    /// <see cref="CapabilityMap.Default"/>; a
    /// method whose scan throws is skipped with a reason and a warning, never fatally (should be ~0 now — no
    /// disassembler). Then the <b>metadata/attribute</b> pass (<see cref="ScanInteropDeclarations"/>) over the
    /// module's full method set, which finds <c>[DllImport]</c>/<c>[LibraryImport]</c> declarations via
    /// <c>IsPlatformInvoke</c> and <c>[UnmanagedCallersOnly]</c> methods via a custom-attribute read — neither
    /// requires a call site, and neither affects the method-count bookkeeping. Findings from both seams are
    /// deduplicated on the full tuple and ordered deterministically by (CallerType, CallerMethod, CalledApi, Kind)
    /// with <see cref="StringComparer.Ordinal"/>. Never throws.
    /// </summary>
    public Result<CapabilityReport> Analyze()
    {
        try
        {
            // Enumerating assembly.Methods advances CCI's lazy type resolution, which can throw on a
            // corrupt/hostile module — the outer catch upholds the never-throws contract for that
            // genuinely assembly-wide failure. Method BODIES are read one at a time inside ScanMethod's
            // guard (never from the enumeration itself), so one unreadable body costs one method instead
            // of the whole assembly. The counts therefore come from the outcomes, not from a
            // pre-materialized array: a candidate with no body at all is neither analyzed nor skipped.
            var findings = new List<ApiCallFinding>();
            var skipped = new List<string>();
            var analyzed = 0;
            var fields = new StaticFieldScan();
            var (own, ownCut) = OwnTypes(fields);
            var calls = new OwnCalls(own);

            foreach (var method in assembly.Methods)
            {
                if (ScanMethod(method, calls, fields) is not { } result)
                    continue;

                if (result.Skip is not null)
                    skipped.Add(result.Skip);
                else
                {
                    analyzed++;
                    findings.AddRange(result.Findings);
                }
            }

            // Interop declarations live in metadata, not in IL: a P/Invoke is an external method with no body,
            // so it never appears in assembly.Methods (which excludes external methods) and the operation walk
            // cannot see it at all. Scan the full type/method set separately for the pinvokeimpl flag and for
            // [UnmanagedCallersOnly]. This adds only NativeImport/NativeExport findings and does not touch the
            // method-count bookkeeping, so it can never double-count a real call site.
            var interop = ScanInteropDeclarations();
            findings.AddRange(interop);
            // A P/Invoke has no body to scan, yet a call to it is a call the walk must follow to its NativeImport finding.
            foreach (var declared in interop)
                calls.Define(OwnMethod.Of(declared.CallerType, declared.CallerMethod));

            var ordered = findings
                .Distinct()
                .OrderBy(f => f.CallerType, StringComparer.Ordinal)
                .ThenBy(f => f.CallerMethod, StringComparer.Ordinal)
                .ThenBy(f => f.CalledApi, StringComparer.Ordinal)
                .ThenBy(f => f.Kind)
                .ToArray();

            var report = new CapabilityReport(
                assembly.AssemblyName,
                assembly.AssemblyPath,
                DateTimeOffset.UtcNow,
                ordered,
                MethodsTotal: analyzed + skipped.Count,
                MethodsAnalyzed: analyzed,
                MethodsSkipped: skipped.Count,
                SkippedMethods: skipped)
            {
                EntryPoint = EntryPoint(),
                OwnCalls = [.. calls.All],
                OwnCallsCut = ownCut || calls.Cut,
                UnreadMethods = calls.Unread,
                // Unknown when any read failed: then a virtual call may land on any method of its name.
                VirtualMethods = ownCut ? null : calls.VirtualMethods(),
                StaticFields = fields.Values(ordered.Any(f => f.Capability is Capability.ReflectionInvocation or Capability.DynamicCodeLoading or Capability.UnsafeMemory)),
                Guards = fields.Guards,
                GuardsCut = fields.GuardsCut,
                BusyInitializers = fields.BusyInitializers,
            };

            return Result.Success(report);
        }
        catch (Exception ex)
        {
            return Result.FailureWithError<CapabilityReport>($"Failed to analyze {assembly.AssemblyName}.", ex);
        }
    }

    // Scans one method's CCI operations. Returns null for a candidate with no IL body at all (excluded from the
    // method counts entirely, exactly as the old body-dereferencing filter excluded it), or else either its
    // findings or a skip reason ("Type.Method: reason"). A method is skipped only when reading the body,
    // deriving the caller name, or enumerating the operations throws (a crafted or corrupt body) — never
    // fatally. Per-operation matching is per-op try/catch, so one throwing call site is dropped individually
    // while its siblings' findings are kept and the method still counts as analyzed (ADR 0005).
    private (IReadOnlyList<ApiCallFinding> Findings, string? Skip)? ScanMethod(IMethodDefinition method, OwnCalls calls, StaticFieldScan fields)
    {
        // Guarded body read first, before any name read: a bodyless candidate must drop out before a failure to
        // read its NAME could turn it into a spurious skip, which would inflate MethodsTotal over the old filter.
        var read = AssemblyAnalyzer.TryReadBody(method);
        if (read.IsMissing)
            return null;

        // The seed qualifier is itself a metadata read that can throw on a crafted module, so it goes through
        // AssemblyAnalyzer.SafeName: reading method.Name.Value here directly would let the failure escape the
        // per-method guard and fail the whole analysis instead of skipping this one method. The name is re-read
        // inside the guard below to refine the qualifier to "Type.Method" for a well-formed method.
        string qualifier = AssemblyAnalyzer.SafeName(method);
        OwnMethod? caller = null;
        try
        {
            var callerType = AssemblyAnalyzer.TypeName(method.ContainingTypeDefinition);
            var callerMethod = method.Name.Value;
            qualifier = $"{callerType}.{callerMethod}";
            caller = OwnMethod.Of(callerType, callerMethod);

            // An unreadable body is a counted skip, named as precisely as the metadata allows — the names are
            // resolved above first so the entry reads "Type.Method" rather than degrading with the body. A walk that
            // reaches it must say so (task S7 review C1).
            if (read.Body is null)
            {
                calls.Unreadable(caller);
                fields.Incomplete();
                return Skip(qualifier, "scan threw: " + read.Error);
            }

            calls.Define(caller);
            IOperation[] ops = [.. read.Body.Operations];
            fields.Method(caller, ops, read.Body.OperationExceptionInformation.Any());
            var findings = ops
                .SelectMany(op =>
                {
                    calls.Add(caller, op);
                    return ScanOperation(op, callerType, callerMethod);
                })
                .ToArray();

            return (findings, null);
        }
        catch (Exception ex)
        {
            if (caller is not null)
                calls.Unreadable(caller);
            fields.Incomplete();
            return Skip(qualifier, "scan threw: " + ex.Message);
        }
    }

    // Matches a single operation against the catalog. Any exception at this call site is caught and logged so
    // the site is dropped individually without discarding the method's other findings or skipping the method.
    private static IReadOnlyList<ApiCallFinding> ScanOperation(IOperation op, string callerType, string callerMethod)
    {
        try
        {
            return Callee(op) is { } c && Match(c.Method) is { } capability
                ? new[] { new ApiCallFinding(capability, c.Kind, callerType, callerMethod, c.Api) }
                : Array.Empty<ApiCallFinding>();
        }
        catch (Exception ex)
        {
            Runtime.Warn("Skipping operation in {0}.{1}: {2}", callerType, callerMethod, ex.Message);
            return Array.Empty<ApiCallFinding>();
        }
    }

    // Scans every method definition (including external ones excluded from assembly.Methods) for the two
    // metadata interop seams — the pinvokeimpl flag (calls OUT to native) and [UnmanagedCallersOnly] (native
    // calls IN) — emitting one finding per declaration, independent of any call site. Uses CCI's
    // IMethodDefinition.IsPlatformInvoke / PlatformInvokeData (verified in ext/analysis-net/cci
    // Members.cs:948,1011) and IMethodDefinition.Attributes. Both seams are checked for every method: a method
    // carrying both declarations yields both findings. Enumeration and per-method reads are guarded so a
    // hostile/corrupt module drops individual entries without failing the pass.
    private IReadOnlyList<ApiCallFinding> ScanInteropDeclarations()
    {
        IMethodDefinition[] all;
        try
        {
            all = assembly.Module.GetAllTypes().SelectMany(t => t.Methods).ToArray();
        }
        catch (Exception ex)
        {
            Runtime.Warn("Could not enumerate methods for the interop declaration scan: {0}", ex.Message);
            return Array.Empty<ApiCallFinding>();
        }

        return all.SelectMany(m => PlatformInvokeFinding(m).Concat(NativeExportFinding(m))).ToArray();
    }

    // A single NativeImport finding when the method is a P/Invoke declaration, or none otherwise. Any read
    // failure is caught and the declaration dropped individually — the scan never throws.
    private static IReadOnlyList<ApiCallFinding> PlatformInvokeFinding(IMethodDefinition method)
    {
        // Captured up front through the SafeName seam so the catch below can name the offender without a metadata
        // read of its own: evaluating method.Name.Value inside the catch would let a failure to read the name
        // escape the per-declaration guard and fail the whole analysis. Same at NativeExportFinding.
        var name = AssemblyAnalyzer.SafeName(method);
        try
        {
            if (!method.IsPlatformInvoke)
                return Array.Empty<ApiCallFinding>();

            var callerType = AssemblyAnalyzer.TypeName(method.ContainingTypeDefinition);
            var callerMethod = method.Name.Value;
            return new[] { new ApiCallFinding(Capability.NativeInterop, ApiCallKind.NativeImport, callerType, callerMethod, NativeTarget(method)) };
        }
        catch (Exception ex)
        {
            Runtime.Warn("Skipping P/Invoke declaration {0}: {1}", name, ex.Message);
            return Array.Empty<ApiCallFinding>();
        }
    }

    // "module!entryPoint" native target from PlatformInvokeData (native module name + import name), falling
    // back to the managed method name when either part is unavailable. Both components are sanitized: see
    // Sanitize — they are attacker-controlled metadata, and a '!' smuggled into either would break the
    // single-'!' shape this composes.
    private static string NativeTarget(IMethodDefinition method)
    {
        var data = method.PlatformInvokeData;
        if (data is null || data == Dummy.PlatformInvokeInformation)
            return Sanitize(method.Name.Value);

        var module = Sanitize(data.ImportModule?.Name?.Value);
        var entry = Sanitize(data.ImportName?.Value);
        if (entry.Length == 0)
            entry = Sanitize(method.Name.Value);
        return module.Length == 0 ? entry : $"{module}!{entry}";
    }

    // A single NativeExport finding when the method carries [UnmanagedCallersOnly] — a managed method published
    // as a native-callable entry point, i.e. reverse P/Invoke, which IsPlatformInvoke does not cover. Any read
    // failure is caught and the declaration dropped individually — the scan never throws.
    private static IReadOnlyList<ApiCallFinding> NativeExportFinding(IMethodDefinition method)
    {
        var name = AssemblyAnalyzer.SafeName(method);
        try
        {
            var attribute = method.Attributes?.FirstOrDefault(IsUnmanagedCallersOnly);
            if (attribute is null)
                return Array.Empty<ApiCallFinding>();

            var callerType = AssemblyAnalyzer.TypeName(method.ContainingTypeDefinition);
            var callerMethod = method.Name.Value;
            return new[] { new ApiCallFinding(Capability.NativeInterop, ApiCallKind.NativeExport, callerType, callerMethod, ExportedTarget(attribute, callerMethod)) };
        }
        catch (Exception ex)
        {
            Runtime.Warn("Skipping [UnmanagedCallersOnly] declaration {0}: {1}", name, ex.Message);
            return Array.Empty<ApiCallFinding>();
        }
    }

    // Runs once per attribute inside FirstOrDefault, so an attribute that throws while its type name is read would
    // abort the walk and silently drop a real [UnmanagedCallersOnly] declared after it — an evasion primitive on
    // crafted metadata. Treat an unreadable attribute as "not a match" so its siblings are still examined. The
    // Dummy.TypeReference guard is load-bearing: CCI returns exactly that sentinel (ext/analysis-net/cci
    // Attributes.cs:289-296) when the attribute constructor's containing type is null.
    internal static bool IsUnmanagedCallersOnly(ICustomAttribute attribute)
    {
        try
        {
            return attribute?.Type is { } type &&
                type != Dummy.TypeReference &&
                AssemblyAnalyzer.TypeName(type) == UnmanagedCallersOnlyAttribute;
        }
        catch
        {
            return false;
        }
    }

    // "<managed>!entryPoint" for an exported entry point. NativeImport renders "module!entryPoint", and keeping
    // the same '!'-separated shape here means renderers that split on '!' to show "where" and "what" keep
    // working: the left side names the side that OWNS the entry point, and "<managed>" is a literal marker
    // distinguishing an export (this assembly) from an import (the native module name). The owning type and
    // method are not repeated here — they are already carried in the finding's CallerType/CallerMethod. The
    // right side is the name native code calls it by: the attribute's optional EntryPoint named argument, or
    // the method's own name when it is absent or unreadable. Sanitized for the same reason as NativeTarget.
    private static string ExportedTarget(ICustomAttribute attribute, string callerMethod)
    {
        var entry = attribute.NamedArguments?
            .FirstOrDefault(a => a?.ArgumentName?.Value == EntryPointArgument)?
            .ArgumentValue as IMetadataConstant;

        var name = Sanitize(entry?.Value as string);
        return $"{ManagedExportModule}!{(name.Length > 0 ? name : Sanitize(callerMethod))}";
    }

    // Makes one component of a '!'-composed CalledApi safe to compose with. Native module names and export names
    // are attacker-controlled metadata: nothing stops [DllImport("evil!mod.dll")] or EntryPoint = "evil!injected"
    // from smuggling a second '!' (breaking the "exactly one '!'" split contract renderers rely on), or a newline
    // from breaking a report's row layout. No real native module or export name contains '!' or a control
    // character, so mapping '!' to '_' and dropping control characters loses nothing legitimate — and it is what
    // makes the single-'!' contract actually hold rather than merely being expected.
    private static string Sanitize(string? component) =>
        string.IsNullOrEmpty(component)
            ? string.Empty
            : new string(component.Where(c => !char.IsControl(c)).Select(c => c == '!' ? '_' : c).ToArray());

    // Every type the module defines, by key, with the names of its virtual methods and the keys of its base types (task S7
    // review round 2, C2): what a construction can have the runtime or the BCL call. Flags and names only, never a signature;
    // one unreadable type costs its own facts. A module whose types cannot be listed gives none, and says so. Each type's static
    // fields are declared to `fields` on the way (task S8).
    private (Dictionary<string, OwnType> Types, bool Cut) OwnTypes(StaticFieldScan fields)
    {
        try
        {
            var types = new Dictionary<string, OwnType>(StringComparer.Ordinal);
            // A failed read never shrinks what a walk can reach (review round 3, C1): it cuts the own calls instead, which
            // makes every walk say `cut` and lets a virtual call land on any method of its name.
            var failed = false;
            foreach (var t in assembly.Module.GetAllTypes())
            {
                var key = OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(t));
                fields.Declare(t);
                if (!types.TryGetValue(key, out var own))
                    types[key] = own = new OwnType(key, [], []);
                try
                {
                    own.Bases.UnionWith(t.BaseClasses.Select(Definition).OfType<ITypeReference>().Select(b => OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(b))));
                }
                catch (Exception)
                {
                    failed = true;
                }
                IMethodDefinition[] methods;
                try
                {
                    methods = [.. t.Methods];
                }
                catch (Exception)
                {
                    failed = true;
                    continue;
                }
                foreach (var m in methods)
                    try
                    {
                        if (m.IsVirtual)
                            own.Virtuals.Add(m.Name.Value);
                    }
                    catch (Exception)
                    {
                        failed = true;
                    }
            }
            if (failed)
            {
                Runtime.Warn("Some of the module's types or methods could not be read for the own-call scan; entry-point walks are marked cut.");
                fields.Incomplete();
            }
            return (types, failed);
        }
        catch (Exception ex)
        {
            Runtime.Warn("Could not list the module's types for the own-call scan: {0}", ex.Message);
            fields.Incomplete();
            return ([], true);
        }
    }

    // A generic instance or specialized nested type as its definition, whose key is the same and costs no arguments.
    private static ITypeReference? Definition(ITypeReference? type) => type switch
    {
        IGenericTypeInstanceReference g => g.GenericType,
        ISpecializedNestedTypeReference s => s.UnspecializedVersion,
        _ => type,
    };

    // The module's entry point, read without resolving it; null for a library or an unreadable reference.
    private OwnMethod? EntryPoint()
    {
        try
        {
            return assembly.Module.EntryPoint is { } ep && ep != Dummy.MethodReference
                ? OwnMethod.Of(AssemblyAnalyzer.TypeName(ep.ContainingType), ep.Name.Value)
                : null;
        }
        catch (Exception ex)
        {
            Runtime.Warn("Could not read the module's entry point: {0}", ex.Message);
            return null;
        }
    }

    private static (IReadOnlyList<ApiCallFinding> Findings, string? Skip) Skip(string qualifier, string reason)
    {
        Runtime.Warn("Skipping method {0}: {1}", qualifier, reason);
        return (Array.Empty<ApiCallFinding>(), $"{qualifier}: {reason}");
    }

    // Maps a CCI operation to the referenced method, its call kind, and the CalledApi string, or null if the
    // operation is not a capability-bearing call site. Value casts follow CCIProvider/CodeProvider.cs. Internal so
    // AssemblyMembers names a method's calls exactly as findings do (MCP task S3).
    internal static (IMethodReference Method, ApiCallKind Kind, string Api)? Callee(IOperation op) =>
        op.OperationCode switch
        {
            OperationCode.Call or OperationCode.Callvirt when op.Value is IMethodReference m =>
                (m, ApiCallKind.Call, CalledApi(m)),
            OperationCode.Newobj when op.Value is IMethodReference ctor =>
                (ctor, ApiCallKind.Construct, $"{AssemblyAnalyzer.TypeName(ctor.ContainingType)}..ctor"),
            OperationCode.Ldftn or OperationCode.Ldvirtftn when op.Value is IMethodReference m =>
                (m, ApiCallKind.MethodPointerLoad, CalledApi(m)),
            _ => null,
        };

    // The capability of the most-specific capabilities.cm entry matching the callee, or null when nothing
    // matches or the matching entry is not a sink. Safe/Unspecified/Unanalyzed are honoured by the map but have
    // no finding-level effect yet — they exist for the reachability walk (ADR 0019).
    private static Capability? Match(IMethodReference callee) =>
        CapabilityMap.Default.Classify(ClassificationKey(callee)) is
            { Class: CapabilityClass.Capability, Capability: { } capability }
            ? capability
            : null;

    // The map's key for a callee: the DECLARING TYPE's classification key plus the verbatim method name.
    //
    // Built from the TYPE, never from the method reference — this is a hard requirement, not a style choice.
    // CciNames.Of(IMethodReference) eagerly renders the parameter list, which drives CCI's signature parser into
    // GetTypeReference, whose unhandled TypedReference case calls Debug.Fail — Environment.FailFast, an
    // UNCATCHABLE process kill reachable from plain `unsafe` C# in any hostile package (ADR 0021). Keying on the
    // method identity would newly expose that path on every callee of every scanned assembly. A classification
    // key is signature-free by design, so the parameters are pointless work as well as fatal.
    //
    // Composed through MethodIdentity rather than by string concatenation so the single formatter stays in
    // charge of the separator and of degrading an unreadable name to CanonicalName.UnknownPart — an empty
    // method name must never render as a bare trailing dot.
    private static string ClassificationKey(IMethodReference callee) =>
        CanonicalName.ClassificationKey(
            new MethodIdentity(CciNames.Of(callee.ContainingType), callee.Name?.Value ?? string.Empty, 0, []));

    // Whether a declaring type is CONSTRUCTED ON AN ELEMENT TYPE — an array, a pointer or a managed (by-ref)
    // pointer — in which case it must not be PREFIX-matched against a type name at all.
    //
    // NO LONGER ON THE LIVE PATH, AND DELIBERATELY RETAINED. Match consults the capabilities.cm map, which is
    // structurally immune to this false positive (see the last paragraph below), so nothing in this file calls
    // this predicate any more. It stays because the hazard is a property of PREFIX matching over
    // AssemblyAnalyzer.TypeName, not of the old catalog: any future seam that prefix-matches a rendered type
    // name needs exactly this exclusion, and the tests that pin the hazard (ElementTypeConstructionExclusionTests,
    // MultiDimensionalArrayCallSiteGapTests) assert against it directly. Measured to fire ZERO times over the
    // 144,192 call sites of the phase-2 corpus, so removing it from Match cost no finding.
    //
    // AssemblyAnalyzer.TypeName renders all three as elementTypeName + a suffix ("[]", "[,]", "*", "&"), so the
    // element type's full name survives as a PREFIX of the rendering and every catalog entry naming that element
    // type matches spuriously: "System.Diagnostics.Process[,]".StartsWith("System.Diagnostics.Process") is true,
    // so an array-element read would be reported as ProcessExecution. An array of Process is not a Process.
    //
    // EXCLUDE, DO NOT UNWRAP. The only methods declared on these types are the runtime-provided array accessors
    // (Get/Set/Address/.ctor) plus inherited System.Array members; none of them is capability-relevant, and
    // matching the ELEMENT type instead would reinstate exactly the false positive this removes.
    //
    // Generic instances are deliberately NOT excluded and must keep working: List<Process> renders as
    // System.Collections.Generic.List<System.Diagnostics.Process>, whose prefix is the CONTAINER, so the
    // catalogued name can only appear inside the "<...>" argument list where StartsWith cannot reach it (pinned
    // by CapabilityMatcherSeamTests).
    //
    // Unreachable through CCI today — it rewrites multi-dimensional array accessors to synthetic Array_* opcodes
    // whose operand is an IArrayTypeReference rather than an IMethodReference, so Callee never sees them
    // (MultiDimensionalArrayCallSiteGapTests). This is a guard for any future reader or call-site seam that does
    // surface them; measured at 4 real false positives on the fixture assembly with a reader that does
    // (docs/agent/measurements/ilspy-provider-spike.md §C.3).
    //
    // IModifiedTypeReference is deliberately NOT unwrapped, so a modifier-wrapped construction
    // (modopt(...) Process[,]) is not excluded here. We found no reachable case to exercise such an unwrap
    // against: the custom modifiers CCI surfaces sit in signature positions, not on a method reference's
    // ContainingType, and CciNames.TypeName's own comment records modified types as unreachable in the corpus
    // measured. Should a modifier ever reach a ContainingType, what this needs is a depth-bounded unwrap here
    // mirroring CciNames.Definition.
    //
    // The capabilities.cm map path needs no equivalent guard, which is why Match no longer calls this: the map
    // keys on CanonicalName.ClassificationKey(MethodIdentity), and CciNames.Of degrades every non-named CCI
    // reference (array, pointer, managed pointer, function pointer) to TypeIdentity.Unknown — CciNames.Walk only
    // accumulates INamedTypeReference links — so such a declaring type renders as "<unknown>" and carries no
    // element-type name to match on at all. Do not add an equivalent guard to the map path.
    /// <summary>
    /// Whether <paramref name="type"/> is an array, pointer or managed-pointer construction, per the exclusion
    /// described above. Internal rather than private solely so that exclusion can be asserted directly: CCI does
    /// not route such a declaring type to a call site, so no fixture assembly can reach this predicate through a
    /// scan, and a test that goes through an assembly cannot tell the three arms apart.
    /// </summary>
    internal static bool IsElementTypeConstruction(ITypeReference? type) =>
        type is IArrayTypeReference or IPointerTypeReference or IManagedPointerTypeReference;

    private static string CalledApi(IMethodReference callee) => $"{AssemblyAnalyzer.TypeName(callee.ContainingType)}.{callee.Name.Value}";
    #endregion

    #region Fields
    /// <summary>The most distinct own calls one report keeps (task S7); past it, <see cref="CapabilityReport.OwnCallsCut"/>.</summary>
    public const int MaxOwnCalls = 100_000;

    private const string UnmanagedCallersOnlyAttribute = "System.Runtime.InteropServices.UnmanagedCallersOnlyAttribute";
    private const string EntryPointArgument = "EntryPoint";
    private const string ManagedExportModule = "<managed>";
    private const string TypeInitializer = ".cctor";
    private const string StateMachineStep = "MoveNext";

    /// <summary>The type key of a virtual edge through a slot outside the assembly: resolved by the callee's name alone.</summary>
    public const string ExternalSlot = "<external>";
    #endregion

    #region Types
    // The own calls of the scan (task S7): every call site, constructor use or method-pointer load whose callee's declaring
    // type is an own type, and the type initializer a static member use or construction of an own type can run. Names
    // only, never a resolution (the same reason as ClassificationKey). A failure at one operation drops that edge only.
    // One own type's key, the keys of its base types and the names of its virtual methods.
    private sealed record OwnType(string Key, HashSet<string> Bases, HashSet<string> Virtuals);

    private sealed class OwnCalls(Dictionary<string, OwnType> own)
    {
        #region Properties
        // A direct edge only to a method the scan saw a body for: a type initializer or MoveNext the edges assume may not
        // exist. A virtual edge stays whatever its slot: an abstract or interface method has no body, and the walk resolves
        // it by name to the bodies that do.
        public IEnumerable<OwnCall> All => calls.Where(c => c.Virtual || defined.Contains(c.Callee));

        public bool Cut { get; private set; }

        // Methods whose bodies could not be read: a walk that reaches one has not seen everything it reaches.
        public IReadOnlySet<OwnMethod> Unread => unread;
        #endregion

        #region Methods
        public void Define(OwnMethod method) => defined.Add(method);

        public void Unreadable(OwnMethod method)
        {
            defined.Add(method);
            unread.Add(method);
        }

        public void Add(OwnMethod caller, IOperation op)
        {
            if (own.Count == 0)
                return;
            try
            {
                switch (op.OperationCode)
                {
                    case OperationCode.Call or OperationCode.Callvirt or OperationCode.Newobj or OperationCode.Ldftn or OperationCode.Ldvirtftn when op.Value is IMethodReference m:
                        var isVirtual = op.OperationCode is OperationCode.Callvirt or OperationCode.Ldvirtftn;
                        if (Own(m.ContainingType) is { } type)
                        {
                            // Direct to the method named (C# calls non-virtual instance methods with callvirt too), and,
                            // for a virtual call, to every own virtual method of the name.
                            Edge(caller, new OwnMethod(type, m.Name.Value), false);
                            if (isVirtual)
                                Edge(caller, new OwnMethod(type, m.Name.Value), true);
                            Edge(caller, new OwnMethod(type, TypeInitializer), false);
                            if (op.OperationCode == OperationCode.Newobj)
                                Constructed(caller, type);
                        }
                        // A virtual call through a BCL slot (IDisposable.Dispose, object.ToString, …) can land on an own
                        // override of the name: the walk resolves the name, the declaring type does not matter (review C2).
                        else if (isVirtual)
                            Edge(caller, new OwnMethod(ExternalSlot, m.Name.Value), true);
                        break;
                    case OperationCode.Ldsfld or OperationCode.Ldsflda or OperationCode.Stsfld when op.Value is IFieldReference f:
                        if (Own(f.ContainingType) is { } owner)
                            Edge(caller, new OwnMethod(owner, TypeInitializer), false);
                        break;
                    // An async or iterator method only fills its state machine's fields and hands it to the runtime, which
                    // calls MoveNext: a write to an own type's field, or its construction, reaches that type's MoveNext.
                    case OperationCode.Stfld or OperationCode.Ldflda when op.Value is IFieldReference f:
                        if (Own(f.ContainingType) is { } machine)
                            Edge(caller, new OwnMethod(machine, StateMachineStep), false);
                        break;
                    // A value of an own type made without newobj (a boxed or zeroed struct) can be handed to the BCL too.
                    case OperationCode.Box or OperationCode.Initobj when op.Value is ITypeReference t:
                        if (Own(t) is { } value)
                        {
                            Edge(caller, new OwnMethod(value, TypeInitializer), false);
                            Constructed(caller, value);
                        }
                        break;
                }
            }
            catch (Exception ex)
            {
                Runtime.Warn("Skipping an own-call edge in {0}.{1}: {2}", caller.Type, caller.Method, ex.Message);
            }
        }

        // A constructed own object: the runtime may run its state machine step, and the runtime or the BCL any virtual
        // method of its type or its own base types (ToString in Console.WriteLine, Equals in a dictionary, a finalizer):
        // an edge to each, kept only where there is a body (review round 2, C2).
        private void Constructed(OwnMethod caller, string type)
        {
            if (Cut)
                return;
            // Before the memo: a type first met as another's base still gets its own state machine step (round 5, S2).
            Edge(caller, new OwnMethod(type, StateMachineStep), false);
            // Once per (caller, type): a body of many construction sites costs one expansion (review round 3, W1).
            if (!constructed.Add((caller, type)))
                return;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            // Every type of the chain is memoized for the caller, not just the one constructed: a base shared by many
            // derived types is expanded once per caller (review round 4, W1). No depth bound (review round 5, C1): a bound
            // would hide a deep root base's overrides, and the memo already expands each type at most once per caller. A
            // type marked expanded had its whole chain expanded with it, so stopping at a marked type loses nothing.
            for (var next = new Queue<string>([type]); next.Count > 0;)
                if (own.TryGetValue(next.Dequeue(), out var t) && seen.Add(t.Key) && (t.Key == type || constructed.Add((caller, t.Key))))
                {
                    foreach (var name in t.Virtuals)
                        Edge(caller, new OwnMethod(t.Key, name), false);
                    foreach (var b in t.Bases)
                        next.Enqueue(b);
                }
        }

        // The own set's own instance of the type's key, so a hundred thousand edges share one string per type.
        private string? Own(ITypeReference? type) =>
            Definition(type) is { } definition && definition != Dummy.TypeReference
                && own.TryGetValue(OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(definition)), out var t) ? t.Key : null;

        // The own methods the walk may land a virtual call on.
        public IReadOnlySet<OwnMethod> VirtualMethods() =>
            own.Values.SelectMany(t => t.Virtuals.Select(name => new OwnMethod(t.Key, name))).ToHashSet();

        private void Edge(OwnMethod caller, OwnMethod callee, bool isVirtual)
        {
            if (caller == callee || Cut)
                return;
            if (calls.Count >= MaxOwnCalls)
                Cut = !calls.Contains(new OwnCall(caller, callee, isVirtual));
            else
                calls.Add(new OwnCall(caller, callee, isVirtual));
        }
        #endregion

        #region Fields
        private readonly HashSet<OwnCall> calls = [];
        private readonly HashSet<OwnMethod> defined = [];
        private readonly HashSet<OwnMethod> unread = [];
        private readonly HashSet<(OwnMethod Caller, string Type)> constructed = [];
        #endregion
    }
    #endregion
}
