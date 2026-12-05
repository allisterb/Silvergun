namespace Silvergun.CodeAnalysis.IL;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Categories of sensitive behaviour a piece of CIL can exhibit.
/// <para>
/// <b>Append-only.</b> New values go at the end and existing ones are never reordered or renamed: the ordinals
/// are load-bearing wherever a value is compared or persisted numerically, and a mid-enum insertion has bitten us
/// before (ADR 0019 decision 5). JSON is written by name, so appending is safe.
/// </para>
/// </summary>
public enum Capability
{
    FileSystem, Network, ProcessExecution, Registry, EnvironmentProbe,
    DynamicCodeLoading, NativeInterop, Cryptography, ReflectionInvocation,
    UnsafeMemory, RuntimeControl
}

/// <summary>
/// One sensitive-API catalog entry. <paramref name="TypePrefix"/> matches the callee's containing
/// type full name (<c>Namespace.TypeName</c>) by ordinal <see cref="string.StartsWith(string, StringComparison)"/>;
/// <paramref name="Method"/> (when non-null) matches the callee method name exactly (property getters
/// appear as <c>get_X</c>).
/// </summary>
public sealed record SensitiveApi(Capability Capability, string TypePrefix, string? Method = null);

/// <summary>
/// How the sensitive API was referenced. The first three are bytecode call sites; the last two are metadata
/// seams with no call instruction at all — <see cref="NativeImport"/> is a <c>[DllImport]</c>/pinvokeimpl
/// declaration (managed code calling <em>out</em> to native), <see cref="NativeExport"/> an
/// <c>[UnmanagedCallersOnly]</c> method (native code calling <em>into</em> the assembly).
/// <para><b>Append-only</b>, for the same reason as <see cref="Capability"/>.</para>
/// </summary>
public enum ApiCallKind { Call, Construct, MethodPointerLoad, NativeImport, NativeExport }

/// <summary>One detected sensitive-API call. Carries only strings/enums — no Analysis.Net types (ADR 0001/0002).</summary>
public sealed record ApiCallFinding(
    Capability Capability,
    ApiCallKind Kind,       // how the callee was referenced (call / newobj / ldftn)
    string CallerType,      // full name of the type containing the calling method
    string CallerMethod,    // calling method name
    string CalledApi);      // "Namespace.TypeName.MethodName" of the callee (TypeName + "..ctor" for Construct;
                            // "module!entryPoint" native target for NativeImport;
                            // "<managed>!entryPoint" exported entry point for NativeExport, where "<managed>" is a
                            // literal marker — the owning method is not repeated, it is already in CallerMethod)

/// <summary>
/// One of an assembly's own methods, keyed as findings key their callers: the declaring type's name, cut at its first
/// <c>&lt;</c> or <c>`</c> (<see cref="Of"/>), and the method's name. Overloads, and a generic type's instantiations, share
/// a key: a walk over these keys reaches at least what the IL does (task S7).
/// </summary>
public sealed record OwnMethod(string Type, string Method)
{
    #region Methods
    /// <summary>The key of <paramref name="method"/> on a type rendered as <paramref name="type"/>.</summary>
    public static OwnMethod Of(string type, string method) => new(TypeKey(type), method);

    /// <summary><paramref name="type"/> without its generic arguments or arity.</summary>
    public static string TypeKey(string type) => type.IndexOfAny(['<', '`']) is var i and >= 0 ? type[..i] : type;
    #endregion
}

/// <summary>
/// A call, constructor use or method-pointer load from one own method to another; a static member use that runs a type
/// initializer (<c>.cctor</c>); or a construction or field write of an own type that hands it to the runtime as an async or
/// iterator state machine (its <c>MoveNext</c>). Only to methods the assembly defines. <paramref name="Virtual"/>: a
/// <c>callvirt</c> or <c>ldvirtftn</c>, which can land on any own override of the name.
/// </summary>
public sealed record OwnCall(OwnMethod Caller, OwnMethod Callee, bool Virtual);

/// <summary>A serializable capability report for a single analyzed assembly.</summary>
public sealed record CapabilityReport(
    string AssemblyName,
    string AssemblyPath,
    DateTimeOffset AnalyzedAt,
    IReadOnlyList<ApiCallFinding> Findings,
    int MethodsTotal,
    int MethodsAnalyzed,
    int MethodsSkipped,
    IReadOnlyList<string> SkippedMethods)   // "TypeName.MethodName: <reason>"
{
    #region Properties
    /// <summary>The module's entry point (<c>Main</c>), or null for a library (task S7).</summary>
    [JsonIgnore]
    public OwnMethod? EntryPoint { get; init; }

    /// <summary>The distinct calls between the assembly's own methods, at most <see cref="CapabilityAnalysis.MaxOwnCalls"/> (task S7).</summary>
    [JsonIgnore]
    public IReadOnlyList<OwnCall> OwnCalls { get; init; } = [];

    /// <summary>More own calls existed than <see cref="OwnCalls"/> holds, or an own-type list could not be read.</summary>
    [JsonIgnore]
    public bool OwnCallsCut { get; init; }

    /// <summary>Own methods whose bodies could not be read (they are among <see cref="SkippedMethods"/>), task S7.</summary>
    [JsonIgnore]
    public IReadOnlySet<OwnMethod> UnreadMethods { get; init; } = new HashSet<OwnMethod>();

    /// <summary>Own methods flagged virtual: the only ones a virtual call can land on (task S7). Null: not recorded, so any.</summary>
    [JsonIgnore]
    public IReadOnlySet<OwnMethod>? VirtualMethods { get; init; }

    /// <summary>Each own static field that is not a literal, with its value as the IL fixes it or why it does not (task S8).</summary>
    [JsonIgnore]
    public IReadOnlyDictionary<OwnField, StaticFieldValue> StaticFields { get; init; } = new Dictionary<OwnField, StaticFieldValue>();

    /// <summary>The branches on own static fields, at most <see cref="StaticFieldScan.MaxGuards"/> (task S8).</summary>
    [JsonIgnore]
    public IReadOnlyList<FieldGuard> Guards { get; init; } = [];

    /// <summary>More guards existed than <see cref="Guards"/> holds.</summary>
    [JsonIgnore]
    public bool GuardsCut { get; init; }

    /// <summary>The own type keys whose initializer runs code (<see cref="StaticFieldScan.BusyInitializers"/>, task S8).</summary>
    [JsonIgnore]
    public IReadOnlySet<string> BusyInitializers { get; init; } = new HashSet<string>();
    #endregion

    #region Methods
    /// <summary>Serializes this report to indented JSON with enums written as their names.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, jsonOptions);

    /// <summary>
    /// Deserializes a <see cref="CapabilityReport"/> from JSON produced by <see cref="ToJson"/>.
    /// Returns <c>null</c> for <c>null</c> input; malformed JSON throws.
    /// </summary>
    public static CapabilityReport? FromJson(string json) =>
        json is null ? null : JsonSerializer.Deserialize<CapabilityReport>(json, jsonOptions);
    #endregion

    #region Fields
    private static readonly JsonSerializerOptions jsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };
    #endregion
}
