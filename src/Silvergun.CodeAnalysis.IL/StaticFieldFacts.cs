namespace Silvergun.CodeAnalysis.IL;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;

using Microsoft.Cci;

/// <summary>One of an assembly's own static fields, keyed as <see cref="OwnMethod"/> keys methods (task S8).</summary>
public sealed record OwnField(string Type, string Name)
{
    #region Methods
    /// <summary>The key of <paramref name="field"/>: its declaring type's definition, never its generic arguments (review W3).</summary>
    public static OwnField Of(IFieldReference field) => new(OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(StaticFieldScan.Definition(field.ContainingType)!)), field.Name.Value);
    #endregion
}

/// <summary>
/// Why a static field's value is or is not fixed by the IL (task S8). The first two are known values.
/// <para><b>Append-only</b>, for the same reason as <see cref="Capability"/>.</para>
/// </summary>
public enum FieldValueBasis
{
    /// <summary>Readonly and never written: the type's default.</summary>
    NeverWritten,

    /// <summary>Readonly, and every write is an unconditional store of the same constant in its own type initializer.</summary>
    ConstantInTypeInitializer,

    /// <summary>Written by a method other than its own type initializer.</summary>
    Written,

    /// <summary>
    /// A write stores a value that is not a constant, a constant that does not fit the field, or is conditional or protected;
    /// or two writes store different constants.
    /// </summary>
    NotConstant,

    /// <summary>Not readonly: any code that can reach it may change it.</summary>
    NotReadonly,

    /// <summary>Its address is taken (<c>ldsflda</c>), so it can be written through a reference.</summary>
    AddressTaken,

    /// <summary>A method body or a type of the assembly could not be read, so a write may be unseen.</summary>
    Unread,

    /// <summary>More writes than <see cref="StaticFieldScan.MaxWrites"/>.</summary>
    TooManyWrites,

    /// <summary>Another field or type shares its key (a generic namesake, a duplicate name), so its writes cannot be told apart.</summary>
    Ambiguous,

    /// <summary>Its initial value is data in the file (an RVA field), not a store.</summary>
    MappedData
}

/// <summary>
/// A static field's value as the IL fixes it, or why it does not (task S8). <see cref="Value"/> is the value as text (a
/// string's own text when <see cref="IsString"/>, which is package text); <see cref="Truthy"/> is what a <c>brtrue</c> on
/// it sees (null when that is not defined, as for a struct). <see cref="UnlessReflection"/>: the assembly can use reflection,
/// which can write a readonly static.
/// </summary>
public sealed record StaticFieldValue(FieldValueBasis Basis, string? Value = null, bool? Truthy = null, bool IsString = false)
{
    #region Properties
    /// <summary>The value is fixed by the IL.</summary>
    public bool Known => Basis is FieldValueBasis.NeverWritten or FieldValueBasis.ConstantInTypeInitializer;

    public bool UnlessReflection { get; init; }
    #endregion
}

/// <summary>
/// A conditional branch on one of the assembly's own static fields (task S8): <c>ldsfld F</c> then <c>brtrue</c> or
/// <c>brfalse</c>, also through <c>ldc.i4.0; ceq</c> or a store to a local and its load. <see cref="ReturnsWhenTrue"/>: the
/// method returns at once, with no call on the way, when the field is true (non-zero, non-null), or when it is false; null
/// when neither path or both paths do.
/// </summary>
public sealed record FieldGuard(OwnMethod Method, OwnField Field, uint Offset, bool? ReturnsWhenTrue)
{
    #region Properties
    /// <summary>
    /// Nothing runs before the guard in its method: only constants, locals, arguments and pops come before it, and no branch
    /// lands before it (review C4).
    /// </summary>
    public bool AtEntry { get; init; }
    #endregion
}

/// <summary>
/// Scans an assembly's static field declarations, writes and branches (task S8): fed by the capability pass a type and a
/// body at a time, or whole by <see cref="Of"/>. Names only, never a resolution. One failed read makes every value unknown.
/// Unsound shapes read as unknown, never as a value (review round 1, C1-C5).
/// </summary>
public sealed class StaticFieldScan
{
    #region Properties
    /// <summary>The guards found, at most <see cref="MaxGuards"/>.</summary>
    public IReadOnlyList<FieldGuard> Guards => guards;

    /// <summary>More guards existed than <see cref="Guards"/> holds.</summary>
    public bool GuardsCut { get; private set; }

    /// <summary>
    /// The type keys whose initializer runs code: anything beyond constants stored into its own fields. Using such a type can
    /// run code before the guard on it is read (review C4).
    /// </summary>
    public IReadOnlySet<string> BusyInitializers => busy;
    #endregion

    #region Methods
    /// <summary>
    /// The whole scan of <paramref name="assembly"/>, or null when it has more than <paramref name="maxMethods"/> methods or
    /// the scan takes longer than <paramref name="budget"/> (default <see cref="ScanBudget"/>). Never throws.
    /// </summary>
    public static StaticFieldScan? Of(AssemblyAnalyzer assembly, int maxMethods = MaxScanMethods, TimeSpan? budget = null)
    {
        var scan = new StaticFieldScan();
        var clock = Stopwatch.StartNew();
        try
        {
            if (assembly.Methods.Take(maxMethods + 1).Count() > maxMethods)
                return null;
            foreach (var type in assembly.Module.GetAllTypes())
                scan.Declare(type);
            foreach (var method in assembly.Methods)
            {
                if (clock.Elapsed > (budget ?? ScanBudget))
                    return null;
                var read = AssemblyAnalyzer.TryReadBody(method);
                if (read.IsMissing)
                    continue;
                try
                {
                    if (read.Body is null)
                        scan.Incomplete();
                    else
                        scan.Method(OwnMethod.Of(AssemblyAnalyzer.TypeName(method.ContainingTypeDefinition), method.Name.Value), [.. read.Body.Operations],
                            read.Body.OperationExceptionInformation.Any());
                }
                catch (Exception)
                {
                    scan.Incomplete();
                }
            }
        }
        catch (Exception)
        {
            scan.Incomplete();
        }
        return scan;
    }

    /// <summary>Declares <paramref name="type"/>'s static fields that are not literals. A failed read makes the scan incomplete.</summary>
    public void Declare(ITypeDefinition type)
    {
        try
        {
            var key = OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(type));
            // A key two types share (a generic namesake) cannot tell their fields' writes, or their initializers, apart (C1).
            if (!typeKeys.Add(key))
                ambiguousTypes.Add(key);
            foreach (var f in type.Fields)
            {
                if (!f.IsStatic || f.IsCompileTimeConstant)
                    continue;
                var field = new OwnField(key, f.Name.Value);
                if (fields.ContainsKey(field))
                    ambiguousFields.Add(field);
                fields[field] = new Declared(f.IsReadOnly, f.IsMapped, Default(f.Type), Code(f.Type), IsReference(f.Type));
            }
        }
        catch (Exception)
        {
            Incomplete();
        }
    }

    /// <summary>A body could not be read, or a type's fields: a write may be unseen.</summary>
    public void Incomplete() => incomplete = true;

    /// <summary>
    /// Records <paramref name="method"/>'s writes to own static fields and its guards. <paramref name="handlers"/>: the body
    /// has exception handlers. Never throws.
    /// </summary>
    public void Method(OwnMethod method, IReadOnlyList<IOperation> ops, bool handlers = false)
    {
        try
        {
            var joins = Joins(ops);
            var initializer = method.Method == TypeInitializer;
            Dictionary<uint, int>? offsets = null;
            // Before the first branch, and with no branch landing at or before it: straight-line code from the method's start.
            var straightUntil = StraightPrefix(ops, joins);
            for (var i = 0; i < ops.Count; i++)
            {
                var code = ops[i].OperationCode;
                if (initializer && !Quiet(ops[i], method.Type))
                    busy.Add(method.Type);
                // A write or an address counts by key alone, even through a reference the runtime binds back to this module (a
                // TypeRef scoped to the module itself): over-matching only makes a value unknown. A read must be the module's own
                // type to be a guard (review round 2, NC1).
                if (code is not (OperationCode.Ldsfld or OperationCode.Stsfld or OperationCode.Ldsflda) || ops[i].Value is not IFieldReference reference
                    || KeyOf(reference) is not { } field || (code == OperationCode.Ldsfld && !IsOwn(reference)))
                    continue;
                if (code == OperationCode.Ldsflda)
                    addressTaken.Add(field);
                else if (code == OperationCode.Stsfld)
                    Write(field, method, i > 0 ? Constant(ops[i - 1]) : null, unconditional: !handlers && i < straightUntil);
                else if (Guard(method, field, ops, i, offsets ??= Offsets(ops)) is { } guard)
                {
                    if (guards.Count < MaxGuards)
                        guards.Add(guard with { AtEntry = i < straightUntil && ops.Take(i).All(op => Harmless(op.OperationCode)) });
                    else
                        GuardsCut = true;
                }
            }
        }
        catch (Exception ex)
        {
            Runtime.Warn("Skipping the static-field scan of {0}.{1}: {2}", method.Type, method.Method, ex.Message);
            Incomplete();
        }
    }

    /// <summary>
    /// Every declared field's value. <paramref name="reflection"/>: the assembly can use reflection, so each known value is
    /// marked <see cref="StaticFieldValue.UnlessReflection"/>.
    /// </summary>
    public IReadOnlyDictionary<OwnField, StaticFieldValue> Values(bool reflection) =>
        fields.ToDictionary(f => f.Key, f => Value(f.Key, f.Value) is var v && v.Known ? v with { UnlessReflection = reflection } : v);

    /// <summary>A generic instance or specialized nested type as its definition, whose key is the same and costs no arguments.</summary>
    internal static ITypeReference? Definition(ITypeReference? type) => type switch
    {
        IGenericTypeInstanceReference g => g.GenericType,
        ISpecializedNestedTypeReference s => s.UnspecializedVersion,
        _ => type,
    };

    /// <summary>
    /// <paramref name="reference"/>'s declaring type is defined in the module being read, not a reference to another
    /// assembly's type of the same name (review C1). Never throws.
    /// </summary>
    public static bool IsOwn(IFieldReference reference)
    {
        try
        {
            return Definition(reference.ContainingType) is ITypeDefinition definition && definition != Dummy.TypeDefinition;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // The key of `reference` when a declared field has it, wherever the reference points; null otherwise.
    private OwnField? KeyOf(IFieldReference reference) => OwnField.Of(reference) is var field && fields.ContainsKey(field) ? field : null;

    private StaticFieldValue Value(OwnField field, Declared declared)
    {
        if (incomplete)
            return new(FieldValueBasis.Unread);
        if (ambiguousTypes.Contains(field.Type) || ambiguousFields.Contains(field))
            return new(FieldValueBasis.Ambiguous);
        var w = writes.GetValueOrDefault(field);
        if (w is { Count: > MaxWrites })
            return new(FieldValueBasis.TooManyWrites);
        if (!declared.ReadOnly)
            return new(FieldValueBasis.NotReadonly);
        if (declared.Mapped)
            return new(FieldValueBasis.MappedData);
        if (addressTaken.Contains(field))
            return new(FieldValueBasis.AddressTaken);
        if (w is null)
            return declared.Default ?? new(FieldValueBasis.NotConstant);
        var initializer = new OwnMethod(field.Type, TypeInitializer);
        if (w.Any(x => x.Writer != initializer))
            return new(FieldValueBasis.Written);
        // Every write unconditional and of one constant that fits the field (C2, C5).
        return w.All(x => x.Unconditional) && w.Select(x => Typed(x.Value, declared)).Distinct().ToList() is [{ } only]
            ? only
            : new(FieldValueBasis.NotConstant);
    }

    private void Write(OwnField field, OwnMethod writer, Loaded? value, bool unconditional)
    {
        if (!writes.TryGetValue(field, out var list))
            writes[field] = list = [];
        // One past the cap says "too many"; no more are kept.
        if (list.Count <= MaxWrites)
            list.Add((writer, value, unconditional));
    }

    // The guard at `ops[i]` (an ldsfld), or null when the load does not feed a conditional branch straight away.
    private static FieldGuard? Guard(OwnMethod method, OwnField field, IReadOnlyList<IOperation> ops, int i, Dictionary<uint, int> offsets)
    {
        var j = i + 1;
        var inverted = false;
        if (j + 1 < ops.Count && ops[j].OperationCode == OperationCode.Ldc_I4_0 && ops[j + 1].OperationCode == OperationCode.Ceq)
        {
            inverted = true;
            j += 2;
        }
        // A debug build stores the condition and loads it back.
        if (j + 1 < ops.Count && LocalOf(ops[j], stores: true) is { } stored && LocalOf(ops[j + 1], stores: false) is { } loaded && ReferenceEquals(stored, loaded))
            j += 2;
        if (j >= ops.Count || ops[j].Value is not uint target)
            return null;
        bool jumpsWhenTrue;
        switch (ops[j].OperationCode)
        {
            case OperationCode.Brtrue or OperationCode.Brtrue_S:
                jumpsWhenTrue = !inverted;
                break;
            case OperationCode.Brfalse or OperationCode.Brfalse_S:
                jumpsWhenTrue = inverted;
                break;
            default:
                return null;
        }
        var jumpReturns = Returns(ops, offsets, target);
        var nextReturns = j + 1 < ops.Count && Returns(ops, offsets, ops[j + 1].Offset);
        bool? returnsWhenTrue = jumpReturns == nextReturns ? null : jumpReturns ? jumpsWhenTrue : !jumpsWhenTrue;
        return new FieldGuard(method, field, ops[i].Offset, returnsWhenTrue);
    }

    // Whether the code from `offset` returns with no call, store to a field or other effect: constants, locals, arguments, pops
    // and unconditional branches only, within a few steps.
    private static bool Returns(IReadOnlyList<IOperation> ops, Dictionary<uint, int> offsets, uint offset)
    {
        for (var step = 0; step < MaxReturnSteps && offsets.TryGetValue(offset, out var k); step++)
        {
            var op = ops[k];
            switch (op.OperationCode)
            {
                case OperationCode.Ret:
                    return true;
                case OperationCode.Br or OperationCode.Br_S when op.Value is uint target:
                    offset = target;
                    continue;
                case var code when Harmless(code):
                    if (k + 1 >= ops.Count)
                        return false;
                    offset = ops[k + 1].Offset;
                    continue;
                default:
                    return false;
            }
        }
        return false;
    }

    // An operation with no effect beyond the stack, locals and arguments.
    private static bool Harmless(OperationCode code) => code is OperationCode.Nop or OperationCode.Ldnull or OperationCode.Ldstr or OperationCode.Pop or OperationCode.Dup
        or OperationCode.Ldc_I4 or OperationCode.Ldc_I4_S or OperationCode.Ldc_I4_M1 or OperationCode.Ldc_I4_0 or OperationCode.Ldc_I4_1
        or OperationCode.Ldc_I4_2 or OperationCode.Ldc_I4_3 or OperationCode.Ldc_I4_4 or OperationCode.Ldc_I4_5 or OperationCode.Ldc_I4_6
        or OperationCode.Ldc_I4_7 or OperationCode.Ldc_I4_8 or OperationCode.Ldc_I8 or OperationCode.Ldc_R4 or OperationCode.Ldc_R8
        or OperationCode.Ldloc or OperationCode.Ldloc_S or OperationCode.Ldloc_0 or OperationCode.Ldloc_1 or OperationCode.Ldloc_2 or OperationCode.Ldloc_3
        or OperationCode.Stloc or OperationCode.Stloc_S or OperationCode.Stloc_0 or OperationCode.Stloc_1 or OperationCode.Stloc_2 or OperationCode.Stloc_3
        or OperationCode.Ldarg or OperationCode.Ldarg_S or OperationCode.Ldarg_0 or OperationCode.Ldarg_1 or OperationCode.Ldarg_2 or OperationCode.Ldarg_3;

    // A type initializer's operation that runs no code: a constant, a store into the type's own static field, a return.
    private static bool Quiet(IOperation op, string type) => op.OperationCode switch
    {
        OperationCode.Ret or OperationCode.Nop or OperationCode.Ldnull or OperationCode.Ldstr or OperationCode.Dup or OperationCode.Pop => true,
        OperationCode.Stsfld => op.Value is IFieldReference f && Definition(f.ContainingType) is ITypeDefinition d && OwnMethod.TypeKey(AssemblyAnalyzer.TypeName(d)) == type,
        var code => Harmless(code) && code is not (OperationCode.Ldarg or OperationCode.Ldarg_S or OperationCode.Ldarg_0 or OperationCode.Ldarg_1 or OperationCode.Ldarg_2 or OperationCode.Ldarg_3),
    };

    // The index of the first operation that is not on the straight line from the start: the first branch (any operation with
    // a target), or the first one a branch lands on.
    private static int StraightPrefix(IReadOnlyList<IOperation> ops, HashSet<uint> joins)
    {
        for (var k = 0; k < ops.Count; k++)
            if (ops[k].Value is uint or uint[] || joins.Contains(ops[k].Offset) || ops[k].OperationCode is OperationCode.Throw or OperationCode.Rethrow or OperationCode.Ret)
                return k;
        return ops.Count;
    }

    private static Dictionary<uint, int> Offsets(IReadOnlyList<IOperation> ops)
    {
        var offsets = new Dictionary<uint, int>(ops.Count);
        for (var k = 0; k < ops.Count; k++)
            offsets.TryAdd(ops[k].Offset, k);
        return offsets;
    }

    // Branch and switch targets.
    private static HashSet<uint> Joins(IReadOnlyList<IOperation> ops)
    {
        var joins = new HashSet<uint>();
        foreach (var op in ops)
            if (op.Value is uint target)
                joins.Add(target);
            else if (op.Value is uint[] cases)
                joins.UnionWith(cases);
        return joins;
    }

    private static object? LocalOf(IOperation op, bool stores) => op.OperationCode switch
    {
        OperationCode.Stloc or OperationCode.Stloc_S or OperationCode.Stloc_0 or OperationCode.Stloc_1 or OperationCode.Stloc_2 or OperationCode.Stloc_3 when stores => op.Value,
        OperationCode.Ldloc or OperationCode.Ldloc_S or OperationCode.Ldloc_0 or OperationCode.Ldloc_1 or OperationCode.Ldloc_2 or OperationCode.Ldloc_3 when !stores => op.Value,
        _ => null,
    };

    // The constant `op` loads, or null when it is not a constant load.
    private static Loaded? Constant(IOperation op) => op.OperationCode switch
    {
        OperationCode.Ldnull => new(ConstantKind.Null, 0, null),
        OperationCode.Ldstr when op.Value is string s => new(ConstantKind.String, 0, s),
        OperationCode.Ldc_I4 or OperationCode.Ldc_I4_S or OperationCode.Ldc_I4_M1 or OperationCode.Ldc_I4_0 or OperationCode.Ldc_I4_1 or OperationCode.Ldc_I4_2
            or OperationCode.Ldc_I4_3 or OperationCode.Ldc_I4_4 or OperationCode.Ldc_I4_5 or OperationCode.Ldc_I4_6 or OperationCode.Ldc_I4_7 or OperationCode.Ldc_I4_8
            when op.Value is int n => new(ConstantKind.Int32, n, null),
        OperationCode.Ldc_I8 when op.Value is long n => new(ConstantKind.Int64, n, null),
        _ => null,
    };

    // The constant as the field holds it, truncated to its width (C5); null when it is not a constant or does not fit the field's type.
    private static StaticFieldValue? Typed(Loaded? constant, Declared field)
    {
        static StaticFieldValue Number(long n) => new(FieldValueBasis.ConstantInTypeInitializer, n.ToString(CultureInfo.InvariantCulture), n != 0);
        if (constant is null)
            return null;
        return (constant.Kind, field.Code) switch
        {
            (ConstantKind.Int32, PrimitiveTypeCode.Boolean) => (byte)constant.Number != 0
                ? new(FieldValueBasis.ConstantInTypeInitializer, "true", true)
                : new(FieldValueBasis.ConstantInTypeInitializer, "false", false),
            (ConstantKind.Int32, PrimitiveTypeCode.Int8) => Number((sbyte)constant.Number),
            (ConstantKind.Int32, PrimitiveTypeCode.UInt8) => Number((byte)constant.Number),
            (ConstantKind.Int32, PrimitiveTypeCode.Int16) => Number((short)constant.Number),
            (ConstantKind.Int32, PrimitiveTypeCode.UInt16 or PrimitiveTypeCode.Char) => Number((ushort)constant.Number),
            (ConstantKind.Int32, PrimitiveTypeCode.Int32) => Number((int)constant.Number),
            (ConstantKind.Int32, PrimitiveTypeCode.UInt32) => Number((uint)constant.Number),
            (ConstantKind.Int64, PrimitiveTypeCode.Int64) => Number(constant.Number),
            (ConstantKind.Int64, PrimitiveTypeCode.UInt64) => new(FieldValueBasis.ConstantInTypeInitializer, ((ulong)constant.Number).ToString(CultureInfo.InvariantCulture), constant.Number != 0),
            (ConstantKind.String, PrimitiveTypeCode.String) => new(FieldValueBasis.ConstantInTypeInitializer, constant.Text, true, IsString: true),
            (ConstantKind.Null, _) when field.IsReference => new(FieldValueBasis.ConstantInTypeInitializer, "null", false),
            _ => null,
        };
    }

    // The default of a field of `type`: false, 0, null, or a struct's (no truth value). Null when the type cannot be read.
    private static StaticFieldValue? Default(ITypeReference type)
    {
        try
        {
            return type.TypeCode switch
            {
                PrimitiveTypeCode.Boolean => new(FieldValueBasis.NeverWritten, "false", false),
                PrimitiveTypeCode.Char or PrimitiveTypeCode.Int8 or PrimitiveTypeCode.Int16 or PrimitiveTypeCode.Int32 or PrimitiveTypeCode.Int64
                    or PrimitiveTypeCode.UInt8 or PrimitiveTypeCode.UInt16 or PrimitiveTypeCode.UInt32 or PrimitiveTypeCode.UInt64
                    or PrimitiveTypeCode.IntPtr or PrimitiveTypeCode.UIntPtr => new(FieldValueBasis.NeverWritten, "0", false),
                PrimitiveTypeCode.Float32 or PrimitiveTypeCode.Float64 => new(FieldValueBasis.NeverWritten, "0", null),
                PrimitiveTypeCode.String => new(FieldValueBasis.NeverWritten, "null", false),
                _ when type is IGenericParameterReference => new(FieldValueBasis.NeverWritten, "default", null),
                _ when type.IsEnum => new(FieldValueBasis.NeverWritten, "0", false),
                _ when type.IsValueType => new(FieldValueBasis.NeverWritten, "default", null),
                _ => new(FieldValueBasis.NeverWritten, "null", false),
            };
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static PrimitiveTypeCode Code(ITypeReference type)
    {
        try
        {
            return type.TypeCode;
        }
        catch (Exception)
        {
            return PrimitiveTypeCode.Invalid;
        }
    }

    // A class, interface, array or string: null is its value. Not a generic parameter, which may be a struct.
    private static bool IsReference(ITypeReference type)
    {
        try
        {
            return type is not IGenericParameterReference && (type.TypeCode == PrimitiveTypeCode.String || (type.TypeCode == PrimitiveTypeCode.NotPrimitive && !type.IsValueType));
        }
        catch (Exception)
        {
            return false;
        }
    }
    #endregion

    #region Fields
    /// <summary>The most guards one scan keeps.</summary>
    public const int MaxGuards = 10_000;

    /// <summary>The most writes recorded per field; past it the field is <see cref="FieldValueBasis.TooManyWrites"/>.</summary>
    public const int MaxWrites = 64;

    /// <summary>The most methods <see cref="Of"/> scans.</summary>
    public const int MaxScanMethods = 100_000;

    /// <summary>How long <see cref="Of"/> may take by default; well inside the inspect child's budget.</summary>
    public static readonly TimeSpan ScanBudget = TimeSpan.FromSeconds(10);

    private const int MaxReturnSteps = 16;
    private const string TypeInitializer = ".cctor";

    private readonly Dictionary<OwnField, Declared> fields = [];
    private readonly Dictionary<OwnField, List<(OwnMethod Writer, Loaded? Value, bool Unconditional)>> writes = [];
    private readonly HashSet<OwnField> addressTaken = [];
    private readonly HashSet<OwnField> ambiguousFields = [];
    private readonly HashSet<string> typeKeys = new(StringComparer.Ordinal);
    private readonly HashSet<string> ambiguousTypes = new(StringComparer.Ordinal);
    private readonly HashSet<string> busy = new(StringComparer.Ordinal);
    private readonly List<FieldGuard> guards = [];
    private bool incomplete;
    #endregion

    #region Types
    // A declared field: readonly, an RVA field, its default (null when its type could not be read), its type code, and whether
    // null is a value of its type.
    private sealed record Declared(bool ReadOnly, bool Mapped, StaticFieldValue? Default, PrimitiveTypeCode Code, bool IsReference);

    private enum ConstantKind { Null, String, Int32, Int64 }

    // A constant as loaded: its kind, its number, or its text.
    private sealed record Loaded(ConstantKind Kind, long Number, string? Text);
    #endregion
}
