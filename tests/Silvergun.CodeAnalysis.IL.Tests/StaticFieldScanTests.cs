namespace Silvergun.CodeAnalysis.IL.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

using Silvergun;
using Silvergun.CodeAnalysis.IL;

using Xunit;

/// <summary>
/// Task S8 §3, IL, on assemblies emitted at test time: the shapes csc does not write in Release (a readonly static written
/// outside its type initializer, a store at a branch join, the <c>ldc.i4.0; ceq</c> form, a debug build's store-and-load of
/// the condition, a branch whose two paths both return or both go on, more guards than the cap), and
/// <see cref="StaticFieldValue.UnlessReflection"/> with and without a reflection capability. Also
/// <see cref="EntryPointReach.Guards"/>' scope and <see cref="ReachGuard.ReturnsAsShipped"/> on hand-made reports.
/// </summary>
public sealed class StaticFieldScanTests
{
    #region Methods: values
    [Fact]
    public void Analyze_AReadonlyFieldWrittenOutsideItsTypeInitializer_IsWritten()
    {
        var report = Shapes(reflection: false);

        Assert.Equal(FieldValueBasis.Written, report.StaticFields[F("Outside")].Basis);
    }

    [Fact]
    public void Analyze_AStoreAtABranchJoin_IsNotConstant_EvenThoughAConstantIsLoadedJustBefore()
    {
        var report = Shapes(reflection: false);

        Assert.Equal(FieldValueBasis.NotConstant, report.StaticFields[new OwnField("S8.Joins", "Joined")].Basis);
    }

    [Fact]
    public void Analyze_WithoutAReflectionCapability_AKnownValueIsNotMarked()
    {
        var report = Shapes(reflection: false);

        Assert.DoesNotContain(report.Findings, f => f.Capability is Capability.ReflectionInvocation or Capability.DynamicCodeLoading or Capability.UnsafeMemory);
        Assert.True(report.StaticFields[F("Off")].Known);
        Assert.False(report.StaticFields[F("Off")].UnlessReflection);
        Assert.False(report.StaticFields[F("On")].UnlessReflection);
    }

    [Fact]
    public void Analyze_WithAReflectionCapability_EveryKnownValueIsMarked_AndNoUnknownOne()
    {
        var report = Shapes(reflection: true);

        Assert.Contains(report.Findings, f => f.Capability == Capability.DynamicCodeLoading);
        Assert.All(report.StaticFields.Values, v => Assert.Equal(v.Known, v.UnlessReflection));
        Assert.True(report.StaticFields[F("Off")].UnlessReflection);
        Assert.False(report.StaticFields[F("Outside")].UnlessReflection);
    }
    #endregion

    #region Methods: guards
    /// <summary><c>if (F == false) return; Run();</c> as <c>ldsfld; ldc.i4.0; ceq; brtrue</c>: returns when F is false.</summary>
    [Fact]
    public void Analyze_TheCeqForm_IsAGuard_ThatReturnsWhenFalse()
    {
        var report = Shapes(reflection: false);

        var guard = Assert.Single(report.Guards, g => g.Method == P("Ceq"));

        Assert.Equal(F("Off"), guard.Field);
        Assert.False(guard.ReturnsWhenTrue);
    }

    /// <summary>A debug build stores the condition in a local and loads it straight back before the branch.</summary>
    [Fact]
    public void Analyze_TheDebugStoreAndLoadForm_IsAGuard()
    {
        var report = Shapes(reflection: false);

        var guard = Assert.Single(report.Guards, g => g.Method == P("Debug"));

        Assert.Equal(F("Off"), guard.Field);
        Assert.False(guard.ReturnsWhenTrue);
    }

    [Fact]
    public void Analyze_IfFReturn_ReturnsWhenTrue()
    {
        var guard = Assert.Single(Shapes(reflection: false).Guards, g => g.Method == P("OnTrue"));

        Assert.Equal(F("On"), guard.Field);
        Assert.True(guard.ReturnsWhenTrue);
    }

    [Theory]
    [InlineData("BothReturn")]
    [InlineData("NeitherReturns")]
    public void Analyze_ABranchWhoseTwoPathsAgree_IsAGuard_ThatReturnsOnNeitherValue(string method)
    {
        var guard = Assert.Single(Shapes(reflection: false).Guards, g => g.Method == P(method));

        Assert.Null(guard.ReturnsWhenTrue);
    }

    [Fact]
    public void Reach_EachGuardMainCallsDirectly_HasItsValue_AndWhatItDoesAsShipped()
    {
        var report = Shapes(reflection: false);
        var reach = EntryPointReach.Of(report with { EntryPoint = P("Main") })!;

        var byMethod = reach.Guards.ToDictionary(g => g.Guard.Method.Method);
        // Every shape's guard is its method's first instruction, and S8.Flags' initializer only stores a constant.
        Assert.DoesNotContain("S8.Flags", report.BusyInitializers);
        Assert.Contains("S8.Joins", report.BusyInitializers);
        Assert.All(reach.Guards, g => Assert.True(g.Settles, g.ToString()));
        Assert.True(byMethod["Ceq"].ReturnsAsShipped);           // Off is false, and it returns when false
        Assert.True(byMethod["Debug"].ReturnsAsShipped);
        Assert.True(byMethod["OnTrue"].ReturnsAsShipped);        // On is true, and it returns when true
        Assert.Null(byMethod["BothReturn"].ReturnsAsShipped);
        Assert.Null(byMethod["NeitherReturns"].ReturnsAsShipped);
        // The type initializer of S8.Flags is not a start method of a walk from S8.Program.Main.
        Assert.DoesNotContain(reach.Guards, g => g.Guard.Method.Type == "S8.Flags");
    }

    [Fact]
    public void Analyze_MoreGuardsThanTheCap_KeepsTheCap_AndSaysSo()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.ManyGuards", module =>
        {
            var flags = module.DefineType("S8.Many.Flags", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var off = flags.DefineField("Off", typeof(bool), FieldAttributes.Public | FieldAttributes.Static | FieldAttributes.InitOnly);
            flags.CreateType();
            var program = module.DefineType("S8.Many.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var il = program.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes).GetILGenerator();
            var end = il.DefineLabel();
            for (var i = 0; i <= StaticFieldScan.MaxGuards; i++)
            {
                il.Emit(OpCodes.Ldsfld, off);
                il.Emit(OpCodes.Brtrue, end);
            }
            il.MarkLabel(end);
            il.Emit(OpCodes.Ret);
            program.CreateType();
        }));

        Assert.Equal(StaticFieldScan.MaxGuards, report.Guards.Count);
        Assert.True(report.GuardsCut);
    }
    #endregion

    #region Methods: scope, on hand-made reports
    [Fact]
    public void Reach_IncludesAGuardInTheModuleInitializer()
    {
        var module = new OwnMethod("", ".cctor");
        var report = Report(
            [new OwnCall(module, Hm("Boot", "Init"), false)],
            [G(module, Off, 4, false)]);

        var guard = Assert.Single(EntryPointReach.Of(report)!.Guards);

        Assert.Equal(module, guard.Guard.Method);
        Assert.True(guard.Settles);
        Assert.True(guard.ReturnsAsShipped);
    }

    [Fact]
    public void Reach_IncludesMainsTypeInitializer_AndDirectCallees_ButNotVirtualOnesOrDeeperOnes()
    {
        var report = Report(
            [
                new OwnCall(Hm("Program", ".cctor"), Hm("Helper", "Prime"), false),
                new OwnCall(Main, Hm("Helper", "Direct"), false),
                new OwnCall(Main, Hm("Base", "Virtual"), true),
                new OwnCall(Hm("Helper", "Direct"), Hm("Helper", "Deeper"), false),
            ],
            [
                new FieldGuard(Hm("Helper", "Deeper"), Off, 0, false),
                new FieldGuard(Hm("Derived", "Virtual"), Off, 0, false),
                new FieldGuard(Hm("Helper", "Direct"), Off, 0, false),
                new FieldGuard(Hm("Program", ".cctor"), Off, 0, false),
                new FieldGuard(Main, Off, 8, false),
                new FieldGuard(Main, Off, 2, false),
            ]) with { VirtualMethods = new HashSet<OwnMethod> { Hm("Derived", "Virtual") } };

        var guards = EntryPointReach.Of(report)!.Guards;

        // Main's first, by offset; then the rest by type and method.
        Assert.Equal(
            [(Main, 2u), (Main, 8u), (Hm("Helper", "Direct"), 0u), (Hm("Program", ".cctor"), 0u)],
            guards.Select(g => (g.Guard.Method, g.Guard.Offset)));
    }

    /// <summary>
    /// The scope adds the direct, non-virtual callees of every start method, not only of Main: a callee of Main's type
    /// initializer and of the module initializer is in; what those callees call, and their virtual callees, are not.
    /// </summary>
    [Fact]
    public void Reach_IncludesTheDirectCalleesOfEveryStartMethod_ButNotDeeperOrVirtualOnes()
    {
        var module = new OwnMethod("", ".cctor");
        var report = Report(
            [
                new OwnCall(Hm("Program", ".cctor"), Hm("Setup", "Prime"), false),
                new OwnCall(Hm("Program", ".cctor"), Hm("Base", "Hook"), true),
                new OwnCall(Hm("Setup", "Prime"), Hm("Setup", "Deeper"), false),
                new OwnCall(module, Hm("Boot", "Init"), false),
                new OwnCall(Hm("Boot", "Init"), Hm("Boot", "Deeper"), false),
            ],
            [
                G(Hm("Setup", "Prime"), Off, 0, false),
                G(Hm("Setup", "Deeper"), Off, 0, false),
                G(Hm("Derived", "Hook"), Off, 0, false),
                G(Hm("Boot", "Init"), Off, 0, false),
                G(Hm("Boot", "Deeper"), Off, 0, false),
            ]) with { VirtualMethods = new HashSet<OwnMethod> { Hm("Derived", "Hook") } };

        var guards = EntryPointReach.Of(report)!.Guards;

        Assert.Equal([Hm("Boot", "Init"), Hm("Setup", "Prime")], guards.Select(g => g.Guard.Method));
        Assert.All(guards, g => Assert.True(g.ReturnsAsShipped));
    }

    [Fact]
    public void Reach_AGuardOnAnUndeclaredField_HasNoValue_AndNoAsShipped()
    {
        var report = Report([], [new FieldGuard(Main, new OwnField("N.Other", "Flag"), 0, false)]);

        var guard = Assert.Single(EntryPointReach.Of(report)!.Guards);

        Assert.Null(guard.Value);
        Assert.Null(guard.ReturnsAsShipped);
    }

    public static TheoryData<StaticFieldValue?, bool?, bool?> AsShipped() => new()
    {
        { new(FieldValueBasis.NeverWritten, "false", false), false, true },
        { new(FieldValueBasis.NeverWritten, "false", false), true, false },
        { new(FieldValueBasis.ConstantInTypeInitializer, "true", true), true, true },
        { new(FieldValueBasis.ConstantInTypeInitializer, "true", true), false, false },
        { new(FieldValueBasis.NeverWritten, "false", false), null, null },        // the guard's paths agree
        { new(FieldValueBasis.NeverWritten, "default", null), false, null },      // a struct has no truth value
        { new(FieldValueBasis.NotConstant), false, null },
        { new(FieldValueBasis.Written), false, null },
        { new(FieldValueBasis.Unread), true, null },
        { null, false, null },
        // UnlessReflection does not change what the value says.
        { new StaticFieldValue(FieldValueBasis.NeverWritten, "false", false) { UnlessReflection = true }, false, true },
    };

    [Theory]
    [MemberData(nameof(AsShipped))]
    public void ReturnsAsShipped_IsKnownOnlyForAKnownTruthValueAndAOneSidedGuard(StaticFieldValue? value, bool? returnsWhenTrue, bool? expected) =>
        Assert.Equal(expected, new ReachGuard(new FieldGuard(Main, Off, 0, returnsWhenTrue), value) { Settles = true }.ReturnsAsShipped);

    /// <summary>Review C4: whatever the value says, a guard that does not settle has no as-shipped effect.</summary>
    [Theory]
    [MemberData(nameof(AsShipped))]
    public void ReturnsAsShipped_IsNull_WhenTheGuardDoesNotSettle(StaticFieldValue? value, bool? returnsWhenTrue, bool? whenSettled)
    {
        _ = whenSettled;

        Assert.Null(new ReachGuard(new FieldGuard(Main, Off, 0, returnsWhenTrue) { AtEntry = true }, value).ReturnsAsShipped);
    }

    [Fact]
    public void FieldGuard_AtEntry_DefaultsToFalse_AndReachGuard_Settles_DefaultsToFalse()
    {
        var guard = new FieldGuard(Main, Off, 0, false);

        Assert.False(guard.AtEntry);
        Assert.False(new ReachGuard(guard, new(FieldValueBasis.NeverWritten, "false", false)).Settles);
    }

    /// <summary>
    /// <see cref="ReachGuard.Settles"/>: the guard is at its method's entry, and neither the field's type nor the guard
    /// method's type is in <see cref="CapabilityReport.BusyInitializers"/>.
    /// </summary>
    [Theory]
    [InlineData(true, "", true)]
    [InlineData(false, "", false)]                 // something runs before the guard in its method
    [InlineData(true, "N.Flags", false)]           // the field's type initializer runs code
    [InlineData(true, "N.Program", false)]         // the guard method's type initializer runs code
    [InlineData(true, "N.Other", true)]            // another type's busy initializer does not matter
    public void Reach_AGuardSettles_OnlyAtEntry_AndWithNoBusyInitializerOfItsFieldsOrMethodsType(bool atEntry, string busy, bool settles)
    {
        var report = Report([], [new FieldGuard(Main, Off, 0, false) { AtEntry = atEntry }]) with
        {
            BusyInitializers = busy.Length == 0 ? new HashSet<string>() : new HashSet<string> { busy },
        };

        var guard = Assert.Single(EntryPointReach.Of(report)!.Guards);

        Assert.Equal(settles, guard.Settles);
        Assert.Equal(settles ? true : null, guard.ReturnsAsShipped);
    }

    /// <summary>
    /// Review round 2, W-A: the module initializer (type key "") runs before the entry point, so when it is busy the entry
    /// point's own guard does not settle; a guard in another method in scope (one call down) is not held back by it.
    /// </summary>
    [Fact]
    public void Reach_ABusyModuleInitializer_StopsOnlyTheEntryPointsGuardSettling()
    {
        var report = Report(
            [new OwnCall(Main, Hm("Helper", "Direct"), false)],
            [G(Main, Off, 0, false), G(Hm("Helper", "Direct"), Off, 0, false)]);

        var quiet = EntryPointReach.Of(report)!.Guards;
        var busy = EntryPointReach.Of(report with { BusyInitializers = new HashSet<string> { "" } })!.Guards;

        Assert.All(quiet, g => Assert.True(g.ReturnsAsShipped));
        Assert.False(busy[0].Settles);
        Assert.Equal(Main, busy[0].Guard.Method);
        Assert.Null(busy[0].ReturnsAsShipped);
        Assert.True(busy[1].Settles);
        Assert.True(busy[1].ReturnsAsShipped);
    }

    [Fact]
    public void Reach_CarriesTheScansGuardsCut()
    {
        var report = Report([], [G(Main, Off, 0, false)]);

        Assert.False(EntryPointReach.Of(report)!.GuardsCut);
        Assert.True(EntryPointReach.Of(report with { GuardsCut = true })!.GuardsCut);
    }
    #endregion

    #region Methods: review round 1, emitted
    /// <summary>Review C1: two fields of one type with one name (different types) share a key, so their writes cannot be told apart.</summary>
    [Fact]
    public void Analyze_TwoFieldsWithOneNameAndDifferentTypes_AreAmbiguous()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.Duplicate", module =>
        {
            var flags = module.DefineType("S8.Dup.Flags", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var asBool = flags.DefineField("Flag", typeof(bool), ReadOnlyStatic);
            var asInt = flags.DefineField("Flag", typeof(int), ReadOnlyStatic);
            flags.DefineField("Other", typeof(bool), ReadOnlyStatic);
            var il = flags.DefineTypeInitializer().GetILGenerator();
            il.Emit(OpCodes.Ldc_I4_1);
            il.Emit(OpCodes.Stsfld, asBool);
            il.Emit(OpCodes.Ldc_I4_7);
            il.Emit(OpCodes.Stsfld, asInt);
            il.Emit(OpCodes.Ret);
            flags.CreateType();
        }));

        var value = report.StaticFields[new OwnField("S8.Dup.Flags", "Flag")];

        Assert.Equal(FieldValueBasis.Ambiguous, value.Basis);
        Assert.False(value.Known);
        Assert.Null(value.Value);
        // The other field of the type is not dragged in: the key is the field's, not the type's.
        Assert.Equal(FieldValueBasis.NeverWritten, report.StaticFields[new OwnField("S8.Dup.Flags", "Other")].Basis);
    }

    /// <summary>
    /// Review C1: a field reference whose type is another assembly's (a MemberRef on a TypeRef) is not own, even when the
    /// assembly declares a type and field of the very same name: no guard on it, and no value note in the listing.
    /// </summary>
    [Fact]
    public void Analyze_AnotherAssemblysFieldWithAnOwnNamesake_IsNotOwn_NoGuard_AndNoNote()
    {
        using var emitted = new EmittedAssembly();
        var path = emitted.Save("S8.Foreign", module =>
        {
            // Own System.BitConverter.IsLittleEndian: readonly, never written, so known false.
            var own = module.DefineType("System.BitConverter", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var ownField = own.DefineField("IsLittleEndian", typeof(bool), ReadOnlyStatic);
            own.CreateType();
            var foreign = typeof(BitConverter).GetField(nameof(BitConverter.IsLittleEndian))!;
            var program = module.DefineType("S8.Foreign.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            // The foreign field, as a guard at entry: `if (BitConverter.IsLittleEndian) return; Run();`.
            var foreignIl = program.DefineMethod("OnForeign", StaticMethod, typeof(void), Type.EmptyTypes).GetILGenerator();
            var done = foreignIl.DefineLabel();
            foreignIl.Emit(OpCodes.Ldsfld, foreign);
            foreignIl.Emit(OpCodes.Brtrue_S, done);
            foreignIl.Emit(OpCodes.Call, typeof(Console).GetMethod(nameof(Console.WriteLine), Type.EmptyTypes)!);
            foreignIl.MarkLabel(done);
            foreignIl.Emit(OpCodes.Ret);
            // The control: the same shape on the own field is a guard, and its load is annotated.
            var ownIl = program.DefineMethod("OnOwn", StaticMethod, typeof(void), Type.EmptyTypes).GetILGenerator();
            var end = ownIl.DefineLabel();
            ownIl.Emit(OpCodes.Ldsfld, ownField);
            ownIl.Emit(OpCodes.Brtrue_S, end);
            ownIl.Emit(OpCodes.Call, typeof(Console).GetMethod(nameof(Console.WriteLine), Type.EmptyTypes)!);
            ownIl.MarkLabel(end);
            ownIl.Emit(OpCodes.Ret);
            program.CreateType();
        });
        Runtime.Initialize("Silvergun", "TESTS");
        var load = AssemblyAnalyzer.Load(path);
        Assert.True(load.IsSuccess, load.Message);
        using var analyzer = load.Value;
        var report = new CapabilityAnalysis(analyzer).Analyze().Value;
        var key = new OwnField("System.BitConverter", "IsLittleEndian");

        Assert.Equal(FieldValueBasis.NeverWritten, report.StaticFields[key].Basis);
        Assert.Single(report.Guards, g => g.Method == new OwnMethod("S8.Foreign.Program", "OnOwn"));
        Assert.DoesNotContain(report.Guards, g => g.Method == new OwnMethod("S8.Foreign.Program", "OnForeign"));
        Assert.Contains("// value: false (readonly, never written)", LdsfldLine(analyzer, "S8.Foreign.Program", "OnOwn", "IsLittleEndian"), StringComparison.Ordinal);
        Assert.DoesNotContain("// value", LdsfldLine(analyzer, "S8.Foreign.Program", "OnForeign", "IsLittleEndian"), StringComparison.Ordinal);
    }

    /// <summary>Review C1: an RVA field's initial value is data in the file, not a store, so it is not "never written: default".</summary>
    [Fact]
    public void Analyze_AMappedReadonlyStatic_IsMappedData()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.Mapped", module =>
        {
            var data = module.DefineType("S8.Mapped.Data", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            data.DefineInitializedData("Table", [1, 2, 3, 4, 5, 6, 7, 8], FieldAttributes.Public | FieldAttributes.Static | FieldAttributes.InitOnly);
            data.CreateType();
        }));

        var value = report.StaticFields[new OwnField("S8.Mapped.Data", "Table")];

        Assert.Equal(FieldValueBasis.MappedData, value.Basis);
        Assert.False(value.Known);
        Assert.Null(value.Value);
    }

    /// <summary>Review C5: a constant is stored truncated to the field's width; one whose type does not fit the field is refused.</summary>
    [Theory]
    [InlineData("BoolOf256", "false", false)]          // ldc.i4 256 into bool: the low byte is 0
    [InlineData("BoolOf2", "true", true)]
    [InlineData("ByteOfMinusOne", "255", true)]        // ldc.i4.m1 into uint8
    [InlineData("SByteOf200", "-56", true)]            // ldc.i4 200 into int8
    [InlineData("ShortOf0x18000", "-32768", true)]     // into int16
    [InlineData("UShortOf0x10005", "5", true)]         // into uint16
    [InlineData("CharOf0x10041", "65", true)]          // into char
    [InlineData("UIntOfMinusOne", "4294967295", true)] // into uint32
    [InlineData("LongOfMinusOne", "-1", true)]         // ldc.i8 into int64
    [InlineData("ULongOfMinusOne", "18446744073709551615", true)]
    [InlineData("ObjectOfNull", "null", false)]        // ldnull into a reference type
    public void Analyze_AConstantStoredIntoANarrowerField_IsTruncatedToItsWidth(string field, string value, bool truthy)
    {
        var v = Widths()[new OwnField("S8.Widths.Values", field)];

        Assert.Equal(FieldValueBasis.ConstantInTypeInitializer, v.Basis);
        Assert.Equal(value, v.Value);
        Assert.Equal(truthy, v.Truthy);
        Assert.False(v.IsString);
    }

    [Theory]
    [InlineData("IntOfString")]   // ldstr into int32
    [InlineData("ObjectOfString")]// ldstr into object: not a string field
    [InlineData("IntOfNull")]     // ldnull into a value type
    [InlineData("IntOfLong")]     // ldc.i8 into int32
    [InlineData("LongOfInt")]     // ldc.i4 into int64
    public void Analyze_AConstantThatDoesNotFitTheField_IsNotConstant(string field)
    {
        var v = Widths()[new OwnField("S8.Widths.Values", field)];

        Assert.Equal(FieldValueBasis.NotConstant, v.Basis);
        Assert.False(v.Known);
    }

    /// <summary>
    /// Review C4: a guard settles only at its method's entry. <c>Collector.Run(); if (!Off) return 0;</c> runs code first; a
    /// guard a branch lands on (a loop head) is not on the straight line; a local store before the guard runs no code.
    /// </summary>
    [Fact]
    public void Analyze_AGuardAfterACallOrAtABranchTarget_IsNotAtEntry_AndHasNoAsShipped()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.After", module =>
        {
            var flags = module.DefineType("S8.After.Defaults", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var off = flags.DefineField("Off", typeof(bool), ReadOnlyStatic);
            flags.CreateType();
            var collector = module.DefineType("S8.After.Collector", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var run = collector.DefineMethod("Run", StaticMethod, typeof(int), Type.EmptyTypes);
            var runIl = run.GetILGenerator();
            runIl.Emit(OpCodes.Ldc_I4_1);
            runIl.Emit(OpCodes.Ret);
            collector.CreateType();
            var program = module.DefineType("S8.After.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            // Collector.Run(); if (!Defaults.Off) return 0; return Collector.Run();
            var main = program.DefineMethod("Main", StaticMethod, typeof(int), Type.EmptyTypes).GetILGenerator();
            var go = main.DefineLabel();
            main.Emit(OpCodes.Call, run);
            main.Emit(OpCodes.Pop);
            main.Emit(OpCodes.Ldsfld, off);
            main.Emit(OpCodes.Brtrue_S, go);
            main.Emit(OpCodes.Ldc_I4_0);
            main.Emit(OpCodes.Ret);
            main.MarkLabel(go);
            main.Emit(OpCodes.Call, run);
            main.Emit(OpCodes.Ret);
            // A loop head: `top: if (!Off) return 0; Run(); goto top;` - the guard is a branch target.
            var loop = program.DefineMethod("Loop", StaticMethod, typeof(int), Type.EmptyTypes).GetILGenerator();
            var top = loop.DefineLabel();
            var body = loop.DefineLabel();
            loop.MarkLabel(top);
            loop.Emit(OpCodes.Ldsfld, off);
            loop.Emit(OpCodes.Brtrue_S, body);
            loop.Emit(OpCodes.Ldc_I4_0);
            loop.Emit(OpCodes.Ret);
            loop.MarkLabel(body);
            loop.Emit(OpCodes.Call, run);
            loop.Emit(OpCodes.Pop);
            loop.Emit(OpCodes.Br_S, top);
            // A store to a local first runs no code: `int n = 0; if (!Off) return n; return Run();`.
            var local = program.DefineMethod("AfterLocal", StaticMethod, typeof(int), Type.EmptyTypes).GetILGenerator();
            var n = local.DeclareLocal(typeof(int));
            var on = local.DefineLabel();
            local.Emit(OpCodes.Ldc_I4_0);
            local.Emit(OpCodes.Stloc, n);
            local.Emit(OpCodes.Nop);
            local.Emit(OpCodes.Ldsfld, off);
            local.Emit(OpCodes.Brtrue_S, on);
            local.Emit(OpCodes.Ldloc, n);
            local.Emit(OpCodes.Ret);
            local.MarkLabel(on);
            local.Emit(OpCodes.Call, run);
            local.Emit(OpCodes.Ret);
            program.CreateType();
        }));

        var guards = report.Guards.ToDictionary(g => g.Method.Method);
        Assert.False(guards["Main"].AtEntry);
        Assert.False(guards["Main"].ReturnsWhenTrue);
        Assert.False(guards["Loop"].AtEntry);
        Assert.True(guards["AfterLocal"].AtEntry);

        var main = Assert.Single(EntryPointReach.Of(report with { EntryPoint = new OwnMethod("S8.After.Program", "Main") })!.Guards);
        Assert.True(main.Value!.Known);
        Assert.False(main.Settles);
        Assert.Null(main.ReturnsAsShipped);
        var settled = Assert.Single(EntryPointReach.Of(report with { EntryPoint = new OwnMethod("S8.After.Program", "AfterLocal") })!.Guards);
        Assert.True(settled.Settles);
        Assert.True(settled.ReturnsAsShipped);
    }

    /// <summary>
    /// Main's type initializer is a start method: its guard is in scope. It branches and calls, so it is busy, and neither its
    /// own guard nor Main's (same type) settles; the field's type stores constants only.
    /// </summary>
    [Fact]
    public void Reach_TheEntryTypesInitializerGuard_IsReported_ButItsTypeIsBusy_SoNoGuardOfItSettles()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.EntryInit", module =>
        {
            var flags = module.DefineType("S8.Init.Defaults", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var armed = flags.DefineField("Armed", typeof(bool), ReadOnlyStatic);
            flags.CreateType();
            var program = module.DefineType("S8.Init.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var prime = program.DefineMethod("Prime", StaticMethod, typeof(void), Type.EmptyTypes);
            prime.GetILGenerator().Emit(OpCodes.Ret);
            // static Program() { if (Defaults.Armed) Prime(); }
            var cctor = program.DefineTypeInitializer().GetILGenerator();
            var skip = cctor.DefineLabel();
            cctor.Emit(OpCodes.Ldsfld, armed);
            cctor.Emit(OpCodes.Brfalse_S, skip);
            cctor.Emit(OpCodes.Call, prime);
            cctor.MarkLabel(skip);
            cctor.Emit(OpCodes.Ret);
            // static int Main() { if (!Defaults.Armed) return 0; Prime(); return 1; }
            var main = program.DefineMethod("Main", StaticMethod, typeof(int), Type.EmptyTypes).GetILGenerator();
            var go = main.DefineLabel();
            main.Emit(OpCodes.Ldsfld, armed);
            main.Emit(OpCodes.Brtrue_S, go);
            main.Emit(OpCodes.Ldc_I4_0);
            main.Emit(OpCodes.Ret);
            main.MarkLabel(go);
            main.Emit(OpCodes.Call, prime);
            main.Emit(OpCodes.Ldc_I4_1);
            main.Emit(OpCodes.Ret);
            program.CreateType();
        }));

        var reach = EntryPointReach.Of(report with { EntryPoint = new OwnMethod("S8.Init.Program", "Main") })!;

        Assert.Contains("S8.Init.Program", report.BusyInitializers);
        Assert.DoesNotContain("S8.Init.Defaults", report.BusyInitializers);
        Assert.Equal([new OwnMethod("S8.Init.Program", "Main"), new OwnMethod("S8.Init.Program", ".cctor")], reach.Guards.Select(g => g.Guard.Method));
        Assert.All(reach.Guards, g =>
        {
            Assert.True(g.Guard.AtEntry);
            Assert.True(g.Value!.Known);
            Assert.False(g.Settles);
            Assert.Null(g.ReturnsAsShipped);
        });
    }

    /// <summary>
    /// The disassemble listing of a method that uses a static field, in an assembly with more methods than
    /// <see cref="StaticFieldScan.MaxScanMethods"/>: the scan is not run, and the listing says so instead of leaving every
    /// note out silently.
    /// </summary>
    [Fact]
    public void Render_InAnAssemblyPastTheScansMethodBound_SaysTheValuesAreNotShown()
    {
        const int perType = 1_000;
        using var emitted = new EmittedAssembly();
        var path = emitted.Save("S8.Large", module =>
        {
            // The first type and method defined: MethodDef row 1.
            var first = module.DefineType("S8.Large.First", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var off = first.DefineField("Off", typeof(bool), ReadOnlyStatic);
            var uses = first.DefineMethod("UsesField", StaticMethod, typeof(bool), Type.EmptyTypes).GetILGenerator();
            uses.Emit(OpCodes.Ldsfld, off);
            uses.Emit(OpCodes.Ret);
            first.CreateType();
            // MaxScanMethods more bodies, one flat type per thousand.
            for (var t = 0; t < StaticFieldScan.MaxScanMethods / perType; t++)
            {
                var type = module.DefineType("S8.Large.T" + t, TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
                for (var m = 0; m < perType; m++)
                    type.DefineMethod("M" + m, StaticMethod, typeof(void), Type.EmptyTypes).GetILGenerator().Emit(OpCodes.Ret);
                type.CreateType();
            }
        });
        Runtime.Initialize("Silvergun", "TESTS");
        var load = AssemblyAnalyzer.Load(path);
        Assert.True(load.IsSuccess, load.Message);
        using var analyzer = load.Value;
        Assert.True(analyzer.Methods.Count() > StaticFieldScan.MaxScanMethods);

        var page = MethodListing.Render(analyzer, 0x06000001, 0, 64_000, (text, max) => UntrustedText.EscapeBounded(text, max));

        Assert.True(page.Found);
        Assert.Equal("UsesField", page.Name);
        Assert.Contains("\n// static field values not shown: the assembly is too large to scan in time\n", page.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("// value", page.Text, StringComparison.Ordinal);
    }
    #endregion

    #region Methods: review round 2, emitted
    /// <summary>
    /// The Corvane shape end to end where it truly settles: <c>if (!Defaults.CollectOnBuild) return 0; return Collector.Run();</c>
    /// at Main's entry, no type initializer on Program or Defaults, and no module initializer.
    /// </summary>
    [Fact]
    public void Reach_TheCorvaneShape_WithNoInitializerAnywhere_Settles_AndReturnsAsShipped()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S8.Corvane", module =>
        {
            var defaults = module.DefineType("S8.Corvane.Defaults", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var collect = defaults.DefineField("CollectOnBuild", typeof(bool), ReadOnlyStatic);
            defaults.CreateType();
            var collector = module.DefineType("S8.Corvane.Collector", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var run = collector.DefineMethod("Run", StaticMethod, typeof(int), Type.EmptyTypes);
            var runIl = run.GetILGenerator();
            runIl.Emit(OpCodes.Ldc_I4_1);
            runIl.Emit(OpCodes.Ret);
            collector.CreateType();
            var program = module.DefineType("S8.Corvane.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var main = program.DefineMethod("Main", StaticMethod, typeof(int), Type.EmptyTypes).GetILGenerator();
            var go = main.DefineLabel();
            main.Emit(OpCodes.Ldsfld, collect);
            main.Emit(OpCodes.Brtrue_S, go);
            main.Emit(OpCodes.Ldc_I4_0);
            main.Emit(OpCodes.Ret);
            main.MarkLabel(go);
            main.Emit(OpCodes.Call, run);
            main.Emit(OpCodes.Ret);
            program.CreateType();
        }));

        var guard = Assert.Single(EntryPointReach.Of(report with { EntryPoint = new OwnMethod("S8.Corvane.Program", "Main") })!.Guards);

        Assert.Empty(report.BusyInitializers);
        Assert.Equal(new OwnField("S8.Corvane.Defaults", "CollectOnBuild"), guard.Guard.Field);
        Assert.Equal(FieldValueBasis.NeverWritten, guard.Value!.Basis);
        Assert.True(guard.Guard.AtEntry);
        Assert.False(guard.Guard.ReturnsWhenTrue);
        Assert.True(guard.Settles);
        Assert.True(guard.ReturnsAsShipped);
    }

    /// <summary>
    /// Review round 2, NC1: a store or an address through a field reference that is not a TypeDef - a MemberRef on a TypeRef
    /// whose ResolutionScope is the module itself, which the runtime binds back to this module - still counts against the own
    /// field of that key. The same reference scoped to another assembly (CoreLib) over-matches by key, which only makes the
    /// value unknown. The own type is System.BitConverter, so the TypeRef shares its name strings; only its scope is patched.
    /// </summary>
    [Theory]
    [InlineData(true, false, FieldValueBasis.Written)]
    [InlineData(true, true, FieldValueBasis.AddressTaken)]
    [InlineData(false, false, FieldValueBasis.Written)]      // a foreign store over-matches (accepted, NC1)
    [InlineData(false, true, FieldValueBasis.AddressTaken)]
    public void Analyze_AStoreOrAddressThroughAMemberRef_CountsAgainstTheOwnFieldOfItsKey(bool selfScoped, bool address, FieldValueBasis basis)
    {
        using var emitted = new EmittedAssembly();
        var path = emitted.Save("S8.SelfRef", module =>
        {
            var own = module.DefineType("System.BitConverter", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            own.DefineField("IsLittleEndian", typeof(bool), ReadOnlyStatic);
            own.CreateType();
            var foreign = typeof(BitConverter).GetField(nameof(BitConverter.IsLittleEndian))!;
            var writer = module.DefineType("S8.SelfRef.Writer", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var il = writer.DefineMethod("Set", StaticMethod, typeof(void), Type.EmptyTypes).GetILGenerator();
            if (address)
            {
                il.Emit(OpCodes.Ldsflda, foreign);
                il.Emit(OpCodes.Pop);
            }
            else
            {
                il.Emit(OpCodes.Ldc_I4_1);
                il.Emit(OpCodes.Stsfld, foreign);
            }
            il.Emit(OpCodes.Ret);
            writer.CreateType();
        });
        if (selfScoped)
            ScopeTypeRefToModule(path, "System", "BitConverter");

        var report = Analyze(path);

        Assert.Equal(basis, report.StaticFields[new OwnField("System.BitConverter", "IsLittleEndian")].Basis);
    }
    #endregion

    #region Methods: helpers
    private static readonly OwnMethod Main = Hm("Program", "Main");
    private static readonly OwnField Off = new("N.Flags", "Off");

    private static OwnMethod Hm(string type, string method) => new("N." + type, method);

    // A guard at its method's entry.
    private static FieldGuard G(OwnMethod method, OwnField field, uint offset, bool? returnsWhenTrue) =>
        new(method, field, offset, returnsWhenTrue) { AtEntry = true };

    private static CapabilityReport Report(OwnCall[] calls, FieldGuard[] guards) =>
        new("A", "A.dll", DateTimeOffset.UnixEpoch, [], 1, 1, 0, [])
        {
            EntryPoint = Main,
            OwnCalls = calls,
            Guards = guards,
            StaticFields = new Dictionary<OwnField, StaticFieldValue> { [Off] = new(FieldValueBasis.NeverWritten, "false", false) },
        };

    private static OwnField F(string name) => new("S8.Flags", name);

    private const FieldAttributes ReadOnlyStatic = FieldAttributes.Public | FieldAttributes.Static | FieldAttributes.InitOnly;
    private const MethodAttributes StaticMethod = MethodAttributes.Public | MethodAttributes.Static;

    // Rewrites the ResolutionScope of the TypeRef `ns.name` to the module itself (Module row 1, coded index 4), in place, and
    // checks it reads back so.
    private static void ScopeTypeRefToModule(string path, string ns, string name)
    {
        var image = File.ReadAllBytes(path);
        using (var pe = new PEReader(new MemoryStream(image)))
        {
            var md = pe.GetMetadataReader();
            var handle = Assert.Single(md.TypeReferences, h => md.GetString(md.GetTypeReference(h).Namespace) == ns && md.GetString(md.GetTypeReference(h).Name) == name);
            Assert.Equal(HandleKind.AssemblyReference, md.GetTypeReference(handle).ResolutionScope.Kind);
            Assert.True(md.GetTableRowCount(TableIndex.AssemblyRef) < 1 << 14 && md.GetTableRowCount(TableIndex.TypeRef) < 1 << 14, "the scope index is 4 bytes");
            var at = pe.PEHeaders.MetadataStartOffset + md.GetTableMetadataOffset(TableIndex.TypeRef)
                + (MetadataTokens.GetRowNumber(handle) - 1) * md.GetTableRowSize(TableIndex.TypeRef);
            BitConverter.GetBytes((ushort)((1 << 2) | 0)).CopyTo(image, at);
        }
        File.WriteAllBytes(path, image);
        using var check = new PEReader(new MemoryStream(image));
        var reader = check.GetMetadataReader();
        Assert.Single(reader.TypeReferences, h => reader.GetString(reader.GetTypeReference(h).Name) == name
            && reader.GetTypeReference(h).ResolutionScope.Kind == HandleKind.ModuleDefinition);
    }

    // The listing line of `type.method`'s ldsfld of `field`.
    private static string LdsfldLine(AssemblyAnalyzer analyzer, string type, string method, string field)
    {
        var (members, _, _) = AssemblyMembers.Read(analyzer);
        var token = Assert.Single(members, m => m.Type == type && m.Name == method).Token;
        var page = MethodListing.Render(analyzer, token, 0, 64_000, (text, max) => UntrustedText.EscapeBounded(text, max));
        Assert.True(page.Found);
        return Assert.Single(page.Text.Split('\n'), l => l.StartsWith("IL_", StringComparison.Ordinal) && l.Contains(": ldsfld ", StringComparison.Ordinal)
            && l.Contains("::" + field, StringComparison.Ordinal));
    }

    // namespace S8.Widths: static class Values, one readonly static per (constant, field type) pair, each set once in the type
    // initializer by a straight-line store. Some stores are not verifiable IL (ldstr into an int): the file is only read.
    private static IReadOnlyDictionary<OwnField, StaticFieldValue> Widths()
    {
        using var emitted = new EmittedAssembly();
        return Analyze(emitted.Save("S8.Widths", module =>
        {
            var values = module.DefineType("S8.Widths.Values", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var il = values.DefineTypeInitializer().GetILGenerator();
            void Store(string name, Type type, Action<ILGenerator> load)
            {
                var field = values.DefineField(name, type, ReadOnlyStatic);
                load(il);
                il.Emit(OpCodes.Stsfld, field);
            }
            Store("BoolOf256", typeof(bool), g => g.Emit(OpCodes.Ldc_I4, 256));
            Store("BoolOf2", typeof(bool), g => g.Emit(OpCodes.Ldc_I4_2));
            Store("ByteOfMinusOne", typeof(byte), g => g.Emit(OpCodes.Ldc_I4_M1));
            Store("SByteOf200", typeof(sbyte), g => g.Emit(OpCodes.Ldc_I4, 200));
            Store("ShortOf0x18000", typeof(short), g => g.Emit(OpCodes.Ldc_I4, 0x18000));
            Store("UShortOf0x10005", typeof(ushort), g => g.Emit(OpCodes.Ldc_I4, 0x10005));
            Store("CharOf0x10041", typeof(char), g => g.Emit(OpCodes.Ldc_I4, 0x10041));
            Store("UIntOfMinusOne", typeof(uint), g => g.Emit(OpCodes.Ldc_I4_M1));
            Store("LongOfMinusOne", typeof(long), g => g.Emit(OpCodes.Ldc_I8, -1L));
            Store("ULongOfMinusOne", typeof(ulong), g => g.Emit(OpCodes.Ldc_I8, -1L));
            Store("ObjectOfNull", typeof(object), g => g.Emit(OpCodes.Ldnull));
            Store("IntOfString", typeof(int), g => g.Emit(OpCodes.Ldstr, "8080"));
            Store("ObjectOfString", typeof(object), g => g.Emit(OpCodes.Ldstr, "text"));
            Store("IntOfNull", typeof(int), g => g.Emit(OpCodes.Ldnull));
            Store("IntOfLong", typeof(int), g => g.Emit(OpCodes.Ldc_I8, 1L));
            Store("LongOfInt", typeof(long), g => g.Emit(OpCodes.Ldc_I4_1));
            il.Emit(OpCodes.Ret);
            values.CreateType();
        })).StaticFields;
    }

    private static OwnMethod P(string method) => new("S8.Program", method);

    // namespace S8: static class Flags { static readonly bool Off; static readonly bool On = true; static readonly int Outside; },
    // static class Joins { static readonly int Joined = Flags.Off ? 2 : 1; }, Writer.Set() { Outside = 1; }, Payload.Run() (Assembly.Load(null) when
    // `reflection`), and Program.Main calling one method per guard shape. Emitted as a library: the walk's EntryPoint is set
    // by the test. No nesting of any kind.
    private static CapabilityReport Shapes(bool reflection)
    {
        using var emitted = new EmittedAssembly();
        return Analyze(emitted.Save("S8.Shapes", module =>
        {
            const FieldAttributes ReadOnly = FieldAttributes.Public | FieldAttributes.Static | FieldAttributes.InitOnly;
            const MethodAttributes Static = MethodAttributes.Public | MethodAttributes.Static;
            var flags = module.DefineType("S8.Flags", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var off = flags.DefineField("Off", typeof(bool), ReadOnly);
            var on = flags.DefineField("On", typeof(bool), ReadOnly);
            var outside = flags.DefineField("Outside", typeof(int), ReadOnly);
            var flagsInit = flags.DefineTypeInitializer().GetILGenerator();
            flagsInit.Emit(OpCodes.Ldc_I4_1);
            flagsInit.Emit(OpCodes.Stsfld, on);
            flagsInit.Emit(OpCodes.Ret);
            flags.CreateType();

            // Its own type, so its branching initializer does not make S8.Flags busy (review C4).
            var joins = module.DefineType("S8.Joins", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var joined = joins.DefineField("Joined", typeof(int), ReadOnly);
            var cctor = joins.DefineTypeInitializer().GetILGenerator();
            var two = cctor.DefineLabel();
            var store = cctor.DefineLabel();
            cctor.Emit(OpCodes.Ldsfld, off);
            cctor.Emit(OpCodes.Brtrue_S, two);
            cctor.Emit(OpCodes.Ldc_I4_1);
            cctor.Emit(OpCodes.Br_S, store);
            cctor.MarkLabel(two);
            cctor.Emit(OpCodes.Ldc_I4_2);
            cctor.MarkLabel(store);
            cctor.Emit(OpCodes.Stsfld, joined);
            cctor.Emit(OpCodes.Ret);
            joins.CreateType();

            var writer = module.DefineType("S8.Writer", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var set = writer.DefineMethod("Set", Static, typeof(void), Type.EmptyTypes).GetILGenerator();
            set.Emit(OpCodes.Ldc_I4_1);
            set.Emit(OpCodes.Stsfld, outside);
            set.Emit(OpCodes.Ret);
            writer.CreateType();

            var payload = module.DefineType("S8.Payload", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var runBuilder = payload.DefineMethod("Run", Static, typeof(void), Type.EmptyTypes);
            var run = runBuilder.GetILGenerator();
            if (reflection)
            {
                run.Emit(OpCodes.Ldnull);
                run.Emit(OpCodes.Call, typeof(Assembly).GetMethod(nameof(Assembly.Load), [typeof(byte[])])!);
                run.Emit(OpCodes.Pop);
            }
            run.Emit(OpCodes.Ret);
            payload.CreateType();

            var program = module.DefineType("S8.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var shapes = new List<MethodBuilder>();
            MethodBuilder Shape(string name, Action<ILGenerator> body)
            {
                var m = program.DefineMethod(name, Static, typeof(void), Type.EmptyTypes);
                body(m.GetILGenerator());
                shapes.Add(m);
                return m;
            }

            // if (Off == false) return; Run();
            Shape("Ceq", il =>
            {
                var ret = il.DefineLabel();
                il.Emit(OpCodes.Ldsfld, off);
                il.Emit(OpCodes.Ldc_I4_0);
                il.Emit(OpCodes.Ceq);
                il.Emit(OpCodes.Brtrue_S, ret);
                il.Emit(OpCodes.Call, runBuilder);
                il.MarkLabel(ret);
                il.Emit(OpCodes.Ret);
            });
            // Debug's `if (!Off) return; Run();`: the condition goes through a local.
            Shape("Debug", il =>
            {
                var condition = il.DeclareLocal(typeof(bool));
                var go = il.DefineLabel();
                il.Emit(OpCodes.Ldsfld, off);
                il.Emit(OpCodes.Ldc_I4_0);
                il.Emit(OpCodes.Ceq);
                il.Emit(OpCodes.Stloc, condition);
                il.Emit(OpCodes.Ldloc, condition);
                il.Emit(OpCodes.Brfalse_S, go);
                il.Emit(OpCodes.Ret);
                il.MarkLabel(go);
                il.Emit(OpCodes.Call, runBuilder);
                il.Emit(OpCodes.Ret);
            });
            // if (On) return; Run();
            Shape("OnTrue", il =>
            {
                var ret = il.DefineLabel();
                il.Emit(OpCodes.Ldsfld, on);
                il.Emit(OpCodes.Brtrue_S, ret);
                il.Emit(OpCodes.Call, runBuilder);
                il.MarkLabel(ret);
                il.Emit(OpCodes.Ret);
            });
            Shape("BothReturn", il =>
            {
                var other = il.DefineLabel();
                il.Emit(OpCodes.Ldsfld, off);
                il.Emit(OpCodes.Brtrue_S, other);
                il.Emit(OpCodes.Ret);
                il.MarkLabel(other);
                il.Emit(OpCodes.Ret);
            });
            Shape("NeitherReturns", il =>
            {
                var other = il.DefineLabel();
                il.Emit(OpCodes.Ldsfld, off);
                il.Emit(OpCodes.Brfalse_S, other);
                il.Emit(OpCodes.Call, runBuilder);
                il.MarkLabel(other);
                il.Emit(OpCodes.Call, runBuilder);
                il.Emit(OpCodes.Ret);
            });
            var main = program.DefineMethod("Main", Static, typeof(void), Type.EmptyTypes).GetILGenerator();
            foreach (var shape in shapes)
                main.Emit(OpCodes.Call, shape);
            main.Emit(OpCodes.Ret);
            program.CreateType();
        }));
    }

    private static CapabilityReport Analyze(string path)
    {
        Runtime.Initialize("Silvergun", "TESTS");
        var load = AssemblyAnalyzer.Load(path);
        Assert.True(load.IsSuccess, load.Message);
        using var analyzer = load.Value;
        var result = new CapabilityAnalysis(analyzer).Analyze();
        Assert.True(result.IsSuccess, result.Message);
        return result.Value;
    }
    #endregion
}
