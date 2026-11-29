namespace Silvergun.CodeAnalysis.IL.Tests;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;

using Silvergun;
using Silvergun.CodeAnalysis.IL;

using Xunit;

/// <summary>
/// Task S7 review round 3, IL. C1: a failed read never shrinks the virtual landing set. Staging a module whose
/// <c>IsVirtual</c> or <c>Name.Value</c> throws under CCI is not safe in-process (a reader assertion is a FailFast,
/// ADR-0021), so the policy the scan falls back to is tested on hand-made reports: <c>VirtualMethods = null</c> with
/// <c>OwnCallsCut</c>. W1: construction work is bounded per (caller, type), on an assembly emitted at test time.
/// </summary>
public sealed class EntryPointReachRound3Tests
{
    #region Methods: C1, the fallback policy
    [Fact]
    public void Of_AfterAFailedTypeRead_TheWalkIsCut_AndAVirtualEdgeLandsOnAnyMethodOfTheName()
    {
        var entry = new OwnMethod("N.P", "Main");
        var report = new CapabilityReport("A", "A.dll", DateTimeOffset.UnixEpoch,
            [Finding("N.Helper", "Run"), Finding("N.Derived", "Run")], 3, 3, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("N.Base", "Run"), true)],
            OwnCallsCut = true,      // what OwnTypes sets when a BaseClasses, Methods, IsVirtual or Name read fails
            VirtualMethods = null,   // ...and the landing set is not trusted: any method of the name
        };

        var reach = EntryPointReach.Of(report)!;

        Assert.True(reach.Cut);
        Assert.False(reach.Complete);
        // N.Helper.Run is not virtual (it would be absent from a trusted set); with no set it is a landing.
        Assert.Equal(["N.Derived", "N.Helper"], reach.Findings.Select(f => f.CallerType).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Of_WithATrustedEmptyLandingSet_TheSameVirtualEdgeLandsNowhere()
    {
        var entry = new OwnMethod("N.P", "Main");
        var report = new CapabilityReport("A", "A.dll", DateTimeOffset.UnixEpoch, [Finding("N.Helper", "Run")], 2, 2, 0, [])
        {
            EntryPoint = entry,
            OwnCalls = [new OwnCall(entry, new OwnMethod("N.Base", "Run"), true)],
            VirtualMethods = new HashSet<OwnMethod>(),
        };

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Empty(reach.Findings);
    }

    [Fact]
    public void Analyze_AWellFormedModule_HasATrustedLandingSet_AndIsNotCut()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S7.Round3.Small", module => Boxes(module, boxes: 1, virtuals: 3)));

        Assert.NotNull(report.VirtualMethods);
        Assert.False(report.OwnCallsCut);
    }
    #endregion

    #region Methods: W1, bounded construction work
    /// <summary>
    /// 2,000 <c>box</c> sites of one own struct that implements 200 interface methods: each (caller, type) pair is expanded
    /// once, so the scan records the 200 edges once and stays quick.
    /// </summary>
    [Fact]
    public void Analyze_ManyBoxSitesOfATypeWithManyVirtuals_RecordsEachEdgeOnce_AndFinishesQuickly()
    {
        using var emitted = new EmittedAssembly();
        var path = emitted.Save("S7.Round3.Boxes", module => Boxes(module, boxes: 2_000, virtuals: 200));

        var clock = Stopwatch.StartNew();
        var report = Analyze(path);
        var elapsed = clock.Elapsed;

        var caller = new OwnMethod("S7.Boxes.Program", "Main");
        var toStruct = report.OwnCalls.Where(c => c.Caller == caller && c.Callee.Type == "S7.Boxes.Wide").ToList();
        Assert.Equal(200, toStruct.Count(c => c.Callee.Method.StartsWith('M') && !c.Virtual));
        Assert.Equal(toStruct.Count, toStruct.Distinct().Count());
        Assert.False(report.OwnCallsCut);
        Assert.True(elapsed < TimeSpan.FromSeconds(30), $"the scan took {elapsed}");
    }
    /// <summary>
    /// Review round 4 (W1): one caller constructs 300 own types that share one base with 300 virtual methods (with bodies).
    /// The base chain is memoized per caller, so each edge to the base's methods is recorded once and the scan is quick.
    /// </summary>
    [Fact]
    public void Analyze_ManyDerivedTypesOfOneWideBase_RecordTheBaseEdgesOnce_AndFinishQuickly()
    {
        using var emitted = new EmittedAssembly();
        var path = emitted.Save("S7.Round4.SharedBase", module => SharedBase(module, derived: 300, virtuals: 300));

        var clock = Stopwatch.StartNew();
        var report = Analyze(path);
        var elapsed = clock.Elapsed;

        var caller = new OwnMethod("S7.Shared.Program", "Main");
        var toBase = report.OwnCalls.Where(c => c.Caller == caller && c.Callee.Type == "S7.Shared.Base" && c.Callee.Method.StartsWith('M')).ToList();
        Assert.Equal(300, toBase.Count);
        Assert.Equal(300, toBase.Select(c => c.Callee).Distinct().Count());
        Assert.All(toBase, c => Assert.False(c.Virtual));
        Assert.Equal(300, report.OwnCalls.Count(c => c.Caller == caller && c.Callee.Method == ".ctor" && c.Callee.Type.StartsWith("S7.Shared.D", StringComparison.Ordinal)));
        Assert.False(report.OwnCallsCut);
        Assert.True(elapsed < TimeSpan.FromSeconds(30), $"the scan took {elapsed}");
    }
    // ---- review round 5 ----

    /// <summary>C1: a 70-deep chain (past the old MaxBaseChain of 64); the root base's ToString override holds the sink.</summary>
    [Fact]
    public void Of_AConstructionAtTheBottomOfASeventyDeepChain_ReachesTheRootsOverride()
    {
        using var emitted = new EmittedAssembly();
        var report = Deep(emitted, "S7.Round5.Deep", [0]);

        Assert.Contains(report.OwnCalls, c => c.Caller == DeepMain && c.Callee == new OwnMethod("S7.Deep.A69", "ToString") && !c.Virtual);
        Assert.Contains(EntryPointReach.Of(report)!.Findings, f => f.CallerType == "S7.Deep.A69" && f.CallerMethod == "ToString" && f.Capability == Capability.EnvironmentProbe);
    }

    /// <summary>C1, the cross-root memo: A30 is constructed first (marking A30…A69), then A0; the root is still reached, and
    /// every type's own virtual is an edge exactly once.</summary>
    [Fact]
    public void Of_AMiddleTypeConstructedFirst_ThenTheBottom_StillReachesTheRoot_AndRecordsEachEdgeOnce()
    {
        using var emitted = new EmittedAssembly();
        var report = Deep(emitted, "S7.Round5.Cross", [30, 0]);

        var toV = report.OwnCalls.Where(c => c.Caller == DeepMain && c.Callee.Method.StartsWith('V')).ToList();
        Assert.Equal(70, toV.Count);
        Assert.Equal(Enumerable.Range(0, 70).Select(i => $"S7.Deep.A{i}.V{i}").Order(StringComparer.Ordinal),
            toV.Select(c => c.Callee.Type + "." + c.Callee.Method).Order(StringComparer.Ordinal));
        Assert.Contains(EntryPointReach.Of(report)!.Findings, f => f.CallerType == "S7.Deep.A69" && f.CallerMethod == "ToString");
    }

    /// <summary>
    /// S2: Outer : Machine. Main constructs Outer first, which memoizes Machine as its base, then constructs Machine. Machine's
    /// non-virtual MoveNext is no base-chain edge, so only the direct construction adds it; it must not be lost to the memo.
    /// </summary>
    [Fact]
    public void Analyze_ATypeFirstMetAsABase_ThenConstructed_StillGetsItsMoveNextEdge()
    {
        using var emitted = new EmittedAssembly();
        var report = Analyze(emitted.Save("S7.Round5.Machine", module =>
        {
            var machine = module.DefineType("S7.Machine.Machine", TypeAttributes.Public | TypeAttributes.Class);
            var machineCtor = machine.DefineDefaultConstructor(MethodAttributes.Public);
            var step = machine.DefineMethod("MoveNext", MethodAttributes.Public | MethodAttributes.HideBySig, typeof(bool), Type.EmptyTypes).GetILGenerator();
            step.Emit(OpCodes.Ldc_I4_0);
            step.Emit(OpCodes.Ret);
            var built = machine.CreateType();
            var outer = module.DefineType("S7.Machine.Outer", TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.Class, built);
            var outerCtor = outer.DefineDefaultConstructor(MethodAttributes.Public);
            outer.CreateType();
            var program = module.DefineType("S7.Machine.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var il = program.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes).GetILGenerator();
            il.Emit(OpCodes.Newobj, outerCtor);
            il.Emit(OpCodes.Pop);
            il.Emit(OpCodes.Newobj, machineCtor);
            il.Emit(OpCodes.Pop);
            il.Emit(OpCodes.Ret);
            program.CreateType();
        }));

        Assert.Contains(new OwnCall(new OwnMethod("S7.Machine.Program", "Main"), new OwnMethod("S7.Machine.Machine", "MoveNext"), false), report.OwnCalls);
    }
    #endregion

    #region Methods: helpers
    private static readonly OwnMethod DeepMain = new("S7.Deep.Program", "Main");

    // A0 : A1 : … : A69, each with a default constructor and its own virtual V{i}; A69's ToString override reads an environment
    // variable. Main constructs A{k} for each k of `construct`, in order. One level of inheritance per type, no nesting.
    private static CapabilityReport Deep(EmittedAssembly emitted, string name, int[] construct)
    {
        var path = emitted.Save(name, module =>
        {
            var ctors = new ConstructorInfo[70];
            Type parent = typeof(object);
            for (var i = 69; i >= 0; i--)
            {
                var t = module.DefineType($"S7.Deep.A{i}", TypeAttributes.Public | TypeAttributes.Class, parent);
                ctors[i] = t.DefineDefaultConstructor(MethodAttributes.Public);
                t.DefineMethod($"V{i}", MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.NewSlot | MethodAttributes.HideBySig, typeof(void), Type.EmptyTypes)
                    .GetILGenerator().Emit(OpCodes.Ret);
                if (i == 69)
                {
                    var il = t.DefineMethod("ToString", MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.HideBySig, typeof(string), Type.EmptyTypes).GetILGenerator();
                    il.Emit(OpCodes.Ldstr, "SILVERGUN_FIXTURE_NEVER_RUN");
                    il.Emit(OpCodes.Call, typeof(Environment).GetMethod(nameof(Environment.GetEnvironmentVariable), [typeof(string)])!);
                    il.Emit(OpCodes.Ret);
                }
                parent = t.CreateType();
            }
            var program = module.DefineType("S7.Deep.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
            var main = program.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes).GetILGenerator();
            foreach (var k in construct)
            {
                main.Emit(OpCodes.Newobj, ctors[k]);
                main.Emit(OpCodes.Pop);
            }
            main.Emit(OpCodes.Ret);
            program.CreateType();
        });
        // Emitted as a library; the walk is started at Main by hand (EntryPoint is a plain init property).
        return Analyze(path) with { EntryPoint = DeepMain };
    }

    // namespace S7.Shared: class Base { .ctor; virtual void M000() { } … }, sealed class D000 … : Base { .ctor }, and
    // static class Program { static void Main() { (newobj D###::.ctor; pop) for each } }. One level of inheritance.
    private static void SharedBase(ModuleBuilder module, int derived, int virtuals)
    {
        var baseType = module.DefineType("S7.Shared.Base", TypeAttributes.Public | TypeAttributes.Class);
        baseType.DefineDefaultConstructor(MethodAttributes.Public);
        for (var i = 0; i < virtuals; i++)
            baseType.DefineMethod($"M{i:D3}", MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.NewSlot | MethodAttributes.HideBySig, typeof(void), Type.EmptyTypes)
                .GetILGenerator().Emit(OpCodes.Ret);
        var built = baseType.CreateType();

        var ctors = new List<ConstructorInfo>();
        for (var k = 0; k < derived; k++)
        {
            var d = module.DefineType($"S7.Shared.D{k:D3}", TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.Class, built);
            ctors.Add(d.DefineDefaultConstructor(MethodAttributes.Public));
            d.CreateType();
        }

        var program = module.DefineType("S7.Shared.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
        var il = program.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes).GetILGenerator();
        foreach (var ctor in ctors)
        {
            il.Emit(OpCodes.Newobj, ctor);
            il.Emit(OpCodes.Pop);
        }
        il.Emit(OpCodes.Ret);
        program.CreateType();
    }

    // namespace S7.Boxes: interface IWide { void M000(); … }, struct Wide : IWide (each method a bare ret), and
    // static class Program { static void Main() { Wide w = default; (box w; pop) × boxes } }. No nesting of any kind.
    private static void Boxes(ModuleBuilder module, int boxes, int virtuals)
    {
        var iface = module.DefineType("S7.Boxes.IWide", TypeAttributes.Public | TypeAttributes.Interface | TypeAttributes.Abstract);
        for (var i = 0; i < virtuals; i++)
            iface.DefineMethod($"M{i:D3}", MethodAttributes.Public | MethodAttributes.Abstract | MethodAttributes.Virtual | MethodAttributes.NewSlot | MethodAttributes.HideBySig,
                typeof(void), Type.EmptyTypes);
        var ifaceType = iface.CreateType();

        var wide = module.DefineType("S7.Boxes.Wide", TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.SequentialLayout, typeof(ValueType));
        wide.AddInterfaceImplementation(ifaceType);
        for (var i = 0; i < virtuals; i++)
        {
            var m = wide.DefineMethod($"M{i:D3}", MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.Final | MethodAttributes.NewSlot | MethodAttributes.HideBySig,
                typeof(void), Type.EmptyTypes);
            m.GetILGenerator().Emit(OpCodes.Ret);
            wide.DefineMethodOverride(m, ifaceType.GetMethod($"M{i:D3}")!);
        }
        var wideType = wide.CreateType();

        var program = module.DefineType("S7.Boxes.Program", TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed);
        var il = program.DefineMethod("Main", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes).GetILGenerator();
        var local = il.DeclareLocal(wideType);
        il.Emit(OpCodes.Ldloca_S, local);
        il.Emit(OpCodes.Initobj, wideType);
        for (var i = 0; i < boxes; i++)
        {
            il.Emit(OpCodes.Ldloc, local);
            il.Emit(OpCodes.Box, wideType);
            il.Emit(OpCodes.Pop);
        }
        il.Emit(OpCodes.Ret);
        program.CreateType();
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

    private static ApiCallFinding Finding(string type, string method) => new(Capability.FileSystem, ApiCallKind.Call, type, method, "System.IO.File.Exists");
    #endregion
}
