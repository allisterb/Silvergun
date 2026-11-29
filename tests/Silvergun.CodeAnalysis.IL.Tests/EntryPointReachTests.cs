namespace Silvergun.CodeAnalysis.IL.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

using Silvergun;
using Silvergun.CodeAnalysis.IL;

using Xunit;

/// <summary>
/// The compiled entry-point fixture (<c>Silvergun.CodeAnalysis.IL.Tests.EntryPointFixture</c>, an Exe), located by path and
/// read as metadata, never loaded or run; its capability report is made once for the class.
/// </summary>
public sealed class EntryPointFixtureAnalysis : IDisposable
{
    #region Constructors
    public EntryPointFixtureAnalysis()
    {
        Runtime.Initialize("Silvergun", "TESTS");
        Path = System.IO.Path.Combine(AppContext.BaseDirectory, Name + ".dll");
        if (!File.Exists(Path))
            throw new InvalidOperationException($"'{Name}.dll' was not found in '{AppContext.BaseDirectory}'. It is copied there by the " +
                "ProjectReference in Silvergun.CodeAnalysis.IL.Tests.csproj - rebuild the test project.");
        var load = AssemblyAnalyzer.Load(Path);
        if (!load.IsSuccess)
            throw new InvalidOperationException($"Failed to load '{Path}': {load.Message}", load.Exception);
        analyzer = load.Value;
        var result = new CapabilityAnalysis(analyzer).Analyze();
        if (!result.IsSuccess)
            throw new InvalidOperationException($"Capability analysis of '{Path}' failed: {result.Message}", result.Exception);
        Report = result.Value;
    }
    #endregion

    #region Properties
    public string Path { get; }

    public CapabilityReport Report { get; }
    #endregion

    #region Methods
    public void Dispose() => analyzer.Dispose();
    #endregion

    #region Fields
    public const string Name = "Silvergun.CodeAnalysis.IL.Tests.EntryPointFixture";

    private readonly AssemblyAnalyzer analyzer;
    #endregion
}

/// <summary>
/// Task S7 §3, IL: the own-assembly calls the capability scan records (<see cref="CapabilityReport.OwnCalls"/>) and the
/// walk from <c>Main</c> over them (<see cref="EntryPointReach"/>), on compiled fixture code. Each sink in the fixture sits
/// in its own method, so the caller of a reached finding says which path reached it.
/// </summary>
public sealed class EntryPointReachFixtureTests : IClassFixture<EntryPointFixtureAnalysis>, IClassFixture<AssemblyAnalyzerFixture>
{
    #region Constructors
    public EntryPointReachFixtureTests(EntryPointFixtureAnalysis fixture, AssemblyAnalyzerFixture library)
    {
        this.fixture = fixture;
        this.library = library;
    }
    #endregion

    #region Methods: what the scan records
    [Fact]
    public void Analyze_AnExe_RecordsItsEntryPoint_AsProgramMain()
    {
        Assert.Equal(new OwnMethod(Ns + ".Program", "Main"), fixture.Report.EntryPoint);
        Assert.False(fixture.Report.OwnCallsCut);
    }

    [Fact]
    public void Analyze_AClassLibrary_HasNoEntryPoint_AndItsWalkIsNull()
    {
        var report = new CapabilityAnalysis(library.Assembly).Analyze().Value;

        Assert.Null(report.EntryPoint);
        Assert.Null(EntryPointReach.Of(report));
    }

    [Theory]
    [InlineData("Program", "Main", "Courier", "Dispatch", false)]          // call
    [InlineData("Courier", "Dispatch", "Relay", "Send", false)]            // call, two away from Main
    [InlineData("Program", "Main", "Settings", ".cctor", false)]           // ldsfld of an own static field
    [InlineData("Program", "Main", "Ledger", ".cctor", false)]             // stsfld of an own static field
    [InlineData("Program", "Main", "Job", "Run", true)]                    // callvirt of an abstract method
    [InlineData("Program", "Main", "IStep", "Execute", true)]              // callvirt of an interface method
    [InlineData("Program", "Main", "Pointers", "Fire", false)]             // ldftn
    [InlineData("Jobs", "Make", "LoaderJob", ".ctor", false)]              // newobj
    [InlineData("Ping", "Hit", "Pong", "Back", false)]                     // the cycle, one way...
    [InlineData("Pong", "Back", "Ping", "Hit", false)]                     // ...and back
    public void Analyze_RecordsTheOwnCall(string callerType, string caller, string calleeType, string callee, bool isVirtual)
    {
        var call = new OwnCall(new OwnMethod(Ns + "." + callerType, caller), new OwnMethod(Ns + "." + calleeType, callee), isVirtual);

        Assert.Contains(call, fixture.Report.OwnCalls);
    }

    // Review round 1 (C1, C2): edges the scan records beyond own-typed callees. Full type keys: the external slot and
    // <Module> (whose type key is "") are not under the fixture's namespace.
    [Theory]
    [InlineData(Ns + ".Program", "Main", CapabilityAnalysis.ExternalSlot, "Dispose", true)]   // callvirt IDisposable::Dispose
    [InlineData(Ns + ".Program", "Main", Ns + ".Lingerer", "Finalize", false)]                 // newobj of a type with a finalizer
    [InlineData(Ns + ".Program", "Main", Ns + ".NativeMethods", "GetTickCount", false)]        // call of a P/Invoke (no body, defined)
    [InlineData(Ns + ".Program", "Main", Ns + ".IProbe", "Probe", true)]                       // callvirt of an interface method
    [InlineData("", ".cctor", Ns + ".Boot", "Init", false)]                                   // the module initializer's call
    // Review round 2: a construction edges to every virtual method of the type and its own bases; the explicit Finalize edge
    // is gone, the base chain covers it (the Lingerer row above now comes from it).
    [InlineData(Ns + ".Program", "Main", Ns + ".Payload2", "ToString", false)]
    [InlineData(Ns + ".Program", "Main", Ns + ".Key", "GetHashCode", false)]
    [InlineData(Ns + ".Program", "Main", Ns + ".Key", "Equals", false)]
    [InlineData(Ns + ".Program", "Main", Ns + ".Shell", "Finalize", false)]
    [InlineData(Ns + ".Program", "Main", Ns + ".Coord", "ToString", false)]
    [InlineData(Ns + ".Program", "Main", CapabilityAnalysis.ExternalSlot, "Add", true)]
    // A callvirt of an own non-virtual method (C# calls instance methods with callvirt) is also a direct edge.
    [InlineData(Ns + ".Program", "Main", Ns + ".Box", "Open", false)]
    public void Analyze_RecordsTheRuntimeDispatchEdge(string callerType, string caller, string calleeType, string callee, bool isVirtual) =>
        Assert.Contains(new OwnCall(new OwnMethod(callerType, caller), new OwnMethod(calleeType, callee), isVirtual), fixture.Report.OwnCalls);

    [Fact]
    public void Analyze_KeepsNoDirectEdge_ToAFinalizerTheTypeLacks() =>
        Assert.DoesNotContain(fixture.Report.OwnCalls, c => c.Callee == new OwnMethod(Ns + ".Payload", "Finalize"));

    [Fact]
    public void Analyze_TheFixtureReadsWhole_SoNothingIsUnread() => Assert.Empty(fixture.Report.UnreadMethods);

    // A newobj could run the type's initializer, but LoaderJob has none, and a direct edge is kept only to a method the
    // assembly defines (S7 test-engineer finding 3).
    [Fact]
    public void Analyze_KeepsNoDirectEdge_ToATypeInitializerTheTypeLacks()
    {
        Assert.DoesNotContain(fixture.Report.OwnCalls, c => c.Callee == new OwnMethod(Ns + ".LoaderJob", ".cctor"));
    }

    [Fact]
    public void Analyze_ACallThroughAGenericInstantiation_IsKeyedOnTheTypeWithoutItsArguments()
    {
        Assert.Contains(fixture.Report.OwnCalls, c => c.Caller == new OwnMethod(Ns + ".Program", "Main") && c.Callee == new OwnMethod(Ns + ".Box", "Open"));
        // Review round 1 (C2): the external slot's own name, "<external>", is the one callee type that holds a '<' by design.
        Assert.DoesNotContain(fixture.Report.OwnCalls, c => c.Callee.Type != CapabilityAnalysis.ExternalSlot && (c.Callee.Type.Contains('<') || c.Callee.Type.Contains('`')));
    }

    [Fact]
    public void Analyze_OwnCalls_NeverNameAnotherAssembly_AreDistinct_AndHaveNoSelfEdge()
    {
        var calls = fixture.Report.OwnCalls;

        Assert.NotEmpty(calls);
        // Review round 1 (C2): a callvirt through a slot outside the assembly is kept as a virtual edge to the external slot,
        // resolved by name to own methods; every other callee is an own type. The module initializer's caller is <Module>,
        // whose type key is "".
        Assert.All(calls, c => Assert.True(c.Callee.Type.StartsWith(Ns + ".", StringComparison.Ordinal) || (c.Callee.Type == CapabilityAnalysis.ExternalSlot && c.Virtual), c.ToString()));
        Assert.All(calls, c => Assert.True(c.Caller.Type.StartsWith(Ns + ".", StringComparison.Ordinal) || c.Caller == new OwnMethod("", ".cctor"), c.ToString()));
        Assert.Equal(calls.Count, calls.Distinct().Count());
        Assert.DoesNotContain(calls, c => c.Caller == c.Callee);
    }

    [Fact]
    public void ToJson_LeavesOutTheEntryPointAndTheOwnCalls_AndTheyDoNotRoundTrip()
    {
        var report = fixture.Report;
        Assert.NotEmpty(report.OwnCalls);

        var json = report.ToJson();
        var restored = CapabilityReport.FromJson(json)!;

        Assert.DoesNotContain(nameof(CapabilityReport.OwnCalls), json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(nameof(CapabilityReport.OwnCallsCut), json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"" + nameof(CapabilityReport.EntryPoint) + "\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.Null(restored.EntryPoint);
        Assert.Empty(restored.OwnCalls);
        Assert.False(restored.OwnCallsCut);
        Assert.Equal(report.Findings, restored.Findings);
    }
    #endregion

    #region Methods: what Main reaches
    [Theory]
    [InlineData("Program", "Main", Capability.EnvironmentProbe)]          // directly in Main
    [InlineData("Relay", "Send", Capability.Network)]                     // two own calls away
    [InlineData("Settings", ".cctor", Capability.FileSystem)]             // only in a .cctor, through a static field Main reads
    [InlineData("Ledger", ".cctor", Capability.EnvironmentProbe)]         // only in a .cctor, through a static field Main writes
    [InlineData("LoaderJob", "Run", Capability.DynamicCodeLoading)]       // an own override, through a virtual call
    [InlineData("ShellStep", "Execute", Capability.ProcessExecution)]     // an own implementation, through an interface call
    [InlineData("Pong", "Back", Capability.Cryptography)]                 // round a cycle
    [InlineData("Box", "Open", Capability.NativeInterop)]                 // in a generic type
    [InlineData("Pointers", "Fire", Capability.EnvironmentProbe)]         // behind a method-pointer load
    [InlineData("NativeMethods", "GetTickCount", Capability.NativeInterop)] // a P/Invoke Main calls (review C1)
    [InlineData("Payload", "Dispose", Capability.FileSystem)]             // using: IDisposable.Dispose, an external slot (C2)
    [InlineData("HiddenProbe", Ns + ".IProbe.Probe", Capability.EnvironmentProbe)] // an explicit interface implementation (C2; the catalog files Dns.GetHostName as a probe)
    [InlineData("Lingerer", "Finalize", Capability.EnvironmentProbe)]     // the finalizer of a type Main constructs (C2)
    [InlineData("Payload2", "ToString", Capability.EnvironmentProbe)]     // Console.WriteLine calls an own override (round 2, C2)
    [InlineData("Key", "GetHashCode", Capability.FileSystem)]             // a set calls an own key's GetHashCode (round 2)
    [InlineData("Shell", "Finalize", Capability.FileSystem)]              // a finalizer on the base of what Main constructs (round 2)
    [InlineData("Coord", "ToString", Capability.EnvironmentProbe)]        // a boxed struct's override (round 2)
    [InlineData("Boot", "Init", Capability.EnvironmentProbe)]             // a [ModuleInitializer], via <Module>..cctor (C2; Process.GetCurrentProcess is a probe)
    public void Of_ReachesTheSink(string type, string method, Capability capability)
    {
        var reach = Reach();

        Assert.Contains(reach.Findings, f => f.Capability == capability && OwnMethod.Of(f.CallerType, f.CallerMethod) == new OwnMethod(Ns + "." + type, method));
    }

    [Fact]
    public void Of_ACycle_Terminates_AndTheWalkIsComplete()
    {
        var reach = Reach();

        Assert.False(reach.Cut);
        Assert.Equal(0, reach.Unread);
        Assert.True(reach.Complete);
        Assert.Equal(new OwnMethod(Ns + ".Program", "Main"), reach.EntryPoint);
        Assert.InRange(reach.Reached, 2, EntryPointReach.MaxMethods);
    }

    /// <summary>
    /// Review round 2 (W-C) flipped this: it pinned the name-only over-approximation, under which IStep.Execute also reached
    /// the static Bystander.Execute. A virtual edge now lands only on own virtual methods (CapabilityReport.VirtualMethods).
    /// </summary>
    [Fact]
    public void Of_AVirtualEdge_DoesNotLandOnAStaticOwnMethodThatOnlySharesTheName()
    {
        Assert.Contains(fixture.Report.Findings, f => f.CallerType == Ns + ".Bystander" && f.CallerMethod == "Execute");

        Assert.DoesNotContain(Reach().Findings, f => f.CallerType == Ns + ".Bystander");
    }

    /// <summary>Review round 2 (W-C): a callvirt of List&lt;int&gt;.Add reaches neither a non-virtual instance Add nor a static Add.</summary>
    [Theory]
    [InlineData("Tally")]
    [InlineData("Counter")]
    public void Of_ABclCallvirt_DoesNotLandOnANonVirtualOwnMethodOfTheName(string type)
    {
        Assert.Contains(fixture.Report.OwnCalls, c => c.Callee == new OwnMethod(CapabilityAnalysis.ExternalSlot, "Add") && c.Virtual);
        Assert.Contains(fixture.Report.Findings, f => f.CallerType == Ns + "." + type && f.CallerMethod == "Add");

        Assert.DoesNotContain(Reach().Findings, f => f.CallerType == Ns + "." + type);
    }

    [Fact]
    public void Analyze_RecordsTheVirtualMethods_AndOnlyThose()
    {
        var virtuals = fixture.Report.VirtualMethods!;

        foreach (var (type, method) in new[] { ("LoaderJob", "Run"), ("ShellStep", "Execute"), ("Payload2", "ToString"), ("Key", "GetHashCode"), ("Shell", "Finalize"), ("Coord", "ToString") })
            Assert.Contains(new OwnMethod(Ns + "." + type, method), virtuals);
        foreach (var (type, method) in new[] { ("Tally", "Add"), ("Counter", "Add"), ("Bystander", "Execute"), ("Relay", "Send") })
            Assert.DoesNotContain(new OwnMethod(Ns + "." + type, method), virtuals);
    }

    [Fact]
    public void Of_NeverReachesAMethodNothingCalls()
    {
        Assert.Contains(fixture.Report.Findings, f => f.CallerType == Ns + ".Dormant" && f.CallerMethod == "Payload");

        Assert.DoesNotContain(Reach().Findings, f => f.CallerType == Ns + ".Dormant");
    }

    [Fact]
    public void Of_EveryReachedFinding_IsOneOfTheAssemblysFindings()
    {
        var reach = Reach();

        Assert.All(reach.Findings, f => Assert.Contains(f, fixture.Report.Findings));
        Assert.True(reach.Findings.Count < fixture.Report.Findings.Count, "the walk reached every finding, the unreached one included");
    }

    /// <summary>
    /// An async method's body is its state machine's <c>MoveNext</c>, which own code never calls: Main calls the kick-off
    /// method, which hands the state machine to the BCL's builder. A payload behind <c>await</c> is as cheap as one behind a
    /// helper (spec D3's reason for the closure), so the walk should reach it.
    /// </summary>
    [Fact]
    public void Of_ReachesTheSinkInAnAsyncMethodMainCalls()
    {
        Assert.Contains(fixture.Report.Findings, f => f.Capability == Capability.Network && f.CallerType.Contains("SendAsync", StringComparison.Ordinal));

        Assert.Contains(Reach().Findings, f => f.Capability == Capability.Network && f.CallerType.Contains("SendAsync", StringComparison.Ordinal));
    }

    [Fact]
    public void Of_WithASmallBound_IsCut()
    {
        var reach = EntryPointReach.Of(fixture.Report, maxMethods: 3)!;

        Assert.True(reach.Cut);
    }

    /// <summary><see cref="EntryPointReach.MaxMethods"/> is "the most methods one walk visits": a cut walk reports no more.</summary>
    [Fact]
    public void Of_WithASmallBound_ReachesNoMoreThanTheBound()
    {
        var reach = EntryPointReach.Of(fixture.Report, maxMethods: 3)!;

        Assert.InRange(reach.Reached, 1, 3);
    }

    [Fact]
    public void Of_WhenTheOwnCallsWereCut_IsCut()
    {
        var reach = EntryPointReach.Of(fixture.Report with { OwnCallsCut = true })!;

        Assert.True(reach.Cut);
    }
    #endregion

    #region Methods: helpers
    private EntryPointReach Reach() => EntryPointReach.Of(fixture.Report) ?? throw new InvalidOperationException("the fixture has no entry point");
    #endregion

    #region Fields
    private const string Ns = EntryPointFixtureAnalysis.Name;

    private readonly EntryPointFixtureAnalysis fixture;
    private readonly AssemblyAnalyzerFixture library;
    #endregion
}

/// <summary>
/// <see cref="EntryPointReach.Of"/> on hand-made reports: the walk's rules without a compiler in the way (task S7, D3), and
/// <see cref="OwnMethod"/>'s keys.
/// </summary>
public sealed class EntryPointReachTests
{
    #region Methods
    [Theory]
    [InlineData("N.Box<System.Int32>", "N.Box")]
    [InlineData("N.Box`1", "N.Box")]
    [InlineData("N.Box<T>", "N.Box")]
    [InlineData("N.Outer.<Run>d__0", "N.Outer.")]
    [InlineData("N.Plain", "N.Plain")]
    [InlineData("", "")]
    public void TypeKey_CutsAtTheFirstAngleBracketOrBacktick(string type, string key) => Assert.Equal(key, OwnMethod.TypeKey(type));

    [Fact]
    public void OwnMethodOf_KeysAnInstantiationAndItsDefinitionAlike() =>
        Assert.Equal(OwnMethod.Of("N.Box`1", "Open"), OwnMethod.Of("N.Box<System.String>", "Open"));

    [Fact]
    public void Of_WithNoEntryPoint_IsNull() => Assert.Null(EntryPointReach.Of(Report(null, [], Call("A", "B"))));

    [Fact]
    public void Of_FollowsCallsTransitively_AndKeepsOnlyTheReachedFindings()
    {
        var report = Report(M("Main"), [Finding("C"), Finding("Unreached")], Call("Main", "B"), Call("B", "C"), Call("Unreached", "C"));

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Equal([Finding("C")], reach.Findings);
    }

    [Fact]
    public void Of_StartsAtTheEntryTypesInitializerToo()
    {
        var report = Report(M("Main"), [Finding("Payload")], Call(".cctor", "Payload"));

        Assert.Equal([Finding("Payload")], EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_ANonVirtualEdge_ReachesOnlyItsCallee()
    {
        var report = Report(M("Main"), [Finding("Other", "Run")], Call("Main", "Run"));

        Assert.Empty(EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_AVirtualEdge_ReachesEveryOwnMethodOfThatName_InAnyType()
    {
        var report = Report(M("Main"), [Finding("Derived", "Run"), Finding("Unrelated", "Run"), Finding("Derived", "Walk")],
            new OwnCall(M("Main"), new OwnMethod("N.Base", "Run"), true));

        var reach = EntryPointReach.Of(report)!;

        Assert.Equal(["N.Derived.Run", "N.Unrelated.Run"], reach.Findings.Select(f => f.CallerType + "." + f.CallerMethod).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Of_ACycle_Terminates()
    {
        var report = Report(M("Main"), [Finding("B")], Call("Main", "A"), Call("A", "B"), Call("B", "A"), Call("B", "Main"));

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Equal([Finding("B")], reach.Findings);
    }

    [Fact]
    public void Of_AFindingInAGenericTypeIsReached_ThroughACallOnAnInstantiation()
    {
        var report = Report(M("Main"), [new ApiCallFinding(Capability.Network, ApiCallKind.Call, "N.Box<T>", "Open", "System.Net.Http.HttpClient.GetAsync")],
            new OwnCall(M("Main"), OwnMethod.Of("N.Box<System.Int32>", "Open"), false));

        Assert.Single(EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_WhenTheOwnCallsWereCut_IsCut_EvenWithNothingToWalk()
    {
        var report = Report(M("Main"), [], Call("Main", "A")) with { OwnCallsCut = true };

        Assert.True(EntryPointReach.Of(report)!.Cut);
    }

    [Fact]
    public void Of_AChainLongerThanTheBound_IsCut()
    {
        var report = Report(M("Main"), [], Chain(20));

        Assert.True(EntryPointReach.Of(report, maxMethods: 5)!.Cut);
    }

    [Fact]
    public void Of_AChainWithinTheDefaultBound_IsComplete()
    {
        var report = Report(M("Main"), [Finding("M10")], Chain(10));

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Single(reach.Findings);
    }

    /// <summary>A method with many callees: the bound holds for the walk as a whole, not per callee list.</summary>
    [Fact]
    public void Of_AFanOutPastTheBound_ReachesNoMoreThanTheBound_AndHoldsNoFindingPastIt()
    {
        var calls = Enumerable.Range(0, 50).Select(i => Call("Main", $"F{i:D2}")).ToArray();
        var findings = Enumerable.Range(0, 50).Select(i => Finding($"F{i:D2}")).ToList();
        var report = Report(M("Main"), findings, calls);

        var reach = EntryPointReach.Of(report, maxMethods: 5)!;

        Assert.True(reach.Cut);
        Assert.InRange(reach.Reached, 1, 5);
        Assert.InRange(reach.Findings.Count, 0, 5);
    }

    /// <summary>
    /// <c>reached</c> is served as the count of the assembly's own methods reached (spec D2). An entry type with no type
    /// initializer has none to count; the walk seeds one anyway.
    /// </summary>
    [Fact]
    public void Of_AMainThatCallsNothing_ReachesOneMethod()
    {
        var report = Report(M("Main"), [Finding("Main")]);

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Equal(1, reach.Reached);
    }
    // ---- review round 2 (W-C): virtual edges land only on virtual methods, when the report lists them ----

    [Fact]
    public void Of_WithVirtualMethods_AVirtualEdgeLandsOnlyOnThem()
    {
        var report = Report(M("Main"), [Finding("Derived", "Run"), Finding("Helper", "Run")],
            new OwnCall(M("Main"), new OwnMethod("N.Base", "Run"), true)) with { VirtualMethods = new HashSet<OwnMethod> { new("N.Derived", "Run") } };

        Assert.Equal([Finding("Derived", "Run")], EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_WithVirtualMethods_AnExternalSlotEdge_SkipsAStaticMethodOfTheName()
    {
        var report = Report(M("Main"), [Finding("Payload", "Dispose"), Finding("Util", "Dispose")],
            new OwnCall(M("Main"), new OwnMethod(CapabilityAnalysis.ExternalSlot, "Dispose"), true)) with { VirtualMethods = new HashSet<OwnMethod> { new("N.Payload", "Dispose") } };

        Assert.Equal([Finding("Payload", "Dispose")], EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_WithVirtualMethods_ADirectEdgeStillReachesANonVirtualMethod()
    {
        var report = Report(M("Main"), [Finding("Add")], Call("Main", "Add")) with { VirtualMethods = new HashSet<OwnMethod>() };

        Assert.Single(EntryPointReach.Of(report)!.Findings);
    }

    // ---- review round 1 ----

    [Fact]
    public void Of_WhenTheOwnCallsWereCut_StillWalksTheKeptEdges()
    {
        var report = Report(M("Main"), [Finding("A"), Finding("B")], Call("Main", "A"), Call("A", "B")) with { OwnCallsCut = true };

        var reach = EntryPointReach.Of(report)!;

        Assert.True(reach.Cut);
        Assert.False(reach.Complete);
        Assert.Equal([Finding("A"), Finding("B")], reach.Findings);
    }

    [Fact]
    public void Of_AnUnreadEntryPoint_IsUnread_AndNotComplete()
    {
        var report = Report(M("Main"), []) with { UnreadMethods = new HashSet<OwnMethod> { M("Main") } };

        var reach = EntryPointReach.Of(report)!;

        Assert.False(reach.Cut);
        Assert.Equal(1, reach.Unread);
        Assert.False(reach.Complete);
    }

    [Fact]
    public void Of_AReachedUnreadCallee_IsCounted_AndNotComplete()
    {
        var report = Report(M("Main"), [Finding("C")], Call("Main", "B"), Call("Main", "C")) with { UnreadMethods = new HashSet<OwnMethod> { M("B") } };

        var reach = EntryPointReach.Of(report)!;

        Assert.Equal(1, reach.Unread);
        Assert.False(reach.Complete);
        Assert.Equal([Finding("C")], reach.Findings);
    }

    [Fact]
    public void Of_AnUnreadMethodNothingReaches_LeavesTheWalkComplete()
    {
        var report = Report(M("Main"), [], Call("Main", "B")) with { UnreadMethods = new HashSet<OwnMethod> { M("Elsewhere") } };

        var reach = EntryPointReach.Of(report)!;

        Assert.Equal(0, reach.Unread);
        Assert.True(reach.Complete);
    }

    [Fact]
    public void Of_AVirtualEdgeThroughTheExternalSlot_ReachesTheOwnMethodOfThatName()
    {
        var report = Report(M("Main"), [Finding("Payload", "Dispose"), Finding("Payload", "Close")],
            new OwnCall(M("Main"), new OwnMethod(CapabilityAnalysis.ExternalSlot, "Dispose"), true));

        Assert.Equal([Finding("Payload", "Dispose")], EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_AVirtualEdge_ReachesAnExplicitImplementation_ByTheNameAfterTheLastDot()
    {
        var report = Report(M("Main"), [Finding("Impl", "N.IFace.Execute"), Finding("Impl", "N.IFace.Other")],
            new OwnCall(M("Main"), new OwnMethod("N.IFace", "Execute"), true));

        Assert.Equal([Finding("Impl", "N.IFace.Execute")], EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_ADirectEdgeToAnExplicitImplementation_IsNotResolvedByName()
    {
        var report = Report(M("Main"), [Finding("Impl", "N.IFace.Execute")], new OwnCall(M("Main"), new OwnMethod("N.Impl", "Execute"), false));

        Assert.Empty(EntryPointReach.Of(report)!.Findings);
    }

    [Fact]
    public void Of_SeedsTheModuleInitializer_WhenItHasABody()
    {
        var report = Report(M("Main"), [Finding("Boot", "Init")], new OwnCall(new OwnMethod("", ".cctor"), new OwnMethod("N.Boot", "Init"), false));

        var reach = EntryPointReach.Of(report)!;

        Assert.Equal([Finding("Boot", "Init")], reach.Findings);
        Assert.Equal(3, reach.Reached);   // Main, <Module>..cctor, Boot.Init
    }

    [Fact]
    public void Of_TwoVirtualSitesOfOneName_BothReachEveryMethodOfIt()
    {
        var report = Report(M("Main"), [Finding("X", "Run"), Finding("Y", "Run")],
            Call("Main", "A"), Call("Main", "B"),
            new OwnCall(M("A"), new OwnMethod("N.Base", "Run"), true), new OwnCall(M("B"), new OwnMethod("N.Other", "Run"), true));

        var reach = EntryPointReach.Of(report)!;

        Assert.Equal(2, reach.Findings.Count);
        Assert.Equal(5, reach.Reached);   // Main, A, B, X.Run, Y.Run
    }

    /// <summary>Thousands of virtual sites of one name over thousands of methods of it: each name is expanded once, not per site.</summary>
    [Fact]
    public void Of_ManyVirtualSitesOfOneName_IsExpandedOnce_AndFinishesQuickly()
    {
        const int n = 4_000;
        var calls = Enumerable.Range(0, n).SelectMany(i => new[]
        {
            new OwnCall(M("Main"), M("Run", $"N.T{i}"), false),
            new OwnCall(M("Run", $"N.T{i}"), new OwnMethod("N.Base", "Run"), true),
        }).ToArray();
        var report = Report(M("Main"), [], calls);

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var reach = EntryPointReach.Of(report, maxMethods: n + 10)!;

        Assert.False(reach.Cut);
        Assert.Equal(n + 1, reach.Reached);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"the walk took {clock.Elapsed}");
    }
    #endregion

    #region Methods: helpers
    private static OwnMethod M(string method, string type = "N.P") => new(type, method);

    private static OwnCall Call(string from, string to) => new(M(from), M(to), false);

    private static OwnCall[] Chain(int length) => [.. Enumerable.Range(0, length).Select(i => Call(i == 0 ? "Main" : $"M{i}", $"M{i + 1}"))];

    private static ApiCallFinding Finding(string method) => Finding("P", method);

    private static ApiCallFinding Finding(string type, string method) =>
        new(Capability.FileSystem, ApiCallKind.Call, "N." + type, method, "System.IO.File.Exists");

    private static CapabilityReport Report(OwnMethod? entry, System.Collections.Generic.IReadOnlyList<ApiCallFinding> findings, params OwnCall[] calls) =>
        new("A", "A.dll", DateTimeOffset.UnixEpoch, findings, 1, 1, 0, []) { EntryPoint = entry, OwnCalls = calls };
    #endregion
}
