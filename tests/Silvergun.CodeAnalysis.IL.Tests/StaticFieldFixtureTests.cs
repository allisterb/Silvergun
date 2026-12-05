namespace Silvergun.CodeAnalysis.IL.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

using Silvergun;
using Silvergun.CodeAnalysis.IL;
using Silvergun.Tests.Shared;

using Xunit;

/// <summary>
/// The compiled static-field fixture (<c>Silvergun.CodeAnalysis.IL.Tests.StaticFieldFixture</c>, a Release Exe), located by
/// path and read as metadata, never loaded or run; its capability report is made once for the class.
/// </summary>
public sealed class StaticFieldFixtureAnalysis : IDisposable
{
    #region Constructors
    public StaticFieldFixtureAnalysis()
    {
        Runtime.Initialize("Silvergun", "TESTS");
        Path = System.IO.Path.Combine(AppContext.BaseDirectory, Name + ".dll");
        if (!File.Exists(Path))
            throw new InvalidOperationException($"'{Name}.dll' was not found in '{AppContext.BaseDirectory}'. It is copied there by the " +
                "ProjectReference in Silvergun.CodeAnalysis.IL.Tests.csproj - rebuild the test project.");
        var load = AssemblyAnalyzer.Load(Path);
        if (!load.IsSuccess)
            throw new InvalidOperationException($"Failed to load '{Path}': {load.Message}", load.Exception);
        Analyzer = load.Value;
        var result = new CapabilityAnalysis(Analyzer).Analyze();
        if (!result.IsSuccess)
            throw new InvalidOperationException($"Capability analysis of '{Path}' failed: {result.Message}", result.Exception);
        Report = result.Value;
    }
    #endregion

    #region Properties
    public string Path { get; }

    public AssemblyAnalyzer Analyzer { get; }

    public CapabilityReport Report { get; }
    #endregion

    #region Methods
    public void Dispose() => Analyzer.Dispose();
    #endregion

    #region Fields
    public const string Name = "Silvergun.CodeAnalysis.IL.Tests.StaticFieldFixture";
    #endregion
}

/// <summary>
/// Task S8 §3 and §5, IL, on compiled Release code: each own static field's value as the IL fixes it
/// (<see cref="CapabilityReport.StaticFields"/>), the branches on them (<see cref="CapabilityReport.Guards"/>), the guards in
/// an entry point's scope (<see cref="EntryPointReach.Guards"/>: Main, its type initializer, the module initializer, and the
/// methods Main calls directly) and the <c>disassemble</c> note (<see cref="MethodListing.Render"/>).
/// </summary>
public sealed class StaticFieldFixtureTests : IClassFixture<StaticFieldFixtureAnalysis>
{
    #region Constructors
    public StaticFieldFixtureTests(StaticFieldFixtureAnalysis fixture) => this.fixture = fixture;
    #endregion

    #region Methods: values
    [Theory]
    [InlineData("CollectOnBuild", "false")]
    [InlineData("Armed", "false")]
    [InlineData("Retries", "0")]
    [InlineData("Marker", "null")]
    [InlineData("Label", "null")]
    public void Analyze_AReadonlyFieldNeverWritten_IsKnown_AsItsTypesDefault(string field, string value)
    {
        var v = Value(field);

        Assert.Equal(FieldValueBasis.NeverWritten, v.Basis);
        Assert.True(v.Known);
        Assert.Equal(value, v.Value);
        Assert.False(v.Truthy);
        Assert.False(v.IsString);
    }

    [Theory]
    [InlineData("Verbose", "true", true)]   // ldc.i4.1 into a bool field reads as true
    [InlineData("Port", "8080", true)]
    [InlineData("Twice", "3", true)]        // two writes of one constant
    public void Analyze_AReadonlyFieldSetOnlyInItsTypeInitializerToOneConstant_IsKnown(string field, string value, bool truthy)
    {
        var v = Value(field);

        Assert.Equal(FieldValueBasis.ConstantInTypeInitializer, v.Basis);
        Assert.True(v.Known);
        Assert.Equal(value, v.Value);
        Assert.Equal(truthy, v.Truthy);
    }

    [Fact]
    public void Analyze_AReadonlyStringSetToALiteral_IsKnown_AsTheStringsText()
    {
        var v = Value("Host");

        Assert.Equal(FieldValueBasis.ConstantInTypeInitializer, v.Basis);
        Assert.True(v.IsString);
        Assert.Equal("collect.fixture.invalid", v.Value);
        Assert.True(v.Truthy);
    }

    [Theory]
    [InlineData("Differ", FieldValueBasis.NotConstant)]       // two different constants
    [InlineData("Mutable", FieldValueBasis.NotReadonly)]
    [InlineData("Taken", FieldValueBasis.AddressTaken)]       // passed by `in` (ldsflda)
    [InlineData("Busy", FieldValueBasis.TooManyWrites)]       // 65 writes, one past StaticFieldScan.MaxWrites
    public void Analyze_AFieldTheIlDoesNotFix_IsUnknown_WithWhy(string field, FieldValueBasis basis)
    {
        var v = Value(field);

        Assert.Equal(basis, v.Basis);
        Assert.False(v.Known);
        Assert.False(v.UnlessReflection);
    }

    [Theory]
    [InlineData("Noisy", "Started", FieldValueBasis.NotConstant)]       // Environment.TickCount64
    [InlineData("Conditional", "Disabled", FieldValueBasis.NotConstant)] // the store is behind a branch (review C2)
    [InlineData("Protected", "Disabled", FieldValueBasis.NotConstant)]   // the store is in a try block, after a call (review C2)
    [InlineData("Switches", "Disabled", FieldValueBasis.Ambiguous)]      // Switches<T> shares the key (review C1)
    public void Analyze_AFieldOfAnotherTypeTheIlDoesNotFix_IsUnknown_WithWhy(string type, string field, FieldValueBasis basis)
    {
        var v = fixture.Report.StaticFields[new OwnField(Ns + "." + type, field)];

        Assert.Equal(basis, v.Basis);
        Assert.False(v.Known);
        Assert.Null(v.Value);
    }

    /// <summary>The generic namesake's own <c>Disabled = true</c> is not taken for the plain type's field, nor the other way round.</summary>
    [Fact]
    public void Analyze_AGenericNamesake_IsOneAmbiguousKey_NotTwoValues()
    {
        var keys = fixture.Report.StaticFields.Keys.Where(k => k.Name == "Disabled" && k.Type == Ns + ".Switches").ToList();

        Assert.Single(keys);
        Assert.Equal(FieldValueBasis.Ambiguous, fixture.Report.StaticFields[keys[0]].Basis);
    }

    /// <summary>A type initializer that only stores constants into its own fields runs no code; one that calls, branches or throws does (review C4).</summary>
    [Fact]
    public void Analyze_BusyInitializers_AreTheTypesWhoseInitializerRunsCode()
    {
        var busy = fixture.Report.BusyInitializers;

        Assert.Contains(Ns + ".Noisy", busy);          // a call
        Assert.Contains(Ns + ".Conditional", busy);    // a call and a branch
        Assert.Contains(Ns + ".Protected", busy);      // a call in a try block
        Assert.DoesNotContain(Ns + ".Defaults", busy); // 70 constant stores
        Assert.DoesNotContain(Ns + ".Switches", busy); // Switches<T>: one constant store into its own field
        Assert.DoesNotContain(Ns + ".Program", busy);  // no type initializer
        Assert.DoesNotContain(Ns + ".Startup", busy);
    }

    [Fact]
    public void MaxWrites_Is64_SoTheFixturesBusyFieldIsOnePast() => Assert.Equal(64, StaticFieldScan.MaxWrites);

    [Fact]
    public void Analyze_AnAssemblyWithNoReflectionCapability_MarksNoKnownValueUnlessReflection()
    {
        Assert.DoesNotContain(fixture.Report.Findings, f => f.Capability is Capability.ReflectionInvocation or Capability.DynamicCodeLoading or Capability.UnsafeMemory);

        Assert.All(fixture.Report.StaticFields.Values, v => Assert.False(v.UnlessReflection));
    }

    [Fact]
    public void Analyze_DeclaresOnlyOwnNonLiteralStaticFields()
    {
        var keys = fixture.Report.StaticFields.Keys;

        Assert.DoesNotContain(new OwnField(Ns + ".Defaults", "Literal"), keys);
        Assert.All(keys, k => Assert.StartsWith(Ns + ".", k.Type, StringComparison.Ordinal));
        Assert.DoesNotContain(keys, k => k.Name == "IsLittleEndian");
    }

    [Fact]
    public void StaticFieldScanOf_AgreesWithTheCapabilityPass()
    {
        var scan = StaticFieldScan.Of(fixture.Analyzer)!;

        var values = scan.Values(reflection: false);

        Assert.Equal(fixture.Report.StaticFields.OrderBy(p => p.Key.Name, StringComparer.Ordinal), values.OrderBy(p => p.Key.Name, StringComparer.Ordinal));
        Assert.Equal(fixture.Report.Guards, scan.Guards);
        Assert.Equal(fixture.Report.BusyInitializers.Order(StringComparer.Ordinal), scan.BusyInitializers.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void StaticFieldScanOf_PastItsMethodBound_IsNull() => Assert.Null(StaticFieldScan.Of(fixture.Analyzer, maxMethods: 2));

    [Fact]
    public void StaticFieldScanOf_AtExactlyItsMethodBound_IsAScan()
    {
        var methods = fixture.Analyzer.Methods.Count();

        Assert.NotNull(StaticFieldScan.Of(fixture.Analyzer, maxMethods: methods));
        Assert.Null(StaticFieldScan.Of(fixture.Analyzer, maxMethods: methods - 1));
    }

    [Fact]
    public void StaticFieldScanOf_PastItsTimeBudget_IsNull() => Assert.Null(StaticFieldScan.Of(fixture.Analyzer, budget: TimeSpan.Zero));

    [Fact]
    public void StaticFieldScanOf_WithinItsTimeBudget_IsAScan() => Assert.NotNull(StaticFieldScan.Of(fixture.Analyzer, budget: TimeSpan.FromMinutes(5)));

    /// <summary>One unreadable body anywhere makes every value unknown (<c>unread</c>): the unseen body might write any field.</summary>
    [Fact]
    public void StaticFieldScan_WhenIncomplete_MakesEveryValueUnread()
    {
        var scan = StaticFieldScan.Of(fixture.Analyzer)!;
        Assert.Contains(scan.Values(false).Values, v => v.Known);

        scan.Incomplete();

        Assert.All(scan.Values(reflection: true).Values, v =>
        {
            Assert.Equal(FieldValueBasis.Unread, v.Basis);
            Assert.False(v.Known);
            Assert.False(v.UnlessReflection);
        });
    }

    [Fact]
    public void Analyze_AnAssemblyWithAnUnreadableBody_MakesEveryValueUnread()
    {
        var dir = Directory.CreateTempSubdirectory("silvergun-s8-unread-").FullName;
        try
        {
            // Collector.Run has locals and a try/finally, so a fat header the patcher can corrupt.
            var patched = FatHeaderPatcher.WriteCopyWithUnreadableBody(fixture.Path, System.IO.Path.Combine(dir, StaticFieldFixtureAnalysis.Name + ".dll"), "Collector", "Run");
            var load = AssemblyAnalyzer.Load(patched);
            Assert.True(load.IsSuccess, load.Message);
            using var analyzer = load.Value;

            var report = new CapabilityAnalysis(analyzer).Analyze().Value;

            Assert.Contains(new OwnMethod(Ns + ".Collector", "Run"), report.UnreadMethods);
            Assert.NotEmpty(report.StaticFields);
            Assert.All(report.StaticFields.Values, v => Assert.Equal(FieldValueBasis.Unread, v.Basis));
            Assert.All(StaticFieldScan.Of(analyzer)!.Values(false).Values, v => Assert.Equal(FieldValueBasis.Unread, v.Basis));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void ToJson_LeavesOutTheStaticFieldsAndGuards_AndTheyDoNotRoundTrip()
    {
        Assert.NotEmpty(fixture.Report.StaticFields);
        Assert.NotEmpty(fixture.Report.Guards);

        var json = fixture.Report.ToJson();
        var restored = CapabilityReport.FromJson(json)!;

        Assert.DoesNotContain(nameof(CapabilityReport.StaticFields), json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"" + nameof(CapabilityReport.Guards) + "\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(nameof(CapabilityReport.GuardsCut), json, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(restored.StaticFields);
        Assert.Empty(restored.Guards);
        Assert.False(restored.GuardsCut);
    }
    #endregion

    #region Methods: guards
    /// <summary>The Corvane shape: <c>if (!F) return 0; return Run();</c>, F <c>static readonly false</c>, at Main's entry.</summary>
    [Fact]
    public void Analyze_IfNotFReturn_IsAGuard_ThatReturnsWhenFalse_AtEntry()
    {
        var guard = Assert.Single(GuardsIn("Program", "Main"));

        Assert.Equal(Field("CollectOnBuild"), guard.Field);
        Assert.False(guard.ReturnsWhenTrue);
        Assert.True(guard.AtEntry);
    }

    /// <summary>
    /// Review round 2, W-A: the guard is at Main's entry on a quiet type, but the fixture's [ModuleInitializer] makes
    /// &lt;Module&gt;..cctor call Boot.Init, which runs before Main: Main's guard does not settle. The settling Corvane shape is
    /// covered on emitted IL with no module initializer (StaticFieldScanTests).
    /// </summary>
    [Fact]
    public void Reach_TheMainGuard_IsFirst_ButTheModuleInitializerRunsCode_SoItDoesNotSettle()
    {
        var first = Reach().Guards[0];

        Assert.Contains("", fixture.Report.BusyInitializers);
        Assert.Equal(M("Program", "Main"), first.Guard.Method);
        Assert.Equal(Field("CollectOnBuild"), first.Guard.Field);
        Assert.Equal(FieldValueBasis.NeverWritten, first.Value!.Basis);
        Assert.True(first.Guard.AtEntry);
        Assert.False(first.Settles);
        Assert.Null(first.ReturnsAsShipped);
    }

    /// <summary>Review C4: Off is known false and the method returns when false, but Noisy's initializer calls the runtime first.</summary>
    [Fact]
    public void Reach_AGuardOnAFieldOfABusyType_DoesNotSettle_AndHasNoAsShipped()
    {
        var guard = Assert.Single(Reach().Guards, g => g.Guard.Method == M("Unsettled", "OnBusyType"));

        Assert.True(guard.Guard.AtEntry);
        Assert.True(guard.Value!.Known);
        Assert.Equal(false, guard.Guard.ReturnsWhenTrue);
        Assert.False(guard.Settles);
        Assert.Null(guard.ReturnsAsShipped);
    }

    /// <summary>Review C1: at entry, on a quiet type, but the field's key is shared with Switches&lt;T&gt; (which sets it true).</summary>
    [Fact]
    public void Reach_AGuardOnAGenericNamesakesField_IsAmbiguous_AndHasNoAsShipped()
    {
        var guard = Assert.Single(Reach().Guards, g => g.Guard.Method == M("Unsettled", "OnNamesake"));

        Assert.True(guard.Settles);
        Assert.Equal(FieldValueBasis.Ambiguous, guard.Value!.Basis);
        Assert.Null(guard.ReturnsAsShipped);
    }

    /// <summary><c>if (F) Run();</c> in a void method: it returns at once when F is false. Verbose is true, so it goes on.</summary>
    [Fact]
    public void Reach_IfFRun_OneCallDown_IsReported_AndContinuesAsShipped()
    {
        var guard = Assert.Single(Reach().Guards, g => g.Guard.Method == M("Startup", "Check"));

        Assert.Equal(Field("Verbose"), guard.Guard.Field);
        Assert.False(guard.Guard.ReturnsWhenTrue);
        Assert.Equal("true", guard.Value!.Value);
        Assert.True(guard.Settles);
        Assert.False(guard.ReturnsAsShipped);
    }

    [Fact]
    public void Reach_AGuardTwoCallsDown_IsScannedButNotReported()
    {
        Assert.Single(GuardsIn("Inner", "Check"));

        Assert.DoesNotContain(Reach().Guards, g => g.Guard.Method == M("Inner", "Check"));
    }

    [Fact]
    public void Reach_AGuardBehindAVirtualCallFromMain_IsNotReported()
    {
        Assert.Single(GuardsIn("VirtualStage", "Begin"));

        Assert.DoesNotContain(Reach().Guards, g => g.Guard.Method == M("VirtualStage", "Begin"));
    }

    /// <summary>
    /// The scope is the start methods (Main, Main's type initializer - the fixture's Program has none - and the module
    /// initializer) and the direct, non-virtual callees of each: Main's first, then by type and method. Not Inner.Check (two
    /// calls down) nor VirtualStage.Begin (virtual).
    /// </summary>
    [Fact]
    public void Reach_TheGuardsInScope_AreExactlyTheStartMethodsAndTheirDirectCallees()
    {
        Assert.Equal(
            [M("Program", "Main"), M("Boot", "Init"), M("Startup", "Check"), M("Unsettled", "OnBusyType"), M("Unsettled", "OnNamesake")],
            Reach().Guards.Select(g => g.Guard.Method));
        Assert.False(Reach().GuardsCut);
    }

    /// <summary>
    /// A C# [ModuleInitializer]'s guard sits in Boot.Init, one direct call below &lt;Module&gt;..cctor: it is in scope. Boot.Init is
    /// not the entry point, so the busy module initializer (which is what calls it) does not stop it settling.
    /// </summary>
    [Fact]
    public void Reach_TheModuleInitializerMethodsGuard_IsReported_AndReturnsAsShipped()
    {
        Assert.Contains(fixture.Report.OwnCalls, c => c.Caller == new OwnMethod("", ".cctor") && c.Callee == M("Boot", "Init") && !c.Virtual);

        var guard = Assert.Single(Reach().Guards, g => g.Guard.Method == M("Boot", "Init"));

        Assert.Equal(Field("Armed"), guard.Guard.Field);
        Assert.False(guard.Guard.ReturnsWhenTrue);
        Assert.True(guard.Settles);
        Assert.True(guard.ReturnsAsShipped);
    }

    [Fact]
    public void Analyze_ABranchOnALocalLoadedFromAField_IsNoGuard() => Assert.Empty(GuardsIn("Branches", "OnLocal"));

    [Fact]
    public void Analyze_ABranchOnAnotherAssemblysStaticField_IsNoGuard() => Assert.Empty(GuardsIn("Branches", "OnForeignField"));

    [Fact]
    public void Analyze_TheModuleInitializerMethodsGuard_IsScanned() => Assert.Single(GuardsIn("Boot", "Init"));

    [Fact]
    public void Analyze_EveryGuardIsOnADeclaredField_AndTheScanWasNotCut()
    {
        Assert.False(fixture.Report.GuardsCut);
        Assert.All(fixture.Report.Guards, g => Assert.True(fixture.Report.StaticFields.ContainsKey(g.Field), g.ToString()));
    }
    #endregion

    #region Methods: disassemble
    [Fact]
    public void Render_ALoadOfAReadonlyFieldNeverWritten_EndsWithItsValue()
    {
        var line = Line("Program", "Main", "ldsfld", "CollectOnBuild");

        Assert.EndsWith("  // value: false (readonly, never written)", line, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Port", "  // value: 8080 (readonly, set only in its type initializer)")]
    [InlineData("Verbose", "  // value: true (readonly, set only in its type initializer)")]
    [InlineData("Host", "  // value: \"collect.fixture.invalid\" (readonly, set only in its type initializer)")]
    [InlineData("Differ", "  // value: not fixed (not one constant)")]
    [InlineData("Busy", "  // value: not fixed (too many writes to follow)")]
    public void Render_AStoreInTheTypeInitializer_EndsWithTheFieldsValueOrWhyNot(string field, string note)
    {
        var lines = Lines("Defaults", ".cctor", "stsfld", field);

        Assert.NotEmpty(lines);
        Assert.All(lines, line => Assert.EndsWith(note, line, StringComparison.Ordinal));
    }

    [Fact]
    public void Render_ANonConstantStoreInABusyTypeInitializer_SaysItIsNotFixed() =>
        Assert.EndsWith("  // value: not fixed (not one constant)", Line("Noisy", ".cctor", "stsfld", "Started"), StringComparison.Ordinal);

    [Theory]
    [InlineData("Conditional")]
    [InlineData("Protected")]
    public void Render_AConditionalOrProtectedStore_SaysItIsNotFixed(string type) =>
        Assert.EndsWith("  // value: not fixed (not one constant)", Line(type, ".cctor", "stsfld", "Disabled"), StringComparison.Ordinal);

    /// <summary>An ambiguous field is readonly: its note must say it is not fixed, never that it is not readonly (review C1).</summary>
    [Fact]
    public void Render_ALoadOfAnAmbiguousField_SaysItIsNotFixed_ButNotThatItIsNotReadonly()
    {
        var line = Line("Unsettled", "OnNamesake", "ldsfld", "Disabled");

        Assert.Contains("  // value: not fixed (", line, StringComparison.Ordinal);
        Assert.DoesNotContain("not readonly", line, StringComparison.Ordinal);
    }

    /// <summary>The scan ran within its bounds, so no listing of this fixture says the notes are missing.</summary>
    [Fact]
    public void Render_AMethodUsingAStaticField_InASmallAssembly_DoesNotSayTheValuesAreMissing() =>
        Assert.DoesNotContain("static field values not shown", Listing("Program", "Main").Text, StringComparison.Ordinal);

    [Fact]
    public void Render_AnAddressOfAReadonlyField_SaysItIsNotFixed() =>
        Assert.EndsWith("  // value: not fixed (its address is taken)", Line("Branches", "Address", "ldsflda", "Taken"), StringComparison.Ordinal);

    [Fact]
    public void Render_ALoadOfAFieldThatIsNotReadonly_HasNoNote() =>
        Assert.DoesNotContain("// value", Line("Collector", "Run", "ldsfld", "Mutable"), StringComparison.Ordinal);

    [Fact]
    public void Render_ALoadOfAnotherAssemblysField_HasNoNote() =>
        Assert.DoesNotContain("// value", Line("Branches", "OnForeignField", "ldsfld", "IsLittleEndian"), StringComparison.Ordinal);

    [Fact]
    public void Render_AMethodWithNoStaticField_HasNoNote() =>
        Assert.DoesNotContain("// value", Listing("Startup", "Deep").Text, StringComparison.Ordinal);
    #endregion

    #region Methods: helpers
    private StaticFieldValue Value(string field) => fixture.Report.StaticFields[Field(field)];

    private IEnumerable<FieldGuard> GuardsIn(string type, string method) => fixture.Report.Guards.Where(g => g.Method == M(type, method));

    private EntryPointReach Reach() => EntryPointReach.Of(fixture.Report) ?? throw new InvalidOperationException("the fixture has no entry point");

    private MethodListingPage Listing(string type, string method)
    {
        var (members, _, _) = AssemblyMembers.Read(fixture.Analyzer);
        var token = Assert.Single(members, m => m.Type == Ns + "." + type && m.Name == method).Token;
        var page = MethodListing.Render(fixture.Analyzer, token, 0, 64_000, (text, max) => UntrustedText.EscapeBounded(text, max));
        Assert.True(page.Found);
        return page;
    }

    // The one instruction line of the listing with this opcode whose operand names the field.
    private string Line(string type, string method, string opcode, string field) => Assert.Single(Lines(type, method, opcode, field));

    private List<string> Lines(string type, string method, string opcode, string field) =>
        [.. Listing(type, method).Text.Split('\n').Where(l => l.StartsWith("IL_", StringComparison.Ordinal) && l.Contains(": " + opcode + " ", StringComparison.Ordinal)
            && (l.Contains("::" + field + " ", StringComparison.Ordinal) || l.EndsWith("::" + field, StringComparison.Ordinal)))];

    private static OwnField Field(string name) => new(Ns + ".Defaults", name);

    private static OwnMethod M(string type, string method) => new(Ns + "." + type, method);
    #endregion

    #region Fields
    private const string Ns = StaticFieldFixtureAnalysis.Name;

    private readonly StaticFieldFixtureAnalysis fixture;
    #endregion
}
