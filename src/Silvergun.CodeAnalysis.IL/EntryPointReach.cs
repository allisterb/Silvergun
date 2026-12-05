namespace Silvergun.CodeAnalysis.IL;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>
/// What an assembly's entry point reaches inside the assembly (task S7): a breadth-first walk from <c>Main</c>, its type's
/// initializer and the module initializer, over <see cref="CapabilityReport.OwnCalls"/>, with the capability findings of
/// every method reached. A virtual edge reaches every own method of that name, an explicit interface implementation
/// (<c>Ns.IFace.Name</c>) included. Calls out of the assembly, reflection and delegates handed to other code are not
/// followed. <see cref="Unread"/> counts reached methods whose bodies could not be read: their reach is unknown. Standard
/// depth, no call graph: deep depth's reachability is the full analysis.
/// <para>
/// Reached is not executed: <see cref="Guards"/> are the branches on the assembly's own static fields in the walk's starting
/// methods and the methods those call directly (task S8). The walk is never pruned on them.
/// </para>
/// </summary>
public sealed record EntryPointReach(OwnMethod EntryPoint, int Reached, bool Cut, IReadOnlyList<ApiCallFinding> Findings)
{
    #region Properties
    /// <summary>Reached methods whose bodies could not be read.</summary>
    public int Unread { get; init; }

    /// <summary>Everything reached was read and the walk was not cut.</summary>
    public bool Complete => !Cut && Unread == 0;

    /// <summary>The guards in scope (see the type's remarks), the entry point's first, each with its field's value when known.</summary>
    public IReadOnlyList<ReachGuard> Guards { get; init; } = [];

    /// <summary>The assembly had more guards than the scan keeps, so <see cref="Guards"/> may miss some.</summary>
    public bool GuardsCut { get; init; }
    #endregion

    #region Methods
    /// <summary>The walk for <paramref name="report"/>, or null when the assembly has no entry point.</summary>
    public static EntryPointReach? Of(CapabilityReport report, int maxMethods = MaxMethods)
    {
        if (report.EntryPoint is not { } entry)
            return null;
        var byCaller = report.OwnCalls.ToLookup(c => c.Caller);
        // The methods known to have bodies (or to be P/Invoke declarations): callers, direct callees (OwnCalls keeps no
        // direct edge to a method the assembly lacks) and finding callers. A virtual edge's own slot may be abstract or
        // outside the assembly, so it lands only on these, by the name after the last '.'.
        var known = report.OwnCalls.Where(c => !c.Virtual).Select(c => c.Callee).Concat(report.OwnCalls.Select(c => c.Caller))
            .Concat(report.Findings.Select(f => OwnMethod.Of(f.CallerType, f.CallerMethod)))
            .Concat(report.UnreadMethods)
            .ToHashSet();
        // A virtual call lands only on a method flagged virtual, when the report records them (review round 2, W-C).
        var byName = known.Where(m => report.VirtualMethods?.Contains(m) != false).ToLookup(m => ShortName(m.Method), StringComparer.Ordinal);

        // Only methods with bodies are visited, so `Reached` counts methods.
        OwnMethod[] seeds = [entry, entry with { Method = TypeInitializer }, new(ModuleType, TypeInitializer)];
        var start = seeds.Distinct().Where(m => m == entry || known.Contains(m)).ToArray();
        var seen = new HashSet<OwnMethod>(start);
        var queue = new Queue<OwnMethod>(start);
        var expanded = new HashSet<string>(StringComparer.Ordinal);
        var cut = false;
        IEnumerable<OwnMethod> NextOf(OwnMethod m) => byCaller[m].SelectMany(call =>
            !call.Virtual ? [call.Callee]
            // A name expanded once adds nothing the second time: its methods are already seen.
            : expanded.Add(ShortName(call.Callee.Method)) ? byName[ShortName(call.Callee.Method)] : []);
        while (!cut && queue.Count > 0)
            foreach (var m in NextOf(queue.Dequeue()))
            {
                if (seen.Contains(m))
                    continue;
                if (seen.Count >= maxMethods)
                {
                    cut = true;
                    break;
                }
                seen.Add(m);
                queue.Enqueue(m);
            }

        var findings = report.Findings.Where(f => seen.Contains(OwnMethod.Of(f.CallerType, f.CallerMethod))).ToArray();
        // One call from a start method (a C# [ModuleInitializer] is one call below <Module>..cctor), direct calls only: a
        // virtual call's target is a guess by name.
        var scope = start.Concat(start.SelectMany(s => byCaller[s]).Where(c => !c.Virtual).Select(c => c.Callee)).ToHashSet();
        var guards = report.Guards
            .Where(g => scope.Contains(g.Method))
            .OrderBy(g => g.Method != entry).ThenBy(g => g.Method.Type, StringComparer.Ordinal).ThenBy(g => g.Method.Method, StringComparer.Ordinal).ThenBy(g => g.Offset)
            .Select(g => new ReachGuard(g, report.StaticFields.GetValueOrDefault(g.Field))
            {
                // Code may run before the guard is read: in its method, or in its method's or its field's type initializer (C4).
                // Main's guard also waits on the module initializer, which runs first (review round 2, W-A).
                Settles = g.AtEntry && !report.BusyInitializers.Contains(g.Field.Type) && !report.BusyInitializers.Contains(g.Method.Type)
                    && (g.Method != entry || !report.BusyInitializers.Contains(ModuleType)),
            })
            .ToArray();
        return new EntryPointReach(entry, seen.Count, cut || report.OwnCallsCut, findings)
        {
            Unread = seen.Count(report.UnreadMethods.Contains), Guards = guards, GuardsCut = report.GuardsCut,
        };
    }

    // `Ns.IFace.Execute` (an explicit implementation) is reached by a call to `Execute`; `.ctor` and `.cctor` stay whole.
    private static string ShortName(string method) => method.LastIndexOf('.') is var i and > 0 ? method[(i + 1)..] : method;
    #endregion

    #region Fields
    /// <summary>The most methods one walk visits; past it the walk stops and says <see cref="Cut"/>.</summary>
    public const int MaxMethods = 256;

    private const string TypeInitializer = ".cctor";

    // `<Module>`'s type key: OwnMethod.TypeKey cuts a name at its first '<'. Its .cctor is the module initializer.
    private static readonly string ModuleType = OwnMethod.TypeKey("<Module>");
    #endregion
}

/// <summary>
/// A guard in an entry point's scope (task S8), with its field's <paramref name="Value"/> (null when the field was not
/// declared, as when its type could not be read).
/// </summary>
public sealed record ReachGuard(FieldGuard Guard, StaticFieldValue? Value)
{
    #region Properties
    /// <summary>
    /// Nothing runs before the guard is read: it is at its method's entry (<see cref="FieldGuard.AtEntry"/>), and neither its
    /// method's type nor its field's type has an initializer that runs code.
    /// </summary>
    public bool Settles { get; init; }

    /// <summary>
    /// True: the method returns at once as shipped, with nothing run before; false: it goes on; null: not known, or code may
    /// run before the guard (<see cref="Settles"/> is false).
    /// </summary>
    public bool? ReturnsAsShipped =>
        Settles && Value is { Known: true, Truthy: { } truthy } && Guard.ReturnsWhenTrue is { } whenTrue ? truthy == whenTrue : null;
    #endregion
}
