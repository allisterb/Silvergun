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
/// </summary>
public sealed record EntryPointReach(OwnMethod EntryPoint, int Reached, bool Cut, IReadOnlyList<ApiCallFinding> Findings)
{
    #region Properties
    /// <summary>Reached methods whose bodies could not be read.</summary>
    public int Unread { get; init; }

    /// <summary>Everything reached was read and the walk was not cut.</summary>
    public bool Complete => !Cut && Unread == 0;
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
        return new EntryPointReach(entry, seen.Count, cut || report.OwnCallsCut, findings) { Unread = seen.Count(report.UnreadMethods.Contains) };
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
