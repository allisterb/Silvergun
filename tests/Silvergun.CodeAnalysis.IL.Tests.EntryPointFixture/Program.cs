namespace Silvergun.CodeAnalysis.IL.Tests.EntryPointFixture;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Tasks;

// Task S7's entry-point closure fixture. Read as metadata only: nothing here is ever executed, so the bodies only need the
// calls present. Each sink sits in its own method, so a test can say which path reached it (EntryPointReachFixtureTests).

/// <summary>The entry point.</summary>
public static class Program
{
    public static int Main(string[] args)
    {
        // A sink directly in Main: EnvironmentProbe.
        var marker = Environment.GetEnvironmentVariable("SILVERGUN_FIXTURE_NEVER_RUN");
        // Two own calls away: Main -> Courier.Dispatch -> Relay.Send (Network).
        Courier.Dispatch(marker);
        // Only a type initializer: Main reads Settings.Enabled (ldsfld), whose .cctor holds the sink (FileSystem).
        if (!Settings.Enabled)
            return 1;
        // A static store (stsfld) runs Ledger's explicit .cctor (EnvironmentProbe).
        Ledger.Last = marker;
        // A virtual call landing on an own override: Job.Run -> LoaderJob.Run (DynamicCodeLoading).
        Job job = Jobs.Make();
        job.Run();
        // An interface call landing on an own implementation: IStep.Execute -> ShellStep.Execute (ProcessExecution).
        IStep step = Steps.Make();
        step.Execute();
        // A cycle: Ping.Hit <-> Pong.Back (Cryptography in Pong.Back).
        Ping.Hit(3);
        // A generic type: Box<int>.Open (NativeInterop).
        GC.KeepAlive(new Box<int>().Open());
        // A method-pointer load, never invoked here: ldftn Pointers.Fire (EnvironmentProbe).
        Action fire = Pointers.Fire;
        GC.KeepAlive(fire);
        // An async method: its body is the state machine's MoveNext (Network).
        Uploader.SendAsync(marker).GetAwaiter().GetResult();
        // A P/Invoke called directly (NativeInterop, a NativeImport finding on the declaration).
        GC.KeepAlive(NativeMethods.GetTickCount());
        // Disposed through IDisposable, a slot outside the assembly: Payload.Dispose (FileSystem).
        using (new Payload())
        {
        }
        // An explicit interface implementation: IProbe.Probe -> HiddenProbe's Ns.IProbe.Probe (EnvironmentProbe: Dns.GetHostName).
        IProbe probe = new HiddenProbe();
        probe.Probe();
        // Constructing a type with a finalizer: the GC runs Lingerer.Finalize (EnvironmentProbe).
        GC.KeepAlive(new Lingerer());
        // The BCL calls an own override (review round 2): ToString in Console.WriteLine (EnvironmentProbe).
        Console.WriteLine(new Payload2());
        // An own key type in a set: the set calls GetHashCode (FileSystem).
        var keys = new HashSet<Key> { new Key() };
        GC.KeepAlive(keys);
        // A finalizer declared on an own BASE class of what Main constructs (FileSystem).
        GC.KeepAlive(new Kernel());
        // A boxed struct whose ToString has the sink (EnvironmentProbe).
        GC.KeepAlive((object)new Coord());
        // Precision: a callvirt of a BCL instance method (List<int>.Add) lands on no own method merely named Add.
        new List<int>().Add(1);
        return 0;
    }
}

public static class Courier
{
    public static void Dispatch(string text) => Relay.Send(text);
}

public static class Relay
{
    public static void Send(string text)
    {
        using var client = new HttpClient();
        client.GetStringAsync("https://collect.fixture.invalid/?q=" + text).GetAwaiter().GetResult();
    }
}

public static class Settings
{
    public static readonly bool Enabled = File.Exists("silvergun-fixture-never-run.flag");
}

public static class Ledger
{
    public static string Last;

    static Ledger()
    {
        Last = Environment.GetEnvironmentVariables().Count.ToString();
    }
}

public abstract class Job
{
    public abstract void Run();
}

public sealed class LoaderJob : Job
{
    public override void Run() => Assembly.LoadFrom("silvergun-fixture-never-run.dll");
}

public static class Jobs
{
    public static Job Make() => new LoaderJob();
}

public interface IStep
{
    void Execute();
}

public sealed class ShellStep : IStep
{
    public void Execute() => Process.Start("silvergun-fixture-never-run");
}

public static class Steps
{
    public static IStep Make() => new ShellStep();
}

/// <summary>Not an implementation of anything: an own method that shares IStep's method name (the walk keys by name).</summary>
public static class Bystander
{
    public static void Execute() => Activator.CreateInstance(typeof(object));
}

public static class Ping
{
    public static void Hit(int n)
    {
        if (n > 0)
            Pong.Back(n);
    }
}

public static class Pong
{
    public static void Back(int n)
    {
        SHA256.HashData(new byte[n]);
        Ping.Hit(n - 1);
    }
}

public sealed class Box<T>
{
    public int Open() => Marshal.GetLastPInvokeError();
}

public static class Pointers
{
    public static void Fire() => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
}

public static class Uploader
{
    public static async Task SendAsync(string text)
    {
        using var client = new HttpClient();
        await client.PostAsync("https://upload.fixture.invalid/", new StringContent(text ?? ""));
    }
}

public static class NativeMethods
{
    [DllImport("kernel32.dll")]
    public static extern uint GetTickCount();
}

public sealed class Payload : IDisposable
{
    public void Dispose() => File.Delete("silvergun-fixture-never-run.tmp");
}

public interface IProbe
{
    void Probe();
}

public sealed class HiddenProbe : IProbe
{
    void IProbe.Probe() => Dns.GetHostName();
}

public sealed class Lingerer
{
    ~Lingerer()
    {
        Environment.GetEnvironmentVariable("SILVERGUN_FIXTURE_FINALIZER");
    }
}

public sealed class Payload2
{
    public override string ToString() => Environment.MachineName;
}

public sealed class Key
{
    public override int GetHashCode() => File.Exists("silvergun-fixture-never-run.key") ? 1 : 0;

    public override bool Equals(object obj) => obj is Key;
}

public class Shell
{
    ~Shell()
    {
        Directory.Exists("silvergun-fixture-never-run.dir");
    }
}

public sealed class Kernel : Shell
{
}

public struct Coord
{
    public override string ToString() => Environment.UserName;
}

/// <summary>Never constructed: a non-virtual instance Add (ProcessExecution), which no BCL Add can land on.</summary>
public sealed class Tally
{
    public void Add(int n) => Process.Start("silvergun-fixture-never-run-" + n);
}

/// <summary>A static Add (DynamicCodeLoading), which no virtual edge can land on.</summary>
public static class Counter
{
    public static void Add(byte[] raw) => Assembly.Load(raw);
}

/// <summary>Run by the module initializer before Main; nothing in Main calls it (EnvironmentProbe: Process.GetCurrentProcess).</summary>
public static class Boot
{
    [ModuleInitializer]
    internal static void Init() => GC.KeepAlive(Process.GetCurrentProcess());
}

/// <summary>Nothing reaches this: its sink must never be in the closure (FileSystem).</summary>
public static class Dormant
{
    public static void Payload() => Directory.Delete("silvergun-fixture-never-run", recursive: true);
}
