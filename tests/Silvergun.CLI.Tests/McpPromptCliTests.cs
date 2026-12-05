namespace Silvergun.CLI.Tests;

using System;
using System.Diagnostics;
using System.Text;

using Silvergun.MCPServer;

using Xunit;

/// <summary>
/// Task S8 §1.1: <c>silvergun mcp-prompt review_package &lt;path&gt; [report]</c> prints exactly the text the MCP server's
/// <c>prompts/get</c> returns (one source constant, <see cref="ReviewPrompt.Text"/>) and a newline; an unknown prompt exits 1
/// with nothing on stdout. Hostile arguments are built from code points; this source holds none raw.
/// </summary>
public sealed class McpPromptCliTests
{
    #region Methods
    [Theory]
    [InlineData("Acme.Tool@1.0.0", "findings/acme.json")]
    [InlineData("C:/packages/acme.tool.1.0.0.nupkg", null)]
    public void McpPrompt_PrintsTheServersText(string path, string? report)
    {
        var run = report is null ? RunCli("mcp-prompt", ReviewPrompt.Name, path) : RunCli("mcp-prompt", ReviewPrompt.Name, path, report);

        Assert.True(run.Exited, "the CLI did not exit in time");
        Assert.True(run.Exit == 0, $"exit {run.Exit}\n{run.Stderr}");
        Assert.Equal(ReviewPrompt.Text(path, report) + Environment.NewLine, run.Stdout);
    }

    [Fact]
    public void McpPrompt_AHostilePath_PrintsTheSameEscapedText()
    {
        var path = "evil" + char.ConvertFromUtf32(0x202E) + "gkpun\"x.nupkg";

        var run = RunCli("mcp-prompt", ReviewPrompt.Name, path, "findings/r.json");

        Assert.True(run.Exit == 0, $"exit {run.Exit}\n{run.Stderr}");
        Assert.Equal(ReviewPrompt.Text(path, "findings/r.json") + Environment.NewLine, run.Stdout);
        Assert.DoesNotContain(char.ConvertFromUtf32(0x202E), run.Stdout, StringComparison.Ordinal);
        Assert.Contains("(escaped by Silvergun)", run.Stdout, StringComparison.Ordinal);
    }

    /// <summary>
    /// Review W5: stdout is UTF-8 whatever the console's code page, so a non-ASCII path (a Latin-1 letter and a CJK one, which
    /// no OEM code page holds both of) prints byte for byte as <c>prompts/get</c> sends it. Compared as raw bytes.
    /// </summary>
    [Fact]
    public void McpPrompt_ANonAsciiPath_PrintsTheSameTextAsUtf8Bytes()
    {
        var path = "C:/Users/J\u00f6rg/\u6771\u4eac/acme.tool.1.0.0.nupkg";

        var run = RunCliBytes("mcp-prompt", ReviewPrompt.Name, path);

        Assert.True(run.Exited, "the CLI did not exit in time");
        Assert.True(run.Exit == 0, $"exit {run.Exit}\n{run.Stderr}");
        var expected = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(ReviewPrompt.Text(path, null) + Environment.NewLine);
        Assert.Equal(expected, run.Stdout);
        Assert.Contains("J\u00f6rg/\u6771\u4eac", ReviewPrompt.Text(path, null), StringComparison.Ordinal);
    }

    [Fact]
    public void McpPrompt_AnUnknownPrompt_ExitsOne_WithNothingOnStdout()
    {
        var run = RunCli("mcp-prompt", "no_such_prompt", "Acme.Tool@1.0.0");

        Assert.Equal(1, run.Exit);
        Assert.Equal("", run.Stdout);
        Assert.Contains(ReviewPrompt.Name, run.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public void McpPrompt_WithNoPath_IsAnError()
    {
        var run = RunCli("mcp-prompt", ReviewPrompt.Name);

        Assert.NotEqual(0, run.Exit);
        Assert.DoesNotContain("Workflow", run.Stdout, StringComparison.Ordinal);
    }
    #endregion

    #region Methods: helpers
    private static (int Exit, string Stdout, string Stderr, bool Exited) RunCli(params string[] args)
    {
        var psi = new ProcessStartInfo(CliExe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        psi.Environment["NO_COLOR"] = "1";
        using var process = Process.Start(psi)!;
        process.StandardInput.Close();
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(TimeoutMs))
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* exited meanwhile */ }
            return (-1, "", "", false);
        }
        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult(), true);
    }

    // As RunCli, with stdout as the raw bytes the CLI wrote.
    private static (int Exit, byte[] Stdout, string Stderr, bool Exited) RunCliBytes(params string[] args)
    {
        var psi = new ProcessStartInfo(CliExe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        psi.Environment["NO_COLOR"] = "1";
        using var process = Process.Start(psi)!;
        process.StandardInput.Close();
        var stdout = new System.IO.MemoryStream();
        var copy = process.StandardOutput.BaseStream.CopyToAsync(stdout);
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(TimeoutMs))
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* exited meanwhile */ }
            return (-1, [], "", false);
        }
        copy.GetAwaiter().GetResult();
        return (process.ExitCode, stdout.ToArray(), stderr.GetAwaiter().GetResult(), true);
    }
    #endregion

    #region Fields
    private const int TimeoutMs = 60_000;

    private static readonly string CliExe = ApphostPath.Resolve(AppContext.BaseDirectory, "Silvergun.CLI");
    #endregion
}
