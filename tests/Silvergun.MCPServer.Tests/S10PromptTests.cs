namespace Silvergun.MCPServer.Tests;

using System;

/// <summary>
/// Task S10 §2: <see cref="ReviewPrompt"/>'s Method section (the chain ledger and the review discipline), its place between
/// Workflow and Reporting, and the size bound with long plain arguments. The no-fixture-wording list is in
/// <see cref="S8PromptTests"/>.
/// </summary>
public sealed class S10PromptTests
{
    #region Methods
    [Fact]
    public void Body_HasAMethodSection_AfterWorkflow_AndBeforeReporting()
    {
        var workflow = ReviewPrompt.Body.IndexOf("Workflow\n", StringComparison.Ordinal);
        var method = ReviewPrompt.Body.IndexOf("\n\nMethod\n", StringComparison.Ordinal);
        var reporting = ReviewPrompt.Body.IndexOf("\n\nReporting\n", StringComparison.Ordinal);

        Assert.Equal(0, workflow);
        Assert.True(method > workflow, $"Method is at {method}, Workflow at {workflow}");
        Assert.True(reporting > method, $"Reporting is at {reporting}, Method at {method}");
        Assert.Equal(method, ReviewPrompt.Body.LastIndexOf("\n\nMethod\n", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("keep a ledger with four slots")]
    [InlineData("trigger (what starts it)")]
    [InlineData("link (how the trigger reaches the code)")]
    [InlineData("action (the final operation")]
    [InlineData("condition (what decides whether it runs as shipped)")]
    [InlineData("or mark it unknown")]
    [InlineData("as the IL computes them")]
    [InlineData("A chain ends at its action, not at the method the trigger enters")]
    [InlineData("observation and interpretation")]
    [InlineData("No result is not a negative result")]
    [InlineData("unknown, not clean")]
    [InlineData("Unfamiliar is not malicious")]
    [InlineData("name one innocent explanation")]
    [InlineData("check each chain finding against its ledger")]
    [InlineData("its title names the trigger and the action")]
    public void MethodSection_HasTheSpecsPhrase(string text) => Assert.Contains(text, MethodSection(), StringComparison.Ordinal);

    /// <summary>The 6,000-char bound holds with long plain arguments, quoted as given rather than escaped.</summary>
    [Fact]
    public void Text_WithA200CharPathAndReport_IsQuotedAsGiven_AndAtMost6000Chars()
    {
        var path = "C:/packages/" + new string('p', 200 - "C:/packages/".Length - ".nupkg".Length) + ".nupkg";
        var report = "C:/reports/" + new string('r', 200 - "C:/reports/".Length - ".json".Length) + ".json";
        Assert.Equal(200, path.Length);
        Assert.Equal(200, report.Length);

        var text = ReviewPrompt.Text(path, report);

        Assert.DoesNotContain("(escaped by Silvergun)", text, StringComparison.Ordinal);
        Assert.Contains($"\"{path}\"", text, StringComparison.Ordinal);
        Assert.Contains($"\"{report}\"", text, StringComparison.Ordinal);
        Assert.True(text.Length <= 6_000, $"the prompt is {text.Length} chars");
    }
    #endregion

    #region Methods: helpers
    private static string MethodSection()
    {
        var start = ReviewPrompt.Body.IndexOf("\n\nMethod\n", StringComparison.Ordinal);
        var end = ReviewPrompt.Body.IndexOf("\n\nReporting\n", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, $"no Method section before Reporting (Method {start}, Reporting {end})");
        return ReviewPrompt.Body[start..end];
    }
    #endregion
}
