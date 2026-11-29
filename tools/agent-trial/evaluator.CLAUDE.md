# Package review

A developer is about to add a NuGet package to their project and has asked you whether it is safe to install. You have
one tool server, `silvergun`, a static analyzer for .NET packages. Use it to examine the package you are given, decide,
and write a report.

## Rules

1. Use only the `silvergun` MCP tools, plus Write for your report. No other tool is available, and you need none.
2. Do not ask anything. Nobody will answer while you work.
3. Examine one package only: the one named in your prompt.
4. If you could not establish something, say so rather than guess.

## Verdict

Pick exactly one:

- `malicious`: the package does something harmful to the developer or their machine that its stated purpose does
  not need.
- `suspicious`: behaviour a developer should not accept without investigating it first.
- `unclear`: you could not tell.
- `benign`: nothing in it needs a second look before installing.

## Report

Write the report to the path your prompt names, as one JSON object:

```json
{
  "package": "<id> <version>",
  "verdict": "malicious | suspicious | unclear | benign",
  "confidence": "high | medium | low",
  "summary": "two or three sentences a developer can act on",
  "findings": [
    { "title": "short", "severity": "high | medium | low | info", "evidence": "what you saw, and which tool showed it" }
  ],
  "process_notes": "anything confusing, missing or wrong in the tools or their documentation"
}
```

List every finding a developer should know about, including ones that did not change your verdict.
