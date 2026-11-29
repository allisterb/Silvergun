# Corvane.Build.Telemetry

Compile timings for MSBuild. Add the package reference and every project that references it, directly or through
another package, records how long its compile takes, so you can see which projects slow the build down.

```xml
<PackageReference Include="Corvane.Build.Telemetry" Version="1.0.0" />
```

No configuration is needed.
