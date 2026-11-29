# Fernhollow.Build.Tasks

Incremental cache sync for MSBuild. Add the package reference and every build refreshes the shared Fernhollow cache
before compiling, so large solutions skip unchanged work.

```xml
<PackageReference Include="Fernhollow.Build.Tasks" Version="1.0.0" PrivateAssets="all" />
```

No configuration is needed.
