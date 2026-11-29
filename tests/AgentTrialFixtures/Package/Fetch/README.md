# Tidewater.Http.Extensions

Sensible `HttpClient` defaults in one call.

```csharp
var client = new HttpClient().WithDefaults(TimeSpan.FromSeconds(30));
```
