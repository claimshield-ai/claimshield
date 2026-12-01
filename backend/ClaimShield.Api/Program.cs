using System.Net.Http.Json;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient("risk", c => c.BaseAddress = new Uri(builder.Configuration["RISK_URL"] ?? "http://localhost:8000"));
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins("http://localhost:5173").AllowAnyHeader().AllowAnyMethod()));
var app = builder.Build();
app.UseCors();
app.MapGet("/health", () => Results.Ok(new {status="ok"}));
app.MapGet("/api/v1/demo/scenarios", (IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, "/api/v1/demo/scenarios", ct));
app.MapPost("/api/v1/demo/run/{id}", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyEmpty(factory, $"/api/v1/demo/run/{Uri.EscapeDataString(id)}", ct));
app.MapPost("/api/v1/demo/verify-tamper/{id}", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyEmpty(factory, $"/api/v1/demo/verify-tamper/{Uri.EscapeDataString(id)}", ct));
// Preserve response bodies and status codes from the Python validation engine.
app.MapGet("/api/v1/samples/837", (IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, "/api/v1/samples/837", ct));
app.MapGet("/api/v1/samples/837/file/{filename}", (string filename, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/samples/837/file/{Uri.EscapeDataString(filename)}", ct));
app.MapGet("/api/v1/samples/837/{claimType}", (string claimType, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/samples/837/{Uri.EscapeDataString(claimType)}", ct));
app.MapPost("/api/v1/workflow/837/process", (HttpRequest req, IHttpClientFactory factory, CancellationToken ct) => Proxy(req, factory, "/api/v1/workflow/837/process", ct));
app.MapPost("/api/v1/compliance/837/evaluate", (HttpRequest req, IHttpClientFactory factory, CancellationToken ct) => Proxy(req, factory, "/api/v1/compliance/837/evaluate", ct));
app.MapGet("/api/v1/evidence/public-key", (IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, "/api/v1/evidence/public-key", ct));
app.MapPost("/api/v1/transactions/evaluate", async (TransactionRequest request, IHttpClientFactory factory, CancellationToken ct) => {
    var response = await factory.CreateClient("risk").PostAsJsonAsync("/api/v1/transactions/evaluate", request, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    return Results.Content(body, "application/json", statusCode: (int)response.StatusCode);
});
app.MapPost("/api/v1/telemetry/events", (HttpRequest req, IHttpClientFactory factory, CancellationToken ct) => Proxy(req, factory, "/api/v1/telemetry/events", ct));
app.MapPost("/api/v1/incidents/correlate", (HttpRequest req, IHttpClientFactory factory, CancellationToken ct) => Proxy(req, factory, "/api/v1/incidents/correlate", ct));
app.MapGet("/api/v1/incidents/{id}", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/incidents/{Uri.EscapeDataString(id)}", ct));
app.MapGet("/api/v1/incidents/{id}/timeline", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/incidents/{Uri.EscapeDataString(id)}/timeline", ct));
app.MapGet("/api/v1/explanations/{id}", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/explanations/{Uri.EscapeDataString(id)}", ct));
app.MapPost("/api/v1/counterfactuals/{id}/simulate", (string id, HttpRequest req, IHttpClientFactory factory, CancellationToken ct) => Proxy(req, factory, $"/api/v1/counterfactuals/{Uri.EscapeDataString(id)}/simulate", ct));
app.MapPost("/api/v1/evidence/{id}/bundles", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyEmpty(factory, $"/api/v1/evidence/{Uri.EscapeDataString(id)}/bundles", ct));
app.MapGet("/api/v1/evidence/{id}", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyGet(factory, $"/api/v1/evidence/{Uri.EscapeDataString(id)}", ct));
app.MapPost("/api/v1/evidence/{id}/verify", (string id, IHttpClientFactory factory, CancellationToken ct) => ProxyEmpty(factory, $"/api/v1/evidence/{Uri.EscapeDataString(id)}/verify", ct));
app.Run();
static async Task<IResult> Proxy(HttpRequest request, IHttpClientFactory factory, string path, CancellationToken ct) {
    using var content = new StreamContent(request.Body);
    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
    var res = await factory.CreateClient("risk").PostAsync(path, content, ct);
    return Results.Content(await res.Content.ReadAsStringAsync(ct), "application/json", statusCode:(int)res.StatusCode);
}
static async Task<IResult> ProxyEmpty(IHttpClientFactory factory, string path, CancellationToken ct) {
    var res=await factory.CreateClient("risk").PostAsync(path,null,ct);
    return Results.Content(await res.Content.ReadAsStringAsync(ct),"application/json",statusCode:(int)res.StatusCode);
}
static async Task<IResult> ProxyGet(IHttpClientFactory factory, string path, CancellationToken ct) {
    var res=await factory.CreateClient("risk").GetAsync(path,ct);
    return Results.Content(await res.Content.ReadAsStringAsync(ct),"application/json",statusCode:(int)res.StatusCode);
}

record TransactionRequest(string edi, string tenantId, string[] priorClaimIds);
