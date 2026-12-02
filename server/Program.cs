using DXVault.Server.Models;
using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

var dataRel = builder.Configuration["DXVault:DataDirectory"] ?? "data";
var dataDir = Path.IsPathRooted(dataRel)
    ? dataRel
    : Path.Combine(builder.Environment.ContentRootPath, dataRel);
var keysDir = Path.Combine(dataDir, "keys");
Directory.CreateDirectory(keysDir);

builder.Services.AddDataProtection()
    .SetApplicationName("DXVault")
    .PersistKeysToFileSystem(new DirectoryInfo(keysDir));

builder.Services.AddSingleton<VaultDatabase>();
builder.Services.AddSingleton<IProxyRunner, LocalCliProxyRunner>();
builder.Services.AddSingleton<InventorySyncService>();

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

var api = app.MapGroup("/api");

api.MapGet("/health", () => Results.Ok(new { status = "ok", service = "dxvault-server" }));

api.MapGet("/summary", (VaultDatabase db) => Results.Ok(db.GetSummary()));

api.MapGet("/targets", (VaultDatabase db) => Results.Ok(db.ListTargets()));

api.MapPost("/targets", (TargetCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Endpoint) || string.IsNullOrWhiteSpace(req.Username))
    {
        return Results.BadRequest(new { error = "Name, Endpoint and Username are required." });
    }
    var created = db.CreateTarget(req);
    return Results.Created($"/api/targets/{created.Id}", created);
});

api.MapPut("/targets/{id}", (string id, TargetUpdateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Endpoint) || string.IsNullOrWhiteSpace(req.Username))
    {
        return Results.BadRequest(new { error = "Name, Endpoint and Username are required." });
    }
    var updated = db.UpdateTarget(id, req);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

api.MapDelete("/targets/{id}", (string id, VaultDatabase db) =>
    db.DeleteTarget(id) ? Results.NoContent() : Results.NotFound());

api.MapPost("/targets/{id}/sync", async (string id, InventorySyncService sync, CancellationToken ct) =>
{
    var result = await sync.SyncTargetAsync(id, ct);
    return result is null ? Results.NotFound() : Results.Ok(result);
});

api.MapPost("/targets/sync-all", async (InventorySyncService sync, CancellationToken ct) =>
{
    var results = await sync.SyncAllAsync(ct);
    return Results.Ok(results);
});

api.MapGet("/hosts", (string? targetId, VaultDatabase db) => Results.Ok(db.ListHosts(targetId)));

api.MapGet("/vms", (string? targetId, string? search, string? powerState, bool? cbtOnly, VaultDatabase db) =>
    Results.Ok(db.ListVms(targetId, search, powerState, cbtOnly)));

app.Run();
