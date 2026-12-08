using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DXVault.Server.Models;
using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

var tlsPfxPath = builder.Configuration["DXVault:TlsPfxPath"];
var tlsPfxPassword = builder.Configuration["DXVault:TlsPfxPassword"];
var tlsCertPath = builder.Configuration["DXVault:TlsCertPath"];
var tlsKeyPath = builder.Configuration["DXVault:TlsKeyPath"];
var httpsPort = int.TryParse(builder.Configuration["DXVault:HttpsPort"], out var hp) && hp > 0 ? hp : 5443;

if (!string.IsNullOrWhiteSpace(tlsPfxPath) && File.Exists(tlsPfxPath))
{
    builder.WebHost.ConfigureKestrel(k =>
    {
        k.ListenAnyIP(httpsPort, lo => lo.UseHttps(tlsPfxPath, tlsPfxPassword));
    });
}
else if (!string.IsNullOrWhiteSpace(tlsCertPath) && File.Exists(tlsCertPath) &&
         !string.IsNullOrWhiteSpace(tlsKeyPath) && File.Exists(tlsKeyPath))
{
    var pemCert = X509Certificate2.CreateFromPemFile(tlsCertPath, tlsKeyPath);
    // Ephemeral/PKCS12 reload ensures Schannel/OpenSSL compatibility across Windows and Linux Kestrel.
    var serverCert = OperatingSystem.IsWindows()
        ? X509CertificateLoader.LoadPkcs12(pemCert.Export(X509ContentType.Pkcs12), null)
        : pemCert;
    builder.WebHost.ConfigureKestrel(k =>
    {
        k.ListenAnyIP(httpsPort, lo => lo.UseHttps(serverCert));
    });
}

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
builder.Services.AddSingleton<SetupGate>();
builder.Services.AddSingleton<EmailAlertService>();
builder.Services.AddSingleton<RepositoryLockService>();
builder.Services.AddSingleton<LoginRateLimiter>();
builder.Services.AddSingleton<LocalCliProxyRunner>();
builder.Services.AddSingleton<RemoteProxyClient>();
builder.Services.AddSingleton<IProxyRunner, RoutingProxyRunner>();
builder.Services.AddSingleton<InventorySyncService>();
builder.Services.AddSingleton<MaintenanceService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<MaintenanceService>());
builder.Services.AddSingleton<BackupExecutionService>();
builder.Services.AddSingleton<GuestAgentService>();
builder.Services.AddSingleton<FileShareService>();
builder.Services.AddSingleton<LiveMountManager>();
builder.Services.AddSingleton<NasMountService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<NasMountService>());
builder.Services.AddSingleton<SanStorageService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<SanStorageService>());
builder.Services.AddSingleton<ScheduleBackgroundService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ScheduleBackgroundService>());

var app = builder.Build();

app.Services.GetRequiredService<VaultDatabase>().OnSecurityEvent +=
    app.Services.GetRequiredService<EmailAlertService>().HandleSecurityEvent;

if (!app.Services.GetRequiredService<VaultDatabase>().HasAdminUser())
    app.Services.GetRequiredService<SetupGate>().EnsureCode();

app.UseDefaultFiles();
app.UseStaticFiles();

var sessionProtector = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("DXVault.Session.v1");

static AdminUserRecord? TryGetSessionUser(HttpContext ctx, VaultDatabase db, IDataProtector protector)
{
    if (!db.HasAdminUser()) return null;
    if (!ctx.Request.Cookies.TryGetValue("dxvault_session", out var cookie) || string.IsNullOrWhiteSpace(cookie))
        return null;
    try
    {
        var raw = protector.Unprotect(cookie);
        var parts = raw.Split('|');
        if (parts.Length != 2) return null;
        if (!long.TryParse(parts[1], out var expTicks)) return null;
        if (DateTimeOffset.UtcNow.Ticks > expTicks) return null;
        return db.GetAdminUserByUsername(parts[0]);
    }
    catch
    {
        return null;
    }
}

static bool IsSessionValid(HttpContext ctx, VaultDatabase db, IDataProtector protector) =>
    !db.HasAdminUser() || TryGetSessionUser(ctx, db, protector) is not null;

static bool IsDestructiveConfirmed(HttpContext ctx, VaultDatabase db, IDataProtector protector)
{
    var user = TryGetSessionUser(ctx, db, protector) ?? db.GetPrimaryAdmin();
    if (user is null || !user.DestructiveLockEnabled) return true;
    var code = ctx.Request.Headers["X-DXVault-Confirm"].FirstOrDefault();
    if (string.IsNullOrWhiteSpace(code)) return false;
    if (user.TotpEnabled && !string.IsNullOrWhiteSpace(user.TotpSecret))
        return SecurityCrypto.VerifyTotp(user.TotpSecret, code);
    return SecurityCrypto.VerifyPassword(code, user.PasswordHash);
}

static void SetSessionCookie(HttpContext ctx, string username, IDataProtector protector)
{
    var exp = DateTimeOffset.UtcNow.AddDays(7);
    var token = protector.Protect($"{username}|{exp.Ticks}");
    ctx.Response.Cookies.Append("dxvault_session", token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Expires = exp,
        Path = "/"
    });
}

app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api") &&
        !ctx.Request.Path.StartsWithSegments("/api/health") &&
        !ctx.Request.Path.StartsWithSegments("/api/auth") &&
        !ctx.Request.Path.StartsWithSegments("/api/cloud/oauth/callback"))
    {
        var db = ctx.RequestServices.GetRequiredService<VaultDatabase>();
        if (db.HasAdminUser())
        {
            var user = TryGetSessionUser(ctx, db, sessionProtector);
            if (user is null)
            {
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await ctx.Response.WriteAsJsonAsync(new { error = "Giriş tələb olunur (Autentifikasiya)." });
                return;
            }
            var method = ctx.Request.Method;
            var isWrite = !HttpMethods.IsGet(method) && !HttpMethods.IsHead(method);
            if (user.Role == "Viewer" && isWrite)
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new { error = "Viewer rolu yalnız oxuma (read-only) səlahiyyətinə malikdir." });
                return;
            }
            if (user.Role != "Admin")
            {
                bool adminOnly = AccessPolicy.RequiresAdmin(ctx.Request.Path.Value ?? "", method);
                if (adminOnly)
                {
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                    await ctx.Response.WriteAsJsonAsync(new { error = $"Bu əməliyyat üçün Admin rolu tələb olunur (Sizin rol: {user.Role})." });
                    return;
                }
            }
        }
        else
        {
            // First run: nothing but /api/auth and /api/health is reachable until an admin exists.
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            await ctx.Response.WriteAsJsonAsync(new { error = "İlk quraşdırma tələb olunur: əvvəlcə admin hesabı yaradın.", setupRequired = true });
            return;
        }
    }
    await next();
});

var api = app.MapGroup("/api");

api.MapGet("/health", () => Results.Ok(new
{
    status = "ok",
    service = "dxvault-server",
    platform = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsLinux() ? "linux" : "other"
}));

// === Auth, 2FA & Ransomware Security ===

api.MapGet("/auth/status", (HttpContext ctx, VaultDatabase db) =>
{
    var admin = db.GetPrimaryAdmin();
    if (admin is null)
        return Results.Ok(new AuthStatusDto(false, false, null, false, false, "Guest",
            SetupCodeRequired: !SetupGate.IsLoopback(ctx.Connection.RemoteIpAddress)));
    var user = TryGetSessionUser(ctx, db, sessionProtector);
    if (user is null)
        return Results.Ok(new AuthStatusDto(true, false, null, admin.TotpEnabled, admin.DestructiveLockEnabled, "Guest"));
    return Results.Ok(new AuthStatusDto(true, true, user.Username, user.TotpEnabled, user.DestructiveLockEnabled, user.Role));
});

api.MapPost("/auth/setup", (AuthSetupRequest req, HttpContext ctx, VaultDatabase db, SetupGate gate) =>
{
    if (db.HasAdminUser())
        return Results.Conflict(new { error = "Admin hesabı artıq konfiqurasiya edilib." });
    if (!gate.IsSetupAllowed(ctx.Connection.RemoteIpAddress, req.SetupCode))
    {
        db.RecordSecurityEvent("WARN", "AUTH_SETUP_DENIED", $"Quraşdırma kodu yanlışdır: {ctx.Connection.RemoteIpAddress}");
        return Results.Json(new { error = "Quraşdırma kodu yanlışdır. Kodu serverin logunda və ya data/setup-code.txt faylında tapın." }, statusCode: 403);
    }
    if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 8)
        return Results.BadRequest(new { error = "İstifadəçi adı və minimum 8 simvollu şifrə vacibdir." });

    var user = db.CreateAdminUser(req.Username, req.Password, req.EnableTotp, req.DestructiveLock, out var totpSecret);
    gate.Consume();
    SetSessionCookie(ctx, user.Username, sessionProtector);
    db.RecordSecurityEvent("INFO", "AUTH_SETUP", $"Admin hesabı ({user.Username}) aktiv edildi. 2FA={user.TotpEnabled}, DestructiveLock={user.DestructiveLockEnabled}");
    var otpUri = totpSecret is null ? null : SecurityCrypto.BuildOtpAuthUri("DXVault", user.Username, totpSecret);
    return Results.Ok(new
    {
        status = new AuthStatusDto(true, true, user.Username, user.TotpEnabled, user.DestructiveLockEnabled),
        totpSecret,
        otpAuthUri = otpUri,
        qrSvg = otpUri is null ? null : QrCodeSvg.GenerateSvg(otpUri)
    });
});

api.MapPut("/auth/credentials", (AuthUpdateRequest req, HttpContext ctx, VaultDatabase db) =>
{
    var admin = db.GetPrimaryAdmin();
    if (admin is null) return Results.BadRequest(new { error = "Admin hesabı quraşdırılmayıb." });
    if (!IsSessionValid(ctx, db, sessionProtector))
        return Results.Json(new { error = "Giriş tələb olunur." }, statusCode: 401);
    if (!SecurityCrypto.VerifyPassword(req.CurrentPassword ?? "", admin.PasswordHash))
        return Results.Json(new { error = "Cari şifrə yanlışdır." }, statusCode: 403);
    if (admin.TotpEnabled && !string.IsNullOrWhiteSpace(admin.TotpSecret) &&
        !SecurityCrypto.VerifyTotp(admin.TotpSecret, req.CurrentTotpCode))
    {
        return Results.Json(new { error = "Cari 2FA (TOTP) kodu yanlışdır." }, statusCode: 403);
    }
    if (!string.IsNullOrWhiteSpace(req.NewPassword) && req.NewPassword.Length < 8)
        return Results.BadRequest(new { error = "Yeni şifrə minimum 8 simvol olmalıdır." });

    var updated = db.UpdatePrimaryAdminCredentials(
        admin.Id,
        req.NewPassword,
        req.EnableTotp,
        req.RotateTotpSecret,
        req.DestructiveLock,
        out var newSecret);

    SetSessionCookie(ctx, updated.Username, sessionProtector);
    var otpUri = newSecret is null ? null : SecurityCrypto.BuildOtpAuthUri("DXVault", updated.Username, newSecret);
    return Results.Ok(new
    {
        status = new AuthStatusDto(true, true, updated.Username, updated.TotpEnabled, updated.DestructiveLockEnabled),
        totpSecret = newSecret,
        otpAuthUri = otpUri,
        qrSvg = otpUri is null ? null : QrCodeSvg.GenerateSvg(otpUri)
    });
});

api.MapPost("/auth/login", (AuthLoginRequest req, HttpContext ctx, VaultDatabase db, LoginRateLimiter limiter) =>
{
    var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var userKey = $"{clientIp}|{(req.Username ?? "").Trim().ToLowerInvariant()}";
    if (!limiter.CheckAllowed(userKey, out var retryAfter) || !limiter.CheckAllowed($"ip:{clientIp}", out retryAfter))
    {
        var mins = Math.Max(1, (int)Math.Ceiling(retryAfter.TotalMinutes));
        return Results.Json(new { error = $"Çox sayda uğursuz giriş cəhdi. {mins} dəqiqə sonra yenidən yoxlayın." }, statusCode: 429);
    }

    var admin = db.GetAdminUserByUsername(req.Username ?? "");
    if (admin is null || !SecurityCrypto.VerifyPassword(req.Password ?? "", admin.PasswordHash))
    {
        var lockedUser = limiter.RecordFailure(userKey);
        var lockedIp = limiter.RecordFailure($"ip:{clientIp}");
        if (lockedUser || lockedIp)
            db.RecordSecurityEvent("CRITICAL", "SECURITY_LOCKOUT", $"Brute-force qorunması aktivləşdi (IP={clientIp}, istifadəçi='{req.Username}').");
        else
            db.RecordSecurityEvent("WARN", "LOGIN_FAILED", $"Uğursuz giriş cəhdi: istifadəçi '{req.Username}' (IP={clientIp})");
        return Results.Json(new { error = "İstifadəçi adı və ya şifrə yanlışdır." }, statusCode: 401);
    }
    if (admin.TotpEnabled && !string.IsNullOrWhiteSpace(admin.TotpSecret) &&
        !SecurityCrypto.VerifyTotp(admin.TotpSecret, req.TotpCode))
    {
        if (limiter.RecordFailure(userKey))
            db.RecordSecurityEvent("CRITICAL", "SECURITY_LOCKOUT", $"Ardıcıl yanlış 2FA cəhdi bloklandı (IP={clientIp}, istifadəçi='{admin.Username}').");
        else
            db.RecordSecurityEvent("WARN", "TOTP_FAILED", $"Yanlış 2FA (TOTP) kodu: istifadəçi '{admin.Username}' (IP={clientIp})");
        return Results.Json(new { error = "2FA (TOTP) kodu yanlışdır." }, statusCode: 401);
    }

    limiter.RecordSuccess(userKey);
    limiter.RecordSuccess($"ip:{clientIp}");
    SetSessionCookie(ctx, admin.Username, sessionProtector);
    db.RecordSecurityEvent("INFO", "LOGIN_OK", $"İstifadəçi '{admin.Username}' ({admin.Role}) uğurla daxil oldu.");
    return Results.Ok(new AuthStatusDto(true, true, admin.Username, admin.TotpEnabled, admin.DestructiveLockEnabled, admin.Role));
});

api.MapPost("/auth/logout", (HttpContext ctx) =>
{
    ctx.Response.Cookies.Delete("dxvault_session", new CookieOptions { Path = "/" });
    return Results.Ok(new { status = "logged_out" });
});

api.MapGet("/security/overview", async (VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var admin = db.GetPrimaryAdmin();
    var repos = db.ListRepositories();
    var cloudTargets = db.ListCloudTargets();
    var events = db.ListSecurityEvents(50);

    int immutableCount = 0;
    int manifestAlerts = 0;
    var now = DateTime.UtcNow;
    foreach (var r in repos)
    {
        var sec = db.GetRepositorySecret(r.Id);
        if (sec is null) continue;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            var backups = await proxy.ListBackupsAsync(sec.Path, sec.PlainPassphrase, cts.Token);
            foreach (var b in backups)
            {
                if (!string.IsNullOrWhiteSpace(b.LockedUntilUtc) &&
                    DateTime.TryParse(b.LockedUntilUtc, out var lockedUntil) &&
                    lockedUntil.ToUniversalTime() > now)
                {
                    immutableCount++;
                }
                if (b.EntropyAlert) manifestAlerts++;
            }
        }
        catch { /* skip offline or unreachable repo during overview */ }
    }

    int eventAlerts = events.Count(e => e.Severity == "CRITICAL" && e.Category == "RANSOMWARE_ENTROPY");
    int score = 0;
    if (repos.Count > 0) score += 25;
    if (admin is not null) score += 25;
    if (admin?.TotpEnabled == true) score += 20;
    if (cloudTargets.Count > 0) score += 15;
    if (immutableCount > 0 || admin?.DestructiveLockEnabled == true) score += 15;

    return Results.Ok(new SecurityOverviewDto(
        SecurityScore: Math.Min(score, 100),
        AuthConfigured: admin is not null,
        TotpEnabled: admin?.TotpEnabled ?? false,
        DestructiveLockEnabled: admin?.DestructiveLockEnabled ?? false,
        CloudTargetsCount: cloudTargets.Count,
        RepositoriesCount: repos.Count,
        EncryptedReposCount: repos.Count,
        ImmutableBackupsCount: immutableCount,
        EntropyAlertsCount: Math.Max(eventAlerts, manifestAlerts),
        Events: events));
});

api.MapDelete("/security/events", (HttpContext ctx, VaultDatabase db) =>
{
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    db.ClearSecurityEvents();
    return Results.NoContent();
});

api.MapGet("/security/events/export", (string? format, VaultDatabase db) =>
{
    var events = db.ListSecurityEvents(500);
    if (string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase))
    {
        static string CsvEsc(string? s) => $"\"{(s ?? "").Replace("\"", "\"\"")}\"";
        var sb = new System.Text.StringBuilder("id,created_utc,severity,category,vm_name,backup_id,message\n");
        foreach (var e in events)
        {
            sb.AppendLine($"{CsvEsc(e.Id)},{CsvEsc(e.CreatedUtc)},{CsvEsc(e.Severity)},{CsvEsc(e.Category)},{CsvEsc(e.VmName)},{CsvEsc(e.BackupId)},{CsvEsc(e.Message)}");
        }
        return Results.File(System.Text.Encoding.UTF8.GetBytes(sb.ToString()), "text/csv; charset=utf-8", "dxvault-audit-log.csv");
    }
    var json = JsonSerializer.Serialize(events, new JsonSerializerOptions { WriteIndented = true });
    return Results.File(System.Text.Encoding.UTF8.GetBytes(json), "application/json; charset=utf-8", "dxvault-audit-log.json");
});

api.MapGet("/users", (VaultDatabase db) => Results.Ok(db.ListAppUsers()));

api.MapPost("/users", (AppUserCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 8)
        return Results.BadRequest(new { error = "İstifadəçi adı və minimum 8 simvollu şifrə vacibdir." });
    try
    {
        var created = db.CreateAppUser(req, out var secret);
        var otpUri = secret is null ? null : SecurityCrypto.BuildOtpAuthUri("DXVault", created.Username, secret);
        return Results.Created($"/api/users/{created.Id}", new
        {
            user = created,
            totpSecret = secret,
            otpAuthUri = otpUri,
            qrSvg = otpUri is null ? null : QrCodeSvg.GenerateSvg(otpUri)
        });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/users/{id}", (string id, VaultDatabase db) =>
{
    try
    {
        return db.DeleteAppUser(id) ? Results.NoContent() : Results.NotFound();
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/alerts/mail", (VaultDatabase db) => Results.Ok(db.GetMailSettingsDto()));

api.MapPut("/alerts/mail", (MailSettingsUpdateRequest req, VaultDatabase db) =>
{
    if (req.Enabled && (string.IsNullOrWhiteSpace(req.SmtpHost) || string.IsNullOrWhiteSpace(req.FromEmail) || string.IsNullOrWhiteSpace(req.ToEmails)))
        return Results.BadRequest(new { error = "Aktiv etmək üçün SMTP Host, Göndərən (From) və Qəbul edən (To) ünvanlar vacibdir." });
    var updated = db.SaveMailSettings(req);
    return Results.Ok(updated);
});

api.MapPost("/alerts/mail/test", async (MailSettingsUpdateRequest? req, EmailAlertService alerts, CancellationToken ct) =>
{
    try
    {
        await alerts.SendTestEmailAsync(req, ct);
        return Results.Ok(new { status = "ok", message = "Test mail uğurla göndərildi!" });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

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

api.MapGet("/targets/{id}/resources", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetTargetSecret(id);
    if (secret is null) return Results.NotFound(new { error = "Target tapılmadı." });
    try
    {
        var res = await proxy.FetchTargetResourcesAsync(secret, ct);
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/restore-esxi", async (RestoreToEsxiRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) ||
        string.IsNullOrWhiteSpace(req.TargetId) || string.IsNullOrWhiteSpace(req.VmName) ||
        string.IsNullOrWhiteSpace(req.DatastoreName))
    {
        return Results.BadRequest(new { error = "Repository, BackupId, Target, VM adı və Datastore vacibdir." });
    }

    var repo = db.GetRepositorySecret(req.RepositoryId);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    var target = db.GetTargetSecret(req.TargetId);
    if (target is null) return Results.NotFound(new { error = "Target tapılmadı." });

    try
    {
        var res = await proxy.RestoreToEsxiAsync(target, repo.Path, repo.PlainPassphrase, req, ct);
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/restore-esxi/start", (RestoreToEsxiRequest req, BackupExecutionService svc) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) ||
        string.IsNullOrWhiteSpace(req.TargetId) || string.IsNullOrWhiteSpace(req.VmName) ||
        string.IsNullOrWhiteSpace(req.DatastoreName))
    {
        return Results.BadRequest(new { error = "Repository, BackupId, Target, VM adı və Datastore vacibdir." });
    }
    try
    {
        var job = svc.StartRestoreToEsxi(req);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/hosts", (string? targetId, VaultDatabase db) => Results.Ok(db.ListHosts(targetId)));

api.MapGet("/vms", (string? targetId, string? search, string? powerState, bool? cbtOnly, VaultDatabase db) =>
    Results.Ok(db.ListVms(targetId, search, powerState, cbtOnly)));

// === Repositories, Backups & Restore ===

api.MapGet("/repositories", async (VaultDatabase db) =>
{
    var repos = db.ListRepositories();
    var probed = await Task.WhenAll(repos.Select(async r =>
    {
        var space = await VolumeSpace.ProbeAsync(r.Path, TimeSpan.FromSeconds(2));
        return space is { } s ? r with { TotalBytes = s.Total, FreeBytes = s.Free } : r;
    }));
    return Results.Ok(probed);
});

api.MapPost("/repositories", async (RepositoryCreateRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Path) || string.IsNullOrWhiteSpace(req.Passphrase))
    {
        return Results.BadRequest(new { error = "Ad, qovluq yolu və şifrə vacibdir." });
    }

    var fullPath = Path.GetFullPath(req.Path.Trim());
    var repoJson = Path.Combine(fullPath, "repo.json");
    try
    {
        if (File.Exists(repoJson))
        {
            // Verify passphrase against existing repository before registering.
            await proxy.ListBackupsAsync(fullPath, req.Passphrase, ct);
        }
        else
        {
            await proxy.InitRepositoryAsync(fullPath, req.Passphrase, ct);
        }
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }

    var created = db.CreateRepository(req.Name, fullPath, req.Passphrase);
    return Results.Created($"/api/repositories/{created.Id}", created);
});

api.MapDelete("/repositories/{id}", (string id, HttpContext ctx, VaultDatabase db) =>
{
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"Repository silinməsi bloklandı (təsdiq kodu yoxdur): id={id}");
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }
    return db.DeleteRepository(id) ? Results.NoContent() : Results.NotFound();
});

api.MapGet("/repositories/{id}/backups", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var list = await proxy.ListBackupsAsync(secret.Path, secret.PlainPassphrase, ct);
        return Results.Ok(list);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/jobs", (VaultDatabase db) => Results.Ok(db.ListBackupJobs()));

api.MapPost("/jobs/{id}/pause", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.PauseJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "pause");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapPost("/jobs/{id}/resume", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.ResumeJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "resume");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapPost("/jobs/{id}/cancel", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.CancelJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "cancel");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapDelete("/jobs/{id}", (string id, VaultDatabase db) =>
    db.DeleteBackupJob(id) ? Results.NoContent() : Results.BadRequest(new { error = "Aktiv job silinə bilməz və ya tapılmadı." }));

api.MapDelete("/jobs", (VaultDatabase db) =>
    Results.Ok(new { deleted = db.ClearFinishedBackupJobs() }));

api.MapDelete("/repositories/{id}/backups/{backupId}", async (string id, string backupId, HttpContext ctx, VaultDatabase db, IProxyRunner proxy, RepositoryLockService repoLocks, CancellationToken ct) =>
{
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"Backup silinməsi bloklandı (2FA tələb olunur): {backupId}", backupId: backupId);
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        await using var repoLock = await repoLocks.AcquireAsync(secret.Path, ct);
        await proxy.DeleteBackupAsync(secret.Path, secret.PlainPassphrase, backupId, ct);
        return Results.NoContent();
    }
    catch (Exception ex)
    {
        if (ex.Message.Contains("immutable", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("locked", StringComparison.OrdinalIgnoreCase))
            db.RecordSecurityEvent("WARN", "IMMUTABLE_BLOCKED", $"Kilidlənmiş backup-ı silmək cəhdi bloklandı: {backupId}", backupId: backupId);
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/repositories/{id}/backups/delete", async (string id, DeleteBackupsRequest req, HttpContext ctx, VaultDatabase db, IProxyRunner proxy, RepositoryLockService repoLocks, CancellationToken ct) =>
{
    var ids = (req.BackupIds ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()).Distinct().ToList();
    if (ids.Count == 0) return Results.BadRequest(new { error = "Silinəcək backup seçilməyib." });
    if (ids.Count > 1000 || ids.Any(x => x.Length > 80 || x.Contains(',')))
        return Results.BadRequest(new { error = "Backup ID siyahısı yanlışdır." });
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"{ids.Count} backup-ın toplu silinməsi bloklandı (2FA tələb olunur).");
        return Results.Json(new { error = $"{ids.Count} backup silinəcək. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        await using var repoLock = await repoLocks.AcquireAsync(secret.Path, ct);
        var res = await proxy.DeleteBackupsAsync(secret.Path, secret.PlainPassphrase, ids, ct);
        var deleted = res.DeletedIds ?? [];
        var failed = res.Failed ?? [];
        if (deleted.Count > 0)
            db.RecordSecurityEvent("WARN", "BACKUP_BULK_DELETE", $"Repository '{secret.Name}': {deleted.Count} backup silindi.\n{string.Join("\n", deleted)}");
        if (failed.Any(f => f.Error.Contains("immutable", StringComparison.OrdinalIgnoreCase) || f.Error.Contains("locked", StringComparison.OrdinalIgnoreCase)))
            db.RecordSecurityEvent("WARN", "IMMUTABLE_BLOCKED", $"Toplu silmədə kilidlənmiş backup-lar qorundu: {string.Join(", ", failed.Select(f => f.BackupId))}");
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/repositories/{id}/backups/{backupId}/lock", async (string id, string backupId, LockBackupRequest? req, VaultDatabase db, IProxyRunner proxy, RepositoryLockService repoLocks, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    var days = req is not null && req.Days > 0 ? Math.Min(req.Days, 3650) : 14;
    try
    {
        await using var repoLock = await repoLocks.AcquireAsync(secret.Path, ct);
        var manifest = await proxy.LockBackupAsync(secret.Path, secret.PlainPassphrase, backupId, days, ct);
        db.RecordSecurityEvent("INFO", "IMMUTABLE_LOCK", $"Backup {backupId} ({manifest.VmName}) {days} gün müddətinə Immutable kilidləndi.", manifest.VmName, backupId);
        return Results.Ok(manifest);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/repositories/verify", (MaintenanceService m) => Results.Ok(m.ListVerifyStatus()));

api.MapPost("/repositories/{id}/verify", (string id, RepoVerifyRequest? req, MaintenanceService m) =>
{
    try { return Results.Accepted(value: m.StartVerify(id, req?.Quick ?? false)); }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
});

api.MapPost("/jobs/{id}/cleanup-snapshots", async (string id, VaultDatabase db, MaintenanceService m, BackupExecutionService backups, CancellationToken ct) =>
{
    var job = db.GetBackupJob(id);
    if (job is null) return Results.NotFound(new { error = "Job tapılmadı." });
    if (backups.IsVmBusy(job.TargetId, job.VmMoRef))
        return Results.Conflict(new { error = "Bu VM üçün backup hazırda gedir — onun snapshot-una toxunulmur. Bitdikdən sonra yenidən cəhd edin." });
    var target = db.GetTargetSecret(job.TargetId);
    if (target is null || !MaintenanceService.SupportsSnapshotCleanup(target, null))
        return Results.BadRequest(new { error = "Snapshot təmizliyi yalnız VMware (ESXi / vCenter) və Azure hədəfləri üçündür." });
    try
    {
        var actions = await m.CleanupOrphanSnapshotsAsync(target, job.VmMoRef, job.VmName, ct);
        return Results.Ok(new { actions });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/system/db-backup", (MaintenanceService m) =>
{
    try { return Results.Ok(new { path = m.BackupControlPlaneNow() }); }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

api.MapPost("/repositories/{id}/gc", async (string id, VaultDatabase db, IProxyRunner proxy, RepositoryLockService repoLocks, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        await using var repoLock = await repoLocks.AcquireAsync(secret.Path, ct);
        var stats = await proxy.RunGCAsync(secret.Path, secret.PlainPassphrase, ct);
        return Results.Ok(stats);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// === Schedules & GFS Retention ===

api.MapGet("/schedules", (VaultDatabase db) => Results.Ok(db.ListSchedules()));

static ScheduleCreateRequest WithoutPeriodicFullForAzure(ScheduleCreateRequest req, VaultDatabase db)
{
    // Azure VM backups are always full; a periodic synthetic/active full would only fail every period.
    var isAgent = string.Equals(req.SourceKind, "agent", StringComparison.OrdinalIgnoreCase);
    return !isAgent && !string.IsNullOrWhiteSpace(req.PeriodicFullMode)
        && string.Equals(db.GetTargetSecret(req.TargetId ?? "")?.TargetType, "azure", StringComparison.OrdinalIgnoreCase)
        ? req with { PeriodicFullMode = "" }
        : req;
}

api.MapPost("/schedules", (ScheduleCreateRequest req, VaultDatabase db) =>
{
    req = WithoutPeriodicFullForAzure(req, db);
    if (VaultDatabase.ValidateScheduleRequest(req) is { } valErr)
    {
        return Results.BadRequest(new { error = valErr });
    }
    try
    {
        var created = db.CreateSchedule(req);
        return Results.Created($"/api/schedules/{created.Id}", created);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPut("/schedules/{id}", (string id, ScheduleCreateRequest req, VaultDatabase db) =>
{
    req = WithoutPeriodicFullForAzure(req, db);
    if (VaultDatabase.ValidateScheduleRequest(req) is { } valErr)
    {
        return Results.BadRequest(new { error = valErr });
    }
    try
    {
        var updated = db.UpdateSchedule(id, req);
        return updated is null ? Results.NotFound(new { error = "Backup planı tapılmadı." }) : Results.Ok(updated);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPut("/schedules/{id}/toggle", (string id, VaultDatabase db) =>
{
    var updated = db.ToggleSchedule(id);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

api.MapPost("/schedules/{id}/run-now", async (string id, VaultDatabase db, ScheduleBackgroundService schedSvc, CancellationToken ct) =>
{
    var sched = db.GetScheduleById(id);
    if (sched is null) return Results.NotFound();
    try
    {
        var job = await schedSvc.TriggerScheduleAsync(sched, DateTime.UtcNow, ct);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/schedules/{id}", (string id, HttpContext ctx, VaultDatabase db) =>
{
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"Backup planı silinməsi bloklandı (təsdiq kodu yoxdur): id={id}");
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }
    return db.DeleteSchedule(id) ? Results.NoContent() : Results.NotFound();
});

// === Remote Proxy Daemons ===

api.MapGet("/proxies", (VaultDatabase db) => Results.Ok(db.ListProxyServers()));

api.MapPost("/proxies", async (ProxyServerCreateRequest req, VaultDatabase db, RemoteProxyClient remote, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.BaseUrl) || string.IsNullOrWhiteSpace(req.AuthToken))
    {
        return Results.BadRequest(new { error = "Ad, URL və Token vacibdir." });
    }
    var created = db.CreateProxyServer(req);
    var secret = db.GetProxySecret(created.Id)!;
    try
    {
        var health = await remote.CheckHealthAsync(secret, ct);
        db.SaveProxyHealth(created.Id, health);
    }
    catch (Exception ex)
    {
        db.SaveProxyError(created.Id, ex.Message);
    }
    return Results.Created($"/api/proxies/{created.Id}", db.GetProxyById(created.Id));
});

api.MapPost("/proxies/{id}/test", async (string id, VaultDatabase db, RemoteProxyClient remote, CancellationToken ct) =>
{
    var secret = db.GetProxySecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var health = await remote.CheckHealthAsync(secret, ct);
        db.SaveProxyHealth(id, health);
    }
    catch (Exception ex)
    {
        db.SaveProxyError(id, ex.Message);
    }
    return Results.Ok(db.GetProxyById(id));
});

api.MapDelete("/proxies/{id}", (string id, VaultDatabase db) =>
    db.DeleteProxyServer(id) ? Results.NoContent() : Results.NotFound());

// === In-Guest Agents ===

api.MapGet("/agents", (VaultDatabase db) => Results.Ok(db.ListGuestAgents()));

api.MapPost("/agents", async (GuestAgentCreateRequest req, VaultDatabase db, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.BaseUrl) || string.IsNullOrWhiteSpace(req.AuthToken))
        return Results.BadRequest(new { error = "Ad, URL və Token vacibdir." });

    var created = db.CreateGuestAgent(req);
    var secret = db.GetGuestAgentSecret(created.Id)!;
    try
    {
        var health = await agentSvc.CheckHealthAsync(secret, ct);
        db.SaveGuestAgentHealth(created.Id, health);
    }
    catch (Exception ex)
    {
        db.SaveGuestAgentError(created.Id, ex.Message);
    }
    return Results.Created($"/api/agents/{created.Id}", db.GetGuestAgentById(created.Id));
});

api.MapPost("/agents/deploy", async (AgentDeployRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Host) || string.IsNullOrWhiteSpace(req.Username))
        return Results.BadRequest(new { error = "VM Host/IP və istifadəçi adı vacibdir." });
    try
    {
        var (agent, deploy) = await agentSvc.DeployAgentAsync(req, ct);
        return Results.Ok(new { agent, deploy });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/deploy/start", (AgentDeployRequest req, GuestAgentService agentSvc) =>
{
    if (string.IsNullOrWhiteSpace(req.Host) || string.IsNullOrWhiteSpace(req.Username))
        return Results.BadRequest(new { error = "VM Host/IP və istifadəçi adı vacibdir." });
    try
    {
        var job = agentSvc.StartDeployAgentJob(req);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/{id}/test", async (string id, VaultDatabase db, GuestAgentService agentSvc, CancellationToken ct) =>
{
    var secret = db.GetGuestAgentSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var health = await agentSvc.CheckHealthAsync(secret, ct);
        db.SaveGuestAgentHealth(id, health);
    }
    catch (Exception ex)
    {
        db.SaveGuestAgentError(id, ex.Message);
    }
    return Results.Ok(db.GetGuestAgentById(id));
});

api.MapDelete("/agents/{id}", (string id, VaultDatabase db) =>
    db.DeleteGuestAgent(id) ? Results.NoContent() : Results.NotFound());

api.MapPost("/agents/{id}/backup", async (string id, AgentBackupStartRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    var isSystem = req.Scope is "system" or "system-raw";
    if ((!isSystem && string.IsNullOrWhiteSpace(req.SourcePath)) || string.IsNullOrWhiteSpace(req.RepositoryId))
        return Results.BadRequest(new { error = "RepositoryId (və qovluq seçilibsə SourcePath) vacibdir." });
    try
    {
        var job = await agentSvc.StartBackupAsync(id, req, ct);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/{id}/restore", async (string id, AgentRestoreRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) || string.IsNullOrWhiteSpace(req.OutDir))
        return Results.BadRequest(new { error = "RepositoryId, BackupId və OutDir vacibdir." });
    try
    {
        var outDir = await agentSvc.RestoreToAgentAsync(id, req, ct);
        return Results.Ok(new { status = "ok", outDir });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/{id}/restore/start", (string id, AgentRestoreRequest req, GuestAgentService agentSvc) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) || string.IsNullOrWhiteSpace(req.OutDir))
        return Results.BadRequest(new { error = "RepositoryId, BackupId və OutDir vacibdir." });
    try
    {
        var job = agentSvc.StartRestoreToAgent(id, req);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/{id}/pitr/archive", async (string id, AgentPitrArchiveRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.LogDir))
        return Results.BadRequest(new { error = "RepositoryId və LogDir vacibdir." });
    try
    {
        var raw = await agentSvc.ArchiveDbLogsAsync(id, req, ct);
        return Results.Content(raw, "application/json");
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// ---------- File shares (Veeam-style NAS backup through the in-guest agent) ----------

api.MapGet("/fileshares", (VaultDatabase db) => Results.Ok(db.ListFileShares()));

api.MapGet("/agents/{id}/shares", async (string id, FileShareService fs, CancellationToken ct) =>
{
    try { return Results.Ok(await fs.ListAgentSharesAsync(id, ct)); }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

static string? ValidateFileShare(ref FileShareCreateRequest req, VaultDatabase db)
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.AgentId))
        return "Ad və mənbə (agent və ya NAS) vacibdir.";
    if ((req.Path ?? "").Trim().Length > 1024 || (req.Path ?? "").Contains('\0')) return "Yol yanlışdır.";
    if (VaultDatabase.IsNasSource(req.AgentId))
    {
        // Agentless: Path is a sub folder of the mounted SMB/NFS share ("" = the whole share).
        var nas = db.GetNasMountById(req.AgentId[VaultDatabase.NasSourcePrefix.Length..]);
        if (nas is null) return "NAS mount tapılmadı.";
        var sub = (req.Path ?? "").Trim().Replace('\\', '/').Trim('/');
        var mountRoot = nas.MountPath.TrimEnd('/', '\\');
        if (sub.StartsWith(mountRoot.Replace('\\', '/').Trim('/'), StringComparison.OrdinalIgnoreCase))
            sub = sub[mountRoot.Replace('\\', '/').Trim('/').Length..].Trim('/');
        if (sub.Split('/').Any(p => p is ".." or "."))
            return "Alt qovluqda '..' ola bilməz.";
        var full = sub.Length == 0 ? nas.MountPath : Path.Combine(nas.MountPath, sub.Replace('/', Path.DirectorySeparatorChar));
        req = req with { Path = full, UseVss = false };
        return null;
    }
    if (string.IsNullOrWhiteSpace(req.Path)) return "Yol vacibdir.";
    if (db.GetGuestAgentById(req.AgentId) is null) return "Agent tapılmadı.";
    return null;
}

api.MapPost("/fileshares", (FileShareCreateRequest req, VaultDatabase db) =>
{
    if (ValidateFileShare(ref req, db) is { } err) return Results.BadRequest(new { error = err });
    var created = db.CreateFileShare(req);
    db.RecordSecurityEvent("INFO", "FILESHARE_ADDED", $"File share əlavə edildi: {created.Name} ({created.AgentName}: {created.Path})");
    return Results.Created($"/api/fileshares/{created.Id}", created);
});

api.MapPut("/fileshares/{id}", (string id, FileShareCreateRequest req, VaultDatabase db) =>
{
    if (ValidateFileShare(ref req, db) is { } err) return Results.BadRequest(new { error = err });
    var updated = db.UpdateFileShare(id, req);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

api.MapDelete("/fileshares/{id}", (string id, HttpContext ctx, VaultDatabase db) =>
{
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    var share = db.GetFileShare(id);
    if (share is null || !db.DeleteFileShare(id)) return Results.NotFound();
    db.RecordSecurityEvent("WARN", "FILESHARE_REMOVED", $"File share silindi: {share.Name} ({share.Path}). Mövcud backup-lar repository-də qalır.");
    return Results.NoContent();
});

api.MapPost("/fileshares/{id}/backup", async (string id, FileShareBackupRequest req, VaultDatabase db, GuestAgentService agentSvc, CancellationToken ct) =>
{
    var share = db.GetFileShare(id);
    if (share is null) return Results.NotFound();
    if (string.IsNullOrWhiteSpace(req.RepositoryId)) return Results.BadRequest(new { error = "RepositoryId vacibdir." });
    try
    {
        var job = await agentSvc.StartBackupAsync(share.AgentId, new AgentBackupStartRequest(share.Id, req.RepositoryId, share.UseVss, "fileshare"), ct);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

api.MapGet("/fileshares/{id}/restore-points", async (string id, string? repositoryId, VaultDatabase db, FileShareService fs, CancellationToken ct) =>
{
    var share = db.GetFileShare(id);
    return share is null ? Results.NotFound() : Results.Ok(await fs.ListRestorePointsAsync(share, repositoryId, ct));
});

api.MapGet("/fileshares/{id}/browse", async (string id, string repositoryId, string backupId, string? dir, string? search, VaultDatabase db, FileShareService fs, CancellationToken ct) =>
{
    if (db.GetFileShare(id) is null) return Results.NotFound();
    try { return Results.Ok(await fs.BrowseAsync(repositoryId, backupId, dir, search, ct)); }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

api.MapGet("/fileshares/{id}/versions", async (string id, string repositoryId, string path, VaultDatabase db, FileShareService fs, CancellationToken ct) =>
{
    var share = db.GetFileShare(id);
    if (share is null) return Results.NotFound();
    try { return Results.Ok(await fs.VersionsAsync(share, repositoryId, path, ct)); }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

api.MapPost("/fileshares/{id}/restore", async (string id, FileShareRestoreRequest req, HttpContext ctx, VaultDatabase db, FileShareService fs, CancellationToken ct) =>
{
    var share = db.GetFileShare(id);
    if (share is null) return Results.NotFound();
    if (FileShareService.Validate(req) is { } err) return Results.BadRequest(new { error = err });
    try
    {
        if (req.DryRun) return Results.Ok(await fs.PreviewAsync(share, req, ct));
        if (FileShareService.IsDestructive(req) && !IsDestructiveConfirmed(ctx, db, sessionProtector))
        {
            db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"File share {req.Mode} bloklandı (təsdiq kodu yoxdur): {share.Name}");
            return Results.Json(new { error = "Bu bərpa canlı faylların üzərinə yazır/köçürür. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
        }
        var user = TryGetSessionUser(ctx, db, sessionProtector)?.Username;
        var job = fs.StartRestore(share, req, user);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    catch (Exception ex) { return Results.BadRequest(new { error = ex.Message }); }
});

api.MapGet("/fileshares/{id}/zip", async (string id, string repositoryId, string backupId, string[]? p, HttpContext ctx, VaultDatabase db, FileShareService fs, CancellationToken ct) =>
{
    var share = db.GetFileShare(id);
    if (share is null) return Results.NotFound();
    var paths = (p ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
    var baseName = paths.Count == 1 ? Path.GetFileName(paths[0].TrimEnd('/')) : share.Name;
    var safe = new string(baseName.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_').ToArray());
    ctx.Response.ContentType = "application/zip";
    ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safe}-{backupId[..Math.Min(15, backupId.Length)]}.zip\"";
    try
    {
        await fs.StreamZipAsync(repositoryId, backupId, paths, ctx.Response.Body, ct);
        return Results.Empty;
    }
    catch (Exception ex)
    {
        if (!ctx.Response.HasStarted) return Results.BadRequest(new { error = ex.Message });
        ctx.Abort();
        return Results.Empty;
    }
});

api.MapPost("/agents/{id}/pitr/restore", async (string id, AgentPitrRestoreRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.TargetTimeUtc) || string.IsNullOrWhiteSpace(req.OutDir))
        return Results.BadRequest(new { error = "RepositoryId, TargetTimeUtc və OutDir vacibdir." });
    try
    {
        var raw = await agentSvc.RestoreDbPitrAsync(id, req, ct);
        return Results.Content(raw, "application/json");
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/storage/disks", () =>
{
    var list = new List<StorageDiskDto>();
    foreach (var d in DriveInfo.GetDrives())
    {
        try
        {
            if (!d.IsReady || !PlatformHelper.ShouldIncludeStorageDrive(d.Name, d.DriveFormat, d.DriveType))
                continue;
            var suggested = PlatformHelper.SuggestRepoPath(d.RootDirectory.FullName);
            list.Add(new StorageDiskDto(
                Name: d.Name,
                Label: string.IsNullOrWhiteSpace(d.VolumeLabel) ? d.DriveType.ToString() : d.VolumeLabel,
                Format: d.DriveFormat,
                DriveType: d.DriveType.ToString(),
                TotalBytes: d.TotalSize,
                FreeBytes: d.AvailableFreeSpace,
                SuggestedRepoPath: suggested));
        }
        catch { /* skip inaccessible drive */ }
    }
    return Results.Ok(list);
});

// === Managed NAS Mounts (SMB / NFS) ===

api.MapGet("/nas-mounts", (NasMountService nas) => Results.Ok(nas.ListWithLiveStats()));

api.MapPost("/nas-mounts", async (NasMountCreateRequest req, NasMountService nas, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Host) || string.IsNullOrWhiteSpace(req.SharePath))
        return Results.BadRequest(new { error = "NAS Adı, IP/Host və Paylaşım yolu (Share) vacibdir." });
    try
    {
        var created = await nas.MountAndSaveAsync(req, ct);
        return Results.Created($"/api/nas-mounts/{created.Id}", created);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/nas-mounts/{id}/remount", async (string id, NasMountService nas, CancellationToken ct) =>
{
    try
    {
        var updated = await nas.RemountAsync(id, ct);
        return Results.Ok(updated);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/nas-mounts/{id}", async (string id, HttpContext ctx, VaultDatabase db, NasMountService nas, CancellationToken ct) =>
{
    var existing = db.GetNasMountById(id);
    if (existing is null) return Results.NotFound();
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"NAS paylaşımı '{existing.Name}' silinməsi bloklandı (təsdiq kodu yoxdur)");
        return Results.Json(new { error = "Destruktiv əməliyyat kilidi aktivdir. Təsdiq üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }

    await nas.UnmountAndDeleteAsync(id, ct);
    return Results.NoContent();
});

// === FC / SAN Storage (HBA WWPN + LUN Discovery & Safe Mount) ===

api.MapGet("/san/overview", async (SanStorageService san, CancellationToken ct) =>
    Results.Ok(await san.GetOverviewAsync(ct)));

api.MapPost("/san/rescan", async (SanStorageService san, CancellationToken ct) =>
    Results.Ok(await san.RescanFcAndScsiAsync(ct)));

api.MapPost("/san/mount", async (SanMountRequest req, HttpContext ctx, VaultDatabase db, SanStorageService san, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.DevicePath))
        return Results.BadRequest(new { error = "SAN Adı və Cihaz Yolu vacibdir." });
    if (req.FormatIfNeeded && !IsDestructiveConfirmed(ctx, db, sessionProtector))
    {
        db.RecordSecurityEvent("WARN", "DESTRUCTIVE_BLOCKED", $"SAN LUN format/mount bloklandı: {req.DevicePath}");
        return Results.Json(new { error = "Format/Mount təsdiqi üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    }
    try
    {
        var mounted = await san.MountOrFormatLunAsync(req, ct);
        return Results.Created($"/api/san/mounts/{mounted.Id}", mounted);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/san/mounts/{id}", async (string id, HttpContext ctx, VaultDatabase db, SanStorageService san, CancellationToken ct) =>
{
    var existing = db.GetSanMountById(id);
    if (existing is null) return Results.NotFound();
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
        return Results.Json(new { error = "SAN ayırma təsdiqi üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    await san.UnmountAndDeleteAsync(id, ct);
    return Results.NoContent();
});

api.MapGet("/san/iscsi", async (SanStorageService san, CancellationToken ct) =>
    Results.Ok(await san.ListIscsiSessionsAsync(ct)));

api.MapPost("/san/iscsi", async (IscsiConnectRequest req, VaultDatabase db, SanStorageService san, CancellationToken ct) =>
{
    var err = SanStorageService.ValidateIscsiRequest(req);
    if (err is not null) return Results.BadRequest(new { error = err });
    try
    {
        var sessions = await san.ConnectIscsiAsync(req, ct);
        db.RecordSecurityEvent("INFO", "ISCSI_LOGIN", $"iSCSI portal {req.Portal.Trim()}:{req.Port ?? 3260} qoşuldu");
        return Results.Ok(sessions);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/san/iscsi", async (string target, HttpContext ctx, VaultDatabase db, SanStorageService san, CancellationToken ct) =>
{
    if (!SanStorageService.IsValidTargetIqn(target)) return Results.BadRequest(new { error = "Target IQN formatı düzgün deyil." });
    if (!IsDestructiveConfirmed(ctx, db, sessionProtector))
        return Results.Json(new { error = "iSCSI ayırma təsdiqi üçün 2FA / Şifrə daxil edin.", requireConfirm = true }, statusCode: 403);
    try
    {
        await san.DisconnectIscsiAsync(target, ct);
        db.RecordSecurityEvent("WARN", "ISCSI_LOGOUT", $"iSCSI target {target.Trim()} ayrıldı");
        return Results.NoContent();
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/cloud-targets", (VaultDatabase db) => Results.Ok(db.ListCloudTargets()));

api.MapPost("/cloud-targets", (CloudTargetCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.Provider))
        return Results.BadRequest(new { error = "Ad, Repository və Provider vacibdir." });

    var prov = req.Provider.Trim().ToLowerInvariant();
    var lockMode = req.ObjectLockMode?.Trim().ToUpperInvariant() is "GOVERNANCE" or "COMPLIANCE"
        ? req.ObjectLockMode.Trim().ToUpperInvariant()
        : null;
    var lockDays = lockMode is not null && req.ObjectLockDays > 0 ? Math.Min(req.ObjectLockDays, 3650) : 0;
    var lockDesc = lockMode is not null && lockDays > 0 ? $" [WORM: {lockMode} {lockDays}g]" : "";

    var summary = prov switch
    {
        "local-copy" => req.DestPath?.Trim() ?? "",
        "s3" => $"{req.Endpoint} / {req.Bucket}/{req.Prefix}".Trim('/') + lockDesc,
        "gdrive" => $"Google Drive (folder={req.FolderId ?? "root"})",
        "onedrive" => $"OneDrive ({req.FolderId ?? "DXVaultRepo"})",
        _ => prov
    };

    var cfgJson = JsonSerializer.Serialize(new
    {
        provider = prov,
        dest_path = req.DestPath?.Trim(),
        endpoint = req.Endpoint?.Trim(),
        region = req.Region?.Trim(),
        bucket = req.Bucket?.Trim(),
        prefix = req.Prefix?.Trim(),
        access_key = req.AccessKey?.Trim(),
        secret_key = req.SecretKey,
        object_lock_mode = lockMode,
        object_lock_days = lockDays,
        client_id = req.ClientId?.Trim(),
        client_secret = req.ClientSecret,
        refresh_token = req.RefreshToken,
        tenant_id = req.TenantId?.Trim(),
        folder_id = req.FolderId?.Trim()
    });

    try
    {
        var created = db.CreateCloudTarget(req, summary, cfgJson);
        return Results.Created($"/api/cloud-targets/{created.Id}", created);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/cloud-targets/{id}/sync", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetCloudTargetSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var stats = await proxy.SyncCloudAsync(secret.RepositoryPath, secret.ConfigJson, ct);
        db.SaveCloudSyncSuccess(id, stats);
        return Results.Ok(db.GetCloudTargetById(id));
    }
    catch (Exception ex)
    {
        db.SaveCloudSyncError(id, ex.Message);
        return Results.BadRequest(new { error = ex.Message, target = db.GetCloudTargetById(id) });
    }
});

api.MapPost("/cloud-targets/{id}/pull", async (string id, CloudPullRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.LocalDir))
        return Results.BadRequest(new { error = "LocalDir vacibdir." });
    var secret = db.GetCloudTargetSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var fullDir = Path.GetFullPath(req.LocalDir.Trim());
        var stats = await proxy.PullCloudAsync(fullDir, secret.ConfigJson, ct);
        return Results.Ok(new { localDir = fullDir, stats });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/cloud-targets/{id}", (string id, VaultDatabase db) =>
    db.DeleteCloudTarget(id) ? Results.NoContent() : Results.NotFound());

api.MapGet("/enterprise/readiness", (VaultDatabase db, LiveMountManager mounts) =>
{
    var proxies = db.ListProxyServers();
    var targets = db.ListTargets();
    var clouds = db.ListCloudTargets();
    return Results.Ok(new
    {
        vddkProxiesCount = proxies.Count(p => p.VddkAvailable),
        totalProxiesCount = proxies.Count,
        proxmoxTargetsCount = targets.Count(t => t.ApiType == "ProxmoxVE" || t.TargetType == "proxmox"),
        azureTargetsCount = targets.Count(t => t.ApiType == "AzureARM" || t.TargetType == "azure"),
        awsTargetsCount = targets.Count(t => t.ApiType == "AWS-EC2" || t.TargetType == "aws"),
        kvmTargetsCount = targets.Count(t => t.ApiType == "KVM-Libvirt" || t.TargetType == "kvm"),
        hypervTargetsCount = targets.Count(t => t.ApiType == "Hyper-V" || t.TargetType == "hyperv"),
        s3ObjectLockTargetsCount = clouds.Count(c => c.Summary.Contains("[WORM:", StringComparison.OrdinalIgnoreCase)),
        agentsCount = db.ListGuestAgents().Count,
        activeLiveMountsCount = mounts.ListMounts().Count,
        vddkBuildScript = "deploy/build-vddk-linux.sh",
        ciWorkflow = ".github/workflows/ci.yml"
    });
});

// === File-Level Recovery (FLR) & Instant Live Mount ===

api.MapGet("/repositories/{id}/backups/{backupId}/flr", async (
    string id, string backupId, int? diskIndex, string? prefix, int? limit, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var repo = db.GetRepositorySecret(id);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        var res = await proxy.InspectFlrEntriesAsync(repo.Path, repo.PlainPassphrase, backupId, diskIndex ?? 0, prefix, limit ?? 500, ct);
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/repositories/{id}/backups/{backupId}/flr/download", async (
    string id, string backupId, int? diskIndex, string path, HttpContext ctx, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(path))
        return Results.BadRequest(new { error = "path parametri vacibdir." });
    var repo = db.GetRepositorySecret(id);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });

    var fileName = Path.GetFileName(path.Replace('\\', '/'));
    if (string.IsNullOrWhiteSpace(fileName)) fileName = "extracted-file.bin";

    ctx.Response.ContentType = "application/octet-stream";
    ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{fileName.Replace("\"", "")}\"";
    try
    {
        await proxy.StreamFlrEntryAsync(repo.Path, repo.PlainPassphrase, backupId, diskIndex ?? 0, path, ctx.Response.Body, ct);
        return Results.Empty;
    }
    catch (Exception ex)
    {
        if (!ctx.Response.HasStarted)
            return Results.BadRequest(new { error = ex.Message });
        return Results.Empty;
    }
});

api.MapGet("/live-mounts", (HttpContext httpCtx, LiveMountManager mounts) =>
    Results.Ok(mounts.ListMounts(httpCtx.Request.Host.Host)));

api.MapPost("/live-mounts/start", async (LiveMountStartRequest req, HttpContext httpCtx, VaultDatabase db, LiveMountManager mounts, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId))
        return Results.BadRequest(new { error = "RepositoryId və BackupId vacibdir." });
    var repo = db.GetRepositorySecret(req.RepositoryId);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        if (string.Equals(req.Mode, "esxi", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(req.TargetId))
                return Results.BadRequest(new { error = "ESXi Instant Mount üçün Hədəf vCenter / ESXi seçin." });
            var target = db.GetTargetSecret(req.TargetId);
            if (target is null) return Results.NotFound(new { error = "Hədəf Hypervisor tapılmadı." });
            var dto = await mounts.StartEsxiInstantMountAsync(repo, target, req, httpCtx.Request.Host.Host, ct);
            return Results.Ok(dto);
        }
        var nbdDto = await mounts.StartMountAsync(repo, req.BackupId, req.DiskIndex, req.ExposeLan, httpCtx.Request.Host.Host, ct);
        return Results.Ok(nbdDto);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapMethods("/live-mounts/{mountId}/stream/{*fileName}", new[] { "GET", "HEAD" }, async (string mountId, HttpContext httpCtx, LiveMountManager mounts, CancellationToken ct) =>
{
    var download = string.Equals(httpCtx.Request.Query["download"], "1", StringComparison.Ordinal);
    await mounts.ProxyStreamAsync(mountId, httpCtx, download, ct);
    return Results.Empty;
});

api.MapPost("/live-mounts/{mountId}/stop", async (string mountId, LiveMountManager mounts, CancellationToken ct) =>
{
    try
    {
        return await mounts.StopMountAsync(mountId, ct)
            ? Results.Ok(new { status = "stopped", mountId })
            : Results.NotFound();
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/repositories/{id}/backups/{backupId}/bmr-kit", async (string id, string backupId, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var repo = db.GetRepositorySecret(id);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });

    var list = await proxy.ListBackupsAsync(repo.Path, repo.PlainPassphrase, ct);
    var b = list.FirstOrDefault(x => x.BackupId == backupId);
    if (b is null) return Results.NotFound(new { error = "Backup tapılmadı." });

    var disks = b.Disks ?? [];
    var linuxLines = new List<string>
    {
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        $"# DXVault Bare-Metal Recovery (Linux Live ISO / SystemRescue) - Backup {backupId} ({b.VmName})",
        $"REPO_DIR=\"{repo.Path}\"",
        "read -rsp 'Repository Passphrase: ' DXVAULT_REPO_PASSPHRASE; echo",
        "export DXVAULT_REPO_PASSPHRASE"
    };
    var winLines = new List<string>
    {
        $"# DXVault Bare-Metal Recovery (Windows PE / Admin) - Backup {backupId} ({b.VmName})",
        $"$repo = \"{repo.Path}\"",
        "$env:DXVAULT_REPO_PASSPHRASE = Read-Host -AsSecureString 'Repository Passphrase' | ForEach-Object { [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($_)) }"
    };

    for (int i = 0; i < Math.Max(1, disks.Count); i++)
    {
        var label = i < disks.Count ? disks[i].Label : $"Disk {i}";
        linuxLines.Add($"# Volume/Disk {i}: {label}");
        linuxLines.Add($"./dxvault-agent-linux restore-raw --repo \"$REPO_DIR\" --backup-id \"{backupId}\" --disk-index {i} --target \"/dev/sdX{i + 1}\"");
        winLines.Add($"# Volume/Disk {i}: {label}");
        winLines.Add($".\\dxvault-agent.exe restore-raw --repo $repo --backup-id \"{backupId}\" --disk-index {i} --target \"\\\\.\\PhysicalDrive{i}\"");
    }

    return Results.Ok(new
    {
        backupId,
        vmName = b.VmName,
        diskFormat = b.DiskFormat ?? "unknown",
        diskCount = disks.Count,
        linuxScript = string.Join("\n", linuxLines),
        winPeScript = string.Join("\n", winLines)
    });
});

var pendingOAuth = new ConcurrentDictionary<string, (string Provider, string ClientId, string ClientSecret, string TenantId, string RedirectUri, DateTimeOffset ExpiresUtc)>();

api.MapPost("/cloud/oauth/start", (CloudOAuthStartRequest req) =>
{
    var prov = (req.Provider ?? "").Trim().ToLowerInvariant();
    if (prov is not ("gdrive" or "onedrive"))
        return Results.BadRequest(new { error = "Provider 'gdrive' və ya 'onedrive' olmalıdır." });
    if (string.IsNullOrWhiteSpace(req.ClientId) || string.IsNullOrWhiteSpace(req.ClientSecret) || string.IsNullOrWhiteSpace(req.RedirectUri))
        return Results.BadRequest(new { error = "Client ID, Client Secret və Redirect URI vacibdir." });

    var tenant = string.IsNullOrWhiteSpace(req.TenantId) ? "common" : req.TenantId.Trim();
    var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    pendingOAuth[state] = (prov, req.ClientId.Trim(), req.ClientSecret, tenant, req.RedirectUri.Trim(), DateTimeOffset.UtcNow.AddMinutes(10));

    string authUrl = prov == "gdrive"
        ? "https://accounts.google.com/o/oauth2/v2/auth?" +
          $"client_id={Uri.EscapeDataString(req.ClientId.Trim())}" +
          $"&redirect_uri={Uri.EscapeDataString(req.RedirectUri.Trim())}" +
          "&response_type=code&access_type=offline&prompt=consent" +
          $"&scope={Uri.EscapeDataString("https://www.googleapis.com/auth/drive.file")}" +
          $"&state={Uri.EscapeDataString(state)}"
        : $"https://login.microsoftonline.com/{Uri.EscapeDataString(tenant)}/oauth2/v2.0/authorize?" +
          $"client_id={Uri.EscapeDataString(req.ClientId.Trim())}" +
          $"&redirect_uri={Uri.EscapeDataString(req.RedirectUri.Trim())}" +
          "&response_type=code&response_mode=query" +
          $"&scope={Uri.EscapeDataString("Files.ReadWrite offline_access User.Read")}" +
          $"&state={Uri.EscapeDataString(state)}";

    return Results.Ok(new { authUrl, redirectUri = req.RedirectUri.Trim() });
});

api.MapGet("/cloud/oauth/callback", async (string? code, string? state, string? error, string? error_description, CancellationToken ct) =>
{
    static IResult RenderPopup(object payload, string displayMsg)
    {
        var json = JsonSerializer.Serialize(payload);
        var html = $$"""
            <!DOCTYPE html><html><head><meta charset="utf-8"><title>DXVault OAuth</title></head>
            <body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;height:100vh;margin:0;">
              <div style="text-align:center;padding:24px;">
                <p>{{System.Net.WebUtility.HtmlEncode(displayMsg)}}</p>
                <script>
                  try { if (window.opener) window.opener.postMessage({{json}}, window.location.origin); } catch(e) {}
                  setTimeout(function(){ window.close(); }, 600);
                </script>
              </div>
            </body></html>
            """;
        return Results.Content(html, "text/html; charset=utf-8");
    }

    if (!string.IsNullOrWhiteSpace(error))
        return RenderPopup(new { type = "dxvault-oauth", error = $"{error}: {error_description}" }, $"OAuth xətası: {error}");

    if (string.IsNullOrWhiteSpace(state) || !pendingOAuth.TryRemove(state, out var entry) || entry.ExpiresUtc < DateTimeOffset.UtcNow)
        return RenderPopup(new { type = "dxvault-oauth", error = "OAuth sessiya vaxtı bitib və ya etibarsızdır." }, "Sessiya etibarsızdır.");

    if (string.IsNullOrWhiteSpace(code))
        return RenderPopup(new { type = "dxvault-oauth", error = "Authorization code alınmadı." }, "Kod alınmadı.");

    try
    {
        var tokenUrl = entry.Provider == "gdrive"
            ? "https://oauth2.googleapis.com/token"
            : $"https://login.microsoftonline.com/{Uri.EscapeDataString(entry.TenantId)}/oauth2/v2.0/token";

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = entry.ClientId,
            ["client_secret"] = entry.ClientSecret,
            ["code"] = code,
            ["redirect_uri"] = entry.RedirectUri,
            ["grant_type"] = "authorization_code"
        });
        using var resp = await http.PostAsync(tokenUrl, form, ct);
        var raw = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(raw);
        if (!resp.IsSuccessStatusCode)
        {
            var errMsg = doc.RootElement.TryGetProperty("error_description", out var ed) ? ed.GetString() : raw;
            return RenderPopup(new { type = "dxvault-oauth", error = errMsg }, $"Token xətası: {errMsg}");
        }

        var refresh = doc.RootElement.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null;
        if (string.IsNullOrWhiteSpace(refresh))
            return RenderPopup(new { type = "dxvault-oauth", error = "Refresh token qaytarılmadı (prompt=consent / offline_access yoxlayın)." }, "Refresh token boş gəldi.");

        return RenderPopup(new { type = "dxvault-oauth", provider = entry.Provider, refreshToken = refresh }, "Uğurla bağlandı! Bu pəncərə bağlanır...");
    }
    catch (Exception ex)
    {
        return RenderPopup(new { type = "dxvault-oauth", error = ex.Message }, $"Xəta: {ex.Message}");
    }
});

api.MapPost("/backups/start", (StartBackupRequest req, BackupExecutionService svc) =>
{
    if (string.IsNullOrWhiteSpace(req.TargetId) || string.IsNullOrWhiteSpace(req.VmMoRef) || string.IsNullOrWhiteSpace(req.RepositoryId))
    {
        return Results.BadRequest(new { error = "TargetId, VmMoRef və RepositoryId vacibdir." });
    }
    try
    {
        var job = svc.StartBackup(req);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/restore", async (RestoreRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) || string.IsNullOrWhiteSpace(req.OutDir))
    {
        return Results.BadRequest(new { error = "RepositoryId, BackupId və OutDir vacibdir." });
    }
    var secret = db.GetRepositorySecret(req.RepositoryId);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });

    try
    {
        var fullOut = Path.GetFullPath(req.OutDir.Trim());
        var output = await proxy.RestoreBackupAsync(secret.Path, secret.PlainPassphrase, req.BackupId, fullOut, ct);
        return Results.Ok(new { message = output, outDir = fullOut });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

app.Run();
