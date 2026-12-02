using System.Net;
using System.Net.Mail;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class EmailAlertService
{
    private readonly VaultDatabase _db;
    private readonly ILogger<EmailAlertService> _logger;

    public EmailAlertService(VaultDatabase db, ILogger<EmailAlertService> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task SendTestEmailAsync(MailSettingsUpdateRequest? overrideReq, CancellationToken ct)
    {
        var saved = _db.GetMailSettingsSecret();
        var cfg = overrideReq is null
            ? saved
            : new MailSettingsSecretRecord(
                Enabled: true,
                SmtpHost: overrideReq.SmtpHost.Trim(),
                SmtpPort: overrideReq.SmtpPort is > 0 and <= 65535 ? overrideReq.SmtpPort : 587,
                UseSsl: overrideReq.UseSsl,
                Username: overrideReq.Username.Trim(),
                PlainPassword: !string.IsNullOrEmpty(overrideReq.Password) ? overrideReq.Password : saved.PlainPassword,
                FromEmail: overrideReq.FromEmail.Trim(),
                ToEmails: overrideReq.ToEmails.Trim(),
                NotifyOnBackupFail: overrideReq.NotifyOnBackupFail,
                NotifyOnSecurity: overrideReq.NotifyOnSecurity,
                LastSentUtc: saved.LastSentUtc,
                LastError: saved.LastError
            );

        var subject = "[DXVault] SMTP Test Bildirişi";
        var body =
            $"DXVault mail bildiriş sistemi uğurla test edildi.\n\n" +
            $"SMTP Server : {cfg.SmtpHost}:{cfg.SmtpPort} (SSL={cfg.UseSsl})\n" +
            $"Vaxt (UTC)  : {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z\n";

        await SendEmailAsync(cfg, subject, body, ct);
        _db.SaveMailSendStatus(true, null);
    }

    public void NotifyBackupFailed(string vmName, string targetName, string repoName, string errorMessage)
    {
        var cfg = _db.GetMailSettingsSecret();
        if (!cfg.Enabled || !cfg.NotifyOnBackupFail) return;

        var subject = $"[DXVault][XƏTA] Backup uğursuz oldu: {vmName}";
        var body =
            $"DXVault Backup Xətası\n" +
            $"------------------------\n" +
            $"VM / Agent : {vmName}\n" +
            $"Hədəf      : {targetName}\n" +
            $"Repository : {repoName}\n" +
            $"Vaxt (UTC) : {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z\n\n" +
            $"Xəta:\n{errorMessage}\n";

        _ = DispatchBackgroundAsync(cfg, subject, body);
    }

    public void HandleSecurityEvent(SecurityEventDto ev)
    {
        if (ev.Severity is not ("CRITICAL" or "WARN") && ev.Category != "AUTO_FREEZE")
            return;

        var cfg = _db.GetMailSettingsSecret();
        if (!cfg.Enabled || !cfg.NotifyOnSecurity) return;

        var prefix = ev.Severity == "CRITICAL" ? "KRİTİK HƏYƏCAN" : ev.Severity == "WARN" ? "XƏBƏRDARLIQ" : "MƏLUMAT";
        var subject = $"[DXVault][{prefix}] {ev.Category}{(string.IsNullOrWhiteSpace(ev.VmName) ? "" : $" - {ev.VmName}")}";
        var body =
            $"DXVault Təhlükəsizlik Bildirişi\n" +
            $"----------------------------------\n" +
            $"Səviyyə    : {ev.Severity}\n" +
            $"Kateqoriya : {ev.Category}\n" +
            $"VM / Agent : {ev.VmName ?? "-"}\n" +
            $"Backup ID  : {ev.BackupId ?? "-"}\n" +
            $"Vaxt (UTC) : {ev.CreatedUtc}\n\n" +
            $"Təsvir:\n{ev.Message}\n";

        _ = DispatchBackgroundAsync(cfg, subject, body);
    }

    private async Task DispatchBackgroundAsync(MailSettingsSecretRecord cfg, string subject, string body)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            await SendEmailAsync(cfg, subject, body, cts.Token);
            _db.SaveMailSendStatus(true, null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to send alert email: {Subject}", subject);
            try { _db.SaveMailSendStatus(false, ex.Message); } catch { /* ignore */ }
        }
    }

    private static async Task SendEmailAsync(MailSettingsSecretRecord cfg, string subject, string body, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(cfg.SmtpHost))
            throw new InvalidOperationException("SMTP Host boş ola bilməz.");
        if (string.IsNullOrWhiteSpace(cfg.FromEmail))
            throw new InvalidOperationException("Göndərən email (From) boş ola bilməz.");

        var recipients = cfg.ToEmails
            .Split([',', ';', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (recipients.Length == 0)
            throw new InvalidOperationException("Ən azı bir qəbul edən email (To) daxil edin.");

        using var msg = new MailMessage
        {
            From = new MailAddress(cfg.FromEmail),
            Subject = subject,
            Body = body,
            IsBodyHtml = false
        };
        foreach (var rcpt in recipients)
        {
            msg.To.Add(rcpt);
        }

        using var client = new SmtpClient(cfg.SmtpHost, cfg.SmtpPort)
        {
            EnableSsl = cfg.UseSsl,
            Timeout = 20000,
            DeliveryMethod = SmtpDeliveryMethod.Network
        };

        if (!string.IsNullOrWhiteSpace(cfg.Username))
        {
            client.UseDefaultCredentials = false;
            client.Credentials = new NetworkCredential(cfg.Username, cfg.PlainPassword);
        }

        await client.SendMailAsync(msg, ct);
    }
}
