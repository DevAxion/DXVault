using System.Text.Json;
using DXVault.Server.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;

namespace DXVault.Server.Services;

public sealed record TargetSecretRecord(
    string Id,
    string Name,
    string Endpoint,
    string Username,
    string PlainPassword,
    bool InsecureTls,
    string? ProxyId = null,
    string TargetType = "auto"
);

public sealed record ProxySecretRecord(
    string Id,
    string Name,
    string BaseUrl,
    string PlainToken,
    bool InsecureTls
);

public sealed record GuestAgentSecretRecord(
    string Id,
    string Name,
    string BaseUrl,
    string PlainToken,
    bool InsecureTls,
    // Agentless file share source: a managed NAS (SMB/NFS) mount read directly on this host.
    string? LocalRoot = null
);

public sealed record NasMountSecretRecord(
    string Id,
    string Name,
    string Protocol,
    string Host,
    string SharePath,
    string MountPath,
    string? Username,
    string? Domain,
    string PlainPassword,
    string? MountOptions
);

public sealed record CloudTargetSecretRecord(
    string Id,
    string Name,
    string RepositoryId,
    string RepositoryPath,
    string Provider,
    string ConfigJson
);

public sealed record AdminUserRecord(
    string Id,
    string Username,
    string PasswordHash,
    string? TotpSecret,
    bool TotpEnabled,
    bool DestructiveLockEnabled,
    string Role = "Admin"
);

public sealed record MailSettingsSecretRecord(
    bool Enabled,
    string SmtpHost,
    int SmtpPort,
    bool UseSsl,
    string Username,
    string PlainPassword,
    string FromEmail,
    string ToEmails,
    bool NotifyOnBackupFail,
    bool NotifyOnSecurity,
    string? LastSentUtc,
    string? LastError
);

public sealed record RepositorySecretRecord(
    string Id,
    string Name,
    string Path,
    string PlainPassphrase
);

public sealed partial class VaultDatabase
{
    private readonly string _connectionString;
    private readonly IDataProtector _protector;
    public event Action<SecurityEventDto>? OnSecurityEvent;

    public VaultDatabase(IConfiguration configuration, IHostEnvironment env, IDataProtectionProvider dataProtectionProvider)
    {
        var dataRel = configuration["DXVault:DataDirectory"] ?? "data";
        var dataDir = Path.IsPathRooted(dataRel) ? dataRel : Path.Combine(env.ContentRootPath, dataRel);
        Directory.CreateDirectory(dataDir);

        var dbPath = Path.Combine(dataDir, "dxvault.db");
        _connectionString = new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString();
        _protector = dataProtectionProvider.CreateProtector("DXVault.TargetCredentials.v1");

        InitializeSchema();
    }

    /// <summary>Consistent online copy of the SQLite database (VACUUM INTO).</summary>
    public void BackupTo(string destinationPath)
    {
        if (File.Exists(destinationPath)) File.Delete(destinationPath);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "VACUUM INTO $dst;";
        cmd.Parameters.AddWithValue("$dst", destinationPath);
        cmd.ExecuteNonQuery();
    }

    private SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;";
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void InitializeSchema()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS hypervisor_targets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                username TEXT NOT NULL,
                protected_password TEXT NOT NULL,
                insecure_tls INTEGER NOT NULL DEFAULT 1,
                api_type TEXT NOT NULL DEFAULT '',
                api_version TEXT NOT NULL DEFAULT '',
                product_name TEXT NOT NULL DEFAULT '',
                api_read_only INTEGER NOT NULL DEFAULT 0,
                supports_cbt INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Pending',
                last_error TEXT,
                last_synced_utc TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL REFERENCES hypervisor_targets(id) ON DELETE CASCADE,
                moref TEXT NOT NULL,
                name TEXT NOT NULL,
                product TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL DEFAULT '',
                build TEXT NOT NULL DEFAULT '',
                connection_state TEXT NOT NULL DEFAULT '',
                api_read_only INTEGER NOT NULL DEFAULT 0,
                read_only_reason TEXT,
                license_summary TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS vms (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL REFERENCES hypervisor_targets(id) ON DELETE CASCADE,
                moref TEXT NOT NULL,
                name TEXT NOT NULL,
                instance_uuid TEXT,
                guest_os TEXT,
                power_state TEXT NOT NULL,
                cbt_enabled INTEGER NOT NULL DEFAULT 0,
                has_snapshot INTEGER NOT NULL DEFAULT 0,
                host_moref TEXT,
                committed_bytes INTEGER NOT NULL DEFAULT 0,
                uncommitted_bytes INTEGER NOT NULL DEFAULT 0,
                total_disk_bytes INTEGER NOT NULL DEFAULT 0,
                disks_json TEXT NOT NULL DEFAULT '[]',
                synced_utc TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_hosts_target ON hosts(target_id);
            CREATE INDEX IF NOT EXISTS idx_vms_target ON vms(target_id);
            CREATE INDEX IF NOT EXISTS idx_vms_name ON vms(name);

            CREATE TABLE IF NOT EXISTS repositories (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                protected_passphrase TEXT NOT NULL,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS backup_jobs (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                target_name TEXT NOT NULL,
                vm_moref TEXT NOT NULL,
                vm_name TEXT NOT NULL,
                repository_id TEXT NOT NULL,
                repository_name TEXT NOT NULL,
                status TEXT NOT NULL,
                progress_percent REAL NOT NULL DEFAULT 0,
                bytes_processed INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                speed_mb_s REAL NOT NULL DEFAULT 0,
                backup_id TEXT,
                raw_bytes INTEGER NOT NULL DEFAULT 0,
                stored_bytes INTEGER NOT NULL DEFAULT 0,
                total_chunks INTEGER NOT NULL DEFAULT 0,
                unique_chunks INTEGER NOT NULL DEFAULT 0,
                deduped_chunks INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                log_output TEXT,
                started_utc TEXT NOT NULL,
                finished_utc TEXT
            );

            CREATE TABLE IF NOT EXISTS backup_schedules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target_id TEXT NOT NULL,
                target_name TEXT NOT NULL,
                vm_moref TEXT NOT NULL,
                vm_name TEXT NOT NULL,
                repository_id TEXT NOT NULL,
                repository_name TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'cbt',
                quiesce INTEGER NOT NULL DEFAULT 0,
                schedule_type TEXT NOT NULL DEFAULT 'daily',
                interval_hours INTEGER NOT NULL DEFAULT 24,
                run_time_local TEXT NOT NULL DEFAULT '02:00',
                keep_last INTEGER NOT NULL DEFAULT 3,
                keep_daily INTEGER NOT NULL DEFAULT 7,
                keep_weekly INTEGER NOT NULL DEFAULT 4,
                keep_monthly INTEGER NOT NULL DEFAULT 6,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_run_utc TEXT,
                next_run_utc TEXT NOT NULL,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proxy_servers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                protected_token TEXT NOT NULL,
                insecure_tls INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'Pending',
                os_arch TEXT,
                version TEXT,
                vddk_available INTEGER NOT NULL DEFAULT 0,
                transport_modes_json TEXT NOT NULL DEFAULT '[]',
                last_error TEXT,
                last_checked_utc TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS guest_agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                protected_token TEXT NOT NULL,
                insecure_tls INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'Pending',
                hostname TEXT,
                os_arch TEXT,
                version TEXT,
                snapshot_tech TEXT,
                volumes_json TEXT NOT NULL DEFAULT '[]',
                last_error TEXT,
                last_checked_utc TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cloud_targets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                repository_id TEXT NOT NULL,
                repository_name TEXT NOT NULL,
                provider TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                protected_config_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                last_sync_utc TEXT,
                last_stats_json TEXT,
                last_error TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                totp_secret_protected TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                destructive_lock INTEGER NOT NULL DEFAULT 1,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_events (
                id TEXT PRIMARY KEY,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                vm_name TEXT,
                backup_id TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mail_settings (
                id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                smtp_host TEXT NOT NULL DEFAULT '',
                smtp_port INTEGER NOT NULL DEFAULT 587,
                use_ssl INTEGER NOT NULL DEFAULT 1,
                username TEXT NOT NULL DEFAULT '',
                protected_password TEXT NOT NULL DEFAULT '',
                from_email TEXT NOT NULL DEFAULT '',
                to_emails TEXT NOT NULL DEFAULT '',
                notify_on_backup_fail INTEGER NOT NULL DEFAULT 1,
                notify_on_security INTEGER NOT NULL DEFAULT 1,
                last_sent_utc TEXT,
                last_error TEXT,
                updated_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nas_mounts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                share_path TEXT NOT NULL,
                mount_path TEXT NOT NULL,
                username TEXT,
                domain TEXT,
                protected_password TEXT NOT NULL DEFAULT '',
                mount_options TEXT,
                status TEXT NOT NULL DEFAULT 'Pending',
                total_bytes INTEGER NOT NULL DEFAULT 0,
                free_bytes INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                last_checked_utc TEXT,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_shares (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                path TEXT NOT NULL,
                include_masks TEXT,
                exclude_masks TEXT,
                use_vss INTEGER NOT NULL DEFAULT 1,
                backup_acl INTEGER NOT NULL DEFAULT 1,
                created_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS san_mounts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                device_path TEXT NOT NULL,
                wwn TEXT,
                fs_type TEXT NOT NULL DEFAULT 'xfs',
                mount_path TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Mounted',
                total_bytes INTEGER NOT NULL DEFAULT 0,
                free_bytes INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_utc TEXT NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();

        EnsureColumn(conn, "hypervisor_targets", "proxy_id", "TEXT");
        EnsureColumn(conn, "hypervisor_targets", "target_type", "TEXT NOT NULL DEFAULT 'auto'");

        EnsureColumn(conn, "backup_jobs", "progress_percent", "REAL NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_jobs", "bytes_processed", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_jobs", "total_bytes", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_jobs", "speed_mb_s", "REAL NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_jobs", "backup_type", "TEXT NOT NULL DEFAULT 'full'");

        EnsureColumn(conn, "backup_schedules", "source_kind", "TEXT NOT NULL DEFAULT 'vm'");
        EnsureColumn(conn, "backup_schedules", "source_path", "TEXT");
        EnsureColumn(conn, "backup_schedules", "use_snapshot", "INTEGER NOT NULL DEFAULT 1");
        EnsureColumn(conn, "backup_schedules", "auto_cloud_sync", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_schedules", "rpo_seconds", "INTEGER NOT NULL DEFAULT 60");
        EnsureColumn(conn, "backup_schedules", "transport", "TEXT NOT NULL DEFAULT 'auto'");
        EnsureColumn(conn, "backup_schedules", "periodic_full_mode", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(conn, "backup_schedules", "periodic_full_time_local", "TEXT NOT NULL DEFAULT '20:00'");
        EnsureColumn(conn, "backup_schedules", "last_full_utc", "TEXT");
        EnsureColumn(conn, "backup_schedules", "keep_yearly", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "backup_schedules", "keep_within_days", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumn(conn, "app_users", "role", "TEXT NOT NULL DEFAULT 'Admin'");

        // Any job left Running/Paused/Cancelling after a server restart is no longer alive.
        using var cleanup = conn.CreateCommand();
        cleanup.CommandText = """
            UPDATE backup_jobs
            SET status = 'Interrupted',
                speed_mb_s = 0,
                error_message = 'Server yenidən başladıldığı üçün yarımçıq qaldı.',
                finished_utc = COALESCE(finished_utc, $now)
            WHERE status IN ('Running', 'Paused', 'Cancelling');
            """;
        cleanup.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("O"));
        cleanup.ExecuteNonQuery();
    }

    private static void EnsureColumn(SqliteConnection conn, string table, string col, string definition)
    {
        using var check = conn.CreateCommand();
        check.CommandText = $"PRAGMA table_info({table});";
        using var r = check.ExecuteReader();
        while (r.Read())
        {
            if (string.Equals(r.GetString(1), col, StringComparison.OrdinalIgnoreCase))
                return;
        }
        using var alter = conn.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {col} {definition};";
        alter.ExecuteNonQuery();
    }

    public TargetDto CreateTarget(TargetCreateRequest req)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var protectedPwd = _protector.Protect(req.Password ?? string.Empty);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO hypervisor_targets (id, name, endpoint, username, protected_password, insecure_tls, proxy_id, target_type, status, created_utc)
            VALUES ($id, $name, $endpoint, $username, $pwd, $insecure, $proxyId, $ttype, 'Pending', $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$endpoint", req.Endpoint.Trim());
        cmd.Parameters.AddWithValue("$username", req.Username.Trim());
        cmd.Parameters.AddWithValue("$pwd", protectedPwd);
        cmd.Parameters.AddWithValue("$insecure", req.InsecureTls ? 1 : 0);
        cmd.Parameters.AddWithValue("$proxyId", string.IsNullOrWhiteSpace(req.ProxyId) ? DBNull.Value : req.ProxyId.Trim());
        cmd.Parameters.AddWithValue("$ttype", NormalizeTargetType(req.TargetType));
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        return GetTargetById(id)!;
    }

    public TargetDto? UpdateTarget(string id, TargetUpdateRequest req)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();

        if (!string.IsNullOrEmpty(req.Password))
        {
            var protectedPwd = _protector.Protect(req.Password);
            cmd.CommandText = """
                UPDATE hypervisor_targets
                SET name = $name, endpoint = $endpoint, username = $username,
                    protected_password = $pwd, insecure_tls = $insecure, proxy_id = $proxyId, target_type = $ttype
                WHERE id = $id;
                """;
            cmd.Parameters.AddWithValue("$pwd", protectedPwd);
        }
        else
        {
            cmd.CommandText = """
                UPDATE hypervisor_targets
                SET name = $name, endpoint = $endpoint, username = $username,
                    insecure_tls = $insecure, proxy_id = $proxyId, target_type = $ttype
                WHERE id = $id;
                """;
        }

        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$endpoint", req.Endpoint.Trim());
        cmd.Parameters.AddWithValue("$username", req.Username.Trim());
        cmd.Parameters.AddWithValue("$insecure", req.InsecureTls ? 1 : 0);
        cmd.Parameters.AddWithValue("$proxyId", string.IsNullOrWhiteSpace(req.ProxyId) ? DBNull.Value : req.ProxyId.Trim());
        cmd.Parameters.AddWithValue("$ttype", NormalizeTargetType(req.TargetType));

        return cmd.ExecuteNonQuery() == 0 ? null : GetTargetById(id);
    }

    public bool DeleteTarget(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM hypervisor_targets WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public TargetSecretRecord? GetTargetSecret(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, endpoint, username, protected_password, insecure_tls, proxy_id, target_type
            FROM hypervisor_targets WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;

        var protectedPwd = reader.GetString(4);
        var plainPwd = string.IsNullOrEmpty(protectedPwd) ? string.Empty : _protector.Unprotect(protectedPwd);

        return new TargetSecretRecord(
            Id: reader.GetString(0),
            Name: reader.GetString(1),
            Endpoint: reader.GetString(2),
            Username: reader.GetString(3),
            PlainPassword: plainPwd,
            InsecureTls: reader.GetInt64(5) == 1,
            ProxyId: reader.IsDBNull(6) ? null : reader.GetString(6),
            TargetType: reader.IsDBNull(7) ? "auto" : reader.GetString(7)
        );
    }

    private static string NormalizeTargetType(string? raw) => (raw ?? "").Trim().ToLowerInvariant() switch
    {
        "proxmox" or "pve" => "proxmox",
        "azure" or "arm" or "az" => "azure",
        "aws" or "ec2" or "ebs" => "aws",
        "kvm" or "libvirt" or "qemu" => "kvm",
        "hyperv" or "hyper-v" or "hv" => "hyperv",
        "vmware" or "vadp" => "vmware",
        _ => "auto"
    };

    public List<TargetDto> ListTargets()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.name, t.endpoint, t.username, t.insecure_tls,
                   t.proxy_id, p.name,
                   t.api_type, t.api_version, t.product_name, t.api_read_only,
                   t.supports_cbt, t.status, t.last_error, t.last_synced_utc, t.created_utc,
                   (SELECT COUNT(*) FROM hosts h WHERE h.target_id = t.id) AS host_count,
                   (SELECT COUNT(*) FROM vms v WHERE v.target_id = t.id) AS vm_count,
                   t.target_type
            FROM hypervisor_targets t
            LEFT JOIN proxy_servers p ON p.id = t.proxy_id
            ORDER BY LOWER(t.name);
            """;
        using var reader = cmd.ExecuteReader();
        var list = new List<TargetDto>();
        while (reader.Read())
        {
            list.Add(ReadTargetDto(reader));
        }
        return list;
    }

    public TargetDto? GetTargetById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.name, t.endpoint, t.username, t.insecure_tls,
                   t.proxy_id, p.name,
                   t.api_type, t.api_version, t.product_name, t.api_read_only,
                   t.supports_cbt, t.status, t.last_error, t.last_synced_utc, t.created_utc,
                   (SELECT COUNT(*) FROM hosts h WHERE h.target_id = t.id) AS host_count,
                   (SELECT COUNT(*) FROM vms v WHERE v.target_id = t.id) AS vm_count,
                   t.target_type
            FROM hypervisor_targets t
            LEFT JOIN proxy_servers p ON p.id = t.proxy_id
            WHERE t.id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? ReadTargetDto(reader) : null;
    }

    public void SaveTargetSyncSuccess(string targetId, ProxyInventoryReport report)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var upd = conn.CreateCommand())
        {
            upd.Transaction = tx;
            upd.CommandText = """
                UPDATE hypervisor_targets
                SET api_type = $apiType,
                    api_version = $apiVersion,
                    product_name = $productName,
                    api_read_only = $readOnly,
                    supports_cbt = $cbt,
                    status = 'Connected',
                    last_error = NULL,
                    last_synced_utc = $synced
                WHERE id = $id;
                """;
            upd.Parameters.AddWithValue("$id", targetId);
            upd.Parameters.AddWithValue("$apiType", report.ApiType ?? string.Empty);
            upd.Parameters.AddWithValue("$apiVersion", report.ApiVersion ?? string.Empty);
            upd.Parameters.AddWithValue("$productName", report.ProductName ?? string.Empty);
            upd.Parameters.AddWithValue("$readOnly", report.Capabilities.SupportsApiWrite ? 0 : 1);
            upd.Parameters.AddWithValue("$cbt", report.Capabilities.SupportsCbt ? 1 : 0);
            upd.Parameters.AddWithValue("$synced", now);
            upd.ExecuteNonQuery();
        }

        using (var delH = conn.CreateCommand())
        {
            delH.Transaction = tx;
            delH.CommandText = "DELETE FROM hosts WHERE target_id = $id;";
            delH.Parameters.AddWithValue("$id", targetId);
            delH.ExecuteNonQuery();
        }

        foreach (var h in report.Hosts ?? [])
        {
            var licText = h.Licenses is { Count: > 0 }
                ? string.Join("; ", h.Licenses.Select(l => $"{l.Name} ({l.EditionKey})"))
                : string.Empty;

            using var insH = conn.CreateCommand();
            insH.Transaction = tx;
            insH.CommandText = """
                INSERT INTO hosts (id, target_id, moref, name, product, version, build, connection_state, api_read_only, read_only_reason, license_summary)
                VALUES ($id, $targetId, $moref, $name, $product, $version, $build, $state, $ro, $reason, $lic);
                """;
            insH.Parameters.AddWithValue("$id", $"{targetId}:{h.MoRef}");
            insH.Parameters.AddWithValue("$targetId", targetId);
            insH.Parameters.AddWithValue("$moref", h.MoRef);
            insH.Parameters.AddWithValue("$name", h.Name);
            insH.Parameters.AddWithValue("$product", h.Product ?? string.Empty);
            insH.Parameters.AddWithValue("$version", h.Version ?? string.Empty);
            insH.Parameters.AddWithValue("$build", h.Build ?? string.Empty);
            insH.Parameters.AddWithValue("$state", h.ConnectionState ?? string.Empty);
            insH.Parameters.AddWithValue("$ro", h.ApiReadOnly ? 1 : 0);
            insH.Parameters.AddWithValue("$reason", (object?)h.ReadOnlyReason ?? DBNull.Value);
            insH.Parameters.AddWithValue("$lic", licText);
            insH.ExecuteNonQuery();
        }

        using (var delV = conn.CreateCommand())
        {
            delV.Transaction = tx;
            delV.CommandText = "DELETE FROM vms WHERE target_id = $id;";
            delV.Parameters.AddWithValue("$id", targetId);
            delV.ExecuteNonQuery();
        }

        foreach (var vm in report.Vms ?? [])
        {
            var disksJson = JsonSerializer.Serialize(vm.Disks ?? []);
            using var insV = conn.CreateCommand();
            insV.Transaction = tx;
            insV.CommandText = """
                INSERT INTO vms (id, target_id, moref, name, instance_uuid, guest_os, power_state, cbt_enabled, has_snapshot, host_moref, committed_bytes, uncommitted_bytes, total_disk_bytes, disks_json, synced_utc)
                VALUES ($id, $targetId, $moref, $name, $uuid, $guest, $power, $cbt, $snap, $hostRef, $comm, $uncomm, $total, $disks, $synced);
                """;
            insV.Parameters.AddWithValue("$id", $"{targetId}:{vm.MoRef}");
            insV.Parameters.AddWithValue("$targetId", targetId);
            insV.Parameters.AddWithValue("$moref", vm.MoRef);
            insV.Parameters.AddWithValue("$name", vm.Name);
            insV.Parameters.AddWithValue("$uuid", (object?)vm.InstanceUuid ?? DBNull.Value);
            insV.Parameters.AddWithValue("$guest", (object?)vm.GuestOs ?? DBNull.Value);
            insV.Parameters.AddWithValue("$power", vm.PowerState);
            insV.Parameters.AddWithValue("$cbt", vm.CbtEnabled ? 1 : 0);
            insV.Parameters.AddWithValue("$snap", vm.HasSnapshot ? 1 : 0);
            insV.Parameters.AddWithValue("$hostRef", (object?)vm.HostMoRef ?? DBNull.Value);
            insV.Parameters.AddWithValue("$comm", vm.CommittedBytes);
            insV.Parameters.AddWithValue("$uncomm", vm.UncommittedBytes);
            insV.Parameters.AddWithValue("$total", vm.TotalDiskBytes);
            insV.Parameters.AddWithValue("$disks", disksJson);
            insV.Parameters.AddWithValue("$synced", now);
            insV.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public void SaveTargetSyncError(string targetId, string errorMessage)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE hypervisor_targets
            SET status = 'Error',
                last_error = $err
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", targetId);
        cmd.Parameters.AddWithValue("$err", errorMessage);
        cmd.ExecuteNonQuery();
    }

    public List<HostDto> ListHosts(string? targetId = null)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT h.id, h.target_id, t.name, h.moref, h.name, h.product, h.version, h.build,
                   h.connection_state, h.api_read_only, h.read_only_reason, h.license_summary
            FROM hosts h
            JOIN hypervisor_targets t ON t.id = h.target_id
            WHERE ($targetId IS NULL OR h.target_id = $targetId)
            ORDER BY LOWER(t.name), LOWER(h.name);
            """;
        cmd.Parameters.AddWithValue("$targetId", string.IsNullOrWhiteSpace(targetId) ? DBNull.Value : targetId);
        using var reader = cmd.ExecuteReader();
        var list = new List<HostDto>();
        while (reader.Read())
        {
            list.Add(new HostDto(
                Id: reader.GetString(0),
                TargetId: reader.GetString(1),
                TargetName: reader.GetString(2),
                MoRef: reader.GetString(3),
                Name: reader.GetString(4),
                Product: reader.GetString(5),
                Version: reader.GetString(6),
                Build: reader.GetString(7),
                ConnectionState: reader.GetString(8),
                ApiReadOnly: reader.GetInt64(9) == 1,
                ReadOnlyReason: reader.IsDBNull(10) ? null : reader.GetString(10),
                LicenseSummary: reader.GetString(11)
            ));
        }
        return list;
    }

    public List<VmDto> ListVms(string? targetId = null, string? search = null, string? powerState = null, bool? cbtOnly = null)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT v.id, v.target_id, t.name, v.moref, v.name, v.instance_uuid, v.guest_os,
                   v.power_state, v.cbt_enabled, v.has_snapshot, v.host_moref,
                   v.committed_bytes, v.uncommitted_bytes, v.total_disk_bytes, v.disks_json, v.synced_utc
            FROM vms v
            JOIN hypervisor_targets t ON t.id = v.target_id
            WHERE ($targetId IS NULL OR v.target_id = $targetId)
              AND ($powerState IS NULL OR LOWER(v.power_state) = LOWER($powerState))
              AND ($cbt IS NULL OR v.cbt_enabled = $cbt)
              AND ($search IS NULL OR LOWER(v.name) LIKE $searchLike OR LOWER(COALESCE(v.guest_os, '')) LIKE $searchLike OR LOWER(v.disks_json) LIKE $searchLike)
            ORDER BY LOWER(t.name), LOWER(v.name);
            """;
        cmd.Parameters.AddWithValue("$targetId", string.IsNullOrWhiteSpace(targetId) ? DBNull.Value : targetId);
        cmd.Parameters.AddWithValue("$powerState", string.IsNullOrWhiteSpace(powerState) ? DBNull.Value : powerState);
        cmd.Parameters.AddWithValue("$cbt", cbtOnly.HasValue ? (cbtOnly.Value ? 1 : 0) : DBNull.Value);

        var hasSearch = !string.IsNullOrWhiteSpace(search);
        cmd.Parameters.AddWithValue("$search", hasSearch ? search!.Trim() : DBNull.Value);
        cmd.Parameters.AddWithValue("$searchLike", hasSearch ? $"%{search!.Trim().ToLowerInvariant()}%" : DBNull.Value);

        using var reader = cmd.ExecuteReader();
        var list = new List<VmDto>();
        while (reader.Read())
        {
            var disksJson = reader.GetString(14);
            var disks = JsonSerializer.Deserialize<List<ProxyDiskInfo>>(disksJson) ?? [];
            list.Add(new VmDto(
                Id: reader.GetString(0),
                TargetId: reader.GetString(1),
                TargetName: reader.GetString(2),
                MoRef: reader.GetString(3),
                Name: reader.GetString(4),
                InstanceUuid: reader.IsDBNull(5) ? null : reader.GetString(5),
                GuestOs: reader.IsDBNull(6) ? null : reader.GetString(6),
                PowerState: reader.GetString(7),
                CbtEnabled: reader.GetInt64(8) == 1,
                HasSnapshot: reader.GetInt64(9) == 1,
                HostMoRef: reader.IsDBNull(10) ? null : reader.GetString(10),
                CommittedBytes: reader.GetInt64(11),
                UncommittedBytes: reader.GetInt64(12),
                TotalDiskBytes: reader.GetInt64(13),
                Disks: disks,
                SyncedUtc: reader.GetString(15)
            ));
        }
        return list;
    }

    public DashboardSummaryDto GetSummary()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT
                (SELECT COUNT(*) FROM hypervisor_targets),
                (SELECT COUNT(*) FROM hypervisor_targets WHERE status = 'Connected'),
                (SELECT COUNT(*) FROM hosts),
                (SELECT COUNT(*) FROM vms),
                (SELECT COUNT(*) FROM vms WHERE LOWER(power_state) = 'poweredon'),
                (SELECT COUNT(*) FROM vms WHERE cbt_enabled = 1),
                (SELECT COALESCE(SUM(total_disk_bytes), 0) FROM vms),
                (SELECT COALESCE(SUM(committed_bytes), 0) FROM vms);
            """;
        using var reader = cmd.ExecuteReader();
        reader.Read();
        return new DashboardSummaryDto(
            TotalTargets: reader.GetInt32(0),
            ConnectedTargets: reader.GetInt32(1),
            TotalHosts: reader.GetInt32(2),
            TotalVms: reader.GetInt32(3),
            PoweredOnVms: reader.GetInt32(4),
            CbtEnabledVms: reader.GetInt32(5),
            TotalProvisionedBytes: reader.GetInt64(6),
            TotalCommittedBytes: reader.GetInt64(7)
        );
    }

    private static TargetDto ReadTargetDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        Endpoint: r.GetString(2),
        Username: r.GetString(3),
        InsecureTls: r.GetInt64(4) == 1,
        ProxyId: r.IsDBNull(5) ? null : r.GetString(5),
        ProxyName: r.IsDBNull(6) ? null : r.GetString(6),
        ApiType: r.GetString(7),
        ApiVersion: r.GetString(8),
        ProductName: r.GetString(9),
        ApiReadOnly: r.GetInt64(10) == 1,
        SupportsCbt: r.GetInt64(11) == 1,
        Status: r.GetString(12),
        LastError: r.IsDBNull(13) ? null : r.GetString(13),
        LastSyncedUtc: r.IsDBNull(14) ? null : r.GetString(14),
        CreatedUtc: r.GetString(15),
        HostCount: r.GetInt32(16),
        VmCount: r.GetInt32(17),
        TargetType: r.IsDBNull(18) ? "auto" : r.GetString(18)
    );

    // === Remote Proxy Servers ===

    public ProxyServerDto CreateProxyServer(ProxyServerCreateRequest req)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var protectedTok = _protector.Protect(req.AuthToken);
        var url = req.BaseUrl.Trim().TrimEnd('/');

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO proxy_servers (id, name, base_url, protected_token, insecure_tls, status, created_utc)
            VALUES ($id, $name, $url, $tok, $ins, 'Pending', $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$url", url);
        cmd.Parameters.AddWithValue("$tok", protectedTok);
        cmd.Parameters.AddWithValue("$ins", req.InsecureTls ? 1 : 0);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();
        return GetProxyById(id)!;
    }

    public List<ProxyServerDto> ListProxyServers()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, base_url, insecure_tls, status, os_arch, version,
                   vddk_available, transport_modes_json, last_error, last_checked_utc, created_utc
            FROM proxy_servers ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<ProxyServerDto>();
        while (r.Read()) list.Add(ReadProxyDto(r));
        return list;
    }

    public ProxyServerDto? GetProxyById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, base_url, insecure_tls, status, os_arch, version,
                   vddk_available, transport_modes_json, last_error, last_checked_utc, created_utc
            FROM proxy_servers WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadProxyDto(r) : null;
    }

    public ProxySecretRecord? GetProxySecret(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, base_url, protected_token, insecure_tls FROM proxy_servers WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new ProxySecretRecord(
            Id: r.GetString(0),
            Name: r.GetString(1),
            BaseUrl: r.GetString(2),
            PlainToken: _protector.Unprotect(r.GetString(3)),
            InsecureTls: r.GetInt64(4) == 1
        );
    }

    public void SaveProxyHealth(string id, ProxyHealthResponse health)
    {
        var now = DateTime.UtcNow.ToString("O");
        var modesJson = JsonSerializer.Serialize(health.TransportModes ?? []);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE proxy_servers
            SET status = 'Online',
                os_arch = $oa,
                version = $ver,
                vddk_available = $vddk,
                transport_modes_json = $modes,
                last_error = NULL,
                last_checked_utc = $chk
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$oa", $"{health.Os}/{health.Arch}");
        cmd.Parameters.AddWithValue("$ver", health.Version ?? "");
        cmd.Parameters.AddWithValue("$vddk", health.VddkAvailable ? 1 : 0);
        cmd.Parameters.AddWithValue("$modes", modesJson);
        cmd.Parameters.AddWithValue("$chk", now);
        cmd.ExecuteNonQuery();
    }

    public void SaveProxyError(string id, string error)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE proxy_servers
            SET status = 'Offline',
                last_error = $err,
                last_checked_utc = $chk
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$err", error);
        cmd.Parameters.AddWithValue("$chk", now);
        cmd.ExecuteNonQuery();
    }

    public bool DeleteProxyServer(string id)
    {
        using var conn = OpenConnection();
        using (var clear = conn.CreateCommand())
        {
            clear.CommandText = "UPDATE hypervisor_targets SET proxy_id = NULL WHERE proxy_id = $id;";
            clear.Parameters.AddWithValue("$id", id);
            clear.ExecuteNonQuery();
        }
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM proxy_servers WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    private static ProxyServerDto ReadProxyDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        BaseUrl: r.GetString(2),
        InsecureTls: r.GetInt64(3) == 1,
        Status: r.GetString(4),
        OsArch: r.IsDBNull(5) ? null : r.GetString(5),
        Version: r.IsDBNull(6) ? null : r.GetString(6),
        VddkAvailable: r.GetInt64(7) == 1,
        TransportModes: JsonSerializer.Deserialize<List<string>>(r.GetString(8)) ?? [],
        LastError: r.IsDBNull(9) ? null : r.GetString(9),
        LastCheckedUtc: r.IsDBNull(10) ? null : r.GetString(10),
        CreatedUtc: r.GetString(11)
    );

    // === Repositories & Backup Jobs ===

    public RepositoryDto CreateRepository(string name, string path, string passphrase)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var protectedPass = _protector.Protect(passphrase);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO repositories (id, name, path, protected_passphrase, created_utc)
            VALUES ($id, $name, $path, $pass, $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name.Trim());
        cmd.Parameters.AddWithValue("$path", path.Trim());
        cmd.Parameters.AddWithValue("$pass", protectedPass);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        return new RepositoryDto(id, name.Trim(), path.Trim(), now);
    }

    public List<RepositoryDto> ListRepositories()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, path, created_utc FROM repositories ORDER BY LOWER(name);";
        using var r = cmd.ExecuteReader();
        var list = new List<RepositoryDto>();
        while (r.Read())
        {
            list.Add(new RepositoryDto(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)));
        }
        return list;
    }

    public RepositorySecretRecord? GetRepositorySecret(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, path, protected_passphrase FROM repositories WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new RepositorySecretRecord(
            Id: r.GetString(0),
            Name: r.GetString(1),
            Path: r.GetString(2),
            PlainPassphrase: _protector.Unprotect(r.GetString(3))
        );
    }

    public bool DeleteRepository(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM repositories WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public VmDto? GetVmByTargetAndMoRef(string targetId, string moRef)
    {
        return ListVms(targetId: targetId).FirstOrDefault(v => v.MoRef == moRef);
    }

    public BackupJobDto CreateBackupJob(string targetId, string targetName, string vmMoRef, string vmName, string repoId, string repoName, string backupType = "cbt")
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO backup_jobs (id, target_id, target_name, vm_moref, vm_name, repository_id, repository_name, status, backup_type, started_utc)
            VALUES ($id, $tid, $tname, $vref, $vname, $rid, $rname, 'Running', $btype, $started);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$tid", targetId);
        cmd.Parameters.AddWithValue("$tname", targetName);
        cmd.Parameters.AddWithValue("$vref", vmMoRef);
        cmd.Parameters.AddWithValue("$vname", vmName);
        cmd.Parameters.AddWithValue("$rid", repoId);
        cmd.Parameters.AddWithValue("$rname", repoName);
        cmd.Parameters.AddWithValue("$btype", backupType);
        cmd.Parameters.AddWithValue("$started", now);
        cmd.ExecuteNonQuery();
        return GetBackupJob(id)!;
    }

    public void UpdateBackupJobProgress(string jobId, long bytesProcessed, long totalBytes, double percent, double speedMbS)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET bytes_processed = $bp,
                total_bytes = $tb,
                progress_percent = $pct,
                speed_mb_s = $spd
            WHERE id = $id AND status IN ('Running', 'Paused', 'Cancelling');
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$bp", bytesProcessed);
        cmd.Parameters.AddWithValue("$tb", totalBytes);
        cmd.Parameters.AddWithValue("$pct", Math.Clamp(percent, 0, 100));
        cmd.Parameters.AddWithValue("$spd", speedMbS);
        cmd.ExecuteNonQuery();
    }

    public void UpdateBackupJobStatus(string jobId, string status)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE backup_jobs SET status = $st WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$st", status);
        cmd.ExecuteNonQuery();
    }

    public void CompleteBackupJobSuccess(string jobId, ProxyBackupResult res)
    {
        var finished = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET status = 'Succeeded',
                backup_type = $btype,
                vm_moref = COALESCE(NULLIF($vmoref, ''), vm_moref),
                progress_percent = 100,
                bytes_processed = $raw,
                total_bytes = $raw,
                speed_mb_s = 0,
                backup_id = $bid,
                raw_bytes = $raw,
                stored_bytes = $stored,
                total_chunks = $tc,
                unique_chunks = $uc,
                deduped_chunks = $dc,
                log_output = $log,
                finished_utc = $fin
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$btype", string.IsNullOrWhiteSpace(res.Manifest.BackupType) ? "full" : res.Manifest.BackupType);
        cmd.Parameters.AddWithValue("$vmoref", res.Manifest.VmMoRef ?? "");
        cmd.Parameters.AddWithValue("$bid", res.Stats.BackupId);
        cmd.Parameters.AddWithValue("$raw", res.Stats.RawBytes);
        cmd.Parameters.AddWithValue("$stored", res.Stats.StoredBytes);
        cmd.Parameters.AddWithValue("$tc", res.Stats.TotalChunks);
        cmd.Parameters.AddWithValue("$uc", res.Stats.UniqueChunks);
        cmd.Parameters.AddWithValue("$dc", res.Stats.DedupedChunks);
        cmd.Parameters.AddWithValue("$log", (object?)res.LogOutput ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fin", finished);
        cmd.ExecuteNonQuery();
    }

    public BackupJobDto CreateRestoreJob(string targetId, string targetName, string vmName, string repoId, string repoName, string backupId)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO backup_jobs (id, target_id, target_name, vm_moref, vm_name, repository_id, repository_name, status, backup_type, backup_id, started_utc)
            VALUES ($id, $tid, $tname, 'restore', $vname, $rid, $rname, 'Running', 'restore', $bid, $started);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$tid", targetId);
        cmd.Parameters.AddWithValue("$tname", targetName);
        cmd.Parameters.AddWithValue("$vname", vmName);
        cmd.Parameters.AddWithValue("$rid", repoId);
        cmd.Parameters.AddWithValue("$rname", repoName);
        cmd.Parameters.AddWithValue("$bid", backupId);
        cmd.Parameters.AddWithValue("$started", now);
        cmd.ExecuteNonQuery();
        return GetBackupJob(id)!;
    }

    public void CompleteRestoreJobSuccess(string jobId, DirectRestoreResult res, long bytesProcessed, string? logOutput = null)
    {
        var finished = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET status = 'Succeeded',
                vm_moref = COALESCE(NULLIF($vmoref, ''), vm_moref),
                progress_percent = 100,
                bytes_processed = CASE WHEN $bp > 0 THEN $bp ELSE bytes_processed END,
                total_bytes = CASE WHEN $bp > 0 THEN $bp ELSE total_bytes END,
                raw_bytes = CASE WHEN $bp > 0 THEN $bp ELSE raw_bytes END,
                stored_bytes = $dc,
                speed_mb_s = 0,
                log_output = $log,
                finished_utc = $fin
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$vmoref", res.VmMoRef ?? "");
        cmd.Parameters.AddWithValue("$bp", bytesProcessed);
        cmd.Parameters.AddWithValue("$dc", res.DiskCount);
        cmd.Parameters.AddWithValue("$log", (object?)logOutput ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fin", finished);
        cmd.ExecuteNonQuery();
    }

    public BackupJobDto CreateDeployJob(string agentName, string host, string osAndTransport)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO backup_jobs (id, target_id, target_name, vm_moref, vm_name, repository_id, repository_name, status, backup_type, started_utc)
            VALUES ($id, 'agent-deploy', $tname, 'agent-deploy', $vname, 'agent-deploy', $rname, 'Running', 'deploy', $started);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$tname", host);
        cmd.Parameters.AddWithValue("$vname", agentName);
        cmd.Parameters.AddWithValue("$rname", osAndTransport);
        cmd.Parameters.AddWithValue("$started", now);
        cmd.ExecuteNonQuery();
        return GetBackupJob(id)!;
    }

    public void CompleteDeployJobSuccess(string jobId, string agentId, AgentDeployResultDto res, long bytesProcessed, string? logOutput = null)
    {
        var finished = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET status = 'Succeeded',
                vm_moref = $aid,
                progress_percent = 100,
                bytes_processed = CASE WHEN $bp > 0 THEN $bp ELSE bytes_processed END,
                total_bytes = CASE WHEN $bp > 0 THEN $bp ELSE total_bytes END,
                raw_bytes = CASE WHEN $bp > 0 THEN $bp ELSE raw_bytes END,
                backup_id = $svc,
                speed_mb_s = 0,
                log_output = $log,
                finished_utc = $fin
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$aid", agentId);
        cmd.Parameters.AddWithValue("$bp", bytesProcessed);
        cmd.Parameters.AddWithValue("$svc", res.ServiceName);
        cmd.Parameters.AddWithValue("$log", (object?)logOutput ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fin", finished);
        cmd.ExecuteNonQuery();
    }

    public void CompleteBackupJobCancelled(string jobId, string? logOutput = null)
    {
        var finished = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET status = 'Cancelled',
                speed_mb_s = 0,
                error_message = 'İstifadəçi tərəfindən ləğv edildi (snapshot təmizləndi).',
                log_output = $log,
                finished_utc = $fin
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$log", (object?)logOutput ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fin", finished);
        cmd.ExecuteNonQuery();
    }

    public void CompleteBackupJobError(string jobId, string error, string? logOutput = null)
    {
        var finished = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_jobs
            SET status = 'Failed',
                speed_mb_s = 0,
                error_message = $err,
                log_output = $log,
                finished_utc = $fin
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", jobId);
        cmd.Parameters.AddWithValue("$err", error);
        cmd.Parameters.AddWithValue("$log", (object?)logOutput ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fin", finished);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// The job still running, paused or cancelling for the same source (target + VM/share/path),
    /// or null. Stale rows are reset to Interrupted on startup, so the DB state is reliable.
    /// </summary>
    public BackupJobDto? GetActiveBackupJob(string targetId, string vmMoRef)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id FROM backup_jobs
            WHERE target_id = $tid AND vm_moref = $vref AND status IN ('Running', 'Paused', 'Cancelling')
            ORDER BY started_utc DESC LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$tid", targetId);
        cmd.Parameters.AddWithValue("$vref", vmMoRef);
        return cmd.ExecuteScalar() is string id ? GetBackupJob(id) : null;
    }

    public List<BackupJobDto> ListBackupJobs(int limit = 50)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, target_id, target_name, vm_moref, vm_name, repository_id, repository_name,
                   status, backup_type, progress_percent, bytes_processed, total_bytes, speed_mb_s,
                   backup_id, raw_bytes, stored_bytes, total_chunks, unique_chunks, deduped_chunks,
                   error_message, log_output, started_utc, finished_utc
            FROM backup_jobs
            ORDER BY started_utc DESC
            LIMIT $lim;
            """;
        cmd.Parameters.AddWithValue("$lim", limit);
        using var r = cmd.ExecuteReader();
        var list = new List<BackupJobDto>();
        while (r.Read()) list.Add(ReadJobDto(r));
        return list;
    }

    public BackupJobDto? GetBackupJob(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, target_id, target_name, vm_moref, vm_name, repository_id, repository_name,
                   status, backup_type, progress_percent, bytes_processed, total_bytes, speed_mb_s,
                   backup_id, raw_bytes, stored_bytes, total_chunks, unique_chunks, deduped_chunks,
                   error_message, log_output, started_utc, finished_utc
            FROM backup_jobs WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadJobDto(r) : null;
    }

    public bool DeleteBackupJob(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM backup_jobs WHERE id = $id AND status NOT IN ('Running', 'Paused', 'Cancelling');";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public int ClearFinishedBackupJobs()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM backup_jobs WHERE status NOT IN ('Running', 'Paused', 'Cancelling');";
        return cmd.ExecuteNonQuery();
    }

    private static BackupJobDto ReadJobDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        TargetId: r.GetString(1),
        TargetName: r.GetString(2),
        VmMoRef: r.GetString(3),
        VmName: r.GetString(4),
        RepositoryId: r.GetString(5),
        RepositoryName: r.GetString(6),
        Status: r.GetString(7),
        BackupType: r.GetString(8),
        ProgressPercent: r.GetDouble(9),
        BytesProcessed: r.GetInt64(10),
        TotalBytes: r.GetInt64(11),
        SpeedMbS: r.GetDouble(12),
        BackupId: r.IsDBNull(13) ? null : r.GetString(13),
        RawBytes: r.GetInt64(14),
        StoredBytes: r.GetInt64(15),
        TotalChunks: r.GetInt32(16),
        UniqueChunks: r.GetInt32(17),
        DedupedChunks: r.GetInt32(18),
        ErrorMessage: r.IsDBNull(19) ? null : r.GetString(19),
        LogOutput: r.IsDBNull(20) ? null : r.GetString(20),
        StartedUtc: r.GetString(21),
        FinishedUtc: r.IsDBNull(22) ? null : r.GetString(22)
    );

    // === Schedules & GFS Retention ===

    private sealed record ResolvedScheduleSource(
        RepositorySecretRecord Repo,
        string TargetId,
        string TargetName,
        string VmMoRef,
        string VmName,
        string Mode,
        bool IsAgent
    );

    private ResolvedScheduleSource ResolveScheduleSource(ScheduleCreateRequest req)
    {
        var repo = GetRepositorySecret(req.RepositoryId) ?? throw new InvalidOperationException("Repository tapılmadı.");
        var isAgent = string.Equals(req.SourceKind, "agent", StringComparison.OrdinalIgnoreCase);

        if (isAgent && IsNasSource(req.TargetId))
        {
            // Agentless (SMB/NFS) file share: only file share plans can use a NAS mount as source.
            if (!string.Equals(req.Mode, "fileshare", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("NAS mənbəyi yalnız File Share planı üçündür.");
            var nas = GetGuestAgentSecret(req.TargetId!) ?? throw new InvalidOperationException("NAS mount tapılmadı.");
            var share = GetFileShare(req.SourcePath ?? "") ?? throw new InvalidOperationException("File share tapılmadı.");
            if (share.AgentId != req.TargetId) throw new InvalidOperationException("File share başqa mənbəyə aiddir.");
            return new ResolvedScheduleSource(repo, req.TargetId!, nas.Name, share.ManifestKey, $"{share.Name} ({share.Path})", "fileshare", true);
        }

        if (isAgent)
        {
            var agent = GetGuestAgentById(req.TargetId) ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
            var scope = req.Mode?.Trim().ToLowerInvariant() switch
            {
                "system" => "system",
                "system-raw" => "system-raw",
                "fileshare" => "fileshare",
                _ => "path"
            };
            if (scope == "fileshare")
            {
                var share = GetFileShare(req.SourcePath ?? "") ?? throw new InvalidOperationException("File share tapılmadı.");
                if (share.AgentId != agent.Id) throw new InvalidOperationException("File share başqa agentə aiddir.");
                return new ResolvedScheduleSource(repo, agent.Id, $"Agent: {agent.Name}", share.ManifestKey, $"{share.Name} ({share.Path})", scope, true);
            }
            if (scope == "path" && string.IsNullOrWhiteSpace(req.SourcePath))
                throw new InvalidOperationException("Qovluq seçimi üçün mənbə yolu (SourcePath) vacibdir.");

            var hostKey = !string.IsNullOrWhiteSpace(agent.Hostname) ? agent.Hostname : agent.Name;
            var scopeLabel = scope switch
            {
                "system" => "Tam Sistem",
                "system-raw" => "Tam Sistem (Raw)",
                _ => req.SourcePath!.Trim()
            };
            return new ResolvedScheduleSource(repo, agent.Id, $"Agent: {agent.Name}", $"agent-{hostKey}", $"{agent.Name} ({scopeLabel})", scope, true);
        }

        var target = GetTargetById(req.TargetId) ?? throw new InvalidOperationException("Target tapılmadı.");
        var vm = GetVmByTargetAndMoRef(req.TargetId, req.VmMoRef ?? "") ?? throw new InvalidOperationException("VM tapılmadı.");
        var mode = string.IsNullOrWhiteSpace(req.Mode) ? "cbt" : req.Mode.ToLowerInvariant();
        return new ResolvedScheduleSource(repo, target.Id, target.Name, vm.MoRef, vm.Name, mode, false);
    }

    private static void BindScheduleMutationParams(SqliteCommand cmd, ScheduleCreateRequest req, ResolvedScheduleSource src, DateTime nextRun)
    {
        var schedType = req.ScheduleType?.Trim().ToLowerInvariant() switch
        {
            "interval" => "interval",
            "cdp" => "cdp",
            _ => "daily"
        };
        var transport = req.Transport?.Trim().ToLowerInvariant() switch
        {
            "san" => "san",
            "hotadd" => "hotadd",
            "nbdssl" => "nbdssl",
            "nbd" => "nbd",
            _ => "auto"
        };
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$tid", src.TargetId);
        cmd.Parameters.AddWithValue("$tname", src.TargetName);
        cmd.Parameters.AddWithValue("$vref", src.VmMoRef);
        cmd.Parameters.AddWithValue("$vname", src.VmName);
        cmd.Parameters.AddWithValue("$rid", src.Repo.Id);
        cmd.Parameters.AddWithValue("$rname", src.Repo.Name);
        cmd.Parameters.AddWithValue("$mode", src.Mode);
        cmd.Parameters.AddWithValue("$q", req.Quiesce ? 1 : 0);
        cmd.Parameters.AddWithValue("$stype", schedType);
        cmd.Parameters.AddWithValue("$ihours", Math.Max(1, req.IntervalHours));
        cmd.Parameters.AddWithValue("$rtime", string.IsNullOrWhiteSpace(req.RunTimeLocal) ? "02:00" : req.RunTimeLocal.Trim());
        cmd.Parameters.AddWithValue("$kl", Math.Max(1, req.KeepLast));
        cmd.Parameters.AddWithValue("$kd", Math.Max(0, req.KeepDaily));
        cmd.Parameters.AddWithValue("$kw", Math.Max(0, req.KeepWeekly));
        cmd.Parameters.AddWithValue("$km", Math.Max(0, req.KeepMonthly));
        cmd.Parameters.AddWithValue("$ky", Math.Clamp(req.KeepYearly, 0, 100));
        cmd.Parameters.AddWithValue("$kwd", Math.Clamp(req.KeepWithinDays, 0, 3660));
        cmd.Parameters.AddWithValue("$en", req.Enabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$next", nextRun.ToString("O"));
        cmd.Parameters.AddWithValue("$skind", src.IsAgent ? "agent" : "vm");
        cmd.Parameters.AddWithValue("$spath", string.IsNullOrWhiteSpace(req.SourcePath) ? DBNull.Value : req.SourcePath.Trim());
        cmd.Parameters.AddWithValue("$usnap", req.UseSnapshot ? 1 : 0);
        cmd.Parameters.AddWithValue("$acs", req.AutoCloudSync ? 1 : 0);
        cmd.Parameters.AddWithValue("$rpo", Math.Clamp(req.RpoSeconds, 15, 3600));
        cmd.Parameters.AddWithValue("$trans", transport);
        cmd.Parameters.AddWithValue("$pfmode", NormalizePeriodicFullMode(req.PeriodicFullMode));
        cmd.Parameters.AddWithValue("$pftime", NormalizeLocalTime(req.PeriodicFullTimeLocal, "20:00"));
    }

    public static string NormalizePeriodicFullMode(string? raw) => raw?.Trim().ToLowerInvariant() switch
    {
        "daily_synthetic" => "daily_synthetic",
        "daily_active" => "daily_active",
        "weekly_synthetic" => "weekly_synthetic",
        "weekly_active" => "weekly_active",
        _ => ""
    };

    public static string NormalizeLocalTime(string? raw, string fallback = "20:00")
    {
        if (!string.IsNullOrWhiteSpace(raw) && TimeSpan.TryParse(raw.Trim(), out var ts))
        {
            var h = Math.Clamp(ts.Hours, 0, 23);
            var m = Math.Clamp(ts.Minutes, 0, 59);
            return $"{h:D2}:{m:D2}";
        }
        return fallback;
    }

    public static bool IsValidHHmm(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true; // blank falls back to default
        return System.Text.RegularExpressions.Regex.IsMatch(raw.Trim(), @"^([01]\d|2[0-3]):[0-5]\d$");
    }

    public static string? ValidateScheduleRequest(ScheduleCreateRequest req)
    {
        var isAgent = string.Equals(req.SourceKind, "agent", StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.TargetId) ||
            string.IsNullOrWhiteSpace(req.RepositoryId) || (!isAgent && string.IsNullOrWhiteSpace(req.VmMoRef)))
        {
            return "Ad, Mənbə (VM/Agent) və Repository vacibdir.";
        }
        if (req.KeepLast <= 0 && req.KeepDaily <= 0 && req.KeepWeekly <= 0 && req.KeepMonthly <= 0 && req.KeepYearly <= 0 && req.KeepWithinDays <= 0)
        {
            return "Retention üçün ən azı bir limit (Keep Last / Daily / Weekly / Monthly) 0-dan böyük olmalıdır.";
        }
        var schedType = req.ScheduleType?.Trim().ToLowerInvariant() ?? "daily";
        if (schedType == "daily" && !IsValidHHmm(req.RunTimeLocal))
        {
            return "Gündəlik işləmə saatı HH:MM formatında olmalıdır (məs. 02:00).";
        }
        if (schedType == "interval" && req.IntervalHours < 1)
        {
            return "İnterval saatı ən azı 1 olmalıdır.";
        }
        var pfMode = NormalizePeriodicFullMode(req.PeriodicFullMode);
        if (!string.IsNullOrEmpty(pfMode) && !IsValidHHmm(req.PeriodicFullTimeLocal))
        {
            return "Dövri Full saatı HH:MM formatında olmalıdır (məs. 20:00).";
        }
        if (!string.IsNullOrEmpty(pfMode))
        {
            var mode = req.Mode?.Trim().ToLowerInvariant() ?? "";
            if (isAgent)
            {
                if (mode != "system-raw")
                {
                    return "In-Guest Agent fayl/tar rejimində (system / path) Dövri Full dəstəklənmir; 'Yoxdur' seçin və ya 'system-raw' istifadə edin.";
                }
                if (pfMode is "daily_active" or "weekly_active")
                {
                    return "In-Guest Agent üçün 'Active CBT Full' mövcud deyil; 'Synthetic Full' və ya 'Yoxdur' seçin.";
                }
            }
            else if (mode is "full" or "ssh")
            {
                return "'Tam Stream (Full)' və 'Free ESXi (SSH)' rejimləri hər işdə onsuz da tam backup alır; 'Dövri Full Backup' olaraq 'Yoxdur' seçin.";
            }
        }
        return null;
    }

    public ScheduleDto CreateSchedule(ScheduleCreateRequest req)
    {
        var src = ResolveScheduleSource(req);
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow;
        var nextRun = ComputeNextRunUtc(req.ScheduleType, req.IntervalHours, req.RunTimeLocal, now, req.RpoSeconds);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO backup_schedules (
                id, name, target_id, target_name, vm_moref, vm_name, repository_id, repository_name,
                mode, quiesce, schedule_type, interval_hours, run_time_local,
                keep_last, keep_daily, keep_weekly, keep_monthly, enabled, next_run_utc, created_utc,
                source_kind, source_path, use_snapshot, auto_cloud_sync, rpo_seconds, transport,
                periodic_full_mode, periodic_full_time_local, keep_yearly, keep_within_days
            ) VALUES (
                $id, $name, $tid, $tname, $vref, $vname, $rid, $rname,
                $mode, $q, $stype, $ihours, $rtime,
                $kl, $kd, $kw, $km, $en, $next, $created,
                $skind, $spath, $usnap, $acs, $rpo, $trans,
                $pfmode, $pftime, $ky, $kwd
            );
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$created", now.ToString("O"));
        BindScheduleMutationParams(cmd, req, src, nextRun);
        cmd.ExecuteNonQuery();

        return GetScheduleById(id)!;
    }

    public ScheduleDto? UpdateSchedule(string id, ScheduleCreateRequest req)
    {
        if (GetScheduleById(id) is null) return null;

        var src = ResolveScheduleSource(req);
        var nextRun = ComputeNextRunUtc(req.ScheduleType, req.IntervalHours, req.RunTimeLocal, DateTime.UtcNow, req.RpoSeconds);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE backup_schedules
            SET name = $name,
                target_id = $tid,
                target_name = $tname,
                vm_moref = $vref,
                vm_name = $vname,
                repository_id = $rid,
                repository_name = $rname,
                mode = $mode,
                quiesce = $q,
                schedule_type = $stype,
                interval_hours = $ihours,
                run_time_local = $rtime,
                keep_last = $kl,
                keep_daily = $kd,
                keep_weekly = $kw,
                keep_monthly = $km,
                enabled = $en,
                next_run_utc = $next,
                source_kind = $skind,
                source_path = $spath,
                use_snapshot = $usnap,
                auto_cloud_sync = $acs,
                rpo_seconds = $rpo,
                transport = $trans,
                periodic_full_mode = $pfmode,
                periodic_full_time_local = $pftime,
                keep_yearly = $ky,
                keep_within_days = $kwd
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        BindScheduleMutationParams(cmd, req, src, nextRun);
        cmd.ExecuteNonQuery();

        return GetScheduleById(id);
    }

    public List<ScheduleDto> ListSchedules()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, target_id, target_name, vm_moref, vm_name, repository_id, repository_name,
                   mode, quiesce, schedule_type, interval_hours, run_time_local,
                   keep_last, keep_daily, keep_weekly, keep_monthly, enabled,
                   last_run_utc, next_run_utc, created_utc,
                   source_kind, source_path, use_snapshot, auto_cloud_sync, rpo_seconds, transport,
                   periodic_full_mode, periodic_full_time_local, last_full_utc, keep_yearly, keep_within_days
            FROM backup_schedules
            ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<ScheduleDto>();
        while (r.Read()) list.Add(ReadScheduleDto(r));
        return list;
    }

    public ScheduleDto? GetScheduleById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, target_id, target_name, vm_moref, vm_name, repository_id, repository_name,
                   mode, quiesce, schedule_type, interval_hours, run_time_local,
                   keep_last, keep_daily, keep_weekly, keep_monthly, enabled,
                   last_run_utc, next_run_utc, created_utc,
                   source_kind, source_path, use_snapshot, auto_cloud_sync, rpo_seconds, transport,
                   periodic_full_mode, periodic_full_time_local, last_full_utc, keep_yearly, keep_within_days
            FROM backup_schedules WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadScheduleDto(r) : null;
    }

    public ScheduleDto? ToggleSchedule(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE backup_schedules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() == 0 ? null : GetScheduleById(id);
    }

    public bool DeleteSchedule(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM backup_schedules WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public List<ScheduleDto> GetDueSchedules(DateTime utcNow)
    {
        return ListSchedules()
            .Where(s => s.Enabled && DateTime.TryParse(s.NextRunUtc, out var nr) && nr.ToUniversalTime() <= utcNow)
            .ToList();
    }

    public void MarkScheduleExecuted(ScheduleDto s, DateTime utcNow)
    {
        var next = ComputeNextRunUtc(s.ScheduleType, s.IntervalHours, s.RunTimeLocal, utcNow, s.RpoSeconds);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE backup_schedules SET last_run_utc = $last, next_run_utc = $next WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", s.Id);
        cmd.Parameters.AddWithValue("$last", utcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$next", next.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public void MarkScheduleFullExecuted(string id, DateTime utcNow)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE backup_schedules SET last_full_utc = $lastFull WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$lastFull", utcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// Returns true when the schedule's daily or weekly full cutoff has passed since the last full (or schedule creation).
    /// </summary>
    public static bool ShouldTriggerPeriodicFull(ScheduleDto s, DateTime utcNow, TimeZoneInfo? localZone = null)
    {
        var mode = NormalizePeriodicFullMode(s.PeriodicFullMode);
        if (string.IsNullOrEmpty(mode)) return false;

        var tz = localZone ?? TimeZoneInfo.Local;
        var utc = DateTime.SpecifyKind(utcNow, DateTimeKind.Utc);
        var localNow = TimeZoneInfo.ConvertTimeFromUtc(utc, tz);

        int hh = 20, mm = 0;
        if (TimeSpan.TryParse(NormalizeLocalTime(s.PeriodicFullTimeLocal, "20:00"), out var ts))
        {
            hh = ts.Hours;
            mm = ts.Minutes;
        }

        DateTime cutoffLocal;
        if (mode.StartsWith("weekly_", StringComparison.Ordinal))
        {
            // End-of-week Sunday at hh:mm local time
            var sunday = localNow.Date.AddDays(-(int)localNow.DayOfWeek).AddHours(hh).AddMinutes(mm);
            cutoffLocal = localNow >= sunday ? sunday : sunday.AddDays(-7);
        }
        else
        {
            var today = localNow.Date.AddHours(hh).AddMinutes(mm);
            cutoffLocal = localNow >= today ? today : today.AddDays(-1);
        }

        var cutoffUtc = TimeZoneInfo.ConvertTimeToUtc(DateTime.SpecifyKind(cutoffLocal, DateTimeKind.Unspecified), tz);
        DateTime baselineUtc = DateTime.MinValue;
        if (!string.IsNullOrWhiteSpace(s.LastFullUtc)
            && DateTime.TryParse(s.LastFullUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out var lf))
        {
            baselineUtc = lf.ToUniversalTime();
        }
        else if (!string.IsNullOrWhiteSpace(s.CreatedUtc)
            && DateTime.TryParse(s.CreatedUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out var cr))
        {
            baselineUtc = cr.ToUniversalTime();
        }

        return baselineUtc < cutoffUtc;
    }

    public static DateTime ComputeNextRunUtc(string scheduleType, int intervalHours, string runTimeLocal, DateTime fromUtc, int rpoSeconds = 60)
    {
        if (string.Equals(scheduleType, "cdp", StringComparison.OrdinalIgnoreCase))
        {
            return fromUtc.AddSeconds(Math.Clamp(rpoSeconds, 15, 3600));
        }
        if (string.Equals(scheduleType, "interval", StringComparison.OrdinalIgnoreCase))
        {
            return fromUtc.AddHours(Math.Max(1, intervalHours));
        }

        if (!TimeSpan.TryParse(runTimeLocal, out var tod))
        {
            tod = new TimeSpan(2, 0, 0);
        }
        var localNow = fromUtc.ToLocalTime();
        var candidateLocal = localNow.Date + tod;
        if (candidateLocal <= localNow)
        {
            candidateLocal = candidateLocal.AddDays(1);
        }
        return candidateLocal.ToUniversalTime();
    }

    private static ScheduleDto ReadScheduleDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        TargetId: r.GetString(2),
        TargetName: r.GetString(3),
        VmMoRef: r.GetString(4),
        VmName: r.GetString(5),
        RepositoryId: r.GetString(6),
        RepositoryName: r.GetString(7),
        Mode: r.GetString(8),
        Quiesce: r.GetInt64(9) == 1,
        ScheduleType: r.GetString(10),
        IntervalHours: r.GetInt32(11),
        RunTimeLocal: r.GetString(12),
        KeepLast: r.GetInt32(13),
        KeepDaily: r.GetInt32(14),
        KeepWeekly: r.GetInt32(15),
        KeepMonthly: r.GetInt32(16),
        Enabled: r.GetInt64(17) == 1,
        LastRunUtc: r.IsDBNull(18) ? null : r.GetString(18),
        NextRunUtc: r.GetString(19),
        CreatedUtc: r.GetString(20),
        SourceKind: r.GetString(21),
        SourcePath: r.IsDBNull(22) ? null : r.GetString(22),
        UseSnapshot: r.GetInt64(23) == 1,
        AutoCloudSync: r.GetInt64(24) == 1,
        RpoSeconds: r.IsDBNull(25) ? 60 : r.GetInt32(25),
        Transport: r.IsDBNull(26) ? "auto" : r.GetString(26),
        PeriodicFullMode: r.IsDBNull(27) ? "" : r.GetString(27),
        PeriodicFullTimeLocal: r.IsDBNull(28) ? "20:00" : r.GetString(28),
        LastFullUtc: r.IsDBNull(29) ? null : r.GetString(29),
        KeepYearly: r.IsDBNull(30) ? 0 : r.GetInt32(30),
        KeepWithinDays: r.IsDBNull(31) ? 0 : r.GetInt32(31)
    );

    // === In-Guest Agents ===

    public GuestAgentDto CreateGuestAgent(GuestAgentCreateRequest req)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var tok = _protector.Protect(req.AuthToken);
        var url = req.BaseUrl.Trim().TrimEnd('/');

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO guest_agents (id, name, base_url, protected_token, insecure_tls, status, created_utc)
            VALUES ($id, $name, $url, $tok, $ins, 'Pending', $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$url", url);
        cmd.Parameters.AddWithValue("$tok", tok);
        cmd.Parameters.AddWithValue("$ins", req.InsecureTls ? 1 : 0);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();
        return GetGuestAgentById(id)!;
    }

    public List<GuestAgentDto> ListGuestAgents()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, base_url, insecure_tls, status, hostname, os_arch, version,
                   snapshot_tech, volumes_json, last_error, last_checked_utc, created_utc
            FROM guest_agents ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<GuestAgentDto>();
        while (r.Read()) list.Add(ReadGuestAgentDto(r));
        return list;
    }

    public GuestAgentDto? GetGuestAgentById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, base_url, insecure_tls, status, hostname, os_arch, version,
                   snapshot_tech, volumes_json, last_error, last_checked_utc, created_utc
            FROM guest_agents WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadGuestAgentDto(r) : null;
    }

    public const string NasSourcePrefix = "nas:";

    public static bool IsNasSource(string? id) => id?.StartsWith(NasSourcePrefix, StringComparison.Ordinal) == true;

    public GuestAgentSecretRecord? GetGuestAgentSecret(string id)
    {
        if (IsNasSource(id))
        {
            var nas = GetNasMountById(id[NasSourcePrefix.Length..]);
            return nas is null ? null : new GuestAgentSecretRecord(id, $"SMB: {nas.Name}", "", "", false, nas.MountPath);
        }
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, base_url, protected_token, insecure_tls FROM guest_agents WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new GuestAgentSecretRecord(
            Id: r.GetString(0),
            Name: r.GetString(1),
            BaseUrl: r.GetString(2),
            PlainToken: _protector.Unprotect(r.GetString(3)),
            InsecureTls: r.GetInt64(4) == 1
        );
    }

    public void SaveGuestAgentHealth(string id, GuestAgentHealth h)
    {
        var now = DateTime.UtcNow.ToString("O");
        var volsJson = JsonSerializer.Serialize(h.Volumes ?? []);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE guest_agents
            SET status = 'Online',
                hostname = $host,
                os_arch = $oa,
                version = $ver,
                snapshot_tech = $snap,
                volumes_json = $vols,
                last_error = NULL,
                last_checked_utc = $chk
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$host", h.Hostname ?? "");
        cmd.Parameters.AddWithValue("$oa", $"{h.Os}/{h.Arch}");
        cmd.Parameters.AddWithValue("$ver", h.Version ?? "");
        cmd.Parameters.AddWithValue("$snap", h.SnapshotTech ?? "Direct");
        cmd.Parameters.AddWithValue("$vols", volsJson);
        cmd.Parameters.AddWithValue("$chk", now);
        cmd.ExecuteNonQuery();
    }

    public void SaveGuestAgentError(string id, string error)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE guest_agents
            SET status = 'Offline',
                last_error = $err,
                last_checked_utc = $chk
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$err", error);
        cmd.Parameters.AddWithValue("$chk", now);
        cmd.ExecuteNonQuery();
    }

    public bool DeleteGuestAgent(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM guest_agents WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    private static GuestAgentDto ReadGuestAgentDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        BaseUrl: r.GetString(2),
        InsecureTls: r.GetInt64(3) == 1,
        Status: r.GetString(4),
        Hostname: r.IsDBNull(5) ? null : r.GetString(5),
        OsArch: r.IsDBNull(6) ? null : r.GetString(6),
        Version: r.IsDBNull(7) ? null : r.GetString(7),
        SnapshotTech: r.IsDBNull(8) ? null : r.GetString(8),
        Volumes: JsonSerializer.Deserialize<List<GuestAgentVolume>>(r.GetString(9)) ?? [],
        LastError: r.IsDBNull(10) ? null : r.GetString(10),
        LastCheckedUtc: r.IsDBNull(11) ? null : r.GetString(11),
        CreatedUtc: r.GetString(12)
    );

    // === Cloud / Offsite Copy Targets ===

    public CloudTargetDto CreateCloudTarget(CloudTargetCreateRequest req, string summary, string configJson)
    {
        var repo = GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var protectedCfg = _protector.Protect(configJson);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO cloud_targets (id, name, repository_id, repository_name, provider, summary, protected_config_json, status, created_utc)
            VALUES ($id, $name, $rid, $rname, $prov, $sum, $cfg, 'Pending', $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$rid", repo.Id);
        cmd.Parameters.AddWithValue("$rname", repo.Name);
        cmd.Parameters.AddWithValue("$prov", req.Provider.Trim().ToLowerInvariant());
        cmd.Parameters.AddWithValue("$sum", summary);
        cmd.Parameters.AddWithValue("$cfg", protectedCfg);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        return GetCloudTargetById(id)!;
    }

    public List<CloudTargetDto> ListCloudTargets()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, repository_id, repository_name, provider, summary,
                   status, last_sync_utc, last_stats_json, last_error, created_utc
            FROM cloud_targets ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<CloudTargetDto>();
        while (r.Read()) list.Add(ReadCloudTargetDto(r));
        return list;
    }

    public CloudTargetDto? GetCloudTargetById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, repository_id, repository_name, provider, summary,
                   status, last_sync_utc, last_stats_json, last_error, created_utc
            FROM cloud_targets WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadCloudTargetDto(r) : null;
    }

    public List<CloudTargetSecretRecord> ListCloudTargetsForRepository(string repositoryId)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT c.id, c.name, c.repository_id, r.path, c.provider, c.protected_config_json
            FROM cloud_targets c
            JOIN repositories r ON r.id = c.repository_id
            WHERE c.repository_id = $rid;
            """;
        cmd.Parameters.AddWithValue("$rid", repositoryId);
        using var r = cmd.ExecuteReader();
        var list = new List<CloudTargetSecretRecord>();
        while (r.Read())
        {
            list.Add(new CloudTargetSecretRecord(
                Id: r.GetString(0),
                Name: r.GetString(1),
                RepositoryId: r.GetString(2),
                RepositoryPath: r.GetString(3),
                Provider: r.GetString(4),
                ConfigJson: _protector.Unprotect(r.GetString(5))
            ));
        }
        return list;
    }

    public CloudTargetSecretRecord? GetCloudTargetSecret(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT c.id, c.name, c.repository_id, r.path, c.provider, c.protected_config_json
            FROM cloud_targets c
            JOIN repositories r ON r.id = c.repository_id
            WHERE c.id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new CloudTargetSecretRecord(
            Id: r.GetString(0),
            Name: r.GetString(1),
            RepositoryId: r.GetString(2),
            RepositoryPath: r.GetString(3),
            Provider: r.GetString(4),
            ConfigJson: _protector.Unprotect(r.GetString(5))
        );
    }

    public void SaveCloudSyncSuccess(string id, CloudSyncStatsDto stats)
    {
        var now = DateTime.UtcNow.ToString("O");
        var json = JsonSerializer.Serialize(stats);
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE cloud_targets
            SET status = 'Synced',
                last_sync_utc = $ts,
                last_stats_json = $stats,
                last_error = NULL
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$ts", now);
        cmd.Parameters.AddWithValue("$stats", json);
        cmd.ExecuteNonQuery();
    }

    public void SaveCloudSyncError(string id, string error)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE cloud_targets SET status = 'Error', last_error = $err WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$err", error);
        cmd.ExecuteNonQuery();
    }

    public bool DeleteCloudTarget(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM cloud_targets WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    private static CloudTargetDto ReadCloudTargetDto(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        RepositoryId: r.GetString(2),
        RepositoryName: r.GetString(3),
        Provider: r.GetString(4),
        Summary: r.GetString(5),
        Status: r.GetString(6),
        LastSyncUtc: r.IsDBNull(7) ? null : r.GetString(7),
        LastStats: r.IsDBNull(8) ? null : JsonSerializer.Deserialize<CloudSyncStatsDto>(r.GetString(8)),
        LastError: r.IsDBNull(9) ? null : r.GetString(9),
        CreatedUtc: r.GetString(10)
    );

    // === Admin Auth, TOTP & Security Events ===

    public bool HasAdminUser()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM app_users;";
        return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
    }

    public AdminUserRecord CreateAdminUser(string username, string password, bool enableTotp, bool destructiveLock, out string? plainTotpSecret)
    {
        if (HasAdminUser())
            throw new InvalidOperationException("Admin istifadəçisi artıq yaradılıb.");

        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var pwdHash = SecurityCrypto.HashPassword(password);
        plainTotpSecret = enableTotp ? SecurityCrypto.GenerateTotpSecret() : null;
        var protectedTotp = plainTotpSecret is not null ? _protector.Protect(plainTotpSecret) : null;

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO app_users (id, username, password_hash, totp_secret_protected, totp_enabled, destructive_lock, role, created_utc)
            VALUES ($id, $user, $hash, $totp, $ten, $dlock, 'Admin', $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$user", username.Trim());
        cmd.Parameters.AddWithValue("$hash", pwdHash);
        cmd.Parameters.AddWithValue("$totp", (object?)protectedTotp ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ten", enableTotp ? 1 : 0);
        cmd.Parameters.AddWithValue("$dlock", destructiveLock ? 1 : 0);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        RecordSecurityEvent("INFO", "AUTH_SETUP", $"Admin girişi aktivləşdirildi (istifadəçi: {username.Trim()}, 2FA={enableTotp}, Silmə Kilidi={destructiveLock}).", null, null);
        return GetAdminUserByUsername(username.Trim())!;
    }

    public AdminUserRecord? GetAdminUserByUsername(string username)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, username, password_hash, totp_secret_protected, totp_enabled, destructive_lock, role
            FROM app_users WHERE LOWER(username) = LOWER($u);
            """;
        cmd.Parameters.AddWithValue("$u", username.Trim());
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        var protTotp = r.IsDBNull(3) ? null : r.GetString(3);
        return new AdminUserRecord(
            Id: r.GetString(0),
            Username: r.GetString(1),
            PasswordHash: r.GetString(2),
            TotpSecret: protTotp is null ? null : _protector.Unprotect(protTotp),
            TotpEnabled: r.GetInt64(4) == 1,
            DestructiveLockEnabled: r.GetInt64(5) == 1,
            Role: r.IsDBNull(6) ? "Admin" : r.GetString(6)
        );
    }

    public AdminUserRecord? GetPrimaryAdmin()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, username, password_hash, totp_secret_protected, totp_enabled, destructive_lock, role
            FROM app_users WHERE LOWER(role) = 'admin' LIMIT 1;
            """;
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        var protTotp = r.IsDBNull(3) ? null : r.GetString(3);
        return new AdminUserRecord(
            Id: r.GetString(0),
            Username: r.GetString(1),
            PasswordHash: r.GetString(2),
            TotpSecret: protTotp is null ? null : _protector.Unprotect(protTotp),
            TotpEnabled: r.GetInt64(4) == 1,
            DestructiveLockEnabled: r.GetInt64(5) == 1,
            Role: r.IsDBNull(6) ? "Admin" : r.GetString(6)
        );
    }

    public static string NormalizeUserRole(string? role) => (role ?? "").Trim().ToLowerInvariant() switch
    {
        "admin" => "Admin",
        "viewer" or "readonly" => "Viewer",
        _ => "Operator"
    };

    public AppUserDto CreateAppUser(AppUserCreateRequest req, out string? plainTotpSecret)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        var role = NormalizeUserRole(req.Role);
        var pwdHash = SecurityCrypto.HashPassword(req.Password);
        plainTotpSecret = req.EnableTotp ? SecurityCrypto.GenerateTotpSecret() : null;
        var protTotp = plainTotpSecret is not null ? _protector.Protect(plainTotpSecret) : null;

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO app_users (id, username, password_hash, totp_secret_protected, totp_enabled, destructive_lock, role, created_utc)
            VALUES ($id, $user, $hash, $totp, $ten, $dlock, $role, $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$user", req.Username.Trim());
        cmd.Parameters.AddWithValue("$hash", pwdHash);
        cmd.Parameters.AddWithValue("$totp", (object?)protTotp ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ten", req.EnableTotp ? 1 : 0);
        cmd.Parameters.AddWithValue("$dlock", req.DestructiveLock ? 1 : 0);
        cmd.Parameters.AddWithValue("$role", role);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        RecordSecurityEvent("INFO", "RBAC_USER_ADDED", $"Yeni RBAC istifadəçisi yaradıldı: {req.Username.Trim()} (Rol={role}).");
        return ListAppUsers().First(u => u.Id == id);
    }

    public List<AppUserDto> ListAppUsers()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, username, role, totp_enabled, destructive_lock, created_utc
            FROM app_users ORDER BY created_utc;
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<AppUserDto>();
        while (r.Read())
        {
            list.Add(new AppUserDto(
                Id: r.GetString(0),
                Username: r.GetString(1),
                Role: r.IsDBNull(2) ? "Admin" : r.GetString(2),
                TotpEnabled: r.GetInt64(3) == 1,
                DestructiveLockEnabled: r.GetInt64(4) == 1,
                CreatedUtc: r.GetString(5)
            ));
        }
        return list;
    }

    public bool DeleteAppUser(string id)
    {
        var users = ListAppUsers();
        var target = users.FirstOrDefault(u => u.Id == id);
        if (target is null) return false;
        if (target.Role == "Admin" && users.Count(u => u.Role == "Admin") <= 1)
            throw new InvalidOperationException("Sonuncu Admin istifadəçisi silinə bilməz.");

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM app_users WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        var ok = cmd.ExecuteNonQuery() > 0;
        if (ok) RecordSecurityEvent("WARN", "RBAC_USER_DELETED", $"İstifadəçi silindi: {target.Username} (Rol={target.Role}).");
        return ok;
    }

    public AdminUserRecord UpdatePrimaryAdminCredentials(
        string id,
        string? newPassword,
        bool enableTotp,
        bool rotateTotp,
        bool destructiveLock,
        out string? newPlainTotpSecret)
    {
        var cur = GetPrimaryAdmin() ?? throw new InvalidOperationException("Admin tapılmadı.");
        newPlainTotpSecret = null;

        string? nextProtectedTotp;
        if (!enableTotp)
        {
            nextProtectedTotp = null;
        }
        else if (rotateTotp || string.IsNullOrWhiteSpace(cur.TotpSecret))
        {
            newPlainTotpSecret = SecurityCrypto.GenerateTotpSecret();
            nextProtectedTotp = _protector.Protect(newPlainTotpSecret);
        }
        else
        {
            nextProtectedTotp = _protector.Protect(cur.TotpSecret);
        }

        var nextHash = !string.IsNullOrWhiteSpace(newPassword)
            ? SecurityCrypto.HashPassword(newPassword)
            : cur.PasswordHash;

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE app_users
            SET password_hash = $hash,
                totp_secret_protected = $totp,
                totp_enabled = $ten,
                destructive_lock = $dlock
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$hash", nextHash);
        cmd.Parameters.AddWithValue("$totp", (object?)nextProtectedTotp ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ten", enableTotp ? 1 : 0);
        cmd.Parameters.AddWithValue("$dlock", destructiveLock ? 1 : 0);
        cmd.ExecuteNonQuery();

        RecordSecurityEvent("INFO", "AUTH_UPDATED", $"Admin təhlükəsizlik ayarları yeniləndi (2FA={enableTotp}, Silmə Kilidi={destructiveLock}).", null, null);
        return GetPrimaryAdmin()!;
    }

    public void RecordSecurityEvent(string severity, string category, string message, string? vmName = null, string? backupId = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO security_events (id, severity, category, message, vm_name, backup_id, created_utc)
            VALUES ($id, $sev, $cat, $msg, $vm, $bid, $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$sev", severity);
        cmd.Parameters.AddWithValue("$cat", category);
        cmd.Parameters.AddWithValue("$msg", message);
        cmd.Parameters.AddWithValue("$vm", (object?)vmName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$bid", (object?)backupId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        OnSecurityEvent?.Invoke(new SecurityEventDto(id, severity, category, message, vmName, backupId, now));
    }

    public List<SecurityEventDto> ListSecurityEvents(int limit = 100)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, severity, category, message, vm_name, backup_id, created_utc
            FROM security_events ORDER BY created_utc DESC LIMIT $lim;
            """;
        cmd.Parameters.AddWithValue("$lim", limit);
        using var r = cmd.ExecuteReader();
        var list = new List<SecurityEventDto>();
        while (r.Read())
        {
            list.Add(new SecurityEventDto(
                Id: r.GetString(0),
                Severity: r.GetString(1),
                Category: r.GetString(2),
                Message: r.GetString(3),
                VmName: r.IsDBNull(4) ? null : r.GetString(4),
                BackupId: r.IsDBNull(5) ? null : r.GetString(5),
                CreatedUtc: r.GetString(6)
            ));
        }
        return list;
    }

    public int ClearSecurityEvents()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM security_events;";
        return cmd.ExecuteNonQuery();
    }

    // === Email Alerting (SMTP) ===

    public MailSettingsSecretRecord GetMailSettingsSecret()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT enabled, smtp_host, smtp_port, use_ssl, username, protected_password,
                   from_email, to_emails, notify_on_backup_fail, notify_on_security,
                   last_sent_utc, last_error
            FROM mail_settings WHERE id = 'default';
            """;
        using var r = cmd.ExecuteReader();
        if (!r.Read())
        {
            return new MailSettingsSecretRecord(false, "", 587, true, "", "", "", "", true, true, null, null);
        }
        var prot = r.GetString(5);
        var plain = string.IsNullOrEmpty(prot) ? "" : _protector.Unprotect(prot);
        return new MailSettingsSecretRecord(
            Enabled: r.GetInt64(0) == 1,
            SmtpHost: r.GetString(1),
            SmtpPort: r.GetInt32(2),
            UseSsl: r.GetInt64(3) == 1,
            Username: r.GetString(4),
            PlainPassword: plain,
            FromEmail: r.GetString(6),
            ToEmails: r.GetString(7),
            NotifyOnBackupFail: r.GetInt64(8) == 1,
            NotifyOnSecurity: r.GetInt64(9) == 1,
            LastSentUtc: r.IsDBNull(10) ? null : r.GetString(10),
            LastError: r.IsDBNull(11) ? null : r.GetString(11)
        );
    }

    public MailSettingsDto GetMailSettingsDto()
    {
        var s = GetMailSettingsSecret();
        return new MailSettingsDto(
            Enabled: s.Enabled,
            SmtpHost: s.SmtpHost,
            SmtpPort: s.SmtpPort,
            UseSsl: s.UseSsl,
            Username: s.Username,
            HasPassword: !string.IsNullOrEmpty(s.PlainPassword),
            FromEmail: s.FromEmail,
            ToEmails: s.ToEmails,
            NotifyOnBackupFail: s.NotifyOnBackupFail,
            NotifyOnSecurity: s.NotifyOnSecurity,
            LastSentUtc: s.LastSentUtc,
            LastError: s.LastError
        );
    }

    public MailSettingsDto SaveMailSettings(MailSettingsUpdateRequest req)
    {
        var existing = GetMailSettingsSecret();
        var nextPlainPwd = !string.IsNullOrEmpty(req.Password) ? req.Password : existing.PlainPassword;
        var protPwd = string.IsNullOrEmpty(nextPlainPwd) ? "" : _protector.Protect(nextPlainPwd);
        var now = DateTime.UtcNow.ToString("O");
        var port = req.SmtpPort is > 0 and <= 65535 ? req.SmtpPort : 587;

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO mail_settings (
                id, enabled, smtp_host, smtp_port, use_ssl, username, protected_password,
                from_email, to_emails, notify_on_backup_fail, notify_on_security, updated_utc
            ) VALUES (
                'default', $en, $host, $port, $ssl, $user, $pwd,
                $from, $to, $fail, $sec, $upd
            )
            ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                smtp_host = excluded.smtp_host,
                smtp_port = excluded.smtp_port,
                use_ssl = excluded.use_ssl,
                username = excluded.username,
                protected_password = excluded.protected_password,
                from_email = excluded.from_email,
                to_emails = excluded.to_emails,
                notify_on_backup_fail = excluded.notify_on_backup_fail,
                notify_on_security = excluded.notify_on_security,
                updated_utc = excluded.updated_utc;
            """;
        cmd.Parameters.AddWithValue("$en", req.Enabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$host", req.SmtpHost.Trim());
        cmd.Parameters.AddWithValue("$port", port);
        cmd.Parameters.AddWithValue("$ssl", req.UseSsl ? 1 : 0);
        cmd.Parameters.AddWithValue("$user", req.Username.Trim());
        cmd.Parameters.AddWithValue("$pwd", protPwd);
        cmd.Parameters.AddWithValue("$from", req.FromEmail.Trim());
        cmd.Parameters.AddWithValue("$to", req.ToEmails.Trim());
        cmd.Parameters.AddWithValue("$fail", req.NotifyOnBackupFail ? 1 : 0);
        cmd.Parameters.AddWithValue("$sec", req.NotifyOnSecurity ? 1 : 0);
        cmd.Parameters.AddWithValue("$upd", now);
        cmd.ExecuteNonQuery();

        return GetMailSettingsDto();
    }

    public void SaveMailSendStatus(bool ok, string? error)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        if (ok)
        {
            cmd.CommandText = "UPDATE mail_settings SET last_sent_utc = $ts, last_error = NULL WHERE id = 'default';";
            cmd.Parameters.AddWithValue("$ts", now);
        }
        else
        {
            cmd.CommandText = "UPDATE mail_settings SET last_error = $err WHERE id = 'default';";
            cmd.Parameters.AddWithValue("$err", error ?? "SMTP xətası");
        }
        cmd.ExecuteNonQuery();
    }

    // === Managed NAS Mounts (SMB / NFS) ===

    public static string BuildNasMountPath(string name, string id, bool? forceWindows = null)
    {
        var isWin = forceWindows ?? OperatingSystem.IsWindows();
        if (isWin)
            return ""; // Windows connects directly via UNC path \\host\share

        var slug = new string((name ?? "nas")
            .Trim()
            .ToLowerInvariant()
            .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '-')
            .ToArray())
            .Trim('-');
        if (string.IsNullOrWhiteSpace(slug)) slug = "nas";
        var suffix = id.Length >= 6 ? id[..6] : id;
        return $"/mnt/dxvault-nas/{slug}-{suffix}";
    }

    public NasMountDto CreateNasMount(NasMountCreateRequest req, string mountPath, string id)
    {
        var now = DateTime.UtcNow.ToString("O");
        var protPwd = string.IsNullOrEmpty(req.Password) ? "" : _protector.Protect(req.Password);
        var proto = string.Equals(req.Protocol?.Trim(), "nfs", StringComparison.OrdinalIgnoreCase) ? "nfs" : "smb";

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO nas_mounts (
                id, name, protocol, host, share_path, mount_path, username, domain,
                protected_password, mount_options, status, created_utc
            ) VALUES (
                $id, $name, $proto, $host, $share, $mpath, $user, $dom,
                $pwd, $opts, 'Pending', $created
            );
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$proto", proto);
        cmd.Parameters.AddWithValue("$host", req.Host.Trim());
        cmd.Parameters.AddWithValue("$share", req.SharePath.Trim());
        cmd.Parameters.AddWithValue("$mpath", mountPath);
        cmd.Parameters.AddWithValue("$user", string.IsNullOrWhiteSpace(req.Username) ? DBNull.Value : req.Username.Trim());
        cmd.Parameters.AddWithValue("$dom", string.IsNullOrWhiteSpace(req.Domain) ? DBNull.Value : req.Domain.Trim());
        cmd.Parameters.AddWithValue("$pwd", protPwd);
        cmd.Parameters.AddWithValue("$opts", string.IsNullOrWhiteSpace(req.MountOptions) ? DBNull.Value : req.MountOptions.Trim());
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();

        return GetNasMountById(id)!;
    }

    public List<NasMountDto> ListNasMounts()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, protocol, host, share_path, mount_path, username, domain,
                   status, total_bytes, free_bytes, last_error, last_checked_utc, created_utc
            FROM nas_mounts
            ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<NasMountDto>();
        while (r.Read()) list.Add(ReadNasMountDto(r));
        return list;
    }

    public NasMountDto? GetNasMountById(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, protocol, host, share_path, mount_path, username, domain,
                   status, total_bytes, free_bytes, last_error, last_checked_utc, created_utc
            FROM nas_mounts WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadNasMountDto(r) : null;
    }

    public NasMountSecretRecord? GetNasMountSecret(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, protocol, host, share_path, mount_path, username, domain, protected_password, mount_options
            FROM nas_mounts WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        var encPwd = r.GetString(8);
        return new NasMountSecretRecord(
            Id: r.GetString(0),
            Name: r.GetString(1),
            Protocol: r.GetString(2),
            Host: r.GetString(3),
            SharePath: r.GetString(4),
            MountPath: r.GetString(5),
            Username: r.IsDBNull(6) ? null : r.GetString(6),
            Domain: r.IsDBNull(7) ? null : r.GetString(7),
            PlainPassword: string.IsNullOrEmpty(encPwd) ? "" : _protector.Unprotect(encPwd),
            MountOptions: r.IsDBNull(9) ? null : r.GetString(9)
        );
    }

    public void SaveNasMountStatus(string id, string status, long totalBytes, long freeBytes, string? error)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE nas_mounts
            SET status = $st,
                total_bytes = $tot,
                free_bytes = $free,
                last_error = $err,
                last_checked_utc = $chk
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$st", status);
        cmd.Parameters.AddWithValue("$tot", totalBytes);
        cmd.Parameters.AddWithValue("$free", freeBytes);
        cmd.Parameters.AddWithValue("$err", (object?)error ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$chk", now);
        cmd.ExecuteNonQuery();
    }

    public bool DeleteNasMount(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM nas_mounts WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    private static NasMountDto ReadNasMountDto(SqliteDataReader r)
    {
        var mountPath = r.GetString(5);
        return new NasMountDto(
            Id: r.GetString(0),
            Name: r.GetString(1),
            Protocol: r.GetString(2),
            Host: r.GetString(3),
            SharePath: r.GetString(4),
            MountPath: mountPath,
            SuggestedRepoPath: PlatformHelper.SuggestRepoPath(mountPath),
            Username: r.IsDBNull(6) ? null : r.GetString(6),
            Domain: r.IsDBNull(7) ? null : r.GetString(7),
            Status: r.GetString(8),
            TotalBytes: r.GetInt64(9),
            FreeBytes: r.GetInt64(10),
            LastError: r.IsDBNull(11) ? null : r.GetString(11),
            LastCheckedUtc: r.IsDBNull(12) ? null : r.GetString(12),
            CreatedUtc: r.GetString(13)
        );
    }

    // === Managed FC / SAN Block Storage Mounts ===

    public static string BuildSanMountPath(string name, string id)
    {
        var slug = new string((name ?? "san")
            .Trim()
            .ToLowerInvariant()
            .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '-')
            .ToArray())
            .Trim('-');
        if (string.IsNullOrWhiteSpace(slug)) slug = "san";
        var suffix = id.Length >= 6 ? id[..6] : id;
        return $"/mnt/dxvault-san/{slug}-{suffix}";
    }

    public SanMountDto UpsertSanMount(string id, string name, string devicePath, string? wwn, string fsType, string mountPath, string status, long totalBytes, long freeBytes, string? lastError)
    {
        var now = DateTime.UtcNow.ToString("O");
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO san_mounts (id, name, device_path, wwn, fs_type, mount_path, status, total_bytes, free_bytes, last_error, created_utc)
            VALUES ($id, $name, $dev, $wwn, $fs, $mp, $st, $tot, $free, $err, $created)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                device_path = excluded.device_path,
                wwn = excluded.wwn,
                fs_type = excluded.fs_type,
                mount_path = excluded.mount_path,
                status = excluded.status,
                total_bytes = excluded.total_bytes,
                free_bytes = excluded.free_bytes,
                last_error = excluded.last_error;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", name.Trim());
        cmd.Parameters.AddWithValue("$dev", devicePath.Trim());
        cmd.Parameters.AddWithValue("$wwn", string.IsNullOrWhiteSpace(wwn) ? DBNull.Value : wwn.Trim());
        cmd.Parameters.AddWithValue("$fs", fsType.Trim().ToLowerInvariant());
        cmd.Parameters.AddWithValue("$mp", mountPath);
        cmd.Parameters.AddWithValue("$st", status);
        cmd.Parameters.AddWithValue("$tot", totalBytes);
        cmd.Parameters.AddWithValue("$free", freeBytes);
        cmd.Parameters.AddWithValue("$err", (object?)lastError ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$created", now);
        cmd.ExecuteNonQuery();
        return ListSanMounts().First(m => m.Id == id);
    }

    public List<SanMountDto> ListSanMounts()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, device_path, wwn, fs_type, mount_path, status, total_bytes, free_bytes, last_error, created_utc
            FROM san_mounts ORDER BY LOWER(name);
            """;
        using var r = cmd.ExecuteReader();
        var list = new List<SanMountDto>();
        while (r.Read())
        {
            var mp = r.GetString(5);
            list.Add(new SanMountDto(
                Id: r.GetString(0),
                Name: r.GetString(1),
                DevicePath: r.GetString(2),
                Wwn: r.IsDBNull(3) ? null : r.GetString(3),
                FsType: r.GetString(4),
                MountPath: mp,
                SuggestedRepoPath: PlatformHelper.SuggestRepoPath(mp),
                Status: r.GetString(6),
                TotalBytes: r.GetInt64(7),
                FreeBytes: r.GetInt64(8),
                LastError: r.IsDBNull(9) ? null : r.GetString(9),
                CreatedUtc: r.GetString(10)));
        }
        return list;
    }

    public SanMountDto? GetSanMountById(string id) => ListSanMounts().FirstOrDefault(m => m.Id == id);

    public bool DeleteSanMount(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM san_mounts WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }
}
