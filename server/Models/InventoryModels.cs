using System.Text.Json.Serialization;

namespace DXVault.Server.Models;

// === Proxy JSON contract (matches Go proxy/internal/driver/driver.go) ===

public sealed record ProxyDriverCapabilities(
    [property: JsonPropertyName("supports_api_write")] bool SupportsApiWrite,
    [property: JsonPropertyName("supports_cbt")] bool SupportsCbt,
    [property: JsonPropertyName("transport_modes")] List<string> TransportModes
);

public sealed record ProxyLicenseSummary(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("edition_key")] string EditionKey,
    [property: JsonPropertyName("license_key_masked")] string LicenseKeyMasked,
    [property: JsonPropertyName("total")] int Total,
    [property: JsonPropertyName("used")] int Used,
    [property: JsonPropertyName("features")] List<string>? Features
);

public sealed record ProxyHostInfo(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("moref")] string MoRef,
    [property: JsonPropertyName("product")] string Product,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("build")] string Build,
    [property: JsonPropertyName("connection_state")] string ConnectionState,
    [property: JsonPropertyName("api_read_only")] bool ApiReadOnly,
    [property: JsonPropertyName("read_only_reason")] string? ReadOnlyReason,
    [property: JsonPropertyName("licenses")] List<ProxyLicenseSummary>? Licenses
);

public sealed record ProxyDiskInfo(
    [property: JsonPropertyName("key")] int Key,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("capacity_bytes")] long CapacityBytes,
    [property: JsonPropertyName("thin_provisioned")] bool ThinProvisioned,
    [property: JsonPropertyName("disk_mode")] string? DiskMode,
    [property: JsonPropertyName("change_id")] string? ChangeId
);

public sealed record ProxyVmInfo(
    [property: JsonPropertyName("moref")] string MoRef,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("instance_uuid")] string? InstanceUuid,
    [property: JsonPropertyName("guest_os")] string? GuestOs,
    [property: JsonPropertyName("power_state")] string PowerState,
    [property: JsonPropertyName("cbt_enabled")] bool CbtEnabled,
    [property: JsonPropertyName("has_snapshot")] bool HasSnapshot,
    [property: JsonPropertyName("host_moref")] string? HostMoRef,
    [property: JsonPropertyName("committed_bytes")] long CommittedBytes,
    [property: JsonPropertyName("uncommitted_bytes")] long UncommittedBytes,
    [property: JsonPropertyName("total_disk_bytes")] long TotalDiskBytes,
    [property: JsonPropertyName("disks")] List<ProxyDiskInfo>? Disks
);

public sealed record ProxyInventoryReport(
    [property: JsonPropertyName("api_type")] string ApiType,
    [property: JsonPropertyName("api_version")] string ApiVersion,
    [property: JsonPropertyName("product_name")] string ProductName,
    [property: JsonPropertyName("capabilities")] ProxyDriverCapabilities Capabilities,
    [property: JsonPropertyName("hosts")] List<ProxyHostInfo>? Hosts,
    [property: JsonPropertyName("vms")] List<ProxyVmInfo>? Vms
);

// === Control Plane Entities & API DTOs ===

public sealed record TargetCreateRequest(
    string Name,
    string Endpoint,
    string Username,
    string Password,
    bool InsecureTls = true,
    string? ProxyId = null,
    string TargetType = "auto"
);

public sealed record TargetUpdateRequest(
    string Name,
    string Endpoint,
    string Username,
    string? Password,
    bool InsecureTls = true,
    string? ProxyId = null,
    string TargetType = "auto"
);

public sealed record TargetDto(
    string Id,
    string Name,
    string Endpoint,
    string Username,
    bool InsecureTls,
    string? ProxyId,
    string? ProxyName,
    string ApiType,
    string ApiVersion,
    string ProductName,
    bool ApiReadOnly,
    bool SupportsCbt,
    string Status,
    string? LastError,
    string? LastSyncedUtc,
    string CreatedUtc,
    int HostCount,
    int VmCount,
    string TargetType = "auto"
);

public sealed record HostDto(
    string Id,
    string TargetId,
    string TargetName,
    string MoRef,
    string Name,
    string Product,
    string Version,
    string Build,
    string ConnectionState,
    bool ApiReadOnly,
    string? ReadOnlyReason,
    string LicenseSummary
);

public sealed record VmDto(
    string Id,
    string TargetId,
    string TargetName,
    string MoRef,
    string Name,
    string? InstanceUuid,
    string? GuestOs,
    string PowerState,
    bool CbtEnabled,
    bool HasSnapshot,
    string? HostMoRef,
    long CommittedBytes,
    long UncommittedBytes,
    long TotalDiskBytes,
    List<ProxyDiskInfo> Disks,
    string SyncedUtc
);

public sealed record DashboardSummaryDto(
    int TotalTargets,
    int ConnectedTargets,
    int TotalHosts,
    int TotalVms,
    int PoweredOnVms,
    int CbtEnabledVms,
    long TotalProvisionedBytes,
    long TotalCommittedBytes
);

// === Repositories, Backup Jobs & Restore DTOs ===

public sealed record RepositoryCreateRequest(
    string Name,
    string Path,
    string Passphrase
);

public sealed record RepositoryDto(
    string Id,
    string Name,
    string Path,
    string CreatedUtc,
    long? TotalBytes = null,
    long? FreeBytes = null
);

public sealed record StartBackupRequest(
    string TargetId,
    string VmMoRef,
    string RepositoryId,
    bool Quiesce = false,
    string Mode = "cbt",
    string Transport = "auto"
);

public sealed record RestoreRequest(
    string RepositoryId,
    string BackupId,
    string OutDir
);

public sealed record BackupJobDto(
    string Id,
    string TargetId,
    string TargetName,
    string VmMoRef,
    string VmName,
    string RepositoryId,
    string RepositoryName,
    string Status,
    string BackupType,
    double ProgressPercent,
    long BytesProcessed,
    long TotalBytes,
    double SpeedMbS,
    string? BackupId,
    long RawBytes,
    long StoredBytes,
    int TotalChunks,
    int UniqueChunks,
    int DedupedChunks,
    string? ErrorMessage,
    string? LogOutput,
    string StartedUtc,
    string? FinishedUtc
);

public sealed record ProxyProgressUpdate(
    [property: JsonPropertyName("disk_index")] int DiskIndex,
    [property: JsonPropertyName("disk_label")] string DiskLabel,
    [property: JsonPropertyName("bytes_processed")] long BytesProcessed,
    [property: JsonPropertyName("total_bytes")] long TotalBytes,
    [property: JsonPropertyName("percent")] double Percent,
    [property: JsonPropertyName("speed_mb_s")] double SpeedMbS
);

public sealed record ProxyManifestDisk(
    [property: JsonPropertyName("key")] int Key,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("capacity_bytes")] long CapacityBytes,
    [property: JsonPropertyName("stream_bytes")] long StreamBytes,
    [property: JsonPropertyName("stream_sha256")] string StreamSha256
);

public sealed record ProxyBackupManifest(
    [property: JsonPropertyName("backup_id")] string BackupId,
    [property: JsonPropertyName("created_utc")] string CreatedUtc,
    [property: JsonPropertyName("locked_until_utc")] string? LockedUntilUtc,
    [property: JsonPropertyName("entropy_score")] double EntropyScore,
    [property: JsonPropertyName("compress_ratio")] double CompressRatio,
    [property: JsonPropertyName("entropy_alert")] bool EntropyAlert,
    [property: JsonPropertyName("anomaly_reason")] string? AnomalyReason,
    [property: JsonPropertyName("backup_type")] string? BackupType,
    [property: JsonPropertyName("parent_backup_id")] string? ParentBackupId,
    [property: JsonPropertyName("disk_format")] string? DiskFormat,
    [property: JsonPropertyName("target_endpoint")] string TargetEndpoint,
    [property: JsonPropertyName("vm_name")] string VmName,
    [property: JsonPropertyName("vm_moref")] string VmMoRef,
    [property: JsonPropertyName("snapshot_name")] string SnapshotName,
    [property: JsonPropertyName("disks")] List<ProxyManifestDisk>? Disks,
    [property: JsonPropertyName("fileshare")] ProxyFileShareStats? FileShare = null
);

public sealed record ProxyFileShareStats(
    [property: JsonPropertyName("source_path")] string? SourcePath,
    [property: JsonPropertyName("files")] int Files,
    [property: JsonPropertyName("dirs")] int Dirs,
    [property: JsonPropertyName("total_bytes")] long TotalBytes,
    [property: JsonPropertyName("new_files")] int NewFiles,
    [property: JsonPropertyName("changed_files")] int ChangedFiles,
    [property: JsonPropertyName("unchanged_files")] int UnchangedFiles,
    [property: JsonPropertyName("deleted_files")] int DeletedFiles,
    [property: JsonPropertyName("read_bytes")] long ReadBytes,
    [property: JsonPropertyName("errors")] int Errors
);

public sealed record ProxyBackupStats(
    [property: JsonPropertyName("backup_id")] string BackupId,
    [property: JsonPropertyName("raw_bytes")] long RawBytes,
    [property: JsonPropertyName("stored_bytes")] long StoredBytes,
    [property: JsonPropertyName("total_chunks")] int TotalChunks,
    [property: JsonPropertyName("unique_chunks")] int UniqueChunks,
    [property: JsonPropertyName("deduped_chunks")] int DedupedChunks,
    [property: JsonPropertyName("entropy_score")] double EntropyScore,
    [property: JsonPropertyName("compress_ratio")] double CompressRatio,
    [property: JsonPropertyName("entropy_alert")] bool EntropyAlert,
    [property: JsonPropertyName("anomaly_reason")] string? AnomalyReason
);

public sealed record ProxyBackupResult(
    [property: JsonPropertyName("manifest")] ProxyBackupManifest Manifest,
    [property: JsonPropertyName("stats")] ProxyBackupStats Stats,
    [property: JsonIgnore] string? LogOutput = null
);

// === Schedules, GFS Retention & GC ===

public sealed record ProxyGcStats(
    [property: JsonPropertyName("manifests_scanned")] int ManifestsScanned,
    [property: JsonPropertyName("live_chunks")] int LiveChunks,
    [property: JsonPropertyName("dead_chunks_removed")] int DeadChunksRemoved,
    [property: JsonPropertyName("packs_deleted")] int PacksDeleted,
    [property: JsonPropertyName("packs_repacked")] int PacksRepacked,
    [property: JsonPropertyName("bytes_reclaimed")] long BytesReclaimed
);

public sealed record ProxyRetentionResult(
    [property: JsonPropertyName("kept_backup_ids")] List<string>? KeptBackupIds,
    [property: JsonPropertyName("deleted_backup_ids")] List<string>? DeletedBackupIds,
    [property: JsonPropertyName("skipped_protected_ancestors")] List<string>? SkippedProtected,
    [property: JsonPropertyName("gc")] ProxyGcStats? Gc
);

public sealed record ScheduleCreateRequest(
    string Name,
    string TargetId,
    string? VmMoRef,
    string RepositoryId,
    string Mode = "cbt",
    bool Quiesce = false,
    string ScheduleType = "daily",
    int IntervalHours = 24,
    string RunTimeLocal = "02:00",
    int KeepLast = 3,
    int KeepDaily = 7,
    int KeepWeekly = 4,
    int KeepMonthly = 6,
    bool Enabled = true,
    string SourceKind = "vm",
    string? SourcePath = null,
    bool UseSnapshot = true,
    bool AutoCloudSync = false,
    int RpoSeconds = 60,
    string Transport = "auto",
    string PeriodicFullMode = "",
    string PeriodicFullTimeLocal = "20:00",
    int KeepYearly = 0,
    int KeepWithinDays = 0
);

public sealed record ScheduleDto(
    string Id,
    string Name,
    string TargetId,
    string TargetName,
    string VmMoRef,
    string VmName,
    string RepositoryId,
    string RepositoryName,
    string Mode,
    bool Quiesce,
    string ScheduleType,
    int IntervalHours,
    string RunTimeLocal,
    int KeepLast,
    int KeepDaily,
    int KeepWeekly,
    int KeepMonthly,
    bool Enabled,
    string? LastRunUtc,
    string NextRunUtc,
    string CreatedUtc,
    string SourceKind = "vm",
    string? SourcePath = null,
    bool UseSnapshot = true,
    bool AutoCloudSync = false,
    int RpoSeconds = 60,
    string Transport = "auto",
    string PeriodicFullMode = "",
    string PeriodicFullTimeLocal = "20:00",
    string? LastFullUtc = null,
    int KeepYearly = 0,
    int KeepWithinDays = 0
);

// === Direct ESXi Restore ===

public sealed record ProxyTargetDatastore(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("capacity_bytes")] long CapacityBytes,
    [property: JsonPropertyName("free_bytes")] long FreeBytes,
    [property: JsonPropertyName("hosts")] List<string>? Hosts = null
);

public sealed record ProxyTargetResources(
    [property: JsonPropertyName("datastores")] List<ProxyTargetDatastore>? Datastores,
    [property: JsonPropertyName("networks")] List<string>? Networks,
    [property: JsonPropertyName("hosts")] List<string>? Hosts = null
);

public sealed record RestoreToEsxiRequest(
    string RepositoryId,
    string BackupId,
    string TargetId,
    string VmName,
    string DatastoreName,
    string? NetworkName = null,
    int NumCpus = 2,
    long MemoryMb = 4096,
    bool PowerOn = false,
    string? HostName = null
);

public sealed record DirectRestoreResult(
    [property: JsonPropertyName("vm_moref")] string VmMoRef,
    [property: JsonPropertyName("vm_name")] string VmName,
    [property: JsonPropertyName("datastore_name")] string DatastoreName,
    [property: JsonPropertyName("disk_count")] int DiskCount,
    [property: JsonPropertyName("powered_on")] bool PoweredOn
);

// === Remote Proxy Daemons (Linux / VDDK) ===

public sealed record ProxyServerCreateRequest(
    string Name,
    string BaseUrl,
    string AuthToken,
    bool InsecureTls = true
);

public sealed record ProxyServerDto(
    string Id,
    string Name,
    string BaseUrl,
    bool InsecureTls,
    string Status,
    string? OsArch,
    string? Version,
    bool VddkAvailable,
    List<string> TransportModes,
    string? LastError,
    string? LastCheckedUtc,
    string CreatedUtc
);

public sealed record ProxyHealthResponse(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("os")] string Os,
    [property: JsonPropertyName("arch")] string Arch,
    [property: JsonPropertyName("vddk_available")] bool VddkAvailable,
    [property: JsonPropertyName("transport_modes")] List<string>? TransportModes
);

// === In-Guest Agents (Windows VSS / Linux LVM) ===

public sealed record GuestAgentVolume(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("label")] string? Label,
    [property: JsonPropertyName("fs_type")] string? FsType,
    [property: JsonPropertyName("total_bytes")] long TotalBytes,
    [property: JsonPropertyName("free_bytes")] long FreeBytes
);

public sealed record GuestAgentHealth(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("os")] string Os,
    [property: JsonPropertyName("arch")] string Arch,
    [property: JsonPropertyName("snapshot_tech")] string SnapshotTech,
    [property: JsonPropertyName("volumes")] List<GuestAgentVolume>? Volumes
);

public sealed record GuestAgentCreateRequest(
    string Name,
    string BaseUrl,
    string AuthToken,
    bool InsecureTls = true
);

public sealed record GuestAgentDto(
    string Id,
    string Name,
    string BaseUrl,
    bool InsecureTls,
    string Status,
    string? Hostname,
    string? OsArch,
    string? Version,
    string? SnapshotTech,
    List<GuestAgentVolume> Volumes,
    string? LastError,
    string? LastCheckedUtc,
    string CreatedUtc
);

public sealed record AgentBackupStartRequest(
    string? SourcePath,
    string RepositoryId,
    bool UseSnapshot = true,
    string Scope = "path",
    string? AppQuiesce = null
);

public sealed record AgentRestoreRequest(
    string RepositoryId,
    string BackupId,
    string OutDir,
    int? DiskIndex = null,
    List<string>? Paths = null
);

// === Working Disks & Cloud Offload ===

public sealed record StorageDiskDto(
    string Name,
    string Label,
    string Format,
    string DriveType,
    long TotalBytes,
    long FreeBytes,
    string SuggestedRepoPath
);

public sealed record CloudSyncStatsDto(
    [property: JsonPropertyName("files_scanned")] int FilesScanned,
    [property: JsonPropertyName("files_uploaded")] int FilesUploaded,
    [property: JsonPropertyName("files_skipped")] int FilesSkipped,
    [property: JsonPropertyName("bytes_uploaded")] long BytesUploaded,
    [property: JsonPropertyName("bytes_skipped")] long BytesSkipped
);

public sealed record CloudTargetCreateRequest(
    string Name,
    string RepositoryId,
    string Provider,
    string? DestPath = null,
    string? Endpoint = null,
    string? Region = null,
    string? Bucket = null,
    string? Prefix = null,
    string? AccessKey = null,
    string? SecretKey = null,
    string? ClientId = null,
    string? ClientSecret = null,
    string? RefreshToken = null,
    string? TenantId = null,
    string? FolderId = null,
    string? ObjectLockMode = null,
    int ObjectLockDays = 0
);

public sealed record CloudTargetDto(
    string Id,
    string Name,
    string RepositoryId,
    string RepositoryName,
    string Provider,
    string Summary,
    string Status,
    string? LastSyncUtc,
    CloudSyncStatsDto? LastStats,
    string? LastError,
    string CreatedUtc
);

public sealed record CloudPullRequest(string LocalDir);

// === Ransomware Protection, Auth & 2FA ===

public sealed record LockBackupRequest(int Days = 14);

public sealed record SecurityEventDto(
    string Id,
    string Severity,
    string Category,
    string Message,
    string? VmName,
    string? BackupId,
    string CreatedUtc
);

public sealed record AuthStatusDto(
    bool AuthConfigured,
    bool Authenticated,
    string? Username,
    bool TotpEnabled,
    bool DestructiveLockEnabled,
    string Role = "Admin",
    bool SetupCodeRequired = false
);

public sealed record AppUserCreateRequest(
    string Username,
    string Password,
    string Role = "Operator",
    bool EnableTotp = false,
    bool DestructiveLock = true
);

public sealed record AppUserDto(
    string Id,
    string Username,
    string Role,
    bool TotpEnabled,
    bool DestructiveLockEnabled,
    string CreatedUtc
);

public sealed record AuthSetupRequest(
    string Username,
    string Password,
    bool EnableTotp = true,
    bool DestructiveLock = true,
    string? SetupCode = null
);

public sealed record AuthLoginRequest(
    string Username,
    string Password,
    string? TotpCode = null
);

public sealed record SecurityOverviewDto(
    int SecurityScore,
    bool AuthConfigured,
    bool TotpEnabled,
    bool DestructiveLockEnabled,
    int CloudTargetsCount,
    int RepositoriesCount,
    int EncryptedReposCount,
    int ImmutableBackupsCount,
    int EntropyAlertsCount,
    List<SecurityEventDto> Events
);

// === Email Alerting (SMTP) ===

public sealed record MailSettingsDto(
    bool Enabled,
    string SmtpHost,
    int SmtpPort,
    bool UseSsl,
    string Username,
    bool HasPassword,
    string FromEmail,
    string ToEmails,
    bool NotifyOnBackupFail,
    bool NotifyOnSecurity,
    string? LastSentUtc,
    string? LastError
);

public sealed record MailSettingsUpdateRequest(
    bool Enabled,
    string SmtpHost,
    int SmtpPort,
    bool UseSsl,
    string Username,
    string? Password,
    string FromEmail,
    string ToEmails,
    bool NotifyOnBackupFail = true,
    bool NotifyOnSecurity = true
);

public sealed record AuthUpdateRequest(
    string CurrentPassword,
    string? CurrentTotpCode,
    string? NewPassword,
    bool EnableTotp,
    bool RotateTotpSecret,
    bool DestructiveLock
);

public sealed record CloudOAuthStartRequest(
    string Provider,
    string ClientId,
    string ClientSecret,
    string? TenantId,
    string RedirectUri
);

// === File-Level Recovery (FLR), Instant Live Mount & DB PITR ===

public sealed record FlrEntryDto(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("size")] long Size,
    [property: JsonPropertyName("mode")] long Mode,
    [property: JsonPropertyName("mod_time_utc")] string? ModTimeUtc,
    [property: JsonPropertyName("is_dir")] bool IsDir,
    [property: JsonPropertyName("kind")] string Kind
);

public sealed record FlrListResponseDto(
    [property: JsonPropertyName("backup_id")] string BackupId,
    [property: JsonPropertyName("disk_index")] int DiskIndex,
    [property: JsonPropertyName("source_kind")] string SourceKind,
    [property: JsonPropertyName("entries")] List<FlrEntryDto>? Entries
);

public sealed record LiveMountStartRequest(
    string RepositoryId,
    string BackupId,
    int DiskIndex = 0,
    bool ExposeLan = false,
    string Mode = "esxi", // "esxi" | "nbd"
    string? TargetId = null,
    string? HostName = null,
    string? VmName = null,
    string? NetworkName = null,
    int NumCpus = 2,
    long MemoryMb = 4096,
    bool PowerOn = false,
    string? NfsServerIp = null
);

public sealed record LiveMountDto(
    string MountId,
    string RepositoryId,
    string BackupId,
    int DiskIndex,
    string HttpUrl,
    string NbdUrl,
    string StartedUtc,
    string? DiskFormat = null,
    string? FileName = null,
    long SizeBytes = 0,
    bool ExposeLan = false,
    int NbdPort = 0,
    string Mode = "nbd",
    string? TargetId = null,
    string? TargetName = null,
    string? HostName = null,
    string? DatastoreName = null,
    string? VmMoRef = null,
    string? VmName = null,
    bool PoweredOn = false
);

public sealed record AgentPitrArchiveRequest(
    string Engine,
    string LogDir,
    string RepositoryId
);

public sealed record AgentPitrRestoreRequest(
    string Engine,
    string TargetTimeUtc,
    string RepositoryId,
    string OutDir,
    bool IncludeBase = true
);

public sealed record AgentDeployRequest(
    string Name,
    string Host,
    string TargetOs = "linux",
    string Transport = "auto",
    int RemotePort = 0,
    string Username = "root",
    string Password = "",
    int AgentPort = 8444,
    string? AuthToken = null,
    bool UseTls = false
);

public sealed record AgentDeployResultDto(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("host")] string Host,
    [property: JsonPropertyName("target_os")] string TargetOs,
    [property: JsonPropertyName("transport")] string Transport,
    [property: JsonPropertyName("service_name")] string ServiceName,
    [property: JsonPropertyName("agent_url")] string AgentUrl,
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("log")] string? Log = null
);

// === Managed NAS Mounts (SMB / NFS) ===

public sealed record NasMountCreateRequest(
    string Name,
    string Protocol, // "smb" | "nfs"
    string Host,
    string SharePath,
    string? Username = null,
    string? Password = null,
    string? Domain = null,
    string? MountOptions = null
);

public sealed record NasMountDto(
    string Id,
    string Name,
    string Protocol,
    string Host,
    string SharePath,
    string MountPath,
    string SuggestedRepoPath,
    string? Username,
    string? Domain,
    string Status,
    long TotalBytes,
    long FreeBytes,
    string? LastError,
    string? LastCheckedUtc,
    string CreatedUtc
);

// === FC / SAN Block Storage (HBA + LUN Discovery & Mount) ===

public sealed record FcHbaInfoDto(
    string HostName,
    string PortNameWwpn,
    string NodeNameWwnn,
    string PortState,
    string Speed
);

public sealed record SanLunDto(
    string DevicePath,
    string Name,
    string? Wwn,
    string? Model,
    string Transport,
    long SizeBytes,
    string? FsType,
    string? MountPoint,
    bool IsMultipath,
    bool IsMounted,
    bool IsOsDisk,
    bool IsVmfs,
    bool CanMountOrFormat
);

public sealed record SanMountDto(
    string Id,
    string Name,
    string DevicePath,
    string? Wwn,
    string FsType,
    string MountPath,
    string SuggestedRepoPath,
    string Status,
    long TotalBytes,
    long FreeBytes,
    string? LastError,
    string CreatedUtc
);

public sealed record SanInventoryDto(
    List<FcHbaInfoDto> Hbas,
    List<SanLunDto> Luns,
    List<SanMountDto> Mounts,
    SanHostInfoDto? Host = null
);

/// <summary>What the storage admin needs to present a LUN to this server.</summary>
public sealed record SanHostInfoDto(
    string Platform,
    bool Elevated,
    string? IscsiIqn,
    bool IscsiIqnIsDefault,
    bool IscsiServiceRunning,
    List<string> Hints
);

public sealed record SanMountRequest(
    string Name,
    string DevicePath,
    string FsType = "xfs",
    bool FormatIfNeeded = true,
    string? ConfirmDevicePath = null
);






public sealed record IscsiConnectRequest(string Portal, int? Port, string? TargetIqn, string? ChapUser, string? ChapSecret);

public sealed record IscsiSessionDto(string TargetIqn, string Portal, bool Connected, bool Persistent);

public sealed record ProxyVerifyResult(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("manifests")] int Manifests,
    [property: JsonPropertyName("manifest_errors")] int ManifestErrors,
    [property: JsonPropertyName("broken_chains")] int BrokenChains,
    [property: JsonPropertyName("unique_chunks")] int UniqueChunks,
    [property: JsonPropertyName("chunks_checked")] int ChunksChecked,
    [property: JsonPropertyName("missing_chunks")] int MissingChunks,
    [property: JsonPropertyName("corrupt_chunks")] int CorruptChunks,
    [property: JsonPropertyName("bytes_verified")] long BytesVerified,
    [property: JsonPropertyName("duration_seconds")] double DurationSeconds,
    [property: JsonPropertyName("immutable_files")] int ImmutableFiles,
    [property: JsonPropertyName("errors")] List<string>? Errors
);

public sealed record RepoVerifyStatusDto(
    string RepositoryId,
    string State,            // running | done | error
    bool Quick,
    string StartedUtc,
    string? FinishedUtc,
    ProxyVerifyResult? Result,
    string? Error
);

public sealed record RepoVerifyRequest(bool Quick = false);

public sealed record FileShareDto(
    string Id,
    string Name,
    string AgentId,
    string AgentName,
    string Path,
    string? Include,
    string? Exclude,
    bool UseVss,
    bool BackupAcl,
    string CreatedUtc,
    string? AgentHostname = null
)
{
    /// <summary>Repository manifests of this share are grouped under this key (VMMoRef).</summary>
    public string ManifestKey => "fs-" + Id;

    /// <summary>Agentless share read from a managed NAS (SMB/NFS) mount instead of an in-guest agent.</summary>
    public bool IsSmb => AgentId.StartsWith("nas:", StringComparison.Ordinal);
}

public sealed record FileShareCreateRequest(
    string Name,
    string AgentId,
    string Path,
    string? Include = null,
    string? Exclude = null,
    bool UseVss = true,
    bool BackupAcl = true
);

public sealed record FileShareBackupRequest(string RepositoryId);

public sealed record FileShareRestoreRequest(
    string RepositoryId,
    string BackupId,
    string Mode,
    List<string>? Paths = null,
    string? TargetAgentId = null,
    string? Root = null,
    string Conflict = "keepboth",
    bool DeleteNew = false,
    bool DryRun = false
);

public sealed record ProxyDeleteFailure(
    [property: JsonPropertyName("backup_id")] string BackupId,
    [property: JsonPropertyName("error")] string Error
);

public sealed record ProxyDeleteBatchResult(
    [property: JsonPropertyName("deleted_ids")] List<string>? DeletedIds,
    [property: JsonPropertyName("failed")] List<ProxyDeleteFailure>? Failed,
    [property: JsonPropertyName("gc")] ProxyGcStats? Gc
);

public sealed record DeleteBackupsRequest(List<string> BackupIds);
