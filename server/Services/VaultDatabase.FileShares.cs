using DXVault.Server.Models;
using Microsoft.Data.Sqlite;

namespace DXVault.Server.Services;

public sealed partial class VaultDatabase
{
    public FileShareDto CreateFileShare(FileShareCreateRequest req)
    {
        var id = Guid.NewGuid().ToString("N")[..12];
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO file_shares (id, name, agent_id, path, include_masks, exclude_masks, use_vss, backup_acl, created_utc)
            VALUES ($id, $name, $agent, $path, $inc, $exc, $vss, $acl, $created);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$agent", req.AgentId);
        cmd.Parameters.AddWithValue("$path", req.Path.Trim());
        cmd.Parameters.AddWithValue("$inc", (object?)NormalizeMasks(req.Include) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$exc", (object?)NormalizeMasks(req.Exclude) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$vss", req.UseVss ? 1 : 0);
        cmd.Parameters.AddWithValue("$acl", req.BackupAcl ? 1 : 0);
        cmd.Parameters.AddWithValue("$created", DateTime.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
        return GetFileShare(id)!;
    }

    public FileShareDto? UpdateFileShare(string id, FileShareCreateRequest req)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE file_shares SET name=$name, agent_id=$agent, path=$path, include_masks=$inc, exclude_masks=$exc,
                   use_vss=$vss, backup_acl=$acl WHERE id=$id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", req.Name.Trim());
        cmd.Parameters.AddWithValue("$agent", req.AgentId);
        cmd.Parameters.AddWithValue("$path", req.Path.Trim());
        cmd.Parameters.AddWithValue("$inc", (object?)NormalizeMasks(req.Include) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$exc", (object?)NormalizeMasks(req.Exclude) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$vss", req.UseVss ? 1 : 0);
        cmd.Parameters.AddWithValue("$acl", req.BackupAcl ? 1 : 0);
        return cmd.ExecuteNonQuery() == 0 ? null : GetFileShare(id);
    }

    public List<FileShareDto> ListFileShares()
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectFileShare + " ORDER BY LOWER(s.name);";
        using var r = cmd.ExecuteReader();
        var list = new List<FileShareDto>();
        while (r.Read()) list.Add(ReadFileShare(r));
        return list;
    }

    public FileShareDto? GetFileShare(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectFileShare + " WHERE s.id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadFileShare(r) : null;
    }

    public bool DeleteFileShare(string id)
    {
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM file_shares WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    /// <summary>Masks are stored one per line; commas, semicolons and newlines are accepted on input.</summary>
    public static string? NormalizeMasks(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var parts = raw.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return parts.Count == 0 ? null : string.Join("\n", parts);
    }

    private const string SelectFileShare = """
        SELECT s.id, s.name, s.agent_id, COALESCE(a.name, 'SMB: ' || n.name, '(silinmiş mənbə)'), s.path, s.include_masks, s.exclude_masks,
               s.use_vss, s.backup_acl, s.created_utc, COALESCE(a.hostname, n.host)
        FROM file_shares s
        LEFT JOIN guest_agents a ON a.id = s.agent_id
        LEFT JOIN nas_mounts n ON 'nas:' || n.id = s.agent_id
        """;

    private static FileShareDto ReadFileShare(SqliteDataReader r) => new(
        Id: r.GetString(0),
        Name: r.GetString(1),
        AgentId: r.GetString(2),
        AgentName: r.GetString(3),
        Path: r.GetString(4),
        Include: r.IsDBNull(5) ? null : r.GetString(5),
        Exclude: r.IsDBNull(6) ? null : r.GetString(6),
        UseVss: r.GetInt64(7) == 1,
        BackupAcl: r.GetInt64(8) == 1,
        CreatedUtc: r.GetString(9),
        AgentHostname: r.IsDBNull(10) ? null : r.GetString(10));
}
