using System.Collections.Concurrent;

namespace DXVault.Server.Services;

/// <summary>
/// Serializes mutating operations (Backup commit, Delete, Lock, Retention/GC) per repository path
/// across concurrent background jobs, schedules, and API requests.
/// </summary>
public sealed class RepositoryLockService
{
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);

    public async Task<IAsyncDisposable> AcquireAsync(string repoPath, CancellationToken ct = default)
    {
        var key = NormalizeKey(repoPath);
        var sem = _locks.GetOrAdd(key, _ => new SemaphoreSlim(1, 1));
        await sem.WaitAsync(ct);
        return new Releaser(sem);
    }

    private static string NormalizeKey(string path)
    {
        var full = Path.GetFullPath(path.Trim());
        return OperatingSystem.IsWindows() ? full.ToLowerInvariant() : full;
    }

    private sealed class Releaser(SemaphoreSlim sem) : IAsyncDisposable
    {
        private int _released;
        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
                sem.Release();
            return ValueTask.CompletedTask;
        }
    }
}
