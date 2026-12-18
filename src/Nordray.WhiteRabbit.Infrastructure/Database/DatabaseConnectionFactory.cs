using System.Data.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Nelknet.LibSQL.Data;
using Nelknet.LibSQL.Data.Exceptions;

namespace Nordray.WhiteRabbit.Infrastructure.Database;

/// <summary>
/// Creates libSQL connections. The same provider serves a local file, an in-memory test database and Bunny Database,
/// so development, tests and production run the same SQL through the same driver.
/// </summary>
public sealed class DatabaseConnectionFactory
{
    /// <summary>Waits before the 2nd, 3rd and 4th attempt to open a connection; jitter is added to each.</summary>
    internal static readonly TimeSpan[] OpenRetryDelays =
        [TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(400), TimeSpan.FromMilliseconds(1500)];

    private readonly string _connectionString;
    private readonly ILogger<DatabaseConnectionFactory> _logger;

    public DatabaseConnectionFactory(IOptions<DatabaseOptions> options, ILogger<DatabaseConnectionFactory>? logger = null)
    {
        _logger = logger ?? NullLogger<DatabaseConnectionFactory>.Instance;
        _connectionString = options.Value.ConnectionString;
        if (string.IsNullOrWhiteSpace(_connectionString))
            throw new InvalidOperationException("Database:ConnectionString is required.");

        var file = LocalFilePath(_connectionString);
        var directory = file is null ? null : Path.GetDirectoryName(Path.GetFullPath(file));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
    }

    public DbConnection Create() => new LibSQLConnection(_connectionString);

    /// <summary>
    /// Creates and opens a connection, retrying when it cannot be opened. Opening a remote (Bunny Database)
    /// connection runs a test query, and under a burst of parallel requests (a Bunny Sites deploy uploads many files
    /// at once) some of those fail. Without a retry each one became an unhandled 500 before the request was audited.
    /// </summary>
    public DbConnection CreateOpen() => OpenWithRetry(Create, OpenRetryDelays, Thread.Sleep, _logger);

    internal static DbConnection OpenWithRetry(
        Func<DbConnection> create, IReadOnlyList<TimeSpan> delays, Action<TimeSpan> sleep, ILogger logger)
    {
        for (var attempt = 0; ; attempt++)
        {
            var connection = create();
            try
            {
                connection.Open();
                return connection;
            }
            catch (LibSQLConnectionException e) when (attempt < delays.Count)
            {
                connection.Dispose();
                var delay = delays[attempt] + TimeSpan.FromMilliseconds(Random.Shared.Next(0, 100));
                logger.LogWarning(e, "Could not open the database connection (attempt {Attempt}); retrying in {Delay} ms",
                    attempt + 1, (int)delay.TotalMilliseconds);
                sleep(delay);
            }
            catch
            {
                connection.Dispose();
                throw;
            }
        }
    }

    /// <summary>The path of a local database file, or null for a remote or in-memory database.</summary>
    internal static string? LocalFilePath(string connectionString)
    {
        var builder = new DbConnectionStringBuilder { ConnectionString = connectionString };
        if (!builder.TryGetValue("Data Source", out var value) || value is not string source || source.Length == 0)
            return null;
        if (source == ":memory:" || source.Contains("://", StringComparison.Ordinal))
            return null;
        return source.StartsWith("file:", StringComparison.OrdinalIgnoreCase) ? source["file:".Length..] : source;
    }
}
