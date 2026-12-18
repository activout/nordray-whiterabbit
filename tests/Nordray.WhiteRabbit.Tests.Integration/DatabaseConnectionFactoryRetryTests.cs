using System.Data;
using System.Data.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Nelknet.LibSQL.Data.Exceptions;
using Nordray.WhiteRabbit.Infrastructure.Database;

namespace Nordray.WhiteRabbit.Tests.Integration;

public sealed class DatabaseConnectionFactoryRetryTests
{
    private static readonly TimeSpan[] Delays = [TimeSpan.FromMilliseconds(1), TimeSpan.FromMilliseconds(2), TimeSpan.FromMilliseconds(3)];

    [Fact]
    public void Retries_until_the_connection_opens()
    {
        var created = new List<FlakyConnection>();
        var sleeps = new List<TimeSpan>();

        var connection = DatabaseConnectionFactory.OpenWithRetry(
            () => { var c = new FlakyConnection(failures: created.Count < 2); created.Add(c); return c; },
            Delays, sleeps.Add, NullLogger.Instance);

        Assert.Equal(ConnectionState.Open, connection.State);
        Assert.Equal(3, created.Count);
        Assert.True(created[0].WasDisposed && created[1].WasDisposed);
        Assert.False(created[2].WasDisposed);
        Assert.Equal(2, sleeps.Count);
    }

    [Fact]
    public void Gives_up_after_the_last_delay()
    {
        var created = new List<FlakyConnection>();
        var sleeps = new List<TimeSpan>();

        Assert.Throws<LibSQLConnectionException>(() => DatabaseConnectionFactory.OpenWithRetry(
            () => { var c = new FlakyConnection(failures: true); created.Add(c); return c; },
            Delays, sleeps.Add, NullLogger.Instance));

        Assert.Equal(Delays.Length + 1, created.Count);
        Assert.All(created, c => Assert.True(c.WasDisposed));
        Assert.Equal(Delays.Length, sleeps.Count);
    }

    [Fact]
    public void Does_not_retry_other_errors()
    {
        var created = 0;
        Assert.Throws<InvalidOperationException>(() => DatabaseConnectionFactory.OpenWithRetry(
            () => { created++; return new FlakyConnection(failures: false, other: new InvalidOperationException("bad")); },
            Delays, _ => { }, NullLogger.Instance));
        Assert.Equal(1, created);
    }

    [Fact]
    public async Task CreateOpen_opens_a_local_database()
    {
        await using var db = await TestDatabase.CreateAsync(migrate: false);
        await using var connection = db.Factory.CreateOpen();
        Assert.Equal(ConnectionState.Open, connection.State);
    }

    private sealed class FlakyConnection(bool failures, Exception? other = null) : DbConnection
    {
        private ConnectionState _state = ConnectionState.Closed;
        public bool WasDisposed { get; private set; }

        public override void Open()
        {
            if (other is not null) throw other;
            if (failures) throw new LibSQLConnectionException("Failed to connect to remote libSQL server", new HttpRequestException("503"));
            _state = ConnectionState.Open;
        }

        protected override void Dispose(bool disposing) { WasDisposed = true; base.Dispose(disposing); }
        public override ConnectionState State => _state;
        public override void Close() => _state = ConnectionState.Closed;
        [System.Diagnostics.CodeAnalysis.AllowNull] public override string ConnectionString { get; set; } = "";
        public override string Database => "";
        public override string DataSource => "";
        public override string ServerVersion => "";
        public override void ChangeDatabase(string databaseName) => throw new NotSupportedException();
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => throw new NotSupportedException();
        protected override DbCommand CreateDbCommand() => throw new NotSupportedException();
    }
}
