using Activout.DatabaseClient.Attributes;
using Nordray.WhiteRabbit.Core.Models;

namespace Nordray.WhiteRabbit.Infrastructure.Database;

public interface IUserRepository
{
    [SqlQuery("SELECT * FROM Users WHERE Email = @email LIMIT 1")]
    Task<User?> FindByEmailAsync([Bind("email")] string email);

    [SqlQuery("SELECT * FROM Users WHERE Id = @id")]
    Task<User?> FindByIdAsync([Bind("id")] long id);

    [SqlQuery("SELECT * FROM Users WHERE Subject = @subject LIMIT 1")]
    Task<User?> FindBySubjectAsync([Bind("subject")] string subject);

    [SqlUpdate("INSERT INTO Users (Subject, Email, DisplayName, CreatedUtc, LastLoginUtc) VALUES (@Subject, @Email, @DisplayName, @CreatedUtc, @LastLoginUtc)")]
    Task InsertAsync([BindProperties] User user);

    [SqlUpdate("UPDATE Users SET LastLoginUtc = @lastLoginUtc WHERE Id = @id")]
    Task UpdateLastLoginAsync([Bind("id")] long id, [Bind("lastLoginUtc")] DateTime lastLoginUtc);

    [SqlUpdate("UPDATE Users SET BunnyApiKey = @apiKey, BunnyKeyId = @keyId, BunnyKeyExpiresUtc = @expiresUtc, " +
               "BunnyUserId = @bunnyUserId, BunnyAccountId = @bunnyAccountId WHERE Id = @id")]
    Task UpdateBunnyKeyAsync([Bind("id")] long id, [Bind("apiKey")] string? apiKey, [Bind("keyId")] string? keyId,
        [Bind("expiresUtc")] DateTime? expiresUtc, [Bind("bunnyUserId")] string? bunnyUserId, [Bind("bunnyAccountId")] string? bunnyAccountId);

    /// <summary>Stores an account API key (tests and keys stored before scoped keys); clears the scoped key details.</summary>
    [SqlUpdate("UPDATE Users SET BunnyApiKey = @apiKey, BunnyKeyId = NULL, BunnyKeyExpiresUtc = NULL, BunnyUserId = NULL, BunnyAccountId = NULL WHERE Id = @id")]
    Task UpdateBunnyApiKeyAsync([Bind("id")] long id, [Bind("apiKey")] string? apiKey);
}
