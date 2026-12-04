namespace Nordray.WhiteRabbit.Core.Models;

/// <remarks>All timestamps are UTC <see cref="DateTime"/> values, stored as sortable text.</remarks>
public sealed class User
{
    public long Id { get; init; }
    public string Subject { get; init; } = "";
    public string Email { get; init; } = "";
    public string? DisplayName { get; init; }
    public DateTime CreatedUtc { get; init; }
    public DateTime LastLoginUtc { get; init; }
    /// <summary>
    /// The user's own bunny.net key, protected with Data Protection: a scoped API key (<c>bnyscpd_…</c>) that rabbit
    /// created, or an account API key stored before scoped keys. Injected into proxied requests as AccessKey.
    /// </summary>
    public string? BunnyApiKey { get; init; }
    /// <summary>The scoped key's id at bunny.net, so rabbit can delete it when it is replaced. Null for an account key.</summary>
    public string? BunnyKeyId { get; init; }
    /// <summary>When the scoped key stops working; null when it never expires.</summary>
    public DateTime? BunnyKeyExpiresUtc { get; init; }
    /// <summary>The account's <c>Id</c> and <c>AccountId</c> from bunny's <c>/user</c>, which refuses scoped keys.</summary>
    public string? BunnyUserId { get; init; }
    public string? BunnyAccountId { get; init; }
}
