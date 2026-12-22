using System.Diagnostics.CodeAnalysis;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>Whether a connection is encrypted: <c>Encrypt</c> in connection strings.</summary>
public sealed class SqlConnectionEncryptOption
{
    private readonly string _text;

    private SqlConnectionEncryptOption(string text) => _text = text;

    /// <summary>Only the login, unless the server wants more.</summary>
    public static SqlConnectionEncryptOption Optional { get; } = new("False");

    /// <summary>Everything, or no connection. The default.</summary>
    public static SqlConnectionEncryptOption Mandatory { get; } = new("True");

    /// <summary>TDS 8.0: TLS comes first, and the certificate is always checked.</summary>
    public static SqlConnectionEncryptOption Strict { get; } = new("Strict");

    public static implicit operator SqlConnectionEncryptOption(bool value) => value ? Mandatory : Optional;

    public static implicit operator bool(SqlConnectionEncryptOption value) => value != Optional;

    public static SqlConnectionEncryptOption Parse(string value) =>
        TryParse(value, out var result) ? result : throw new ArgumentException("the value of Encrypt is not valid", nameof(value));

    public static bool TryParse(string? value, [NotNullWhen(true)] out SqlConnectionEncryptOption? result)
    {
        result = (value is null ? null : SqlConfig.ParseEncryption(value)) switch
        {
            EncryptionMode.On => Mandatory,
            EncryptionMode.Strict => Strict,
            EncryptionMode.Off or EncryptionMode.NotSupported => Optional,
            _ => null,
        };
        return result is not null;
    }

    public override string ToString() => _text;
}
