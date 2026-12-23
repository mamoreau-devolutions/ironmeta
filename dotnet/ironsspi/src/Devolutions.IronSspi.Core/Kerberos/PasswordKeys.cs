namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The keys of a password. Each is derived when it is needed first, which takes thousands of hashes, and kept from then
/// on.
/// </summary>
internal sealed class PasswordKeys(string password, string salt)
{
    private readonly Dictionary<int, byte[]> _values = [];

    /// <summary>A copy of the key, as a <see cref="KerberosKey"/> is for one thread at a time.</summary>
    internal KerberosKey CreateKey(EncryptionType type)
    {
        lock (_values)
        {
            if (_values.TryGetValue(type.Id, out var value))
            {
                return new KerberosKey(type, [.. value]);
            }

            var key = type.DeriveKey(password, salt, default);
            _values.Add(type.Id, key.Value.ToArray());
            return key;
        }
    }
}
