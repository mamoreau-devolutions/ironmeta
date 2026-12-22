namespace Devolutions.IronSsh.Connector;

/// <summary>A public key whose private key an agent holds.</summary>
/// <param name="PublicKey">The blob of the public key, or of the OpenSSH certificate.</param>
/// <param name="Comment">What the agent says about it, for display.</param>
public sealed record SshAgentIdentity(byte[] PublicKey, string Comment);

/// <summary>
/// Signs for logins with keys that never leave it, such as an SSH agent or a hardware token. Its failures derive from
/// <see cref="IOException"/>.
/// </summary>
public interface ISshAgent
{
    /// <summary>The keys that the agent holds, in the order to try them.</summary>
    Task<IReadOnlyList<SshAgentIdentity>> GetIdentitiesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Signs with one of the keys, using <paramref name="algorithm"/>, such as <c>ssh-ed25519</c> or <c>rsa-sha2-256</c>.
    /// Returns the signature blob: the algorithm, then the signature.
    /// </summary>
    Task<byte[]> SignAsync(
        byte[] publicKey, byte[] data, string algorithm, CancellationToken cancellationToken = default);
}
