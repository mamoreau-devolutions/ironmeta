using Devolutions.IronMeta.Security;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// Client contexts that end up with Kerberos, or say that they did not. The library gives a KDC a few seconds to accept a
/// connection, which a busy machine may take longer for: Negotiate then goes on with NTLM, whose password the tests' servers do
/// not have, and they refuse the client without the reason.
/// </summary>
/// <remarks>
/// Only for a KDC that is reached over a network, such as <c>TestKdc.Url</c>: <c>TestKdc.MemoryUrl</c> is never late. A test of
/// another project can compile this file with <c>TestKdc.cs</c>.
/// </remarks>
internal sealed class KerberosContextFactory : ISecurityContextFactory
{
    internal static readonly KerberosContextFactory Instance = new();

    public ISecurityContext CreateClient(ClientSecurityOptions options) => new Context(options);

    /// <summary>Whether a client's first token begins NTLM, alone or in SPNEGO.</summary>
    internal static bool IsNtlm(ReadOnlyMemory<byte> token) => token.Span.IndexOf("NTLMSSP\0"u8) >= 0;

    public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();

    private sealed class Context(ClientSecurityOptions options) : ISecurityContext
    {
        private const int Attempts = 5;

        private ISecurityContext _inner = SspiSecurityContextFactory.Instance.CreateClient(options);
        private bool _hasStarted;

        public bool IsComplete => _inner.IsComplete;

        public string PackageName => _inner.PackageName;

        public string? ClientName => _inner.ClientName;

        public bool? IsChannelBound => _inner.IsChannelBound;

        public SecuritySizes Sizes => _inner.Sizes;

        public async ValueTask<SecurityStep> StepAsync(
            ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            if (_hasStarted)
            {
                return await _inner.StepAsync(token, cancellationToken);
            }

            // The first step gets the ticket.
            _hasStarted = true;
            for (var attempt = 1; ; attempt++)
            {
                Exception? failure = null;
                try
                {
                    var step = await _inner.StepAsync(token, cancellationToken);
                    if (!IsNtlm(step.Token))
                    {
                        return step;
                    }
                }
                catch (SecurityContextException e)
                {
                    failure = e;
                }

                if (attempt == Attempts)
                {
                    throw new InvalidOperationException(
                        failure is null ? "Negotiate went on with NTLM: it did not reach the KDC" : "Kerberos failed", failure);
                }

                _inner.Dispose();
                _inner = SspiSecurityContextFactory.Instance.CreateClient(options);
            }
        }

        public byte[] GetSessionKey() => _inner.GetSessionKey();

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            _inner.Seal(signedPrefix, data, signedSuffix);

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token) =>
            _inner.Unseal(signedPrefix, data, signedSuffix, token);

        public byte[] Sign(ReadOnlySpan<byte> data) => _inner.Sign(data);

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => _inner.VerifySignature(data, token);

        public byte[] Wrap(ReadOnlySpan<byte> data) => _inner.Wrap(data);

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => _inner.Unwrap(token, out encrypted);

        public void Dispose() => _inner.Dispose();
    }
}
