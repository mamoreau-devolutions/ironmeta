using System.Formats.Asn1;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>What a CA did with a request.</summary>
public abstract record EnrollmentOutcome
{
    private EnrollmentOutcome()
    {
    }

    /// <summary>The number that the CA gave to the request; 0 if it did not record it.</summary>
    public uint RequestId { get; private init; }

    /// <summary>What the CA says about it, in its own language.</summary>
    public string Message { get; private init; } = "";

    /// <summary>
    /// Reads an answer. The clients do it, and compare the certificate with the key of the request, for which there is
    /// <see cref="EnrollmentRequest.IsAnsweredBy"/>.
    /// </summary>
    /// <param name="operation">The operation, for an exception.</param>
    /// <param name="answer">The answer.</param>
    /// <param name="asksAgain">Whether the call was about a request made before.</param>
    /// <exception cref="RpcException">The CA returned an error that is not about the request.</exception>
    /// <exception cref="WireFormatException">No CA should answer that.</exception>
    public static EnrollmentOutcome Read(string operation, CertificateAnswer answer, bool asksAgain)
    {
        ArgumentNullException.ThrowIfNull(answer);
        var (id, status, disposition) = (answer.RequestId, answer.Status, answer.Disposition);
        var message = (answer.Message ?? "").TrimEnd();

        // Windows gives the error for a number that it does not know as the disposition.
        if (asksAgain && (IsMissing(status) || IsMissing(disposition)))
        {
            RpcException.ThrowIfFailed(operation, IsMissing(status) ? status : disposition);
        }

        if (status == CertificateStatus.AdminDeniedRequest || (!asksAgain && status is >= 0x8009_4000 and <= 0x8009_4FFF))
        {
            return new Denied(status) { RequestId = id, Message = message };
        }

        if (status >= 0x8000_0000)
        {
            RpcException.ThrowIfFailed(operation, status);
        }

        return disposition switch
        {
            CertificateDisposition.Issued => ReadIssued(answer, message),
            CertificateDisposition.UnderSubmission when id == 0 =>
                throw new WireFormatException("the CA gave no number to a pending request"),
            CertificateDisposition.UnderSubmission => new Pending { RequestId = id, Message = message },
            CertificateDisposition.Revoked => new Revoked { RequestId = id, Message = message },
            0 => throw new WireFormatException("the CA did not say what became of the request"),
            CertificateDisposition.Denied => new Denied(null) { RequestId = id, Message = message },
            _ => new Denied(disposition) { RequestId = id, Message = message },
        };
    }

    private static bool IsMissing(uint status) =>
        status is CertificateStatus.PropertyEmpty or CertificateStatus.NoRequest;

    private static Issued ReadIssued(CertificateAnswer answer, string message)
    {
        if (CertificateFields.Read(answer.Certificate) is not { } fields)
        {
            throw new WireFormatException("the CA issued something that is not a certificate");
        }

        return new(answer.Certificate!, ReadChain(answer.Certificate!, fields, answer.Chain))
        {
            RequestId = answer.RequestId,
            Message = message,
        };
    }

    /// <summary>The issuers of a certificate among the certificates of a CMS, which come in any order.</summary>
    private static List<byte[]> ReadChain(byte[] certificate, CertificateFields fields, byte[]? cms)
    {
        var chain = new List<byte[]>();
        if (cms is not { Length: > 0 })
        {
            return chain;
        }

        var certificates = Der.Try(() => SignedDataFields.Read(cms))?.Certificates
            ?? throw new WireFormatException("the chain of the certificate is malformed");
        var left = certificates.Where(other => !other.AsSpan().SequenceEqual(certificate))
            .Select(other => (Bytes: other, Fields: CertificateFields.Read(other)))
            .ToList();
        while (!fields.Issuer.AsSpan().SequenceEqual(fields.Subject))
        {
            var issuer = left.FindIndex(
                other => other.Fields is { } found && found.Subject.AsSpan().SequenceEqual(fields.Issuer));
            if (issuer < 0)
            {
                break;
            }

            chain.Add(left[issuer].Bytes);
            fields = left[issuer].Fields!;
            left.RemoveAt(issuer);
        }

        return chain;
    }

    /// <summary>The CA issued a certificate.</summary>
    /// <param name="Certificate">In DER.</param>
    /// <param name="Chain">
    /// The CA that issued it, then the one that issued that, and so on, as far as the CA sent them, each in DER. Whether to
    /// trust them is for the caller to decide: this is what the server says, and nothing here checks a signature.
    /// </param>
    public sealed record Issued(byte[] Certificate, IReadOnlyList<byte[]> Chain) : EnrollmentOutcome;

    /// <summary>
    /// An administrator of the CA decides. Ask for <see cref="RequestId"/> later, with <c>RetrieveAsync</c>.
    /// </summary>
    public sealed record Pending : EnrollmentOutcome;

    /// <summary>No certificate.</summary>
    /// <param name="Status">
    /// The error that the CA gave as the reason, if it gave one. <see cref="CertificateStatus.Name"/> has the names of some.
    /// </param>
    public sealed record Denied(uint? Status) : EnrollmentOutcome;

    /// <summary>The certificate was issued, and is revoked since.</summary>
    public sealed record Revoked : EnrollmentOutcome;
}
