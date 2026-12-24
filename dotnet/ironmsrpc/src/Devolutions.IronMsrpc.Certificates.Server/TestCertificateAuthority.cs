using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Certificates.Server;

/// <summary>What the CA does with the requests for a template.</summary>
/// <param name="Disposition">One of <see cref="CertificateDisposition"/>, or the error to refuse with.</param>
public readonly record struct TemplateDecision(uint Disposition)
{
    public static TemplateDecision Issue { get; } = new(CertificateDisposition.Issued);

    /// <summary>
    /// Until <see cref="TestCertificateAuthority.Approve"/> or <see cref="TestCertificateAuthority.Deny"/>.
    /// </summary>
    public static TemplateDecision Wait { get; } = new(CertificateDisposition.UnderSubmission);

    public static TemplateDecision Deny(uint status) => new(status);
}

/// <summary>A request that the CA got, for a test to look at.</summary>
/// <param name="Id">Its number.</param>
/// <param name="Caller">The account of the connection.</param>
/// <param name="Summary">What it asks for.</param>
public sealed record ReceivedRequest(uint Id, string Caller, RequestSummary Summary);

/// <summary>A request, with what became of it.</summary>
/// <param name="Received">The request.</param>
/// <param name="Request">The PKCS #10.</param>
/// <param name="Disposition">One of <see cref="CertificateDisposition"/>, or an error.</param>
/// <param name="Certificate">In DER.</param>
/// <param name="SerialNumber">Of the certificate, in hexadecimal digits.</param>
public sealed record RequestRecord(
    ReceivedRequest Received, byte[] Request, uint Disposition, byte[]? Certificate, string? SerialNumber);

/// <summary>
/// A CA in memory, for tests: <c>ICertPassage</c> and <c>ICertRequestD2</c> over the same requests.
/// </summary>
/// <remarks>
/// It issues real certificates from a key made at the start. It checks what a proxy or a client can get wrong (the level of the
/// connection, the name of the CA, the template, the signature of a request on behalf of someone), and has no directory:
/// whoever authenticates may enrol, and the subject of a certificate is that of the request, or the user.
/// </remarks>
public sealed class TestCertificateAuthority : IDisposable
{
    private const uint Failed = 0x8000_4005;

    private static readonly DateTimeOffset From = new(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset To = new(2049, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly object _lock = new();
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X500DistinguishedName _subject;
    private readonly byte[] _certificate;
    private readonly List<(string Name, string Oid, TemplateDecision Decision)> _templates = [];
    private readonly List<byte[]> _agents = [];
    private readonly List<Record> _records = [];

    public TestCertificateAuthority(string name)
    {
        Name = name;
        _subject = CommonName(name);
        var request = new CertificateRequest(_subject, _key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var certificate = request.CreateSelfSigned(From, To);
        _certificate = certificate.RawData;
    }

    public string Name { get; }

    /// <summary>The requests so far.</summary>
    public IReadOnlyList<ReceivedRequest> Requests
    {
        get
        {
            lock (_lock)
            {
                return [.. _records.Select(record => record.Received)];
            }
        }
    }

    /// <summary>The requests so far, with what became of them.</summary>
    public IReadOnlyList<RequestRecord> Records
    {
        get
        {
            lock (_lock)
            {
                return [.. _records.Select(record => new RequestRecord(
                    record.Received,
                    record.Bytes,
                    record.Disposition,
                    record.Certificate,
                    SerialNumberOf(record)?.ToLowerInvariant()))];
            }
        }
    }

    public void Dispose() => _key.Dispose();

    /// <summary>Its own certificate, in DER.</summary>
    public byte[] GetCertificate() => [.. _certificate];

    /// <summary>Has the CA issue a template, or changes what it does with it.</summary>
    public TestCertificateAuthority SetTemplate(string name, string oid, TemplateDecision decision)
    {
        lock (_lock)
        {
            _templates.RemoveAll(template => template.Name == name);
            _templates.Add((name, oid, decision));
            return this;
        }
    }

    /// <summary>Lets the owner of this certificate, in DER, sign requests on behalf of others.</summary>
    public void AddEnrollmentAgent(byte[] certificate)
    {
        lock (_lock)
        {
            _agents.Add(certificate);
        }
    }

    /// <summary>Issues the certificate of a request that waits. False if there is none.</summary>
    public bool Approve(uint requestId) => Decide(
        requestId,
        CertificateDisposition.UnderSubmission,
        record =>
        {
            record.Certificate = Issue(record);
            record.Disposition = CertificateDisposition.Issued;
        });

    /// <summary>Refuses a request that waits. False if there is none.</summary>
    public bool Deny(uint requestId) => Decide(
        requestId,
        CertificateDisposition.UnderSubmission,
        record => record.Disposition = CertificateDisposition.Denied);

    /// <summary>Revokes the certificate of a request. False if there is none.</summary>
    public bool Revoke(uint requestId) => Decide(
        requestId, CertificateDisposition.Issued, record => record.Disposition = CertificateDisposition.Revoked);

    /// <summary>Takes a revocation back. False if there is none.</summary>
    public bool Restore(uint requestId) => Decide(
        requestId, CertificateDisposition.Revoked, record => record.Disposition = CertificateDisposition.Issued);

    /// <summary>Has the CA issue these templates only. False, and no change, when it does not know one of them.</summary>
    public bool KeepTemplates(params string[] names)
    {
        lock (_lock)
        {
            if (!names.All(name => _templates.Exists(template => template.Name == name)))
            {
                return false;
            }

            _templates.RemoveAll(template => !names.Contains(template.Name));
            return true;
        }
    }

    /// <summary><c>ICertPassage</c>.</summary>
    public IRpcService CreatePassage() => new RpcService(CertificateServices.Passage).Serve(
        CertificateServices.ServerRequest,
        (call, request) => IsAllowed(call)
            ? Answer(call.Client!, request)
            : new CertificateAnswer { Status = CertificateStatus.AccessDenied });

    /// <summary>A DCOM server with the class of MS-WCCE.</summary>
    public DcomServer CreateDcomServer() => new DcomServer().Add(new DcomClass(
        CertificateServices.ClsidCertRequest,
        [CertificateServices.IidCertRequest, CertificateServices.IidCertRequest2],
        () => new CertificateRequestObject(this)));

    /// <summary>
    /// Whether a CA takes a call: from a client that authenticated, over an encrypted connection.
    /// </summary>
    internal static bool IsAllowed(RpcCall call) => call.Client is not null && call.AuthLevel >= AuthLevel.PacketPrivacy;

    internal uint CheckName(string? authority) => authority == Name ? 0 : CertificateStatus.InvalidArgument;

    internal CertificateAnswer Answer(string caller, CertificateCall call)
    {
        lock (_lock)
        {
            var status = CheckName(call.Authority);
            if (status == 0)
            {
                try
                {
                    return call.Request is { } request ? Submit(caller, request, call.Attributes) : Find(call);
                }
                catch (RpcException e) when (e.Error == RpcError.Status)
                {
                    status = e.Status;
                }
                catch (CryptographicException)
                {
                    status = Failed;
                }
            }

            return new() { RequestId = call.RequestId, Status = status };
        }
    }

    internal byte[] GetProperty(int id, int index)
    {
        switch (id, index)
        {
            case (CaProperty.CaName or CaProperty.SanitizedCaName, 0):
                return TransBlob.FromText(Name);
            case (CaProperty.ProductVersion, 0):
                return TransBlob.FromText("10.0");
            case (CaProperty.DnsName, 0):
                return TransBlob.FromText("ca.example.com");

            // As Windows does.
            case (CaProperty.CaType or CaProperty.SigningCertificateCount or CaProperty.MaxPropertyId, 0):
                return GetCaCert(CaCert.CaInfo);
            case (CaProperty.SigningCertificate, 0 or CaProperty.Latest):
                return GetCertificate();
            case (CaProperty.SigningCertificateChain, 0 or CaProperty.Latest):
                return WriteChain(_certificate);
            case (CaProperty.Templates, 0):
                lock (_lock)
                {
                    return TransBlob.FromText(
                        string.Concat(_templates.Select(template => $"{template.Name}\n{template.Oid}\n")));
                }

            default:
                throw Error(CertificateStatus.InvalidArgument);
        }
    }

    internal byte[] GetCaCert(uint what)
    {
        switch (what)
        {
            case CaCert.SigningCertificate:
                return GetCertificate();
            case CaCert.CaName or CaCert.SanitizedCaName:
                return TransBlob.FromText(Name);
            case CaCert.CaInfo:
                var info = new byte[40];
                int[] fields = [40, 0, 1, 1, 0, CaProperty.LocaleName, 0, 0, 0, 1];
                for (var i = 0; i < fields.Length; i++)
                {
                    BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(i * 4), fields[i]);
                }

                return info;
            default:
                throw Error(CertificateStatus.InvalidArgument);
        }
    }

    internal static RpcException Error(uint status) => new(RpcError.Status, "a CA refused", status);

    private static X500DistinguishedName CommonName(string name)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(name);
        return builder.Build();
    }

    /// <summary>Reads a PKCS #10 and checks its signature; null if it is wrong.</summary>
    private static CertificateRequest? ReadPkcs10(byte[] request)
    {
        try
        {
            return CertificateRequest.LoadSigningRequest(
                request, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>The PKCS #10 in a CMS, if an agent signed it.</summary>
    private static byte[]? CheckAgent(byte[] cms, List<byte[]> agents) => Der.Try(() =>
    {
        if (SignedDataFields.Read(cms) is not { Content: { } content, Certificates: [var certificate, ..] } data
            || !agents.Exists(agent => agent.AsSpan().SequenceEqual(certificate)))
        {
            return null;
        }

        var signer = data.Signers.ReadSequence();
        signer.ReadInteger();
        signer.ReadSequence();
        var hash = signer.ReadSequence().ReadObjectIdentifier() switch
        {
            Oids.Sha384 => HashAlgorithmName.SHA384,
            Oids.Sha512 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
        var signed = signer.ReadEncodedValue().ToArray();
        signer.ReadSequence();
        var signature = signer.ReadOctetString();
        signed[0] = 0x31;

        using var digest = IncrementalHash.CreateHash(hash);
        digest.AppendData(content);
        var expected = digest.GetHashAndReset();
        var isDigest = false;
        var attributes = Der.Read(signed).ReadSetOf();
        while (attributes.HasData)
        {
            var attribute = attributes.ReadSequence();
            isDigest |= attribute.ReadObjectIdentifier() == Oids.MessageDigest
                && attribute.ReadSetOf().ReadOctetString().AsSpan().SequenceEqual(expected);
        }

        using var agent = PublicKeyOf(certificate);
        var isSigned = agent switch
        {
            RSA rsa => rsa.VerifyData(signed, signature, hash, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => ecdsa.VerifyData(signed, signature, hash, DSASignatureFormat.Rfc3279DerSequence),
            _ => false,
        };
        return isDigest && isSigned ? content : null;
    });

    private static AsymmetricAlgorithm? PublicKeyOf(byte[] bytes)
    {
#if NET9_0_OR_GREATER
        using var certificate = X509CertificateLoader.LoadCertificate(bytes);
#else
        using var certificate = new X509Certificate2(bytes);
#endif
        return (AsymmetricAlgorithm?)certificate.GetRSAPublicKey() ?? certificate.GetECDsaPublicKey();
    }

    /// <summary>A CMS with certificates only (MS-WCCE 3.2.1.4.2.1.4.8.1), in the order that they are given.</summary>
    private static byte[] WriteChain(params byte[][] certificates)
    {
        // DER sorts a set, and Windows does not.
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(Oids.SignedData);
            using (writer.PushSequence(Der.Context(0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(Oids.Data);
                }

                using (writer.PushSequence(Der.Context(0)))
                {
                    foreach (var certificate in certificates)
                    {
                        writer.WriteEncodedValue(certificate);
                    }
                }

                writer.PushSetOf().Dispose();
            }
        }

        return writer.Encode();
    }

    private static string? SerialNumberOf(Record record) => CertificateFields.Read(record.Certificate) is { } fields
        ? Convert.ToHexString(fields.Serial.AsSpan(2))
        : null;

    private bool Decide(uint requestId, uint disposition, Action<Record> change)
    {
        lock (_lock)
        {
            var record = _records.Find(record => record.Received.Id == requestId && record.Disposition == disposition);
            if (record is not null)
            {
                change(record);
            }

            return record is not null;
        }
    }

    private CertificateAnswer Submit(string caller, byte[] request, string? attributes)
    {
        var summary = RequestSummary.Read(request, attributes) ?? throw Error(CertificateStatus.InvalidArgument);
        var pkcs10 = summary.Format == RequestFormat.Cms ? CheckAgent(request, _agents) : request;
        CertificateRequest? parsed = null;
        var disposition = CertificateStatus.SignatureRejected;
        if (pkcs10 is not null)
        {
            parsed = ReadPkcs10(pkcs10) ?? throw Error(CertificateStatus.InvalidArgument);

            // A CA takes the first template that it finds.
            var asked = summary.Templates.FirstOrDefault();
            var template = _templates.FindIndex(
                known => known.Name.Equals(asked, StringComparison.OrdinalIgnoreCase) || known.Oid == asked);
            disposition = template < 0
                ? CertificateStatus.UnsupportedCertType
                : _templates[template].Decision.Disposition;
        }

        var record = new Record(new((uint)_records.Count + 1, caller, summary), pkcs10 ?? request, parsed)
        {
            Disposition = disposition,
        };
        if (disposition == CertificateDisposition.Issued)
        {
            record.Certificate = Issue(record);
        }

        _records.Add(record);
        return Describe(record);
    }

    private CertificateAnswer Find(CertificateCall call)
    {
        var record = (call.SerialNumber, call.RequestId) switch
        {
            (null, 0) or (not null, not 0) => throw Error(CertificateStatus.InvalidArgument),
            (null, var id) => _records.Find(record => record.Received.Id == id),
            var (serial, _) => _records.Find(record =>
                string.Equals(SerialNumberOf(record), serial, StringComparison.OrdinalIgnoreCase)),
        };
        if (record is null)
        {
            // As Windows does.
            return new()
            {
                RequestId = call.RequestId,
                Disposition = CertificateStatus.PropertyEmpty,
                Message = "The requested property value is empty.",
            };
        }

        var answer = Describe(record);
        answer.Status = answer.Disposition == CertificateDisposition.Denied ? CertificateStatus.AdminDeniedRequest : 0;
        return answer;
    }

    private CertificateAnswer Describe(Record record)
    {
        var certificate = record.Disposition == CertificateDisposition.Issued ? record.Certificate : null;
        return new()
        {
            RequestId = record.Received.Id,
            Disposition = record.Disposition,

            // The issuer first: the certificates come in any order.
            Chain = certificate is null ? null : WriteChain(_certificate, certificate),
            Certificate = certificate,
            Message = record.Disposition switch
            {
                CertificateDisposition.Issued => "Issued\r\n",
                CertificateDisposition.UnderSubmission => "Taken Under Submission\r\n",
                CertificateDisposition.Revoked => "Revoked\r\n",
                _ => "Denied\r\n",
            },
        };
    }

    private byte[] Issue(Record record)
    {
        var request = record.Request!;
        var received = record.Received;
        var subject = received.Summary.OnBehalfOf is { } user ? CommonName(user)
            : request.SubjectName.Name.Length == 0 ? CommonName(received.Caller)
            : request.SubjectName;
        var issued = new CertificateRequest(subject, request.PublicKey, HashAlgorithmName.SHA256);
        var serial = new byte[5];
        serial[0] = 0x61;
        BinaryPrimitives.WriteUInt32BigEndian(serial.AsSpan(1), received.Id);
        using var certificate = issued.Create(
            _subject, X509SignatureGenerator.CreateForECDsa(_key), From, To, serial);
        return certificate.RawData;
    }

    private sealed record Record(ReceivedRequest Received, byte[] Bytes, CertificateRequest? Request)
    {
        public required uint Disposition { get; set; }

        public byte[]? Certificate { get; set; }
    }
}
