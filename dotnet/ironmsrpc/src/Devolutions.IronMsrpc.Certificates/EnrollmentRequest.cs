using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>What to ask a CA for. The private key signs in <see cref="Sign(RSA)"/>, and is kept nowhere.</summary>
public sealed class EnrollmentRequestBuilder
{
    private readonly List<X509Extension> _extensions = [];
    private readonly List<KeyValuePair<string, string>> _attributes = [];
    private readonly SubjectAlternativeNameBuilder _names = new();
    private X500DistinguishedName _subject = new("");
    private bool _hasNames;

    /// <summary>A request to a stand-alone CA, which has no templates.</summary>
    public EnrollmentRequestBuilder()
    {
    }

    /// <summary>
    /// A request for a certificate of <paramref name="template"/>: the <c>cn</c> of the template, such as <c>WebServer</c>,
    /// not its display name.
    /// </summary>
    /// <remarks>
    /// Without a subject or other names, as for the templates whose names the CA takes from the directory.
    /// </remarks>
    public EnrollmentRequestBuilder(string template) => AddAttribute(RequestSummary.Template, template);

    /// <summary>
    /// Sets the subject. A CA uses it, and the alternative names, only if the template lets the request choose them:
    /// <see cref="CertificateTemplate.SubjectInRequest"/>.
    /// </summary>
    public EnrollmentRequestBuilder SetSubject(X500DistinguishedName subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        _subject = subject;
        return this;
    }

    public EnrollmentRequestBuilder AddDnsName(string name)
    {
        _names.AddDnsName(name);
        _hasNames = true;
        return this;
    }

    public EnrollmentRequestBuilder AddIpAddress(IPAddress address)
    {
        _names.AddIpAddress(address);
        _hasNames = true;
        return this;
    }

    /// <summary>Adds the name of a user, <c>user@domain</c>.</summary>
    public EnrollmentRequestBuilder AddUserPrincipalName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        _names.AddUserPrincipalName(name);
        _hasNames = true;
        return this;
    }

    /// <summary>Adds an extension. That of the alternative names comes from the methods above.</summary>
    public EnrollmentRequestBuilder AddExtension(X509Extension extension)
    {
        ArgumentNullException.ThrowIfNull(extension);
        if (extension.Oid?.Value == Oids.SubjectAlternativeName)
        {
            throw new ArgumentException("the alternative names have methods", nameof(extension));
        }

        _extensions.Add(extension);
        return this;
    }

    /// <summary>
    /// Adds an attribute that goes next to the request (MS-WCCE 2.2.2.7.10), such as <c>rmd</c> with the name of the computer.
    /// </summary>
    public EnrollmentRequestBuilder AddAttribute(string name, string value)
    {
        EnrollmentRequest.CheckAttribute(name, value);
        if (name.Equals(RequestSummary.RequesterName, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("the requester is set by OnBehalfOf", nameof(name));
        }

        if (_attributes.Exists(known => known.Key.Equals(name, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("the attribute is there already", nameof(name));
        }

        _attributes.Add(new(name, value));
        return this;
    }

    /// <summary>Makes the PKCS #10 for the public key of <paramref name="key"/>, signed by it.</summary>
    public EnrollmentRequest Sign(RSA key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Sign(new CertificateRequest(_subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    /// <summary>
    /// Makes the PKCS #10 for the public key of <paramref name="key"/>, signed by it. The curve is P-256, P-384 or P-521.
    /// </summary>
    public EnrollmentRequest Sign(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Sign(new CertificateRequest(_subject, key, EnrollmentRequest.HashFor(key)));
    }

    private EnrollmentRequest Sign(CertificateRequest request)
    {
        foreach (var extension in _extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        if (_hasNames)
        {
            request.CertificateExtensions.Add(_names.Build());
        }

        return new(RequestFormat.Pkcs10, request.CreateSigningRequest(), [.. _attributes]);
    }
}

/// <summary>
/// A request ready to be sent to a CA. It has no private key, and its text leaves out what it has.
/// </summary>
public sealed class EnrollmentRequest
{
    private readonly byte[] _bytes;
    private readonly byte[] _key;
    private readonly KeyValuePair<string, string>[] _attributes;

    internal EnrollmentRequest(RequestFormat format, byte[] bytes, KeyValuePair<string, string>[] attributes)
        : this(format, bytes, Pkcs10Fields.Read(bytes).Key, attributes)
    {
    }

    private EnrollmentRequest(
        RequestFormat format, byte[] bytes, byte[] key, KeyValuePair<string, string>[] attributes)
    {
        Format = format;
        _bytes = bytes;
        _key = key;
        _attributes = attributes;
    }

    public RequestFormat Format { get; }

    /// <summary>The attributes next to the request, one on each line. Do not log them: one can be a password.</summary>
    public string Attributes => string.Join('\n', _attributes.Select(pair => $"{pair.Key}:{pair.Value}"));

    /// <summary>The format, for the CA.</summary>
    public uint Flags => Format == RequestFormat.Cms ? RequestFlags.Cms : RequestFlags.Pkcs10;

    /// <summary>
    /// A PKCS #10 made elsewhere, such as one whose key does not leave its device, or has another algorithm.
    /// </summary>
    /// <param name="pkcs10">In DER.</param>
    /// <param name="template">The <c>cn</c> of the template, if the request does not name it.</param>
    /// <exception cref="ArgumentException">The bytes are not a PKCS #10.</exception>
    public static EnrollmentRequest FromPkcs10(byte[] pkcs10, string? template = null)
    {
        ArgumentNullException.ThrowIfNull(pkcs10);
        KeyValuePair<string, string>[] attributes = [];
        if (template is not null)
        {
            CheckAttribute(RequestSummary.Template, template);
            attributes = [new(RequestSummary.Template, template)];
        }

        try
        {
            return new(RequestFormat.Pkcs10, [.. pkcs10], attributes);
        }
        catch (AsnContentException e)
        {
            throw new ArgumentException("the bytes are not a PKCS #10", nameof(pkcs10), e);
        }
    }

    /// <summary>
    /// The same request <b>for another user</b>, <c>DOMAIN\user</c>: the certificate that the CA issues lets its owner act as
    /// that user.
    /// </summary>
    /// <param name="user"><c>DOMAIN\user</c>.</param>
    /// <param name="agent">
    /// The certificate of an enrollment agent (usage 1.3.6.1.4.1.311.20.2.1), with its private key. The template must also let
    /// agents do it.
    /// </param>
    public EnrollmentRequest OnBehalfOf(string user, X509Certificate2 agent)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(agent);
        if (Format != RequestFormat.Pkcs10)
        {
            throw new InvalidOperationException("the request is on behalf of someone already");
        }

        CheckAttribute(RequestSummary.RequesterName, user);
        if (user.Split('\\') is not [{ Length: > 0 }, { Length: > 0 }])
        {
            throw new ArgumentException(@"the user is not DOMAIN\user", nameof(user));
        }

        return new(RequestFormat.Cms, SignFor(user, agent), _key, _attributes);
    }

    /// <summary>The bytes for the CA.</summary>
    public byte[] ToArray() => [.. _bytes];

    /// <summary>Whether <paramref name="certificate"/>, in DER, is for the key of this request.</summary>
    public bool IsAnsweredBy(byte[] certificate) =>
        CertificateFields.Read(certificate) is { } fields && fields.Key.AsSpan().SequenceEqual(_key);

    public override string ToString() =>
        $"{Format}, {_bytes.Length} bytes, {string.Join(", ", _attributes.Select(pair => pair.Key))}";

    /// <summary>
    /// A CA reads the attributes as lines of <c>name:value</c>, and removes blanks around both, and blanks and minus signs in
    /// the name: refuses what would be read as something else.
    /// </summary>
    internal static void CheckAttribute(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        if (!IsPlain(name) || name.AsSpan().IndexOfAny(':', ' ', '-') >= 0)
        {
            throw new ArgumentException("invalid name of an attribute", nameof(name));
        }

        if (!IsPlain(value) || value.Trim() != value)
        {
            throw new ArgumentException("invalid value of an attribute", nameof(value));
        }

        static bool IsPlain(string text) => !string.IsNullOrWhiteSpace(text) && !text.Any(char.IsControl);
    }

    internal static HashAlgorithmName HashFor(ECDsa key) => key.KeySize switch
    {
        256 => HashAlgorithmName.SHA256,
        384 => HashAlgorithmName.SHA384,
        521 => HashAlgorithmName.SHA512,
        _ => throw new ArgumentException("the curve is not P-256, P-384 or P-521", nameof(key)),
    };

    /// <summary>The CMS of MS-WCCE 3.1.1.4.3.3.2.</summary>
    private byte[] SignFor(string user, X509Certificate2 agent)
    {
        using var rsa = agent.GetRSAPrivateKey();
        using var ecdsa = agent.GetECDsaPrivateKey();
        var hash = rsa is not null ? HashAlgorithmName.SHA256
            : ecdsa is not null ? HashFor(ecdsa)
            : throw new ArgumentException("the certificate of the agent has no private key that signs", nameof(agent));
        var (digestId, signatureId) = hash.Name switch
        {
            "SHA384" => (Oids.Sha384, Oids.EcdsaSha384),
            "SHA512" => (Oids.Sha512, Oids.EcdsaSha512),
            _ => (Oids.Sha256, Oids.EcdsaSha256),
        };
        var signer = CertificateFields.Read(agent.RawData)
            ?? throw new ArgumentException("the certificate of the agent is malformed", nameof(agent));

        using var digest = IncrementalHash.CreateHash(hash);
        digest.AppendData(_bytes);
        var signed = WriteAttributes(user, digest.GetHashAndReset());
        var signature = rsa is not null
            ? rsa.SignData(signed, hash, RSASignaturePadding.Pkcs1)
            : ecdsa!.SignData(signed, hash, DSASignatureFormat.Rfc3279DerSequence);

        // What is signed has the tag of a set, and what is sent that of the field: [0].
        byte[] sent = [0xA0, .. signed.AsSpan(1)];

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(Oids.SignedData);
            using (writer.PushSequence(Der.Context(0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                    Der.WriteAlgorithm(writer, digestId, hasNull: true);
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(Oids.Data);
                    using (writer.PushSequence(Der.Context(0)))
                    {
                        writer.WriteOctetString(_bytes);
                    }
                }

                using (writer.PushSetOf(Der.Context(0)))
                {
                    writer.WriteEncodedValue(agent.RawData);
                }

                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    using (writer.PushSequence())
                    {
                        writer.WriteEncodedValue(signer.Issuer);
                        writer.WriteEncodedValue(signer.Serial);
                    }

                    Der.WriteAlgorithm(writer, digestId, hasNull: true);
                    writer.WriteEncodedValue(sent);
                    Der.WriteAlgorithm(writer, rsa is not null ? Oids.RsaEncryption : signatureId, rsa is not null);
                    writer.WriteOctetString(signature);
                }
            }
        }

        return writer.Encode();
    }

    private static byte[] WriteAttributes(string user, byte[] digest)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSetOf())
        {
            Write(Oids.ContentType, () => writer.WriteObjectIdentifier(Oids.Data));
            Write(Oids.MessageDigest, () => writer.WriteOctetString(digest));
            Write(Oids.NameValuePair, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteCharacterString(UniversalTagNumber.BMPString, RequestSummary.RequesterName);
                    writer.WriteCharacterString(UniversalTagNumber.BMPString, user);
                }
            });
        }

        return writer.Encode();

        void Write(string id, Action value)
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(id);
                using (writer.PushSetOf())
                {
                    value();
                }
            }
        }
    }
}
