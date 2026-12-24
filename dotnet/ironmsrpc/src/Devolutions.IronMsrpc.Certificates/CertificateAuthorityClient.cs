using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>
/// <c>ICertRequestD2</c> (MS-WCCE): asks a CA for certificates and for its properties, over DCOM.
/// </summary>
public sealed class CertificateAuthorityClient : IAsyncDisposable
{
    private readonly DcomClient _dcom;
    private readonly ComObject _object;

    private CertificateAuthorityClient(DcomClient dcom, ComObject target, string authority) =>
        (_dcom, _object, Authority) = (dcom, target, authority);

    /// <summary>The name of the CA.</summary>
    public string Authority { get; private set; }

    /// <summary>Connects to a CA. The connections are encrypted, whatever level the options have.</summary>
    /// <param name="host">The server.</param>
    /// <param name="options">The account, and how to connect.</param>
    /// <param name="authority">The name of the CA; by default, the one that the server gives.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="ArgumentException">
    /// The options have no account: nothing would encrypt the connection. An
    /// <see cref="RpcConnectionOptions.Connector"/> of the caller may give one, which is not checked.
    /// </exception>
    public static async Task<CertificateAuthorityClient> ConnectAsync(
        string host,
        RpcConnectionOptions options,
        string? authority = null,
        CancellationToken cancellationToken = default)
    {
        var dcom = new DcomClient(host, RequireAccount(options));
        CertificateAuthorityClient client;
        try
        {
            var target = await dcom.ActivateAsync(
                CertificateServices.ClsidCertRequest, CertificateServices.IidCertRequest2, cancellationToken)
                .ConfigureAwait(false);
            client = new(dcom, target, authority ?? "");
        }
        catch
        {
            await dcom.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        try
        {
            if (authority is null)
            {
                var name = await client.GetCaCertAsync(CaCert.CaName, cancellationToken).ConfigureAwait(false);
                client.Authority = TransBlob.ToText(name);
            }

            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await _object.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await _dcom.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Asks for a certificate.</summary>
    public async Task<EnrollmentOutcome> SubmitAsync(
        EnrollmentRequest request, CancellationToken cancellationToken = default)
    {
        var answer = await RequestAsync(
            CertRequestOpnum.Request,
            CertificateCall.RequestNdr,
            CertificatePassageClient.CreateCall(Authority, request),
            cancellationToken).ConfigureAwait(false);
        return CertificatePassageClient.ReadOutcome("ICertRequestD::Request", answer, request);
    }

    /// <summary>
    /// What became of a request that was <see cref="EnrollmentOutcome.Pending"/>. Compare a certificate with
    /// <see cref="EnrollmentRequest.IsAnsweredBy"/> when the request is still at hand.
    /// </summary>
    public async Task<EnrollmentOutcome> RetrieveAsync(uint requestId, CancellationToken cancellationToken = default)
    {
        var answer = await RequestAsync(
            CertRequestOpnum.Request,
            CertificateCall.RequestNdr,
            CertificatePassageClient.CreateCall(Authority, requestId),
            cancellationToken).ConfigureAwait(false);
        return CertificatePassageClient.ReadOutcome("ICertRequestD::Request", answer, null);
    }

    /// <summary>What became of a certificate, by its serial number in hexadecimal digits.</summary>
    public async Task<EnrollmentOutcome> RetrieveAsync(
        string serialNumber, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serialNumber);
        var digits = serialNumber.TrimStart('0');
        if (digits.Length == 0 || !digits.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException("the serial number is not in hexadecimal digits", nameof(serialNumber));
        }

        // The CA wants whole bytes.
        digits = digits.Length % 2 == 0 ? digits : "0" + digits;
        var call = new CertificateCall { Authority = Authority, SerialNumber = digits };
        var answer = await RequestAsync(
            CertRequestOpnum.Request2, CertificateCall.Request2Ndr, call, cancellationToken).ConfigureAwait(false);
        return CertificatePassageClient.ReadOutcome("ICertRequestD2::Request2", answer, null);
    }

    /// <summary>Checks that the CA answers.</summary>
    public async Task PingAsync(CancellationToken cancellationToken = default)
    {
        var status = await _object.CallAsync(
            CertRequestOpnum.Ping2, WriteAuthority, d => d.ReadValue(U32), cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed("ICertRequestD2::Ping2", status);
    }

    /// <summary><c>GetCACert</c>, with one of the values of <see cref="CaCert"/>.</summary>
    public Task<byte[]> GetCaCertAsync(uint what, CancellationToken cancellationToken = default) => ReadBlobAsync(
        "ICertRequestD::GetCACert",
        CertRequestOpnum.GetCaCert,
        encoder =>
        {
            encoder.WriteValue(U32, what);
            WriteAuthority(encoder);
        },
        cancellationToken);

    /// <summary>A <see cref="CaProperty"/>, as the CA sends it.</summary>
    /// <param name="id">The property.</param>
    /// <param name="index">0 for one that is not indexed.</param>
    /// <param name="type">Its type.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public Task<byte[]> GetPropertyAsync(
        int id, int index, CaPropertyType type, CancellationToken cancellationToken = default) => ReadBlobAsync(
        "ICertRequestD2::GetCAProperty",
        CertRequestOpnum.GetCaProperty,
        encoder =>
        {
            WriteAuthority(encoder);
            encoder.WriteValue(I32, id);
            encoder.WriteValue(I32, index);
            encoder.WriteValue(I32, (int)type);
        },
        cancellationToken);

    public async Task<string> GetTextPropertyAsync(
        int id, int index = 0, CancellationToken cancellationToken = default) => TransBlob.ToText(
        await GetPropertyAsync(id, index, CaPropertyType.Text, cancellationToken).ConfigureAwait(false));

    public async Task<int> GetNumberPropertyAsync(
        int id, int index = 0, CancellationToken cancellationToken = default) => CaInfo.ReadNumber(
        id, await GetPropertyAsync(id, index, CaPropertyType.Number, cancellationToken).ConfigureAwait(false));

    /// <summary>The properties that the CA has.</summary>
    public async Task<IReadOnlyList<CaPropertyInfo>> GetPropertyInfosAsync(
        CancellationToken cancellationToken = default)
    {
        var (count, blob, status) = await _object.CallAsync(
            CertRequestOpnum.GetCaPropertyInfo,
            WriteAuthority,
            d => (d.ReadValue(U32), d.ReadValue(TransBlob.Ndr).Checked(), d.ReadValue(U32)),
            cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed("ICertRequestD2::GetCAPropertyInfo", status);
        return CaPropertyInfo.ReadAll(count, blob);
    }

    public async Task<CaInfo> GetInfoAsync(CancellationToken cancellationToken = default) =>
        CaInfo.Read(await GetCaCertAsync(CaCert.CaInfo, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// The templates that the CA issues. Who may enrol for them is not told here: see <see cref="CertificateTemplate"/>.
    /// </summary>
    public async Task<IReadOnlyList<IssuedTemplate>> GetTemplatesAsync(CancellationToken cancellationToken = default) =>
        IssuedTemplate.ReadAll(
            await GetTextPropertyAsync(CaProperty.Templates, 0, cancellationToken).ConfigureAwait(false));

    /// <summary>The latest signing certificate of the CA, in DER.</summary>
    public Task<byte[]> GetCertificateAsync(CancellationToken cancellationToken = default) => GetPropertyAsync(
        CaProperty.SigningCertificate, CaProperty.Latest, CaPropertyType.Binary, cancellationToken);

    /// <summary>The options, with connections that RPC encrypts.</summary>
    internal static RpcConnectionOptions RequireAccount(RpcConnectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options is { Credential: null, UseCurrentUser: false, CapturedUser: null, SecurityContextFactory: null }
            && options.Connector == new RpcConnectionOptions().Connector)
        {
            throw new ArgumentException("the calls of a CA need an account", nameof(options));
        }

        return options with { Bind = options.Bind with { AuthLevel = AuthLevel.PacketPrivacy } };
    }

    private void WriteAuthority(NdrEncoder encoder) =>
        encoder.WriteValue(Unique(WideString), CertificateCall.CheckLength(Authority));

    private Task<CertificateAnswer> RequestAsync(
        ushort opnum, NdrParameters<CertificateCall> parameters, CertificateCall call, CancellationToken cancellationToken) =>
        _object.CallAsync(
            opnum, encoder => parameters.Encode(encoder, call), CertificateAnswer.Ndr.Decode, cancellationToken);

    private async Task<byte[]> ReadBlobAsync(
        string operation, ushort opnum, Action<NdrEncoder> encode, CancellationToken cancellationToken)
    {
        var (blob, status) = await _object.CallAsync(
            opnum, encode, d => (d.ReadValue(TransBlob.Ndr).Checked(), d.ReadValue(U32)), cancellationToken)
            .ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
        return blob ?? [];
    }
}
