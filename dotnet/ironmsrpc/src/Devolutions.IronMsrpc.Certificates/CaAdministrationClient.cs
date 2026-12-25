using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>The administration of a Windows CA (MS-CSRA, <c>ICertAdminD2</c>) over DCOM.</summary>
/// <remarks>
/// The keys that a CA archives, and the backup of its database and its key, are left out: whoever has them has the secrets of
/// others.
/// </remarks>
public sealed class CaAdministrationClient : IAsyncDisposable
{
    /// <summary>How many entries to ask for at a time.</summary>
    private const uint PageSize = 256;

    /// <summary>The most entries of a list, for a server that would go on for ever.</summary>
    private const int MaximumEntries = 1 << 20;

    private readonly DcomClient _dcom;
    private readonly ComObject _object;

    private CaAdministrationClient(DcomClient dcom, ComObject target, string authority) =>
        (_dcom, _object, Authority) = (dcom, target, authority);

    /// <summary>The name of the CA.</summary>
    public string Authority { get; }

    /// <summary>Connects to a CA. The connections are encrypted, whatever level the options have.</summary>
    /// <param name="host">The server.</param>
    /// <param name="options">The account, and how to connect.</param>
    /// <param name="authority">The name of the CA; by default, the one that the server gives.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="ArgumentException">
    /// The options have no account: nothing would encrypt the connection. An
    /// <see cref="RpcConnectionOptions.Connector"/> of the caller may give one, which is not checked.
    /// </exception>
    public static async Task<CaAdministrationClient> ConnectAsync(
        string host,
        RpcConnectionOptions options,
        string? authority = null,
        CancellationToken cancellationToken = default)
    {
        options = CertificateAuthorityClient.RequireAccount(options);
        if (authority is null)
        {
            await using var requests = await CertificateAuthorityClient.ConnectAsync(
                host, options, null, cancellationToken).ConfigureAwait(false);
            authority = requests.Authority;
        }

        var dcom = new DcomClient(host, options);
        try
        {
            return new(dcom, await ActivateAsync(dcom, cancellationToken).ConfigureAwait(false), authority);
        }
        catch
        {
            await dcom.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Dispose the views first.</summary>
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

    /// <summary>Checks that the CA answers.</summary>
    public Task PingAsync(CancellationToken cancellationToken = default) =>
        ActAsync("ICertAdminD2::Ping2", CertAdminOpnum.Ping2, null, cancellationToken);

    /// <summary>Whether the caller may read the database.</summary>
    public async Task<bool> MayReadAsync(CancellationToken cancellationToken = default) => await GetNumberAsync(
        "ICertAdminD::GetServerState", CertAdminOpnum.GetServerState, cancellationToken).ConfigureAwait(false) != 0;

    /// <summary>What the caller may do.</summary>
    public async Task<CaRights> GetMyRightsAsync(CancellationToken cancellationToken = default) =>
        (CaRights)await GetNumberAsync("ICertAdminD2::GetMyRoles", CertAdminOpnum.GetMyRoles, cancellationToken)
            .ConfigureAwait(false);

    /// <summary>Who may do what.</summary>
    public async Task<CaPermissions> GetPermissionsAsync(CancellationToken cancellationToken = default) =>
        CaPermissions.Read(await GetBytesAsync(
            "ICertAdminD2::GetCASecurity", CertAdminOpnum.GetCaSecurity, null, cancellationToken).ConfigureAwait(false));

    /// <summary>The limits of officers and enrollment agents.</summary>
    public async Task<OfficerRights> GetOfficerRightsAsync(CancellationToken cancellationToken = default)
    {
        var (isEnabled, bytes) = await ReadTableAsync(
            "ICertAdminD2::GetOfficerRights", CertAdminOpnum.GetOfficerRights, null, cancellationToken)
            .ConfigureAwait(false);
        return OfficerRights.Read(isEnabled != 0, bytes);
    }

    /// <summary>What the CA writes to the event log, as a set of bits.</summary>
    public Task<uint> GetAuditFilterAsync(CancellationToken cancellationToken = default) =>
        GetNumberAsync("ICertAdminD2::GetAuditFilter", CertAdminOpnum.GetAuditFilter, cancellationToken);

    /// <summary>A <see cref="CaProperty"/>, as the CA sends it.</summary>
    /// <param name="id">The property.</param>
    /// <param name="index">0 for one that is not indexed.</param>
    /// <param name="type">Its type.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public Task<byte[]> GetPropertyAsync(
        int id, int index, CaPropertyType type, CancellationToken cancellationToken = default) => GetBytesAsync(
        "ICertAdminD2::GetCAProperty",
        CertAdminOpnum.GetCaProperty,
        encoder => WriteProperty(encoder, id, index, type),
        cancellationToken);

    public async Task<string> GetTextPropertyAsync(
        int id, int index = 0, CancellationToken cancellationToken = default) => TransBlob.ToText(
        await GetPropertyAsync(id, index, CaPropertyType.Text, cancellationToken).ConfigureAwait(false));

    public async Task<int> GetNumberPropertyAsync(
        int id, int index = 0, CancellationToken cancellationToken = default) => CaInfo.ReadNumber(
        id, await GetPropertyAsync(id, index, CaPropertyType.Number, cancellationToken).ConfigureAwait(false));

    /// <summary>The properties that the CA has.</summary>
    public async Task<IReadOnlyList<CaPropertyInfo>> GetPropertyInfosAsync(CancellationToken cancellationToken = default)
    {
        var (count, bytes) = await ReadTableAsync(
            "ICertAdminD2::GetCAPropertyInfo", CertAdminOpnum.GetCaPropertyInfo, null, cancellationToken)
            .ConfigureAwait(false);
        return CaPropertyInfo.ReadAll(count, bytes);
    }

    /// <summary>The templates that the CA issues.</summary>
    public async Task<IReadOnlyList<IssuedTemplate>> GetTemplatesAsync(CancellationToken cancellationToken = default) =>
        IssuedTemplate.ReadAll(
            await GetTextPropertyAsync(CaProperty.Templates, 0, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Has the CA issue these templates <b>and no others</b>: add to or remove from what <see cref="GetTemplatesAsync"/>
    /// gives. A CA reads the names alone, and takes no empty list.
    /// </summary>
    public Task SetTemplatesAsync(IReadOnlyCollection<IssuedTemplate> templates, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(templates);
        if (templates.Count == 0)
        {
            throw new ArgumentException("a CA does not take an empty list of templates", nameof(templates));
        }

        // Another line would be another template.
        if (templates.Any(template => template.Name.Length == 0
            || (template.Name + template.Oid).AsSpan().IndexOfAny('\n', '\0') >= 0))
        {
            throw new ArgumentException("not the name of a template", nameof(templates));
        }

        var text = string.Concat(templates.Select(template => $"{template.Name}\n{template.Oid}\n"));
        return ActAsync(
            "ICertAdminD2::SetCAProperty",
            CertAdminOpnum.SetCaProperty,
            encoder =>
            {
                WriteProperty(encoder, CaProperty.Templates, 0, CaPropertyType.Text);
                encoder.WriteValue(TransBlob.Ndr, new TransBlob(TransBlob.FromText(text)));
            },
            cancellationToken);
    }

    /// <summary>The columns of a table.</summary>
    public async Task<CaSchema> GetColumnsAsync(CaTable table, CancellationToken cancellationToken = default)
    {
        const string operation = "ICertAdminD2::EnumViewColumnTable";
        var columns = new List<CaColumn>();
        while (true)
        {
            CheckEntries(operation, columns.Count);
            uint count;
            try
            {
                (count, var bytes) = await ReadTableAsync(
                    operation,
                    CertAdminOpnum.EnumViewColumnTable,
                    encoder => WriteNumbers(encoder, (uint)table, (uint)columns.Count, PageSize),
                    cancellationToken).ConfigureAwait(false);
                columns.AddRange(CaColumn.ReadAll(count, bytes));
            }
            catch (RpcException e) when (e.Status == CaAdministrationStatus.ArithmeticOverflow && columns.Count > 0)
            {
                // There is nothing after the last column.
                count = 0;
            }

            if (count < PageSize)
            {
                return new(columns);
            }
        }
    }

    /// <summary>The numbers of the columns that the CA proposes for a view.</summary>
    public async Task<IReadOnlyList<uint>> GetDefaultColumnsAsync(
        CaDefaultColumns set, CancellationToken cancellationToken = default)
    {
        var (count, bytes) = await ReadTableAsync(
            "ICertAdminD::GetViewDefaultColumnSet",
            CertAdminOpnum.GetViewDefaultColumnSet,
            encoder => WriteNumbers(encoder, (uint)set),
            cancellationToken).ConfigureAwait(false);
        return ReadNumbers(count, bytes);
    }

    /// <summary>
    /// The rows of a query. Several views can be open at the same time, though not many: see <see cref="CaView"/>.
    /// </summary>
    public async Task<CaView> OpenViewAsync(CaViewQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Columns.Count == 0)
        {
            throw new ArgumentException("a view needs a column", nameof(query));
        }

        // An object of the CA has one view.
        return new(await ActivateAsync(_dcom, cancellationToken).ConfigureAwait(false), Authority, query);
    }

    /// <summary>The attributes of a request; none for one that does not exist.</summary>
    public Task<IReadOnlyList<CaRequestAttribute>> GetAttributesAsync(
        uint requestId, CancellationToken cancellationToken = default) => EnumerateAsync(
        requestId,
        0,
        (count, bytes) => CaRequestAttribute.ReadAll(count, bytes),
        attribute => attribute.Name,
        cancellationToken);

    /// <summary>The extensions of a certificate, and those that its request asked for.</summary>
    public Task<IReadOnlyList<CaExtension>> GetExtensionsAsync(
        uint requestId, CancellationToken cancellationToken = default) => EnumerateAsync(
        requestId,
        1,
        (count, bytes) => CaExtension.ReadAll(count, bytes),
        extension => extension.Oid,
        cancellationToken);

    /// <summary>
    /// Approves a request that waits, or one that was denied: the CA goes through it again.
    /// </summary>
    public async Task<Resubmission> ApproveAsync(uint requestId, CancellationToken cancellationToken = default)
    {
        const string operation = "ICertAdminD::ResubmitRequest";
        var (disposition, status) = await _object.CallAsync(
            CertAdminOpnum.ResubmitRequest,
            encoder =>
            {
                WriteText(encoder, Authority);
                encoder.WriteValue(U32, requestId);
            },
            d => (d.ReadValue(U32), d.ReadValue(U32)),
            cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
        return disposition switch
        {
            CertificateDisposition.Issued => Resubmission.Issued,
            CertificateDisposition.UnderSubmission => Resubmission.Waiting,
            CertificateDisposition.Denied => Resubmission.Denied,
            _ => throw new RpcException(RpcError.Status, $"{operation} failed with 0x{disposition:X8}", disposition),
        };
    }

    /// <summary>Denies a request that waits.</summary>
    public Task DenyAsync(uint requestId, CancellationToken cancellationToken = default) => ActAsync(
        "ICertAdminD::DenyRequest",
        CertAdminOpnum.DenyRequest,
        encoder => encoder.WriteValue(U32, requestId),
        cancellationToken);

    /// <summary>
    /// Revokes a certificate. The world knows it with the next CRL: see <see cref="PublishCrlsAsync"/>. Only
    /// <see cref="RevocationReason.CertificateHold"/> can be taken back.
    /// </summary>
    /// <param name="serialNumber">In hexadecimal digits.</param>
    /// <param name="reason">Why.</param>
    /// <param name="when">Since when; now by default.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public Task RevokeAsync(
        string serialNumber,
        RevocationReason reason,
        DateTimeOffset? when = null,
        CancellationToken cancellationToken = default) => Enum.IsDefined(reason)
        ? SetRevocationAsync(serialNumber, (uint)reason, when, cancellationToken)
        : throw new ArgumentOutOfRangeException(nameof(reason));

    /// <summary>Lifts the hold of a certificate, which is good again.</summary>
    public Task ReleaseFromHoldAsync(string serialNumber, CancellationToken cancellationToken = default) =>
        SetRevocationAsync(serialNumber, uint.MaxValue, null, cancellationToken);

    /// <summary>
    /// What the CA says of a serial number in hexadecimal digits, and why the certificate is revoked if it is. A certificate
    /// is good until the clock of the CA has passed the date since which it is revoked: just after a revocation, that can
    /// take a moment.
    /// </summary>
    public async Task<(CaCertificateState State, RevocationReason? Reason)> GetCertificateStateAsync(
        string serialNumber, CancellationToken cancellationToken = default)
    {
        serialNumber = NormalizeSerialNumber(serialNumber);
        var (reason, disposition, status) = await _object.CallAsync(
            CertAdminOpnum.IsValidCertificate,
            encoder =>
            {
                WriteText(encoder, Authority);
                WriteText(encoder, serialNumber);
            },
            d => (d.ReadValue(U32), d.ReadValue(U32), d.ReadValue(U32)),
            cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed("ICertAdminD::IsValidCertificate", status);
        return disposition switch
        {
            2 => (CaCertificateState.Revoked, (RevocationReason)reason),
            3 => (CaCertificateState.Valid, null),
            4 => (CaCertificateState.NeverIssued, null),
            _ => throw new WireFormatException("an unknown state of a certificate"),
        };
    }

    /// <summary>Has the CA make new CRLs and publish them, or publish those that it has once more.</summary>
    /// <param name="kinds">Which.</param>
    /// <param name="nextUpdate">Until when they are good; by default, as long as the settings of the CA say.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public Task PublishCrlsAsync(
        CrlKinds kinds = CrlKinds.Base | CrlKinds.Delta,
        DateTimeOffset? nextUpdate = null,
        CancellationToken cancellationToken = default) => ActAsync(
        "ICertAdminD2::PublishCRLs",
        CertAdminOpnum.PublishCrls,
        encoder =>
        {
            WriteTime(encoder, nextUpdate);
            encoder.WriteValue(U32, (uint)kinds);
        },
        cancellationToken);

    /// <summary>The latest base CRL, in DER.</summary>
    public Task<byte[]> GetCrlAsync(CancellationToken cancellationToken = default) =>
        GetBytesAsync("ICertAdminD::GetCRL", CertAdminOpnum.GetCrl, null, cancellationToken);

    internal static void WriteText(NdrEncoder encoder, string? text) => encoder.WriteValue(Unique(WideString), text);

    internal static void WriteNumbers(NdrEncoder encoder, params uint[] numbers)
    {
        foreach (var number in numbers)
        {
            encoder.WriteValue(U32, number);
        }
    }

    /// <summary>Reads a count and a table, or fails with the status after them.</summary>
    internal static async Task<(uint Count, byte[] Bytes)> ReadTableAsync(
        ComObject target, string operation, ushort opnum, Action<NdrEncoder> encode, CancellationToken cancellationToken)
    {
        var (count, bytes, status) = await target.CallAsync(
            opnum,
            encode,
            d => (d.ReadValue(U32), d.ReadValue(TransBlob.Ndr).Checked(), d.ReadValue(U32)),
            cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
        return (count, bytes ?? []);
    }

    private static Task<ComObject> ActivateAsync(DcomClient dcom, CancellationToken cancellationToken) =>
        dcom.ActivateAsync(
            CaAdministrationServices.ClsidCertAdmin, CaAdministrationServices.IidCertAdmin2, cancellationToken);

    private static void WriteProperty(NdrEncoder encoder, int id, int index, CaPropertyType type)
    {
        encoder.WriteValue(I32, id);
        encoder.WriteValue(I32, index);
        encoder.WriteValue(I32, (int)type);
    }

    /// <summary>Writes a <c>FILETIME</c>; 0 for the choice of the CA.</summary>
    private static void WriteTime(NdrEncoder encoder, DateTimeOffset? time)
    {
        var ticks = (ulong)(time?.ToFileTime() ?? 0);
        WriteNumbers(encoder, (uint)ticks, (uint)(ticks >> 32));
    }

    private static uint[] ReadNumbers(uint count, ReadOnlySpan<byte> bytes)
    {
        var table = new TableReader("GetViewDefaultColumnSet", bytes);
        table.CheckEntries(count, 4);
        var numbers = new uint[count];
        for (var i = 0; i < numbers.Length; i++)
        {
            numbers[i] = table.Number(i * 4);
        }

        return numbers;
    }

    /// <summary>A serial number as the database of a CA has it: whole bytes, in lower case.</summary>
    private static string NormalizeSerialNumber(string serialNumber)
    {
        ArgumentNullException.ThrowIfNull(serialNumber);
        var digits = serialNumber.TrimStart('0');
        if (digits.Length == 0 || !digits.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException("the serial number is not in hexadecimal digits", nameof(serialNumber));
        }

        return (digits.Length % 2 == 0 ? "" : "0") + digits.ToLowerInvariant();
    }

    private static void CheckEntries(string operation, int count)
    {
        if (count > MaximumEntries)
        {
            throw new WireFormatException($"{operation} did not end after {MaximumEntries} entries");
        }
    }

    private Task SetRevocationAsync(
        string serialNumber, uint reason, DateTimeOffset? when, CancellationToken cancellationToken)
    {
        serialNumber = NormalizeSerialNumber(serialNumber);
        return ActAsync(
            "ICertAdminD::RevokeCertificate",
            CertAdminOpnum.RevokeCertificate,
            encoder =>
            {
                WriteText(encoder, serialNumber);
                encoder.WriteValue(U32, reason);
                WriteTime(encoder, when ?? DateTimeOffset.UtcNow);
            },
            cancellationToken);
    }

    private async Task<IReadOnlyList<T>> EnumerateAsync<T>(
        uint requestId,
        uint flags,
        Func<uint, byte[], List<T>> read,
        Func<T, string> name,
        CancellationToken cancellationToken)
        where T : class
    {
        const string operation = "ICertAdminD::EnumAttributesOrExtensions";
        var entries = new List<T>();
        while (true)
        {
            CheckEntries(operation, entries.Count);
            uint count;
            try
            {
                (count, var bytes) = await ReadTableAsync(
                    operation,
                    CertAdminOpnum.EnumAttributesOrExtensions,
                    encoder =>
                    {
                        WriteNumbers(encoder, requestId, flags);
                        WriteText(encoder, entries.Count == 0 ? null : name(entries[^1]));
                        encoder.WriteValue(U32, PageSize);
                    },
                    cancellationToken).ConfigureAwait(false);
                entries.AddRange(read(count, bytes));
            }
            catch (RpcException e) when (e.Status == CertificateStatus.PropertyEmpty)
            {
                // As Windows says that there are none, or no more.
                count = 0;
            }

            if (count < PageSize)
            {
                return entries;
            }
        }
    }

    /// <summary>The start of every call: the name of the CA.</summary>
    private Action<NdrEncoder> WithAuthority(Action<NdrEncoder>? encode) => encoder =>
    {
        WriteText(encoder, Authority);
        encode?.Invoke(encoder);
    };

    private Task<(uint Count, byte[] Bytes)> ReadTableAsync(
        string operation, ushort opnum, Action<NdrEncoder>? encode, CancellationToken cancellationToken) =>
        ReadTableAsync(_object, operation, opnum, WithAuthority(encode), cancellationToken);

    /// <summary>A call that gives nothing but whether it succeeded.</summary>
    private async Task ActAsync(
        string operation, ushort opnum, Action<NdrEncoder>? encode, CancellationToken cancellationToken)
    {
        var status = await _object.CallAsync(
            opnum, WithAuthority(encode), d => d.ReadValue(U32), cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
    }

    private async Task<uint> GetNumberAsync(string operation, ushort opnum, CancellationToken cancellationToken)
    {
        var (value, status) = await _object.CallAsync(
            opnum, WithAuthority(null), d => (d.ReadValue(U32), d.ReadValue(U32)), cancellationToken)
            .ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
        return value;
    }

    private async Task<byte[]> GetBytesAsync(
        string operation, ushort opnum, Action<NdrEncoder>? encode, CancellationToken cancellationToken)
    {
        var (bytes, status) = await _object.CallAsync(
            opnum,
            WithAuthority(encode),
            d => (d.ReadValue(TransBlob.Ndr).Checked(), d.ReadValue(U32)),
            cancellationToken).ConfigureAwait(false);
        HResult.ThrowIfFailed(operation, status);
        return bytes ?? [];
    }
}

/// <summary>The rows of a query, page by page.</summary>
/// <remarks>
/// A CA has few sessions for all its clients, and each view takes one: dispose this as soon as it is done, and before the
/// client. A CA keeps one that is not disposed for some minutes.
/// </remarks>
public sealed class CaView : IAsyncDisposable
{
    private readonly ComObject _object;
    private readonly string _authority;
    private readonly CaViewQuery _query;
    private bool _isOpen;

    internal CaView(ComObject target, string authority, CaViewQuery query) =>
        (_object, _authority, _query) = (target, authority, query);

    /// <summary>How many rows to go over: set it to go forward or back.</summary>
    public uint Position { get; set; }

    /// <summary>The next rows. None are left when there are fewer than asked for.</summary>
    /// <param name="count">The most to get.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task<CaRowPage> ReadPageAsync(int count, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        var (fetched, bytes) = await CaAdministrationClient.ReadTableAsync(
            _object,
            _isOpen ? "ICertAdminD::EnumView" : "ICertAdminD::OpenView",
            _isOpen ? CertAdminOpnum.EnumView : CertAdminOpnum.OpenView,
            encoder =>
            {
                CaAdministrationClient.WriteText(encoder, _authority);
                if (!_isOpen)
                {
                    _query.Write(encoder);
                }

                // The rows are counted from 1.
                CaAdministrationClient.WriteNumbers(encoder, Position + 1, (uint)count);
            },
            cancellationToken).ConfigureAwait(false);
        _isOpen = true;
        if (fetched > (uint)count)
        {
            throw new WireFormatException("more rows than asked for");
        }

        Position += fetched;
        return CaRowPage.ReadAll(fetched, bytes);
    }

    /// <summary>
    /// Closes the view, and tells when the CA did not: <see cref="DisposeAsync"/>, which does the same, does not. Does
    /// nothing the second time.
    /// </summary>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            if (_isOpen)
            {
                _isOpen = false;
                var status = await _object.CallAsync(
                    CertAdminOpnum.CloseView,
                    encoder => CaAdministrationClient.WriteText(encoder, _authority),
                    d => d.ReadValue(U32),
                    cancellationToken).ConfigureAwait(false);
                HResult.ThrowIfFailed("ICertAdminD::CloseView", status);
            }
        }
        finally
        {
            await _object.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Closes the view. A failure is not told, so that it hides no earlier one.</summary>
    public async ValueTask DisposeAsync()
    {
        try
        {
            await CloseAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (
            e is RpcException or IOException or WireFormatException or ObjectDisposedException)
        {
            // The connection is gone, and the view with it; or the CA forgets the view later.
        }
    }
}
