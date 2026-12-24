using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates.Server;

/// <summary>A CRL that an administrator had the CA publish.</summary>
/// <param name="Kinds">Which.</param>
/// <param name="NextUpdate">Null for the settings of the CA.</param>
public sealed record CrlPublication(CrlKinds Kinds, DateTimeOffset? NextUpdate);

/// <summary>The administration of a <see cref="TestCertificateAuthority"/> (<c>ICertAdminD2</c>), for tests.</summary>
/// <remarks>
/// A request that a client sent to the CA shows here, and what is decided here is what the client gets. Nobody may do anything
/// before <see cref="SetRights"/>.
/// </remarks>
public sealed class TestCaAdministration(TestCertificateAuthority authority)
{
    private const uint ReleaseFromHold = uint.MaxValue;
    private const uint FirstColumn = 0x1000;

    /// <summary>The columns of the requests. A real CA has many more.</summary>
    private static readonly (string Name, CaValueType Type)[] Columns =
    [
        (CaColumnName.RequestId, CaValueType.Integer),
        (CaColumnName.RawRequest, CaValueType.Binary),
        (CaColumnName.Disposition, CaValueType.Integer),
        (CaColumnName.DispositionMessage, CaValueType.Text),
        (CaColumnName.StatusCode, CaValueType.Integer),
        (CaColumnName.RevokedWhen, CaValueType.Date),
        (CaColumnName.RevokedEffectiveWhen, CaValueType.Date),
        (CaColumnName.RevokedReason, CaValueType.Integer),
        (CaColumnName.RequesterName, CaValueType.Text),
        (CaColumnName.CallerName, CaValueType.Text),
        (CaColumnName.RawCertificate, CaValueType.Binary),
        (CaColumnName.CertificateTemplate, CaValueType.Text),
        (CaColumnName.SerialNumber, CaValueType.Text),
        (CaColumnName.CommonName, CaValueType.Text),
    ];

    private readonly object _lock = new();
    private readonly Dictionary<string, CaRights> _rights = [];
    private readonly Dictionary<uint, (uint Reason, DateTimeOffset When)> _revocations = [];
    private readonly List<CrlPublication> _publications = [];

    /// <summary>What <c>GetCRL</c> gives: the CA makes no CRL itself.</summary>
    public byte[] Crl { get; set; } = [];

    /// <summary>The permissions that the CA shows. What an account may do is separate: see <see cref="SetRights"/>.</summary>
    public CaPermissions Permissions { get; set; } = new([]);

    public IReadOnlyList<CrlPublication> Publications
    {
        get
        {
            lock (_lock)
            {
                return [.. _publications];
            }
        }
    }

    internal TestCertificateAuthority Authority => authority;

    /// <summary>What an account, <c>DOMAIN\user</c>, may do.</summary>
    public TestCaAdministration SetRights(string account, CaRights rights)
    {
        lock (_lock)
        {
            _rights[account] = rights;
            return this;
        }
    }

    /// <summary>A DCOM server that has the CA for its clients, and its administration.</summary>
    public DcomServer CreateDcomServer() => authority.CreateDcomServer().Add(new DcomClass(
        CaAdministrationServices.ClsidCertAdmin,
        [CaAdministrationServices.IidCertAdmin, CaAdministrationServices.IidCertAdmin2],
        () => new CaAdministrationObject(this)));

    internal static List<CaColumn> GetColumns() => [.. Columns.Select((column, i) => new CaColumn(
        FirstColumn + (uint)i,
        column.Type,
        i == 0,
        4096,
        column.Name,
        column.Name.Replace("Request.", "", StringComparison.Ordinal)))];

    internal CaRights RightsOf(RpcCall call)
    {
        lock (_lock)
        {
            return TestCertificateAuthority.IsAllowed(call) ? _rights.GetValueOrDefault(call.Client!) : CaRights.None;
        }
    }

    internal void Check(RpcCall call, string? name, CaRights needed)
    {
        if ((RightsOf(call) & needed) != needed)
        {
            throw TestCertificateAuthority.Error(CertificateStatus.AccessDenied);
        }

        if (!authority.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
        {
            throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
        }
    }

    internal RequestRecord? Find(uint requestId) =>
        authority.Records.FirstOrDefault(state => state.Received.Id == requestId);

    /// <summary>The disposition of a request that is approved.</summary>
    internal uint Approve(uint requestId) => Find(requestId) is null ? CertificateStatus.PropertyEmpty
        : authority.Approve(requestId) ? CertificateDisposition.Issued
        : CaAdministrationStatus.BadRequestStatus;

    internal void Deny(uint requestId)
    {
        if (!authority.Deny(requestId))
        {
            throw TestCertificateAuthority.Error(Find(requestId) is null
                ? CertificateStatus.PropertyEmpty
                : CaAdministrationStatus.BadRequestStatus);
        }
    }

    internal void Revoke(string? serialNumber, uint reason, DateTimeOffset when)
    {
        var state = FindSerialNumber(serialNumber)
            ?? throw TestCertificateAuthority.Error(CertificateStatus.PropertyEmpty);
        const uint hold = (uint)RevocationReason.CertificateHold;
        var id = state.Received.Id;
        lock (_lock)
        {
            var isRevoked = _revocations.TryGetValue(id, out var before);
            var isHeld = isRevoked && before.Reason == hold;
            if (reason == ReleaseFromHold ? !isHeld : reason == hold && isRevoked && !isHeld)
            {
                throw TestCertificateAuthority.Error(CaAdministrationStatus.InvalidData);
            }

            if (reason == ReleaseFromHold)
            {
                authority.Restore(id);
                _revocations.Remove(id);
            }
            else if (Enum.IsDefined((RevocationReason)reason))
            {
                authority.Revoke(id);
                _revocations[id] = (reason, when);
            }
            else
            {
                throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
            }
        }
    }

    /// <summary>The reason and the disposition of <c>IsValidCertificate</c>.</summary>
    internal (uint Reason, uint Disposition) GetCertificateState(string? serialNumber)
    {
        if (FindSerialNumber(serialNumber) is not { } state)
        {
            return (0, 4);
        }

        lock (_lock)
        {
            return _revocations.TryGetValue(state.Received.Id, out var revocation)
                && revocation.When <= DateTimeOffset.UtcNow
                    ? (revocation.Reason, 2u)
                    : (0u, 3u);
        }
    }

    internal void Publish(CrlPublication publication)
    {
        lock (_lock)
        {
            _publications.Add(publication);
        }
    }

    internal void SetTemplates(string text)
    {
        var names = IssuedTemplate.ReadAll(text).Select(template => template.Name).ToArray();
        if (names.Length == 0 || !authority.KeepTemplates(names))
        {
            throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
        }
    }

    /// <summary>The rows of a view, all of them.</summary>
    internal List<CaRow> Select(CaViewQuery query)
    {
        var columns = query.Columns.Select(ColumnAt).ToArray();
        IEnumerable<RequestRecord> states = authority.Records;
        foreach (var restriction in query.Restrictions)
        {
            var (name, type) = ColumnAt(restriction.Column);
            var value = CaValue.Read(type, restriction.Value);
            states = states.Where(state => ValueOf(state, name) is { } own && Holds(Compare(own, value), restriction.Operator));
        }

        var sorted = query.Restrictions.Where(restriction => restriction.Sort != CaSortOrder.None).ToArray();
        if (sorted.Length > 1)
        {
            throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
        }

        foreach (var restriction in sorted)
        {
            var name = ColumnAt(restriction.Column).Name;
            var order = Comparer<object?>.Create((a, b) => Compare(a!, b!));
            states = restriction.Sort == CaSortOrder.Ascending
                ? states.OrderBy(state => ValueOf(state, name), order)
                : states.OrderByDescending(state => ValueOf(state, name), order);
        }

        return [.. states.Select(state => new CaRow(state.Received.Id, [.. columns.Select((column, i) =>
            new CaCell(query.Columns[i], column.Type, ValueOf(state, column.Name)))]))];
    }

    private static (string Name, CaValueType Type) ColumnAt(uint index) => index - FirstColumn < Columns.Length
        ? Columns[index - FirstColumn]
        : throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);

    /// <summary>The order of two values of one type.</summary>
    private static int Compare(object a, object b) => (a, b) switch
    {
        (string first, string second) => string.Compare(first, second, StringComparison.OrdinalIgnoreCase),
        (byte[] first, byte[] second) => first.AsSpan().SequenceCompareTo(second),
        _ => Comparer<object>.Default.Compare(a, b),
    };

    private static bool Holds(int order, CaSeekOperator comparison) => comparison switch
    {
        CaSeekOperator.Equal => order == 0,
        CaSeekOperator.Less => order < 0,
        CaSeekOperator.LessOrEqual => order <= 0,
        CaSeekOperator.GreaterOrEqual => order >= 0,
        _ => order > 0,
    };

    /// <summary>Case matters, as on Windows.</summary>
    private RequestRecord? FindSerialNumber(string? serialNumber) =>
        serialNumber is null ? null : authority.Records.FirstOrDefault(state => state.SerialNumber == serialNumber);

    private object? ValueOf(RequestRecord state, string column)
    {
        (uint Reason, DateTimeOffset When)? revocation;
        lock (_lock)
        {
            revocation = _revocations.TryGetValue(state.Received.Id, out var found) ? found : null;
        }

        var received = state.Received;
        return column switch
        {
            CaColumnName.RequestId => received.Id,
            CaColumnName.RawRequest => state.Request,
            CaColumnName.Disposition => state.Disposition switch
            {
                CertificateDisposition.Issued => CaRequestDisposition.Issued,
                CertificateDisposition.UnderSubmission => CaRequestDisposition.Waiting,
                CertificateDisposition.Revoked => CaRequestDisposition.Revoked,
                CertificateDisposition.Denied => CaRequestDisposition.Denied,
                _ => CaRequestDisposition.Failed,
            },
            CaColumnName.DispositionMessage => state.Disposition switch
            {
                CertificateDisposition.Issued => "Issued",
                CertificateDisposition.UnderSubmission => "Taken Under Submission",
                CertificateDisposition.Revoked => "Revoked",
                _ => "Denied",
            },
            CaColumnName.StatusCode => state.Disposition > 0xFFFF ? state.Disposition : 0u,
            CaColumnName.RevokedWhen or CaColumnName.RevokedEffectiveWhen => revocation?.When,
            CaColumnName.RevokedReason => revocation?.Reason,
            CaColumnName.RequesterName => received.Summary.OnBehalfOf ?? received.Caller,
            CaColumnName.CallerName => received.Caller,
            CaColumnName.RawCertificate => state.Certificate,
            CaColumnName.CertificateTemplate => received.Summary.Templates.FirstOrDefault(),
            CaColumnName.SerialNumber => state.SerialNumber,
            CaColumnName.CommonName => state.Certificate is null ? null : received.Caller,
            _ => null,
        };
    }
}

/// <summary>An object of the class <c>CCertAdminD</c>, which has one view.</summary>
internal sealed class CaAdministrationObject(TestCaAdministration administration) : IDcomObject
{
    private readonly object _lock = new();
    private List<CaRow>? _view;

    public ValueTask CallAsync(
        RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
    {
        // The last operation of ICertAdminD.
        const ushort last = 30;
        if (call.Interface.Uuid != CaAdministrationServices.IidCertAdmin2 && call.Opnum > last)
        {
            throw OutOfRange(call);
        }

        var name = parameters.ReadValue(Unique(WideString));
        switch (call.Opnum)
        {
            case CertAdminOpnum.Ping or CertAdminOpnum.Ping2:
                Act(CaRights.Read, () => { });
                break;
            case CertAdminOpnum.GetServerState:
                // Everyone may ask.
                Numbers(CaRights.None, 1, () => [administration.RightsOf(call).HasFlag(CaRights.Read) ? 1u : 0]);
                break;
            case CertAdminOpnum.GetMyRoles:
                Numbers(CaRights.None, 1, () => [(uint)administration.RightsOf(call)]);
                break;
            case CertAdminOpnum.GetAuditFilter:
                Numbers(CaRights.Read, 1, () => [0x7F]);
                break;
            case CertAdminOpnum.GetCaSecurity:
                Blob(() => administration.Permissions.Write());
                break;
            case CertAdminOpnum.GetOfficerRights:
                Table(() => (0, new byte[4]));
                break;
            case CertAdminOpnum.GetCrl:
                Blob(() => administration.Crl);
                break;
            case CertAdminOpnum.GetCaProperty:
                var (id, index) = ReadProperty();
                Blob(() => administration.Authority.GetProperty(id, index));
                break;
            case CertAdminOpnum.GetCaPropertyInfo:
                Table(() =>
                {
                    var infos = CertificateRequestObject.WriteInfos(out var count);
                    return ((int)count, infos);
                });
                break;
            case CertAdminOpnum.SetCaProperty:
                (id, index) = ReadProperty();
                var value = parameters.ReadValue(TransBlob.Ndr).Checked() ?? [];
                Act(CaRights.Administrator, () =>
                {
                    if ((id, index) != (CaProperty.Templates, 0))
                    {
                        throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
                    }

                    administration.SetTemplates(TransBlob.ToText(value));
                });
                break;
            case CertAdminOpnum.EnumViewColumn or CertAdminOpnum.EnumViewColumnTable:
                var table = call.Opnum == CertAdminOpnum.EnumViewColumn ? 0 : ReadNumber();
                var (start, length) = (ReadNumber(), ReadNumber());
                Table(() =>
                {
                    var columns = table == 0
                        ? Window(TestCaAdministration.GetColumns(), start, length)
                        : throw TestCertificateAuthority.Error(CertificateStatus.InvalidArgument);
                    return columns.Count > 0
                        ? (columns.Count, CaColumn.WriteAll(columns))
                        : throw TestCertificateAuthority.Error(CaAdministrationStatus.ArithmeticOverflow);
                });
                break;
            case CertAdminOpnum.GetViewDefaultColumnSet:
                ReadNumber();
                Table(() => (3, TableWriter.Numbers(0x1000, 0x1002, 0x1008)));
                break;
            case CertAdminOpnum.EnumAttributesOrExtensions:
                var (requestId, flags) = (ReadNumber(), ReadNumber());
                var after = parameters.ReadValue(Unique(WideString));
                Table(() =>
                {
                    var state = administration.Find(requestId)
                        ?? throw TestCertificateAuthority.Error(CertificateStatus.PropertyEmpty);

                    // The CA has no extensions to show.
                    var attributes = flags != 0 || after is not null
                        ? []
                        : state.Received.Summary.Templates
                            .Select(template => new CaRequestAttribute("CertificateTemplate", template)).ToList();
                    return (attributes.Count, CaRequestAttribute.WriteAll(attributes));
                });
                break;
            case CertAdminOpnum.OpenView:
                var query = CaViewQuery.Read(parameters);
                (start, length) = (ReadNumber(), ReadNumber());
                Table(() =>
                {
                    lock (_lock)
                    {
                        // ERROR_UNEXPECTED_ERROR
                        _view = _view is null
                            ? administration.Select(query)
                            : throw TestCertificateAuthority.Error(0x8000_FFFF);
                    }

                    return ReadRows(start, length);
                });
                break;
            case CertAdminOpnum.EnumView:
                (start, length) = (ReadNumber(), ReadNumber());
                Table(() => ReadRows(start, length));
                break;
            case CertAdminOpnum.CloseView:
                Act(CaRights.Read, () =>
                {
                    lock (_lock)
                    {
                        _ = _view ?? throw TestCertificateAuthority.Error(CaAdministrationStatus.InvalidHandle);
                        _view = null;
                    }
                });
                break;
            case CertAdminOpnum.ResubmitRequest:
                requestId = ReadNumber();
                Numbers(CaRights.Officer, 1, () => [administration.Approve(requestId)]);
                break;
            case CertAdminOpnum.DenyRequest:
                requestId = ReadNumber();
                Act(CaRights.Officer, () => administration.Deny(requestId));
                break;
            case CertAdminOpnum.IsValidCertificate:
                var serialNumber = parameters.ReadValue(Unique(WideString));
                Numbers(CaRights.Read, 2, () =>
                {
                    var (reason, disposition) = administration.GetCertificateState(serialNumber);
                    return [reason, disposition];
                });
                break;
            case CertAdminOpnum.RevokeCertificate:
                serialNumber = parameters.ReadValue(Unique(WideString));
                var why = ReadNumber();
                var when = ReadTime();
                Act(CaRights.Officer, () => administration.Revoke(serialNumber, why, when ?? DateTimeOffset.UtcNow));
                break;
            case CertAdminOpnum.PublishCrls:
                var nextUpdate = ReadTime();
                var kinds = (CrlKinds)ReadNumber();
                Act(CaRights.Administrator, () => administration.Publish(new(kinds, nextUpdate)));
                break;
            default:
                throw OutOfRange(call);
        }

        return ValueTask.CompletedTask;

        uint ReadNumber() => parameters.ReadValue(U32);

        DateTimeOffset? ReadTime()
        {
            var (low, high) = (ReadNumber(), ReadNumber());
            return (low, high) == (0, 0)
                ? null
                : (DateTimeOffset)CaValue.Read(CaValueType.Date, TableWriter.Numbers(low, high));
        }

        (int Id, int Index) ReadProperty()
        {
            var property = (parameters.ReadValue(I32), parameters.ReadValue(I32));
            parameters.ReadValue(I32);
            return property;
        }

        // Runs an operation of someone who may, and gives its status.
        uint Run(CaRights needed, Action run)
        {
            try
            {
                administration.Check(call, name, needed);
                run();
                return 0;
            }
            catch (RpcException e) when (e.Error == RpcError.Status)
            {
                return e.Status;
            }
            catch (WireFormatException)
            {
                return CertificateStatus.InvalidArgument;
            }
        }

        void Act(CaRights needed, Action run) => results.WriteValue(U32, Run(needed, run));

        void Numbers(CaRights needed, int count, Func<uint[]> read)
        {
            var numbers = new uint[count];
            var status = Run(needed, () => numbers = read());
            foreach (var number in (uint[])[.. numbers, status])
            {
                results.WriteValue(U32, number);
            }
        }

        void Blob(Func<byte[]> read)
        {
            byte[]? bytes = null;
            var status = Run(CaRights.Read, () => bytes = read());
            results.WriteValue(TransBlob.Ndr, new TransBlob(bytes));
            results.WriteValue(U32, status);
        }

        void Table(Func<(int Count, byte[] Bytes)> read)
        {
            (int Count, byte[]? Bytes) table = default;
            var status = Run(CaRights.Read, () => table = read());
            results.WriteValue(U32, (uint)table.Count);
            results.WriteValue(TransBlob.Ndr, new TransBlob(table.Bytes));
            results.WriteValue(U32, status);
        }
    }

    private static RpcException OutOfRange(RpcCall call) =>
        RpcException.Fault($"opnum {call.Opnum}", RpcStatus.NcaSOpRngError);

    /// <summary>The entries that a client asks for by the number of the first and how many.</summary>
    private static List<T> Window<T>(List<T> entries, uint start, uint count)
    {
        var from = (int)Math.Min(start, (uint)entries.Count);
        return entries.GetRange(from, (int)Math.Min(count, (uint)(entries.Count - from)));
    }

    private (int Count, byte[] Bytes) ReadRows(uint start, uint count)
    {
        lock (_lock)
        {
            var all = _view ?? throw TestCertificateAuthority.Error(CaAdministrationStatus.InvalidHandle);
            var rows = Window(all, Math.Max(start, 1) - 1, count);
            var page = new CaRowPage(rows, rows.Count < count ? (uint)all.Count : null);
            return (rows.Count, page.Write());
        }
    }
}
