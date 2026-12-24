using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Certificates.Server;

/// <summary>An object of the class <c>CCertRequestD</c>.</summary>
internal sealed class CertificateRequestObject(TestCertificateAuthority authority) : IDcomObject
{
    private static readonly NdrParameters<CertificateAnswer> AnswerNdr = CertificateAnswer.Ndr;

    public ValueTask CallAsync(
        RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
    {
        if (call.Interface.Uuid != CertificateServices.IidCertRequest2 && call.Opnum > CertRequestOpnum.Ping)
        {
            throw OutOfRange(call);
        }

        var isAllowed = TestCertificateAuthority.IsAllowed(call);
        switch (call.Opnum)
        {
            case CertRequestOpnum.Request or CertRequestOpnum.Request2:
                var ndr = call.Opnum == CertRequestOpnum.Request
                    ? CertificateCall.RequestNdr
                    : CertificateCall.Request2Ndr;
                var request = ndr.Decode(parameters);
                AnswerNdr.Encode(results, isAllowed
                    ? authority.Answer(call.Client!, request)
                    : new CertificateAnswer { Status = CertificateStatus.AccessDenied });
                break;
            case CertRequestOpnum.Ping or CertRequestOpnum.Ping2:
                var name = ReadName(parameters);
                results.WriteValue(U32, isAllowed ? authority.CheckName(name) : CertificateStatus.AccessDenied);
                break;
            case CertRequestOpnum.GetCaCert:
                var what = parameters.ReadValue(U32);
                name = ReadName(parameters);

                // The names are for a client that does not know them yet.
                var isName = what is CaCert.CaName or CaCert.SanitizedCaName;
                WriteBlob(results, isAllowed, isName ? authority.Name : name, () => authority.GetCaCert(what));
                break;
            case CertRequestOpnum.GetCaProperty:
                name = ReadName(parameters);
                var id = parameters.ReadValue(I32);
                var index = parameters.ReadValue(I32);
                parameters.ReadValue(I32);
                WriteBlob(results, isAllowed, name, () => authority.GetProperty(id, index));
                break;
            case CertRequestOpnum.GetCaPropertyInfo:
                name = ReadName(parameters);
                var infos = WriteInfos(out var count);
                results.WriteValue(U32, isAllowed && authority.CheckName(name) == 0 ? count : 0);
                WriteBlob(results, isAllowed, name, () => infos);
                break;
            default:
                throw OutOfRange(call);
        }

        return ValueTask.CompletedTask;
    }

    private static RpcException OutOfRange(RpcCall call) =>
        RpcException.Fault($"opnum {call.Opnum}", RpcStatus.NcaSOpRngError);

    private static string? ReadName(NdrDecoder parameters) => parameters.ReadValue(Unique(WideString));

    /// <summary>Some of the properties: a table, with the names after it.</summary>
    internal static byte[] WriteInfos(out uint count)
    {
        (int Id, CaPropertyType Type, byte Flags, string Name)[] properties =
        [
            (CaProperty.CaName, CaPropertyType.Text, 0, "CA name"),
            (CaProperty.SigningCertificate, CaPropertyType.Binary, 1, "CA cert"),
            (CaProperty.Templates, CaPropertyType.Text, 0, "Templates"),
        ];
        count = (uint)properties.Length;
        var table = new List<byte>();
        var names = new List<byte>();
        foreach (var (id, type, flags, name) in properties)
        {
            table.AddRange(BitConverter.GetBytes(id));
            table.AddRange([(byte)type, 0, flags, 0]);
            table.AddRange(BitConverter.GetBytes((properties.Length * 12) + names.Count));
            names.AddRange(TransBlob.FromText(name));
        }

        return [.. table, .. names];
    }

    private void WriteBlob(NdrEncoder results, bool isAllowed, string? name, Func<byte[]> read)
    {
        var status = isAllowed ? authority.CheckName(name) : CertificateStatus.AccessDenied;
        byte[]? blob = null;
        try
        {
            blob = status == 0 ? read() : null;
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            status = e.Status;
        }

        results.WriteValue(TransBlob.Ndr, new TransBlob(blob));
        results.WriteValue(U32, status);
    }
}
