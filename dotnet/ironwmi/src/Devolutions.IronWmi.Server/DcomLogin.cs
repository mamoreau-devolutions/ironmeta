using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Server;

/// <summary><c>IWbemLevel1Login</c>, with <c>IWbemLoginClientID</c> and <c>IWbemLoginHelper</c>.</summary>
internal sealed class LoginObject(DcomContext context) : WmiDcomObject
{
    /// <summary>
    /// <c>//server/root/cimv2</c>, <c>\\.\root\cimv2</c> and <c>root\cimv2</c> are the namespace <c>root/cimv2</c>.
    /// </summary>
    internal static string LoginNamespace(string ns)
    {
        ns = ns.Replace('\\', '/');
        if (ns.StartsWith("//", StringComparison.Ordinal))
        {
            var end = ns.IndexOf('/', 2);
            ns = end < 0 ? "" : ns[end..];
        }

        return Repository.Normalize(ns);
    }

    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) => new(Respond(iid, opnum, stub));

    private byte[] Respond(Guid iid, ushort opnum, ReadOnlyMemory<byte> stub)
    {
        if (iid == WmiId.IidWbemLoginClientId && opnum == LoginOpnum.SetClientInfo)
        {
            var info = SetClientInfoRequest.Decode(stub, out _);
            return Status(context.AddClient(info.Machine, info.ProcessId));
        }

        if (iid == WmiId.IidWbemLoginHelper && opnum == LoginOpnum.SetEvent)
        {
            return Status(WbemStatus.NoError);
        }

        if (iid != WmiId.IidWbemLevel1Login)
        {
            throw OutOfRange(opnum);
        }

        switch (opnum)
        {
            case Level1LoginOpnum.EstablishPosition:
                // LocaleVersion 1: a login ignores a locale that the server does not know.
                return Orpc.EncodeResponse(e =>
                {
                    e.WriteUInt32(1);
                    e.WriteUInt32(WbemStatus.NoError.Value);
                });

            case Level1LoginOpnum.RequestChallenge:
                // A nonce of 16 octets: the maximum count, the offset, the actual count, and the octets.
                return Orpc.EncodeResponse(e =>
                {
                    e.WriteUInt32(16);
                    e.WriteUInt32(0);
                    e.WriteUInt32(16);
                    e.WriteBytes(new byte[16]);
                    e.WriteUInt32(WbemStatus.NotSupported.Value);
                });

            case Level1LoginOpnum.WbemLogin:
                return new InterfaceResponse(null, WbemStatus.NotSupported).Encode();

            case Level1LoginOpnum.NtlmLogin:
                var ns = LoginNamespace(NtlmLoginRequest.Decode(stub, out _).Namespace ?? "");
                return context.Repository.HasNamespace(ns)
                    ? new InterfaceResponse(context.ExportServices(ns), WbemStatus.NoError).Encode()
                    : new InterfaceResponse(null, WbemStatus.InvalidNamespace).Encode();

            default:
                throw OutOfRange(opnum);
        }
    }
}

/// <summary>
/// <c>IWbemBackupRestore</c> and <c>IWbemBackupRestoreEx</c>. The backups are kept in memory, by file name.
/// </summary>
internal sealed class BackupRestoreObject(DcomContext context) : WmiDcomObject
{
    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) => new(Status(Respond(iid, opnum, stub)));

    private WbemStatus Respond(Guid iid, ushort opnum, ReadOnlyMemory<byte> stub)
    {
        switch (opnum)
        {
            case BackupRestoreOpnum.Backup:
                return context.Backup(BackupFileRequest.Decode(stub, out _).File);
            case BackupRestoreOpnum.Restore:
                var request = BackupFileRequest.Decode(stub, out _);
                return context.Restore(request.File, request.Flags);
            case BackupRestoreOpnum.Pause or BackupRestoreOpnum.Resume when iid == WmiId.IidWbemBackupRestoreEx:
                return context.Pause(opnum == BackupRestoreOpnum.Pause);
            default:
                throw OutOfRange(opnum);
        }
    }
}

/// <summary>
/// The <c>IWbemObjectSink</c> of <c>QueryObjectSink</c>: the instances it is given are events of the namespace.
/// </summary>
internal sealed class EventSinkObject(DcomContext context, string ns) : WmiDcomObject
{
    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) => new(Status(Respond(opnum, stub)));

    private WbemStatus Respond(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        switch (opnum)
        {
            case ObjectSinkOpnum.Indicate:
                var objects = new WmiObjects(context.Repository, ns);
                try
                {
                    foreach (var e in IndicateRequest.Decode(stub, out _).Objects.Select(objects.FromClient).ToList())
                    {
                        context.Repository.RaiseEvent(ns, e);
                    }
                }
                catch (WbemFailure e)
                {
                    return e.Status;
                }

                return WbemStatus.NoError;

            case ObjectSinkOpnum.SetStatus:
                _ = SetStatusRequest.Decode(stub, out _);
                return WbemStatus.NoError;

            default:
                throw OutOfRange(opnum);
        }
    }
}
