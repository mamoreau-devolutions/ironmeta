using Devolutions.IronMsrpc.Dcom;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// <c>IWbemLoginClientID::SetClientInfo</c> ([MS-WMI] 3.1.4.8), before the login. The response is a
/// <see cref="StatusResponse"/>.
/// </summary>
/// <param name="Machine">The client's NetBIOS name.</param>
/// <param name="ProcessId">A number of the client's choice; Windows sends its process ID.</param>
public sealed record SetClientInfoRequest(string? Machine, int ProcessId)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(Unique(WideString), Machine);
        e.WriteInt32(ProcessId);
        e.WriteInt32(0);
    });

    public static SetClientInfoRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var request = new SetClientInfoRequest(d.ReadValue(Unique(WideString)), d.ReadInt32());
        _ = d.ReadInt32();
        return request;
    }
}

/// <summary>
/// <c>IWbemBackupRestore::Backup</c> or <c>Restore</c> ([MS-WMI] 3.1.4.10). The response is a <see cref="StatusResponse"/>.
/// </summary>
/// <param name="File">A path on the server.</param>
/// <param name="Flags">
/// 0 for a backup; for a restore, <see cref="WbemFlags.BackupRestoreForceShutdown"/>, without which Windows refuses it.
/// </param>
public sealed record BackupFileRequest(string File, int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(WideString, File);
        e.WriteInt32(Flags);
    });

    public static BackupFileRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadValue(WideString), d.ReadInt32());
    }
}
