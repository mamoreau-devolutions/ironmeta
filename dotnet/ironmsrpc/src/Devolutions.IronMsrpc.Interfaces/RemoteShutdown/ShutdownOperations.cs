using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.RemoteShutdown;

/// <summary>The options of <c>WsdrInitiateShutdown</c> (<c>SHUTDOWN_*</c>, MS-RSP 3.3.4.1).</summary>
[Flags]
public enum WindowsShutdownFlags : uint
{
    None = 0,

    /// <summary><c>SHUTDOWN_FORCE_OTHERS</c>: close the applications without asking.</summary>
    ForceOthers = 0x01,

    /// <summary>Not with <see cref="PowerOff"/> or <see cref="NoReboot"/>.</summary>
    Restart = 0x04,

    /// <summary>Turn the computer off.</summary>
    PowerOff = 0x08,

    /// <summary>Shut down, but leave the power on.</summary>
    NoReboot = 0x10,

    /// <summary>Do not wait for the delay of a shutdown already in progress.</summary>
    GraceOverride = 0x20,

    /// <summary>Install the pending updates first.</summary>
    InstallUpdates = 0x40,

    /// <summary>Restart, then start again the applications that registered for it.</summary>
    RestartApplications = 0x80,
}

/// <summary>
/// The operations of <c>WindowsShutdown</c> (MS-RSP 3.3), on a dynamic TCP endpoint. Since Windows Vista and Windows
/// Server 2008.
/// </summary>
public static class WindowsShutdown
{
    public static readonly SyntaxId Interface = new("d95afe70-a6d5-4259-822e-2c84da1ddb0d", 1, 0);

    /// <summary>
    /// The object UUID that Windows registers its endpoints with: the endpoint mapper does not find them without it.
    /// MS-RSP does not mention it; it comes from the endpoint maps of Windows servers.
    /// </summary>
    public static readonly Guid ObjectId = new("765294ba-60bc-48b8-92e9-89fd77769d91");

    public static readonly RpcOperation<
        (string? Message, uint GracePeriod, uint Flags, uint Reason, string? ClientHint), uint> InitiateShutdown =
        new(
            Interface,
            0,
            "WsdrInitiateShutdown",
            Parameters(
                RegistryString.UniqueNdr,
                U32,
                U32,
                U32,
                RegistryString.UniqueNdr),
            Parameters(U32));

    public static readonly RpcOperation<string?, uint> AbortShutdown =
        new(Interface, 1, "WsdrAbortShutdown", Parameters(RegistryString.UniqueNdr), Parameters(U32));
}

/// <summary>
/// The operations of <c>InitShutdown</c> (MS-RSP 3.2), on the named pipe <see cref="Pipe"/>. The server name is a
/// pointer to one character, a relic that may be null.
/// </summary>
public static class InitShutdown
{
    public const string Pipe = "InitShutdown";

    public static readonly SyntaxId Interface = new("894de0c0-0d55-11d3-a322-00c04fa321a1", 1, 0);

    public static readonly RpcOperation<ushort?, uint> AbortShutdown =
        new(Interface, 1, "BaseAbortShutdown", Parameters(UniqueValue(U16)), Parameters(U32));

    public static readonly RpcOperation<
        (ushort? ServerName, string? Message, uint Timeout, bool ForceAppsClosed, bool RebootAfterShutdown,
            uint Reason),
        uint> InitiateShutdownEx =
        new(Interface, 2, "BaseInitiateShutdownEx", RegistryShutdown.InitiateRequest, Parameters(U32));
}

/// <summary>
/// The shutdown operations of the remote registry, <c>winreg</c> (MS-RSP 3.1), on the named pipe <see cref="Pipe"/>.
/// Only Windows XP, Windows Server 2003 and what came before serve them.
/// </summary>
public static class RegistryShutdown
{
    public const string Pipe = "winreg";

    public static readonly SyntaxId Interface = new("338cd001-2244-31f1-aaaa-900038001003", 1, 0);

    public static readonly RpcOperation<ushort?, uint> AbortSystemShutdown =
        new(Interface, 25, "BaseAbortSystemShutdown", Parameters(UniqueValue(U16)), Parameters(U32));

    public static readonly RpcOperation<
        (ushort? ServerName, string? Message, uint Timeout, bool ForceAppsClosed, bool RebootAfterShutdown,
            uint Reason),
        uint> InitiateSystemShutdownEx =
        new(Interface, 30, "BaseInitiateSystemShutdownEx", InitiateRequest, Parameters(U32));

    internal static NdrParameters<(ushort?, string?, uint, bool, bool, uint)> InitiateRequest =>
        Parameters(UniqueValue(U16), RegistryString.UniqueNdr, U32, Bool, Bool, U32);
}

/// <summary>
/// <c>REG_UNICODE_STRING</c> (MS-RSP 2.2.2) with its terminator, as the operations want: <c>MaximumLength</c> has room
/// for it, <c>Length</c> does not count it, and it is not transmitted. That is what Windows sends.
/// </summary>
internal sealed class RegistryString : NdrType<string>
{
    /// <summary>A unique pointer to one.</summary>
    public static readonly NdrType<string?> UniqueNdr = Unique(new RegistryString());

    private const int MaxCharacters = (ushort.MaxValue / 2) - 1;

    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    public override void EncodeInline(NdrEncoder encoder, string value)
    {
        if (value.Length > MaxCharacters)
        {
            throw new ArgumentException($"{value.Length} characters do not fit a REG_UNICODE_STRING", nameof(value));
        }

        encoder.Align(Alignment(encoder.Syntax));
        encoder.WriteUInt16((ushort)(value.Length * 2));
        encoder.WriteUInt16((ushort)((value.Length + 1) * 2));
        encoder.WritePointer(true);
    }

    public override void EncodeDeferred(NdrEncoder encoder, string value)
    {
        encoder.WriteCount(value.Length + 1);
        encoder.WriteCount(0);
        encoder.WriteCount(value.Length);
        encoder.WriteBytes(Encoding.Unicode.GetBytes(value));
    }

    public override string DecodeInline(NdrDecoder decoder)
    {
        decoder.Align(Alignment(decoder.Syntax));
        var length = decoder.ReadUInt16();
        var maximum = decoder.ReadUInt16();
        decoder.Defer(decoder.ReadPointer() == 0 ? 0 : 1ul << 32 | (uint)(maximum / 2) << 16 | (uint)(length / 2));
        return "";
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref string value)
    {
        var state = decoder.TakeDeferred();
        if (state == 0)
        {
            return;
        }

        var (maximum, offset, count) = (decoder.ReadCount(), decoder.ReadCount(), decoder.ReadCount());
        if (offset != 0 || count > maximum || maximum != (ushort)(state >> 16) || count != (ushort)state)
        {
            throw new WireFormatException("REG_UNICODE_STRING: the counts do not match the lengths");
        }

        value = Encoding.Unicode.GetString(decoder.ReadBytes(count * 2));
    }
}
