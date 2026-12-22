using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>Well-known identifiers and versions (MS-DCOM 1.9).</summary>
public static class DcomId
{
    /// <summary>The object resolver's well-known TCP port.</summary>
    public const int ObjectResolverPort = 135;

    public static readonly Guid ClsidActivationContextInfo = ComGuid(0x01A5);
    public static readonly Guid ClsidActivationPropertiesIn = ComGuid(0x0338);
    public static readonly Guid ClsidActivationPropertiesOut = ComGuid(0x0339);
    public static readonly Guid ClsidContextExtension = ComGuid(0x0334);
    public static readonly Guid ClsidContextMarshaler = ComGuid(0x033B);
    public static readonly Guid ClsidErrorExtension = ComGuid(0x031C);
    public static readonly Guid ClsidErrorObject = ComGuid(0x031B);
    public static readonly Guid ClsidInstanceInfo = ComGuid(0x01AD);
    public static readonly Guid ClsidInstantiationInfo = ComGuid(0x01AB);
    public static readonly Guid ClsidPropsOutInfo = ComGuid(0x0339);
    public static readonly Guid ClsidScmReplyInfo = ComGuid(0x01B6);
    public static readonly Guid ClsidScmRequestInfo = ComGuid(0x01AA);
    public static readonly Guid ClsidSecurityInfo = ComGuid(0x01A6);
    public static readonly Guid ClsidServerLocationInfo = ComGuid(0x01A4);
    public static readonly Guid ClsidSpecialSystemProperties = ComGuid(0x01B9);

    public static readonly Guid IidActivationPropertiesIn = ComGuid(0x01A2);
    public static readonly Guid IidActivationPropertiesOut = ComGuid(0x01A3);
    public static readonly Guid IidContext = ComGuid(0x01C0);
    public static readonly Guid IidUnknown = ComGuid(0x0000);

    /// <summary><c>IActivation</c>: the activation of servers older than COM 5.6, on the object resolver.</summary>
    public static readonly SyntaxId Activation = new("4d9f4ab8-7d1c-11cf-861e-0020af6e7c57", 0, 0);

    /// <summary><c>IRemoteSCMActivator</c>: activation, on the object resolver.</summary>
    public static readonly SyntaxId RemoteScmActivator = Interface(ComGuid(0x01A0));

    /// <summary><c>IObjectExporter</c>: OXID resolution and pinging, on the object resolver.</summary>
    public static readonly SyntaxId ObjectExporter = new("99fcfec4-5260-101b-bbcb-00aa0021347a", 0, 0);

    /// <summary><c>IRemUnknown</c>, on the object exporter.</summary>
    public static readonly SyntaxId RemUnknown = Interface(ComGuid(0x0131));

    /// <summary><c>IRemUnknown2</c>, on the object exporter.</summary>
    public static readonly SyntaxId RemUnknown2 = Interface(ComGuid(0x0143));

    /// <summary>The DCOM version this client speaks: 5.7.</summary>
    public static ComVersion ClientVersion => new(5, 7);

    /// <summary>The RPC interface of a COM interface: its IID, version 0.0.</summary>
    public static SyntaxId Interface(Guid iid) => new(iid, 0);

    private static Guid ComGuid(ushort data1) => new(data1, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
}

/// <summary>HRESULTs that DCOM calls commonly return (MS-ERREF 2.1).</summary>
public static class HResult
{
    public const uint Ok = 0;
    public const uint NoInterface = 0x8000_4002;
    public const uint AccessDenied = 0x8007_0005;
    public const uint InvalidObject = 0x8001_0114;
    public const uint VersionMismatch = 0x8001_0110;
    public const uint ClassNotRegistered = 0x8004_0154;
    public const uint ServerExecFailure = 0x8008_0005;

    /// <summary>Whether the HRESULT is a failure (its severity bit is set).</summary>
    public static bool IsFailure(uint hresult) => (hresult & 0x8000_0000) != 0;

    /// <summary>Throws an <see cref="RpcException"/> with the HRESULT as its status if it is a failure.</summary>
    public static void ThrowIfFailed(string operation, uint hresult)
    {
        if (IsFailure(hresult))
        {
            throw Error(operation, hresult);
        }
    }

    internal static RpcException Error(string operation, uint hresult) =>
        new(RpcError.Status, $"{operation} failed with HRESULT 0x{hresult:X8}", hresult);
}
