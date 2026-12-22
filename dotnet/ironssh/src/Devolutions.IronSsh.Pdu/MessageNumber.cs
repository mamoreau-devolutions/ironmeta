namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// Message numbers (RFC 4250 section 4.1, RFC 8308, RFC 4256, RFC 4419, RFC 4462, RFC 5656). Numbers 30 to 49 belong to the
/// negotiated key exchange method and 60 to 79 to the current authentication method, so names share numbers there.
/// </summary>
public static class MessageNumber
{
    public const byte Disconnect = 1;
    public const byte Ignore = 2;
    public const byte Unimplemented = 3;
    public const byte Debug = 4;
    public const byte ServiceRequest = 5;
    public const byte ServiceAccept = 6;
    public const byte ExtInfo = 7;
    public const byte NewCompress = 8;

    public const byte KexInit = 20;
    public const byte NewKeys = 21;

    public const byte KexDhInit = 30;
    public const byte KexDhReply = 31;
    public const byte KexEcdhInit = 30;
    public const byte KexEcdhReply = 31;
    public const byte KexDhGexGroup = 31;
    public const byte KexDhGexInit = 32;
    public const byte KexDhGexReply = 33;
    public const byte KexDhGexRequest = 34;

    public const byte UserauthRequest = 50;
    public const byte UserauthFailure = 51;
    public const byte UserauthSuccess = 52;
    public const byte UserauthBanner = 53;

    public const byte UserauthPkOk = 60;
    public const byte UserauthPasswdChangereq = 60;
    public const byte UserauthInfoRequest = 60;
    public const byte UserauthInfoResponse = 61;
    public const byte UserauthGssapiResponse = 60;
    public const byte UserauthGssapiToken = 61;
    public const byte UserauthGssapiExchangeComplete = 63;
    public const byte UserauthGssapiError = 64;
    public const byte UserauthGssapiErrtok = 65;
    public const byte UserauthGssapiMic = 66;

    public const byte GlobalRequest = 80;
    public const byte RequestSuccess = 81;
    public const byte RequestFailure = 82;

    public const byte ChannelOpen = 90;
    public const byte ChannelOpenConfirmation = 91;
    public const byte ChannelOpenFailure = 92;
    public const byte ChannelWindowAdjust = 93;
    public const byte ChannelData = 94;
    public const byte ChannelExtendedData = 95;
    public const byte ChannelEof = 96;
    public const byte ChannelClose = 97;
    public const byte ChannelRequest = 98;
    public const byte ChannelSuccess = 99;
    public const byte ChannelFailure = 100;

    /// <summary>Whether the number's meaning depends on the negotiated key exchange method.</summary>
    public static bool IsKexMethod(byte number) => number is >= 30 and <= 49;

    /// <summary>Whether the number's meaning depends on the current user authentication method.</summary>
    public static bool IsUserauthMethod(byte number) => number is >= 60 and <= 79;
}
