using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// The method of <see cref="UserauthRequest"/> and its fields (RFC 4252, RFC 4256, RFC 4462). Passwords are never
/// printed.
/// </summary>
public abstract record AuthMethod
{
    public const string NoneName = "none";
    public const string PasswordName = "password";
    public const string PublicKeyName = "publickey";
    public const string HostBasedName = "hostbased";
    public const string KeyboardInteractiveName = "keyboard-interactive";
    public const string GssapiWithMicName = "gssapi-with-mic";

    private AuthMethod()
    {
    }

    public abstract string Name { get; }

    /// <summary>The Kerberos V5 mechanism, 1.2.840.113554.1.2.2, DER-encoded as <c>gssapi-with-mic</c> carries it.</summary>
    public static ReadOnlySpan<byte> Krb5MechanismOid =>
        [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

    /// <summary><c>none</c>: asks for the methods that can continue.</summary>
    public sealed record None : AuthMethod
    {
        public override string Name => NoneName;
    }

    /// <summary><c>password</c>.</summary>
    /// <param name="Value">The password.</param>
    /// <param name="NewValue">The new password, when answering <see cref="UserauthPasswdChangereq"/>.</param>
    public sealed record Password(string Value, string? NewValue = null) : AuthMethod
    {
        public override string Name => PasswordName;

        protected override bool PrintMembers(StringBuilder builder)
        {
            builder.Append("<redacted>");
            return true;
        }
    }

    /// <summary><c>publickey</c>.</summary>
    /// <param name="Algorithm">The public key algorithm, such as <c>rsa-sha2-256</c>.</param>
    /// <param name="Key">The public key blob.</param>
    /// <param name="Signature">
    /// The signature of <see cref="UserauthRequest.SignedData"/>; null to ask whether the key is acceptable.
    /// </param>
    public sealed record PublicKey(string Algorithm, byte[] Key, byte[]? Signature = null) : AuthMethod
    {
        public override string Name => PublicKeyName;
    }

    /// <summary><c>hostbased</c>.</summary>
    public sealed record HostBased(
        string Algorithm,
        byte[] HostKey,
        string ClientHostName,
        string ClientUserName,
        byte[] Signature) : AuthMethod
    {
        public override string Name => HostBasedName;
    }

    /// <summary><c>keyboard-interactive</c>.</summary>
    /// <param name="LanguageTag">Deprecated, should be empty.</param>
    /// <param name="Submethods">A hint, usually empty.</param>
    public sealed record KeyboardInteractive(string LanguageTag = "", string Submethods = "") : AuthMethod
    {
        public override string Name => KeyboardInteractiveName;
    }

    /// <summary><c>gssapi-with-mic</c>.</summary>
    /// <param name="Mechanisms">The mechanisms the client supports, as DER-encoded OIDs.</param>
    public sealed record GssapiWithMic(IReadOnlyList<byte[]> Mechanisms) : AuthMethod
    {
        public override string Name => GssapiWithMicName;
    }

    /// <summary>Any other method, with its fields undecoded.</summary>
    public sealed record Other(string OtherName, byte[] Data) : AuthMethod
    {
        public override string Name => OtherName;
    }
}

/// <summary><c>SSH_MSG_USERAUTH_REQUEST</c>.</summary>
/// <param name="UserName">The user.</param>
/// <param name="Service">The service to start after the login, usually <c>ssh-connection</c>.</param>
/// <param name="Method">The authentication method.</param>
public sealed record UserauthRequest(string UserName, string Service, AuthMethod Method) : Message
{
    public override byte Number => MessageNumber.UserauthRequest;

    /// <summary>
    /// The data the <c>publickey</c> method signs (RFC 4252 section 7): the session identifier, then this request with
    /// the signature flag set and without the signature.
    /// </summary>
    public byte[] SignedData(ReadOnlySpan<byte> sessionId)
    {
        if (Method is not AuthMethod.PublicKey method)
        {
            throw new InvalidOperationException("only the publickey method is signed");
        }

        var writer = new WireWriter();
        writer.WriteSshBytes(sessionId);
        writer.WriteByte(Number);
        WriteFields(writer, method with { Signature = null }, true);
        return writer.ToArray();
    }

    internal static UserauthRequest Read(ref WireReader reader)
    {
        var user = reader.ReadSshString();
        var service = reader.ReadSshString();
        var name = reader.ReadSshString();
        AuthMethod method;
        switch (name)
        {
            case AuthMethod.NoneName:
                method = new AuthMethod.None();
                break;
            case AuthMethod.PasswordName:
                var change = reader.ReadSshBoolean();
                method = new AuthMethod.Password(reader.ReadSshString(), change ? reader.ReadSshString() : null);
                break;
            case AuthMethod.PublicKeyName:
                var signed = reader.ReadSshBoolean();
                method = new AuthMethod.PublicKey(
                    reader.ReadSshString(),
                    reader.ReadSshBytes().ToArray(),
                    signed ? reader.ReadSshBytes().ToArray() : null);
                break;
            case AuthMethod.HostBasedName:
                method = new AuthMethod.HostBased(
                    reader.ReadSshString(),
                    reader.ReadSshBytes().ToArray(),
                    reader.ReadSshString(),
                    reader.ReadSshString(),
                    reader.ReadSshBytes().ToArray());
                break;
            case AuthMethod.KeyboardInteractiveName:
                method = new AuthMethod.KeyboardInteractive(reader.ReadSshString(), reader.ReadSshString());
                break;
            case AuthMethod.GssapiWithMicName:
                var count = reader.ReadUInt32BigEndian();
                var mechanisms = new List<byte[]>();
                for (uint i = 0; i < count; i++)
                {
                    mechanisms.Add(reader.ReadSshBytes().ToArray());
                }

                method = new AuthMethod.GssapiWithMic(mechanisms);
                break;
            default:
                method = new AuthMethod.Other(name, reader.ReadToEnd().ToArray());
                break;
        }

        return new UserauthRequest(user, service, method);
    }

    private protected override void WriteFields(WireWriter writer) => WriteFields(writer, Method, false);

    private void WriteFields(WireWriter writer, AuthMethod method, bool forceSignatureFlag)
    {
        writer.WriteSshString(UserName);
        writer.WriteSshString(Service);
        writer.WriteSshString(method.Name);
        switch (method)
        {
            case AuthMethod.Password password:
                writer.WriteSshBoolean(password.NewValue is not null);
                writer.WriteSshString(password.Value);
                if (password.NewValue is not null)
                {
                    writer.WriteSshString(password.NewValue);
                }

                break;
            case AuthMethod.PublicKey key:
                writer.WriteSshBoolean(forceSignatureFlag || key.Signature is not null);
                writer.WriteSshString(key.Algorithm);
                writer.WriteSshBytes(key.Key);
                if (key.Signature is not null)
                {
                    writer.WriteSshBytes(key.Signature);
                }

                break;
            case AuthMethod.HostBased host:
                writer.WriteSshString(host.Algorithm);
                writer.WriteSshBytes(host.HostKey);
                writer.WriteSshString(host.ClientHostName);
                writer.WriteSshString(host.ClientUserName);
                writer.WriteSshBytes(host.Signature);
                break;
            case AuthMethod.KeyboardInteractive interactive:
                writer.WriteSshString(interactive.LanguageTag);
                writer.WriteSshString(interactive.Submethods);
                break;
            case AuthMethod.GssapiWithMic gssapi:
                writer.WriteUInt32BigEndian((uint)gssapi.Mechanisms.Count);
                foreach (var mechanism in gssapi.Mechanisms)
                {
                    writer.WriteSshBytes(mechanism);
                }

                break;
            case AuthMethod.Other other:
                writer.WriteBytes(other.Data);
                break;
        }
    }
}

/// <summary><c>SSH_MSG_USERAUTH_FAILURE</c>.</summary>
/// <param name="CanContinue">The methods that can continue.</param>
/// <param name="PartialSuccess">Whether the request succeeded, but another one is needed.</param>
public sealed record UserauthFailure(NameList CanContinue, bool PartialSuccess = false) : Message
{
    public override byte Number => MessageNumber.UserauthFailure;

    internal static UserauthFailure Read(ref WireReader reader) => new(reader.ReadNameList(), reader.ReadSshBoolean());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteNameList(CanContinue);
        writer.WriteSshBoolean(PartialSuccess);
    }
}

/// <summary><c>SSH_MSG_USERAUTH_SUCCESS</c>.</summary>
public sealed record UserauthSuccess : Message
{
    public override byte Number => MessageNumber.UserauthSuccess;
}

/// <summary><c>SSH_MSG_USERAUTH_BANNER</c>: text to show before the login.</summary>
public sealed record UserauthBanner(string Text, string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.UserauthBanner;

    internal static UserauthBanner Read(ref WireReader reader) => new(reader.ReadSshText(), reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Text);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_USERAUTH_PK_OK</c> (<c>publickey</c>): the key is acceptable.</summary>
public sealed record UserauthPkOk(string Algorithm, byte[] PublicKey) : Message
{
    public override byte Number => MessageNumber.UserauthPkOk;

    public static new UserauthPkOk Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthPkOk,
        static (ref WireReader r) => new UserauthPkOk(r.ReadSshString(), r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Algorithm);
        writer.WriteSshBytes(PublicKey);
    }
}

/// <summary><c>SSH_MSG_USERAUTH_PASSWD_CHANGEREQ</c> (<c>password</c>): the password has expired.</summary>
public sealed record UserauthPasswdChangereq(string Prompt, string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.UserauthPasswdChangereq;

    public static new UserauthPasswdChangereq Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthPasswdChangereq,
        static (ref WireReader r) => new UserauthPasswdChangereq(r.ReadSshText(), r.ReadSshString()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Prompt);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_USERAUTH_GSSAPI_RESPONSE</c>: the mechanism the server chose, a DER-encoded OID.</summary>
public sealed record UserauthGssapiResponse(byte[] Mechanism) : Message
{
    public override byte Number => MessageNumber.UserauthGssapiResponse;

    public static new UserauthGssapiResponse Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthGssapiResponse,
        static (ref WireReader r) => new UserauthGssapiResponse(r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Mechanism);
}

/// <summary><c>SSH_MSG_USERAUTH_GSSAPI_TOKEN</c>: a context token, either way.</summary>
public sealed record UserauthGssapiToken(byte[] Token) : Message
{
    public override byte Number => MessageNumber.UserauthGssapiToken;

    public static new UserauthGssapiToken Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthGssapiToken,
        static (ref WireReader r) => new UserauthGssapiToken(r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Token);
}

/// <summary><c>SSH_MSG_USERAUTH_GSSAPI_ERROR</c>.</summary>
public sealed record UserauthGssapiError(uint MajorStatus, uint MinorStatus, string Text, string LanguageTag = "")
    : Message
{
    public override byte Number => MessageNumber.UserauthGssapiError;

    public static new UserauthGssapiError Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthGssapiError,
        static (ref WireReader r) => new UserauthGssapiError(
            r.ReadUInt32BigEndian(),
            r.ReadUInt32BigEndian(),
            r.ReadSshText(),
            r.ReadSshString()));

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(MajorStatus);
        writer.WriteUInt32BigEndian(MinorStatus);
        writer.WriteSshString(Text);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_USERAUTH_GSSAPI_ERRTOK</c>: an error token of the peer's context.</summary>
public sealed record UserauthGssapiErrtok(byte[] Token) : Message
{
    public override byte Number => MessageNumber.UserauthGssapiErrtok;

    public static new UserauthGssapiErrtok Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthGssapiErrtok,
        static (ref WireReader r) => new UserauthGssapiErrtok(r.ReadSshBytes().ToArray()));

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Token);
}

/// <summary><c>SSH_MSG_USERAUTH_GSSAPI_MIC</c>: the MIC of <see cref="DataToSign"/>.</summary>
public sealed record UserauthGssapiMic(byte[] Mic) : Message
{
    public override byte Number => MessageNumber.UserauthGssapiMic;

    public static new UserauthGssapiMic Decode(ReadOnlySpan<byte> payload) => DecodeAs(
        payload,
        MessageNumber.UserauthGssapiMic,
        static (ref WireReader r) => new UserauthGssapiMic(r.ReadSshBytes().ToArray()));

    /// <summary>What the client signs at the end of <c>gssapi-with-mic</c> (RFC 4462 section 3.5).</summary>
    public static byte[] DataToSign(ReadOnlySpan<byte> sessionId, string userName, string service)
    {
        var writer = new WireWriter();
        writer.WriteSshBytes(sessionId);
        writer.WriteByte(MessageNumber.UserauthRequest);
        writer.WriteSshString(userName);
        writer.WriteSshString(service);
        writer.WriteSshString(AuthMethod.GssapiWithMicName);
        return writer.ToArray();
    }

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Mic);
}

/// <summary>A prompt of <see cref="UserauthInfoRequest"/>.</summary>
/// <param name="Text">What to show.</param>
/// <param name="Echo">Whether to show what the user types.</param>
public sealed record Prompt(string Text, bool Echo);

/// <summary><c>SSH_MSG_USERAUTH_INFO_REQUEST</c> (<c>keyboard-interactive</c>).</summary>
public sealed record UserauthInfoRequest(
    string Name,
    string Instruction,
    IReadOnlyList<Prompt> Prompts,
    string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.UserauthInfoRequest;

    public static new UserauthInfoRequest Decode(ReadOnlySpan<byte> payload) =>
        DecodeAs(payload, MessageNumber.UserauthInfoRequest, Read);

    private static UserauthInfoRequest Read(ref WireReader reader)
    {
        var name = reader.ReadSshText();
        var instruction = reader.ReadSshText();
        var language = reader.ReadSshString();
        var count = reader.ReadUInt32BigEndian();
        var prompts = new List<Prompt>();
        for (uint i = 0; i < count; i++)
        {
            prompts.Add(new Prompt(reader.ReadSshText(), reader.ReadSshBoolean()));
        }

        return new UserauthInfoRequest(name, instruction, prompts, language);
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Name);
        writer.WriteSshString(Instruction);
        writer.WriteSshString(LanguageTag);
        writer.WriteUInt32BigEndian((uint)Prompts.Count);
        foreach (var prompt in Prompts)
        {
            writer.WriteSshString(prompt.Text);
            writer.WriteSshBoolean(prompt.Echo);
        }
    }
}

/// <summary>
/// <c>SSH_MSG_USERAUTH_INFO_RESPONSE</c> (<c>keyboard-interactive</c>). The responses are never printed.
/// </summary>
public sealed record UserauthInfoResponse(IReadOnlyList<string> Responses) : Message
{
    public override byte Number => MessageNumber.UserauthInfoResponse;

    public static new UserauthInfoResponse Decode(ReadOnlySpan<byte> payload) =>
        DecodeAs(payload, MessageNumber.UserauthInfoResponse, Read);

    private static UserauthInfoResponse Read(ref WireReader reader)
    {
        var count = reader.ReadUInt32BigEndian();
        var responses = new List<string>();
        for (uint i = 0; i < count; i++)
        {
            responses.Add(reader.ReadSshString());
        }

        return new UserauthInfoResponse(responses);
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian((uint)Responses.Count);
        foreach (var response in Responses)
        {
            writer.WriteSshString(response);
        }
    }

    protected override bool PrintMembers(StringBuilder builder)
    {
        builder.Append('<').Append(Responses.Count).Append(" redacted>");
        return true;
    }
}
