using System.Buffers.Binary;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Connector;

/// <summary>The keys that protect the messages of one session on one connection.</summary>
public sealed record SessionCrypto
{
    /// <summary>
    /// Signs the requests and verifies the responses; null for guest and anonymous sessions.
    /// </summary>
    public Signer? Signer { get; init; }

    /// <summary>Client to server.</summary>
    public EncryptionKey? Encryption { get; init; }

    /// <summary>Server to client.</summary>
    public EncryptionKey? Decryption { get; init; }

    /// <summary>Every response must be signed (or encrypted).</summary>
    public bool SigningRequired { get; init; }

    /// <summary>Requests are signed (when not encrypted).</summary>
    public bool SignRequests { get; init; }

    /// <summary>TREE_CONNECT requests are signed even when the others are not.</summary>
    public bool SignTreeConnects { get; init; }

    /// <summary>The keys of an established session.</summary>
    public static SessionCrypto FromSession(SessionInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        return new SessionCrypto
        {
            Signer = info.Keys?.Signer,
            Encryption = info.Keys?.ClientToServer,
            Decryption = info.Keys?.ServerToClient,
            SigningRequired = info.SigningRequired,
            SignRequests = info.SignRequests,
            SignTreeConnects = info.SignTreeConnects,
        };
    }

    /// <summary>
    /// Whether <paramref name="body"/> is signed when it is not encrypted ([MS-SMB2] 3.2.4.1.1, 3.2.4.2.4, 3.2.5.5).
    /// </summary>
    internal bool Signs(RequestBody body) => SignRequests || body switch
    {
        TreeConnectRequest => SignTreeConnects,
        IoctlRequest ioctl => ioctl.ControlCode == ControlCode.ValidateNegotiateInfo,
        _ => false,
    };
}

/// <summary>A request ready to be written.</summary>
/// <param name="Message">
/// The message as signed, before compression and encryption: what the preauthentication hash covers.
/// </param>
/// <param name="Compressed">
/// The compressed message (COMPRESSION_TRANSFORM_HEADER), when compressing made it smaller.
/// </param>
/// <param name="Encrypted">
/// The TRANSFORM_HEADER and the encrypted message (compressed or not), when the request is encrypted.
/// </param>
public sealed record SealedRequest(byte[] Message, byte[]? Compressed, byte[]? Encrypted)
{
    /// <summary>The payload of the transport frame.</summary>
    public byte[] Frame => Encrypted ?? Compressed ?? Message;
}

/// <summary>A frame from the server, decrypted.</summary>
/// <param name="Plain">The plain message or compound chain.</param>
/// <param name="EncryptedBy">The session whose key decrypted the frame, if it was encrypted.</param>
/// <param name="IsCompressed">Whether the frame was compressed.</param>
public sealed record OpenedFrame(ReadOnlyMemory<byte> Plain, ulong? EncryptedBy, bool IsCompressed)
{
    /// <summary>The messages of the frame (one, or several for a compound response).</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> SplitMessages() => Framing.SplitCompound(Plain);
}

/// <summary>
/// Protection of the messages of a connection ([MS-SMB2] 3.2.4.1.1, 3.2.4.1.8, 3.2.4.1.9, 3.2.5.1): signing,
/// compressing and encrypting requests, decrypting, decompressing and verifying responses. The driver only frames and
/// moves the bytes.
/// </summary>
public static class Codec
{
    /// <summary>
    /// Encodes a request with <paramref name="header"/> (message id, credits, session and tree ids, flags), then signs
    /// it with the session's key, or encrypts it when <paramref name="encrypt"/> is set: an encrypted request is not
    /// signed. With <paramref name="compression"/>, the signed message is compressed when that makes it smaller
    /// ([MS-SMB2] 3.1.4.4: signed, then compressed, then encrypted).
    /// </summary>
    public static SealedRequest SealRequest(
        Header header,
        RequestBody body,
        SessionCrypto? session = null,
        bool encrypt = false,
        CompressionContext? compression = null)
    {
        ArgumentNullException.ThrowIfNull(body);
        var key = !encrypt
            ? null
            : session?.Encryption
                ?? throw new SmbProtocolException("encryption is required but the session has no key");
        var signer = key is null && session is not null && session.Signs(body) ? session.Signer : null;
        if (signer is null)
        {
            header.Flags &= ~HeaderFlags.Signed;
        }
        else
        {
            header.Flags |= HeaderFlags.Signed;
        }

        var message = body.EncodeRequest(header);
        signer?.Sign(message);
        var compressed = compression?.CompressMessage(message, UncompressedPrefix(body));
        return new SealedRequest(message, compressed, key?.Encrypt(header.SessionId, compressed ?? message));
    }

    /// <summary>
    /// Decrypts a frame from the server when it is encrypted, with the key that <paramref name="decryption"/> gives for
    /// a session id, and decompresses it (also inside an encrypted one) with the algorithms of
    /// <paramref name="compression"/>; without it, a compressed frame is an error.
    /// </summary>
    public static OpenedFrame OpenFrame(
        ReadOnlyMemory<byte> frame, Func<ulong, EncryptionKey?> decryption, CompressionContext? compression = null)
    {
        ArgumentNullException.ThrowIfNull(decryption);
        switch (FrameKinds.Detect(frame.Span))
        {
            case FrameKind.Smb2:
                return new OpenedFrame(frame, null, false);
            case FrameKind.Transform:
                var sessionId = EncryptionKey.TransformSessionId(frame.Span) ?? 0;
                var key = decryption(sessionId)
                    ?? throw new SmbProtocolException($"encrypted message for unknown session 0x{sessionId:x}");
                return Decompress(key.Decrypt(frame.Span), sessionId, compression);
            case FrameKind.Compressed:
                return Decompress(frame, null, compression);
            default:
                throw new SmbProtocolException("the server answered with SMB1, which is not supported");
        }
    }

    /// <summary>
    /// Checks the signature of a response of <paramref name="session"/> ([MS-SMB2] 3.2.5.1.3). An encrypted response
    /// needs none; interim responses, session expiry and the intermediate SESSION_SETUP responses are not signed.
    /// </summary>
    public static void VerifyResponse(
        ReadOnlySpan<byte> message, in Header header, SessionCrypto? session, bool encrypted)
    {
        if (session is null || encrypted)
        {
            return;
        }

        if (header.IsSigned)
        {
            if (session.Signer is { } signer && !signer.Verify(message))
            {
                throw new SmbProtocolException("invalid response signature");
            }

            return;
        }

        // Only the statuses are exempt, not the data a forged response would carry with them.
        var errorBody = message.Length >= Header.Size + 2
            && BinaryPrimitives.ReadUInt16LittleEndian(message[Header.Size..]) == ErrorResponse.StructureSize;
        var exempt = header.Status switch
        {
            NtStatus.Pending => errorBody && header.IsAsync,
            NtStatus.UserSessionDeleted or NtStatus.NetworkSessionExpired => errorBody,
            NtStatus.MoreProcessingRequired => header.Command == Command.SessionSetup,
            _ => false,
        };
        if (session.SigningRequired && !exempt)
        {
            throw new SmbProtocolException("unsigned response on a session that requires signing");
        }
    }

    /// <summary>
    /// How much of a request stays uncompressed: the SMB2 header and the fixed part of the body, so that only the data
    /// (of a WRITE) is compressed, as Windows does.
    /// </summary>
    private static int UncompressedPrefix(RequestBody body)
    {
        // The StructureSize of a WRITE includes the first byte of the buffer.
        return body is WriteRequest ? Header.Size + WriteRequest.StructureSize - 1 : Header.Size;
    }

    private static OpenedFrame Decompress(
        ReadOnlyMemory<byte> plain, ulong? encryptedBy, CompressionContext? compression)
    {
        if (!plain.Span.StartsWith(TransformHeader.CompressionProtocolId))
        {
            return new OpenedFrame(plain, encryptedBy, false);
        }

        return compression is null
            ? throw new SmbProtocolException(
                "compressed message on a connection that did not negotiate compression")
            : new OpenedFrame(
                compression.DecompressMessage(plain.Span, Framing.MaxTransportFrame), encryptedBy, true);
    }
}
