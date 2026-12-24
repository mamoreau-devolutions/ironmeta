using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>Common opcodes of <see cref="TerminalModes"/> (RFC 4254 section 8).</summary>
public static class TerminalMode
{
    /// <summary>Ends the list.</summary>
    public const byte End = 0;
    public const byte VIntr = 1;
    public const byte VErase = 3;
    public const byte VEof = 5;
    public const byte ISig = 50;
    public const byte ICanon = 51;
    public const byte Echo = 53;
    public const byte OnLcr = 72;
    public const byte Cs8 = 91;
    public const byte InputSpeed = 128;
    public const byte OutputSpeed = 129;

    /// <summary>Opcodes from this one on are undefined and stop the parsing.</summary>
    public const byte FirstUndefined = 160;
}

/// <summary>The terminal modes of a <c>pty-req</c>: opcodes with their argument.</summary>
public sealed record TerminalModes(IReadOnlyList<(byte Opcode, uint Value)> Modes)
{
    public static readonly TerminalModes Empty = new([]);

    /// <summary>
    /// Parses encoded modes, stopping at <see cref="TerminalMode.End"/>, at the end of the data or at an undefined opcode,
    /// as the RFC requires.
    /// </summary>
    public static TerminalModes Parse(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        var modes = new List<(byte, uint)>();
        while (!reader.IsEmpty)
        {
            var opcode = reader.ReadByte();
            if (opcode is TerminalMode.End or >= TerminalMode.FirstUndefined)
            {
                break;
            }

            modes.Add((opcode, reader.ReadUInt32BigEndian()));
        }

        return new TerminalModes(modes);
    }

    /// <summary>The encoded modes, ending with <see cref="TerminalMode.End"/>.</summary>
    public byte[] ToArray()
    {
        var writer = new WireWriter((Modes.Count * 5) + 1);
        foreach (var (opcode, value) in Modes)
        {
            writer.WriteByte(opcode);
            writer.WriteUInt32BigEndian(value);
        }

        writer.WriteByte(TerminalMode.End);
        return writer.ToArray();
    }
}

/// <summary>The request of <see cref="ChannelRequest"/> and its fields (RFC 4254 sections 6 and 7).</summary>
public abstract record ChannelRequestKind
{
    public const string PtyName = "pty-req";
    public const string X11Name = "x11-req";
    public const string EnvName = "env";
    public const string ShellName = "shell";
    public const string ExecName = "exec";
    public const string SubsystemName = "subsystem";
    public const string WindowChangeName = "window-change";
    public const string XonXoffName = "xon-xoff";
    public const string SignalName = "signal";
    public const string ExitStatusName = "exit-status";
    public const string ExitSignalName = "exit-signal";
    public const string AuthAgentName = "auth-agent-req@openssh.com";

    private ChannelRequestKind()
    {
    }

    public abstract string Name { get; }

    /// <summary>
    /// Whether this is a request of a known type whose fields did not decode. It must be refused, and never passed on: a
    /// check on the known types would not see it.
    /// </summary>
    public bool IsMalformed => this is Other other && !TryDecodeKnown(other.Name, other.Data, out _);

    /// <summary><c>pty-req</c>.</summary>
    /// <param name="Term">The <c>TERM</c> variable, such as <c>xterm-256color</c>.</param>
    /// <param name="WidthChars">The number of columns.</param>
    /// <param name="HeightRows">The number of rows.</param>
    /// <param name="WidthPixels">The width in pixels, or 0.</param>
    /// <param name="HeightPixels">The height in pixels, or 0.</param>
    /// <param name="Modes">The terminal modes.</param>
    public sealed record Pty(
        string Term,
        uint WidthChars,
        uint HeightRows,
        uint WidthPixels,
        uint HeightPixels,
        TerminalModes Modes) : ChannelRequestKind
    {
        public override string Name => PtyName;
    }

    /// <summary><c>x11-req</c>.</summary>
    public sealed record X11(bool SingleConnection, string AuthProtocol, string AuthCookie, uint ScreenNumber)
        : ChannelRequestKind
    {
        public override string Name => X11Name;

        protected override bool PrintMembers(StringBuilder builder)
        {
            builder.Append(AuthProtocol).Append(", <redacted>, screen ").Append(ScreenNumber);
            return true;
        }
    }

    /// <summary><c>env</c>. Printing it shows only the size of the value.</summary>
    public sealed record Env(string Variable, string Value) : ChannelRequestKind
    {
        public override string Name => EnvName;

        protected override bool PrintMembers(StringBuilder builder)
        {
            builder.Append(Variable).Append(", ").Append(Value.Length).Append(" characters");
            return true;
        }
    }

    /// <summary><c>shell</c>.</summary>
    public sealed record Shell : ChannelRequestKind
    {
        public override string Name => ShellName;
    }

    /// <summary><c>exec</c>.</summary>
    public sealed record Exec(string Command) : ChannelRequestKind
    {
        public override string Name => ExecName;
    }

    /// <summary><c>subsystem</c>, such as <c>sftp</c>.</summary>
    public sealed record Subsystem(string SubsystemId) : ChannelRequestKind
    {
        public override string Name => SubsystemName;
    }

    /// <summary><c>window-change</c>.</summary>
    public sealed record WindowChange(uint WidthChars, uint HeightRows, uint WidthPixels = 0, uint HeightPixels = 0)
        : ChannelRequestKind
    {
        public override string Name => WindowChangeName;
    }

    /// <summary><c>xon-xoff</c>.</summary>
    public sealed record XonXoff(bool ClientCanDo) : ChannelRequestKind
    {
        public override string Name => XonXoffName;
    }

    /// <summary><c>signal</c>, with a name without <c>SIG</c>, such as <c>INT</c>.</summary>
    public sealed record Signal(string SignalId) : ChannelRequestKind
    {
        public override string Name => SignalName;
    }

    /// <summary><c>exit-status</c>.</summary>
    public sealed record ExitStatus(uint Status) : ChannelRequestKind
    {
        public override string Name => ExitStatusName;
    }

    /// <summary><c>exit-signal</c>.</summary>
    public sealed record ExitSignal(string SignalId, bool CoreDumped, string ErrorMessage, string LanguageTag = "")
        : ChannelRequestKind
    {
        public override string Name => ExitSignalName;
    }

    /// <summary>Any other request, such as <c>auth-agent-req@openssh.com</c>, undecoded.</summary>
    public sealed record Other(string OtherName, byte[] Data) : ChannelRequestKind
    {
        public override string Name => OtherName;
    }

    internal static ChannelRequestKind Decode(string name, ReadOnlySpan<byte> data) =>
        TryDecodeKnown(name, data, out var known) && known is not null ? known : new Other(name, data.ToArray());

    /// <summary>False when the type is known but its fields do not decode; null when the type is unknown.</summary>
    private static bool TryDecodeKnown(string name, ReadOnlySpan<byte> data, out ChannelRequestKind? kind)
    {
        kind = null;
        try
        {
            var reader = new WireReader(data);
            switch (name)
            {
                case PtyName:
                    kind = new Pty(
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian(),
                        TerminalModes.Parse(reader.ReadSshBytes()));
                    break;
                case X11Name:
                    kind = new X11(
                        reader.ReadSshBoolean(),
                        reader.ReadSshString(),
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian());
                    break;
                case EnvName:
                    kind = new Env(reader.ReadSshString(), reader.ReadSshString());
                    break;
                case ShellName:
                    kind = new Shell();
                    break;
                case ExecName:
                    kind = new Exec(reader.ReadSshString());
                    break;
                case SubsystemName:
                    kind = new Subsystem(reader.ReadSshString());
                    break;
                case WindowChangeName:
                    kind = new WindowChange(
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadUInt32BigEndian());
                    break;
                case XonXoffName:
                    kind = new XonXoff(reader.ReadSshBoolean());
                    break;
                case SignalName:
                    kind = new Signal(reader.ReadSshString());
                    break;
                case ExitStatusName:
                    kind = new ExitStatus(reader.ReadUInt32BigEndian());
                    break;
                case ExitSignalName:
                    // The message is for people: better mangled than lost with the rest of the request.
                    kind = new ExitSignal(
                        reader.ReadSshString(),
                        reader.ReadSshBoolean(),
                        reader.ReadSshText(),
                        reader.ReadSshString());
                    break;
                default:
                    return true;
            }

            reader.EnsureEnd();
            return true;
        }
        catch (WireFormatException)
        {
            kind = null;
            return false;
        }
    }

    internal void WriteFields(WireWriter writer)
    {
        switch (this)
        {
            case Pty pty:
                writer.WriteSshString(pty.Term);
                writer.WriteUInt32BigEndian(pty.WidthChars);
                writer.WriteUInt32BigEndian(pty.HeightRows);
                writer.WriteUInt32BigEndian(pty.WidthPixels);
                writer.WriteUInt32BigEndian(pty.HeightPixels);
                writer.WriteSshBytes(pty.Modes.ToArray());
                break;
            case X11 x11:
                writer.WriteSshBoolean(x11.SingleConnection);
                writer.WriteSshString(x11.AuthProtocol);
                writer.WriteSshString(x11.AuthCookie);
                writer.WriteUInt32BigEndian(x11.ScreenNumber);
                break;
            case Env env:
                writer.WriteSshString(env.Variable);
                writer.WriteSshString(env.Value);
                break;
            case Exec exec:
                writer.WriteSshString(exec.Command);
                break;
            case Subsystem subsystem:
                writer.WriteSshString(subsystem.SubsystemId);
                break;
            case WindowChange change:
                writer.WriteUInt32BigEndian(change.WidthChars);
                writer.WriteUInt32BigEndian(change.HeightRows);
                writer.WriteUInt32BigEndian(change.WidthPixels);
                writer.WriteUInt32BigEndian(change.HeightPixels);
                break;
            case XonXoff flow:
                writer.WriteSshBoolean(flow.ClientCanDo);
                break;
            case Signal signal:
                writer.WriteSshString(signal.SignalId);
                break;
            case ExitStatus exit:
                writer.WriteUInt32BigEndian(exit.Status);
                break;
            case ExitSignal exit:
                writer.WriteSshString(exit.SignalId);
                writer.WriteSshBoolean(exit.CoreDumped);
                writer.WriteSshString(exit.ErrorMessage);
                writer.WriteSshString(exit.LanguageTag);
                break;
            case Other other:
                writer.WriteBytes(other.Data);
                break;
        }
    }
}

/// <summary>
/// <c>SSH_MSG_CHANNEL_REQUEST</c>. A known request whose fields do not decode (such as a command that is not UTF-8: the
/// RFC only says <c>string</c>) is <see cref="ChannelRequestKind.IsMalformed"/>: it concerns one request, to refuse, not
/// the connection.
/// </summary>
public sealed record ChannelRequest(uint RecipientChannel, bool WantReply, ChannelRequestKind Request) : Message
{
    public override byte Number => MessageNumber.ChannelRequest;

    internal static ChannelRequest Read(ref WireReader reader)
    {
        var recipient = reader.ReadUInt32BigEndian();
        var name = reader.ReadSshString();
        var wantReply = reader.ReadSshBoolean();
        return new ChannelRequest(recipient, wantReply, ChannelRequestKind.Decode(name, reader.ReadToEnd()));
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteSshString(Request.Name);
        writer.WriteSshBoolean(WantReply);
        Request.WriteFields(writer);
    }
}
