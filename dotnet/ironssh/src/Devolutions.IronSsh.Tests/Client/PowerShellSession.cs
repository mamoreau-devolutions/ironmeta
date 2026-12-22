using System.Buffers.Binary;
using System.Text;
using System.Xml.Linq;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// Just enough of PowerShell remoting to run scripts over a stream: the messages of MS-PSRP, in the lines of XML that PowerShell
/// uses with a process or an SSH subsystem.
/// </summary>
internal sealed class PowerShellSession : IAsyncDisposable
{
    public const int Completed = 4;
    public const int Stopped = 3;

    private const int FragmentLength = 32 * 1024;
    private const int FragmentHeaderLength = 21;
    private const int MessageHeaderLength = 40;
    private const uint SessionCapability = 0x00010002;
    private const uint InitRunspacePool = 0x00010004;
    private const uint RunspacePoolState = 0x00021005;
    private const uint CreatePipeline = 0x00021006;
    private const uint PipelineOutput = 0x00041004;
    private const uint PipelineState = 0x00041006;

    private const string HostInfo =
        """
        <Obj N="HostInfo" RefId="90"><MS><B N="_isHostNull">true</B><B N="_isHostUINull">true</B>
        <B N="_isHostRawUINull">true</B><B N="_useRunspaceHost">true</B></MS></Obj>
        """;

    private readonly Guid _pool = Guid.NewGuid();
    private readonly Stream _stream;
    private readonly StreamReader _reader;
    private readonly MemoryStream _message = new();
    private readonly Queue<string> _received = new();
    private ulong _objectId;

    private PowerShellSession(Stream stream) => (_stream, _reader) = (stream, new StreamReader(stream));

    public static async Task<PowerShellSession> OpenAsync(Stream stream)
    {
        var session = new PowerShellSession(stream);
        await session.SendAsync(
            Guid.Empty,
            SessionCapability,
            """
            <Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version>
            <Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>
            """);
        await session.SendAsync(
            Guid.Empty,
            InitRunspacePool,
            $"""
            <Obj RefId="0"><MS><I32 N="MinRunspaces">1</I32><I32 N="MaxRunspaces">1</I32>{Enumeration("PSThreadOptions", 1, 0)}
            {Enumeration("ApartmentState", 2, 2)}{HostInfo}<Nil N="ApplicationArguments" /></MS></Obj>
            """);
        while (true)
        {
            var (type, data) = await session.ReadMessageAsync();
            if (type == RunspacePoolState && Number(data, "RunspaceState") is var state and not 1)
            {
                Xunit.Assert.Equal(2, state); // opened
                return session;
            }
        }
    }

    /// <summary>Runs a script to its end: its output as text, and its state.</summary>
    public async Task<(List<string> Output, int State)> RunAsync(string script, string? argument = null) =>
        await FinishAsync(await StartAsync(script, argument));

    public async Task<Guid> StartAsync(string script, string? argument = null)
    {
        var pipeline = Guid.NewGuid();
        await WriteLineAsync($"<Command PSGuid='{pipeline}' />", "<CommandAck ");
        var arguments = argument is null
            ? ""
            : $"""<Obj RefId="20"><MS><Nil N="N" /><S N="V">{argument}</S></MS></Obj>""";
        string[] merges =
        [
            "MergeMyResult", "MergeToResult", "MergePreviousResults", "MergeError", "MergeWarning", "MergeVerbose",
            "MergeDebug", "MergeInformation",
        ];
        await SendAsync(
            pipeline,
            CreatePipeline,
            $"""
            <Obj RefId="0"><MS><B N="NoInput">true</B>{Enumeration("ApartmentState", 1, 2)}
            {Enumeration("RemoteStreamOptions", 2, 0)}<B N="AddToHistory">false</B>{HostInfo}
            <Obj N="PowerShell" RefId="4"><MS><B N="IsNested">false</B><Nil N="ExtraCmds" /><Obj N="Cmds" RefId="5"><LST>
            <Obj RefId="6"><MS><S N="Cmd">{new XText(script)}</S><B N="IsScript">true</B><Nil N="UseLocalScope" />
            {string.Concat(merges.Select((name, i) => Enumeration(name, 10 + i, 0)))}
            <Obj N="Args" RefId="19"><LST>{arguments}</LST></Obj></MS></Obj>
            </LST></Obj><Nil N="History" /><B N="RedirectShellErrorOutputPipe">false</B></MS></Obj>
            <B N="IsNested">false</B></MS></Obj>
            """);
        return pipeline;
    }

    /// <summary>The next object of the running script.</summary>
    public async Task<string> ReadOutputAsync()
    {
        while (true)
        {
            var (type, data) = await ReadMessageAsync();
            if (type == PipelineOutput)
            {
                return data.Value;
            }

            Xunit.Assert.False(type == PipelineState, "the script has ended");
        }
    }

    public Task StopAsync(Guid pipeline) => WriteLineAsync($"<Signal PSGuid='{pipeline}' />", "<SignalAck ");

    public async Task<(List<string> Output, int State)> FinishAsync(Guid pipeline)
    {
        var output = new List<string>();
        while (true)
        {
            var (type, data) = await ReadMessageAsync();
            if (type == PipelineOutput)
            {
                output.Add(data.Value);
            }
            else if (type == PipelineState)
            {
                await WriteLineAsync($"<Close PSGuid='{pipeline}' />", "<CloseAck ");
                return (output, Number(data, "PipelineState"));
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _reader.Dispose();
        await _stream.DisposeAsync();
    }

    private static string Enumeration(string name, int id, int value) =>
        $"""<Obj N="{name}" RefId="{id}"><ToString>{value}</ToString><I32>{value}</I32></Obj>""";

    private static int Number(XElement data, string name) =>
        (int)data.Descendants().First(element => (string?)element.Attribute("N") == name);

    private async Task SendAsync(Guid pipeline, uint type, string xml)
    {
        var data = Encoding.UTF8.GetBytes(xml.ReplaceLineEndings(""));
        var message = new byte[MessageHeaderLength + data.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(message, 2); // to the server
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(4), type);
        _pool.TryWriteBytes(message.AsSpan(8));
        pipeline.TryWriteBytes(message.AsSpan(24));
        data.CopyTo(message, MessageHeaderLength);

        _objectId++;
        for (var (at, number) = (0, 0UL); at < message.Length; at += FragmentLength, number++)
        {
            var length = Math.Min(FragmentLength, message.Length - at);
            var fragment = new byte[FragmentHeaderLength + length];
            BinaryPrimitives.WriteUInt64BigEndian(fragment, _objectId);
            BinaryPrimitives.WriteUInt64BigEndian(fragment.AsSpan(8), number);
            fragment[16] = (byte)((at == 0 ? 1 : 0) | (at + length == message.Length ? 2 : 0));
            BinaryPrimitives.WriteInt32BigEndian(fragment.AsSpan(17), length);
            message.AsSpan(at, length).CopyTo(fragment.AsSpan(FragmentHeaderLength));
            await WriteLineAsync(
                $"<Data Stream='Default' PSGuid='{pipeline}'>{Convert.ToBase64String(fragment)}</Data>", "<DataAck ");
        }
    }

    /// <summary>Sends a line and waits for its answer, without which PowerShell takes the next one out of order.</summary>
    private async Task WriteLineAsync(string line, string answer)
    {
        await _stream.WriteAsync(Encoding.ASCII.GetBytes(line + "\n"));
        await _stream.FlushAsync();
        while (await ReadLineAsync() is var received && !received.StartsWith(answer, StringComparison.Ordinal))
        {
            _received.Enqueue(received);
        }
    }

    private async Task<string> ReadLineAsync() =>
        await _reader.ReadLineAsync() ?? throw new EndOfStreamException("the session has ended");

    /// <summary>The next whole message.</summary>
    private async Task<(uint Type, XElement Data)> ReadMessageAsync()
    {
        while (true)
        {
            var line = _received.TryDequeue(out var received) ? received : await ReadLineAsync();
            if (!line.StartsWith("<Data ", StringComparison.Ordinal))
            {
                continue;
            }

            // A line may hold several fragments.
            var fragments = Convert.FromBase64String(XElement.Parse(line).Value);
            for (var at = 0; at < fragments.Length;)
            {
                var last = (fragments[at + 16] & 2) != 0;
                var length = BinaryPrimitives.ReadInt32BigEndian(fragments.AsSpan(at + 17));
                _message.Write(fragments, at + FragmentHeaderLength, length);
                at += FragmentHeaderLength + length;
                if (!last)
                {
                    continue;
                }

                Xunit.Assert.Equal(fragments.Length, at); // PowerShell sends each message in lines of its own
                var message = _message.ToArray();
                _message.SetLength(0);
                var xml = Encoding.UTF8.GetString(message.AsSpan(MessageHeaderLength)).TrimStart('\uFEFF');
                return (BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(4)), XElement.Parse(xml));
            }
        }
    }
}
