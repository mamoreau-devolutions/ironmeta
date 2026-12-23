using System.Collections.Concurrent;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronPosh.Server;

/// <summary>What a client asks for when it opens a session.</summary>
/// <param name="Client">Who it is.</param>
/// <param name="ConfigurationName">The session configuration: <c>Microsoft.PowerShell</c> for Windows PowerShell.</param>
/// <param name="Name">The name of the session.</param>
/// <param name="NoProfile">Whether the profile of the user is not wanted.</param>
public sealed record ShellRequest(ClientIdentity Client, string ConfigurationName, string? Name, bool NoProfile);

/// <summary>
/// Gives the PowerShell for a new session, not opened yet: a <see cref="LocalPowerShell"/>, a
/// <see cref="SimulatedPowerShell"/>, a transport to another server. Null refuses the client.
/// </summary>
public delegate ValueTask<IPsrpTransport?> ShellFactory(ShellRequest request, CancellationToken cancellationToken);

/// <summary>The limits of a <see cref="WinRmShellService"/>.</summary>
public sealed record WinRmShellServiceOptions
{
    /// <summary>The most sessions at once, those whose clients are gone included.</summary>
    public int MaxShells { get; init; } = 100;

    /// <summary>
    /// The most pipelines of a session, those that have ended but that its client did not close included.
    /// </summary>
    public int MaxPipelines { get; init; } = 1000;

    /// <summary>
    /// How many bytes of output of a session wait for its client, about. Its PowerShell is not read further until the client
    /// takes some. While a request needs it to go on it may be four times as much, and from twice as much on, requests that
    /// send are refused.
    /// </summary>
    public int MaxWaitingOutput { get; init; } = 16 << 20;

    /// <summary>Ends a session after this time without any request.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromHours(2);

    /// <summary>Told what went wrong with the sessions. Called concurrently.</summary>
    public Action<Exception>? OnFailure { get; init; }
}

/// <summary>
/// PowerShell sessions in WinRM shells, as a Windows server offers them. Serve it with a <see cref="WinRmServer"/>.
/// </summary>
/// <remarks>
/// A session is its client's, on whatever connection: it outlives them, until the client deletes it, or does not use it
/// for some time. Sessions cannot be disconnected.
/// </remarks>
public sealed class WinRmShellService : IWinRmService, IAsyncDisposable
{
    private readonly ShellFactory _factory;
    private readonly ConcurrentDictionary<string, ServerShell> _shells = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The sessions that are not among the shells yet; under a lock of the shells.</summary>
    private int _opening;
    private bool _isDisposed;

    /// <summary>The same PowerShell for each session.</summary>
    public WinRmShellService(Func<IPsrpTransport> factory, WinRmShellServiceOptions? options = null)
        : this((_, _) => ValueTask.FromResult<IPsrpTransport?>(factory()), options) => ArgumentNullException.ThrowIfNull(factory);

    public WinRmShellService(ShellFactory factory, WinRmShellServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _factory = factory;
        Options = options ?? new();
    }

    public WinRmShellServiceOptions Options { get; }

    /// <summary>How many sessions there are.</summary>
    public int ShellCount => _shells.Count;

    public IWinRmSession OpenSession(ClientIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return new Session(this, identity);
    }

    /// <summary>Ends all sessions.</summary>
    public async ValueTask DisposeAsync()
    {
        lock (_shells)
        {
            _isDisposed = true;
        }

        foreach (var shell in _shells.Values)
        {
            await RemoveAsync(shell).ConfigureAwait(false);
        }
    }

    private async ValueTask RemoveAsync(ServerShell shell)
    {
        _shells.TryRemove(shell.Id, out _);
        await shell.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>The requests of one connection.</summary>
    private sealed class Session(WinRmShellService service, ClientIdentity client) : IWinRmSession
    {
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        public async Task<string> RespondAsync(string envelope, CancellationToken cancellationToken)
        {
            var messageId = "";
            try
            {
                var document = Xml.Parse(envelope);
                var header = document.Child("Header") ?? throw Refuse("w:SchemaValidationError", "the request has no header");
                var body = document.Child("Body") ?? throw Refuse("w:SchemaValidationError", "the request has no body");
                messageId = header.Child("MessageID")?.Text.Trim() ?? "";
                var action = header.Child("Action")?.Text.Trim();
                var answer = action == Actions.Create
                    ? await service.CreateAsync(client, header, body, cancellationToken).ConfigureAwait(false)
                    : await service.RespondAsync(service.Find(client, header), action, header, body, cancellationToken)
                        .ConfigureAwait(false);
                return Envelope(messageId, $"{action}Response", answer);
            }
            catch (WsManFaultException e)
            {
                return Inspect.FaultEnvelope(messageId, e.Fault);
            }
            catch (Exception e) when (e is WsManException or FormatException)
            {
                return Inspect.FaultEnvelope(messageId, Refuse("w:SchemaValidationError", e.Message).Fault);
            }
            catch (WinRmFaultException e)
            {
                // Of a server behind this one.
                return Inspect.FaultEnvelope(messageId, e.Fault);
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                service.Options.OnFailure?.Invoke(e);
                var reason = e is PsrpException or PowerShellException ? e.Message : "the session failed";
                return Inspect.FaultEnvelope(messageId, Refuse("w:InternalError", reason, isSender: false).Fault);
            }
        }

        private static string Envelope(string relatesTo, string action, string body) =>
            $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:a=\"{Ns.Addressing}\" xmlns:w=\"{Ns.WsMan}\" xmlns:p=\"{Ns.MsWsMan}\" " +
            $"xmlns:rsp=\"{Shell.Namespace}\"><s:Header><a:Action>{Xml.Escape(action)}</a:Action>" +
            $"<a:MessageID>uuid:{Shell.Format(Guid.NewGuid())}</a:MessageID><a:To>{Ns.Anonymous}</a:To>" +
            $"<a:RelatesTo>{Xml.Escape(relatesTo)}</a:RelatesTo></s:Header><s:Body>{body}</s:Body></s:Envelope>";
    }

    internal static WsManFaultException Refuse(string subcode, string reason, uint? code = null, bool isSender = true) => new(new Fault
    {
        Code = isSender ? "s:Sender" : "s:Receiver",
        Subcode = subcode,
        Reason = reason,
        WsManCode = code,
    });

    private ServerShell Find(ClientIdentity client, Element header)
    {
        var id = header.Child("SelectorSet")?.ChildrenNamed("Selector")
            .FirstOrDefault(s => s.Attribute("Name") == "ShellId")?.Text.Trim() ?? "";

        // Others are not told that there is one.
        return _shells.TryGetValue(id, out var shell) && shell.Owner == client.Name
            ? shell
            : throw Refuse("w:InvalidSelectors", $"there is no shell {id}", Shell.ShellNotFound);
    }

    private async Task<string> CreateAsync(
        ClientIdentity client, Element header, Element body, CancellationToken cancellationToken)
    {
        var request = body.Child("Shell") ?? throw Refuse("w:SchemaValidationError", "expected rsp:Shell");
        var resource = header.Child("ResourceURI")?.Text.Trim() ?? "";
        const string Prefix = Shell.PowerShellNamespace + "/";
        if (!resource.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw Refuse("w:InvalidResourceURI", $"{resource} is not a PowerShell configuration");
        }

        var asked = request.Attribute("ShellId");
        var poolId = Guid.TryParse(asked, out var given) ? given : Guid.NewGuid();
        var creation = Convert.FromBase64String(request.Child("creationXml")?.Text
            ?? throw Refuse("w:SchemaValidationError", "expected creationXml"));
        var noProfile = header.Child("OptionSet")?.ChildrenNamed("Option")
            .Any(o => o.Attribute("Name") == "WINRS_NOPROFILE" && bool.TryParse(o.Text, out var isSet) && isSet) == true;

        // Windows' client asks for it unless it is told not to, and does not take data that is not in this form then.
        var compression = header.Child("CompressionType")?.Text.Trim();
        if (compression is not (null or ShellCompression.Name))
        {
            throw Refuse("w:UnsupportedFeature", $"{compression} is not a compression that the server has");
        }

        // The factory may take a while, in which others ask as well.
        lock (_shells)
        {
            if (_shells.Count + _opening >= Options.MaxShells)
            {
                throw Refuse("w:QuotaLimit", $"there are {Options.MaxShells} shells already");
            }

            _opening++;
        }

        ServerShell? shell = null;
        bool isAdded;
        try
        {
            var transport = await _factory(
                new ShellRequest(client, resource[Prefix.Length..], request.Attribute("Name"), noProfile), cancellationToken)
                .ConfigureAwait(false) ?? throw new WsManFaultException(Inspect.AccessDenied("access is denied"));
            shell = new ServerShell(Shell.Format(poolId), client.Name, transport, this) { IsCompressed = compression is not null };
        }
        finally
        {
            lock (_shells)
            {
                _opening--;
                isAdded = shell is not null && !_isDisposed && _shells.TryAdd(shell.Id, shell);
            }
        }

        if (!isAdded)
        {
            await shell.DisposeAsync().ConfigureAwait(false);
            throw Refuse("w:AlreadyExists", $"there is a shell {shell.Id} already");
        }

        try
        {
            await shell.OpenAsync(poolId, creation, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await RemoveAsync(shell).ConfigureAwait(false);
            throw;
        }

        // The client of Windows wants them in this order, and an address that it can use.
        var address = header.Child("To")?.Text.Trim() is { Length: > 0 } to ? to : Ns.Anonymous;
        return $"<x:ResourceCreated xmlns:x=\"{Ns.Transfer}\"><a:Address>{Xml.Escape(address)}</a:Address><a:ReferenceParameters>" +
            $"<w:ResourceURI>{Xml.Escape(resource)}</w:ResourceURI><w:SelectorSet><w:Selector Name=\"ShellId\">{shell.Id}" +
            "</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated>" +
            $"<rsp:Shell><rsp:ShellId>{shell.Id}</rsp:ShellId><rsp:ResourceUri>{Xml.Escape(resource)}</rsp:ResourceUri>" +
            $"<rsp:Owner>{Xml.Escape(client.Name)}</rsp:Owner><rsp:InputStreams>stdin pr</rsp:InputStreams>" +
            "<rsp:OutputStreams>stdout</rsp:OutputStreams>" +
            $"<rsp:CompressionMode>{(shell.IsCompressed ? "XpressCompression" : "NoCompression")}</rsp:CompressionMode></rsp:Shell>";
    }

    private async Task<string> RespondAsync(
        ServerShell shell, string? action, Element header, Element body, CancellationToken cancellationToken)
    {
        using var use = shell.Use();
        switch (action)
        {
            case Shell.Command:
                var line = Required(body, "CommandLine");
                var commandId = Guid.TryParse(line.Attribute("CommandId"), out var given) ? given : Guid.NewGuid();
                var creation = string.Concat(line.ChildrenNamed("Arguments").Select(a => a.Text));
                await shell.CreateCommandAsync(commandId, Convert.FromBase64String(creation), cancellationToken).ConfigureAwait(false);
                return $"<rsp:CommandResponse><rsp:CommandId>{Shell.Format(commandId)}</rsp:CommandId></rsp:CommandResponse>";
            case Shell.Send:
                foreach (var stream in Required(body, "Send").ChildrenNamed("Stream"))
                {
                    await shell.SendAsync(
                        CommandOf(stream),
                        stream.Attribute("Name") == "pr" ? PsrpStream.PromptResponse : PsrpStream.Default,
                        DataOf(stream),
                        cancellationToken).ConfigureAwait(false);
                }

                return "<rsp:SendResponse/>";
            case Shell.Receive:
                var desired = Required(Required(body, "Receive"), "DesiredStream");
                var maxEnvelope = long.TryParse(header.Child("MaxEnvelopeSize")?.Text.Trim(), out var size) ? size : long.MaxValue;
                return await shell.ReceiveAsync(CommandOf(desired), Timeout(), maxEnvelope, cancellationToken).ConfigureAwait(false);
            case Shell.Signal:
                var signal = Required(body, "Signal");
                await shell.SignalAsync(
                    CommandOf(signal), signal.Child("Code")?.Text.Trim() == Shell.TerminateCode, Timeout(), cancellationToken).ConfigureAwait(false);
                return "<rsp:SignalResponse/>";
            case Actions.Delete:
                _shells.TryRemove(shell.Id, out _);
                await shell.CloseAsync(Timeout(), cancellationToken).ConfigureAwait(false);
                return "";
            default:
                throw Refuse("a:ActionNotSupported", $"{action} is not supported");
        }

        TimeSpan Timeout() => header.Child("OperationTimeout") is { } element && Request.ParseDuration(element.Text) is { } ms
            ? TimeSpan.FromMilliseconds(Math.Min(ms, 3_600_000))
            : TimeSpan.FromMinutes(1);

        byte[] DataOf(Element stream)
        {
            var data = Convert.FromBase64String(stream.Text);
            try
            {
                return shell.IsCompressed ? ShellCompression.Unwrap(data) : data;
            }
            catch (PsrpException e)
            {
                throw Refuse("w:SchemaValidationError", e.Message);
            }
        }

        static Element Required(Element parent, string name) =>
            parent.Child(name) ?? throw Refuse("w:SchemaValidationError", $"expected rsp:{name}");

        static Guid CommandOf(Element element) => element.Attribute("CommandId") is not { } text
            ? Guid.Empty
            : Guid.TryParse(text, out var id) ? id : throw Refuse("w:SchemaValidationError", $"{text} is not a command");
    }

    /// <summary>The session ended without its client, or has not been used for too long.</summary>
    internal void Forget(ServerShell shell, Exception? reason)
    {
        if (reason is not null)
        {
            Options.OnFailure?.Invoke(reason);
        }

        if (_shells.TryRemove(shell.Id, out _))
        {
            _ = shell.DisposeAsync().AsTask();
        }
    }
}
