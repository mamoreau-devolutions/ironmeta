using System.Net.Security;
using System.Threading.Channels;
using Devolutions.HvManager.Core;
using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>
/// Async Hyper-V VMConnect session driver powered by <see cref="Devolutions.IronRdp"/> C# FFI.
/// Supports fast TCP + PCB V2 + TLS + current-user/explicit CredSSP + X.224 HYBRID, EGFX + K64,
/// dirty-rect BGRA8 blitting, MS-RDPEDISP dynamic resizing + fast-reconnect fallback, and
/// Enhanced -> Basic automatic fallback.
/// </summary>
public static class VmConnectSession
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan DisplayControlGrace = TimeSpan.FromMilliseconds(1200);

    private abstract record SessionOutcome
    {
        public sealed record Closed(string Reason) : SessionOutcome;
        public sealed record ReconnectResize(ushort Width, ushort Height, uint ScaleFactor) : SessionOutcome;
    }

    /// <summary>Runs a VMConnect session on a background task until disconnected or cancelled.</summary>
    public static Task RunAsync(
        VmConnectRequest request,
        ChannelReader<ConsoleInput> inputReader,
        ChannelWriter<ConsoleEvent> eventWriter,
        CancellationToken cancellationToken = default) =>
        Task.Run(() => RunCoreAsync(request, inputReader, eventWriter, cancellationToken), CancellationToken.None);

    private static async Task RunCoreAsync(
        VmConnectRequest request,
        ChannelReader<ConsoleInput> inputReader,
        ChannelWriter<ConsoleEvent> eventWriter,
        CancellationToken cancellationToken)
    {
        var current = request;
        var modeLabel = current.Mode == SessionMode.Enhanced ? "Enhanced Session" : "Basic Session";
        eventWriter.TryWrite(new ConsoleEvent.Connecting(
            $"Connecting to {current.VmName} on {current.Server.Host}:{current.Port} ({modeLabel})..."));

        var triedBasicFallback = false;
        while (!cancellationToken.IsCancellationRequested)
        {
            var connectedOnce = false;
            try
            {
                var outcome = await DriveSessionAsync(
                    current,
                    inputReader,
                    eventWriter,
                    () => connectedOnce = true,
                    cancellationToken).ConfigureAwait(false);

                if (outcome is SessionOutcome.Closed closed)
                {
                    eventWriter.TryWrite(new ConsoleEvent.Disconnected(closed.Reason));
                    return;
                }

                if (outcome is SessionOutcome.ReconnectResize resize)
                {
                    current = current with
                    {
                        Width = resize.Width,
                        Height = resize.Height,
                        ScaleFactor = resize.ScaleFactor,
                    };
                    continue;
                }
            }
            catch (OperationCanceledException)
            {
                eventWriter.TryWrite(new ConsoleEvent.Disconnected("Disconnected"));
                return;
            }
            catch (Exception ex)
            {
                if (!connectedOnce && current.Mode == SessionMode.Enhanced && !triedBasicFallback)
                {
                    triedBasicFallback = true;
                    current = current with { Mode = SessionMode.Basic };
                    eventWriter.TryWrite(new ConsoleEvent.Connecting(
                        $"Enhanced Session unavailable for {current.VmName} — connecting in Basic Session..."));
                    continue;
                }

                eventWriter.TryWrite(new ConsoleEvent.Error(ex.Message));
                return;
            }
        }
    }

    private static async Task<SessionOutcome> DriveSessionAsync(
        VmConnectRequest request,
        ChannelReader<ConsoleInput> inputReader,
        ChannelWriter<ConsoleEvent> eventWriter,
        System.Action markConnected,
        CancellationToken cancellationToken)
    {
        var config = BuildConfig(request);
        var host = request.Server.Host.Trim();
        var (package, kerberosConfig) = BuildAuth(request.Server);

        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(HandshakeTimeout);

        var (connResult, framed) = await VmConnectConnection.ConnectAsync(
            config: config,
            host: host,
            vmId: request.VmId,
            enhancedMode: request.Mode == SessionMode.Enhanced,
            useCurrentUser: request.Server.UseCurrentUser,
            enableEgfx: true,
            port: request.Port,
            package: package,
            kerberosConfig: kerberosConfig,
            cancellationToken: handshakeCts.Token).ConfigureAwait(false);

        var (sslStream, _) = framed.GetInner();
        try
        {
            markConnected();

            var desktopSize = connResult.DesktopSize;
            var width = desktopSize.Width;
            var height = desktopSize.Height;
            eventWriter.TryWrite(new ConsoleEvent.Connected(width, height, request.Mode));

            using var activeStage = ActiveStage.New(connResult);
            var image = DecodedImage.New(PixelFormat.BgrA32, width, height);
            try
            {
                var inputDb = InputDatabase.New();
                var needsFullFrame = true;
                var dcReadyNotified = false;
                (uint Width, uint Height, uint? Scale)? pendingResize = null;
                var dcGraceDeadline = DateTime.UtcNow + DisplayControlGrace;

                var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                try
                {
                    var pduTask = framed.ReadPdu(sessionCts.Token);
                    var inputTask = inputReader.WaitToReadAsync(sessionCts.Token).AsTask();

                while (true)
                {
                    Task? fallbackDelayTask = null;
                    if (request.Mode == SessionMode.Enhanced
                        && pendingResize is not null
                        && activeStage.DisplayControlState != DisplayControlState.Ready)
                    {
                        var remaining = dcGraceDeadline - DateTime.UtcNow;
                        fallbackDelayTask = remaining <= TimeSpan.Zero
                            ? Task.CompletedTask
                            : Task.Delay(remaining, sessionCts.Token);
                    }

                    Task completed = fallbackDelayTask is not null
                        ? await Task.WhenAny(pduTask, inputTask, fallbackDelayTask).ConfigureAwait(false)
                        : await Task.WhenAny(pduTask, inputTask).ConfigureAwait(false);

                    if (fallbackDelayTask is not null && completed == fallbackDelayTask)
                    {
                        if (pendingResize is { } pr)
                        {
                            pendingResize = null;
                            var targetW = (ushort)Math.Clamp(pr.Width, 200U, 8192U);
                            var targetH = (ushort)Math.Clamp(pr.Height, 200U, 8192U);
                            if (targetW != image.Width || targetH != image.Height)
                            {
                                await TryGracefulShutdownAsync(activeStage, framed).ConfigureAwait(false);
                                await sessionCts.CancelAsync().ConfigureAwait(false);
                                return new SessionOutcome.ReconnectResize(targetW, targetH, pr.Scale ?? request.ScaleFactor);
                            }
                        }

                        continue;
                    }

                    if (completed == pduTask)
                    {
                        var (action, payload) = await pduTask.ConfigureAwait(false);
                        pduTask = framed.ReadPdu(sessionCts.Token);

                        using var outputs = activeStage.Process(image, action, payload);
                        if (activeStage.TakeGraphicsOutputReset() is { } resetSize)
                        {
                            needsFullFrame = true;
                            eventWriter.TryWrite(new ConsoleEvent.DesktopResized(resetSize.Width, resetSize.Height));
                        }

                        var dirtyRects = new List<(ushort Left, ushort Top, ushort Right, ushort Bottom)>();
                        while (outputs.Next() is { } output)
                        {
                            using (output)
                            {
                                switch (output.EnumType)
                                {
                                    case ActiveStageOutputType.ResponseFrame:
                                        await framed.Write(Utils.VecU8ToByte(output.ResponseFrame)).ConfigureAwait(false);
                                        break;

                                    case ActiveStageOutputType.GraphicsUpdate:
                                    {
                                        var rect = output.GraphicsUpdate;
                                        dirtyRects.Add((rect.Left, rect.Top, rect.Right, rect.Bottom));
                                        break;
                                    }

                                    case ActiveStageOutputType.Terminate:
                                        await sessionCts.CancelAsync().ConfigureAwait(false);
                                        return new SessionOutcome.Closed("Session closed by remote host.");

                                    case ActiveStageOutputType.DeactivateAll:
                                    {
                                        // Cancel the background ReadPdu before driving the synchronous reactivation sequence.
                                        await sessionCts.CancelAsync().ConfigureAwait(false);
                                        try
                                        {
                                            await pduTask.ConfigureAwait(false);
                                        }
                                        catch
                                        {
                                        }

                                        var newSize = await RunReactivationAsync(activeStage, framed, cancellationToken)
                                            .ConfigureAwait(false);
                                        image.Dispose();
                                        image = DecodedImage.New(PixelFormat.BgrA32, newSize.Width, newSize.Height);
                                        needsFullFrame = true;
                                        dirtyRects.Clear();
                                        eventWriter.TryWrite(new ConsoleEvent.DesktopResized(newSize.Width, newSize.Height));

                                        // Restart linked cancellation + reader tasks.
                                        sessionCts.Dispose();
                                        sessionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                                        pduTask = framed.ReadPdu(sessionCts.Token);
                                        inputTask = inputReader.WaitToReadAsync(sessionCts.Token).AsTask();
                                        break;
                                    }
                                }
                            }
                        }

                        var dcReady = activeStage.DisplayControlState == DisplayControlState.Ready;
                        if (dcReady != dcReadyNotified)
                        {
                            dcReadyNotified = dcReady;
                            eventWriter.TryWrite(new ConsoleEvent.DisplayControlReady(dcReady));
                        }

                        if (dcReady && pendingResize is { } prReady)
                        {
                            pendingResize = null;
                            await SendDisplayResizeAsync(
                                activeStage, framed, image, prReady.Width, prReady.Height, prReady.Scale).ConfigureAwait(false);
                        }

                        if (dirtyRects.Count > 0)
                        {
                            EmitDirtyFrame(image, dirtyRects, ref needsFullFrame, eventWriter);
                        }
                    }
                    else if (completed == inputTask)
                    {
                        var canRead = await inputTask.ConfigureAwait(false);
                        if (!canRead)
                        {
                            await TryGracefulShutdownAsync(activeStage, framed).ConfigureAwait(false);
                            await sessionCts.CancelAsync().ConfigureAwait(false);
                            return new SessionOutcome.Closed("Disconnected");
                        }

                        inputTask = inputReader.WaitToReadAsync(sessionCts.Token).AsTask();

                        (ushort X, ushort Y)? pendingMove = null;
                        (uint Width, uint Height, uint? Scale)? latestResize = null;

                        while (inputReader.TryRead(out var cmd))
                        {
                            if (cmd is ConsoleInput.Disconnect)
                            {
                                await TryGracefulShutdownAsync(activeStage, framed).ConfigureAwait(false);
                                await sessionCts.CancelAsync().ConfigureAwait(false);
                                return new SessionOutcome.Closed("Disconnected by user");
                            }

                            if (cmd is ConsoleInput.MouseMove move)
                            {
                                pendingMove = (move.X, move.Y);
                                continue;
                            }

                            if (cmd is ConsoleInput.Resize rz)
                            {
                                latestResize = (rz.Width, rz.Height, rz.ScaleFactor);
                                continue;
                            }

                            if (pendingMove is { } pm)
                            {
                                pendingMove = null;
                                await SendOperationAsync(
                                    activeStage, image, inputDb, framed, MousePosition.New(pm.X, pm.Y).AsMoveOperation())
                                    .ConfigureAwait(false);
                            }

                            await DispatchInputCommandAsync(activeStage, image, inputDb, framed, cmd).ConfigureAwait(false);
                        }

                        if (pendingMove is { } finalMove)
                        {
                            await SendOperationAsync(
                                activeStage, image, inputDb, framed, MousePosition.New(finalMove.X, finalMove.Y).AsMoveOperation())
                                .ConfigureAwait(false);
                        }

                        if (latestResize is { } lr)
                        {
                            var adjW = AdjustDisplayDimension(lr.Width, evenWidth: true);
                            var adjH = AdjustDisplayDimension(lr.Height, evenWidth: false);
                            uint? clampedScale = lr.Scale is >= 100 and <= 500 ? lr.Scale : null;
                            if (activeStage.DisplayControlState == DisplayControlState.Ready)
                            {
                                await SendDisplayResizeAsync(activeStage, framed, image, adjW, adjH, clampedScale)
                                    .ConfigureAwait(false);
                            }
                            else if (request.Mode == SessionMode.Enhanced)
                            {
                                if (DateTime.UtcNow >= dcGraceDeadline)
                                {
                                    var tw = (ushort)Math.Clamp(adjW, 200U, 8192U);
                                    var th = (ushort)Math.Clamp(adjH, 200U, 8192U);
                                    if (tw != image.Width || th != image.Height)
                                    {
                                        await TryGracefulShutdownAsync(activeStage, framed).ConfigureAwait(false);
                                        await sessionCts.CancelAsync().ConfigureAwait(false);
                                        return new SessionOutcome.ReconnectResize(tw, th, clampedScale ?? request.ScaleFactor);
                                    }
                                }
                                else
                                {
                                    pendingResize = (adjW, adjH, clampedScale);
                                }
                            }
                        }
                    }
                }
                }
                finally
                {
                    sessionCts.Dispose();
                }
            }
            finally
            {
                image.Dispose();
            }
        }
        finally
        {
            sslStream.Dispose();
        }
    }

    private static Config BuildConfig(VmConnectRequest request)
    {
        var builder = ConfigBuilder.New();
        if (request.Server.UseCurrentUser)
        {
            builder.WithUsernameAndPassword("vmconnect", "");
        }
        else
        {
            var user = request.Server.Username.Trim();
            var slash = user.IndexOf('\\', StringComparison.Ordinal);
            if (slash > 0)
            {
                builder.Domain = user[..slash];
                builder.WithUsernameAndPassword(user[(slash + 1)..], request.Server.Password);
            }
            else
            {
                builder.WithUsernameAndPassword(user, request.Server.Password);
            }
        }

        // IMPORTANT: IronRDP FFI ConfigBuilder.SetDesktopSize parameter order is (height, width)!
        builder.SetDesktopSize(request.Height, request.Width);
        builder.EnableTls = true;
        builder.EnableCredssp = true;
        builder.EnableServerPointer = false;
        builder.PointerSoftwareRendering = false;
        builder.ClientName = "hvmanager";
        builder.ClientDir = @"C:\Windows\System32\mstscax.dll";
        builder.ClientBuild = 0;
        builder.KeyboardLayout = 0x0409;
        builder.KeyboardType = KeyboardType.IbmEnhanced;
        builder.KeyboardSubtype = 0;
        builder.KeyboardFunctionalKeysCount = 12;
        builder.ImeFileName = "";
        builder.DigProductId = "";
        builder.SupportDynVcGfxProtocol = true;
        builder.EnableCompression = true;
        if (request.ScaleFactor is >= 100 and <= 500)
        {
            builder.DesktopScaleFactor = request.ScaleFactor;
        }

        var perf = PerformanceFlags.NewEmpty();
        perf.AddFlag(PerformanceFlagsType.DisableWallpaper);
        perf.AddFlag(PerformanceFlagsType.DisableFullWindowDrag);
        perf.AddFlag(PerformanceFlagsType.DisableMenuAnimations);
        perf.AddFlag(PerformanceFlagsType.DisableTheming);
        builder.PerformanceFlags = perf;

        return builder.Build();
    }

    private static (CredsspPackage Package, KerberosConfig? KerberosConfig) BuildAuth(ServerConnectionConfig server)
    {
        var package = server.AuthMethod switch
        {
            AuthMethod.Ntlm => CredsspPackage.Ntlm,
            AuthMethod.Kerberos => CredsspPackage.Kerberos,
            _ => CredsspPackage.Negotiate,
        };
        KerberosConfig? krb = null;
        if (!string.IsNullOrWhiteSpace(server.KdcUrl))
        {
            krb = KerberosConfig.NewWithKdcUrl(server.KdcUrl.Trim());
        }

        return (package, krb);
    }

    private static async Task<DesktopSize> RunReactivationAsync(
        ActiveStage activeStage, Framed<SslStream> framed, CancellationToken cancellationToken)
    {
        var activation = activeStage.CreateConnectionActivation();
        var writeBuf = WriteBuf.New();

        while (activation.State.Type != ConnectionActivationStateType.Finalized)
        {
            writeBuf.Clear();
            var hint = activation.NextPduHint();
            Written written;
            if (hint is not null)
            {
                var pdu = await framed.ReadByHint(hint, cancellationToken).ConfigureAwait(false);
                written = activation.Step(pdu, writeBuf);
            }
            else
            {
                written = activation.StepNoInput(writeBuf);
            }

            if (written.WrittenType != WrittenType.Nothing && written.Size.IsSome())
            {
                var outBytes = new byte[(int)written.Size.Get()];
                writeBuf.ReadIntoBuf(outBytes);
                await framed.Write(outBytes).ConfigureAwait(false);
            }
        }

        var finalized = activation.State.Finalized;
        activeStage.Reactivate(
            activation.IoChannelId,
            activation.UserChannelId,
            finalized.ShareId,
            finalized.EnableServerPointer,
            finalized.PointerSoftwareRendering,
            finalized.StaticChannelChunkSize,
            finalized.WindowSupportLevel);
        return finalized.DesktopSize;
    }

    private static async Task DispatchInputCommandAsync(
        ActiveStage activeStage,
        DecodedImage image,
        InputDatabase inputDb,
        Framed<SslStream> framed,
        ConsoleInput cmd)
    {
        switch (cmd)
        {
            case ConsoleInput.MouseButtonInput mb:
            {
                var btn = MouseButton.New(mb.Button);
                var op = mb.Pressed ? btn.AsOperationMouseButtonPressed() : btn.AsOperationMouseButtonReleased();
                await SendOperationAsync(activeStage, image, inputDb, framed, op).ConfigureAwait(false);
                break;
            }
            case ConsoleInput.MouseWheel wheel:
                await SendOperationAsync(
                    activeStage, image, inputDb, framed, WheelRotations.New(wheel.Vertical, wheel.Delta).AsOperation())
                    .ConfigureAwait(false);
                break;
            case ConsoleInput.Key key:
            {
                var sc = Scancode.FromU8(key.Extended, key.Code);
                var op = key.Pressed ? sc.AsOperationKeyPressed() : sc.AsOperationKeyReleased();
                await SendOperationAsync(activeStage, image, inputDb, framed, op).ConfigureAwait(false);
                break;
            }
            case ConsoleInput.UnicodeChar uc:
            {
                var ch = Devolutions.IronRdp.Char.New(uc.Ch);
                var op = uc.Pressed ? ch.AsOperationUnicodeKeyPressed() : ch.AsOperationUnicodeKeyReleased();
                await SendOperationAsync(activeStage, image, inputDb, framed, op).ConfigureAwait(false);
                break;
            }
            case ConsoleInput.SendCtrlAltDel:
            {
                var ctrl = Scancode.FromU8(KeyMap.LeftCtrl.Extended, KeyMap.LeftCtrl.Code);
                var alt = Scancode.FromU8(KeyMap.LeftAlt.Extended, KeyMap.LeftAlt.Code);
                var del = Scancode.FromU8(KeyMap.DeleteKey.Extended, KeyMap.DeleteKey.Code);
                await SendOperationAsync(activeStage, image, inputDb, framed, ctrl.AsOperationKeyPressed()).ConfigureAwait(false);
                await SendOperationAsync(activeStage, image, inputDb, framed, alt.AsOperationKeyPressed()).ConfigureAwait(false);
                await SendOperationAsync(activeStage, image, inputDb, framed, del.AsOperationKeyPressed()).ConfigureAwait(false);
                await SendOperationAsync(activeStage, image, inputDb, framed, del.AsOperationKeyReleased()).ConfigureAwait(false);
                await SendOperationAsync(activeStage, image, inputDb, framed, alt.AsOperationKeyReleased()).ConfigureAwait(false);
                await SendOperationAsync(activeStage, image, inputDb, framed, ctrl.AsOperationKeyReleased()).ConfigureAwait(false);
                break;
            }
            case ConsoleInput.TypeText tt:
            {
                var enter = Scancode.FromU8(KeyMap.EnterKey.Extended, KeyMap.EnterKey.Code);
                foreach (var c in tt.Text)
                {
                    if (c == '\n')
                    {
                        await SendOperationAsync(activeStage, image, inputDb, framed, enter.AsOperationKeyPressed()).ConfigureAwait(false);
                        await SendOperationAsync(activeStage, image, inputDb, framed, enter.AsOperationKeyReleased()).ConfigureAwait(false);
                    }
                    else if (c != '\r')
                    {
                        var ch = Devolutions.IronRdp.Char.New(c);
                        await SendOperationAsync(activeStage, image, inputDb, framed, ch.AsOperationUnicodeKeyPressed()).ConfigureAwait(false);
                        await SendOperationAsync(activeStage, image, inputDb, framed, ch.AsOperationUnicodeKeyReleased()).ConfigureAwait(false);
                    }
                }

                break;
            }
        }
    }

    private static async Task SendOperationAsync(
        ActiveStage activeStage,
        DecodedImage image,
        InputDatabase inputDb,
        Framed<SslStream> framed,
        Operation op)
    {
        var events = inputDb.Apply(op);
        using var outputs = activeStage.ProcessFastpathInput(image, events);
        await WriteOutputsAsync(outputs, framed).ConfigureAwait(false);
    }

    private static async Task SendDisplayResizeAsync(
        ActiveStage activeStage,
        Framed<SslStream> framed,
        DecodedImage image,
        uint width,
        uint height,
        uint? scaleFactor)
    {
        var adjW = AdjustDisplayDimension(width, evenWidth: true);
        var adjH = AdjustDisplayDimension(height, evenWidth: false);
        if (image.Width == adjW && image.Height == adjH && scaleFactor is null)
        {
            return;
        }

        using var outputs = scaleFactor is { } sf
            ? activeStage.EncodedResizeWithScale(adjW, adjH, sf)
            : activeStage.EncodedResize(adjW, adjH);
        if (outputs is not null)
        {
            await WriteOutputsAsync(outputs, framed).ConfigureAwait(false);
        }
    }

    private static async Task TryGracefulShutdownAsync(ActiveStage activeStage, Framed<SslStream> framed)
    {
        try
        {
            using var outputs = activeStage.GracefulShutdown();
            await WriteOutputsAsync(outputs, framed).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static async Task WriteOutputsAsync(ActiveStageOutputIterator outputs, Framed<SslStream> framed)
    {
        while (outputs.Next() is { } output)
        {
            using (output)
            {
                if (output.EnumType == ActiveStageOutputType.ResponseFrame)
                {
                    await framed.Write(Utils.VecU8ToByte(output.ResponseFrame)).ConfigureAwait(false);
                }
            }
        }
    }

    private static void EmitDirtyFrame(
        DecodedImage image,
        List<(ushort Left, ushort Top, ushort Right, ushort Bottom)> rects,
        ref bool needsFullFrame,
        ChannelWriter<ConsoleEvent> eventWriter)
    {
        var w = image.Width;
        var h = image.Height;
        if (w == 0 || h == 0)
        {
            return;
        }

        var fullSize = (int)image.DataSize;
        var fullBuf = new byte[fullSize];
        image.FillData(fullBuf);

        if (needsFullFrame)
        {
            needsFullFrame = false;
            eventWriter.TryWrite(new ConsoleEvent.FrameRegion(w, h, 0, 0, w, h, fullBuf));
            return;
        }

        ushort minX = ushort.MaxValue;
        ushort minY = ushort.MaxValue;
        ushort maxX = 0;
        ushort maxY = 0;
        foreach (var (l, t, r, b) in rects)
        {
            if (l < minX) minX = l;
            if (t < minY) minY = t;
            if (r > maxX) maxX = r;
            if (b > maxY) maxY = b;
        }

        var x0 = Math.Min(minX, (ushort)(w - 1));
        var y0 = Math.Min(minY, (ushort)(h - 1));
        var x1 = Math.Min(maxX, (ushort)(w - 1));
        var y1 = Math.Min(maxY, (ushort)(h - 1));
        if (x1 < x0 || y1 < y0)
        {
            return;
        }

        var rw = (ushort)(x1 - x0 + 1);
        var rh = (ushort)(y1 - y0 + 1);
        if (x0 == 0 && y0 == 0 && rw == w && rh == h)
        {
            eventWriter.TryWrite(new ConsoleEvent.FrameRegion(w, h, 0, 0, w, h, fullBuf));
            return;
        }

        var rowBytes = rw * 4;
        var stride = w * 4;
        var region = new byte[rowBytes * rh];
        for (var row = 0; row < rh; row++)
        {
            var srcOffset = ((y0 + row) * stride) + (x0 * 4);
            Buffer.BlockCopy(fullBuf, srcOffset, region, row * rowBytes, rowBytes);
        }

        eventWriter.TryWrite(new ConsoleEvent.FrameRegion(w, h, x0, y0, rw, rh, region));
    }

    private static uint AdjustDisplayDimension(uint value, bool evenWidth)
    {
        var clamped = Math.Clamp(value, 200U, 8192U);
        return evenWidth ? clamped & ~1U : clamped;
    }
}
