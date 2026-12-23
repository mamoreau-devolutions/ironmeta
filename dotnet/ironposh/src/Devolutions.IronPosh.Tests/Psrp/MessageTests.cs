using Devolutions.IronPosh.Psrp;
using Xunit;

namespace Devolutions.IronPosh.Tests.Psrp;

public class MessageTests
{
    private static T Roundtrip<T>(T body, Func<PsValue, T> read)
        where T : IPsrpBody =>
        read(ClixmlReader.Read(ClixmlWriter.Write(body.ToValue())));

    [Fact]
    public void Header_is_checked()
    {
        var message = PsrpMessage.Create(
            PsrpDestination.Client, PsrpMessageType.SessionCapability, Guid.NewGuid(), Guid.Empty,
            SessionCapability.Default.ToValue());
        var read = PsrpMessage.Decode(message.Encode());
        Assert.Equal(message.PoolId, read.PoolId);
        Assert.Equal(SessionCapability.Default, SessionCapability.Read(read.ReadValue()));

        Assert.Throws<PsrpException>(() => PsrpMessage.Decode(new byte[39]));
        Assert.Throws<PsrpException>(() => PsrpMessage.Decode(new byte[40]));
        Assert.True((message with { Data = default }).ReadValue().IsNull);
        Assert.Throws<PsrpException>(() => (message with { Data = new byte[] { 0xFF } }).ReadValue());
    }

    [Fact]
    public void Session_messages_survive()
    {
        var arguments = PsDictionary.PrimitiveDictionary();
        arguments.Set("a", 1);
        var pool = new InitRunspacePool(1, 5, PsHostInfo.WithUi(new() { WindowTitle = "Title" }), arguments);
        var read = Roundtrip(pool, InitRunspacePool.Read);
        Assert.Equal(pool with { ApplicationArguments = null }, read with { ApplicationArguments = null });
        Assert.Equal(1, read.ApplicationArguments!["a"]!.AsInt32());

        Same(new ConnectRunspacePool(1, 2), ConnectRunspacePool.Read);
        Same(new ConnectRunspacePool(), ConnectRunspacePool.Read);
        Same(new RunspacePoolInitData(1, 2), RunspacePoolInitData.Read);
        Same(new PublicKeyMessage("abc"), PublicKeyMessage.Read);
        Same(new EncryptedSessionKeyMessage("abc"), EncryptedSessionKeyMessage.Read);
        Same(new SetMaxRunspaces(3, 4), SetMaxRunspaces.Read);
        Same(new SetMinRunspaces(3, 4), SetMinRunspaces.Read);
        Same(new RunspacePoolRequest(4), RunspacePoolRequest.Read);
        Same(new RunspaceAvailability(true, 4), RunspaceAvailability.Read);
        Same(new RunspaceAvailability(7L, 4), RunspaceAvailability.Read);
        Same(new RunspacePoolStateMessage(PsRunspacePoolState.Opened), RunspacePoolStateMessage.Read);
        Same(new PipelineStateMessage(PsPipelineState.Completed), PipelineStateMessage.Read);
        Same(new PsProgressRecord(1, "Copying", "file") { PercentComplete = 5, IsCompleted = true }, PsProgressRecord.Read);

        static void Same<T>(T body, Func<PsValue, T> read)
            where T : IPsrpBody => Assert.Equal(body, Roundtrip(body, read));
    }

    [Fact]
    public void Missing_properties_are_errors()
    {
        var empty = new PsObject();
        Assert.Throws<PsrpException>(() => SessionCapability.Read(empty));
        Assert.Throws<PsrpException>(() => SessionCapability.Read(PsObject.Create(("protocolversion", 2))));
        Assert.Throws<PsrpException>(() => InitRunspacePool.Read(empty));
        Assert.Throws<PsrpException>(() => CreatePipeline.Read(empty));
        Assert.Throws<PsrpException>(() => PipelineStateMessage.Read("text"));
        Assert.Throws<PsrpException>(() => PsHostCall.Read(empty));
    }

    [Fact]
    public void Pipeline_of_a_real_session_is_read()
    {
        var pipeline = CreatePipeline.Read(ClixmlReader.Read(Vectors.Text("create_pipeline.xml")));

        Assert.True(pipeline.NoInput);
        Assert.False(pipeline.AddToHistory);
        Assert.False(pipeline.IsNested);
        Assert.Equal(PsApartmentState.Unknown, pipeline.ApartmentState);
        Assert.Equal(PsStreamOptions.None, pipeline.StreamOptions);
        Assert.True(pipeline.HostInfo is { IsHostNull: true, IsUiNull: true, IsRawUiNull: true, UseRunspaceHost: true });
        Assert.Equal(new PsSize(120, 3000), pipeline.HostInfo.Console!.BufferSize);
        Assert.True(pipeline.RedirectShellErrorOutputPipe);
        Assert.Null(pipeline.History);
        var commands = Assert.Single(pipeline.Statements);
        Assert.Equal(["Invoke-Expression", "Out-String"], commands.Select(c => c.Text));
        Assert.All(commands, c => Assert.True(c is { IsScript: false, UseLocalScope: null, MergeErrors: false }));
        var parameter = Assert.Single(commands[0].Parameters);
        Assert.Equal(("Command", "ls"), (parameter.Name, parameter.Value.AsString()));
        Assert.Single(commands[1].Parameters);
    }

    [Fact]
    public void Pipelines_survive()
    {
        var pipeline = new CreatePipeline(
        [
            [new PsCommand("Set-Location") { Parameters = [new(null, "/")] }],
            [
                new PsCommand("$input | % { $_ }", IsScript: true) { UseLocalScope = true, MergeErrors = true },
                new PsCommand("Out-String") { Parameters = [new("Stream", true), new("Width", 5)], MergePreviousResults = true },
            ],
        ])
        {
            NoInput = false,
            AddToHistory = true,
            History = "text",
            StreamOptions = PsStreamOptions.AddInvocationInfo,
        };

        var read = Roundtrip(pipeline, CreatePipeline.Read);

        Assert.Equal(pipeline with { Statements = read.Statements }, read);
        Assert.Equal([1, 2], read.Statements.Select(s => s.Count));
        var script = read.Statements[1][0];
        Assert.True(script is { IsScript: true, UseLocalScope: true, MergeErrors: true, MergeOtherStreams: false });
        Assert.True(read.Statements[1][1].MergePreviousResults);
        Assert.Equal(pipeline.Statements[1][1].Parameters, read.Statements[1][1].Parameters);
        Assert.Null(read.Statements[0][0].Parameters[0].Name);
    }

    /// <summary>A proxy writes again what it has read: each stream must go where the client wants it.</summary>
    [Fact]
    public void Streams_go_where_they_did()
    {
        string[] names =
        [
            "MergeMyResult", "MergeToResult", "MergePreviousResults", "MergeError", "MergeWarning", "MergeVerbose", "MergeDebug",
            "MergeInformation",
        ];
        for (var i = 0; i < names.Length; i++)
        {
            var pipeline = new CreatePipeline([[new PsCommand("a")]]).ToValue();
            var command = ((PsCollection)pipeline["PowerShell"]!["Cmds"]!)[0];
            ((PsObject)command).Properties.Set(names[i], PsEnums.ResultTypes(PsResultStreams.Null));

            var written = CreatePipeline.Read(pipeline).ToValue();

            Assert.True(PsValue.DeepEquals(pipeline, written), names[i]);
        }
    }

    /// <summary>A list may have the same text many times, and its own text would have it as often.</summary>
    [Fact]
    public void Names_of_commands_are_strings()
    {
        var names = PsCollection.Array([PsCollection.Array("a", "b")]);
        Assert.Throws<PsrpException>(() => GetCommandMetadata.Read(PsObject.Create(("Name", names), ("CommandType", 1))));
    }

    [Fact]
    public void Host_call_of_a_real_session_is_read()
    {
        var call = PsHostCall.Read(ClixmlReader.Read(Vectors.Text("host_call.xml")));

        Assert.Equal((PsHostCall.NoResponse, PsHostMethod.WriteProgress), (call.CallId, call.Method));
        Assert.False(call.NeedsResponse);
        Assert.Equal(3, call.Parameters[0].AsInt64());
        Assert.Equal(
            new PsProgressRecord(0, "Preparing modules for first use.", " ") { IsCompleted = true },
            PsProgressRecord.Read(call.Parameters[1]));
        Assert.Equal(2, call.Parameters.Count);
    }

    [Fact]
    public void Texts_for_logs_have_no_secrets()
    {
        var parameter = new PsCommandParameter("Password", "hunter2");
        Assert.Contains("Password", parameter.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", parameter.ToString(), StringComparison.Ordinal);
        var answer = new PsHostResponse(7, PsHostMethod.ReadLine, "hunter2");
        Assert.Contains("ReadLine", answer.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", answer.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Host_messages_survive()
    {
        var call = Roundtrip(new PsHostCall(5, PsHostMethod.ReadLine, []), PsHostCall.Read);
        Assert.True(call is { CallId: 5, Method: PsHostMethod.ReadLine, NeedsResponse: true, Parameters.Count: 0 });
        Assert.Equal(
            new PsHostResponse(5, PsHostMethod.ReadLine, "text"),
            Roundtrip(new PsHostResponse(5, PsHostMethod.ReadLine, "text"), PsHostResponse.Read));
        var failed = Roundtrip(new PsHostResponse(6, PsHostMethod.ReadLine, Error: new("no user")), PsHostResponse.Read);
        Assert.Equal("no user", failed.Error!.Message);
        Assert.Null(failed.Result);
    }

    [Fact]
    public void Error_of_a_real_session_is_read()
    {
        var error = PsErrorRecord.Read(ClixmlReader.Read(Vectors.Text("error_record.xml")));

        Assert.StartsWith("The term 'ed' is not recognized as the name of a cmdlet, function", error.Message);
        Assert.Equal("CommandNotFoundException", error.FullyQualifiedErrorId);
        Assert.Equal(PsErrorCategory.ObjectNotFound, error.Category);
        Assert.Equal("ed", error.CategoryTargetName);
        Assert.Equal("ed", error.TargetObject!.AsString());
        Assert.Equal("System.Management.Automation.CommandNotFoundException", error.ExceptionType);
        Assert.Equal("at <ScriptBlock>, <No file>: line 1", error.ScriptStackTrace);
        Assert.Equal((1, 1, "ed"), (error.InvocationInfo!.ScriptLineNumber, error.InvocationInfo.OffsetInLine, error.InvocationInfo.Line));
        Assert.Contains("At line:1 char:1\r\n+ ed\r\n+ ~~", error.Format());
        Assert.Contains("CategoryInfo          : ObjectNotFound: (ed:String) [], CommandNotFoundException", error.Format());
    }

    [Fact]
    public void Records_survive()
    {
        var error = PsErrorRecord.Read(ClixmlReader.Read(ClixmlWriter.Write(new PsErrorRecord("bad")
        {
            FullyQualifiedErrorId = "Id",
            Category = PsErrorCategory.InvalidData,
            CategoryReason = "Reason",
            TargetObject = 5,
            RecommendedAction = "stop",
        }.ToValue())));
        Assert.Equal(("bad", "Id", PsErrorCategory.InvalidData), (error.Message, error.FullyQualifiedErrorId, error.Category));
        Assert.Equal(("stop", "Reason", 5), (error.RecommendedAction, error.CategoryReason, error.TargetObject!.AsInt32()));

        Assert.Equal("careful", Roundtrip(new PsInformationalRecord("careful"), PsInformationalRecord.Read).Message);

        var time = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var information = Roundtrip(
            new PsInformationRecord(PsObject.Create(("Message", "hi"), ("NoNewLine", true), ("ForegroundColor", 4)))
            {
                Source = "Write-Host",
                Tags = [PsInformationRecord.HostTag],
                TimeGenerated = time,
                ProcessId = 7,
            },
            PsInformationRecord.Read);
        Assert.True(information is { IsFromHost: true, NoNewLine: true, ForegroundColor: ConsoleColor.DarkRed, ProcessId: 7 });
        Assert.Equal((time, "hi"), (information.TimeGenerated, information.ToString()));

        var id = Guid.NewGuid();
        var @event = Roundtrip(
            new PsUserEvent(3, "Source") { MessageData = "data", RunspaceId = id, TimeGenerated = time }, PsUserEvent.Read);
        Assert.Equal((3, "Source", id, (PsValue)"data"), (@event.EventIdentifier, @event.SourceIdentifier, @event.RunspaceId, @event.MessageData));
    }

    [Fact]
    public void Failed_states_have_an_error()
    {
        var state = Roundtrip(new PipelineStateMessage(PsPipelineState.Failed, new("why")), PipelineStateMessage.Read);
        Assert.True(state.IsFinal);
        Assert.Equal("why", state.Error!.Message);
        var pool = Roundtrip(new RunspacePoolStateMessage(PsRunspacePoolState.Broken, new("why")), RunspacePoolStateMessage.Read);
        Assert.Equal("why", pool.Error!.Message);
    }
}
