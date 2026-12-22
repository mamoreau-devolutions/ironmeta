using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Pdu;
using Xunit;
using static Devolutions.IronWmi.Tests.Pdu.Samples;

namespace Devolutions.IronWmi.Tests.Pdu;

public class InspectTests
{
    private static WmiCall Services(ushort opnum, byte[] stub) => WmiCall.Decode(WmiId.IidWbemServices, opnum, stub);

    [Fact]
    public void Calls()
    {
        Assert.Equal(
            new WmiCall.Login("//./root/cimv2"),
            WmiCall.Decode(
                WmiId.IidWbemLevel1Login,
                Level1LoginOpnum.NtlmLogin,
                new NtlmLoginRequest("//./root/cimv2", "MS_409").Encode(This)));

        var stub = new ExecQueryRequest("SELECT * FROM Win32_Process", 0x30).Encode(This);
        var call = Services(ServicesOpnum.ExecQuery, stub);
        Assert.Equal(new WmiCall.ExecQuery("WQL", "SELECT * FROM Win32_Process", false), call);
        Assert.True(call.IsReadOnly);
        Assert.Equal(["Win32_Process"], call.Classes);
        Assert.False(Services(ServicesOpnum.ExecNotificationQuery, stub).IsReadOnly);
        Assert.ThrowsAny<WireFormatException>(() => Services(ServicesOpnum.ExecQuery, stub[..20]));

        call = Services(ServicesOpnum.ExecMethod, new ExecMethodRequest("Win32_Process", "Create").Encode(This));
        Assert.Equal(new WmiCall.ExecMethod("Win32_Process", "Create"), call);
        Assert.False(call.IsReadOnly);
        const string path = "Win32_Service.Name=\"WinRM\"";
        call = Services(ServicesOpnum.GetObject, new GetObjectRequest(path).Encode(This));
        Assert.Equal(new WmiCall.GetObject(path), call);
        Assert.Equal(["Win32_Service"], call.Classes);
        Assert.Equal(
            new WmiCall.DeleteInstance(path),
            Services(ServicesOpnum.DeleteInstance, new DeleteObjectRequest(path).Encode(This)));
        Assert.Equal(
            new WmiCall.CreateInstanceEnum("Win32_Share"),
            Services(ServicesOpnum.CreateInstanceEnum, new CreateEnumRequest("Win32_Share").Encode(This)));
        Assert.Equal(
            new WmiCall.PutInstance("Win32_Process"),
            Services(ServicesOpnum.PutInstance, new PutObjectRequest(Process()).Encode(This)));
        Assert.Equal(
            new WmiCall.PutClass(null), Services(ServicesOpnum.PutClass, new PutObjectRequest(null).Encode(This)));
        Assert.Equal(
            new WmiCall.Other(WmiId.IidEnumWbemClassObject, EnumOpnum.Next),
            WmiCall.Decode(WmiId.IidEnumWbemClassObject, EnumOpnum.Next, default));

        // It raises events.
        call = Services(ServicesOpnum.QueryObjectSink, new QueryObjectSinkRequest().Encode(This));
        Assert.Equal(new WmiCall.QueryObjectSink(), call);
        Assert.False(call.IsReadOnly);
    }

    [Fact]
    public void Backups()
    {
        var file = new BackupFileRequest("C:\\backup.rec").Encode(This);
        var call = WmiCall.Decode(WmiId.IidWbemBackupRestore, BackupRestoreOpnum.Backup, file);
        Assert.Equal(new WmiCall.Backup("C:\\backup.rec"), call);
        Assert.False(call.IsReadOnly);
        Assert.False(WmiCall.Decode(WmiId.IidWbemBackupRestoreEx, BackupRestoreOpnum.Restore, file).IsReadOnly);
        var pause = EmptyRequest.Encode(This);
        Assert.Equal(
            new WmiCall.PauseServer(true),
            WmiCall.Decode(WmiId.IidWbemBackupRestoreEx, BackupRestoreOpnum.Pause, pause));
        Assert.IsType<WmiCall.Other>(WmiCall.Decode(WmiId.IidWbemBackupRestore, BackupRestoreOpnum.Pause, pause));
    }

    [Fact]
    public void RefresherCalls()
    {
        static WmiCall Decode(ushort opnum, byte[] stub) => WmiCall.Decode(WmiId.IidWbemRefreshingServices, opnum, stub);

        var call = Decode(
            RefreshingServicesOpnum.AddEnumToRefresher, new AddToRefresherRequest(Refresher, "Win32_Process").Encode(This));
        Assert.Equal(new WmiCall.AddEnumToRefresher("Win32_Process"), call);
        Assert.True(call.IsReadOnly);
        Assert.Equal(["Win32_Process"], call.Classes);
        Assert.Equal(
            new WmiCall.AddObjectToRefresher("Win32_Process.Handle=\"4\""),
            Decode(
                RefreshingServicesOpnum.AddObjectToRefresher,
                new AddToRefresherRequest(Refresher, "Win32_Process.Handle=\"4\"").Encode(This)));
        Assert.Equal(
            new WmiCall.AddTemplateToRefresher("Win32_Process"),
            Decode(
                RefreshingServicesOpnum.AddObjectToRefresherByTemplate,
                new AddTemplateToRefresherRequest(Refresher, Process()).Encode(This)));
        var reconnect = Assert.IsType<WmiCall.ReconnectRefresher>(Decode(
            RefreshingServicesOpnum.ReconnectRemoteRefresher,
            new ReconnectRequest(Refresher, [new(true, "Win32_Service"), new(false, "win32_service.Name=1")]).Encode(This)));
        Assert.Equal(new RefreshTarget(true, "Win32_Service"), reconnect.Targets[0]);
        Assert.Equal(["Win32_Service"], reconnect.Classes);
        Assert.IsType<WmiCall.Other>(Decode(
            RefreshingServicesOpnum.GetRemoteRefresher, new GetRemoteRefresherRequest(Refresher).Encode(This)));
    }

    /// <summary>The asynchronous calls are read like their synchronous forms.</summary>
    [Fact]
    public void AsyncCalls()
    {
        static WmiCall Inspect(AsyncCall call) =>
            Services(call.Opnum, new AsyncCallRequest(call, Reference()).Encode(This));

        var query = Inspect(new AsyncCall.ExecQuery("SELECT * FROM Win32_Service"));
        Assert.Equal(["Win32_Service"], query.Classes);
        Assert.True(query.IsReadOnly);
        Assert.False(Inspect(new AsyncCall.ExecNotificationQuery("SELECT * FROM E")).IsReadOnly);
        Assert.Equal(
            new WmiCall.ExecMethod("Win32_Process", "Create"),
            Inspect(new AsyncCall.ExecMethod("Win32_Process", "Create")));
        var delete = Inspect(new AsyncCall.DeleteInstance("Win32_Share.Name=\"x\""));
        Assert.Equal(["Win32_Share"], delete.Classes);
        Assert.False(delete.IsReadOnly);
        Assert.True(Inspect(new AsyncCall.GetObject("Win32_Bios")).IsReadOnly);
        Assert.Equal(["Win32_Disk"], Inspect(new AsyncCall.CreateInstanceEnum("Win32_Disk")).Classes);
    }

    [Fact]
    public void Contexts()
    {
        var context = WbemContext.ForArchitecture(32);
        var (services, refreshing) = (WmiId.IidWbemServices, WmiId.IidWbemRefreshingServices);
        (Guid Iid, ushort Opnum, byte[] Stub)[] With(WbemContext? c) =>
        [
            (WmiId.IidWbemLevel1Login, Level1LoginOpnum.NtlmLogin, new NtlmLoginRequest("a", "b") { Context = c }.Encode(This)),
            (services, ServicesOpnum.OpenNamespace, new OpenNamespaceRequest("a", 0, c).Encode(This)),
            (services, ServicesOpnum.GetObject, new GetObjectRequest("A=@", 0, c).Encode(This)),
            (services, ServicesOpnum.PutInstance, new PutObjectRequest(Process(), 0, c).Encode(This)),
            (services, ServicesOpnum.ExecQuery, new ExecQueryRequest("SELECT * FROM A", 0, c).Encode(This)),
            (services, ServicesOpnum.ExecMethod, new ExecMethodRequest("A", "M", null, 0, c).Encode(This)),
            (refreshing, RefreshingServicesOpnum.AddEnumToRefresher, new AddToRefresherRequest(Refresher, "A", 0, c).Encode(This)),
            (
                refreshing,
                RefreshingServicesOpnum.AddObjectToRefresherByTemplate,
                new AddTemplateToRefresherRequest(Refresher, Process(), 0, c).Encode(This)),
        ];
        foreach (var (iid, opnum, stub) in With(context))
        {
            Assert.Equal(context.Encode(), WmiCall.DecodeContext(iid, opnum, stub)?.Encode());
        }

        foreach (var (iid, opnum, stub) in With(null))
        {
            Assert.Null(WmiCall.DecodeContext(iid, opnum, stub));
        }

        // It takes no context: nothing is read.
        Assert.Null(WmiCall.DecodeContext(services, ServicesOpnum.QueryObjectSink, default));
    }
}
