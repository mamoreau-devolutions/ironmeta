using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// Applies a policy, and asks another filter about what the policy lets through only. That filter hears of each refusal with
/// <see cref="ProxyFilter.OnPolicyRefused"/>.
/// </summary>
public sealed class PolicyFilter(ProxyPolicy policy, ProxyFilter inner) : ProxyFilter
{
    public override ValueTask<ProxyUpstream?> AuthenticateAsync(
        string userName, AuthAttempt attempt, CancellationToken cancellationToken) =>
        inner.AuthenticateAsync(userName, attempt, cancellationToken);

    public override void OnUpstreamLoginFailed(string reason) => inner.OnUpstreamLoginFailed(reason);

    public override void OnUpstreamLoggedIn(bool isDelegated) => inner.OnUpstreamLoggedIn(isDelegated);

    public override bool AllowChannel(ChannelType type) =>
        policy.Allows(type) ? inner.AllowChannel(type) : Refuse($"channel {type.Name}");

    public override void OnChannelOpened(ChannelId channel, ChannelType type) => inner.OnChannelOpened(channel, type);

    public override bool AllowChannelRequest(ChannelId channel, ChannelRequestKind request) => policy.Allows(request)
        ? inner.AllowChannelRequest(channel, request)
        : Refuse(request switch
        {
            ChannelRequestKind.Exec r => $"exec {r.Command}",
            ChannelRequestKind.Subsystem r => $"subsystem {r.SubsystemId}",
            ChannelRequestKind.Env r => $"env {r.Variable}",
            _ => $"request {request.Name}",
        });

    public override bool AllowGlobalRequest(GlobalRequestKind request) =>
        policy.Allows(request) ? inner.AllowGlobalRequest(request) : Refuse($"global request {request.Name}");

    public override void OnData(ChannelId channel, ProxyDirection direction, bool isStandardError, ReadOnlySpan<byte> data) =>
        inner.OnData(channel, direction, isStandardError, data);

    public override void OnChannelExit(ChannelId channel, ChannelRequestKind exit) => inner.OnChannelExit(channel, exit);

    public override bool AllowSftpRequest(ChannelId channel, uint id, SftpRequest request) => policy.Sftp.Allows(request)
        ? inner.AllowSftpRequest(channel, id, request)
        : Refuse("sftp " + request switch
        {
            SftpRequest.Open r => $"open {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Write => "write",
            SftpRequest.Fsetstat => "fsetstat",
            SftpRequest.Lstat r => $"stat {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Stat r => $"stat {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Setstat r => $"setstat {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Opendir r => $"opendir {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Remove r => $"remove {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Mkdir r => $"mkdir {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Rmdir r => $"rmdir {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Readlink r => $"readlink {SftpPath.ToDisplay(r.Path)}",
            SftpRequest.Rename r => $"rename {SftpPath.ToDisplay(r.From)} {SftpPath.ToDisplay(r.To)}",
            SftpRequest.Symlink r => $"symlink {SftpPath.ToDisplay(r.Link)} -> {SftpPath.ToDisplay(r.Target)}",
            SftpRequest.Extended r => $"extension {r.Name}",
            _ => $"packet {request.PacketType}",
        });

    public override void OnSftpResponse(ChannelId channel, uint id, SftpResponse response) =>
        inner.OnSftpResponse(channel, id, response);

    public override void OnChannelClosed(ChannelId channel) => inner.OnChannelClosed(channel);

    public override void OnPolicyRefused(string what) => inner.OnPolicyRefused(what);

    private bool Refuse(string what)
    {
        inner.OnPolicyRefused(what);
        return false;
    }
}
