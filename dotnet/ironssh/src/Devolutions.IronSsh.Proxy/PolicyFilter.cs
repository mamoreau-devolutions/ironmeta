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
            SftpRequest.Open r => $"open {r.Path}",
            SftpRequest.Write => "write",
            SftpRequest.Fsetstat => "fsetstat",
            SftpRequest.Lstat r => $"stat {r.Path}",
            SftpRequest.Stat r => $"stat {r.Path}",
            SftpRequest.Setstat r => $"setstat {r.Path}",
            SftpRequest.Opendir r => $"opendir {r.Path}",
            SftpRequest.Remove r => $"remove {r.Path}",
            SftpRequest.Mkdir r => $"mkdir {r.Path}",
            SftpRequest.Rmdir r => $"rmdir {r.Path}",
            SftpRequest.Readlink r => $"readlink {r.Path}",
            SftpRequest.Rename r => $"rename {r.From} {r.To}",
            SftpRequest.Symlink r => $"symlink {r.Link} -> {r.Target}",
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
