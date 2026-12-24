using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;

namespace Devolutions.IronGpo.Proxy;

/// <summary>
/// The rules of two proxies, for clients that may read one group policy and nothing else of the domain.
/// <para>
/// A client can read the rootDSE and the object of the policy, list and read the folder of the policy, see the names in the root
/// of the share, and ask where SYSVOL is. It cannot change anything, and does not see where the policy is linked.
/// </para>
/// <para>
/// Use them where the proxy is the end of both connections, with <c>LdapProxy.TerminateAsync</c> and
/// <see cref="SmbProxy.TerminateAsync(Stream, IronSmb.Connector.IRequestSession, InboundOptions, IRequestFilter, CancellationToken)"/>. In
/// a relay, a client that encrypts hides its requests from them.
/// </para>
/// </summary>
public sealed class ReadOnlyPolicy
{
    /// <param name="domain">The DNS name of the domain.</param>
    /// <param name="id">Of the policy.</param>
    /// <exception cref="ArgumentException">That is no DNS name.</exception>
    public ReadOnlyPolicy(string domain, Guid id)
    {
        // It becomes part of a path and of a distinguished name.
        var labels = domain.Split('.');
        if (!labels.All(label => label.Length != 0 && label.All(c => char.IsLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException($"'{domain}' is not the DNS name of a domain.", nameof(domain));
        }

        DistinguishedName =
            $"CN={id.ToString("B").ToUpperInvariant()},CN=Policies,CN=System,{string.Join(',', labels.Select(label => "DC=" + label))}";
        Ldap = new DirectoryRules(new Policy { ReadOnly = true, Subtrees = [DistinguishedName] });
        Smb = new SmbPolicy
        {
            // The second one only for DFS, by which clients find SYSVOL. No pipe has the name that is allowed.
            Shares = ["SYSVOL", "IPC$"],
            Pipes = [""],
            PathPrefixes = [GpoPath.Create(domain, id).Folder],
            ControlCodes = [ControlCode.DfsGetReferrals],
            ReadOnly = true,
        };
    }

    /// <summary>Of the object of the policy.</summary>
    public string DistinguishedName { get; }

    /// <summary>The rules for the proxy of ironldap.</summary>
    public IMessageFilter Ldap { get; }

    /// <summary>The rules for the proxy of ironsmb.</summary>
    public IRequestFilter Smb { get; }

    private sealed class DirectoryRules(Policy rules) : IMessageFilter
    {
        /// <remarks>
        /// The rootDSE has no name. The rules would hide the name of the domain in it, as that of another entry. Clients cannot do
        /// without, and it is no secret: servers give it before the login.
        /// </remarks>
        public IronLdap.Connector.Verdict Filter(Direction direction, LdapMessage message) =>
            direction == Direction.ServerToClient && message.ProtocolOp is SearchResultEntry { ObjectName: "" }
                ? IronLdap.Connector.Verdict.Forward
                : rules.Filter(direction, message);
    }
}
