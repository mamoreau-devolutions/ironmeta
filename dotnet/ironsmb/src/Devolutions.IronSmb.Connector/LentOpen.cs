using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// An open that someone else made on a session, and closes: what the server answered to its TREE_CONNECT and CREATE.
/// <c>SmbSession.Borrow</c> makes a file of it.
/// </summary>
/// <param name="TreeId">The tree of the open.</param>
/// <param name="Share">The path of its share.</param>
/// <param name="IsEncrypted">Whether the requests on the tree are encrypted also when the session is not.</param>
/// <param name="Tree">The answer to the TREE_CONNECT.</param>
/// <param name="Created">The answer to the CREATE.</param>
public sealed record LentOpen(
    uint TreeId, string Share, bool IsEncrypted, TreeConnectResponse Tree, CreateResponse Created);
