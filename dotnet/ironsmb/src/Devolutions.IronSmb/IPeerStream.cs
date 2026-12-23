using System.Net;

namespace Devolutions.IronSmb;

/// <summary>A connection that is no socket and knows the address of its server: those of the tests, in memory.</summary>
internal interface IPeerStream
{
    IPEndPoint? Peer { get; }
}
