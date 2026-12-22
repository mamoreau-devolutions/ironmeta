using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>
/// An operation of an interface, described once for those who call it, serve it or inspect it.
/// </summary>
/// <param name="Interface">The interface.</param>
/// <param name="Opnum">The number of the operation in it.</param>
/// <param name="Name">Its name in the specification, for errors.</param>
/// <param name="Request">The <c>[in]</c> parameters, in order.</param>
/// <param name="Response">The <c>[out]</c> parameters, then the return value.</param>
public sealed record RpcOperation<TRequest, TResponse>(
    SyntaxId Interface,
    ushort Opnum,
    string Name,
    NdrParameters<TRequest> Request,
    NdrParameters<TResponse> Response);
