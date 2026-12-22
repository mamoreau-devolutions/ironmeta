using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Connector;

/// <summary>The state of a semisynchronous operation.</summary>
/// <param name="IsReady">Whether it is over; otherwise, ask again.</param>
/// <param name="Value">What it returned, once it is over.</param>
public readonly record struct Poll<T>(bool IsReady, T? Value);

/// <summary>
/// The operations of <c>IWbemCallResult</c>, which a semisynchronous call returns. Each waits at most its timeout, in
/// milliseconds, for the end of the call, whose own failure they throw.
/// </summary>
public static class CallResultOperation
{
    /// <summary>The object of a <c>GetObject</c>, or the output parameters of an <c>ExecMethod</c>.</summary>
    public static WmiOperation<Poll<EncodingUnit>> GetObject(int timeout) => New(
        "IWbemCallResult::GetResultObject",
        CallResultOpnum.GetResultObject,
        timeout,
        ResultObjectResponse.Decode,
        response => (response.Object, response.Status));

    /// <summary>The path of the instance that a <c>PutInstance</c> wrote.</summary>
    public static WmiOperation<Poll<string>> GetString(int timeout) => New(
        "IWbemCallResult::GetResultString",
        CallResultOpnum.GetResultString,
        timeout,
        ResultStringResponse.Decode,
        response => (response.Value, response.Status));

    /// <summary>The <c>IWbemServices</c> of an <c>OpenNamespace</c>. The caller owns its references.</summary>
    public static WmiOperation<Poll<ObjRef>> GetServices(int timeout)
    {
        const string name = "IWbemCallResult::GetResultServices";
        return New(name, CallResultOpnum.GetResultServices, timeout, InterfaceResponse.Decode, response => (
            response.Status.IsError || response.Status == WbemStatus.TimedOut
                ? response.Interface
                : Operations.Required(name, response.Interface),
            response.Status));
    }

    /// <summary>The status of the operation, which is a success.</summary>
    public static WmiOperation<Poll<WbemStatus>> GetStatus(int timeout)
    {
        const string name = "IWbemCallResult::GetCallStatus";
        return New(name, CallResultOpnum.GetCallStatus, timeout, CallStatusResponse.Decode, response =>
        {
            if (!response.Status.IsError && response.Status != WbemStatus.TimedOut)
            {
                WmiException.ThrowIfFailed("the semisynchronous operation", response.Operation);
            }

            return (response.Operation, response.Status);
        });
    }

    /// <summary>The output parameters of a method, which are an instance.</summary>
    /// <exception cref="WireFormatException">They are a class.</exception>
    public static InstanceType? OutputParameters(EncodingUnit? value) => value is null
        ? null
        : value.Object.AsInstance()
            ?? throw new WireFormatException("a class instead of the output parameters of a method");

    private static WmiOperation<Poll<T>> New<T, TResponse>(
        string name,
        ushort opnum,
        int timeout,
        Func<ReadOnlyMemory<byte>, TResponse> decode,
        Func<TResponse, (T? Value, WbemStatus Status)> read) =>
        new(name, opnum, new CallResultRequest(timeout).Encode, stub =>
        {
            var (value, status) = read(decode(stub));
            WmiException.ThrowIfFailed(name, status);
            return status == WbemStatus.TimedOut ? default : new Poll<T>(true, value);
        });
}
