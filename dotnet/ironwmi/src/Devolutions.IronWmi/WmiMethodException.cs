namespace Devolutions.IronWmi;

/// <summary>A method ran and returned an error: <see cref="Code"/> is its <c>ReturnValue</c>.</summary>
public sealed class WmiMethodException : Exception
{
    public WmiMethodException(string method, uint code)
        : base($"{method} returned {code}")
    {
        Method = method;
        Code = code;
        HResult = code is not 0 and <= 0xFFFF ? unchecked((int)(0x8007_0000 | code)) : unchecked((int)code);
    }

    public string Method { get; }

    /// <summary>What the value means depends on the method: most of Windows' return its own error codes, such as 5.</summary>
    public uint Code { get; }

    /// <summary>The output of a method.</summary>
    /// <exception cref="WmiMethodException">Its <c>ReturnValue</c> is not 0.</exception>
    internal static WmiRow Check(string method, Wmio.InstanceType? output)
    {
        var row = output is null ? null : WmiRow.From(output);

        // Some methods return an HRESULT as a signed number.
        return row?.GetValue<long>("ReturnValue") switch
        {
            0 => row,
            { } code => throw new WmiMethodException(method, unchecked((uint)code)),
            null => throw new IronMeta.Core.WireFormatException($"{method} has no ReturnValue"),
        };
    }
}
