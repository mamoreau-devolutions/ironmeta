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

    internal static long? ReturnValue(Wmio.InstanceType? output) =>
        output is null ? null : WmiRow.From(output).GetValue<long>("ReturnValue");

    /// <exception cref="WmiMethodException">The <c>ReturnValue</c> is not 0.</exception>
    internal static void CheckCode(string method, Wmio.InstanceType? output)
    {
        switch (ReturnValue(output))
        {
            case 0:
                return;
            case null:
                throw new IronMeta.Core.WireFormatException($"{method} has no ReturnValue");
            case { } code:
                // Some methods return an HRESULT as a signed number.
                throw new WmiMethodException(method, unchecked((uint)code));
        }
    }

    /// <exception cref="WmiMethodException">The <c>ReturnValue</c> is not 0.</exception>
    internal static void CheckRow(string method, WmiRow output)
    {
        if (output.GetValue<long>("ReturnValue") is not { } code)
        {
            throw new IronMeta.Core.WireFormatException($"{method} has no ReturnValue");
        }

        if (code != 0)
        {
            throw new WmiMethodException(method, unchecked((uint)code));
        }
    }

    /// <summary>The output of a method.</summary>
    /// <exception cref="WmiMethodException">Its <c>ReturnValue</c> is not 0.</exception>
    internal static WmiRow Check(string method, Wmio.InstanceType? output)
    {
        CheckCode(method, output);
        return WmiRow.From(output!);
    }
}
