using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Pdu;

/// <summary>What the tests of the messages share.</summary>
internal static class Samples
{
    public static readonly OrpcThis This = new() { CausalityId = new Guid(1, 0, 0, new byte[8]) };

    public static readonly RefresherId Refresher = new("CLIENT", 42, new Guid(9, 9, 9, [9, 9, 9, 9, 9, 9, 9, 9]));

    /// <summary>An interface: what kind of reference it is does not matter to the messages.</summary>
    public static ObjRef Reference(byte value = 1) =>
        new ObjRef.Custom(WmiId.IidWbemServices, new Guid(2, 0, 0, new byte[8]), [value, 2, 3]);

    public static void Same(ObjRef? expected, ObjRef? actual) => Assert.Equal(expected?.Encode(), actual?.Encode());

    public static InstanceType Instance(string className, params (string Name, CimValue Value)[] properties)
    {
        var instance = new InstanceType
        {
            Class = new ClassPart
            {
                Name = className,
                Properties =
                [
                    .. properties.Select((p, i) => new Property(
                        p.Name,
                        p.Value switch
                        {
                            CimValue.Uint32 => CimBaseType.Uint32,
                            CimValue.Uint64 => CimBaseType.Uint64,
                            _ => CimBaseType.String,
                        },
                        (ushort)i,
                        0)),
                ],
            },
            Instance = new InstancePart
            {
                ClassName = className,
                Values = [.. properties.Select(p => InstanceProperty.FromValue(p.Value))],
            },
        };
        return instance;
    }

    public static InstanceType Process(string name = "cmd.exe") =>
        Instance("Win32_Process", ("Name", new CimValue.String(name)));

    public static byte[] Response(Action<NdrEncoder> write) => Orpc.EncodeResponse(write);

    /// <summary>
    /// Decodes damaged forms of <paramref name="message"/>: whatever <paramref name="decode"/> does not accept, it refuses
    /// with a <see cref="IronMeta.Core.WireFormatException"/>.
    /// </summary>
    public static void Damage(byte[] message, Action<byte[]> decode)
    {
        for (var length = 0; length < message.Length; length++)
        {
            Try(message[..length], decode);
        }

        byte[] values = [0x00, 0x01, 0x7F, 0x80, 0xFF];
        for (var i = 0; i < message.Length; i++)
        {
            foreach (var value in values)
            {
                var damaged = (byte[])message.Clone();
                damaged[i] = value;
                Try(damaged, decode);
            }

            if (i + 4 <= message.Length)
            {
                var damaged = (byte[])message.Clone();
                damaged.AsSpan(i, 4).Fill(0xFF);
                Try(damaged, decode);
            }
        }
    }

    private static void Try(byte[] message, Action<byte[]> decode)
    {
        try
        {
            decode(message);
        }
        catch (IronMeta.Core.WireFormatException)
        {
        }
    }
}
