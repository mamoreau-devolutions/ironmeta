namespace Devolutions.IronWmi;

/// <summary>The screen of a virtual machine, small.</summary>
/// <param name="Width">Its width, in pixels.</param>
/// <param name="Height">Its height, in pixels.</param>
/// <param name="Pixels">
/// The pixels in rows from the top, of 16 bits, least significant octet first: 5 of red, 6 of green and 5 of blue.
/// </param>
public sealed record VirtualMachineThumbnail(int Width, int Height, ReadOnlyMemory<byte> Pixels)
{
    /// <summary>
    /// The largest width and height, 4 to 3, whose picture fits in an answer of WinRM of <paramref name="octets"/>, such as
    /// 512 000 by default. Each octet of the picture takes 30 there.
    /// </summary>
    public static (int Width, int Height) SizeForEnvelope(uint octets)
    {
        const uint Others = 4096;
        const int OctetsPerPixel = 60;
        var unit = octets < Others ? 0 : (int)Math.Sqrt((octets - Others) / OctetsPerPixel / 12);
        return (unit * 4, unit * 3);
    }

    /// <summary>The pixels as red, green, blue and opacity, of 8 bits each.</summary>
    public byte[] ToRgba()
    {
        var pixels = Pixels.Span;
        var rgba = new byte[pixels.Length / 2 * 4];
        for (var i = 0; i < rgba.Length; i += 4)
        {
            var pixel = pixels[i / 2] | (pixels[(i / 2) + 1] << 8);
            rgba[i] = (byte)((pixel >> 11) * 255 / 31);
            rgba[i + 1] = (byte)(((pixel >> 5) & 63) * 255 / 63);
            rgba[i + 2] = (byte)((pixel & 31) * 255 / 31);
            rgba[i + 3] = 255;
        }

        return rgba;
    }
}
