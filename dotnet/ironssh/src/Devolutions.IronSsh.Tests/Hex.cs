namespace Devolutions.IronSsh.Tests;

internal static class Hex
{
    /// <summary>Parses a hex string, ignoring white space.</summary>
    public static byte[] Bytes(string text) =>
        Convert.FromHexString(string.Concat(text.Where(c => !char.IsWhiteSpace(c))));
}
