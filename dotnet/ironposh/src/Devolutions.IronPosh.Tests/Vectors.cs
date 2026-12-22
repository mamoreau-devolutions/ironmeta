namespace Devolutions.IronPosh.Tests;

/// <summary>The files in <c>Data</c>.</summary>
internal static class Vectors
{
    public static byte[] Bytes(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Data", name));

    public static string Text(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Data", name));
}
