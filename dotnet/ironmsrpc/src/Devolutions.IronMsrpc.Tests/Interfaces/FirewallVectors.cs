using System.Globalization;
using System.IO.Compression;
using Devolutions.IronMsrpc.Interfaces.Firewall;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The answers with three rules that the tests of the Rust crate <c>ironmsrpc-fasp</c> write (its
/// <c>each_format_holds_all_of_its_rule</c>), one for each structure of a rule: the first two rules have all that it holds.
/// </summary>
/// <remarks>A line has the version and the stub, in Base64 of a deflate stream.</remarks>
internal static class FirewallVectors
{
    private const string Ndr20 =
        "7Z1dlqsqEIXf7yjuEMBffFTU+Q/pYKxS3IZo53S6Tc52LTuiUhgKqqgPYpvMmP9NbtYtnDCFfOpfJ0d+/rR6pZQ804lKdk2vuY1d5W2uW5" +
        "W73O+21/32emYgXUD6QF4G8nKQl4O8HOTlml/qq5D8RRGdD0IKyVfI/SWUU8b1Ydfj0m3rqfRbPVRyVEn+yu31kLfzHn/vyj+ulxqer4Z6" +
        "qKEe6gN5DuQ5kOdAngN5jdnWcyP5G7et50bytXJ/C+W07n49tx7aI2ydyOug3Y63rR6nc9k47x+1ZU/ksQ+uFffTdajgPOiw7h/fV4SGWU" +
        "79qDwhL4vkdfcUGmQFeVWQVWXzV63zOV1Peav1eNl6kCPpup77XmXnvjJlqZroOHxWo8jL93W19Ba7udZqG1vO20mcnzrE/LnaQWv6zh2q" +
        "0Z7T4IG893vO6Xny0DrKYDLrUN1NeOYuPFhvBjOG22rIKOmsnE3p1AZu+qvlOMitgu6LatbzZE9Vt7c8XtqEtq1Brrv587A/RHkXvxg/n6" +
        "SLcbbtk18p89nvTOnJ/BaT7e/mvcjnXdPTPt2fhe+QW/kso3TzC+Vma7mpeimhXhb9tnMbNNgSJF0m+vXSFx/ZEfsGdkTHC7IXxo5N2KN+" +
        "VMynaV9oX2hffty+yPZfaCZtOrpqGV39SnRlt9GVRlWqD4yulujpIMrCKGoXZX0xqnIH8p6Oquw2qlqiLMnf+G19Y3TVQjmbaCqq7w7Kw2" +
        "hqcaoir/OMtv4q2mLUxaiLoyKOiq46KoJxC6a9HkfXq5zRGu0S7RLt0g/YJXNgn4qEfVqjPVsko70QpTHau1C0t5tDg7ky1ZdGdRq91Sfn" +
        "3F49R4byktGd3UZ3SxrktTDntov2NBqUfLs5MruN5nbRIJSn3l57lZd8Hr/nPWccrvecm/ueaJHRJKNJjto4avuwaLJ390drP1o/eVQ/KX" +
        "uGeS3Ur5zDfIdyIhmx7FN2nVE17TPtM+3zK+2zp31+aJ8jquDSVMGRKrwDVdD8SheQKqgelS4oPXDmHG1AerCjDc/ODadow1maYLc0Ybcy" +
        "N9/OIXdmqyelC7s5YqAIqCcP5SFd2FGExOixT6wUHuTegRTiZygE6QTpBEe/HP1+2JzSQErxeBSs9SR+eMTxkG6Snupu6le1jrEO+sWtn9" +
        "lI/xXcJ+lbHy3lXj/3VVIU+hH6EfqR36QoY0H/ccZ/jOJnR38x/xFRniZNeRpSnnemPNoZa9Anac81aU/KbZP6XIT6kP6Q/nDUzlH7m47a" +
        "SX1IfUh96D/oP+g/SH3+beqTfj+E5fshPoL64PsflPqofpH+LHTniAId1PdXqU9zIO9p6oPvicijzh3/gkgpENAfD+X4hP48lJeiP31Cf0" +
        "p/hoT+hsT7K3Q0P/D9FdegQqREpEQc5XOU/+6jfMNR/qlRvvjl0V1slC/PukQfHvJLeumj0r9rs/btWx+W5yZ9ol+iX6JfusraVW3Z9E+P" +
        "/dPNkmW3+rdX9E+h59tv9U8R3erSdKsj3fpkuqX5lG6pvpFyuZPv03n1+29Q3tN0y27p1kK7YG3TQruAcqXWMu1oF5SXoly9v69PXMu0o1" +
        "1ItRK0R6OUkWuirkm/SMNIwxh1MOp4dxrGNVPnaNg6C3XNaKP45mijBTltpP9+9lOl6LzohTj5k/6LNI1+jX6Nfu0naJojTTtF04RW2Yv6" +
        "N3s1/xbRuDFN40bSuH+Bxh15K6R2Suu0fSC1cyf/NxLSuR29e/Zt1Sl69yytw/9VpPQOf5Eo+k+9xRrXoKH+eygvRe0Gk6B3cr9Suh29w1" +
        "9OfFH/Y2Kt225FLWnftWkf6SDpIKMoRlEfTge5FoFrEV4SPZ0dN/2NXyVlpH+kf6R/fKF/tPSPp/yj0jt7Uf9oP9U/rpQys0lKmVlSSlLK" +
        "NKV00E6QUjbmJK188fvQdrTyWTqJ/3NPaSX+clZp5cH/2utNglZCeSlKOSTer4ZrCbEd7NYQfpVWJqjkpodnUfRDavlZ1JL0kvSS0RmjM6" +
        "4B4RoQrgF5XZSWeo4H36ccIx2SgtLP0s/Sz/4WBaV/PUdBxb9mF/WvGf3rff+qFPUP";

    private const string Ndr64 =
        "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" +
        "J8MGU++NJ88Oc/";

    public static IEnumerable<(FirewallRuleFormat Format, byte[] Stub)> Get(NdrSyntax syntax)
    {
        var bytes = Convert.FromBase64String(syntax == NdrSyntax.Ndr64 ? Ndr64 : Ndr20);
        using var reader = new StreamReader(new DeflateStream(new MemoryStream(bytes), CompressionMode.Decompress));
        while (reader.ReadLine()?.Split(' ') is [var version, var stub])
        {
            var format = ushort.Parse(version, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            yield return ((FirewallRuleFormat)format, Convert.FromHexString(stub));
        }
    }
}
