using System.IO.Compression;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The conversation of the Rust crate <c>ironmsrpc-dhcpm</c> with the server of its tests (<c>tests/server.rs</c>), in
/// both syntaxes: what <see cref="DhcpServerTests"/> has to say, and the answers.
/// </summary>
/// <remarks>
/// A line for each call, in order, with the opnum, the stub of the request and that of the response, in Base64 of a
/// deflate stream since most of it is zeros. The pages of a server that misbehaves are left out.
/// </remarks>
internal static class DhcpServerVectors
{
    private const string Ndr20 =
        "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";

    private const string Ndr64 =
        "7V3bjts2EH3vV+gTxIsufvTKVhCgRdMY8Gux2VVSA469sL0B8vfVhbYsitSIqxspc4pio5VXFmfODA+HQ/Lrv6v/Xt4+JZdtcjrvjgcH" +
        "h46bCXZLeXKbhbsfUNf1vfQnKf6d/cyv02cGfvnvTBx3KX7mH1/zN9skp1/JaZNcouPh++7HljpkMeoLMsHuFPLBb3WESvx0p0Tqjmxl" +
        "qDVUrbUkUtSgz/0+5L4PcfcXwHO5+36mjPSZfqaM7NHr9N8r9ntRu7j38dPvx1Hx2fwnafCGf96T0+/l5XLafXu/JGeHeFN4RFVvvP48" +
        "meERYHjJg2pfhIQKWr6/7i5/Hn+kWP/yfHr+mSqHTKac2hcjAFX8fZp+EUnjo5ciwkth5af3/TVDVZx+aVC8TH4/e7lF+ZLZS2UIJNkz" +
        "cPEZHqU3b2LvSBkqERUqN1VqAcCn3eF1d/jx+fD9OHYkadSvMrj432MXLcNIGiVqfx5xz1eMGtRjjQ/LRub2Zb+XvebdL5r/q9pvfXj/" +
        "uXn/dkguqVtMZrV16JJKJ9U+6BctYq2JTsnzJSna40wCwipWbtdxLjXshR1ZBG/8APg8d5+m8cL32f+LIgb4HoflJuHuU/acXD9MZ1nz" +
        "8udHRXzKYxQWcxJrPrPM51G61sp8mSzr1xLz9S2+2n0aFRwv53d5KNPWKzi1IqPUinRVK+bUio1Sq7YxnHBqJUaplYjVqhtPw0BmAgOs" +
        "W2yC5S244Dvj1UcdE2sD89qgvWvjGhtIRRtIR21QXhseoA31EVlBw1BjVjAbieZKyIegeDL6IctrGcdD9NMvkunXSEKin36xTL9GMhP9" +
        "9Etk+jWSomgYH7JuQhgf7DBePoy3dpylHTcVO6L5Z9PceSVDH9cP3Vn54fL1tbDjep/8TA6XreeQYHpvhEgAb9Rl8fdRWH1OzESer2DN" +
        "PmftDqdrty8O+I5wVNlltAopNlRTLDDq/Zr8PP5KagBbzA5griSNq6l7ucO617xa7S4krSZBZYJJ01bzCRPS3GpEi79H3n0HO7tWrlkr" +
        "4zm3EjN/xYs5t5KwGph05D/nVkaslStxK7WjNERGafqenIEUyVMa6PNRc0DkQwc/GbRemmEXzNuFmmUXPrjxYYCfljLFLpS3S98TVop2" +
        "4QOPsZS/IxGSUXwbeIcKvFyg5R3+9llsA++YduEDbS1A4MYAkWd+35LT5uX4lmSrY/zpQwOvUdWq6Ox7PJbPu1atXyvfg3oodrRUSTHk" +
        "1UQln+5VkuWYM7UEEy8B8gBH9ISvsJQW8ddT0XwtIyRY8fNE8fONPX7nxQRtMTLS8zUOUJLJQOs1GntNWxkH1atkn2SVr/fAnoAMDdDY" +
        "WTuBAuiMdoKaCf/afctt5zkh0mzl7+2p7jTSNaDWq5cRcB8D9wn0/AqNaK6evgaqvEQ/mK5E/9rF4uosjy6v5zYEP23qCO/DjWfCZBlu" +
        "GIY3TD20Hlr7AIOuTUsjz1sV32TItIbOGiR+BYPZ9hL7Xaq6K0mg0+1KIOt0OfXUXrD8ACtEeAI6h6GFNivovjMoLSMag1VNM/7KEWXN" +
        "hgNruqNm8/drkrDObvLl/Yxu3/SHDcmDY1kevO+aKijkhUDIi4CQ9yQY++MPAKF54mZLSwsWvnd2EPL0yH2w+Yv6jS55ct5ho5qdGwMA" +
        "bwcEhtrQJcR/ivwlXa2k6Y2mER7qFEBa4KTyDYorMfI9QeLS0KTuJ8365PcuiWagT9yjPrn5rkKLQczNe2nnx/duy+a7xvVj8oB+THrE" +
        "XX2i/PH8mPaoT2qmH1Pej92eeVSoOLTh6wXa5u0+TsAHx9mQhB3YiE4jvEl4u+V/lv9Z/mdQv8GZ3fI/y/8s/zOQ/3Fmt/xvjvyvhrat" +
        "N902ieaxvxEEdWJzEPuiBrQHg1FTMxSbxn20tDpR4B4moJiahmLde34drVyZcdM/44LcZVTvcz8ot/ZVKiwchIl2BRYuVGDh9l4G8KBZ" +
        "Cw2xgRqd3AVN3arzqjeLPCCiBsxHVAoz7yG1MCTazCFi3t9fCQpmDbOLgW2olQoSUmlDjq34lCSfvyxfX0/JOSUb2NVnaROSdcDq5ViV" +
        "LzCk+SzF2FvzsZ/ewQYsy9e4YPj+t+aWO6pK9dAiE7okotglFadA/P122R0PqdXQhHXfpLVRmqOAC1BZ6PRAxV0sPcw4mSfIM8uiVtM1" +
        "J+JzO7SwmN/SYv7AFlPdJzT9/swJslP3ssd6kvYGZPYWjFtaMO7ZgsDHofu8BSk7UzE/tROV8z75vTX73epud1nZQZWy68htdxZhw319" +
        "UUBaRl5ChkXBh/a79wrrBvzewWI+2HxtjMWCRTuL1T7Xt98C87L8/exMVD8qLRZcr73y+hqRc90g9pPtDo1l/a0sUvvANVL1c30xEYXt" +
        "MFH7XN9e7AEvwN3Pe99F2W7lzsFV8+JstFLYKxumoEC/DAzQsQy/e1moiAjIa3zBnys8H0HjfM0Yu+589KbL64FgS8MdZPBt5OKeHQQg" +
        "Vp0dxDB6jaABnmqDNCOSLbZnNMvhahuz+v06XI239uxwPAfq3eFmxouVHVQzDgjsw1nMCJQkPtSexAu2zWSv/7x/T7I2LLRvA1hzoH78" +
        "qNL3OXhZSYVnYTjaP5/PydnBoUblvn1v0gAF0zb0trr7eLPvhXV2kfe2PgtkXhHsrsc11QLZ3SZ3+XFOiF3ff95jDCQuFZ+zE8SOlSL1" +
        "YCoKuqL2e9jDFHkE2DRCJxdsPZcCE5nqDKMq1KCRCWouAtFKp/5AOlUdjEA6xYIdnZs+TwyyQawJrqH5AlEtukJGIG9/WA6ssgTGlQ/i" +
        "NQtnbECmu82ILrEIeH7oepXqP5112jb/P7hOfcVr3i/q95eRuwyzfmEWcahvimvjzvD1JNz1XUWNeAv4jhwoXjf3v2V2KFdqliLC2Kyc" +
        "bJvIM/okB1IMTRhIMXWkvmPTvBZndT0A6kafOYCWe0EohVAHZdrdcTuIriSsxcllD4DSoc9Bq9FJ1QI8VRoIFR7f0cCmTJ/ZKIC44OB5" +
        "wLij1VWL5saONbNAiSo7HRw1pCNqFOkwYNVP/IgDo9llXUXLJrsNI1W5aVXnlemyq9rJTNX+iFAT/MGDmZ6bGtwkl3i3vySnLXXCCcv1" +
        "5Wedla/nTXBEkCDGlEdzlK+Gp1vXLmCstwXZVh5XoOJn6Jgv7v6tQo6wxfrXuWs2H00ATzbBXZBFjXWXkdwFme8u2KLGustI7oLNdxdi" +
        "UWPdZSR3Iea7C7Wose4ykrvQZnfJEuylv/hmrau0Mm+pFPbZUa4VSLoUfdiko5UmkU2R2nhkRSR8IcVQSemhno+4OCkvOZyUP1o3tNIb" +
        "f7R5LMsfh+SPduBr+aMKXmw8svxxKH6HB+aPhIuTyFz+aN3Q8kc7sWNFiT+qlndbfFlR4Y8DTxTyYkuDrRggUJQduTTYTq9bmQ+9tcCy" +
        "9Fb0b1Hg/Uh61M7TWHqrghcbjx5Xhk6PDk0cud3FG3YZ1z49at3Q8kebvrIyOX+08zSWP6rgxcYjyx+H4ndkYP5IJXHSrfDH4uD3kkES" +
        "m7G3ooXYTLkVo0Y6/AyPFSsfEnYmDYt7W7pJLl+O+93L7/Xh+/H0kvxMDhcHucF0XTV3zYfqLf3nPTn9Fr20P/lLO5I9zba0OPW3eOv0" +
        "VSc4LEq+9lu8Sb3oYADMtVzlgD3VI1ddxj3jknsGRP581PWsr6Z8gSs40A7YZrVGMPn37XhAPHZdqNggt2uql/xn3Y8+XV0/xeNiSspT" +
        "4I+3X494qTfOOsNDO0PNF7IBQO4Mu+TsIDTdLs/rsL5Vb+G+bTb/VikBtZB/LMg3l1ZuaZGtufYICD1Aj2BYBOib+z8aAbgPbnFlt+Yt" +
        "jZ93++Ov5JTq5Guyf86P1v5v9+Ys8PRMXfFo5PzUA3bmenXT5eoUV6F1IjlVCZrOgraScpu7EwIdjtRDo5vCJ3LB8FvViyIar0bOUugB" +
        "O242oA3h9w6Am5fjW1JF4SQpybuwY5GjP3KyHqyKGjJtInuQw0S6oi9URF/UjL4aGoZGH50YfRCN5OPY5pIC8nzZvZydRaBRFHtyOwlr" +
        "b5HW27x/OySXre940+VNn0J35SIsBZDsPuUdBwrPHcd1NGbnuPtsXpm1T8TKMwzlqv18+H5M1esT7dTryAKaCfoWAHrDq/wBEO2Oh+is" +
        "jy70e87CRTj5KLP/Drql9ST4sy4/LCAFKl++vhYqX+/zmbQMmAv9vB46kIkCRgFwGsciK4s8l6kpc2Df1V9PAzLx5uuwX4MAgaM4Z4wH" +
        "so8eHshNq4PNBnS3/KchYQ+a9qEt+iLU4JVB8/i0RXYFcfZ4LP2ikfSLHlS/eCT94gfVLxlJv+RB9UtH0i81tn9Hsv4dA4T1o6u4ZNfQ" +
        "OdQIMA3Q9dZSxYDpEW1p+pZdE1KEHmrdNXH6lm/WbRQeMY9Hajge8Uh4xO26msHw2H7zT6PwSHk8esNk7lTxKO3qIkX7um27upklBIyh" +
        "GDPJkFnCMTPCgS3hsIRDI8Ih7pBKPEb73RWOVD84tpH7CQVpKqwrXIEKdDDVCfELGQymko7hFnQfU9rLxcM4lyCWhne93amNlwjdiUzs" +
        "Tnim7tSyt5iNO5FZuxORuVMb6TJaVh0NQ6MuU+DEj77FK56L1UQFlFgpT0D021cDoBCCgsRqk7C5Tbr5wKqyFMbEJiJRE1UmbT3A901j" +
        "TlXUbpLL32/ZqoDt8/49yebZprMpCtRsDF23TvK0CefQNb9Iq0m4+2TJ/m+oxrkzUl4dSvTfh6irlWQkuK9eugY31ZQHBIuoX1gAOW1D" +
        "UQIulf4Id6s+ENUy/1zIo7MPeTakDAGmTXIqVjNFx8P33Y9sVDTBYkzAg5ym9GNVVtiN1Y1SksO/dt+upfnjrl5QaGNPMvDKh5gTQPfF" +
        "iOq21MzH2maODVj00i0mpG6wTU7nNLI6eGwnkGzl+sf/";

    public static Queue<Exchange> Get(NdrSyntax syntax)
    {
        var bytes = Convert.FromBase64String(syntax == NdrSyntax.Ndr64 ? Ndr64 : Ndr20);
        using var reader = new StreamReader(new DeflateStream(new MemoryStream(bytes), CompressionMode.Decompress));
        var exchanges = new Queue<Exchange>();
        while (reader.ReadLine()?.Split(' ') is [var name, var opnum, var request, var response])
        {
            exchanges.Enqueue(new(
                name,
                ushort.Parse(opnum, System.Globalization.CultureInfo.InvariantCulture),
                Convert.FromHexString(request),
                Convert.FromHexString(response)));
        }

        return exchanges;
    }

    /// <summary>A call.</summary>
    public sealed record Exchange(string Name, ushort Opnum, byte[] Request, byte[] Response);
}
