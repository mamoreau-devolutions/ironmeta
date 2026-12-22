using System.Text;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

public partial class CredSspTests
{
    /// <summary>
    /// The length of a part is not protected: someone in between who lowers it must not leave a rest of a response, which the
    /// client would take for the start of the next one.
    /// </summary>
    [Theory]
    [InlineData("0")]
    [InlineData("5")]
    public async Task ALoweredLengthDoesNotShiftTheResponses(string length)
    {
        using var server = new CredSspServer();
        using var session = new CredSspSession();
        await server.AuthenticateAsync(session);
        var first = Encoding.Latin1.GetString(server.Encrypt("the first response"u8.ToArray()));
        var second = server.Encrypt("the other response"u8.ToArray());
        var altered = first.Replace("Length=18\r\n", $"Length={length}\r\n", StringComparison.Ordinal);
        Assert.NotEqual(first, altered);
        Assert.Throws<WinRmException>(() => session.Decrypt(Encoding.Latin1.GetBytes(altered)));

        // The transport gives the session up now. If it did not, this would be the first response again.
        Assert.NotEqual("the first response", Read(session, second));

        static string? Read(CredSspSession session, byte[] body)
        {
            try
            {
                return Encoding.UTF8.GetString(session.Decrypt(body));
            }
            catch (WinRmException)
            {
                return null;
            }
        }
    }
}
