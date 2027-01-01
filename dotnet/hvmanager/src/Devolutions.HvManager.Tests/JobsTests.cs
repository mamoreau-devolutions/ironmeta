using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class JobsTests
{
    [Fact]
    public void MessagesAreReadWithTheirArguments()
    {
        const string xml =
            """<INSTANCE CLASSNAME="Msvm_Error"><PROPERTY NAME="ErrorSource" TYPE="string"><VALUE>Msvm_X.InstanceID=&quot;a&quot;</VALUE></PROPERTY><PROPERTY.ARRAY NAME="MessageArguments" TYPE="string"><VALUE.ARRAY><VALUE>one</VALUE><VALUE></VALUE><VALUE>a &amp; b</VALUE></VALUE.ARRAY></PROPERTY.ARRAY><PROPERTY NAME="MessageID" TYPE="string"><VALUE>33012</VALUE></PROPERTY><PROPERTY NAME="Message" TYPE="string"><VALUE>No switch.</VALUE></PROPERTY></INSTANCE>""";
        var message = JobMessage.Parse(xml);
        Assert.NotNull(message);
        Assert.Equal(33012U, message.Id);
        Assert.Equal("No switch.", message.Text);
        Assert.Equal(@"Msvm_X.InstanceID=""a""", message.Source);
        Assert.Equal(["one", "", "a & b"], message.Arguments);
    }
}
