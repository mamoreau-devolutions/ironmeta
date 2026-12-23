using System.Reflection;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace Devolutions.IronMeta.Common.Tests;

public sealed class WatchedTestFrameworkTests
{
    [Fact]
    public async Task NamesTheTestsThatDoNotEnd()
    {
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watch = new TestWatch(new Sink(), TimeSpan.FromSeconds(5), told.SetResult);
        var done = new Test("done");
        Assert.True(watch.OnMessage(Message.Of<ITestStarting>(done)));
        Assert.True(watch.OnMessage(Message.Of<ITestStarting>(new Test("stuck"))));
        Assert.True(watch.OnMessage(Message.Of<ITestFinished>(done)));

        Assert.Equal("not done after 5 s: stuck", await told.Task.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public async Task TellsWhenNothingHappensAnymore()
    {
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watch = new TestWatch(new Sink(), TimeSpan.FromSeconds(5), told.SetResult);
        var done = new Test("done");
        Assert.True(watch.OnMessage(Message.Of<ITestStarting>(done)));
        Assert.True(watch.OnMessage(Message.Of<ITestFinished>(done)));

        Assert.Equal(
            "no test runs since 5 s, and the program has not ended", await told.Task.WaitAsync(TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void WatchesThisProgram() =>
        Assert.Contains(
            typeof(WatchedTestFramework).FullName!,
            typeof(WatchedTestFramework).Assembly.GetCustomAttributesData()
                .Single(static attribute => attribute.AttributeType == typeof(TestFrameworkAttribute))
                .ConstructorArguments.Select(static argument => argument.Value));

    private sealed class Test(string name) : LongLivedMarshalByRefObject, ITest
    {
        public string DisplayName => name;

        public ITestCase TestCase => null!;
    }

    /// <summary>A message of which only the test is known.</summary>
    private class Message : DispatchProxy
    {
        private ITest? _test;

        internal static T Of<T>(ITest test)
            where T : class, ITestMessage
        {
            var message = Create<T, Message>();
            ((Message)(object)message)._test = test;
            return message;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod!.ReturnType == typeof(ITest) ? _test : throw new NotSupportedException();
    }

    private sealed class Sink : LongLivedMarshalByRefObject, IMessageSink
    {
        public bool OnMessage(IMessageSinkMessage message) => true;
    }
}
