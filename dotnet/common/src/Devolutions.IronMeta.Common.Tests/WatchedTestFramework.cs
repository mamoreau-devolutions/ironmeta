using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

[assembly: TestFramework(
    "Devolutions.IronMeta.Common.Tests.WatchedTestFramework", "Devolutions.IronMeta.Common.Tests")]

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// A time limit for every test, whatever it waits for: also for a native call or on a blocked thread, which the limits of xunit
/// do not reach. A test that is still running then ends the program, with its name in the error of the test run. So does a
/// program that has no test left and does not end, on a machine for continuous integration.
/// </summary>
/// <remarks>
/// <c>longRunningTestSeconds</c> in <c>xunit.runner.json</c> names it before that. The waits of the tests have limits of their
/// own where that tells more.
/// </remarks>
public sealed class WatchedTestFramework(IMessageSink messageSink) : XunitTestFramework(messageSink)
{
    /// <summary>Several times what the slowest one takes on a busy machine.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromMinutes(5);

    protected override ITestFrameworkExecutor CreateExecutor(AssemblyName assemblyName) =>
        new Executor(assemblyName, SourceInformationProvider, DiagnosticMessageSink);

    private sealed class Executor(
        AssemblyName assemblyName, ISourceInformationProvider sourceInformationProvider, IMessageSink diagnosticMessageSink)
        : XunitTestFrameworkExecutor(assemblyName, sourceInformationProvider, diagnosticMessageSink)
    {
        protected override async void RunTestCases(
            IEnumerable<IXunitTestCase> testCases, IMessageSink executionMessageSink, ITestFrameworkExecutionOptions executionOptions)
        {
            var watch = new TestWatch(executionMessageSink, Limit, Environment.FailFast);
            try
            {
                using var runner = new XunitTestAssemblyRunner(
                    TestAssembly, testCases, DiagnosticMessageSink, watch, executionOptions);
                await runner.RunAsync();
            }
            finally
            {
                // Elsewhere, the program may stay for the next run of an editor.
                if (Environment.GetEnvironmentVariable("CI") is null)
                {
                    watch.Dispose();
                }
            }
        }
    }
}

/// <summary>
/// Passes on what happens to the tests, and tells the names of those that run for too long, or that nothing happens anymore.
/// </summary>
internal sealed class TestWatch : LongLivedMarshalByRefObject, IMessageSink, IDisposable
{
    private readonly IMessageSink _inner;
    private readonly TimeSpan _limit;
    private readonly Action<string> _tell;
    private readonly ConcurrentDictionary<ITest, long> _running = new();
    private readonly ManualResetEventSlim _done = new();
    private long _last = Stopwatch.GetTimestamp();

    internal TestWatch(IMessageSink inner, TimeSpan limit, Action<string> tell)
    {
        _inner = inner;
        _limit = limit;
        _tell = tell;

        // Not a timer, which needs a thread of the pool: there may be none left.
        new Thread(Watch) { IsBackground = true, Name = "Test watch" }.Start();
    }

    public bool OnMessage(IMessageSinkMessage message)
    {
        Volatile.Write(ref _last, Stopwatch.GetTimestamp());
        switch (message)
        {
            case ITestStarting starting:
                _running[starting.Test] = Stopwatch.GetTimestamp();
                break;
            case ITestFinished finished:
                _running.TryRemove(finished.Test, out _);
                break;
        }

        return _inner.OnMessage(message);
    }

    public void Dispose() => _done.Set();

    private void Watch()
    {
        while (!_done.Wait(_limit / 20))
        {
            var late = _running.Where(test => Stopwatch.GetElapsedTime(test.Value) > _limit).ToArray();
            if (late.Length != 0)
            {
                var names = late.Select(static test => test.Key.DisplayName).Order(StringComparer.Ordinal);
                _tell($"not done after {_limit.TotalSeconds:0} s: {string.Join(", ", names)}");
                return;
            }

            if (_running.IsEmpty && Stopwatch.GetElapsedTime(Volatile.Read(ref _last)) > _limit)
            {
                _tell($"no test runs since {_limit.TotalSeconds:0} s, and the program has not ended");
                return;
            }
        }
    }
}
