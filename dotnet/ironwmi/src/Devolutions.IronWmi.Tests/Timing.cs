using System.Diagnostics;
using Xunit;

namespace Devolutions.IronWmi.Tests;

/// <summary>Limits on the time of computations, on machines that also do other work.</summary>
internal static class Timing
{
    /// <summary>Runs <paramref name="action"/> up to three times, until once it takes less than <paramref name="limit"/>.</summary>
    public static T Within<T>(TimeSpan limit, Func<T> action)
    {
        for (var attempt = 1; ; attempt++)
        {
            var elapsed = Stopwatch.StartNew();
            var result = action();
            if (elapsed.Elapsed < limit)
            {
                return result;
            }

            Assert.True(attempt < 3, $"{elapsed.Elapsed}");
        }
    }

    /// <inheritdoc cref="Within{T}"/>
    public static void Within(TimeSpan limit, Action action) =>
        Within(limit, () =>
        {
            action();
            return true;
        });
}
