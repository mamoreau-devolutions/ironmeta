namespace Devolutions.IronSmb;

internal static class TaskExtensions
{
    /// <summary>
    /// The task itself, whose failure is not one that nobody observed when its caller does not wait until its end.
    /// </summary>
    public static T Observed<T>(this T task)
        where T : Task
    {
        _ = task.ContinueWith(
            static task => _ = task.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return task;
    }
}
