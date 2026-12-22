using System.Text;
using Devolutions.IronPosh.Cli;

Console.OutputEncoding = Encoding.UTF8;
using var interrupted = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    // The first one stops the pipeline and closes the session; the second one ends the tool.
    e.Cancel = !interrupted.IsCancellationRequested;
    interrupted.Cancel();
};
var tool = new Tool
{
    Input = Console.In,
    Output = Console.Out,
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args, interrupted.Token);
