using System.Text;
using Devolutions.IronWmi.Cli;

Console.OutputEncoding = Encoding.UTF8;
using var interrupted = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    // The first one ends the subscription and the connections on the server; the second one ends the tool.
    e.Cancel = !interrupted.IsCancellationRequested;
    interrupted.Cancel();
};
await using var output = StandardOutput.Open();
var tool = new Tool
{
    Output = output,
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args, interrupted.Token);
