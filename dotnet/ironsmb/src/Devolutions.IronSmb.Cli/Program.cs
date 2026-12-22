using System.Text;
using Devolutions.IronSmb.Cli;

Console.OutputEncoding = Encoding.UTF8;
using var interrupted = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    // The first one closes what is open on the server; the second one ends the tool.
    e.Cancel = !interrupted.IsCancellationRequested;
    interrupted.Cancel();
};
await using var output = Console.OpenStandardOutput();
return await new Tool
{
    Output = output,
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
}.RunAsync(args, interrupted.Token);
