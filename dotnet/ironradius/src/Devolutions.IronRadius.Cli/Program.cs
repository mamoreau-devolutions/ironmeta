using System.Text;
using Devolutions.IronRadius.Cli;

Console.OutputEncoding = Encoding.UTF8;
using var ending = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    ending.Cancel();
};
var tool = new Tool
{
    Input = Console.In,
    Output = Console.Out,
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args, ending.Token);
