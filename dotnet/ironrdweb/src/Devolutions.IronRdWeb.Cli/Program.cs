using System.Text;
using Devolutions.IronRdWeb.Cli;

Console.OutputEncoding = new UTF8Encoding(false);
using var ending = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    ending.Cancel();
};
var tool = new Tool
{
    Output = Console.OpenStandardOutput(),
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args, ending.Token);
