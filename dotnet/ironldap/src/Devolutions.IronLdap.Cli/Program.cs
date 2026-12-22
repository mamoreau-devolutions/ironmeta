using System.Text;
using Devolutions.IronLdap.Cli;

Console.OutputEncoding = Encoding.UTF8;
await using var output = StandardOutput.Open();
var tool = new Tool
{
    Input = Console.OpenStandardInput(),
    Output = output,
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args);
