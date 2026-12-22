using System.Text;
using Devolutions.IronSql.Cli;

Console.OutputEncoding = Encoding.UTF8;
var tool = new Tool
{
    // A redirected input is UTF-8, whatever the code page of the console.
    Input = Console.IsInputRedirected ? new StreamReader(Console.OpenStandardInput()) : Console.In,
    Output = new StreamWriter(Console.OpenStandardOutput()),
    Error = Console.Error,
    Variable = Environment.GetEnvironmentVariable,
};
return await tool.RunAsync(args);
