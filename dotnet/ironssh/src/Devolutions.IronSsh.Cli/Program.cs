using Devolutions.IronSsh.Cli;

// The interactive shell gives Ctrl+C to the server; elsewhere, it ends the tool as usual.
using var terminal = SystemTerminal.Open();
return await new Tool
{
    Input = Console.OpenStandardInput(),
    Output = Console.OpenStandardOutput(),
    ErrorOutput = Console.OpenStandardError(),
    Terminal = terminal,
    Variable = Environment.GetEnvironmentVariable,
}.RunAsync(args);
