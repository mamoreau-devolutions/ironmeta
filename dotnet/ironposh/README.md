# IronPosh for .NET

A C# port of [ironposh](https://github.com/Devolutions/ironposh), PowerShell remoting (MS-PSRP) without PowerShell:
nothing here needs `System.Management.Automation`.

| Package | Content |
| --- | --- |
| `Devolutions.IronPosh.Psrp` | messages, CLIXML values, fragmentation, session keys and the out-of-process framing, without I/O |

## Tests

From `dotnet/`:

```sh
dotnet test ironposh/Devolutions.IronPosh.slnx --artifacts-path ../target/dotnet/ironposh
```

## Differences from the Rust crates

- Strings, and names of properties and types, are escaped as PowerShell does (`_x000A_`), when they are written as well
  as when they are read.
- Properties and dictionary entries keep the order they came in.
- An object that appears twice is written once, and referred to; objects may refer to themselves.
- The numbers of pools and pipelines have the byte order of .NET in message headers, so that both sides see the same.
- Fragments that are repeated, missing or out of order are errors, and so are messages over a size limit.
