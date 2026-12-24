# Opens a session in the PowerShell that runs this, uses it with PowerShell's own commands, and leaves the console in it.
param([Parameter(Mandatory)] [string] $Folder, [Parameter(Mandatory)] [string] $Way)

$ErrorActionPreference = 'Stop'
$PSStyle.OutputRendering = 'PlainText'
if ($PSVersionTable.PSVersion -lt '7.6') {
    'too old'
    [Environment]::Exit(0)
}

Add-Type -Path @(
    'Devolutions.IronMeta.Core', 'Devolutions.IronMeta.Security', 'Devolutions.IronWmi.WinRm', 'Devolutions.IronPosh',
    'Devolutions.IronPosh.WinRm', 'Devolutions.IronPosh.Ssh', 'Devolutions.IronSsh', 'Devolutions.IronSsh.Connector',
    'Devolutions.IronPosh.Automation' | ForEach-Object { Join-Path $Folder "$_.dll" })

# What an application has of its own: here, the address of a tunnel for each connection.
Add-Type -ReferencedAssemblies (Join-Path $Folder 'Devolutions.IronMeta.Core.dll'), 'System.Collections.Concurrent' -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using Devolutions.IronMeta.Core;

public sealed class Tunnels : IStreamConnector
{
    private readonly WebSocketConnector _connector;

    public Tunnels(string[] urls)
    {
        var queue = new ConcurrentQueue<string>(urls);
        _connector = new WebSocketConnector((host, port, token) => new ValueTask<WebSocketTunnel>(
            queue.TryDequeue(out var url) ? new WebSocketTunnel { Url = new Uri(url) } : throw new InvalidOperationException("no more tunnels")));
    }

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
        _connector.ConnectAsync(host, port, cancellationToken);
}
'@

$connector = if ($env:IRONPOSH_SESSION_TUNNELS) { [Tunnels]::new($env:IRONPOSH_SESSION_TUNNELS -split ' ') }
    else { [Devolutions.IronMeta.Core.TcpStreamConnector]::Instance }
$server, $port, $user, $password =
    $env:IRONPOSH_SESSION_SERVER, $env:IRONPOSH_SESSION_PORT, $env:IRONPOSH_SESSION_USER, $env:IRONPOSH_SESSION_PASSWORD
$domain, $name = if ($user.Contains('\')) { $user -split '\\', 2 } else { '', $user }
switch ($Way) {
    'WinRm' {
        $connection = [Devolutions.IronWmi.WinRm.WinRmOptions] @{
            ServerName = $server
            Port = if ($port) { [int] $port } else { $null }
            Credential = [Net.NetworkCredential]::new($name, $password, $domain)
            Authentication = 'Ntlm'
            SecurityContextFactory = [Devolutions.IronMeta.Security.SspiSecurityContextFactory]::Instance
            MaxConnections = [int] $env:IRONPOSH_SESSION_CONNECTIONS
            Connector = $connector
        }
        $transport = [Devolutions.IronPosh.WinRm.WinRmShellTransport]::new(
            [Devolutions.IronPosh.WinRm.WinRmShellOptions] @{ Connection = $connection })
    }
    'Ssh' {
        $credentials = [Devolutions.IronSsh.Connector.ClientCredentials]::new($user)
        $credentials.Password = $password
        $options = [Devolutions.IronSsh.SshClientOptions]::new($credentials, [Devolutions.IronSsh.Connector.HostKeyPolicy+AcceptAny]::new())
        $options.StreamConnector = $connector
        $transport = [Devolutions.IronPosh.Ssh.SshShellTransport]::new($server, 22, $options, $null)
    }
}

function Open-Session {
    [CmdletBinding()] param($Transport, $ComputerName, $Name)
    [Devolutions.IronPosh.Automation.RemoteSession]::Open($Transport, $ComputerName, $PSCmdlet, $null, $Name)
}

$session = Open-Session $transport there mine
"listed: $((Get-PSSession).Name)"
"invoked: $(Invoke-Command -Session $session { param($a) "$a $($PID -ne $using:PID)" } -ArgumentList 5)"
$text = 'x' * 1000000
"large: $((Invoke-Command -Session $session { param($a) $a * 2 } -ArgumentList $text).Length)"
$file = New-TemporaryFile
$copy = Invoke-Command -Session $session { (New-TemporaryFile).FullName }
Set-Content $file 'copied' -NoNewline
Copy-Item $file $copy -ToSession $session
Copy-Item $copy "$file.back" -FromSession $session
"file: $(Get-Content "$file.back")"
Invoke-Command -Session $session { Remove-Item $using:copy }
Remove-Item $file, "$file.back"
$job = Invoke-Command -Session $session { 'started'; Start-Sleep 600 } -AsJob
while (-not $job.HasMoreData) { Start-Sleep -Milliseconds 50 }
Stop-Job $job
# PowerShell calls it failed, "The remote pipeline has been stopped", as often as not: with its own sessions too.
"stopped: $($job.State -in 'Stopped', 'Failed')"
$shell = [powershell]::Create()
$shell.Runspace = $session.Runspace
"completed: $([Management.Automation.CommandCompletion]::CompleteInput('Get-ChildI', 10, $null, $shell).CompletionMatches.CompletionText)"
Enter-PSSession -Session $session
