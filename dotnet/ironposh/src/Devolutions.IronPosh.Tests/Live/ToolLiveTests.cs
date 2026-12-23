using System.Net;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// What tools for the administration of Windows run, with the cmdlets and the arguments they use, and the properties
/// they read. The variables are those of <see cref="WinRmLiveTests"/>; <c>IRONPOSH_TEST_DNS_SERVER</c> is a DNS server
/// that the account manages, and <c>IRONPOSH_TEST_SQL_SERVER</c> one with an SQL Server. What a test changes, it has made.
/// </summary>
public class ToolLiveTests
{
    private static async Task WithPoolAsync(Func<RunspacePool, Task> action, string server = "IRONPOSH_TEST_SERVER")
    {
        var transport = new WinRmShellTransport(new() { Connection = WinRmLiveTests.Connection(server: server) });
        await using var pool = await RunspacePool.OpenAsync(transport, new() { MaxRunspaces = 3 }).WaitAsync(TimeSpan.FromSeconds(60));
        await action(pool).WaitAsync(TimeSpan.FromSeconds(180));
    }

    private static async Task<IReadOnlyList<PsValue>> RunAsync(RunspacePool pool, string script, params (string Name, object? Value)[] parameters)
    {
        var pipeline = PsPipeline.Script(script);
        foreach (var (name, value) in parameters)
        {
            pipeline.AddParameter(name, value);
        }

        return (await pool.InvokeAsync(pipeline)).EnsureNoErrors().Output;
    }

    private static void HasProperties(PsValue value, params string[] names) =>
        Assert.All(names, name => Assert.True(value[name] is not null, $"{name} is missing"));

    private static string NewName() => $"ip{Guid.NewGuid():N}"[..18];

    /// <summary>The queries of consoles and of an inventory: every class answers, with typed values.</summary>
    [SkippableFact]
    public Task Classes_are_read() => WithPoolAsync(async pool =>
    {
        (string Name, string[] Properties)[] classes =
        [
            ("Win32_Service", ["Name", "DisplayName", "Description", "State", "StartMode", "StartName", "ProcessId"]),
            ("Win32_Process", ["Name", "ProcessId", "SessionId", "WorkingSetSize", "ExecutablePath", "CreationDate"]),
            ("Win32_Printer", ["Name", "DriverName", "PortName", "Shared", "PrinterStatus"]),
            ("Win32_Share", ["Name", "Path", "Description", "MaximumAllowed", "Type"]),
            ("Win32_OperatingSystem", ["Caption", "Version", "BuildNumber", "InstallDate", "LastBootUpTime", "TotalVisibleMemorySize"]),
            ("Win32_ComputerSystem", ["Name", "Domain", "Manufacturer", "Model", "TotalPhysicalMemory"]),
            ("Win32_ComputerSystemProduct", ["UUID", "IdentifyingNumber"]),
            ("Win32_BIOS", ["SerialNumber", "SMBIOSBIOSVersion", "ReleaseDate"]),
            ("Win32_BaseBoard", ["Manufacturer", "Product"]),
            ("Win32_Processor", ["Name", "NumberOfCores", "MaxClockSpeed"]),
            ("Win32_DiskDrive", ["Model", "Size", "InterfaceType"]),
            ("Win32_LogicalDisk", ["DeviceID", "Size", "FreeSpace", "DriveType"]),
            ("Win32_NetworkAdapterConfiguration", ["IPAddress", "MACAddress", "DHCPEnabled"]),
            ("Win32_NetworkAdapter", ["Name", "NetConnectionID"]),
            ("Win32_VideoController", ["Name", "DriverVersion"]),
            ("Win32_TimeZone", ["Caption", "Bias"]),
            ("Win32_QuickFixEngineering", ["HotFixID", "InstalledOn"]),
        ];
        foreach (var how in new[] { "Get-WmiObject", "Get-CimInstance" })
        {
            foreach (var (name, properties) in classes)
            {
                var objects = await RunAsync(pool, $"param($Query) {how} -Query $Query", ("Query", $"select * from {name}"));
                Assert.True(objects.Count > 0, $"no {name}");
                HasProperties(objects[0], properties);
            }
        }

        // CIM gives dates, WMI the text of them.
        var system = await RunAsync(pool, "Get-CimInstance Win32_OperatingSystem");
        Assert.IsType<DateTime>(system[0]["LastBootUpTime"]!.ToClrValue());
        Assert.IsType<ulong>(system[0]["TotalVisibleMemorySize"]!.ToClrValue());

        // Other namespaces, and programs from the registry of both widths.
        await RunAsync(pool, @"Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | select displayName, productState");
        await RunAsync(pool, @"Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue");
        var programs = await RunAsync(
            pool,
            """
            Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
                Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, UninstallString
            """);
        Assert.All(programs, p => Assert.NotEmpty(p["DisplayName"]!.AsString()!));
    });

    [SkippableFact]
    public Task Programs_and_processes() => WithPoolAsync(async pool =>
    {
        var programs = await RunAsync(pool, "get-package -providername programs | select-object name,version,swidtagtext");
        Assert.NotEmpty(programs);
        Assert.All(programs, p => Assert.StartsWith("<?xml", p["SwidTagText"]!.AsString()!));

        var started = await RunAsync(
            pool, "param($File, $Arguments) start-process -filepath $File -ArgumentList $Arguments -PassThru",
            ("File", "ping.exe"), ("Arguments", new[] { "-n", "300", "127.0.0.1" }));
        var id = started[0]["Id"]!.AsInt32();
        var query = $"select * from Win32_Process where ProcessId = {id}";
        Assert.Equal("PING.EXE", (await RunAsync(pool, "param($Query) Get-WmiObject -Query $Query", ("Query", query)))[0]["Name"]!.AsString(), ignoreCase: true);
        await RunAsync(pool, "param($Id) stop-process -force -Id $Id; Wait-Process -Id $Id -Timeout 10 -ErrorAction Ignore", ("Id", id));
        Assert.Empty(await RunAsync(pool, "param($Query) Get-WmiObject -Query $Query", ("Query", query)));
    });

    [SkippableFact]
    public Task Events() => WithPoolAsync(async pool =>
    {
        var logs = await RunAsync(pool, "Get-EventLog -List | Select-Object Log, @{ Name = 'Entries'; Expression = { $_.Entries.Count } }");
        Assert.Contains(logs, l => l["Log"]!.AsString() == "System" && l["Entries"]!.AsInt32() > 0);

        var all = await RunAsync(pool, "param($LogName, $Newest) get-eventlog -LogName $LogName -Newest $Newest", ("LogName", "System"), ("Newest", 1000));
        Assert.Equal(1000, all.Count);
        HasProperties(all[0], "EntryType", "TimeGenerated", "Source", "EventID", "InstanceId", "Category", "Message", "MachineName");
        Assert.All(all, e => Assert.IsType<DateTime>(e["TimeGenerated"]!.ToClrValue()));

        var some = await RunAsync(
            pool, "param($LogName, $Newest, $EntryType) get-eventlog -LogName $LogName -Newest $Newest -EntryType $EntryType",
            ("LogName", "System"), ("Newest", 20), ("EntryType", new[] { "Error", "Warning" }));
        Assert.All(some, e => Assert.Contains(e["EntryType"]!.ToString(), (string[])["Error", "Warning"]));
    });

    [SkippableFact]
    public Task Shares() => WithPoolAsync(async pool =>
    {
        var name = NewName();
        const string description = "it's a \"test\" of $things";
        var folder = (await RunAsync(pool, "param($Name) (New-Item -ItemType Directory (Join-Path $env:TEMP $Name)).FullName", ("Name", name)))[0].AsString()!;
        try
        {
            await RunAsync(
                pool,
                "param($Name, $Path, $Description, $Limit) New-SmbShare -Name $Name -Path $Path -description $Description -ConcurrentUserLimit $Limit",
                ("Name", name), ("Path", folder), ("Description", description), ("Limit", 7));
            var share = Assert.Single(await RunAsync(
                pool, "param($Query) Get-WmiObject -Query $Query", ("Query", $"select * from Win32_Share where Name = '{name}'")));
            Assert.Equal((folder, description), (share["Path"]!.AsString(), share["Description"]!.AsString()));
            Assert.Equal(7u, share["MaximumAllowed"]!.ToClrValue());
            await RunAsync(pool, "param($Name) Remove-SmbShare -force -Name $Name", ("Name", name));
            var gone = await pool.InvokeAsync(PsPipeline.Script("param($Name) Remove-SmbShare -force -Name $Name").AddParameter("Name", name));
            Assert.Equal("ObjectNotFound", gone.Errors[0].Category.ToString());
        }
        finally
        {
            await RunAsync(
                pool, "param($Name, $Path) Get-SmbShare $Name -ErrorAction Ignore | Remove-SmbShare -Force; Remove-Item -LiteralPath $Path",
                ("Name", name), ("Path", folder));
        }
    });

    [SkippableFact]
    public Task Registry() => WithPoolAsync(async pool =>
    {
        var path = $@"HKCU:\Software\{NewName()}";
        try
        {
            await RunAsync(pool, "param($Path) New-Item -Path $Path -Force | Out-Null", ("Path", $@"{path}\a [b]\it's"));
            foreach (var (name, type, value) in ((string, string, object)[])
            [
                ("text", "String", "one"), ("expand", "ExpandString", "%TEMP%"), ("lines", "MultiString", new[] { "a", "b" }),
                ("bytes", "Binary", new byte[] { 0, 128, 255 }), ("number", "DWord", -1), ("large", "QWord", long.MinValue),
            ])
            {
                await RunAsync(
                    pool, "param($Path, $Name, $Type, $Value) New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null",
                    ("Path", path), ("Name", name), ("Type", type), ("Value", value));
            }

            await RunAsync(pool, "param($Path) Set-ItemProperty -LiteralPath $Path -Name text -Value 'two' -Type String", ("Path", path));
            await RunAsync(pool, "param($Path) Rename-ItemProperty -LiteralPath $Path -Name text -NewName renamed -Force", ("Path", path));
            await RunAsync(pool, "param($Path) Remove-ItemProperty -LiteralPath $Path -Name large -Force", ("Path", path));

            // A browser of the registry wants the kinds, and values as they are stored.
            var values = await RunAsync(
                pool,
                """
                param($Path)
                $key = Get-Item -LiteralPath $Path
                foreach ($name in $key.GetValueNames()) {
                    [pscustomobject]@{
                        Name = $name; Kind = $key.GetValueKind($name).ToString()
                        Value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames') }
                }
                """,
                ("Path", path));
            Assert.Equal(
                ["bytes Binary", "expand ExpandString", "lines MultiString", "number DWord", "renamed String"],
                values.Select(v => $"{v["Name"]} {v["Kind"]}").Order(StringComparer.Ordinal));
            Assert.Equal("%TEMP%", values.Single(v => v["Name"]!.AsString() == "expand")["Value"]!.AsString());
            Assert.Equal(-1, values.Single(v => v["Name"]!.AsString() == "number")["Value"]!.AsInt32());

            var found = await RunAsync(
                pool, "param($Path, $Text) Get-ChildItem -LiteralPath $Path -Recurse | Where-Object PSChildName -like \"*$Text*\" | Select-Object Name, PSChildName, SubKeyCount",
                ("Path", path), ("Text", "it's"));
            Assert.Equal("it's", Assert.Single(found)["PSChildName"]!.AsString());
        }
        finally
        {
            await RunAsync(pool, "param($Path) Remove-Item -LiteralPath $Path -Recurse -Force", ("Path", path));
        }

        Assert.False((await RunAsync(pool, "param($Path) Test-Path -LiteralPath $Path", ("Path", path)))[0].AsBoolean());
    });

    /// <summary>A service of the test's own, and an account: the passwords go as secure strings.</summary>
    [SkippableFact]
    public Task Accounts_and_services() => WithPoolAsync(async pool =>
    {
        var name = NewName();
        string first = $"A1-{Guid.NewGuid()}", second = $"B2-'{Guid.NewGuid()}$";
        try
        {
            await RunAsync(
                pool, "param($Name, [securestring] $Password) New-LocalUser -Name $Name -Password $Password -Description 'a test' | Out-Null",
                ("Name", name), ("Password", PsSecureString.From(first)));

            var user = Assert.Single(await RunAsync(
                pool, "param($Filter) Get-CimInstance -ClassName Win32_UserAccount -Filter $Filter",
                ("Filter", $"LocalAccount='True' AND Name='{name}'")));
            HasProperties(user, "Domain", "Name", "SID", "Status", "Disabled", "Lockout", "PasswordRequired", "PasswordChangeable", "Description", "Caption");
            Assert.StartsWith("S-1-5-21-", user["SID"]!.AsString()!);

            // The members of the administrators, by ADSI and by WMI.
            var members = await RunAsync(
                pool,
                """
                $name = ([Security.Principal.SecurityIdentifier] 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
                ([ADSI] "WinNT://$env:COMPUTERNAME/$name,group").Invoke('Members') | ForEach-Object { ([ADSI] $_).Path }
                $group = Get-CimInstance -ClassName Win32_Group -Filter "SID='S-1-5-32-544' AND LocalAccount='True'"
                Get-CimInstance -Query "ASSOCIATORS OF {Win32_Group.Domain='$($group.Domain)',Name='$($group.Name)'} WHERE AssocClass=Win32_GroupUser ResultClass=Win32_UserAccount"
                """);
            Assert.Contains(members, m => m.AsString()?.StartsWith("WinNT://", StringComparison.Ordinal) == true);
            Assert.Contains(members, m => m.Optional("SID")?.AsString()?.EndsWith("-500", StringComparison.Ordinal) == true);

            Assert.Equal((true, false), await ValidateAsync());
            await RunAsync(
                pool, "param($Name, [securestring] $Password) Get-LocalUser -Name $Name | Set-LocalUser -Password $Password",
                ("Name", name), ("Password", PsSecureString.From(second)));
            Assert.Equal((false, true), await ValidateAsync());

            var unknown = await pool.InvokeAsync(PsPipeline.Script("param($Name) Get-LocalUser -Name $Name").AddParameter("Name", name + "x"));
            Assert.Contains("UserNotFound", unknown.Errors[0].FullyQualifiedErrorId, StringComparison.Ordinal);

            await RunAsync(
                pool, @"param($Name) New-Service -Name $Name -BinaryPathName ""$env:windir\System32\Locator.exe"" -DisplayName ""$Name (test)"" -StartupType Manual | Out-Null",
                ("Name", name));
            await RunAsync(pool, "param($Name) Start-Service -Name $Name", ("Name", name));
            Assert.Equal("Running", (await ServiceAsync())["State"]!.AsString());
            await RunAsync(pool, "param($DisplayName) Restart-Service -DisplayName $DisplayName -Force", ("DisplayName", $"{name} (test)"));
            Assert.Equal("Running", (await ServiceAsync())["State"]!.AsString());
            await RunAsync(pool, "param($Name) Stop-Service -Name $Name -Force -WarningAction SilentlyContinue", ("Name", name));
            var changed = await RunAsync(
                pool,
                """
                param($Name, [securestring] $Password)
                $service = Get-CimInstance Win32_Service -Filter "Name='$Name'"
                $plain = [Net.NetworkCredential]::new('', $Password).Password
                $service | Invoke-CimMethod -Name Change -Arguments @{ StartName = ".\$Name"; StartPassword = $plain }
                $service | Invoke-CimMethod -Name Change -Arguments @{ StartPassword = $plain }
                """,
                ("Name", name), ("Password", PsSecureString.From(second)));
            Assert.Equal([0u, 0u], changed.Select(c => c["ReturnValue"]!.ToClrValue()));
            var service = await ServiceAsync();
            Assert.Equal(("Stopped", $@".\{name}"), (service["State"]!.AsString(), service["StartName"]!.AsString()));
        }
        finally
        {
            await RunAsync(
                pool,
                """
                param($Name)
                Stop-Service $Name -Force -ErrorAction Ignore
                Get-CimInstance Win32_Service -Filter "Name='$Name'" | Remove-CimInstance
                Get-LocalUser $Name -ErrorAction Ignore | Remove-LocalUser
                """,
                ("Name", name));
        }

        async Task<PsValue> ServiceAsync() => Assert.Single(await RunAsync(
            pool, "param($Query) Get-WmiObject -Query $Query", ("Query", $"select * from Win32_Service where Name = '{name}'")));

        // Each in a session of its own: one process goes on with the connection that its first password opened.
        async Task<(bool First, bool Second)> ValidateAsync() => (await IsValidAsync(first), await IsValidAsync(second));

        async Task<bool> IsValidAsync(string password)
        {
            var valid = false;
            await WithPoolAsync(async other => valid = (await RunAsync(
                other,
                """
                param($Name, [securestring] $Password)
                Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                $context = [DirectoryServices.AccountManagement.PrincipalContext]::new('machine', [Net.Dns]::GetHostName())
                $context.ValidateCredentials($Name, [Net.NetworkCredential]::new('', $Password).Password)
                $context.Dispose()
                """,
                ("Name", name), ("Password", PsSecureString.From(password))))[0].AsBoolean() == true);
            return valid;
        }
    });

    /// <summary>Said, not done.</summary>
    [SkippableFact]
    public Task Computer_would_restart() => WithPoolAsync(async pool =>
    {
        foreach (var command in new[] { "Restart-Computer", "Stop-Computer" })
        {
            var result = await pool.InvokeAsync(new PsPipeline().AddCommand(command).AddSwitch("Force").AddSwitch("WhatIf"));
            Assert.Empty(result.EnsureNoErrors().Output);
        }
    });

    [SkippableFact]
    public Task Dns_server() => WithPoolAsync(
        async pool =>
        {
            var zone = $"{NewName()}.test";
            string[] others = [$"s-{zone}", $"t-{zone}"];
            try
            {
                await RunAsync(
                    pool, "param($Name, $ZoneFile) Add-DnsServerPrimaryZone -Name $Name -ZoneFile $ZoneFile",
                    ("Name", zone), ("ZoneFile", $"{zone}.dns"));
                await RunAsync(
                    pool, "param([string]$Name,[string]$ZoneFile,[string]$MasterServers) Add-DnsServerSecondaryZone -Name $Name -ZoneFile $ZoneFile -MasterServers ($MasterServers -split ',')",
                    ("Name", others[0]), ("ZoneFile", $"{others[0]}.dns"), ("MasterServers", "192.0.2.1,192.0.2.2"));
                await RunAsync(
                    pool, "param([string]$Name,[string]$ZoneFile,[string]$MasterServers) Add-DnsServerStubZone -Name $Name -ZoneFile $ZoneFile -MasterServers ($MasterServers -split ',')",
                    ("Name", others[1]), ("ZoneFile", $"{others[1]}.dns"), ("MasterServers", "192.0.2.1"));

                var zones = await RunAsync(
                    pool,
                    """
                    Get-DnsServerZone | Where-Object { !$_.IsReverseLookupZone -and $_.ZoneType -ne 'Forwarder' } |
                        Select-Object ZoneName, ZoneType, IsAutoCreated, IsDsIntegrated, IsReverseLookupZone, IsSigned
                    """);
                foreach (var (name, type) in new[] { (zone, "Primary"), (others[0], "Secondary"), (others[1], "Stub") })
                {
                    Assert.Equal(type, zones.Single(z => z["ZoneName"]!.AsString() == name)["ZoneType"]!.AsString());
                }

                var masters = await RunAsync(
                    pool, "param($Name) Get-DnsServerZone -Name $Name | Select-Object -ExpandProperty MasterServers | Select-Object @{N='IpAddress';E={$_.ToString()}}",
                    ("Name", others[0]));
                Assert.Equal(["192.0.2.1", "192.0.2.2"], masters.Select(m => m["IpAddress"]!.AsString()));

                const string add = "param($Zone, $Name, $Data) Add-DnsServerResourceRecord -ZoneName $Zone -Name $Name ";
                foreach (var (name, arguments, data) in new[]
                {
                    ("a", "-A -IPv4Address $Data", "192.0.2.10"), ("aaaa", "-AAAA -IPv6Address $Data", "2001:db8::1"),
                    ("cname", "-CNAME -HostNameAlias $Data", $"a.{zone}"), ("mx", "-MX -MailExchange $Data -Preference 10", $"a.{zone}"),
                    ("txt", "-Txt -DescriptiveText $Data", "it's \"text\" with $signs"), ("ns", "-NS -NameServer $Data", $"a.{zone}"),
                    ("a.below", "-A -IPv4Address $Data", "192.0.2.11"),
                })
                {
                    await RunAsync(pool, add + arguments, ("Zone", zone), ("Name", name), ("Data", data));
                }

                // The zone as a tree, from WMI.
                var records = await RunAsync(
                    pool,
                    """
                    param($Query) Get-WmiObject -Namespace 'root\microsoftdns' -Query $Query |
                        Select-Object OwnerName, RecordData, TTL, @{N='RecordType';E={ if ($_.__CLASS -match '^MicrosoftDNS_(.+)Type$') { $Matches[1] } else { $_.__CLASS } }}
                    """,
                    ("Query", $"SELECT * FROM MicrosoftDNS_ResourceRecord WHERE ContainerName='{zone}'"));
                Assert.Equal(
                    ["A", "AAAA", "CNAME", "MX", "TXT"],
                    records.Where(r => r["OwnerName"]!.AsString()!.Count(c => c == '.') == 2 && r["RecordType"]!.AsString() is not ("NS" or "SOA"))
                        .Select(r => r["RecordType"]!.AsString()!).Order(StringComparer.Ordinal));
                Assert.Contains(records, r => r["RecordType"]!.AsString() == "A" && r["RecordData"]!.AsString() == "192.0.2.10");
                Assert.IsType<uint>(records[0]["TTL"]!.ToClrValue());
                var domains = await RunAsync(
                    pool, @"param($Query) Get-WmiObject -Namespace 'root\microsoftdns' -Query $Query | Select-Object Name",
                    ("Query", $"SELECT Name FROM MicrosoftDNS_Domain WHERE Name LIKE '%.{zone}' AND ContainerName='{zone}'"));
                Assert.Contains(domains, d => d["Name"]!.AsString() == $"below.{zone}");

                // Another address for one, and the rest removed as each kind is.
                await RunAsync(
                    pool,
                    """
                    param($Zone, $Name, $Old, $New)
                    Get-DnsServerResourceRecord -ZoneName $Zone -Name $Name -RRType A |
                        Where-Object { $_.RecordData.IPv4Address.ToString() -eq $Old } | Remove-DnsServerResourceRecord -ZoneName $Zone -Force
                    Add-DnsServerResourceRecord -ZoneName $Zone -Name $Name -A -IPv4Address $New
                    """,
                    ("Zone", zone), ("Name", "a"), ("Old", "192.0.2.10"), ("New", "192.0.2.12"));
                await RunAsync(
                    pool, "param($Zone, $Name, $Data) Remove-DnsServerResourceRecord -ZoneName $Zone -Name $Name -RRType CNAME -RecordData $Data -Force",
                    ("Zone", zone), ("Name", "cname"), ("Data", $"a.{zone}."));
                await RunAsync(pool, "param($Zone, $Name) Remove-DnsServerResourceRecord -ZoneName $Zone -Name $Name -RRType MX -Force", ("Zone", zone), ("Name", "mx"));

                // Servers may refuse to remove a domain by WMI, whoever asks: then the error arrives, and the record goes otherwise.
                var removed = await pool.InvokeAsync(PsPipeline.Script(
                    @"param($Query) Get-WmiObject -Namespace 'root\microsoftdns' -Query $Query | Remove-WmiObject").AddParameter(
                    "Query", $"SELECT * FROM MicrosoftDNS_Domain WHERE ContainerName='{zone}' AND (Name='below.{zone}' OR Name LIKE '%.below.{zone}')"));
                Assert.All(removed.Errors, r => Assert.Contains("RemoveWmiObject", r.FullyQualifiedErrorId, StringComparison.OrdinalIgnoreCase));
                if (removed.Errors.Count > 0)
                {
                    await RunAsync(
                        pool, "param($Zone, $Name) Remove-DnsServerResourceRecord -ZoneName $Zone -Name $Name -RRType A -Force",
                        ("Zone", zone), ("Name", "a.below"));
                }

                var left = await RunAsync(
                    pool, "param($Zone) Get-DnsServerResourceRecord -ZoneName $Zone | Where-Object HostName -ne '@' | Select-Object HostName, RecordType, RecordData, TimeToLive",
                    ("Zone", zone));
                Assert.Equal(["a A", "aaaa AAAA", "ns NS", "txt TXT"], left.Select(r => $"{r["HostName"]} {r["RecordType"]}").Order(StringComparer.Ordinal));
                Assert.All(left, r => Assert.IsType<TimeSpan>(r["TimeToLive"]!.ToClrValue()));

                await RunAsync(pool, "Get-DnsServerTrustPoint | Select-Object @{N='Name';E={$_.TrustPointName}}, TrustPointState, LastActiveRefreshTime, NextActiveRefreshTime");
                var none = await pool.InvokeAsync(PsPipeline.Script(
                    "param($Name) Get-DnsServerTrustAnchor -Name $Name | Select-Object TrustAnchorName, TrustAnchorType, TrustAnchorState, KeyTag").AddParameter("Name", zone));
                Assert.Empty(none.Output);
            }
            finally
            {
                await RunAsync(
                    pool,
                    """
                    param([string[]] $Names)
                    foreach ($name in $Names) {
                        Get-DnsServerZone -Name $name -ErrorAction Ignore | Remove-DnsServerZone -Force
                        Remove-Item "$env:windir\System32\dns\$name.dns" -ErrorAction Ignore
                    }
                    """,
                    ("Names", (string[])[zone, .. others]));
            }
        },
        "IRONPOSH_TEST_DNS_SERVER");

    /// <summary>The services of an SQL Server are found by the names that people see.</summary>
    [SkippableFact]
    public Task Sql_server() => WithPoolAsync(
        async pool =>
        {
            var services = await RunAsync(
                pool, "param($DisplayName) Get-Service -DisplayName $DisplayName | Select-Object Name, DisplayName, Status, StartType, CanStop",
                ("DisplayName", "SQL Server (*"));
            Assert.NotEmpty(services);
            Assert.All(services, s => Assert.Contains(s["Status"]!.ToString(), (string[])["Running", "Stopped"]));
        },
        "IRONPOSH_TEST_SQL_SERVER");
}
