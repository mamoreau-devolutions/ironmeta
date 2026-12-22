using System.Diagnostics;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>OpenSSH's client, which <c>IRONSSH_TEST_OPENSSH</c> names, with the test server: each algorithm on its own.</summary>
public class OpenSshClientTests
{
    private static readonly SshAlgorithms Every = NativeAlgorithms.Default.WithLegacy();

    [SkippableFact]
    public async Task EachAlgorithm()
    {
        var program = Live.Require("IRONSSH_TEST_OPENSSH");
        var directory = Directory.CreateTempSubdirectory("ironssh-openssh-");
        try
        {
            var identity = Path.Combine(directory.FullName, "id");
            using var key = UserKey.Generate(KeyType.Rsa);
            await File.WriteAllTextAsync(identity, key.ExportOpenSsh());
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(identity, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            using var ed25519 = UserKey.Generate(NativeAlgorithms.Ed25519);
            using var server = new TcpServer(stream => new SshServer(new ServerConfig(ed25519)
            {
                Algorithms = Every,
                ExtraHostKeys = [key],
                AuthorizedKeys = [("user", key.PublicKeyBlob)],
            }).ServeAsync(stream));
            var choices = Every.KexMethods.Select(kex => $"KexAlgorithms={kex.Name}")
                .Concat(Every.Macs.SelectMany(mac => Every.Ciphers.Where(cipher => !cipher.IsAead)
                    .Select(cipher => $"MACs={mac.Name} -o Ciphers={cipher.Name}")))
                .Concat(Every.Ciphers.Where(cipher => cipher.IsAead).Select(cipher => $"Ciphers={cipher.Name}"))
                .Concat(((string[])["ssh-ed25519", .. KeyType.RsaWithSha1.SignatureAlgorithms])
                    .Select(name => $"HostKeyAlgorithms={name} -o PubkeyAcceptedAlgorithms={(name == "ssh-ed25519" ? "rsa-sha2-256" : name)}"));
            var failures = new List<string>();
            var tested = 0;
            await Parallel.ForEachAsync(choices, new ParallelOptions { MaxDegreeOfParallelism = 6 }, async (choice, _) =>
            {
                var result = await RunAsync(
                    program,
                    ["-F", "none", "-i", identity, "-o", $"UserKnownHostsFile={Path.Combine(directory.FullName, "known")}", "-p", $"{server.Port}", .. $"-o {choice}".Split(' ')]);
                if (result.Errors.Contains("Unsupported KEX algorithm"))
                {
                    return;
                }

                Interlocked.Increment(ref tested);
                if (result.Output.Trim() != "hello" || result.Code != 0)
                {
                    lock (failures)
                    {
                        failures.Add($"{choice}: {result.Code} {result.Output} {result.Errors}");
                    }
                }
            });
            Assert.InRange(tested, 40, choices.Count());
            Assert.True(failures.Count == 0, string.Join('\n', failures));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task<(int Code, string Output, string Errors)> RunAsync(string program, string[] args)
    {
        string[] common =
        [
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "IdentitiesOnly=yes", "user@127.0.0.1", "echo hello",
        ];
        using var process = Process.Start(new ProcessStartInfo(program, [.. args, .. common])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        process.StandardInput.Close();
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await output, await errors);
    }
}
