using Devolutions.IronGpo.Pdu;

using Xunit;

namespace Devolutions.IronGpo.Tests;

/// <summary>
/// Real files: every policy below the folder <c>IRONGPO_TEST_POLICIES</c>, which is a copy of <c>Policies</c> in SYSVOL.
/// </summary>
public class SampleTests
{
    [SkippableFact]
    public void FilesOfPolicies()
    {
        var folder = Environment.GetEnvironmentVariable("IRONGPO_TEST_POLICIES");
        Skip.If(string.IsNullOrEmpty(folder), "IRONGPO_TEST_POLICIES is not set.");
        var count = 0;
        foreach (var path in Directory.EnumerateFiles(folder!, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(path);
            if (Rewrite(Path.GetFileName(path).ToUpperInvariant(), bytes) is { } written)
            {
                Assert.Equal(bytes, written);
                count++;
            }
        }

        Assert.True(count > 0, "No policies.");
    }

    private static byte[]? Rewrite(string name, byte[] bytes)
    {
        switch (name)
        {
            case "GPT.INI":
                return GptIni.Parse(bytes).ToBytes();
            case "REGISTRY.POL":
                var policy = RegistryPolicy.Parse(bytes);
                foreach (var entry in policy.Entries)
                {
                    Assert.IsNotType<RegistryInstruction.Unknown>(entry.Instruction);

                    // What is decoded gives the same bytes again.
                    var (kind, data) = entry.Value.Encode();
                    Assert.Equal(entry.Kind, kind);
                    Assert.Equal(entry.Data.ToArray(), data);
                }

                return policy.ToBytes();
            case "GPTTMPL.INF":
                var template = SecurityTemplate.Parse(bytes);
                foreach (var section in (string[])
                    [SecuritySections.Services, SecuritySections.RegistryKeys, SecuritySections.Files])
                {
                    _ = template.Objects(section);
                }

                foreach (var item in template.Ini.Items(SecuritySections.RegistryValues))
                {
                    Assert.NotNull(template.RegistryValue(item.Key!));
                }

                return template.ToBytes();
            case "SCRIPTS.INI" or "PSSCRIPTS.INI":
                var scripts = PolicyScripts.Parse(bytes);
                foreach (var when in Enum.GetValues<ScriptEvent>())
                {
                    _ = scripts.Get(when);
                }

                return scripts.ToBytes();
            default:
                return null;
        }
    }
}
