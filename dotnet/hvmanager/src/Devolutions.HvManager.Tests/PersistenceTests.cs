using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class PersistenceTests
{
    [Fact]
    public void PreferencesRoundTripWithoutPersistingPasswords()
    {
        var dir = Directory.CreateTempSubdirectory("hvmanager-tests-");
        try
        {
            var path = Path.Combine(dir.FullName, "config.json");
            var prefs = AppPreferences.CreateDefault();
            prefs.Theme = ThemePreference.Dark;
            prefs.HiddenQuestions = [Question.TurnOff];
            prefs.Console.Position = (-10, 20);
            prefs.Servers.Add(ServerConnectionConfig.Remote("hv01.lab.local", @"LAB\admin", "SuperSecret!"));
            prefs.SaveTo(path);

            var raw = File.ReadAllText(path);
            Assert.DoesNotContain("SuperSecret!", raw, StringComparison.Ordinal);

            var loaded = AppPreferences.LoadFrom(path);
            Assert.Equal(ThemePreference.Dark, loaded.Theme);
            Assert.Equal(prefs.HiddenQuestions, loaded.HiddenQuestions);
            Assert.Equal((-10, 20), loaded.Console.Position);
            Assert.Contains(loaded.Servers, s => s.Host == "hv01.lab.local" && s.Password.Length == 0);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void TheFormatOfTheFirstVersionIsSetAside()
    {
        var dir = Directory.CreateTempSubdirectory("hvmanager-tests-");
        try
        {
            var path = Path.Combine(dir.FullName, "config.json");
            File.WriteAllText(path, """{ "theme": "Dark", "servers": [{ "host": "hv01", "useCurrentUser": true }], "refreshIntervalSecs": 15 }""");

            var loaded = AppPreferences.LoadFrom(path);
            Assert.Equal(AppPreferences.CreateDefault().Theme, loaded.Theme);
            Assert.DoesNotContain(loaded.Servers, server => server.Host == "hv01");
            Assert.False(File.Exists(path));
            Assert.True(File.Exists(path + ".old"));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
