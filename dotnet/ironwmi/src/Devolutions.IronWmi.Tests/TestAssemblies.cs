using System.Reflection;

namespace Devolutions.IronWmi.Tests;

/// <summary>For tests that impersonate a user.</summary>
internal static class TestAssemblies
{
    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    public static void Load()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(TestAssemblies).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }
}
