using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

public class RepositoryTests
{
    private const string Ns = "root\\cimv2";

    private const string Base = """
        <CLASS NAME="Base"><QUALIFIER NAME="abstract" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY NAME="Name" TYPE="string"></PROPERTY><METHOD NAME="Start" TYPE="uint32"></METHOD></CLASS>
        """;

    private const string Derived = """
        <CLASS NAME="Derived" SUPERCLASS="base"><PROPERTY NAME="name" TYPE="string"></PROPERTY>
        <PROPERTY NAME="Size" TYPE="uint32"></PROPERTY><METHOD NAME="Stop" TYPE="uint32"></METHOD></CLASS>
        """;

    private static Instance Numbered(string className, int n) =>
        Instance.New(className, "").With("N", Value.Text($"{n}"));

    [Fact]
    public void PendingEventsAreBounded()
    {
        var repository = new Repository();
        for (var i = 0; i <= Repository.MaxPendingEvents; i++)
        {
            repository.RaiseEvent(Ns, Numbered("Event", i));
        }

        var pending = repository.PendingEvents("ROOT/cimv2");
        Assert.Equal(Repository.MaxPendingEvents, pending.Count);
        Assert.Equal("1", pending[0].Text("N"));
    }

    [Fact]
    public void ADefinitionHasWhatItInherits()
    {
        var repository = new Repository();
        repository.AddClass(Ns, Base);
        repository.AddClass(Ns, Derived);
        Assert.Equal(Base, repository.ClassDefinition(Ns, "BASE"));
        Assert.Null(repository.ClassDefinition(Ns, "Other"));

        var definition = Xml.Parse(repository.ClassDefinition("root/cimv2", "derived")!);
        (string Name, string? Origin, string? Propagated) Read(Element e) =>
            (e.Attribute("NAME")!, e.Attribute("CLASSORIGIN"), e.Attribute("PROPAGATED"));
        Assert.Equal(
            [
                ("Id", "Base", "true"),
                ("name", "Base", "true"),
                ("Size", "Derived", null),
                ("Start", "Base", "true"),
                ("Stop", "Derived", null),
            ],
            definition.Children.Select(Read));
        Assert.Equal(["Id"], ClassSchema.FromElement(definition).Keys());
    }

    [Fact]
    public void ALoopOfSuperclassesEnds()
    {
        var repository = new Repository();
        repository.AddClass(Ns, "<CLASS NAME=\"A\" SUPERCLASS=\"B\"><PROPERTY NAME=\"a\" TYPE=\"string\"/></CLASS>");
        repository.AddClass(Ns, "<CLASS NAME=\"B\" SUPERCLASS=\"A\"><PROPERTY NAME=\"b\" TYPE=\"string\"/></CLASS>");
        Assert.Equal(2, Xml.Parse(repository.ClassDefinition(Ns, "A")!).Children.Count);
        Assert.Equal(["b"], repository.Descendants(Ns, "A"));
        Assert.ThrowsAny<WsManException>(() => repository.AddClass(Ns, "<CLASS"));
    }

    [Fact]
    public void NamespacesAndSubclasses()
    {
        var repository = new Repository();
        repository.AddClass(Ns, Base);
        repository.AddClass(Ns, Derived);
        repository.Add(Ns, Numbered("Base", 1));
        repository.Add(Ns, Numbered("Derived", 2));
        repository.Add(Ns, Numbered("Other", 3));
        repository.Add("root/cimv2/ms_409", Numbered("Other", 4));
        repository.Add("root\\default", Numbered("Other", 5));
        Assert.True(repository.HasNamespace("ROOT"));
        Assert.False(repository.HasNamespace("root/cim"));
        Assert.Equal(["cimv2", "default"], repository.ChildNamespaces("root"));
        Assert.Equal(["ms_409"], repository.ChildNamespaces(Ns));
        Assert.Equal(["derived"], repository.Descendants(Ns, "Base"));
        Assert.Equal(["1", "2"], repository.InstancesOf(Ns, "base", deep: true).Select(i => i.Text("N")));
        Assert.Equal(["1"], repository.InstancesOf(Ns, "base", deep: false).Select(i => i.Text("N")));
        Assert.Equal(3, repository.InstancesIn(Ns).Count);

        var snapshot = repository.Snapshot();
        repository.RaiseEvent(Ns, Numbered("Event", 1));
        Assert.True(repository.RemoveClass(Ns, "BASE"));
        Assert.False(repository.RemoveClass(Ns, "Base"));
        Assert.Empty(repository.ClassesIn(Ns));
        Assert.Equal(["3"], repository.InstancesIn(Ns).Select(i => i.Text("N")));
        repository.Restore(snapshot);
        Assert.Equal(2, repository.ClassesIn(Ns).Count);
        Assert.Equal(3, repository.InstancesIn(Ns).Count);
        Assert.Empty(repository.PendingEvents(Ns));
    }

    /// <summary>What a caller does with an instance does not change the repository.</summary>
    [Fact]
    public void InstancesAreCopies()
    {
        var repository = new Repository();
        var instance = Numbered("Thing", 1);
        repository.Add(Ns, instance);
        instance.Properties.Clear();
        repository.Instances(Ns, "thing")[0].Properties.Clear();
        Assert.Equal("1", repository.Instances(Ns, "Thing")[0].Text("N"));
        Assert.Throws<ArgumentException>(() => repository.Add(Ns, new Instance()));
    }
}
