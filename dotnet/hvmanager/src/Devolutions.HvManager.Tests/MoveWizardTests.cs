using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class MoveWizardTests
{
    [Fact]
    public void OnlyWhatIsChosenMoves()
    {
        static (bool, ItemMove) Part(MoveItemKind kind, bool isChosen) =>
            (isChosen, new ItemMove(new MoveItem { Kind = kind, Path = @"C:\VMs\a" }, @"D:\VMs", ""));

        var draft = new VmMoveDraft
        {
            Source = new MoveSource { IsPaging = true },
            Place = MovePlace.Parts,
            Parts =
            [
                Part(MoveItemKind.Disk, true),
                Part(MoveItemKind.Disk, false),
                Part(MoveItemKind.Configuration, true),
                Part(MoveItemKind.SmartPaging, true),
            ],
        };
        static MoveItemKind[] Kinds(VmMoveDraft draft) => [.. draft.Spec().Moves().Select(moved => moved.Item.Kind)];

        Assert.Equal([MoveItemKind.Disk, MoveItemKind.Configuration], Kinds(draft));
        draft.Place = MovePlace.Disks;
        Assert.Equal([MoveItemKind.Disk], Kinds(draft));
        draft.Place = MovePlace.Parts;
        draft.ToHost = true;
        draft.Destination = new MoveDestination();
        Assert.Equal(3, Kinds(draft).Length);
    }
}
