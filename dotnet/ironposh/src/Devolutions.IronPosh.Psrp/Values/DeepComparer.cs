using System.Runtime.CompilerServices;

namespace Devolutions.IronPosh.Psrp;

/// <summary><see cref="PsValue.DeepEquals"/>.</summary>
internal static class DeepComparer
{
    /// <param name="left">A value.</param>
    /// <param name="right">The other one.</param>
    /// <param name="pairs">The pairs of objects already compared, or being compared: these are equal as far as known.</param>
    public static bool Equals(PsValue? left, PsValue? right, HashSet<(PsObject, PsObject)> pairs)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is PsSecureString leftSecret && right is PsSecureString rightSecret)
        {
            return leftSecret.HasSameContent(rightSecret);
        }

        if (left is not PsObject a || right is not PsObject b)
        {
            return left is PsPrimitive primitive && primitive.Equals(right as PsPrimitive);
        }

        RuntimeHelpers.EnsureSufficientExecutionStack();
        return !pairs.Add((a, b))
            || (a.TypeNames.SequenceEqual(b.TypeNames)
                && a.DisplayText == b.DisplayText
                && Equals(a.BaseValue, b.BaseValue, pairs)
                && HaveSameProperties(a.Properties, b.Properties, pairs)
                && HaveSameContent(a, b, pairs));
    }

    private static bool HaveSameProperties(PsProperties a, PsProperties b, HashSet<(PsObject, PsObject)> pairs)
    {
        if (a.Count != b.Count)
        {
            return false;
        }

        foreach (var property in a)
        {
            var other = b.FirstOrDefault(p => p.Name == property.Name);
            if (other.Name is null || other.IsAdapted != property.IsAdapted
                || !Equals(property.Value, other.Value, pairs))
            {
                return false;
            }
        }

        return true;
    }

    private static bool HaveSameContent(PsObject a, PsObject b, HashSet<(PsObject, PsObject)> pairs)
    {
        switch (a, b)
        {
            case (PsCollection x, PsCollection y):
                return x.Kind == y.Kind && x.Count == y.Count
                    && x.Zip(y).All(items => Equals(items.First, items.Second, pairs));
            case (PsDictionary x, PsDictionary y):
                // A search tries pairs that turn out to be different: it must not leave them among the equal ones.
                return x.Count == y.Count
                    && x.All<KeyValuePair<PsValue, PsValue>>(entry => y.Any<KeyValuePair<PsValue, PsValue>>(other =>
                        Equals(entry.Key, other.Key, [.. pairs]) && Equals(entry.Value, other.Value, [.. pairs])));
            default:
                return a.GetType() == b.GetType();
        }
    }
}
