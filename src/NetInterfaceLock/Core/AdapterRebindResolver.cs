using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

public enum AdapterRebindKind
{
    None = 0,
    ExactLuid = 1,
    ByInterfaceGuid = 2,
    ByNameAndDescription = 3
}

public sealed record AdapterMatchResult
{
    public NetworkInterfaceInfo? Adapter { get; init; }
    public AdapterRebindKind MatchKind { get; init; }
    public bool IsFound => Adapter is not null;
    public bool WasRebound => MatchKind is AdapterRebindKind.ByInterfaceGuid or AdapterRebindKind.ByNameAndDescription;
}

/// <summary>
/// Детерминированный резолвер выбранного сетевого адаптера с безопасной автоперепривязкой без отката на чужие интерфейсы.
/// </summary>
public static class AdapterRebindResolver
{
    public static AdapterMatchResult Resolve(
        AdapterIdentity? saved,
        IReadOnlyList<NetworkInterfaceInfo> currentAdapters,
        bool autoRebind,
        bool allowNameDescriptionRebind)
    {
        if (saved is null || currentAdapters.Count == 0)
        {
            return new AdapterMatchResult { MatchKind = AdapterRebindKind.None };
        }

        var candidates = currentAdapters.Where(a => !a.IsLoopback).ToList();
        if (candidates.Count == 0)
        {
            return new AdapterMatchResult { MatchKind = AdapterRebindKind.None };
        }

        if (saved.Luid != 0)
        {
            var exact = candidates.FirstOrDefault(a => a.Luid == saved.Luid);
            if (exact is not null)
            {
                return new AdapterMatchResult
                {
                    Adapter = exact,
                    MatchKind = AdapterRebindKind.ExactLuid
                };
            }
        }

        if (!autoRebind)
        {
            return new AdapterMatchResult { MatchKind = AdapterRebindKind.None };
        }

        if (saved.InterfaceGuid != Guid.Empty)
        {
            var guidMatches = candidates.Where(a => a.InterfaceGuid == saved.InterfaceGuid).ToList();
            if (guidMatches.Count == 1)
            {
                return new AdapterMatchResult
                {
                    Adapter = guidMatches[0],
                    MatchKind = AdapterRebindKind.ByInterfaceGuid
                };
            }
        }

        if (allowNameDescriptionRebind &&
            !string.IsNullOrWhiteSpace(saved.Name) &&
            !string.IsNullOrWhiteSpace(saved.Description))
        {
            var nameDescMatches = candidates
                .Where(a =>
                    string.Equals(a.Name, saved.Name, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(a.Description, saved.Description, StringComparison.OrdinalIgnoreCase))
                .ToList();

            // Строго требуем ровно одно совпадение, чтобы не перепривязаться к другому однотипному USB-модему
            if (nameDescMatches.Count == 1)
            {
                return new AdapterMatchResult
                {
                    Adapter = nameDescMatches[0],
                    MatchKind = AdapterRebindKind.ByNameAndDescription
                };
            }
        }

        return new AdapterMatchResult { MatchKind = AdapterRebindKind.None };
    }
}
