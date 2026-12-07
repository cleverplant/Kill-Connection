using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

/// <summary>
/// Контракт управления фильтрами WFP (позволяет изолированно тестировать координатор без вызовов fwpuclnt.dll).
/// </summary>
public interface IWfpEngineService
{
    WfpSyncResult SyncRules(ProtectionPlan plan);
    void DisableProtection();
    void EmergencyReset();
    void CleanupOrphanedSelfTestFilters();
}

public sealed record WfpSyncResult(int AppliedFilterCount, IReadOnlyList<string> Warnings);
