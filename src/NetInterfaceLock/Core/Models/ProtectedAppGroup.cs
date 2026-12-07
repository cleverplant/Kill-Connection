namespace NetInterfaceLock.Core.Models;

/// <summary>
/// Логическая группа защищаемого приложения (исполняемые файлы и данные MSIX-пакета).
/// </summary>
public sealed class ProtectedAppGroup
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public string? PackageFamilyName { get; set; }
    public string? AppContainerSid { get; set; }
    public string? InstallDirectory { get; set; }
    public List<string> ExecutablePaths { get; set; } = [];
    public List<string> ExcludedExecutablePaths { get; set; } = [];

    /// <summary>
    /// Создаёт группу ровно с одним выбранным .exe без сканирования родительского каталога.
    /// </summary>
    public static ProtectedAppGroup CreateSingleExecutable(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var fullPath = Path.GetFullPath(executablePath.Trim());
        return new ProtectedAppGroup
        {
            Id = Guid.NewGuid(),
            Name = Path.GetFileNameWithoutExtension(fullPath),
            Enabled = true,
            InstallDirectory = null,
            ExecutablePaths = [fullPath]
        };
    }
}
