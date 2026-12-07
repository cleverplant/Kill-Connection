using System.Text.Json;
using System.Text.Json.Serialization;
using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.Core;

/// <summary>
/// Сервис чтения и атомарного сохранения конфигурации приложения в config.json.
/// </summary>
public sealed class ConfigService
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>
    /// Возвращает путь к config.json рядом с исполняемым файлом.
    /// </summary>
    public static string GetDefaultConfigPath() =>
        Path.Combine(AppContext.BaseDirectory, "config.json");

    /// <summary>
    /// Загружает конфигурацию из файла или возвращает конфигурацию по умолчанию.
    /// </summary>
    public AppConfig Load(string path) => LoadWithDiagnostics(path, out _);

    /// <summary>
    /// Загружает конфигурацию и при повреждении файла сохраняет его резервную копию, возвращая предупреждение.
    /// </summary>
    public AppConfig LoadWithDiagnostics(string path, out string? warning)
    {
        warning = null;
        if (!File.Exists(path))
        {
            return new AppConfig();
        }

        try
        {
            var json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json))
            {
                warning = "Файл конфигурации пуст. Загружены настройки по умолчанию.";
                return new AppConfig();
            }

            var config = JsonSerializer.Deserialize<AppConfig>(json, SerializerOptions);
            if (config is null)
            {
                warning = "Не удалось прочитать конфигурацию. Загружены настройки по умолчанию.";
                return new AppConfig();
            }

            NormalizeConfig(config);
            return config;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            TryBackupCorruptedConfig(path);
            warning = $"Файл конфигурации повреждён ({ex.Message}). Создана резервная копия, загружены настройки по умолчанию.";
            return new AppConfig();
        }
    }

    /// <summary>
    /// Атомарно сохраняет конфигурацию через временный файл рядом с целевым.
    /// </summary>
    public void SaveAtomic(string path, AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException("Не удалось определить каталог для сохранения конфигурации.");
        Directory.CreateDirectory(directory);

        var tempPath = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            var json = JsonSerializer.Serialize(config, SerializerOptions);
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream))
            {
                writer.Write(json);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempPath, fullPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch
                {
                    // Игнорируем ошибку удаления остаточного временного файла
                }
            }
        }
    }

    private static void NormalizeConfig(AppConfig config)
    {
        config.AppGroups ??= [];
        foreach (var group in config.AppGroups)
        {
            if (group.Id == Guid.Empty)
            {
                group.Id = Guid.NewGuid();
            }

            group.ExecutablePaths ??= [];
            group.ExcludedExecutablePaths ??= [];
        }
    }

    private static void TryBackupCorruptedConfig(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var backupPath = $"{path}.corrupt.{DateTime.Now:yyyyMMdd_HHmmss}.bak";
            File.Copy(path, backupPath, overwrite: true);
        }
        catch
        {
            // Не прерываем запуск при невозможности создать резервную копию
        }
    }
}
