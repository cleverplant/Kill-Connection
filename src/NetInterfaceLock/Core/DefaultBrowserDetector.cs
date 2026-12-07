using System.Diagnostics;
using Microsoft.Win32;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

/// <summary>
/// Определяет системный браузер по умолчанию для HTTPS и собирает его защищаемые бинарники.
/// </summary>
public sealed class DefaultBrowserDetector : IDefaultBrowserDetector
{
    private const string HttpsUserChoiceSubKey = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice";

    public DefaultBrowserInfo? Detect()
    {
        var progId = ReadUserChoiceProgId();
        string? exePath = null;
        string? friendlyName = null;

        if (!string.IsNullOrWhiteSpace(progId))
        {
            exePath = QueryAssocString(progId, ProcessNative.AssocStrExecutable);
            friendlyName = QueryAssocString(progId, ProcessNative.AssocStrFriendlyAppName);

            if (string.IsNullOrWhiteSpace(exePath))
            {
                var command = ReadProgIdOpenCommand(progId) ?? QueryAssocString(progId, ProcessNative.AssocStrCommand);
                exePath = ExtractExecutableFromCommand(command);
            }
        }

        if (string.IsNullOrWhiteSpace(exePath))
        {
            exePath = QueryAssocString("https", ProcessNative.AssocStrExecutable);
            friendlyName ??= QueryAssocString("https", ProcessNative.AssocStrFriendlyAppName);
        }

        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            return null;
        }

        var fullExePath = Path.GetFullPath(exePath);
        if (SystemBinaryGuard.IsForbiddenSystemBinary(fullExePath))
        {
            return null;
        }

        string? packageFamilyName = null;
        string? appContainerSid = null;
        var installDir = Path.GetDirectoryName(fullExePath);

        if (!string.IsNullOrWhiteSpace(progId))
        {
            packageFamilyName = TryReadPackageFamilyFromProgId(progId);
            if (!string.IsNullOrWhiteSpace(packageFamilyName))
            {
                appContainerSid = ProcessTreeScanner.DeriveAppContainerSid(packageFamilyName);
                var pkgPath = ProcessTreeScanner.ResolvePackageInstallPath(packageFamilyName);
                if (!string.IsNullOrWhiteSpace(pkgPath))
                {
                    installDir = pkgPath;
                }
            }
        }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { fullExePath };
        if (!string.IsNullOrWhiteSpace(installDir) && SystemBinaryGuard.IsSafeInstallDirectoryForScan(installDir))
        {
            foreach (var exe in SystemBinaryGuard.ScanNonSystemExecutables(installDir))
            {
                targets.Add(exe);
            }
        }
        else
        {
            installDir = null;
        }

        var displayName = ResolveBrowserName(friendlyName, fullExePath);

        return new DefaultBrowserInfo
        {
            Name = displayName,
            ExecutablePath = fullExePath,
            PackageFamilyName = packageFamilyName,
            AppContainerSid = appContainerSid,
            InstallDirectory = installDir,
            ExecutablePaths = targets.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    internal static string? ExtractExecutableFromCommand(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        var trimmed = Environment.ExpandEnvironmentVariables(commandLine.Trim());
        if (trimmed.StartsWith('"'))
        {
            var closingQuote = trimmed.IndexOf('"', 1);
            if (closingQuote > 1)
            {
                return trimmed[1..closingQuote];
            }
        }

        var exeIndex = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIndex >= 0)
        {
            return trimmed[..(exeIndex + 4)].Trim();
        }

        var firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed[..firstSpace] : trimmed;
    }

    private static string? ReadUserChoiceProgId()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(HttpsUserChoiceSubKey);
            return key?.GetValue("ProgId") as string;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadProgIdOpenCommand(string progId)
    {
        try
        {
            using var key = Registry.ClassesRoot.OpenSubKey($@"{progId}\shell\open\command");
            return key?.GetValue(null) as string;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryReadPackageFamilyFromProgId(string progId)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"Software\Classes\{progId}\Application");
            var aumid = key?.GetValue("AppUserModelID") as string;
            if (string.IsNullOrWhiteSpace(aumid))
            {
                return null;
            }

            var bang = aumid.IndexOf('!');
            return bang > 0 ? aumid[..bang] : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? QueryAssocString(string assoc, int assocStr)
    {
        uint size = 0;
        _ = ProcessNative.AssocQueryStringW(ProcessNative.AssocFNone, assocStr, assoc, "open", null, ref size);
        if (size <= 1)
        {
            return null;
        }

        var buffer = new char[size];
        var hr = ProcessNative.AssocQueryStringW(ProcessNative.AssocFNone, assocStr, assoc, "open", buffer, ref size);
        return hr == 0 ? new string(buffer).TrimEnd('\0') : null;
    }

    private static string ResolveBrowserName(string? friendlyName, string exePath)
    {
        if (!string.IsNullOrWhiteSpace(friendlyName))
        {
            return friendlyName.Trim();
        }

        try
        {
            var info = FileVersionInfo.GetVersionInfo(exePath);
            if (!string.IsNullOrWhiteSpace(info.ProductName))
            {
                return info.ProductName.Trim();
            }
        }
        catch
        {
            // Игнорируем ошибку чтения версии
        }

        return Path.GetFileNameWithoutExtension(exePath);
    }
}
