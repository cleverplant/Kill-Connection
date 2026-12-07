using NetInterfaceLock.Core;
using NetInterfaceLock.UI;

namespace NetInterfaceLock;

internal static class Program
{
    private const string MutexName = @"Local\NetInterfaceLock_SingleInstance_8E3B9C10";
    private const string ActivateEventName = @"Local\NetInterfaceLock_ActivateWindow_8E3B9C10";

    [STAThread]
    private static void Main(string[] args)
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => ReportFatalError("Ошибка потока интерфейса", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
            {
                ReportFatalError("Необработанная ошибка", ex);
            }
        };

        using var instanceMutex = new Mutex(initiallyOwned: true, MutexName, out var createdNew);
        using var activateSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);

        if (!createdNew)
        {
            _ = activateSignal.Set();
            return;
        }

        ApplicationConfiguration.Initialize();

        try
        {
            var startMinimized = args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
            var configService = new ConfigService();
            using var networkMonitor = new NetworkMonitorService();
            var wfpEngine = new WfpEngineService();
            var packageRefresh = new PackageRefreshService();
            var browserDetector = new DefaultBrowserDetector();
            var processScanner = new ProcessTreeScanner();
            var processTerminator = new ProcessTerminator();
            var selfTestService = new SelfTestService();

            using var coordinator = new ProtectionCoordinator(
                ConfigService.GetDefaultConfigPath(),
                configService,
                networkMonitor,
                wfpEngine,
                packageRefresh,
                browserDetector);

            coordinator.Initialize();

            using var mainForm = new MainForm(
                coordinator,
                processScanner,
                processTerminator,
                selfTestService,
                activateSignal,
                startMinimized || coordinator.Config.StartMinimized);

            Application.Run(mainForm);
        }
        catch (Exception ex)
        {
            ReportFatalError("Ошибка запуска NetInterfaceLock", ex);
        }
    }

    private static void ReportFatalError(string title, Exception ex)
    {
        try
        {
            var logPath = Path.Combine(AppContext.BaseDirectory, "NetInterfaceLock.crash.log");
            File.AppendAllText(logPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {title}\n{ex}\n\n");
        }
        catch
        {
            // Игнорируем ошибку записи лога
        }

        try
        {
            MessageBox.Show(
                $"Произошла ошибка в NetInterfaceLock:\n\n{ex.Message}\n\nПодробности записаны в NetInterfaceLock.crash.log.",
                title,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
        catch
        {
            // Игнорируем ошибку показа окна при критическом сбое
        }
    }
}
