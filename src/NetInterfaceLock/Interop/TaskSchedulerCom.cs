using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace NetInterfaceLock.Interop;

/// <summary>
/// Настройка автозапуска с наивысшими правами через COM API Планировщика заданий Windows (Schedule.Service), без schtasks.exe.
/// </summary>
public static class TaskSchedulerCom
{
    public const string TaskName = "NetInterfaceLock";

    private const int TaskTriggerLogon = 9;
    private const int TaskActionExec = 0;
    private const int TaskCreateOrUpdate = 6;
    private const int TaskLogonInteractiveToken = 3;
    private const int TaskRunLevelHighest = 1;
    private const int TaskInstancesIgnoreNew = 2;

    public static bool IsAutostartEnabled()
    {
        object? service = null;
        object? folder = null;
        object? task = null;

        try
        {
            service = CreateAndConnectService();
            folder = InvokeMethod(service, "GetFolder", @"\");
            task = InvokeMethod(folder, "GetTask", TaskName);
            var enabledObj = GetProperty(task, "Enabled");
            return enabledObj is true;
        }
        catch (COMException ex) when ((uint)ex.HResult == 0x80070002)
        {
            return false;
        }
        catch (TargetInvocationException ex) when (ex.InnerException is FileNotFoundException ||
            (ex.InnerException is COMException comEx && (uint)comEx.HResult == 0x80070002))
        {
            return false;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        finally
        {
            ReleaseCom(task);
            ReleaseCom(folder);
            ReleaseCom(service);
        }
    }

    public static void SetAutostart(bool enabled, string exePath)
    {
        if (enabled && string.IsNullOrWhiteSpace(exePath))
        {
            throw new ArgumentException("Требуется путь к исполняемому файлу.", nameof(exePath));
        }

        object? service = null;
        object? folder = null;
        object? taskDef = null;
        object? regInfo = null;
        object? principal = null;
        object? settings = null;
        object? triggers = null;
        object? trigger = null;
        object? actions = null;
        object? action = null;
        object? registered = null;

        try
        {
            service = CreateAndConnectService();
            folder = InvokeMethod(service, "GetFolder", @"\");

            if (!enabled)
            {
                try
                {
                    InvokeMethodVoid(folder, "DeleteTask", TaskName, 0);
                }
                catch (TargetInvocationException ex) when (ex.InnerException is FileNotFoundException ||
                    (ex.InnerException is COMException comEx && (uint)comEx.HResult == 0x80070002))
                {
                    // Задачи уже нет
                }
                catch (FileNotFoundException)
                {
                    // Задачи уже нет
                }

                return;
            }

            var currentUser = WindowsIdentity.GetCurrent().Name;
            var fullExePath = Path.GetFullPath(exePath);

            taskDef = InvokeMethod(service, "NewTask", 0);

            regInfo = GetProperty(taskDef, "RegistrationInfo");
            SetProperty(regInfo, "Description", "Запуск NetInterfaceLock при входе в систему без окна UAC.");

            principal = GetProperty(taskDef, "Principal");
            SetProperty(principal, "UserId", currentUser);
            SetProperty(principal, "LogonType", TaskLogonInteractiveToken);
            SetProperty(principal, "RunLevel", TaskRunLevelHighest);

            settings = GetProperty(taskDef, "Settings");
            SetProperty(settings, "Enabled", true);
            SetProperty(settings, "DisallowStartIfOnBatteries", false);
            SetProperty(settings, "StopIfGoingOnBatteries", false);
            SetProperty(settings, "ExecutionTimeLimit", "PT0S");
            SetProperty(settings, "MultipleInstances", TaskInstancesIgnoreNew);

            triggers = GetProperty(taskDef, "Triggers");
            trigger = InvokeMethod(triggers, "Create", TaskTriggerLogon);
            SetProperty(trigger, "Enabled", true);
            SetProperty(trigger, "UserId", currentUser);

            actions = GetProperty(taskDef, "Actions");
            action = InvokeMethod(actions, "Create", TaskActionExec);
            SetProperty(action, "Path", fullExePath);
            SetProperty(action, "Arguments", "--minimized");
            SetProperty(action, "WorkingDirectory", Path.GetDirectoryName(fullExePath) ?? AppContext.BaseDirectory);

            registered = InvokeMethod(
                folder,
                "RegisterTaskDefinition",
                TaskName,
                taskDef,
                TaskCreateOrUpdate,
                null,
                null,
                TaskLogonInteractiveToken,
                null);
        }
        finally
        {
            ReleaseCom(registered);
            ReleaseCom(action);
            ReleaseCom(actions);
            ReleaseCom(trigger);
            ReleaseCom(triggers);
            ReleaseCom(settings);
            ReleaseCom(principal);
            ReleaseCom(regInfo);
            ReleaseCom(taskDef);
            ReleaseCom(folder);
            ReleaseCom(service);
        }
    }

    private static object CreateAndConnectService()
    {
        var comType = Type.GetTypeFromProgID("Schedule.Service")
            ?? throw new InvalidOperationException("COM-сервис Schedule.Service недоступен в ОС.");

        var service = Activator.CreateInstance(comType)
            ?? throw new InvalidOperationException("Не удалось создать экземпляр Schedule.Service.");

        InvokeMethodVoid(service, "Connect");
        return service;
    }

    private static void InvokeMethodVoid(object target, string methodName, params object?[] args) =>
        _ = target.GetType().InvokeMember(methodName, BindingFlags.InvokeMethod, null, target, args);

    private static object InvokeMethod(object target, string methodName, params object?[] args) =>
        target.GetType().InvokeMember(methodName, BindingFlags.InvokeMethod, null, target, args)
        ?? throw new InvalidOperationException($"COM-метод {methodName} вернул null.");

    private static object GetProperty(object target, string propName) =>
        target.GetType().InvokeMember(propName, BindingFlags.GetProperty, null, target, null)
        ?? throw new InvalidOperationException($"COM-свойство {propName} вернуло null.");

    private static void SetProperty(object? target, string propName, object? value)
    {
        if (target is null)
        {
            return;
        }

        _ = target.GetType().InvokeMember(propName, BindingFlags.SetProperty, null, target, [value]);
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj is not null && Marshal.IsComObject(obj))
        {
            _ = Marshal.FinalReleaseComObject(obj);
        }
    }
}
