using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.Core;

public sealed record SelfTestStepResult(string StepName, bool Passed, string Details);

public sealed record SelfTestReport(bool OverallPassed, string Summary, IReadOnlyList<SelfTestStepResult> Steps);

/// <summary>
/// Безопасная самопроверка работы WFP на встроенном curl.exe в динамической сессии без влияния на основные правила.
/// </summary>
public sealed class SelfTestService
{
    private const string SelfTestProviderName = "NetInterfaceLock SelfTest Provider";
    private const string SelfTestSubLayerName = "NetInterfaceLock SelfTest SubLayer";
    private const string LoopbackExpectedPayload = "NETINTERFACELOCK_SELFTEST_OK";

    public static string GetCurlPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "curl.exe");

    public async Task<SelfTestReport> RunAsync(CancellationToken ct = default)
    {
        var steps = new List<SelfTestStepResult>();
        var curlPath = GetCurlPath();

        if (!File.Exists(curlPath))
        {
            steps.Add(new SelfTestStepResult("Поиск curl.exe", false, $"Системный curl.exe не найден: {curlPath}"));
            return new SelfTestReport(false, "FAIL: системный curl.exe отсутствует.", steps);
        }

        steps.Add(new SelfTestStepResult("Поиск curl.exe", true, curlPath));

        try
        {
            var report = await RunWithDynamicWfpSessionAsync(curlPath, steps, ct).ConfigureAwait(false);
            return report;
        }
        catch (Exception ex)
        {
            steps.Add(new SelfTestStepResult("Выполнение самопроверки WFP", false, ex.Message));
            return new SelfTestReport(false, $"FAIL: {ex.Message}", steps);
        }
    }

    private static async Task<SelfTestReport> RunWithDynamicWfpSessionAsync(
        string curlPath,
        List<SelfTestStepResult> steps,
        CancellationToken ct)
    {
        var testPlan = new ProtectionPlan
        {
            ProtectionEnabled = true,
            TrafficMode = TrafficMode.LoopbackOnly,
            AllowedAdapterLuid = null,
            BlockExternalIpv6 = true,
            ExecutablePaths = [curlPath]
        };

        var specs = WfpFilterSpecBuilder.Build(testPlan);
        var warnings = new List<string>();
        SelfTestReport? finalReport = null;

        WfpEngineService.WithEngine(dynamicSession: true, engine =>
        {
            WfpEngineService.ExecuteInTransaction(engine, () =>
            {
                WfpEngineService.EnsureProviderAndSubLayer(
                    engine,
                    WfpNative.SelfTestProviderGuid,
                    SelfTestProviderName,
                    "Ephemeral WFP provider for self-test",
                    WfpNative.SelfTestSubLayerGuid,
                    SelfTestSubLayerName,
                    "Ephemeral WFP sublayer for self-test",
                    0x7FFE,
                    persistent: false);

                WfpEngineService.DeleteFiltersBySubLayer(engine, WfpNative.SelfTestSubLayerGuid);

                foreach (var spec in specs)
                {
                    _ = WfpEngineService.TryAddFilter(
                        engine,
                        spec,
                        WfpNative.SelfTestProviderGuid,
                        WfpNative.SelfTestSubLayerGuid,
                        persistent: false,
                        warnings);
                }
            });

            try
            {
                var filterCount = WfpEngineService.CountFiltersInSubLayer(engine, WfpNative.SelfTestSubLayerGuid);
                var filtersOk = filterCount == specs.Count && warnings.Count == 0;
                steps.Add(new SelfTestStepResult(
                    "Регистрация временных WFP-фильтров",
                    filtersOk,
                    filtersOk
                        ? $"Установлено фильтров: {filterCount}"
                        : $"Установлено {filterCount} из {specs.Count}. Предупреждения: {string.Join("; ", warnings)}"));

                var loopbackStep = RunLoopbackPermitProbeAsync(curlPath, ct).GetAwaiter().GetResult();
                steps.Add(loopbackStep);

                var blockStep = RunOutboundBlockProbeAsync(curlPath, ct).GetAwaiter().GetResult();
                steps.Add(blockStep);

                var allPassed = steps.All(s => s.Passed);
                var summary = allPassed
                    ? "PASS: WFP блокирует внешний трафик (fail-closed) и пропускает Loopback."
                    : "FAIL: одна или несколько проверок самотестирования не пройдены.";

                finalReport = new SelfTestReport(allPassed, summary, steps);
            }
            finally
            {
                try
                {
                    WfpEngineService.ExecuteInTransaction(engine, () =>
                    {
                        WfpEngineService.DeleteFiltersBySubLayer(engine, WfpNative.SelfTestSubLayerGuid);
                    });
                }
                catch
                {
                    // Динамическая сессия WFP дополнительно очистит временные фильтры при закрытии хендла
                }
            }
        });

        await Task.CompletedTask;
        return finalReport ?? new SelfTestReport(false, "FAIL: отчёт не сформирован.", steps);
    }

    private static async Task<SelfTestStepResult> RunLoopbackPermitProbeAsync(string curlPath, CancellationToken ct)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(5));

        var serverTask = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token).ConfigureAwait(false);
                using var stream = client.GetStream();
                var requestBuf = new byte[1024];
                _ = await stream.ReadAsync(requestBuf, cts.Token).ConfigureAwait(false);

                var bodyBytes = Encoding.UTF8.GetBytes(LoopbackExpectedPayload);
                var responseHeader =
                    $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                var headerBytes = Encoding.ASCII.GetBytes(responseHeader);
                await stream.WriteAsync(headerBytes, cts.Token).ConfigureAwait(false);
                await stream.WriteAsync(bodyBytes, cts.Token).ConfigureAwait(false);
                await stream.FlushAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Таймаут или отмена теста
            }
        }, cts.Token);

        var probeResult = await RunCurlAsync(
            curlPath,
            $"--silent --show-error --noproxy \"*\" --max-time 3 http://127.0.0.1:{port}/",
            cts.Token).ConfigureAwait(false);

        cts.Cancel();
        try
        {
            await serverTask.ConfigureAwait(false);
        }
        catch
        {
            // Игнорируем отмену сервера
        }

        return EvaluateLoopbackProbe(probeResult.ExitCode, probeResult.StdOut, probeResult.StdErr);
    }

    private static async Task<SelfTestStepResult> RunOutboundBlockProbeAsync(string curlPath, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(5));

        var result = await RunCurlAsync(
            curlPath,
            "-v --noproxy \"*\" --connect-timeout 2 --max-time 3 http://192.0.2.1:80/",
            cts.Token).ConfigureAwait(false);

        return EvaluateOutboundBlockProbe(result.ExitCode, result.StdErr, result.Elapsed);
    }

    internal static SelfTestStepResult EvaluateLoopbackProbe(int exitCode, string stdout, string stderr)
    {
        var ok = exitCode == 0 && stdout.Contains(LoopbackExpectedPayload, StringComparison.Ordinal);
        var details = ok
            ? "Локальный запрос 127.0.0.1 прошёл (HTTP 200)."
            : $"Ожидался код 0 и ответ {LoopbackExpectedPayload}; получено exit={exitCode}, stderr={stderr.Trim()}";
        return new SelfTestStepResult("Разрешение Loopback (127.0.0.1)", ok, details);
    }

    internal static SelfTestStepResult EvaluateOutboundBlockProbe(int exitCode, string stderr, TimeSpan elapsed)
    {
        if (exitCode == 0)
        {
            return new SelfTestStepResult(
                "Блокировка внешнего трафика (WFP)",
                false,
                "ОПАСНО: curl.exe завершил исходящий запрос с кодом 0 (блокировка не сработала).");
        }

        var normalizedErr = stderr ?? string.Empty;
        var hasAccessDeniedSignal =
            normalizedErr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase) ||
            normalizedErr.Contains("WSAEACCES", StringComparison.OrdinalIgnoreCase) ||
            normalizedErr.Contains("access denied", StringComparison.OrdinalIgnoreCase) ||
            normalizedErr.Contains("Could not connect", StringComparison.OrdinalIgnoreCase) ||
            normalizedErr.Contains("Failed to connect", StringComparison.OrdinalIgnoreCase);

        var isTimeout =
            normalizedErr.Contains("timed out", StringComparison.OrdinalIgnoreCase) &&
            !normalizedErr.Contains("Permission denied", StringComparison.OrdinalIgnoreCase);

        var passed = !isTimeout && hasAccessDeniedSignal && elapsed < TimeSpan.FromMilliseconds(1800);
        var details = passed
            ? $"Исходящее соединение мгновенно отклонено ОС/WFP за {(int)elapsed.TotalMilliseconds} мс (exit={exitCode})."
            : $"Неоднозначный результат блокировки (exit={exitCode}, {(int)elapsed.TotalMilliseconds} мс): {normalizedErr.Trim()}";

        return new SelfTestStepResult("Блокировка внешнего трафика (WFP)", passed, details);
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr, TimeSpan Elapsed)> RunCurlAsync(
        string curlPath,
        string arguments,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = curlPath,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };

        process.Start();
        var stdoutTask = process.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct).ConfigureAwait(false);
        sw.Stop();

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        return (process.ExitCode, stdout, stderr, sw.Elapsed);
    }
}
