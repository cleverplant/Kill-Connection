# AGENTS.md — NetInterfaceLock

## Язык и коммуникация
- Общаться с пользователем, задавать уточняющие вопросы и писать планы/спецификации на русском языке.
- Корневой `README.md` поддерживать на английском языке со ссылкой на `docs/README_RU.md`; пользовательскую и проектную документацию в `docs/` вести на русском.

## Правила работы с пользователем и файлами
- **Не предлагай пользователю самому создавать папки и файлы** — предлагай создать их самостоятельно (или создавай сразу в рамках утверждённой задачи).
- **Автоматически проверяй изменения во всех известных скопированных и/или продублированных папках и файлах.** При обновлении релизной сборки в `publish\NetInterfaceLock.exe` обязательно проверяй и синхронизируй рабочую копию в `C:\Tools\NetInterfaceLock\NetInterfaceLock.exe` (если актуально для текущей задачи, либо явно уведомляй о расхождении).

## Стек и ключевые ограничения проекта
- **Платформа:** C# / .NET 8 (`net8.0-windows`, WinForms, `x64`), автономный single-file бинарник с манифестом `requireAdministrator`.
- **Фильтрация трафика:** только нативный WFP (`fwpuclnt.dll`) с выделенными persistent provider/sublayer по принципу **fail-closed** (`Loopback` вес `15` → `Allowed LUID` вес `10` → `Block All` вес `1`, с поддержкой `::ffff:127.0.0.0/104` на V6).
- **Без консольных костылей:** не использовать `powershell.exe`, `cmd.exe` или `schtasks.exe` в коде утилиты (единственное исключение — скрытый `C:\Windows\System32\curl.exe` в динамической WFP-сессии `FWPM_SESSION_FLAG_DYNAMIC` для ручной «Самопроверки»).
- **Защита ОС:** не допускать добавления системных каталогов (`System32`, `SysWOW64`, `WinSxS`, `SystemApps`, `%WINDIR%\*`) и системных/общих процессов (`svchost.exe`, `conhost.exe`, `dllhost.exe`, `RuntimeBroker.exe`, `werfault.exe`, `explorer.exe`).

## Команды сборки и тестов
- Изолированные unit-тесты (без реальных вызовов WFP/сети):
  `dotnet test NetInterfaceLock.sln -c Release --no-restore`
- Публикация единого `.exe`:
  `dotnet publish src/NetInterfaceLock/NetInterfaceLock.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish`

## Безопасность при тестировании
- Автотесты в `tests/NetInterfaceLock.Tests` должны работать строго на моках/чистой логике без обращения к `fwpuclnt.dll` и сетевым интерфейсам.
- Не запускай собранный `NetInterfaceLock.exe` и живые тесты WFP без явного разрешения пользователя, особенно если на ПК идёт фоновая сетевая задача.
