Pop $0
Return
Push XX
Exch 1
Pop $0
Push XX
Push XX
StrCpy $1 XX\Sysnative\WindowsPowerShell\v1.0\powershell.exe "" ""
IfFileExists XX 378 0
StrCpy $1 XX\WindowsPowerShell\v1.0\powershell.exe "" ""
IfFileExists XX 0 453
Call 502
SetFlag 13 ""
FileOpen $2 XX\close-app.ps1 1073741824
FileWrite $2 "$ErrorActionPreference = 'SilentlyContinue'X
"
FileWrite $2 "$dir = $env:MYGO_APP_DIR.TrimEnd('\') + '\'X
"
FileWrite $2 "# Not the installer, which starts this.X
"
FileWrite $2 '$installer = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessIdX
'
FileWrite $2 "function Get-AppProcess {X
"
FileWrite $2 "X@(Get-CimInstance Win32_Process | Where-Object {X
"
FileWrite $2 "XX$_.ExecutablePath -and $_.ProcessId -ne $PID -and $_.ProcessId -ne $installer -and $_.ExecutablePath.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase)X
"
FileWrite $2 "X} | ForEach-Object { Get-Process -Id $_.ProcessId })X
"
FileWrite $2 "}X
"
FileWrite $2 "$running = Get-AppProcessX
"
FileWrite $2 "if ($running.Count -eq 0) { exit 0 }X
"
FileWrite $2 "if ($env:MYGO_APP_CHECK -eq '1') { exit 2 }X
"
FileWrite $2 "foreach ($p in $running) { [void]$p.CloseMainWindow() }X
"
FileWrite $2 "$deadline = (Get-Date).AddSeconds(10)X
"
FileWrite $2 "foreach ($p in $running) {X
"
FileWrite $2 "X$left = [int]($deadline - (Get-Date)).TotalMillisecondsX
"
FileWrite $2 "Xif ($left -lt 0) { $left = 0 }X
"
FileWrite $2 "X[void]$p.WaitForExit($left)X
"
FileWrite $2 "}X
"
FileWrite $2 "$running = @(Get-AppProcess)X
"
FileWrite $2 "if ($running.Count -eq 0) { exit 0 }X
"
FileWrite $2 "$running | Stop-Process -ForceX
"
FileWrite $2 "$deadline = (Get-Date).AddSeconds(10)X
"
FileWrite $2 "foreach ($p in $running) {X
"
FileWrite $2 "X$left = [int]($deadline - (Get-Date)).TotalMillisecondsX
"
FileWrite $2 "Xif ($left -lt 0) { $left = 0 }X
"
FileWrite $2 "X[void]$p.WaitForExit($left)X
"
FileWrite $2 "}X
"
FileWrite $2 "if (@(Get-AppProcess).Count -gt 0) { exit 1 }X
"
FileWrite $2 "exit 0X
"
FileClose $2
Call 502
File XX\System.dll
SetFlag 13 ""
Push 'Kernel32::SetEnvironmentVariable(t "MYGO_APP_SCRIPT", t "XX\close-app.ps1")'
CallInstDLL XX\System.dll Call
Call 502
File XX\System.dll
SetFlag 13 ""
Push 'Kernel32::SetEnvironmentVariable(t "MYGO_APP_DIR", t r0)'
CallInstDLL XX\System.dll Call
IfFlag 443 0 8 -1
Call 502
File XX\System.dll
SetFlag 13 ""
Push 'Kernel32::SetEnvironmentVariable(t "MYGO_APP_CHECK", t "1")'
CallInstDLL XX\System.dll Call
Call 502
File XX\nsExec.dll
SetFlag 13 ""
Push '"XX" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create([IO.File]::ReadAllText($env:MYGO_APP_SCRIPT)))"'
CallInstDLL XX\nsExec.dll Exec
Pop $2
Call 502
File XX\System.dll
SetFlag 13 ""
Push 'Kernel32::SetEnvironmentVariable(t "MYGO_APP_CHECK", t "")'
CallInstDLL XX\System.dll Call
StrCmp XX 2 0 453
MessageBox 49 "EX Mini is running. Close it to continue?"
Abort ""
Call 502
File XX\nsExec.dll
SetFlag 13 ""
Push '"XX" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create([IO.File]::ReadAllText($env:MYGO_APP_SCRIPT)))"'
CallInstDLL XX\nsExec.dll Exec
Pop $2
StrCmp XX 1 0 453
MessageBox 2097168 "EX Mini is still running. Quit it, then try again."
SetFlag 11 2
Quit
Pop $2
Pop $1
Pop $0
Return
Call 309
Push XX
Call 370
SetOutPath XX
File "EX Mini.exe"
File Sqlitecore.dll
StrCpy $_OUTDIR XX "" ""
SetOutPath XX\bin
File finimg.exe
SetOutPath XX
File icon.png
File .mygo-files
FindNext $_44029172_ $_2893_
CreateShortCut "XX\EX Mini.lnk" "XX\EX Mini.exe" "" ""
WriteRegStr HKCU Software\Microsoft\Windows\CurrentVersion\Uninstall\com.moonvy.ex-mini DisplayName "EX Mini"
WriteRegStr HKCU Software\Microsoft\Windows\CurrentVersion\Uninstall\com.moonvy.ex-mini DisplayVersion 0.1.9
WriteRegStr HKCU Software\Microsoft\Windows\CurrentVersion\Uninstall\com.moonvy.ex-mini DisplayIcon "XX\EX Mini.exe"
