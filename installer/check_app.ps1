# Opens the app the way its shortcut does, and fails unless a real window appears, a second
# start hands over to it, and closing the window ends the app.
param([Parameter(Mandatory)][string]$Pythonw)
$ErrorActionPreference = 'Stop'
function Start-App { Start-Process $Pythonw '-m', 'webscout.desktop' -PassThru }
function Fail($why) {
    if ($app -and -not $app.HasExited) { $app.Kill() }
    Get-Content "$env:LOCALAPPDATA\WebScout\webscout.log" -Tail 30 -ErrorAction SilentlyContinue
    throw $why
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$app = Start-App
while ($true) {
    $app.Refresh()
    if ($app.HasExited) { Fail "The app ended by itself (exit code $($app.ExitCode))" }
    if ($app.MainWindowTitle -eq 'WebScout') { break }
    if ($clock.Elapsed.TotalSeconds -gt 60) { Fail 'No window after 60 seconds' }
    Start-Sleep -Milliseconds 100
}
"Window opened after $([math]::Round($clock.Elapsed.TotalSeconds, 1)) s"
$second = Start-App
if (-not $second.WaitForExit(20000)) { $second.Kill(); Fail 'A second copy stayed open' }
Start-Sleep 2
$app.Refresh()
if ($app.HasExited) { Fail 'The app did not stay open' }
"Memory: $([math]::Round($app.WorkingSet64 / 1MB)) MB"
[void]$app.CloseMainWindow()
if (-not $app.WaitForExit(10000)) { Fail 'Closing the window did not end the app' }
if ($app.ExitCode) { Fail "Exit code $($app.ExitCode)" }
'The app opened, stayed open, and closed cleanly'
