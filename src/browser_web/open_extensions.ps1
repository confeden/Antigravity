# Windows Chromium rejects internal URLs passed on its command line.
# Only the one-use local setup page created for this user click is eligible.
# Nothing is sent to the desktop, the clipboard or an existing web page.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AiuSetupWindow {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr handle, uint message, IntPtr key, IntPtr flags);
}
'@

$executable = $env:AIU_SETUP_EXE
$guide = $env:AIU_SETUP_GUIDE
$address = $env:AIU_SETUP_ADDRESS
if (!$guide -or !$executable -or $address -notin @('chrome://extensions/', 'edge://extensions/', 'browser://extensions/')) { exit 1 }
$yandex = $address -eq 'browser://extensions/'
$field = if ($yandex) { 'SmartboxEditField' } else { 'OmniboxViewViews' }
$condition = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ClassNameProperty, $field)

function Test-AiuGuide([string]$Value) {
    $location = [Uri]::UnescapeDataString($Value) -replace '^file:///', ''
    return ($location.Replace('/', '\') -eq $guide)
}
function Test-AiuTitle([string]$Title) {
    # Yandex prefixes the title with the window number when multiple windows exist.
    if ($yandex) { $Title = $Title -replace '^\d+: ', '' }
    return $Title.StartsWith('AI Unlocker · ')
}
function Test-AiuWindow {
    $active = [AiuSetupWindow]::GetForegroundWindow()
    return (($active -eq $handle -or $active -eq $foreground) -and
        (Test-AiuTitle $window.Current.Name) -and
        $window.Current.NativeWindowHandle -eq $handle.ToInt32() -and
        $window.Current.ProcessId -eq $ownerId)
}
function Send-AiuSetupKey([int]$Key, [int]$Scan) {
    if (!(Test-AiuWindow)) { exit 2 }
    $down = ($Scan -shl 16) -bor 1
    $up = $down -bor 0xc0000000
    if (![AiuSetupWindow]::PostMessageW($handle, 0x100, [IntPtr]$Key, [IntPtr]$down) -or
        ![AiuSetupWindow]::PostMessageW($handle, 0x101, [IntPtr]$Key, [IntPtr]$up)) { exit 3 }
}

$desktop = [Windows.Automation.AutomationElement]::RootElement
$class = if ($yandex) { 'Chrome_Yandex_WidgetWin_1' } else { 'Chrome_WidgetWin_1' }
$top = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ClassNameProperty, $class)
$deadline = [DateTime]::UtcNow.AddSeconds(8)
do {
    Start-Sleep -Milliseconds 100
    $windows = $desktop.FindAll([Windows.Automation.TreeScope]::Children, $top)
    foreach ($window in $windows) {
        if (!(Test-AiuTitle $window.Current.Name)) { continue }
        $ownerId = $window.Current.ProcessId
        $owner = Get-Process -Id $ownerId -ErrorAction SilentlyContinue
        if (!$owner -or $owner.Path -ne $executable) { continue }
        $handle = [IntPtr]$window.Current.NativeWindowHandle
        $foreground = [AiuSetupWindow]::GetForegroundWindow()
        $bar = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
        if (!$bar) { continue }
        $value = $bar.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
        if (!$value -or !(Test-AiuGuide $value.Current.Value) -or !(Test-AiuWindow)) { continue }

        # The Yandex smartbox exposes its editable field only after F6.
        if (!$bar.Current.HasKeyboardFocus) {
            if ($yandex) { Send-AiuSetupKey 0x75 0x40 } else { $bar.SetFocus() }
            for ($n = 0; $n -lt 12 -and !$bar.Current.HasKeyboardFocus; $n++) {
                Start-Sleep -Milliseconds 60
            }
        }
        if (!(Test-AiuWindow) -or !$bar.Current.HasKeyboardFocus -or !(Test-AiuGuide $value.Current.Value)) { exit 2 }
        $value.SetValue($address)
        if (!(Test-AiuWindow) -or !$bar.Current.HasKeyboardFocus -or $value.Current.Value -ne $address) { exit 2 }
        Send-AiuSetupKey 13 0x1c
        exit 0
    }
} while ([DateTime]::UtcNow -lt $deadline)
exit 4
