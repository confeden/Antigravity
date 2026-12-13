# Caller sets ErrorActionPreference=Stop. Both roots belong to one test key.
$parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software', $true)
$fixture = 'AIUnlockerBrowserProxyTest-' + [Guid]::NewGuid().ToString('N')
$base = $parent.CreateSubKey($fixture)
$user = $base.CreateSubKey('User')
$machine = $base.CreateSubKey('Machine')
function Assert-AiuConflict([string]$Browser) {
    $caught = $false
    try { Set-AiuBrowserRoute $user $machine $Browser 'set' 53130 }
    catch {
        if ($_.Exception.Message -notlike '*Browser proxy policy already exists*') { throw }
        $caught = $true
    }
    if (!$caught) { throw 'Expected an existing policy to prevent activation.' }
}
try {
    foreach ($browser in @('google-chrome', 'microsoft-edge', 'mozilla-firefox')) {
        $path = switch ($browser) {
            'google-chrome'   { 'Software\Policies\Google\Chrome' }
            'microsoft-edge'  { 'Software\Policies\Microsoft\Edge' }
            'mozilla-firefox' { 'Software\Policies\Mozilla\Firefox\Proxy' }
        }
        $ff = $browser -eq 'mozilla-firefox'
        $name = if ($ff) { 'HTTPProxy' } else { 'ProxySettings' }
        Set-AiuBrowserRoute $user $machine $browser 'check' 53130
        if ($user.OpenSubKey($path)) { throw 'Preflight wrote data.' }
        $foreign = $machine.CreateSubKey($path)
        $foreign.SetValue($name, 'existing')
        Assert-AiuConflict $browser
        if ($foreign.GetValue($name) -cne 'existing') { throw 'Machine value changed.' }
        $foreign.DeleteValue($name)
        $foreign.Dispose()
        if (!$ff) {
            $recommended = $user.CreateSubKey($path + '\Recommended')
            $recommended.SetValue('ProxyPacUrl', 'https://proxy.invalid/')
            Assert-AiuConflict $browser
            $recommended.DeleteValue('ProxyPacUrl')
            $recommended.Dispose()
        }
        $key = $user.CreateSubKey($path)
        if (!$ff) { $key.SetValue('UnrelatedSetting', 7) }
        $key.SetValue($name, 'foreign')
        Assert-AiuConflict $browser
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -cne 'foreign') { throw 'Foreign value removed.' }
        $key.DeleteValue($name)
        foreach ($mode in @('set', 'check', 'verify', 'set')) {
            Set-AiuBrowserRoute $user $machine $browser $mode 53130
        }
        if ($ff) {
            if ($key.GetValue('Mode') -cne 'manual' -or $key.GetValue('HTTPProxy') -cne '127.0.0.2:53130' -or
                $key.GetValue('SSLProxy') -cne '127.0.0.2:53130' -or $key.GetValue('Locked') -ne 1 -or
                $key.GetValueKind('Locked') -ne 'DWord') { throw 'Wrong Mozilla policy.' }
            $key.DeleteValue('Mode')
            $detected = $false
            try { Set-AiuBrowserRoute $user $machine $browser 'verify' 53130 }
            catch {
                if ($_.Exception.Message -notlike '*verification failed*') { throw }
                $detected = $true
            }
            if (!$detected) { throw 'Missing policy was reported as active.' }
            Set-AiuBrowserRoute $user $machine $browser 'set' 53130
            if ($key.GetValue('Mode') -cne 'manual') { throw 'Interrupted write was not repaired.' }
        } else {
            $config = $key.GetValue($name) | ConvertFrom-Json
            if ($config.ProxyServer -cne '127.0.0.2:53130' -or $config.ProxyMode -cne 'fixed_servers' -or
                $config.ProxyBypassList -notlike '*10.0.0.0/8*') { throw 'Wrong Chromium policy.' }
        }
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -or ($ff -and $key.ValueCount -ne 0)) { throw 'Policy leaked after disable.' }
        if (!$ff -and $key.GetValue('UnrelatedSetting') -ne 7) { throw 'Unrelated setting removed.' }
        Set-AiuBrowserRoute $user $machine $browser 'set' 43130
        $key.SetValue($name, 'admin-changed')
        Assert-AiuConflict $browser
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -cne 'admin-changed') { throw 'Modified policy removed.' }
        $key.Dispose()
        # Recreate just this browser's fixture, then check both creation cases.
        $user.DeleteSubKeyTree($path)
        Set-AiuBrowserRoute $user $machine $browser 'set' 53130
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($user.OpenSubKey($path)) { throw 'Owned browser policy key was left behind.' }
        $user.CreateSubKey($path).Dispose()
        Set-AiuBrowserRoute $user $machine $browser 'set' 53130
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        $kept = $user.OpenSubKey($path)
        if (!$kept -or $kept.ValueCount -ne 0) { throw 'Existing empty policy key changed.' }
        $kept.Dispose()
    }
    if ($user.OpenSubKey('Software\AI Unlocker\BrowserRoutes').ValueCount -ne 0) {
        throw 'Stale ownership record.'
    }
} finally {
    $user.Dispose()
    $machine.Dispose()
    $base.Dispose()
    $parent.DeleteSubKeyTree($fixture)
    $parent.Dispose()
}
