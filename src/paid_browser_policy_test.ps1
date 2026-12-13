# Caller sets ErrorActionPreference=Stop. Both roots belong to one test key.
$parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software', $true)
$fixture = 'AIUnlockerBrowserProxyTest-' + [Guid]::NewGuid().ToString('N')
$base = $parent.CreateSubKey($fixture)
$user = $base.CreateSubKey('User')
$machine = $base.CreateSubKey('Machine')
# Reproduce only the old installer's data in the isolated registry tree.
function Set-AiuLegacyFixture([string]$Browser, [int]$Port) {
    $owner = $user.CreateSubKey('Software\AI Unlocker\BrowserRoutes')
    $owner.SetValue($Browser, $Port, [Microsoft.Win32.RegistryValueKind]::DWord)
    $legacy = $user.OpenSubKey($path, $true)
    if (!$legacy) {
        $leaf = if ($ff) { 'CreatedFirefoxProxyKey' } else { 'CreatedKey-' + $Browser }
        $owner.SetValue($leaf, 1)
        $legacy = $user.CreateSubKey($path)
    }
    $server = '127.0.0.2:' + $Port
    $bypass = '<local>,localhost,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
    if ($ff) {
        $legacy.SetValue('HTTPProxy', $server)
        $legacy.SetValue('SSLProxy', $server)
        $legacy.SetValue('UseHTTPProxyForAllProtocols', 1)
        $legacy.SetValue('Passthrough', $bypass)
        $legacy.SetValue('Locked', 1)
        $legacy.SetValue('Mode', 'manual')
    } else {
        $config = [ordered]@{ ProxyMode = 'fixed_servers'; ProxyServer = $server; ProxyBypassList = $bypass }
        $legacy.SetValue('ProxySettings', ($config | ConvertTo-Json -Compress))
    }
    $legacy.Dispose()
    $owner.Dispose()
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
        $refused = $false
        try { Set-AiuBrowserRoute $user $machine $browser 'set' 53130 }
        catch {
            if ($_.Exception.Message -notlike '*Invalid browser proxy operation*') { throw }
            $refused = $true
        }
        if (!$refused -or $user.OpenSubKey($path)) { throw 'Legacy activation is still available.' }
        $foreign = $machine.CreateSubKey($path)
        $foreign.SetValue($name, 'existing')
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($foreign.GetValue($name) -cne 'existing') { throw 'Machine value changed.' }
        $foreign.DeleteValue($name)
        $foreign.Dispose()
        $key = $user.CreateSubKey($path)
        if (!$ff) { $key.SetValue('UnrelatedSetting', 7) }
        $key.SetValue($name, 'foreign')
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -cne 'foreign') { throw 'Foreign value removed.' }
        $key.DeleteValue($name)
        Set-AiuLegacyFixture $browser 53130
        Set-AiuBrowserRoute $user $machine $browser 'verify' 53130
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
        } else {
            $config = $key.GetValue($name) | ConvertFrom-Json
            if ($config.ProxyServer -cne '127.0.0.2:53130' -or $config.ProxyMode -cne 'fixed_servers' -or
                $config.ProxyBypassList -notlike '*10.0.0.0/8*') { throw 'Wrong Chromium policy.' }
        }
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -or ($ff -and $key.ValueCount -ne 0)) { throw 'Policy leaked after disable.' }
        if (!$ff -and $key.GetValue('UnrelatedSetting') -ne 7) { throw 'Unrelated setting removed.' }
        Set-AiuLegacyFixture $browser 43130
        $key.SetValue($name, 'admin-changed')
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($key.GetValue($name) -cne 'admin-changed') { throw 'Modified policy removed.' }
        $key.Dispose()
        # Recreate just this browser's fixture, then check both creation cases.
        $user.DeleteSubKeyTree($path)
        Set-AiuLegacyFixture $browser 53130
        Set-AiuBrowserRoute $user $machine $browser 'remove' 53130
        if ($user.OpenSubKey($path)) { throw 'Owned browser policy key was left behind.' }
        $user.CreateSubKey($path).Dispose()
        Set-AiuLegacyFixture $browser 53130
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
