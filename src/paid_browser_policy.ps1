# Run inside the existing, same-user PAID transition. Tests supply isolated
# registry roots. No profile files or system-wide Internet Settings are edited.
function Set-AiuBrowserRoute {
    param($UserRoot, $MachineRoot, [string]$Browser, [string]$Action, [int]$Port)
    $policy = switch ($Browser) {
        'google-chrome'   { 'Software\Policies\Google\Chrome' }
        'microsoft-edge'  { 'Software\Policies\Microsoft\Edge' }
        'mozilla-firefox' { 'Software\Policies\Mozilla\Firefox\Proxy' }
        default { throw 'Unknown browser.' }
    }
    $ports = @(53130, 43130, 44130, 45130, 46130, 47130, 48130)
    if ($Action -notin @('check', 'verify', 'set', 'remove') -or $Port -notin $ports) {
        throw 'Invalid browser proxy operation.'
    }
    $firefox = $Browser -eq 'mozilla-firefox'
    $createdKey = if ($firefox) { 'CreatedFirefoxProxyKey' } else { 'CreatedKey-' + $Browser }
    $receipt = 'Software\AI Unlocker\BrowserRoutes'
    $owner = $null
    $key = $null
    $machine = $null
    $recommended = $null
    $userRecommended = $null
    try {
        $write = $Action -in @('set', 'remove')
        $owner = $UserRoot.OpenSubKey($receipt, $write)
        $old = if ($owner) { $owner.GetValue($Browser) }
        if ($null -ne $old -and ($old -isnot [int] -or $old -notin $ports)) {
            throw 'Invalid browser proxy ownership record.'
        }
        if ($Action -eq 'remove' -and $null -eq $old) { return }
        $targetPort = if ($Action -eq 'remove') { $old } else { $Port }
        $server = '127.0.0.2:' + $targetPort
        $local = '<local>,localhost,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
        if ($firefox) {
            # Publish Mode last, and remove it first. Locked makes this a
            # temporary managed preference, preserving the user's prefs.js.
            $values = [ordered]@{
                HTTPProxy = $server
                SSLProxy = $server
                UseHTTPProxyForAllProtocols = 1
                Passthrough = $local
                Locked = 1
                Mode = 'manual'
            }
        } else {
            $json = [ordered]@{
                ProxyMode = 'fixed_servers'
                ProxyServer = $server
                ProxyBypassList = $local
            } | ConvertTo-Json -Compress
            $values = [ordered]@{ ProxySettings = $json }
        }
        $key = $UserRoot.OpenSubKey($policy, $write)
        if ($Action -eq 'remove') {
            if ($key) {
                $reverse = [string[]]@($values.Keys)
                [array]::Reverse($reverse)
                foreach ($name in $reverse) {
                    $value = $values[$name]
                    $kind = if ($value -is [int]) { 'DWord' } else { 'String' }
                    if ($key.GetValueNames() -contains $name -and
                        $key.GetValueKind($name) -eq $kind -and
                        $key.GetValue($name) -ceq $value) {
                        $key.DeleteValue($name, $false)
                    }
                }
                # Firefox can treat an empty Proxy key as active. For every
                # browser remove only our own leaf, never an existing key.
                if ($owner.GetValue($createdKey) -eq 1 -and
                    $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) {
                    $key.Dispose()
                    $key = $null
                    $UserRoot.DeleteSubKey($policy, $false)
                }
            }
            $owner.DeleteValue($createdKey, $false)
            $owner.DeleteValue($Browser, $false)
            return
        }

        $conflict = "Browser proxy policy already exists: $Browser"
        if ($null -ne $old -and $old -ne $Port) { throw $conflict }
        $machine = $MachineRoot.OpenSubKey($policy)
        $keys = @($machine, $key)
        if (!$firefox) {
            $recommended = $MachineRoot.OpenSubKey($policy + '\Recommended')
            $userRecommended = $UserRoot.OpenSubKey($policy + '\Recommended')
            $keys += @($recommended, $userRecommended)
        }
        foreach ($candidate in $keys) {
            if (!$candidate) { continue }
            foreach ($name in $candidate.GetValueNames()) {
                if (!$firefox -and $name -notlike 'Proxy*') { continue }
                if (![object]::ReferenceEquals($candidate, $key) -or $null -eq $old -or
                    !$values.Contains($name)) { throw $conflict }
                $value = $values[$name]
                $kind = if ($value -is [int]) { 'DWord' } else { 'String' }
                if ($candidate.GetValueKind($name) -ne $kind -or
                    $candidate.GetValue($name) -cne $value) { throw $conflict }
            }
            foreach ($name in $candidate.GetSubKeyNames()) {
                if ($firefox -or $name -like 'Proxy*') { throw $conflict }
            }
        }
        if ($Action -eq 'check') { return }
        if ($Action -eq 'verify') {
            if ($null -eq $old -or !$key) { throw 'Browser proxy verification failed.' }
            foreach ($name in $values.Keys) {
                if ($key.GetValueNames() -notcontains $name) {
                    throw 'Browser proxy verification failed.'
                }
            }
            return
        }
        if (!$owner) { $owner = $UserRoot.CreateSubKey($receipt) }
        # Write intent before the first value so rollback can recover a partial set.
        $owner.SetValue($Browser, $Port, [Microsoft.Win32.RegistryValueKind]::DWord)
        if (!$key) {
            $owner.SetValue($createdKey, 1)
            $key = $UserRoot.CreateSubKey($policy)
        }
        foreach ($name in $values.Keys) {
            $value = $values[$name]
            $kind = if ($value -is [int]) { 'DWord' } else { 'String' }
            if ($key.GetValueNames() -contains $name) {
                if ($null -eq $old -or $key.GetValueKind($name) -ne $kind -or
                    $key.GetValue($name) -cne $value) { throw $conflict }
            } else {
                $key.SetValue($name, $value, [Microsoft.Win32.RegistryValueKind]$kind)
            }
            if ($key.GetValueKind($name) -ne $kind -or $key.GetValue($name) -cne $value) {
                throw 'Browser proxy verification failed.'
            }
        }
    } finally {
        foreach ($opened in @($key, $machine, $owner, $recommended, $userRecommended)) {
            if ($opened) { $opened.Dispose() }
        }
    }
}
