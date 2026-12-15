# Called by the elevated PAID worker. The child checks its OS package
# identity before touching the one local TCP endpoint used by the probe.
$ErrorActionPreference = 'Stop'
if (!$probeImage) {
    $probeImage = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
}
$packages = @(Get-AppxPackage | Where-Object {
    !$_.IsFramework -and !$_.IsResourcePackage -and $_.PackageFamilyName -in $families
})
if (!$packages.Count) { throw 'No registered ChatGPT Desktop MSIX package for this account.' }

$child = @'
$ErrorActionPreference = 'Stop'
$pipe = [IO.Pipes.NamedPipeClientStream]::new('.', '__PIPE__', [IO.Pipes.PipeDirection]::Out)
try {
    $pipe.Connect(5000)
    $writer = [IO.StreamWriter]::new($pipe)
    $writer.AutoFlush = $true
    try {
        Add-Type -Namespace Unlocker -Name Package -MemberDefinition '
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
        public static extern int GetCurrentPackageFamilyName(ref uint length, System.Text.StringBuilder name);'
        [uint32]$len = 256
        $family = [Text.StringBuilder]::new([int]$len)
        if ([Unlocker.Package]::GetCurrentPackageFamilyName([ref]$len, $family) -ne 0) {
            throw 'Windows launched the probe without its package identity.'
        }
        $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
            [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
        try {
            $socket.ExclusiveAddressUse = $true
            # Abortive close makes this exact source tuple reusable for the second probe.
            $socket.LingerState = [Net.Sockets.LingerOption]::new($true, 0)
            $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, __SOURCE_PORT__))
            $code = 0
            try { $socket.Connect([Net.IPAddress]::Loopback, __PAID_PORT__) }
            catch { $code = $_.Exception.GetBaseException().NativeErrorCode }
        } finally { $socket.Dispose() }
        $writer.WriteLine(('{0} {1}' -f $family, $code))
    } catch { $writer.WriteLine('ERROR ' + $_.Exception.Message) }
} finally { $pipe.Dispose() }
'@

foreach ($package in $packages) {
    # SCM may launch the packaged sandbox service under LocalSystem without a
    # GUI package token. Its service SID is stable across binary deployments.
    $serviceName = 'CodexSandboxService.' + $package.Name
    $serviceKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $serviceName
    if (Test-Path -LiteralPath $serviceKey) {
        $service = Get-ItemProperty -LiteralPath $serviceKey
        if ($service.ObjectName -ne 'LocalSystem' -or $service.ServiceSidType -notin @(1, 3)) {
            throw "$serviceName has no supported LocalSystem service SID."
        }
        try {
            $account = [Security.Principal.NTAccount]::new('NT SERVICE', $serviceName)
            $sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            $sha = [Security.Cryptography.SHA1CryptoServiceProvider]::new()
            try {
                $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($serviceName.ToUpperInvariant()))
            } finally {
                $sha.Dispose()
            }
            $sid = 'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($hash, $_ * 4) }) -join '-')
        }
        Write-Output "service-sid=$sid"
    }
    $manifest = Get-AppxPackageManifest -Package $package.PackageFullName
    $app = @($manifest.Package.Applications.Application | Where-Object {
        $_.Executable -and [IO.Path]::GetFileName($_.Executable) -in @('ChatGPT.exe', 'ChatGPT Classic.exe', 'Codex.exe')
    }) | Select-Object -First 1
    if (!$app.Id) { throw "No ChatGPT application entry in $($package.PackageFullName)." }
    $pipeName = 'AIUnlocker-WFP-' + [Guid]::NewGuid().ToString('N')
    $server = [IO.Pipes.NamedPipeServerStream]::new($pipeName, [IO.Pipes.PipeDirection]::In,
        1, [IO.Pipes.PipeTransmissionMode]::Byte, [IO.Pipes.PipeOptions]::Asynchronous)
    try {
        $waiting = $server.WaitForConnectionAsync()
        if ($nativeProbe) {
            $arguments = "$nativeFlag $pipeName $sourcePort $paidPort"
        } else {
            $body = $child.Replace('__PIPE__', $pipeName)
            $body = $body.Replace('__SOURCE_PORT__', [string]$sourcePort)
            $body = $body.Replace('__PAID_PORT__', [string]$paidPort)
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
            $arguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ' + $encoded
        }
        Invoke-CommandInDesktopPackage -PackageFamilyName $package.PackageFamilyName -AppId $app.Id `
            -Command $probeImage -Args $arguments | Out-Null
        if (!$waiting.Wait(10000)) { throw "Package probe connection timed out for $($package.PackageFamilyName)." }
        $reader = [IO.StreamReader]::new($server)
        $reading = $reader.ReadLineAsync()
        if (!$reading.Wait(10000)) { throw "Package probe result timed out for $($package.PackageFamilyName)." }
        $answer = $reading.Result
        if ($answer -ne "$($package.PackageFamilyName) $expected") {
            throw "Package probe for $($package.PackageFamilyName) expected Winsock $expected, got '$answer'."
        }
    } finally { $server.Dispose() }
}
