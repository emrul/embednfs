# Run with pwsh -File in a dedicated Windows benchmark directory.
# Supply baseline.exe, candidate.exe and DiskSpd/amd64/diskspd.exe there.
param(
    [int] $Seconds = 6,
    [int] $Pairs = 3,
    [int] $Port = 24463,
    [string[]] $Builds = @('baseline','candidate'),
    [int[]] $Depths = @(1,4,16),
    [string[]] $Blocks = @('64K','1M')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$share = '\\127.0.0.1\home'
$mappings = & net.exe use 2>&1
if ($LASTEXITCODE) { throw "Could not list SMB mappings. net use exit $LASTEXITCODE." }
if ($mappings -match ('(?<!\S)' + [regex]::Escape($share) + '(?!\S)')) {
    throw "A mapping to $share already exists. Run the benchmark in a separate logon session."
}
$root = Join-Path $PWD 'volumes'
$shareRoot = Join-Path $root 'home'
New-Item $shareRoot -ItemType Directory -Force | Out-Null
$file = Join-Path $shareRoot 'fixture.bin'
if (!(Test-Path $file)) {
    $stream = [System.IO.File]::OpenWrite($file)
    try {
        $data = [byte[]]::new(1MB)
        [Random]::new(179).NextBytes($data)
        for ($i = 0; $i -lt 256; $i++) { $stream.Write($data, 0, $data.Length) }
    } finally { $stream.Dispose() }
}
$diskspd = Join-Path $PWD 'DiskSpd\amd64\diskspd.exe'
$target = "$share\fixture.bin"
$env:SMB_ROOT = $root
$env:SMB_LISTEN = "127.0.0.1:$Port"
$env:SMB_PASSWORD = [guid]::NewGuid().ToString('N')
$env:RUST_LOG = 'warn,smb_server::handlers::negotiate=debug'
$env:RUST_LOG_STYLE = 'never'
function Read-Workload([string] $block, [int] $depth, [int] $seconds, [string] $resultPath) {
    $output = & $diskspd "-b$block" "-o$depth" '-t1' '-s' '-w0' '-Su' '-W0' '-C0' "-d$seconds" '-Rxml' $target 2> "$resultPath.stderr"
    if ($LASTEXITCODE) { throw "DiskSpd exit $LASTEXITCODE. $(Get-Content "$resultPath.stderr" -Raw)" }
    $output | Set-Content -Encoding UTF8 $resultPath
    return [xml] ($output -join "`n")
}
Write-Output ((Get-Item $diskspd).VersionInfo.FileVersion)
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | Format-List
Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors | Format-List
for ($pair = 1; $pair -le $Pairs; $pair++) {
    $order = if ($pair % 2 -eq 1) { $Builds } else { $Builds[($Builds.Length-1)..0] }
    foreach ($build in $order) {
        $logs = Join-Path $PWD "server-$pair-$build"
        $server = Start-Process -FilePath (Join-Path $PWD "$build.exe") -PassThru -RedirectStandardOutput "$logs.stdout" -RedirectStandardError "$logs.stderr"
        try {
            $ready = $false
            for ($attempt = 0; $attempt -lt 50; $attempt++) {
                if ($server.HasExited) { throw "server exited early. $(Get-Content "$logs.stderr" -Raw)" }
                try {
                    $socket = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $Port)
                    $socket.Dispose()
                    $ready = $true
                    break
                } catch { Start-Sleep -Milliseconds 100 }
            }
            if (!$ready) { throw 'Server did not bind' }
            $mapOutput = & net.exe use $share $env:SMB_PASSWORD /user:alice /requireintegrity "/tcpport:$Port" /persistent:no 2>&1
            if ($LASTEXITCODE) { throw "net use exit $LASTEXITCODE. $mapOutput" }
            try {
                $connection = Get-SmbConnection -ServerName '127.0.0.1' | Where-Object ShareName -eq 'home'
                if (!$connection -or !$connection.Signed -or $connection.Encrypted -or $connection.Dialect -ne '3.1.1') {
                    throw 'Expected a signed, unencrypted SMB 3.1.1 connection'
                }
                $connection | Select-Object ServerName,ShareName,Dialect,Signed,Encrypted | ConvertTo-Json -Compress
                $null = Read-Workload '1M' 4 2 "warm-$pair-$build.xml"
                foreach ($block in $Blocks) {
                    foreach ($depth in $Depths) {
                        $server.Refresh()
                        $startCpu = $server.TotalProcessorTime.TotalSeconds
                        $start = [Diagnostics.Stopwatch]::StartNew()
                        $xml = Read-Workload $block $depth $Seconds "$pair-$build-$block-$depth.xml"
                        $wall = $start.Elapsed.TotalSeconds
                        $server.Refresh()
                        $cpu = $server.TotalProcessorTime.TotalSeconds - $startCpu
                        $sample = $xml.Results.TimeSpan
                        $bytes = ($sample.Thread.Target | Measure-Object -Property ReadBytes -Sum).Sum
                        $elapsed = [double]$sample.TestTimeSeconds
                        if ($elapsed -le 0 -or $bytes -le 0) { throw 'DiskSpd returned no readings' }
                        [pscustomobject]@{Pair=$pair;Build=$build;Block=$block;Depth=$depth;MiBps=$bytes/1MB/$elapsed;CpuSeconds=$cpu;WallSeconds=$wall;CpuSecondsPerGiB=$cpu/($bytes/1GB);Bytes=$bytes;DiskSpdSeconds=$elapsed} | ConvertTo-Json -Compress
                    }
                }
            } finally {
                & net.exe use $share /delete /yes | Out-Null
            }
        } finally {
            if (!$server.HasExited) { Stop-Process -Id $server.Id; $server.WaitForExit() }
        }
    }
}
