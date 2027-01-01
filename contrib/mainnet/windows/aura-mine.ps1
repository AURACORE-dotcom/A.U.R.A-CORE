# Copyright (c) 2027 The AURA developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Mine AURA on a Windows PC, with the coins paid into the AURA Wallet app.
# Start it by double-clicking "Mine AURA.cmd".
#
# It contains no miner of its own. It opens the installed AURA Wallet app with its
# local command connection switched on, waits until the app is in sync, takes a fresh
# receiving address from your wallet, and switches on the miner that is built into
# the app. Nothing is downloaded or sent anywhere, and it never asks for a passphrase.
#
#   -Threads 4           CPU threads to use (otherwise it asks)
#   -InstallDir "D:\X"   where AURA Wallet is installed, if it can't be found

param(
    [int]$Threads = 0,
    [string]$InstallDir = ''
)

$ErrorActionPreference = 'Stop'

# For automated tests only: extra arguments such as -regtest, a time limit, and stopping before mining.
$TestArgs = @()
if ($env:AURA_MINE_TEST_ARGS) { $TestArgs = @($env:AURA_MINE_TEST_ARGS -split ' ') }
$TestSeconds = 0
if ($env:AURA_MINE_TEST_SECONDS) { $TestSeconds = [int]$env:AURA_MINE_TEST_SECONDS }

class AuraStop : System.Exception { AuraStop([string]$m) : base($m) {} }

function Find-Install {
    $places = @($InstallDir)
    try { $places += (Get-ItemProperty 'HKCU:\SOFTWARE\AURA Wallet' -ErrorAction Stop).Path } catch { }
    $places += (Join-Path $env:ProgramFiles 'AURA Wallet')
    foreach ($p in $places) {
        if ($p -and (Test-Path (Join-Path $p 'aura-qt.exe')) -and (Test-Path (Join-Path $p 'daemon\aura-cli.exe'))) { return $p }
    }
    throw [AuraStop]::new("AURA Wallet isn't installed on this PC yet.`nInstall aura-wallet-win64-setup.exe from`n  https://github.com/AURACORE-dotcom/A.U.R.A-CORE/releases/latest`nthen open this again.")
}

# The data folder chosen in the app (kept in the registry), or the usual one.
function Get-DataDir {
    foreach ($a in $TestArgs) { if ($a -like '-datadir=*') { return $a.Substring(9) } }
    try {
        $d = (Get-ItemProperty 'HKCU:\SOFTWARE\AURA\AURA-Wallet' -ErrorAction Stop).strDataDir
        if ($d) { return ($d -replace '/', '\').TrimEnd('\') }
    } catch { }
    $old = Join-Path $env:APPDATA 'AURA'
    if (Test-Path $old) { return $old }
    return (Join-Path $env:LOCALAPPDATA 'AURA')
}

# Run aura-cli. Returns its output; on failure returns $null and keeps the message in $script:CliError.
function Invoke-Cli {
    param([string[]]$CliArgs, [string]$Wallet = $null, [switch]$UseWallet)
    $all = @("-datadir=$(Get-DataDir)") + @($TestArgs | Where-Object { $_ -notlike '-datadir=*' })
    if ($UseWallet) { $all += "-rpcwallet=$Wallet" }
    $all += $CliArgs
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'   # Windows PowerShell treats a program's error text as an exception
    try {
        $out = & $script:Cli @all 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    $text = (@($out | ForEach-Object { "$_" }) -join "`n").Trim()
    if ($code -ne 0) { $script:CliError = $text; return $null }
    $script:CliError = ''
    return $text
}

function Test-Rpc { return ($null -ne (Invoke-Cli @('getblockcount'))) }

function Start-Wallet {
    if (Test-Rpc) { Write-Host 'AURA Wallet is already open.'; return }
    $asked = $false
    while (Get-Process -Name 'aura-qt', 'aurad' -ErrorAction SilentlyContinue) {
        if (Test-Rpc) { return }
        if (-not $asked) {
            Write-Host 'AURA Wallet is open, but not in a way this window can use.' -ForegroundColor Yellow
            Write-Host 'Please close it (File > Exit). I will open it again by myself...'
            $asked = $true
        }
        Start-Sleep -Seconds 2
    }
    Write-Host 'Opening AURA Wallet...'
    $qtArgs = @('-server=1') + $TestArgs
    $script:App = Start-Process -FilePath (Join-Path $script:Dir 'aura-qt.exe') -ArgumentList $qtArgs -PassThru
    Write-Host '(The first time, it asks where to keep its data. The suggested folder is fine.)'
    while (-not (Test-Rpc)) {
        if ($script:App.HasExited) { throw [AuraStop]::new('AURA Wallet closed before it was ready. Open this again to retry.') }
        Start-Sleep -Seconds 2
    }
}

# Mining before the app knows the newest block would only waste electricity.
function Wait-Synced {
    if ($TestArgs -contains '-regtest') { return }
    $last = ''
    while ($true) {
        $raw = Invoke-Cli @('getblockchaininfo')
        if ($null -eq $raw) { throw [AuraStop]::new('AURA Wallet was closed.') }
        $c = $raw | ConvertFrom-Json
        $peers = [int](Invoke-Cli @('getconnectioncount'))
        if ($peers -gt 0 -and -not $c.initialblockdownload -and $c.blocks -ge $c.headers) { Write-Host "In sync at block $($c.blocks)."; return }
        if ($peers -eq 0) { $msg = 'Looking for other AURA computers... (check your internet if this stays)' }
        else { $msg = "Downloading blocks: $($c.blocks) of $($c.headers)" }
        if ($msg -ne $last) { Write-Host $msg; $last = $msg }
        Start-Sleep -Seconds 5
    }
}

function Select-Wallet {
    $asked = $false
    while ($true) {
        $raw = Invoke-Cli @('listwallets')
        if ($null -eq $raw) { throw [AuraStop]::new('AURA Wallet was closed.') }
        $parsed = $raw | ConvertFrom-Json
        $names = @($parsed | ForEach-Object { $_ })
        if ($names.Count -eq 1) { return [string]$names[0] }
        if ($names.Count -gt 1) {
            Write-Host 'Which wallet should get the coins?'
            for ($i = 0; $i -lt $names.Count; $i++) { Write-Host "  $($i + 1). $($names[$i])" }
            $n = 0
            while ($n -lt 1 -or $n -gt $names.Count) { [void][int]::TryParse((Read-Host 'Number'), [ref]$n) }
            return [string]$names[$n - 1]
        }
        if (-not $asked) {
            Write-Host 'No wallet is open yet. In the AURA Wallet window, choose "Create a new wallet"' -ForegroundColor Yellow
            Write-Host '(or File > Open Wallet), and write the passphrase on paper. I am waiting...'
            $asked = $true
        }
        Start-Sleep -Seconds 3
    }
}

function New-MiningAddress {
    $a = Invoke-Cli @('getnewaddress', 'mining') -Wallet $script:Wallet -UseWallet
    if ($null -eq $a) { return $null }
    $prefix = 'aura1z'
    if ($TestArgs -contains '-regtest') { $prefix = '' }
    if (-not $a.StartsWith($prefix)) {
        throw [AuraStop]::new("This wallet makes an old kind of address that can't receive AURA.`nUpdate AURA Wallet to v1.0.1 or newer and create a new wallet.")
    }
    return $a
}

function Select-Threads {
    $cpus = [Environment]::ProcessorCount
    if ($Threads -gt 0) { return [Math]::Min($Threads, $cpus) }
    $half = [Math]::Max(1, [int][Math]::Floor($cpus / 2))
    if ($TestSeconds) { return $half }
    Write-Host ''
    Write-Host "This PC has $cpus CPU threads. Using more of them mines faster, but uses more power and makes more heat."
    while ($true) {
        $t = Read-Host "How many to use? (Enter = $half, which keeps the PC usable)"
        if (-not $t) { return $half }
        $n = 0
        if ([int]::TryParse($t, [ref]$n) -and $n -ge 1 -and $n -le $cpus) { return $n }
        Write-Host "Please type a number from 1 to $cpus."
    }
}

function Show-MemoryNote {
    try {
        $freeGB = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB
        if ($freeGB -lt 2.6) {
            Write-Host ('Only {0:N1} GB of memory is free. Mining needs about 2.3 GB, so close other programs,' -f $freeGB) -ForegroundColor Yellow
            Write-Host 'or the PC may get slow and mining may drop to a much slower mode.' -ForegroundColor Yellow
        }
    } catch { }
}

# Keep Windows from sleeping while this window is open. The screen may still turn off.
function Set-Awake {
    try {
        $t = Add-Type -Name Power -Namespace AuraMine -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);'
        [void]$t::SetThreadExecutionState([uint32]2147483649)
    } catch { Write-Host 'Note: turn off sleep in Windows Settings > Power, or mining stops when the PC sleeps.' }
}

function Start-Mining([string]$Address, [int]$N) {
    if ($null -eq (Invoke-Cli @('setmining', 'true', $Address, "$N"))) {
        throw [AuraStop]::new("Mining couldn't start: $script:CliError")
    }
}

function Format-Wait([double]$Seconds) {
    if ($Seconds -lt 5400) { return ('{0:N0} minutes' -f [Math]::Max(1, $Seconds / 60)) }
    if ($Seconds -lt 172800) { return ('{0:N0} hours' -f ($Seconds / 3600)) }
    return ('{0:N0} days' -f ($Seconds / 86400))
}

function Test-StopKey {
    try {
        while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq 'Q') { return $true } }
    } catch { }   # no keyboard attached (automated test)
    return $false
}

function Watch-Mining([string]$Address, [int]$N) {
    $found = 0
    $began = Get-Date
    $next = $began
    while ($true) {
        if (Test-StopKey) { return $found }
        if ($TestSeconds -and ((Get-Date) - $began).TotalSeconds -ge $TestSeconds) { return $found }
        if ((Get-Date) -lt $next) { Start-Sleep -Milliseconds 250; continue }
        $raw = Invoke-Cli @('getmininginfo')
        if ($null -eq $raw) { throw [AuraStop]::new("AURA Wallet was closed, so mining has stopped. Blocks found this time: $found") }
        $info = $raw | ConvertFrom-Json
        $m = $info.localminer
        if (-not $m.running) { throw [AuraStop]::new("Mining was switched off in the app. Blocks found this time: $found") }
        if ($m.blocks_found -gt 0) {
            $found += $m.blocks_found
            $what = 'Block found!'
            if ($m.blocks_found -gt 1) { $what = "$($m.blocks_found) blocks found!" }
            Write-Host ("{0:HH:mm}  {1} Mined coins can be spent after 400 more blocks (about 17 hours)." -f (Get-Date), $what) -ForegroundColor Green
            # Each block pays a new address of the same wallet. If none is left (a locked wallet
            # runs out after many blocks), keep using the current one.
            $fresh = New-MiningAddress
            if ($fresh) { $Address = $fresh }
            Start-Mining $Address $N
        } elseif ($m.hashrate -gt 0) {
            $line = '{0:HH:mm}  {1:N0} hashes/s, {2} block(s) found' -f (Get-Date), $m.hashrate, $found
            if ($info.networkhashps -gt 0) {
                $line += ', about one block every ' + (Format-Wait (150 * [Math]::Max(1, $info.networkhashps / $m.hashrate))) + ' on average'
            }
            Write-Host $line
        } else {
            Write-Host ('{0:HH:mm}  Getting ready (this takes a minute or so)...' -f (Get-Date))
        }
        $gap = 30
        if ($TestSeconds) { $gap = 2 }
        $next = (Get-Date).AddSeconds($gap)
    }
}

$mining = $false
$exitCode = 0
try {
    Write-Host 'AURA mining for Windows' -ForegroundColor Cyan
    Write-Host ''
    $script:Dir = Find-Install
    $script:Cli = Join-Path $script:Dir 'daemon\aura-cli.exe'
    Start-Wallet
    $script:Wallet = Select-Wallet
    Wait-Synced
    $address = New-MiningAddress
    if (-not $address) { throw [AuraStop]::new("The wallet couldn't give a receiving address: $script:CliError") }
    if ($env:AURA_MINE_TEST_NO_MINING) { Write-Host "Test: ready to mine to $address"; exit 0 }
    $n = Select-Threads
    Show-MemoryNote
    Set-Awake
    Start-Mining $address $n
    $mining = $true
    Write-Host ''
    $word = 'threads'
    if ($n -eq 1) { $word = 'thread' }
    Write-Host "Mining with $n $word into your wallet. First address: $address" -ForegroundColor Green
    Write-Host 'Press Q in this window to stop mining. Closing AURA Wallet also stops it.'
    Write-Host ''
    $found = Watch-Mining $address $n
    Write-Host "Mining stopped. Blocks found this time: $found. AURA Wallet stays open."
} catch [AuraStop] {
    Write-Host ''
    Write-Host $_.Exception.Message -ForegroundColor Yellow
    $exitCode = 1
} catch {
    Write-Host ''
    Write-Host "Something went wrong: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 2
} finally {
    if ($mining) { [void](Invoke-Cli @('setmining', 'false')) }
}
exit $exitCode
