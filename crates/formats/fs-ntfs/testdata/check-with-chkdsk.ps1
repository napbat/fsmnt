<#
.SYNOPSIS
    Lets the writer of fs-ntfs change volumes that Windows formatted, and checks
    them with chkdsk.

.DESCRIPTION
    For each cluster size, the script does these steps:

    1. It makes a fixed VHD file, and Windows formats and fills it.
    2. It copies the volume out of the file, and the ignored test
       `torture::change_images` of fs-ntfs changes the copy.
    3. It copies the volume back and attaches the file read-only.
    4. `chkdsk` without `/f` must find no problem, and each file must have the
       content that the model of the test expects.

    It changes only files in its own directory. Each VHD file is detached at the
    end, also after an error.

.PARAMETER Directory
    The directory for the VHD files. It needs 3 GB.

.PARAMETER ClusterSizes
    The cluster sizes in bytes. Windows formats sizes above 64 KiB since
    Windows 10 1709.

.PARAMETER Steps
    The number of random operations on each volume.

.PARAMETER Threads
    The number of threads that change each volume at the same time.

.NOTES
    Run it in Windows PowerShell 5.1 or in PowerShell 7 as an administrator, from
    any directory. It needs cargo. It does not need Hyper-V.
#>
#Requires -RunAsAdministrator
param(
    [string]$Directory = (Join-Path $env:TEMP 'fs-ntfs-chkdsk'),
    [int[]]$ClusterSizes = @(512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 262144, 2097152),
    [int]$Steps = 1500,
    [int]$Threads = 1,
    [int]$Seed = 1
)

$ErrorActionPreference = 'Stop'
$sector = 512
# The partition starts at 1 MiB.
$partitionSector = 2048

function Invoke-DiskPart([string[]]$Commands) {
    $script = Join-Path $Directory 'diskpart.txt'
    Set-Content -Path $script -Value $Commands -Encoding Ascii
    $output = & diskpart.exe /s $script
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed:`n$($output -join "`n")" }
}

function Get-FreeLetter {
    $used = [IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name[0] }
    foreach ($letter in 'RSTUVWXYZ'.ToCharArray()) {
        if ($used -notcontains $letter) { return $letter }
    }
    throw 'no drive letter is free'
}

function Copy-Bytes([string]$From, [long]$FromOffset, [string]$To, [long]$ToOffset, [long]$Length) {
    $source = [IO.File]::OpenRead($From)
    $target = [IO.File]::Open($To, 'OpenOrCreate', 'Write')
    try {
        [void]$source.Seek($FromOffset, 'Begin')
        [void]$target.Seek($ToOffset, 'Begin')
        $buffer = New-Object byte[] (4MB)
        while ($Length -gt 0) {
            $count = $source.Read($buffer, 0, [Math]::Min($buffer.Length, $Length))
            if ($count -eq 0) { throw "$From is too short" }
            $target.Write($buffer, 0, $count)
            $Length -= $count
        }
    } finally {
        $source.Dispose()
        $target.Dispose()
    }
}

Add-Type -TypeDefinition @'
public static class FsNtfsCrc {
    static readonly uint[] table = Make();
    static uint[] Make() {
        var result = new uint[256];
        for (uint i = 0; i < 256; i++) {
            uint value = i;
            for (int bit = 0; bit < 8; bit++) value = (value & 1) != 0 ? 0xEDB88320 ^ (value >> 1) : value >> 1;
            result[i] = value;
        }
        return result;
    }
    public static uint Of(string path) {
        uint crc = 0xFFFFFFFF;
        foreach (byte item in System.IO.File.ReadAllBytes(path)) crc = table[(crc ^ item) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }
}
'@

# Gives the writer a volume as a user leaves it: many names, large files, holes
# in the free space, a compressed file, a stream, and a change journal.
function Add-Files([string]$Root, [int]$ClusterSize) {
    $random = New-Object Random 1
    [void](New-Item -ItemType Directory "$Root\windows\deep\er")
    foreach ($index in 1..400) { [IO.File]::WriteAllText("$Root\windows\a long name $index.text", "file $index") }
    foreach ($index in 1..12) {
        $bytes = New-Object byte[] ($index * 20011)
        $random.NextBytes($bytes)
        [IO.File]::WriteAllBytes("$Root\windows\random $index", $bytes)
    }
    foreach ($index in 1..400) { if ($index % 3 -eq 0) { Remove-Item "$Root\windows\a long name $index.text" } }
    cmd /c "echo stream> `"$Root\windows\random 1:stream`""
    & fsutil.exe usn createjournal m=1048576 a=131072 "$($Root.Substring(0, 2))" | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning 'the volume has no change journal' }
    & fsutil.exe hardlink create "$Root\windows\link" "$Root\windows\random 2" | Out-Null
    if ($ClusterSize -le 4096) {
        [IO.File]::WriteAllText("$Root\windows\compressed", ('text ' * 60000))
        & compact.exe /c "$Root\windows\compressed" | Out-Null
    }
}

$crate = Split-Path -Parent $PSScriptRoot
$images = Join-Path $Directory 'images'
if (Test-Path $images) { Remove-Item -Recurse -Force $images }
[void](New-Item -ItemType Directory -Force $images)
$volumes = @()
$failures = @()

try {
    foreach ($size in $ClusterSizes) {
        # A volume needs some thousands of clusters, and $LogFile needs a few.
        $megabytes = if ($size -ge 1MB) { 1100 } elseif ($size -ge 128KB) { 300 } else { 64 }
        $vhd = Join-Path $Directory "volume-$size.vhd"
        if (Test-Path $vhd) { Remove-Item -Force $vhd }
        $letter = Get-FreeLetter
        $unit = if ($size -ge 1MB) { "$($size / 1MB)M" } elseif ($size -ge 1KB) { "$($size / 1KB)K" } else { $size }
        Write-Host "clusters of $size bytes: format and fill"
        Invoke-DiskPart @(
            "create vdisk file=`"$vhd`" maximum=$megabytes type=fixed",
            "select vdisk file=`"$vhd`"", 'attach vdisk', 'create partition primary offset=1024',
            "assign letter=$letter")
        $length = 0
        try {
            & format.com "${letter}:" /FS:NTFS /A:$unit /Q /Y /V:test | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "format failed with $LASTEXITCODE" }
            Add-Files "${letter}:" $size
            $length = (Get-Partition -DriveLetter $letter).Size
        } finally {
            Invoke-DiskPart @("select vdisk file=`"$vhd`"", 'detach vdisk')
        }
        $image = Join-Path $images "volume-$size.img"
        Copy-Bytes $vhd ($partitionSector * $sector) $image 0 $length
        $volumes += [pscustomobject]@{ Size = $size; Vhd = $vhd; Image = $image; Length = $length }
    }

    Write-Host 'change the volumes with fs-ntfs'
    $env:FSMNT_NTFS_IMAGES = $images
    $env:FSMNT_NTFS_STEPS = $Steps
    $env:FSMNT_NTFS_THREADS = $Threads
    $env:FSMNT_NTFS_SEED = $Seed
    Push-Location $crate
    try {
        # The compiler writes to the error stream.
        $ErrorActionPreference = 'Continue'
        & cargo test --release --all-features --test write -- --ignored --nocapture change_images
        if ($LASTEXITCODE -ne 0) { throw 'the writer failed' }
    } finally {
        $ErrorActionPreference = 'Stop'
        Pop-Location
    }

    foreach ($volume in $volumes) {
        Write-Host "clusters of $($volume.Size) bytes: check"
        Copy-Bytes $volume.Image 0 $volume.Vhd ($partitionSector * $sector) $volume.Length
        $letter = Get-FreeLetter
        Invoke-DiskPart @("select vdisk file=`"$($volume.Vhd)`"", 'attach vdisk readonly')
        try {
            $partition = Get-DiskImage $volume.Vhd | Get-Disk | Get-Partition | Select-Object -First 1
            if ($partition.DriveLetter) { $letter = $partition.DriveLetter }
            else { $partition | Set-Partition -NewDriveLetter $letter }
            $output = & chkdsk.exe "${letter}:"
            $code = $LASTEXITCODE
            $log = Join-Path $Directory "chkdsk-$($volume.Size).log"
            Set-Content $log $output
            if ($code -ne 0) { $failures += "$($volume.Size): chkdsk returned $code, see $log" }
            $wrong = 0
            $manifest = [IO.Path]::ChangeExtension($volume.Image, 'txt')
            foreach ($line in [IO.File]::ReadAllLines($manifest)) {
                $kind, $crc, $length, $path = $line.Split(' ', 4)
                # .NET does not open a stream by its path.
                if ($path.Contains(':')) { continue }
                $full = "\\?\${letter}:" + $path.Replace('/', '\')
                $isRight = if ($kind -eq 'D') { [IO.Directory]::Exists($full) }
                    else { [IO.File]::Exists($full) -and [FsNtfsCrc]::Of($full) -eq [uint32]$crc }
                if (-not $isRight) { $wrong++; if ($wrong -le 5) { Write-Warning "$($volume.Size): $path differs" } }
            }
            if ($wrong) { $failures += "$($volume.Size): $wrong paths differ" }
        } finally {
            Invoke-DiskPart @("select vdisk file=`"$($volume.Vhd)`"", 'detach vdisk')
        }
    }
} finally {
    foreach ($volume in $volumes) {
        try { Dismount-DiskImage $volume.Vhd -ErrorAction SilentlyContinue | Out-Null } catch { }
    }
}

if ($failures) {
    $failures | ForEach-Object { Write-Host "FAILED  $_" }
    exit 1
}
Write-Host "chkdsk found no problem on $($volumes.Count) volumes"
