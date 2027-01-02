<#
.SYNOPSIS
Lets the writer of fs-ntfs change volumes that Windows formatted, and checks them with chkdsk.

.DESCRIPTION
For each cluster size, the script does these steps:

1. It makes a fixed VHD file and attaches it. Windows formats and fills a volume on it.
2. It detaches the file and copies the volume out of it. The ignored test
   torture::change_images of fs-ntfs changes the copy.
3. It copies the volume back, and attaches the file again, only for reads.
4. chkdsk without /f must find no problem, and each file must have the content that the
   model of the test expects.

Nothing else on the PC changes:

- The script makes each VHD file itself, in a directory that was empty. It attaches the file
  and formats the disk only if all of this is true: Windows tells the path of the file as the
  location of the disk, the disk was not there before the script started, it is a file-backed
  virtual disk, it has the size of the file, and it is empty.
- It formats only the partition that it just made on this disk. It uses no drive letter and no
  number of a disk from before.
- It writes to a VHD file only while the file is not attached.
- If a check fails or if two disks match, it stops before it changes the disk, and it goes on
  with no other size.
- After each size, after an error and after Ctrl+C, it detaches the file again. If someone
  ends the process, the file stays attached. -Detach then detaches it.

-WhatIf prints each step and its target, and changes nothing. It needs no administrator.

It needs cargo, Windows 10 1709 or later, and 5 GB of free space. Run it in PowerShell as an
administrator:

  powershell -ExecutionPolicy Bypass -File check-with-chkdsk.ps1 -Folder D:\chkdsk

Delete the directory after that. Nothing else stays on the PC.

.PARAMETER Folder
The directory for the files. It must be empty, or it must not exist.

.PARAMETER ClusterSizes
The cluster sizes in bytes.

.PARAMETER Steps
The number of random operations on each volume.

.PARAMETER Threads
The number of threads that change each volume at the same time.

.PARAMETER Seed
The start of the random numbers.

.PARAMETER Detach
Detaches the files of an earlier run in this directory, and does nothing else.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $Folder,
    [int[]] $ClusterSizes = @(512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 262144, 2097152),
    [int] $Steps = 1500,
    [int] $Threads = 1,
    [int] $Seed = 1,
    [switch] $Detach
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# The files and the copies of their volumes.
$FreeLength = 5GB

# A target was not certain, or a file is still attached. No other step may follow.
$script:MustStop = $false
# The unique identifiers of all disks that were there before this script attached one.
$script:Others = @()

# Ends the script, because a target is not certain.
function Stop-Script([string] $Reason) {
    $script:MustStop = $true
    throw $Reason
}

function Test-Attached([string] $Path) {
    (Test-Path -LiteralPath $Path) -and (Get-DiskImage -ImagePath $Path).Attached
}

# Makes a VHD file. The length of the disk is $Megabytes.
function New-OwnFile([string] $Path, [int] $Megabytes) {
    if (Test-Path -LiteralPath $Path) { Stop-Script "$Path exists" }
    $script = [IO.Path]::GetTempFileName()
    try {
        # The only command of diskpart. It selects no disk.
        "create vdisk file=`"$Path`" maximum=$Megabytes type=fixed" |
            Set-Content -LiteralPath $script -Encoding Ascii
        $output = & "$env:SystemRoot\System32\diskpart.exe" /s $script
        if ($LASTEXITCODE -ne 0) { throw "diskpart cannot make ${Path}: $output" }
    } finally {
        Remove-Item -LiteralPath $script
    }
}

# Attaches a VHD file, and returns the disk of this file.
function Mount-OwnFile([string] $Path, [uint64] $Length, [switch] $ReadOnly) {
    $access = if ($ReadOnly) { 'ReadOnly' } else { 'ReadWrite' }
    Mount-DiskImage -ImagePath $Path -StorageType VHD -Access $access -NoDriveLetter | Out-Null
    foreach ($attempt in 1..30) {
        $disk = Get-OwnDisk $Path $Length -HasVolume:$ReadOnly
        if ($disk) { return $disk }
        Start-Sleep -Seconds 1
    }
    throw "Windows does not show the disk of $Path"
}

# Returns the disk of an attached VHD file, or nothing if Windows does not show it yet. Each
# check must show that it is the disk of this file, and that it is empty if it has no volume.
function Get-OwnDisk([string] $Path, [uint64] $Length, [switch] $HasVolume) {
    $image = Get-DiskImage -ImagePath $Path
    if (-not $image.Attached -or $null -eq $image.Number) { return }
    $number = $image.Number
    $disks = @(Get-Disk | Where-Object { $_.Number -eq $number -or $_.Location -eq $Path })
    if ($disks.Count -eq 0) { return }
    if ($disks.Count -ne 1) { Stop-Script "more than one disk can be the one of $Path" }
    $disk = $disks[0]
    $isEmpty = $disk.PartitionStyle -eq 'RAW' -and $disk.NumberOfPartitions -eq 0
    $problem = if ($disk.Number -ne $number) { 'another number' }
        elseif ($disk.Location -ne $Path) { "the location $($disk.Location)" }
        elseif ($image.DevicePath -ne "\\.\PHYSICALDRIVE$number") { 'another device path' }
        elseif (-not $disk.UniqueId) { 'no unique identifier' }
        elseif ($script:Others -contains $disk.UniqueId) { 'the identifier of an older disk' }
        elseif ($disk.BusType -ne 'File Backed Virtual') { "the bus $($disk.BusType)" }
        elseif ($disk.Size -ne $Length) { 'another size' }
        elseif ($disk.IsBoot -or $disk.IsSystem) { 'the system' }
        elseif ($HasVolume -and -not $disk.IsReadOnly) { 'write access' }
        elseif (-not $HasVolume -and -not $isEmpty) { 'partitions' }
    if ($problem) { Stop-Script "disk $number is not the new disk of ${Path}: it has $problem" }
    $disk
}

function Dismount-OwnFile([string] $Path) {
    if (Test-Attached $Path) {
        try {
            Dismount-DiskImage -ImagePath $Path | Out-Null
        } catch {
            Write-Warning "${Path}: $_"
        }
    }
    if (Test-Attached $Path) {
        $script:MustStop = $true
        Write-Warning "$Path is still attached. Run the script with -Detach."
    }
}

# Shows the volume of a partition at an empty directory while $Action runs.
function Use-Volume($Partition, [string] $Mount, [scriptblock] $Action) {
    New-Item -ItemType Directory -Path $Mount | Out-Null
    $isShown = $false
    try {
        $Partition | Add-PartitionAccessPath -AccessPath $Mount
        $isShown = $true
        $attributes = (Get-Item -LiteralPath $Mount).Attributes
        if (-not ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "the volume is not at $Mount"
        }
        & $Action
    } finally {
        # This also runs after Ctrl+C.
        if ($isShown) {
            $Partition | Remove-PartitionAccessPath -AccessPath $Mount -ErrorAction Continue
        }
        try {
            # It removes an empty directory or a mount point, and never files.
            [IO.Directory]::Delete($Mount)
        } catch {
            Write-Warning "${Mount}: $_"
        }
    }
}

function Copy-Bytes([string] $From, [long] $FromOffset, [string] $To, [long] $ToOffset, [long] $Length) {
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
function Add-Files([string] $Root, [string] $VolumePath, [int] $ClusterSize) {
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
    & fsutil.exe usn createjournal m=1048576 a=131072 $VolumePath | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning 'the volume has no change journal' }
    & fsutil.exe hardlink create "$Root\windows\link" "$Root\windows\random 2" | Out-Null
    if ($ClusterSize -le 4096) {
        [IO.File]::WriteAllText("$Root\windows\compressed", ('text ' * 60000))
        & compact.exe /c "$Root\windows\compressed" | Out-Null
    }
}

# Makes one volume, and copies it to an image.
function New-Volume($Volume) {
    New-OwnFile $Volume.Vhd $Volume.Megabytes
    try {
        $disk = Mount-OwnFile $Volume.Vhd $Volume.DiskLength
        $identifier = $disk.UniqueId
        $disk | Set-Disk -IsOffline $false
        $disk | Set-Disk -IsReadOnly $false
        # Nothing may have changed since the file was attached.
        $disk = Get-OwnDisk $Volume.Vhd $Volume.DiskLength
        if (-not $disk -or $disk.UniqueId -ne $identifier) { Stop-Script 'the disk is another one' }
        $disk | Initialize-Disk -PartitionStyle MBR
        $new = @($disk | New-Partition -UseMaximumSize)
        if ($new.Count -ne 1 -or $new[0].DiskId -ne $disk.Path) {
            Stop-Script "the new partition is not on the disk of $($Volume.Vhd)"
        }
        $partition = $new[0]
        $partition | Format-Volume -FileSystem NTFS -AllocationUnitSize $Volume.Size `
            -NewFileSystemLabel test -Confirm:$false | Out-Null
        $Volume.Offset = $partition.Offset
        $Volume.Length = $partition.Size
        $path = ($partition | Get-Volume).Path.TrimEnd('\')
        Use-Volume $partition $Volume.Mount { Add-Files $Volume.Mount $path $Volume.Size }
        $partition | Get-Volume | Write-VolumeCache
    } finally {
        Dismount-OwnFile $Volume.Vhd
    }
    if ($script:MustStop) { throw 'a file is still attached' }
    Copy-Bytes $Volume.Vhd $Volume.Offset $Volume.Image 0 $Volume.Length
}

# Copies a changed volume back, and returns the problems that Windows finds.
function Test-Volume($Volume) {
    if (Test-Attached $Volume.Vhd) { Stop-Script "$($Volume.Vhd) is attached" }
    Copy-Bytes $Volume.Image 0 $Volume.Vhd $Volume.Offset $Volume.Length
    try {
        $disk = Mount-OwnFile $Volume.Vhd $Volume.DiskLength -ReadOnly
        $partitions = @($disk | Get-Partition)
        if ($partitions.Count -ne 1 -or $partitions[0].Offset -ne $Volume.Offset) {
            throw 'the disk does not have its partition'
        }
        Use-Volume $partitions[0] $Volume.Mount {
            $log = [IO.Path]::ChangeExtension($Volume.Image, 'log')
            # Without /f, it only reads.
            $output = & "$env:SystemRoot\System32\chkdsk.exe" $Volume.Mount
            $code = $LASTEXITCODE
            Set-Content -LiteralPath $log -Value $output
            if ($code -ne 0) { "$($Volume.Size): chkdsk returned $code, see $log" }
            $wrong = 0
            $manifest = [IO.Path]::ChangeExtension($Volume.Image, 'txt')
            foreach ($line in [IO.File]::ReadAllLines($manifest)) {
                $kind, $crc, $length, $path = $line.Split(' ', 4)
                # .NET does not open a stream by its path.
                if ($path.Contains(':')) { continue }
                $full = "\\?\$($Volume.Mount)" + $path.Replace('/', '\')
                $isRight = if ($kind -eq 'D') { [IO.Directory]::Exists($full) }
                    else { [IO.File]::Exists($full) -and [FsNtfsCrc]::Of($full) -eq [uint32] $crc }
                if (-not $isRight) {
                    $wrong++
                    if ($wrong -le 5) { Write-Warning "$($Volume.Size): $path differs" }
                }
            }
            if ($wrong) { "$($Volume.Size): $wrong paths differ" }
        }
    } finally {
        Dismount-OwnFile $Volume.Vhd
    }
}

# Lets the writer change all images.
function Invoke-Writer([string] $Images) {
    $env:FSMNT_NTFS_IMAGES = $Images
    $env:FSMNT_NTFS_STEPS = $Steps
    $env:FSMNT_NTFS_THREADS = $Threads
    $env:FSMNT_NTFS_SEED = $Seed
    Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
    try {
        # The compiler writes to the error stream.
        $ErrorActionPreference = 'Continue'
        & cargo test --release --all-features --test write -- --ignored --nocapture change_images |
            Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'the writer failed' }
    } finally {
        Pop-Location
        Remove-Item Env:FSMNT_NTFS_IMAGES, Env:FSMNT_NTFS_STEPS, Env:FSMNT_NTFS_THREADS,
            Env:FSMNT_NTFS_SEED
    }
}

$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
$root = [IO.Path]::GetFullPath($root)
$images = Join-Path $root 'images'
$volumes = @(foreach ($size in $ClusterSizes) {
        # A volume needs some thousands of clusters, and $LogFile needs a few.
        $megabytes = if ($size -ge 1MB) { 1100 } elseif ($size -ge 128KB) { 300 } else { 64 }
        [pscustomobject] @{
            Size = $size
            Megabytes = $megabytes
            DiskLength = [uint64] $megabytes * 1MB
            Vhd = Join-Path $root "volume-$size.vhd"
            Mount = Join-Path $root "mount-$size"
            Image = Join-Path $images "volume-$size.img"
            Offset = 0
            Length = 0
        }
    })

if ($WhatIfPreference) {
    foreach ($volume in $volumes) {
        if ($Detach) { "detach $($volume.Vhd)"; continue }
        "clusters of $($volume.Size) bytes:"
        "  make and attach $($volume.Vhd) ($($volume.Megabytes) MB)"
        "  initialize the disk of this file with an MBR, and make one partition on it"
        "  format this partition with NTFS, show it at $($volume.Mount), and write files to it"
        "  detach the file, and copy the volume to $($volume.Image)"
        "  let fs-ntfs change the copy, and copy it back into the file"
        "  attach the file only for reads, run chkdsk without /f, and compare the files"
        '  detach the file'
    }
    'This was only the plan. Nothing changed.'
    return
}

$user = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script as an administrator, or with -WhatIf'
}
if ($Detach) {
    foreach ($volume in $volumes) { Dismount-OwnFile $volume.Vhd }
    if ($script:MustStop) { throw 'some files are still attached' }
    return
}

# diskpart gets the path in a text with ASCII characters.
if ($root -match '[^\x20-\x7E]') { throw "$root must have only ASCII characters" }
if ((Test-Path -LiteralPath $root) -and (Get-ChildItem -LiteralPath $root -Force)) {
    throw "$root is not empty"
}
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
if ($drive.DriveType -ne 'Fixed') { throw "$root must be on a fixed drive of this PC" }
if ($drive.AvailableFreeSpace -lt $FreeLength) {
    throw "$($drive.Name) must have $($FreeLength / 1GB) GB of free space"
}
New-Item -ItemType Directory -Path $images -Force | Out-Null
$script:Others = @(Get-Disk | ForEach-Object { $_.UniqueId } | Where-Object { $_ } |
        Sort-Object -Unique)

foreach ($volume in $volumes) {
    Write-Host "clusters of $($volume.Size) bytes: format and fill"
    New-Volume $volume
}
Write-Host 'change the volumes with fs-ntfs'
Invoke-Writer $images
$failures = @(foreach ($volume in $volumes) {
        Write-Host "clusters of $($volume.Size) bytes: check"
        Test-Volume $volume
        if ($script:MustStop) { throw 'a file is still attached' }
    })
if ($failures) {
    $failures | ForEach-Object { Write-Host "FAILED  $_" }
    exit 1
}
Write-Host "chkdsk found no problem on $($volumes.Count) volumes"
