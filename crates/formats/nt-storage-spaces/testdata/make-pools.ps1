<#
.SYNOPSIS
Makes small storage pools on VHDX files for the tests of nt-storage-spaces.

.DESCRIPTION
For each layout, the script makes a directory with VHDX files, attaches them, and makes
a storage pool and a virtual disk with an NTFS volume on them. It fills the volume with
files, and then it detaches all files again. A directory gets these files too:

  layout.txt    the number of disks that can be missing
  files.sha256  the SHA-256 and the path of each file on the volume
  blocks.txt    the SHA-256 of each 16 MiB of the virtual disk, as Windows read it
                after the last write

Nothing else on the PC changes:

- The script makes each VHDX file itself, in a directory that was empty. It attaches the
  file and uses the disk only if all of this is true: Windows tells the path of the file
  as the location of the disk, the disk was not there before the script started, it is a
  file-backed virtual disk, it has the size of the file, and it is empty.
- It makes a pool only from these disks, and checks that the pool has no other one. It
  makes a partition and a volume only on the virtual disk of this pool.
- If a check fails or if two disks match, it stops before it changes the disk. It makes
  no other layout after that.
- After each layout, after an error and after Ctrl+C, it detaches the files again. If
  someone ends the process, the files stay attached. -Detach then detaches them.

-WhatIf prints each step and its target, and changes nothing. It needs no administrator.

It needs Windows 10 or 11, or Windows Server 2016 or later, and 50 GB of free
space. Run it in PowerShell as an administrator:

  powershell -ExecutionPolicy Bypass -File make-pools.ps1 -Folder D:\pools

Then run the tests. They read the VHDX files and need no administrator:

  $env:FSMNT_STORAGE_POOLS = 'D:\pools'
  cargo nextest run -p nt-storage-spaces -p fsmnt owned

Delete the directory after the tests. Nothing else stays on the PC.

.PARAMETER Folder
The directory for the results. It must be empty, or it must not exist.

.PARAMETER Only
The names of the layouts to make. Without it, the script makes all of them.

.PARAMETER Detach
Detaches the files of an earlier run in this directory, and does nothing else.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $Folder,
    [string[]] $Only,
    [switch] $Detach
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$DiskMegabytes = 10240
$DiskLength = [uint64] $DiskMegabytes * 1MB
$SpaceLength = 4GB
$BlockLength = 16MB
# The largest sum of all files, and some space for the system.
$FreeLength = 50GB

# A target was not certain, or a file is still attached. No other layout may follow.
$script:MustStop = $false
# The unique identifiers of all disks that were there before this script attached one.
$script:Others = @()

# Disks:      the number of VHDX files
# Redundancy: the number of disks that can be missing
# Settings:   the arguments of New-VirtualDisk
# Stale:      detach the first disk, write more, and leave it with its old data
$Layouts = @(
    @{ Name = 'simple-1'; Disks = 1; Redundancy = 0; Settings = @{
            ResiliencySettingName = 'Simple'; NumberOfColumns = 1; ProvisioningType = 'Fixed' } }
    @{ Name = 'simple-3'; Disks = 3; Redundancy = 0; Settings = @{
            ResiliencySettingName = 'Simple'; NumberOfColumns = 3; ProvisioningType = 'Fixed' } }
    @{ Name = 'simple-thin'; Disks = 2; Redundancy = 0; Settings = @{
            ResiliencySettingName = 'Simple'; NumberOfColumns = 2; ProvisioningType = 'Thin' } }
    @{ Name = 'mirror-2'; Disks = 2; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 2; NumberOfColumns = 1
            ProvisioningType = 'Fixed' } }
    @{ Name = 'mirror-2-columns-2'; Disks = 4; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 2; NumberOfColumns = 2
            ProvisioningType = 'Fixed' } }
    @{ Name = 'mirror-thin'; Disks = 3; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 2; NumberOfColumns = 1
            ProvisioningType = 'Thin' } }
    @{ Name = 'mirror-3'; Disks = 5; Redundancy = 2; Settings = @{
            ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 3; NumberOfColumns = 1
            ProvisioningType = 'Fixed' } }
    @{ Name = 'mirror-stale'; Disks = 3; Redundancy = 0; Stale = $true; Settings = @{
            ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 2; NumberOfColumns = 1
            ProvisioningType = 'Fixed' } }
    @{ Name = 'parity-3'; Disks = 3; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Parity'; PhysicalDiskRedundancy = 1; NumberOfColumns = 3
            ProvisioningType = 'Fixed' } }
    @{ Name = 'parity-4'; Disks = 4; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Parity'; PhysicalDiskRedundancy = 1; NumberOfColumns = 4
            ProvisioningType = 'Fixed' } }
    @{ Name = 'parity-thin'; Disks = 3; Redundancy = 1; Settings = @{
            ResiliencySettingName = 'Parity'; PhysicalDiskRedundancy = 1; NumberOfColumns = 3
            ProvisioningType = 'Thin' } }
    @{ Name = 'dual-parity'; Disks = 7; Redundancy = 2; Settings = @{
            ResiliencySettingName = 'Parity'; PhysicalDiskRedundancy = 2; NumberOfColumns = 7
            ProvisioningType = 'Fixed' } }
)

# Ends the script, because a target is not certain.
function Stop-Script([string] $Reason) {
    $script:MustStop = $true
    throw $Reason
}

function Get-DiskPaths([hashtable] $Layout, [string] $Root) {
    $directory = Join-Path $Root $Layout.Name
    0..($Layout.Disks - 1) | ForEach-Object { Join-Path $directory "disk$_.vhdx" }
}

function Test-Attached([string] $Path) {
    (Test-Path -LiteralPath $Path) -and (Get-DiskImage -ImagePath $Path).Attached
}

# Makes a VHDX file, attaches it, and returns the physical disk of this file.
function Add-OwnDisk([string] $Path) {
    if (Test-Path -LiteralPath $Path) { Stop-Script "$Path exists" }
    $script = [IO.Path]::GetTempFileName()
    try {
        # The only command of diskpart. It selects no disk.
        "create vdisk file=`"$Path`" maximum=$DiskMegabytes type=expandable" |
            Set-Content -LiteralPath $script -Encoding Ascii
        $output = & "$env:SystemRoot\System32\diskpart.exe" /s $script
        if ($LASTEXITCODE -ne 0) { throw "diskpart cannot make ${Path}: $output" }
    } finally {
        Remove-Item -LiteralPath $script
    }
    Mount-DiskImage -ImagePath $Path -StorageType VHDX -NoDriveLetter | Out-Null
    foreach ($attempt in 1..30) {
        $disk = Get-OwnDisk $Path
        if ($disk -and $disk.CanPool) { return $disk }
        Start-Sleep -Seconds 1
    }
    throw "Windows does not offer the disk of $Path for a pool"
}

# Returns the physical disk of an attached VHDX file, or nothing if Windows does not show
# it yet. Each check must show that it is the disk of this file, and that it is empty.
function Get-OwnDisk([string] $Path) {
    $image = Get-DiskImage -ImagePath $Path
    if (-not $image.Attached -or $null -eq $image.Number) { return }
    $number = $image.Number
    $disks = @(Get-Disk | Where-Object { $_.Number -eq $number -or $_.Location -eq $Path })
    $physical = @(Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$number" })
    if ($disks.Count -eq 0 -or $physical.Count -eq 0) { return }
    if ($disks.Count -ne 1 -or $physical.Count -ne 1) {
        Stop-Script "more than one disk can be the one of $Path"
    }
    $disk = $disks[0]
    $physical = $physical[0]
    $problem = if ($disk.Number -ne $number) { 'another number' }
        elseif ($disk.Location -ne $Path) { "the location $($disk.Location)" }
        elseif ($image.DevicePath -ne "\\.\PHYSICALDRIVE$number") { 'another device path' }
        elseif (-not $disk.UniqueId) { 'no unique identifier' }
        elseif ($script:Others -contains $disk.UniqueId) { 'the identifier of an older disk' }
        elseif ($physical.UniqueId -ne $disk.UniqueId) { 'two identifiers' }
        elseif ($disk.BusType -ne 'File Backed Virtual') { "the bus $($disk.BusType)" }
        elseif ($physical.BusType -ne 'File Backed Virtual') { "the bus $($physical.BusType)" }
        elseif ($disk.Size -ne $DiskLength -or $physical.Size -ne $DiskLength) { 'another size' }
        elseif ($disk.IsBoot -or $disk.IsSystem) { 'the system' }
        elseif ($disk.PartitionStyle -ne 'RAW' -or $disk.NumberOfPartitions -ne 0) { 'partitions' }
    if ($problem) { Stop-Script "disk $number is not the new disk of ${Path}: it has $problem" }
    $physical
}

# Makes a pool from the disks of the files, and checks that it has only these disks.
function New-OwnPool([string] $Name, [string[]] $Paths) {
    # Nothing may have changed since the files were attached.
    $disks = @($Paths | ForEach-Object { Get-OwnDisk $_ })
    $identifiers = @($disks | ForEach-Object { $_.UniqueId } | Sort-Object -Unique)
    if ($identifiers.Count -ne $Paths.Count) { Stop-Script 'the files do not have one disk each' }
    $systems = @($disks | Get-StorageSubSystem | Sort-Object UniqueId -Unique)
    # A cluster takes the disks of a new pool for itself.
    if ($systems.Count -ne 1 -or $systems[0].Model -ne 'Windows Storage') {
        Stop-Script 'the disks do not belong to the local storage of this PC'
    }
    $pool = New-StoragePool -FriendlyName $Name -PhysicalDisks $disks `
        -StorageSubSystemUniqueId $systems[0].UniqueId
    $members = @($pool | Get-PhysicalDisk | ForEach-Object { $_.UniqueId } | Sort-Object)
    if (($members -join '|') -ne ($identifiers -join '|')) {
        Stop-Script "the pool $Name has other disks than the files"
    }
    $pool
}

# Returns the disk that a new virtual disk makes. It must be new and empty.
function Get-OwnSpace($Virtual) {
    $disks = @()
    foreach ($attempt in 1..30) {
        $disks = @($Virtual | Get-Disk)
        if ($disks.Count -ne 0) { break }
        Start-Sleep -Seconds 1
    }
    if ($disks.Count -ne 1) { Stop-Script 'the virtual disk does not have one disk' }
    $disk = $disks[0]
    $problem = if (-not $disk.UniqueId) { 'no unique identifier' }
        elseif ($script:Others -contains $disk.UniqueId) { 'the identifier of an older disk' }
        elseif ($disk.BusType -ne 'Spaces') { "the bus $($disk.BusType)" }
        elseif ($disk.Size -ne $Virtual.Size) { 'another size' }
        elseif ($disk.IsBoot -or $disk.IsSystem) { 'the system' }
        elseif ($disk.PartitionStyle -ne 'RAW' -or $disk.NumberOfPartitions -ne 0) { 'partitions' }
    if ($problem) {
        Stop-Script "disk $($disk.Number) is not the new virtual disk: it has $problem"
    }
    $disk
}

# Detaches the files, and before that the virtual disks of their pools. It deletes nothing.
function Dismount-OwnDisk([string[]] $Paths) {
    $attached = @($Paths | Where-Object { Test-Attached $_ })
    try {
        $numbers = @($attached | ForEach-Object { "$((Get-DiskImage -ImagePath $_).Number)" })
        $own = @(Get-PhysicalDisk | Where-Object { $_.DeviceId -and $numbers -contains $_.DeviceId })
        $pools = @($own | Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue |
                Sort-Object UniqueId -Unique)
        foreach ($pool in $pools) {
            # A disk that is already detached has no number.
            $others = @($pool | Get-PhysicalDisk |
                    Where-Object { $_.DeviceId -and $numbers -notcontains $_.DeviceId })
            if ($others.Count -ne 0) {
                $script:MustStop = $true
                Write-Warning "the pool $($pool.FriendlyName) also has other disks; it stays as it is"
                return
            }
            $pool | Get-VirtualDisk | Disconnect-VirtualDisk
        }
    } catch {
        # Without this step, the pool goes away with its disks.
        Write-Warning "cannot detach the virtual disk: $_"
    }
    foreach ($path in $attached) {
        try {
            Dismount-DiskImage -ImagePath $path | Out-Null
        } catch {
            Write-Warning "${path}: $_"
        }
    }
    foreach ($path in @($Paths | Where-Object { Test-Attached $_ })) {
        $script:MustStop = $true
        Write-Warning "$path is still attached. Run the script with -Detach."
    }
}

# Writes files whose bytes depend only on the seed.
function Write-Files([string] $Root, [int] $Seed) {
    $random = [Random]::new($Seed)
    $directory = Join-Path $Root "files-$Seed\nested"
    New-Item -ItemType Directory -Path $directory | Out-Null
    $sizes = @(10, 700, 5000, 65536, 1000001, 8MB) + @(1..40 | ForEach-Object { 4096 * $_ })
    $number = 0
    foreach ($size in $sizes) {
        $bytes = [byte[]]::new($size)
        $random.NextBytes($bytes)
        [IO.File]::WriteAllBytes((Join-Path $directory "file-$number.bin"), $bytes)
        $number++
    }
    # A file that is larger than a stripe of extents.
    $stream = [IO.File]::Create((Join-Path $Root "files-$Seed\large.bin"))
    try {
        $bytes = [byte[]]::new(1MB)
        foreach ($part in 1..600) {
            $random.NextBytes($bytes)
            $stream.Write($bytes, 0, $bytes.Length)
        }
    } finally {
        $stream.Dispose()
    }
    # Small changes after the large writes go through the cache.
    $stream = [IO.File]::OpenWrite((Join-Path $Root "files-$Seed\large.bin"))
    try {
        $bytes = [byte[]]::new(4096)
        foreach ($part in 1..50) {
            $random.NextBytes($bytes)
            $stream.Position = 4096 * $random.Next(0, 100000)
            $stream.Write($bytes, 0, $bytes.Length)
        }
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    Remove-Item -LiteralPath (Join-Path $directory 'file-7.bin')
}

function Get-HexText([byte[]] $Bytes) {
    [BitConverter]::ToString($Bytes).Replace('-', '').ToLower()
}

function Write-FileHashes([string] $Root, [string] $Target) {
    $files = Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $lines = foreach ($file in $files) {
            $stream = [IO.File]::OpenRead($file.FullName)
            try { $hash = Get-HexText $sha.ComputeHash($stream) } finally { $stream.Dispose() }
            $name = $file.FullName.Substring($Root.Length).TrimStart('\').Replace('\', '/')
            "$hash  $name"
        }
    } finally {
        $sha.Dispose()
    }
    [IO.File]::WriteAllLines($Target, [string[]] $lines)
}

# Reads a whole disk that is offline, so that no one changes it.
function Write-BlockHashes([uint32] $Number, [uint64] $Length, [string] $Target) {
    $stream = [IO.FileStream]::new("\\.\PhysicalDrive$Number", [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite, 1MB)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $buffer = [byte[]]::new($BlockLength)
        $lines = [Collections.Generic.List[string]]::new()
        [uint64] $position = 0
        while ($position -lt $Length) {
            $wanted = [int] [Math]::Min([uint64] $BlockLength, $Length - $position)
            $filled = 0
            while ($filled -lt $wanted) {
                $count = $stream.Read($buffer, $filled, $wanted - $filled)
                if ($count -eq 0) { throw "disk $Number ends at $($position + $filled)" }
                $filled += $count
            }
            $lines.Add((Get-HexText $sha.ComputeHash($buffer, 0, $wanted)))
            $position += $wanted
        }
        [IO.File]::WriteAllLines($Target, $lines)
    } finally {
        $sha.Dispose()
        $stream.Dispose()
    }
}

# Makes one layout.
function New-Layout([hashtable] $Layout, [string] $Root) {
    $directory = Join-Path $Root $Layout.Name
    $mount = Join-Path $directory 'mount'
    New-Item -ItemType Directory -Path $directory, $mount | Out-Null
    $paths = @(Get-DiskPaths $Layout $Root)
    $name = "fsmnt-$($Layout.Name)"
    $partition = $null
    try {
        $paths | ForEach-Object { Add-OwnDisk $_ } | Out-Null
        $pool = New-OwnPool $name $paths
        $settings = $Layout.Settings
        $virtual = New-VirtualDisk -StoragePoolUniqueId $pool.UniqueId -FriendlyName $name `
            -Size $SpaceLength @settings
        $disk = Get-OwnSpace $virtual
        $disk | Set-Disk -IsOffline $false
        $disk | Set-Disk -IsReadOnly $false
        $disk | Initialize-Disk -PartitionStyle GPT
        $new = @($disk | New-Partition -UseMaximumSize)
        if ($new.Count -ne 1 -or $new[0].DiskId -ne $disk.Path) {
            Stop-Script 'the new partition is not on the virtual disk'
        }
        $partition = $new[0]
        $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel $Layout.Name `
            -Confirm:$false | Out-Null
        $partition | Add-PartitionAccessPath -AccessPath $mount
        if (-not ((Get-Item -LiteralPath $mount).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "the volume is not at $mount"
        }
        Write-Files $mount 1
        if ($Layout.ContainsKey('Stale')) {
            $partition | Get-Volume | Write-VolumeCache
            Dismount-DiskImage -ImagePath $paths[0] | Out-Null
            Start-Sleep -Seconds 5
            Write-Files $mount 2
        }
        Write-FileHashes $mount (Join-Path $directory 'files.sha256')
        $partition | Get-Volume | Write-VolumeCache
        $partition | Remove-PartitionAccessPath -AccessPath $mount
        $partition = $null
        $disk | Set-Disk -IsOffline $true
        [IO.File]::WriteAllText((Join-Path $directory 'layout.txt'), "$($Layout.Redundancy)`n")
        $blocks = Join-Path $directory 'blocks.new'
        # It only reads. The number can have changed since the start.
        $current = @(Get-Disk -UniqueId $disk.UniqueId)
        if ($current.Count -ne 1) { Stop-Script 'the virtual disk is not there any more' }
        Write-BlockHashes $current[0].Number $disk.Size $blocks
    } finally {
        # This also runs after Ctrl+C. Each step must run, also if one before it fails.
        if ($partition) {
            $partition | Remove-PartitionAccessPath -AccessPath $mount -ErrorAction Continue
        }
        Dismount-OwnDisk $paths
        try {
            # It removes an empty directory or a mount point, and never files.
            [IO.Directory]::Delete($mount)
        } catch {
            Write-Warning "${mount}: $_"
        }
    }
    # The test looks for this file, so it comes after the last change of the disks.
    Rename-Item -LiteralPath $blocks -NewName 'blocks.txt'
}

# Prints the steps of one layout.
function Show-Layout([hashtable] $Layout, [string] $Root) {
    $directory = Join-Path $Root $Layout.Name
    $name = "fsmnt-$($Layout.Name)"
    $paths = @(Get-DiskPaths $Layout $Root)
    $settings = $Layout.Settings.GetEnumerator() | Sort-Object Name |
        ForEach-Object { "$($_.Name) $($_.Value)" }
    "$($Layout.Name):"
    "  make the directory $directory"
    foreach ($path in $paths) { "  make and attach $path ($DiskMegabytes MB, grows with its data)" }
    "  make the pool $name from the $($paths.Count) disks of these files"
    "  make the virtual disk $name in this pool: $($settings -join ', ')"
    "  initialize this virtual disk with a GPT, and make one partition on it"
    "  format this partition with NTFS, and show it at $directory\mount"
    "  write files to $directory\mount"
    if ($Layout.ContainsKey('Stale')) { "  detach $($paths[0]), and write more files" }
    "  write files.sha256, layout.txt and blocks.txt to $directory"
    "  detach the virtual disk and the files"
}

$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
$root = [IO.Path]::GetFullPath($root)
$wanted = @($Layouts | Where-Object { -not $Only -or $Only -contains $_.Name })
if ($wanted.Count -eq 0) { throw 'no layout has such a name' }

if ($WhatIfPreference) {
    if ($Detach) {
        foreach ($layout in $wanted) { Get-DiskPaths $layout $root | ForEach-Object { "detach $_" } }
    } else {
        foreach ($layout in $wanted) { Show-Layout $layout $root }
    }
    'This was only the plan. Nothing changed.'
    return
}

$user = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script as an administrator, or with -WhatIf'
}
if ($Detach) {
    foreach ($layout in $wanted) { Dismount-OwnDisk @(Get-DiskPaths $layout $root) }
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
New-Item -ItemType Directory -Path $root -Force | Out-Null
$script:Others = @(@(Get-Disk) + @(Get-PhysicalDisk) | ForEach-Object { $_.UniqueId } |
        Where-Object { $_ } | Sort-Object -Unique)

$failed = @()
foreach ($layout in $wanted) {
    Write-Host "$($layout.Name) ..."
    try {
        New-Layout $layout $root
    } catch {
        # After an unclear target, no step is safe.
        if ($script:MustStop) { throw }
        # A PC can refuse one layout. The others are still useful.
        Write-Warning "$($layout.Name): $_"
        $failed += $layout.Name
    }
    if ($script:MustStop) { throw 'a file is still attached' }
}
if ($failed) { throw "these layouts failed: $($failed -join ', ')" }
Write-Host "Set FSMNT_STORAGE_POOLS to $root and run the tests."
