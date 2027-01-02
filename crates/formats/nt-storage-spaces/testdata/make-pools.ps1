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

The script uses only disks that come from its own VHDX files: it gets the number of a
disk from the path of its file, and compares the bus type and the size. It changes no
other disk and no other pool.

It needs Windows 10 or 11, or Windows Server 2016 or later, and up to 40 GB of free
space. Run it in PowerShell as an administrator:

  powershell -ExecutionPolicy Bypass -File make-pools.ps1 -Folder D:\pools

Then run the test. It reads the VHDX files and needs no administrator:

  $env:FSMNT_STORAGE_POOLS = 'D:\pools'
  cargo nextest run -p nt-storage-spaces owned

Delete the directory after the tests. Nothing else stays on the PC.

.PARAMETER Folder
The directory for the results. It must be empty, or it must not exist.

.PARAMETER Only
The names of the layouts to make. Without it, the script makes all of them.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Folder,
    [string[]] $Only
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$DiskMegabytes = 10240
$BlockLength = 16MB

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

# Makes a VHDX file, attaches it, and returns the physical disk of this file.
function Add-OwnDisk([string] $Path) {
    $script = New-TemporaryFile
    try {
        "create vdisk file=`"$Path`" maximum=$DiskMegabytes type=expandable" |
            Set-Content -LiteralPath $script -Encoding Ascii
        $output = & "$env:SystemRoot\System32\diskpart.exe" /s $script
        if ($LASTEXITCODE -ne 0) { throw "diskpart cannot make ${Path}: $output" }
    } finally {
        Remove-Item -LiteralPath $script
    }
    Mount-DiskImage -ImagePath $Path -StorageType VHDX -NoDriveLetter | Out-Null
    Get-OwnDisk $Path
}

# Returns the physical disk of an attached VHDX file. Each check must show that it is
# the disk of this file.
function Get-OwnDisk([string] $Path) {
    $size = [uint64] $DiskMegabytes * 1MB
    foreach ($attempt in 1..30) {
        $image = Get-DiskImage -ImagePath $Path
        if ($image.Attached -and $null -ne $image.Number) {
            $found = @(Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$($image.Number)" })
            if ($found.Count -eq 1) {
                $disk = $found[0]
                if ($disk.BusType -ne 'File Backed Virtual' -or $disk.Size -ne $size) {
                    throw "disk $($image.Number) is not the new disk of $Path"
                }
                if ($disk.CanPool) { return $disk }
            }
        }
        Start-Sleep -Seconds 1
    }
    throw "Windows does not offer the disk of $Path for a pool"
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

function Write-FileHashes([string] $Root, [string] $Target) {
    $files = Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName
    $lines = foreach ($file in $files) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()
        $name = $file.FullName.Substring($Root.Length).TrimStart('\').Replace('\', '/')
        "$hash  $name"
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
            $hash = $sha.ComputeHash($buffer, 0, $wanted)
            $lines.Add([BitConverter]::ToString($hash).Replace('-', '').ToLower())
            $position += $wanted
        }
        [IO.File]::WriteAllLines($Target, $lines)
    } finally {
        $sha.Dispose()
        $stream.Dispose()
    }
}

function New-Pool([hashtable] $Layout, [string] $Root) {
    $directory = Join-Path $Root $Layout.Name
    $mount = Join-Path $directory 'mount'
    New-Item -ItemType Directory -Path $directory, $mount | Out-Null
    $paths = @(0..($Layout.Disks - 1) | ForEach-Object { Join-Path $directory "disk$_.vhdx" })
    $pool = $null
    $virtual = $null
    $partition = $null
    try {
        $disks = @($paths | ForEach-Object { Add-OwnDisk $_ })
        $system = $disks[0] | Get-StorageSubSystem
        $pool = New-StoragePool -FriendlyName "fsmnt-$($Layout.Name)" -PhysicalDisks $disks `
            -StorageSubSystemUniqueId $system.UniqueId
        $settings = $Layout.Settings
        $virtual = New-VirtualDisk -StoragePoolUniqueId $pool.UniqueId `
            -FriendlyName "fsmnt-$($Layout.Name)" -Size 4GB @settings
        $disk = $virtual | Get-Disk
        Set-Disk -UniqueId $disk.UniqueId -IsOffline $false
        Set-Disk -UniqueId $disk.UniqueId -IsReadOnly $false
        Initialize-Disk -UniqueId $disk.UniqueId -PartitionStyle GPT
        $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize
        $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel $Layout.Name `
            -Confirm:$false | Out-Null
        $partition | Add-PartitionAccessPath -AccessPath $mount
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
        Set-Disk -UniqueId $disk.UniqueId -IsOffline $true
        [IO.File]::WriteAllText((Join-Path $directory 'layout.txt'), "$($Layout.Redundancy)`n")
        $blocks = Join-Path $directory 'blocks.new'
        Write-BlockHashes $disk.Number $disk.Size $blocks
    } finally {
        if ($partition) {
            $partition | Remove-PartitionAccessPath -AccessPath $mount -ErrorAction Continue
        }
        if ($virtual) {
            $virtual | Disconnect-VirtualDisk -ErrorAction Continue
        }
        foreach ($path in $paths) {
            if ((Test-Path -LiteralPath $path) -and (Get-DiskImage -ImagePath $path).Attached) {
                Dismount-DiskImage -ImagePath $path -ErrorAction Continue | Out-Null
            }
        }
        if (-not (Get-ChildItem -LiteralPath $mount -Force)) {
            [IO.Directory]::Delete($mount)
        }
    }
    # The test looks for this file, so it comes after the last change of the disks.
    Rename-Item -LiteralPath $blocks -NewName 'blocks.txt'
}

$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
if ((Test-Path -LiteralPath $root) -and (Get-ChildItem -LiteralPath $root -Force)) {
    throw "$root is not empty"
}
New-Item -ItemType Directory -Path $root -Force | Out-Null
$wanted = @($Layouts | Where-Object { -not $Only -or $Only -contains $_.Name })
if ($wanted.Count -eq 0) { throw 'no layout has such a name' }

$failed = @()
foreach ($layout in $wanted) {
    Write-Host "$($layout.Name) ..."
    try {
        New-Pool $layout $root
    } catch {
        # A PC can refuse one layout. The others are still useful.
        Write-Warning "$($layout.Name): $_"
        $failed += $layout.Name
    }
}
if ($failed) { throw "these layouts failed: $($failed -join ', ')" }
Write-Host "Set FSMNT_STORAGE_POOLS to $root and run the test."
