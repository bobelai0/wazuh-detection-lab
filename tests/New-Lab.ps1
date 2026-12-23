#Requires -RunAsAdministrator
#Requires -Modules Hyper-V

# Makes the switch and the two VMs for the lab.
# WindowsIso is optional, you can attach it later in the VM settings.
param(
    [string]$WindowsIso,
    [Parameter(Mandatory)][string]$UbuntuIso
)
$ErrorActionPreference = 'Stop'

$folder = Join-Path (Get-VMHost).VirtualHardDiskPath 'DetectLab'

# check the ISO files
if ($WindowsIso -and !(Test-Path -LiteralPath $WindowsIso -PathType Leaf)) { throw "Can't find $WindowsIso" }
if (!(Test-Path -LiteralPath $UbuntuIso -PathType Leaf)) { throw "Can't find $UbuntuIso" }

# stop if any of this already exists so nothing gets overwritten
if (Test-Path $folder) { throw "$folder already exists" }
if (Get-VMSwitch -Name DetectLab -ErrorAction Ignore) { throw 'There is already a DetectLab switch' }
if (Get-VM | Where-Object Name -in 'LAB-WIN','LAB-SIEM') { throw 'LAB-WIN or LAB-SIEM already exists' }
if (Get-NetRoute -DestinationPrefix '192.168.77.0/24' -ErrorAction Ignore) { throw '192.168.77.0/24 is already being used' }

New-Item $folder -ItemType Directory | Out-Null

# internal switch = the VMs can talk to the host and each other but not the internet
New-VMSwitch -Name DetectLab -SwitchType Internal | Out-Null
New-NetIPAddress -InterfaceAlias 'vEthernet (DetectLab)' -IPAddress 192.168.77.1 -PrefixLength 24

# Windows VM (needs a TPM for Windows 11)
New-VHD -Path "$folder\LAB-WIN.vhdx" -SizeBytes 80GB -Dynamic | Out-Null
New-VM -Name LAB-WIN -Generation 2 -MemoryStartupBytes 6GB -VHDPath "$folder\LAB-WIN.vhdx" -SwitchName DetectLab | Out-Null
Set-VMProcessor -VMName LAB-WIN -Count 4
$dvd = Add-VMDvdDrive -VMName LAB-WIN -Passthru
if ($WindowsIso) { Set-VMDvdDrive -VMDvdDrive $dvd -Path $WindowsIso }
Set-VMFirmware -VMName LAB-WIN -FirstBootDevice $dvd
Set-VMKeyProtector -VMName LAB-WIN -NewLocalKeyProtector
Enable-VMTPM -VMName LAB-WIN

# Ubuntu VM for Wazuh
New-VHD -Path "$folder\LAB-SIEM.vhdx" -SizeBytes 50GB -Dynamic | Out-Null
New-VM -Name LAB-SIEM -Generation 2 -MemoryStartupBytes 8GB -VHDPath "$folder\LAB-SIEM.vhdx" -SwitchName DetectLab | Out-Null
Set-VMProcessor -VMName LAB-SIEM -Count 4
$dvd = Add-VMDvdDrive -VMName LAB-SIEM -Passthru
Set-VMDvdDrive -VMDvdDrive $dvd -Path $UbuntuIso
Set-VMFirmware -VMName LAB-SIEM -FirstBootDevice $dvd
# linux won't boot with the default secure boot template
Set-VMFirmware -VMName LAB-SIEM -SecureBootTemplate MicrosoftUEFICertificateAuthority

Get-VMNetworkAdapter -VMName LAB-WIN,LAB-SIEM | Select-Object VMName,SwitchName
