# Lab Setup

My PC has Windows 11 Pro x64 with 32 GB of RAM, and 337 GB was free. Virtualization is turned on in the firmware. I used Hyper-V. I didn't have VirtualBox or VMware installed, and their network drivers need admin rights too. After turning on Hyper-V and restarting, the vmms and vmcompute services were running. On my PC you need an admin PowerShell to manage the VMs.

The checks I did on both VMs at the end are in [live.md](../evidence/live.md).

| VM | OS | IP | CPUs | RAM | Disk |
|---|---|---|---|---|---|
| LAB-WIN | Windows 11 Enterprise LTSC 2024 (evaluation) | 192.168.77.20 | 4 | 6 GB | 80 GB |
| LAB-SIEM | Ubuntu Server 24.04.5 | 192.168.77.10 | 4 | 8 GB | 50 GB |

The host is 192.168.77.1. The disks are dynamic, so they don't use all of that space right away.

## 1. Hyper-V and the VMs

1. Check the [requirements](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/host-hardware-requirements). Then turn on Hyper-V and its management tools in Windows Features as admin, save your work and restart. `Get-VMHost` should work after that. ([Microsoft's instructions](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/install-hyper-v))
2. Download [Windows 11 Enterprise LTSC 2024 x64 evaluation](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise) and [Ubuntu Server 24.04 LTS amd64](https://releases.ubuntu.com/24.04/). Use `Get-FileHash` to compare the SHA256 with the one on the website. Read the license and activation terms.
3. Make sure nothing uses 192.168.77.0/24 already, including a VPN.
4. Run this as admin with your own paths:

   ```powershell
   ./tests/New-Lab.ps1 -WindowsIso C:\Lab\windows.iso -UbuntuIso C:\Lab\ubuntu.iso
   ```

   It makes the switch and both VMs (generation 2, with a virtual TPM for Windows). If you don't have the Windows ISO yet, leave out `-WindowsIso` and add it in the VM settings before you start that VM. If the script stops in the middle, look at what it already made before trying again.
5. Install both systems through Hyper-V Manager > Connect. Name the Windows one LAB-WIN.
6. Set the IPs from the table by hand, with prefix 24 and no gateway or DNS.

If a VM needs to download something, move its network adapter to Default Switch and move it back to DetectLab afterwards. Don't turn on sharing, forwarding or NAT for the DetectLab switch.

## 2. Wazuh server

I used the offline all-in-one install since the VM has no internet:

1. On another machine with internet, download the 4.14 installer and packages. On a compatible Linux system, use the installer's `-dw deb` option to make the offline bundle.
2. Verify the packages, then copy the bundle, the installer and the Ubuntu dependencies to the VM.
3. In the bundle folder run `sudo bash wazuh-install.sh -a -of`.
4. **Wait for the success message before restarting any services.** My first install rolled back because the manager restarted while it was still setting up the API. The second one worked.

I made a checkpoint called CleanWazuh here, before adding my rules or any sample events.

If your server does have internet, you can follow the [4.14 quickstart](https://documentation.wazuh.com/4.14/quickstart.html). Download the installer linked there over HTTPS, read through it, and run `sudo bash wazuh-install.sh -a`. My rules are for 4.14.12, so use that version for everything. You can check it with `dpkg-query`. Keep the file with the passwords private, and check the dashboard's certificate from the server console.

## 3. Windows agent and Sysmon

Use the deploy page in the dashboard to get the signed Windows x64 agent in the same version, with 192.168.77.10 as the manager. On the lab network, allow:

- TCP 1514 and 1515 from .20
- HTTPS (443) from .1 and .20 only

Get [Sysmon 15.31](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), read the license and check Microsoft's signature with `Get-AuthenticodeSignature`. Put the exe in the main folder of the repo. Then in an admin PowerShell, **only in the Windows VM**:

```powershell
.\Sysmon64.exe -i .\configs\sysmon-config.xml
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /get /category:*
```

Also turn on "Include command line in process creation events" in Group Policy (Computer Configuration > Administrative Templates > System > Audit Process Creation). After this, don't put passwords in commands because they'll be in the logs. The Sysmon config logs almost everything, so only use it for short sessions.

Copy the `localfile` parts of [agent.xml](../configs/agent.xml) into the agent's `ossec.conf`. Replace the ones for the same logs that are already there, but keep the enrollment settings. Then run `Restart-Service WazuhSvc`. On the server, `sudo /var/ossec/bin/agent_control -lc` should list the agent as active.

After that you can do the [Wazuh tests](detection-testing.md).

## 4. Check that the lab is isolated

- `Get-VMNetworkAdapter -VMName LAB-WIN,LAB-SIEM` and `Get-VMSwitch DetectLab` should show one adapter for each VM, on the internal switch. Also look at `Get-NetNat` and the forwarding settings on the host.
- Neither VM should have a default route. Use `ip route` and `ip -6 route` on Ubuntu, and `route print` on Windows.
- `ip route get 203.0.113.1` should fail on Ubuntu, and `Find-NetRoute -RemoteIPAddress 203.0.113.1` shouldn't find a route on Windows.
- `Test-NetConnection 192.168.77.10 -Port 443` should work from the host and from Windows. The agent showing as active means traffic works both ways.
- https://192.168.77.10 should open from the host.

Make checkpoints before you test. I have CleanWazuh (before my rules) and CleanWindows (after connecting the agent). If you only restore the server you might have to enroll the agent again.

## 5. Check that events arrive

1. Start LAB-SIEM, then LAB-WIN.
2. Set `logall_json` to yes under global in `/var/ossec/etc/ossec.conf` and restart wazuh-manager.
3. In the Windows VM, open Notepad and save a text file.
4. In Event Viewer go to Applications and Services Logs > Microsoft > Windows > Sysmon > Operational and find event 1. Write down the UTC time, computer, channel and EventRecordID.
5. On the server, find the same event in `/var/ossec/logs/archives/archives.json` under `data.win.system`. Compare the image and the parent too.
6. Change the archive setting back and restart the manager.

To test an alert, make a standard user in the Windows VM's Settings that you can delete later. Look for Security event 4720, then search for `agent.name:"LAB-WIN" AND rule.id:100003` in Threat Hunting for that time. The `targetUserName` should be the same. If there's no alert, check the archives first, then `alerts/alerts.json`, then the indexer. Write down what you got before you revert the VM, and keep the raw logs private.
