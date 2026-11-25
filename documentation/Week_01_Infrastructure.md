# HoneyGuard — Week 1
**Phase:** Infrastructure & Network Setup  
**Date:** 23/11/2026 - 25/11/2026  
**Status:** Completed (individual setup)

## 1. Objective
Set up an isolated virtual cybersecurity laboratory using VMware Workstation to prepare the deployment of HoneyGuard's honeypots and central analysis platform.

## 2. Work Completed
- Installed VMware Workstation and Ubuntu Server 22.04.5 LTS.
- Created an Ubuntu Server template for cloning.
- Deployed Kali Linux for security testing.
- Created HoneyGuard-Cowrie and HoneyGuard-Core VMs.
- Configured an isolated Host-only network (VMnet1).
- Assigned static IP addresses:
  - Kali: `192.168.56.10`
  - Cowrie: `192.168.56.20`
  - Core: `192.168.56.40`
- Verified network connectivity between Kali and Cowrie.
- Configured UFW to restrict unauthorized SSH access to Core.
- Verified that Kali could not connect to Core through SSH.
- Configured NAT connectivity on Core.
- Installed Tailscale on Core and Windows.
- Successfully tested remote SSH administration through Tailscale.
- Created VMware snapshots for recovery.

## 3. Problems Encountered
- **Ubuntu authentication issue:** Resolved by resetting the password through recovery mode.
- **Cloned VM identity:** Regenerated the machine ID and SSH host keys.
- **Network configuration:** Assigned static IP addresses using Netplan and NetworkManager.
- **SSH service failure:** Reinstalled OpenSSH packages and regenerated SSH host keys.
- **Tailscale connection timeout:** Windows did not have Tailscale installed. Resolved by installing Tailscale on Windows and connecting to the same network.

## 4. Results
The virtual laboratory is operational. Kali and Cowrie can communicate, Core is protected by UFW, and remote SSH access through Tailscale works successfully.

## 5. Conclusion
Week 1 established the main HoneyGuard infrastructure and provided practical experience in virtualization, Linux administration, network security, firewall configuration and connectivity.

## 6. Screenshots

### VMware Infrastructure
![VMware Infrastructure](screenshots/Week01/01_vmware_infrastructure.png)

### Isolated Virtual Network
![Host-only Network](screenshots/Week01/02_host_only_network.png)

### Cowrie Static IP Configuration
![Cowrie Network](screenshots/Week01/03_cowrie_network.png)

### Core Firewall Configuration
![Core Firewall](screenshots/Week01/04_core_firewall.png)

### Secure Remote Administration via Tailscale
![Tailscale SSH](screenshots/Week01/05_tailscale_ssh.png)


# Week 01 – OpenCanary Deployment

## Deployment Steps

1. **Proxmox Network Configuration**
   - Created a `vmbr1` NAT network on Proxmox.
   - Configured the network to provide the OpenCanary VM with internet access while isolating it from the local LAN.

2. **Ubuntu Server VM Setup**
   - Created an Ubuntu Server 24.04 virtual machine.
   - Connected the VM to the newly created `vmbr1` network.
   - Configured the following resources:
     - **IP Address:** `10.10.10.20`
     - **RAM:** 2 GB
     - **CPU:** 2 cores

3. **Remote Access Configuration**
   - Installed OpenSSH for remote SSH access.
   - Connected the VM to the Tailscale network to allow secure remote administration.
   - Installed the QEMU Guest Agent for improved VM management and communication with Proxmox.

4. **OpenCanary Installation**
   - Installed OpenCanary by following the instructions provided in the [official OpenCanary GitHub repository](https://github.com/thinkst/opencanary).
   - Edited the configuration file to enable only the HTTP service.

5. **Testing**
   - Successfully tested the OpenCanary deployment.
   - Verified that the HTTP honeypot was functioning as expected.

## Screenshots

![Screenshot 1](screenshots/Week01/pic1.png)

![Screenshot 2](screenshots/Week01/pic2.png)

![Screenshot 3](screenshots/Week01/pic3.png)
