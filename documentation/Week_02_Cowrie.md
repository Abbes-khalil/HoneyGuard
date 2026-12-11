# HoneyGuard — Week 2: Cowrie SSH Honeypot

**Phase:** Week 2 — SSH Honeypot Deployment  
**Period:** December 2026  
**Status:** Deployed and tested

## 1. Objectives

Deploy Cowrie on a dedicated Ubuntu Server VM to simulate an SSH server, observe attempted logins and record commands entered by an attacker in an isolated training environment. Keep the real administrative SSH service separate from the honeypot.

## 2. Lab Architecture

The laboratory uses an isolated VMware host-only network (`VMnet1`, `192.168.56.0/24`).

| Component | IP address | Purpose |
| --- | --- | --- |
| Kali Linux | `192.168.56.10` | Simulated attacker and test client |
| HoneyGuard-Cowrie | `192.168.56.20` | SSH honeypot |
| HoneyGuard-Core | `192.168.56.40` | Future centralized analysis and collection |

### SSH port mapping

| Port | Role | Details |
| --- | --- | --- |
| TCP `22` | SSH entry point for simulated attacks | Redirected to local TCP `2223` |
| TCP `2222` | Real Ubuntu administrative SSH | OpenSSH (`sshd`) |
| TCP `2223` | Cowrie SSH listener | Cowrie (`twistd`) |

**Traffic path:** `Kali (192.168.56.10) → Cowrie VM:22 → local redirect → Cowrie:2223`.

## 3. Implementation

### 3.1. Prepare a dedicated Cowrie account

A separate, non-privileged Linux user named `cowrie` was created to run the honeypot.

Dependencies included Python, pip, virtual environment support and Git. A temporary NAT connection was used when installation required internet access.
### 3.2. Separate administrative SSH from the honeypot

The real OpenSSH administrative service was moved from TCP port `22` to TCP port `2222`, leaving the standard SSH port available as the honeypot entry point.

Verification command:

```bash
sudo /usr/sbin/sshd -T | grep '^port '
```

Expected output:

```text
port 2222
```

### 3.3. Configure Cowrie

Cowrie's local configuration file is:

```text
/home/cowrie/honeypot/etc/cowrie.cfg
```

Relevant configuration:

```ini
[ssh]
enabled = true
listen_endpoints = tcp:2223:interface=0.0.0.0
```

The honeypot listens on TCP port `2223` without requiring the Cowrie process to run as root.

Port verification:

```bash
sudo ss -tlnp | grep -E ':(2222|2223)\b'
```

The observed services were OpenSSH on `2222` and Cowrie on `2223`.

### 3.4. Configure firewall rules

UFW was configured to restrict incoming access. The laboratory configuration allows Kali (`192.168.56.10`) to reach Cowrie's listener and allows administrative access from the authorized management host to TCP port `2222`.

Inspect the active configuration with:

```bash
sudo ufw status numbered
```

### 3.5. Redirect port 22 to Cowrie

The following `iptables` rule redirects SSH traffic arriving on the host-only interface to Cowrie's listening port:

```bash
sudo iptables -t nat -A PREROUTING \
  -i ens33 -p tcp -d 192.168.56.20 --dport 22 \
  -j REDIRECT --to-ports 2223
```

Verify the rule:

```bash
sudo iptables -t nat -S PREROUTING
```

### 3.6. Enable Cowrie automatic startup

A `systemd` service named `cowrie.service` was configured to run Cowrie as the dedicated `cowrie` user. Automatic startup was enabled and tested successfully.

Useful checks:

```bash
sudo systemctl is-active cowrie
sudo systemctl is-enabled cowrie
sudo systemctl status cowrie --no-pager
```

Expected first two results:

```text
active
enabled
```

## 4. Validation and Test Results

### 4.1. Network connectivity

Kali successfully reached the Cowrie VM on the isolated lab network.

### 4.2. SSH connection to the honeypot

Cowrie was first tested on its direct listening port:

```bash
ssh -p 2223 root@192.168.56.20
```

A later test used the standard SSH port after configuring redirection:

```bash
ssh root@192.168.56.20
```

The connection reached the simulated SSH service. Only fictitious credentials were used for testing (for example, `admin123`).

Cowrie recorded the activity for examination.

### 4.3. Verify JSON events

Cowrie's structured event log is stored at:

```text
/home/cowrie/honeypot/var/log/cowrie/cowrie.json
```

To inspect the most recent successful logins:

```bash
grep 'cowrie.login.success' /home/cowrie/honeypot/var/log/cowrie/cowrie.json | tail -n 5
```

To inspect recorded commands:

```bash
grep 'cowrie.command.input' /home/cowrie/honeypot/var/log/cowrie/cowrie.json | tail -n 10
```

## 5. Issues Encountered and Resolutions

| Issue | Resolution |
| --- | --- |
| Port `22` initially used for real administration | Moved OpenSSH administration to port `2222` |
| Python/pip/virtual environment components missing | Installed required dependencies |
| A failed connectivity test used the wrong destination IP | Corrected the target to `192.168.56.20` |
| Cowrie did not start automatically after reboot | Created and enabled `cowrie.service` |
| `systemd` reported an unknown section | Corrected `[service]` to `[Service]` |
