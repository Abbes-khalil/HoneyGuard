# HoneyGuard: deployment kit (weeks 4-5)

Flow: `honeypot log -> shipper (on the honeypot VM) -> POST /api/events (Core) -> PostgreSQL`

| VM | Folder | What it does |
|---|---|---|
| OpenCanary | `opencanary-vm/` + `shipper/` | honeypot config + log shipper (`HG_SERVICE=http`) |
| Cowrie | `shipper/` | same shipper (`HG_SERVICE=ssh`) |
| Core | `core-vm/` | PostgreSQL schema + FastAPI |
| Kali | `kali-vm/` | test traffic generators (lab only) |

Placeholders to replace everywhere: `192.168.56.10` (Core IP), `CHANGE_ME` (secrets).
Generate the shared API key once: `openssl rand -hex 32`. Never commit real env files.

## 1. Core VM (do this first)
```bash
# PostgreSQL (listens on localhost only by default)
sudo apt install -y postgresql python3-venv
sudo -u postgres psql -v api_pw="'<api-pw>'" -v grafana_pw="'<grafana-pw>'" -f core-vm/schema.sql

# API
sudo useradd --system --no-create-home --shell /usr/sbin/nologin honeyguard
sudo mkdir -p /opt/honeyguard-api /etc/honeyguard
sudo cp core-vm/api/main.py core-vm/api/requirements.txt /opt/honeyguard-api/
sudo python3 -m venv /opt/honeyguard-api/venv
sudo /opt/honeyguard-api/venv/bin/pip install -r /opt/honeyguard-api/requirements.txt
sudo cp core-vm/api.env.example /etc/honeyguard/api.env && sudo nano /etc/honeyguard/api.env
sudo chmod 600 /etc/honeyguard/api.env
sudo cp core-vm/honeyguard-api.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now honeyguard-api

# firewall: only the honeypot VMs may reach the API (Kali must NOT)
sudo ufw allow from <OPENCANARY_IP> to any port 8000 proto tcp
sudo ufw allow from <COWRIE_IP>     to any port 8000 proto tcp
```
Check: open `http://<core-ip>:8000/docs` from a honeypot VM, click Authorize, paste the key, try `GET /health`.

## 2. OpenCanary VM
```bash
sudo mkdir -p /var/log/opencanary && sudo chown opencanary: /var/log/opencanary   # user running opencanaryd
sudo cp opencanary-vm/opencanary.conf /etc/opencanaryd/opencanary.conf
# If opencanaryd complains about missing keys, generate the full default config
# (opencanaryd --copyconfig) and only change the http.* and logger values from our file.
sudo systemctl restart opencanary        # or your existing service name
curl http://localhost/admin ; tail -n 2 /var/log/opencanary/opencanary.log
```
Then install the shipper (section 4).

## 3. Cowrie VM (teammate)
Same shipper, using `shipper/cowrie.env.example`. The shipper user must be able to read
`cowrie.json` (e.g. `sudo usermod -aG cowrie honeyguard`, adjust the path in the env file).

## 4. Shipper install (OpenCanary VM and Cowrie VM)
```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin honeyguard
sudo mkdir -p /opt/honeyguard-shipper /etc/honeyguard
sudo cp shipper/shipper.py shipper/parsers.py shipper/requirements.txt /opt/honeyguard-shipper/
sudo python3 -m venv /opt/honeyguard-shipper/venv
sudo /opt/honeyguard-shipper/venv/bin/pip install -r /opt/honeyguard-shipper/requirements.txt
sudo cp shipper/opencanary.env.example /etc/honeyguard/shipper.env   # or cowrie.env.example
sudo nano /etc/honeyguard/shipper.env && sudo chmod 600 /etc/honeyguard/shipper.env
sudo cp shipper/honeyguard-shipper.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now honeyguard-shipper
journalctl -u honeyguard-shipper -f
```
Unit tests (any machine): `cd shipper && pip install pytest && pytest -q`

## 5. Test from Kali
```bash
./kali-vm/gen_http.sh <opencanary-ip> 1      # low activity
./kali-vm/gen_http.sh <opencanary-ip> 100    # high activity
./kali-vm/gen_ssh.sh  <cowrie-ip> 5
```
Verify on Core: `sudo -u postgres psql honeyguard -c "SELECT event_type, count(*) FROM events GROUP BY 1;"`

## Notes
- Field names (OpenCanary `logtype` 3000/3001, `logdata.PATH`, Cowrie `eventid`s) come from the projects' usual
  formats. Validate against real log lines and fix `shipper/parsers.py` if they differ.
- OpenCanary has no explicit HTTP method field; the method is inferred from `logtype`, and POST is only logged
  for login attempts on the skin's form.
- `risk_score` is sent as null for now; the enrichment/risk-score step (weeks 6-7) fills it.
- Events are deduplicated by `event_id` (UUIDv5 of the raw log line), so replaying a log is safe.
