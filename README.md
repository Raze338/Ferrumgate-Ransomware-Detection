# Real-Time Ransomware Detection in FerrumGate with ML Integration

This project demonstrates how to extend **FerrumGate Zero Trust Network Access (ZTNA)** with a machine-learning (ML) service to detect and block ransomware-like SQL activity in real time.

The system integrates:
- A synthetic SQL dataset and ML model trained to classify ransomware-like queries.
- A **custom `mlservice` container** tailing MySQL logs, sending queries to the ML API, and **blocking FerrumGate gateways** when malicious behavior is detected.
- Modified FerrumGate configuration files for seamless integration.

---

## Prerequisites

1. **Host VM (FerrumGate Server)**  
   - Install FerrumGate by following the official [FerrumGate installation guide](https://ferrumgate.com/docs/getting-started/).  
   - Set up your user account, networks, services, and gateways as described in their docs.  
   - Ensure Docker and Docker Compose are installed.

2. **Client VM**  
   - Install the FerrumGate Client.  
   - You will use this to connect to the Host VM and test SQL service access.

3. **Database**  
   - Deploy a MySQL/MariaDB instance inside the **Host VM**.  
   - Enable the **general query log** and bind it to a file (e.g. `/var/log/mysql/general.log`), since the ML service tails this log.

---

## Repository Structure

## Setup Instructions

### 1. Install FerrumGate (Host VM)
Follow the official guide to bring up FerrumGate and verify it is running:
```bash
ferrumgate --status
```

# Once working, replace/add the files from this repo:

Copy ferrumgate/base.yaml into /etc/ferrumgate/base.yaml.

Copy the mlservice/ folder into /etc/ferrumgate/mlservice/.

### 2. Configure the Database
On the Host VM, install MySQL/MariaDB and enable the general log:
```bash
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/general.log';
```
Ensure the FerrumGate host has a service pointing to the DB’s internal IP (e.g. 172.28.28.2:3306).

### 3. Ngrok Deployment for ML API

#### 1. Install Ngrok

On your **local machine** (or wherever the ML API is running):
```bash
# Linux / Mac
curl -s https://ngrok-agent.s3.amazonaws.com/ngrok.asc | sudo tee /etc/apt/trusted.gpg.d/ngrok.asc >/dev/null
echo "deb https://ngrok-agent.s3.amazonaws.com buster main" | sudo tee /etc/apt/sources.list.d/ngrok.list
sudo apt update && sudo apt install ngrok
```
#### Windows / Mac alternative: download installer from https://ngrok.com/download

## Authenticate Ngrok with your account:
```bash
ngrok config add-authtoken <YOUR_NGROK_AUTHTOKEN>
```

#### 2. Run Ngrok

Download the app.py file from -> /Model Development Files/ml-standalone and run it. 

Expose the local ML service (usually Flask/FastAPI running on port 5000):
```bash
ngrok http 5000
```

Ngrok will show a forwarding URL, e.g.:

```bash
Forwarding                    https://bbdb863cf9bc.ngrok-free.app -> http://localhost:5000
```
This HTTPS URL is what you’ll give to FerrumGate.

#### 3. Update FerrumGate Configuration

On the Host VM:
- Edit /etc/ferrumgate/base.yaml (and /secure.install/docker.base.yaml)
- Replace the placeholder under DEST_URL with the new Ngrok URL:

```bash
environment:
  DEST_URL: "https://bbdb863cf9bc.ngrok-free.app/ingest_sql_batch"
```

### 4. Rebuild FerrumGate with MLService
Rebuild and bring up the modified stack:
```bash
cd /etc/ferrumgate
docker compose -f base.yaml up -d --build mlservice
```

Check logs:

```bash
docker logs -f ferrumgate-mlservice-1
```
You should see the log tailing and posting batches to the ML API.

### 5. Connect Client VM
On the client VM:

1. Install FerrumGate Client.
2. Connect to the Host VM using its public IP and your configured gateway.
3. Verify access to the service IP (e.g. 172.28.28.2:3306) using:

```bash
mysql -h 172.28.28.2 -u <user> -p
```

## Testing Ransomware Blocking

### 1. Open the mlservice logs on the host:
```bash
docker logs -f ferrumgate-mlservice-1
```

### 2. From the Client VM, run a benign SQL query (should pass normally):
```bash
mysql -h 172.28.28.2 -u fguser -p -D fg_test -e "SELECT * FROM vault;"
```

### 3. Now simulate a ransomware-like query (large random payload update):
```bash
mysql -h 172.28.28.2 -u fguser -p -D fg_test -e \
"UPDATE vault SET enc_payload='$(head -c 900 /dev/urandom | base64 | tr -d '\n' | head -c 600)' WHERE id IN (1,2,3);"
```

### 4. Watch the logs — the ML model should classify the query as malicious and trigger:
```bash
[pump] BLOCK condition met. Stopping gateway ds2kybrtdx20dquq ...
[pump] verification: gateway ds2kybrtdx20dquq is DOWN
```
At this point, the client tunnel disconnects, proving real-time detection + containment.

## Notes

- Every time you stop and restart Ngrok, the forwarding URL changes. You must update it in base.yaml and rebuild the ML service before detection will work again.
- For production use, consider a static Ngrok domain (paid feature) or reverse proxy (e.g., Nginx) to avoid constant updates.

Rebuild the ML service afterward:
```bash
docker compose -f base.yaml up -d --build mlservice
```
- Updating Code:
Edit pump.py or other files under mlservice/, then rebuild.

- MySQL Logs:
Ensure /var/log/mysql/general.log exists and is readable inside the container (volume mapping in base.yaml handles this).

## Summary
This project extends FerrumGate ZTNA with behavioral analytics and ML-driven containment, showing how ransomware-like SQL behavior can be detected and automatically mitigated in real-time within Zero Trust architectures.