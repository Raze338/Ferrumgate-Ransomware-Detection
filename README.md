# ERDCF: Real-Time Ransomware Detection and Containment for SQL Databases in Zero Trust

ERDCF extends **FerrumGate Zero Trust Network Access (ZTNA)** with a machine-learning service that detects ransomware-like SQL activity in real time and automatically contains it by terminating the attacker's session at the gateway. It was built as my MSc Cyber Security dissertation.

## Results

| Metric | Value |
| --- | --- |
| Detection accuracy | 98.2% |
| ROC-AUC | 0.987 |
| F1 (5-fold cross-validation) | 0.9702 (±0.0028) |
| Recognition | Graded Distinction; selected by UWE as an exemplar project for library inclusion |

**Tech stack:** Python, scikit-learn (Random Forest), FastAPI, Docker, MySQL, FerrumGate ZTNA, Faker.

## Architecture

![ERDCF architecture](docs/architecture.png)

*Queries from the Client VM travel through the FerrumGate tunnel to the MySQL service. The ML service tails the query logs, sends features to the model, and on a high-confidence ransomware detection issues a block decision back to FerrumGate, terminating the session in real time.*

## How it works

Zero Trust does a strong job of controlling who gets access, but it does not inspect what an authenticated user does once inside. Ransomware that abuses a valid session can therefore encrypt data without ever tripping an access control. ERDCF closes that gap by watching behaviour rather than identity.

For every SQL query, the system extracts entropy-based and structural features: Shannon entropy of literals, query length and token counts, literal composition ratios, and structural flags such as missing WHERE clauses, bulk updates on sensitive tables, and one-hot encoded query types. These feed a Random Forest classifier (300 trees, maximum depth 18) trained on a balanced synthetic dataset of 24,000 queries generated with the Faker library, using GroupShuffleSplit to prevent data leakage between training and test sets. The most influential feature was whether the query touched a sensitive table.

The trained model is served as a FastAPI microservice. In deployment, a forwarder (`pump.py`) running in the `mlservice` container tails the MySQL general log and posts query batches to the model. When a query is classified as ransomware-like with high confidence, the service instructs FerrumGate to stop the user's gateway, which drops the session immediately.

## Demo

![Real-time block](docs/demo.png)

*A ransomware-like query is classified as malicious, the gateway is stopped, and the client tunnel disconnects, proving real-time detection and containment.*

## The system integrates

- A synthetic SQL dataset and an ML model trained to classify ransomware-like queries.
- A custom `mlservice` container that tails MySQL logs, sends queries to the ML API, and blocks FerrumGate gateways when malicious behaviour is detected.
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
   - Deploy a MySQL/MariaDB instance inside the Host VM.
   - Enable the general query log and bind it to a file (e.g. `/var/log/mysql/general.log`), since the ML service tails this log.

---

## Setup

### 1. Install FerrumGate (Host VM)

Follow the official guide to bring up FerrumGate and verify it is running:

```bash
ferrumgate --status
```

Once working, replace or add the files from this repo:

- Copy `ferrumgate/base.yaml` into `/etc/ferrumgate/base.yaml`.
- Copy the `mlservice/` folder into `/etc/ferrumgate/mlservice/`.

### 2. Configure the database

On the Host VM, install MySQL/MariaDB and enable the general log:

```sql
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/general.log';
```

Ensure the FerrumGate host has a service pointing to the database's internal IP (e.g. `172.28.28.2:3306`).

### 3. Ngrok deployment for the ML API

**Install Ngrok** on the machine running the ML API:

```bash
curl -s https://ngrok-agent.s3.amazonaws.com/ngrok.asc | sudo tee /etc/apt/trusted.gpg.d/ngrok.asc >/dev/null
echo "deb https://ngrok-agent.s3.amazonaws.com buster main" | sudo tee /etc/apt/sources.list.d/ngrok.list
sudo apt update && sudo apt install ngrok
```

On Windows or Mac, you can download the installer from https://ngrok.com/download.

**Authenticate Ngrok** with your account:

```bash
ngrok config add-authtoken <YOUR_NGROK_AUTHTOKEN>
```

**Run the ML service.** Download `app.py` from `/Model Development Files/ml-standalone` and run it, then expose the local ML service (Flask/FastAPI on port 5000):

```bash
ngrok http 5000
```

Ngrok will show a forwarding URL, for example:

Forwarding https://bbdb863cf9bc.ngrok-free.app -> http://localhost:5000


This HTTPS URL is what you give to FerrumGate.

**Update the FerrumGate configuration.** On the Host VM, edit `/etc/ferrumgate/base.yaml` (and `/secure.install/docker.base.yaml`) and replace the placeholder under `DEST_URL` with the new Ngrok URL:

```yaml
environment:
  DEST_URL: "https://bbdb863cf9bc.ngrok-free.app/ingest_sql_batch"
```

### 4. Rebuild FerrumGate with the ML service

```bash
cd /etc/ferrumgate
docker compose -f base.yaml up -d --build mlservice
```

Check the logs:

```bash
docker logs -f ferrumgate-mlservice-1
```

You should see the log tailing and posting batches to the ML API.

### 5. Connect the Client VM

1. Install the FerrumGate Client.
2. Connect to the Host VM using its public IP and your configured gateway.
3. Verify access to the service IP (e.g. `172.28.28.2:3306`):

```bash
mysql -h 172.28.28.2 -u <user> -p
```

## Testing ransomware blocking

Open the ML service logs on the host:

```bash
docker logs -f ferrumgate-mlservice-1
```

From the Client VM, run a benign query (should pass normally):

```bash
mysql -h 172.28.28.2 -u fguser -p -D fg_test -e "SELECT * FROM vault;"
```

Now simulate a ransomware-like query (a large random payload update):

```bash
mysql -h 172.28.28.2 -u fguser -p -D fg_test -e \
"UPDATE vault SET enc_payload='$(head -c 900 /dev/urandom | base64 | tr -d '\n' | head -c 600)' WHERE id IN (1,2,3);"
```

Watch the logs. The model should classify the query as malicious and trigger a block:

[pump] BLOCK condition met. Stopping gateway ds2kybrtdx20dquq ...
[pump] verification: gateway ds2kybrtdx20dquq is DOWN


At this point the client tunnel disconnects, proving real-time detection and containment.

## Limitations and future work

- The model is strong against high-entropy encryption behaviour but weaker against quiet, low-entropy destructive deletes, which is the first area to improve.
- Training used a synthetic dataset; validation against real production SQL logs is a necessary next step.
- Support is currently MySQL-only; extending to PostgreSQL, Oracle and NoSQL would broaden applicability.
- The system has not yet been tested against adversarial evasion such as query obfuscation.
- A natural next step is integration with SIEM and SOAR platforms so the detection feeds a wider security operations workflow.

## Notes

- Every time you stop and restart Ngrok, the forwarding URL changes. Update it in `base.yaml` and rebuild the ML service before detection will work again. For production, consider a static Ngrok domain or a reverse proxy such as Nginx.
- After editing `pump.py` or other files under `mlservice/`, rebuild:

```bash
docker compose -f base.yaml up -d --build mlservice
```

- Ensure `/var/log/mysql/general.log` exists and is readable inside the container (volume mapping in `base.yaml` handles this).

## Summary

ERDCF extends FerrumGate ZTNA with behavioural analytics and ML-driven containment, showing how ransomware-like SQL behaviour can be detected and automatically mitigated in real time within a Zero Trust architecture.
