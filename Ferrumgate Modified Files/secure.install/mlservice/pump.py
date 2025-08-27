import os, re, time, json, signal, sys, requests, threading, subprocess
from collections import defaultdict, deque

# -------- env --------
LOG_PATH       = os.getenv("LOG_PATH", "/logs/general.log")
DEST_URL       = os.getenv("DEST_URL", "").strip()
INGEST_TOKEN   = os.getenv("INGEST_TOKEN", "").strip()
BATCH_SIZE     = int(os.getenv("BATCH_SIZE", "50"))
FLUSH_SECS     = float(os.getenv("FLUSH_SECS", "2.0"))
FG_GATEWAY_ID  = os.getenv("FG_GATEWAY_ID", "").strip()
FG_CLI         = os.getenv("FG_CLI", "/usr/local/bin/ferrumgate").strip()
DEST_IP        = os.getenv("DEST_IP", "172.28.28.2").strip()
DEST_PORT      = int(os.getenv("DEST_PORT", "3306"))
STOP_COOLDOWN  = float(os.getenv("STOP_COOLDOWN", "60"))

DOCKER_BIN          = os.getenv("DOCKER_BIN", "/usr/bin/docker").strip()
COMPOSE_PROJECT_TPL = "fg-{gwid}"  # FerrumGate uses this compose project name

# MySQL general log format: "<ts> <id> <Command> <Argument...>"
LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(\d+)\s+(\w+)\s+(.*)$")

ctx = defaultdict(lambda: ("", ""))
batch = deque()
last_flush = time.time()
last_stop_ts = 0.0
stop_event = threading.Event()

# ------------ helpers ------------
def _run(cmd, quiet=False):
    try:
        if not quiet:
            print(f"[cmd] {' '.join(cmd)}")
        p = subprocess.run(cmd, capture_output=True, text=True)
        if not quiet:
            if p.stdout.strip():
                print(p.stdout.strip())
            if p.stderr.strip():
                print(p.stderr.strip())
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        if not quiet:
            print(f"[cmd] failed: {e}")
        return 99, "", str(e)

def _containers_by_project(gwid):
    """Return container IDs by compose project label (most precise)."""
    project = COMPOSE_PROJECT_TPL.format(gwid=gwid)
    rc, out, _ = _run([DOCKER_BIN, "ps", "-q", "--filter",
                       f"label=com.docker.compose.project={project}"], quiet=True)
    if rc != 0:
        return []
    return [i for i in out.splitlines() if i]

def _verify_down(gwid):
    return len(_containers_by_project(gwid)) == 0

def _hard_kill(gwid):
    ids = _containers_by_project(gwid)
    if not ids:
        return True
    ok = True
    for cid in ids:
        rc, _, _ = _run([DOCKER_BIN, "rm", "-f", cid], quiet=True)
        ok = ok and (rc == 0)
    return ok and _verify_down(gwid)

def stop_gateway_now(gwid):
    """Clean, minimal stop: try ferrumgate once; if still up, hard kill by project label."""
    # Friendly try
    if FG_CLI:
        _run([FG_CLI, "--stop-gateway", gwid], quiet=False)
        time.sleep(1.0)
        if _verify_down(gwid):
            print(f"[pump] gateway {gwid} is DOWN (via CLI)")
            return True

    # Hard kill (the path that worked for you)
    print(f"[pump] hard-killing gateway containers for {gwid} …")
    ok = _hard_kill(gwid)
    print(f"[pump] verification: gateway {gwid} is {'DOWN' if ok else 'STILL UP'}")
    return ok

# ------------ ingest / tail logic ------------
def parse_connect(rest: str):
    client, db = "", ""
    if " on " in rest:
        left, right = rest.split(" on ", 1)
        client = left.strip()
        db = right.split()[0].strip() if right else ""
    else:
        client = rest.strip()
    return client, db

def stop_gateway_if_needed(results):
    global last_stop_ts
    if not results or not FG_GATEWAY_ID:
        return

    def flagged(item):
        return (
            isinstance(item, dict) and
            (item.get("prediction") == 1 or
             (isinstance(item.get("result"), dict) and item["result"].get("prediction") == 1))
        )

    if any(flagged(x) for x in results):
        now = time.time()
        if now - last_stop_ts < STOP_COOLDOWN:
            print("[pump] block detected (cooldown active), skip stop")
            return
        print(f"[pump] BLOCK: stopping gateway {FG_GATEWAY_ID} …")
        down = stop_gateway_now(FG_GATEWAY_ID)
        last_stop_ts = now
        print(f"[pump] stop result: {'SUCCESS' if down else 'FAILED'}")

def post_batch(backoff=1.5):
    global last_flush
    if not DEST_URL or not batch:
        return
    items = list(batch); batch.clear()

    headers = {"Content-Type": "application/json"}
    if INGEST_TOKEN:
        headers["Authorization"] = f"Bearer {INGEST_TOKEN}"

    try:
        resp = requests.post(DEST_URL, headers=headers, data=json.dumps(items), timeout=10)
        print(f"[pump] POST {len(items)} -> {resp.status_code}")
        if resp.ok:
            try:
                data = resp.json()
                results = data if isinstance(data, list) else data.get("results")
                stop_gateway_if_needed(results)
            except Exception as je:
                print(f"[pump] resp parse error: {je}")
        else:
            for it in reversed(items): batch.appendleft(it)
            time.sleep(min(5, backoff))
    except Exception as e:
        print(f"[pump] POST error: {e}")
        for it in reversed(items): batch.appendleft(it)
        time.sleep(min(5, backoff))
    last_flush = time.time()

def flusher():
    while not stop_event.is_set():
        time.sleep(0.5)
        if (time.time() - last_flush) >= FLUSH_SECS or len(batch) >= BATCH_SIZE:
            post_batch()
    post_batch()

def tail():
    with open(LOG_PATH, "r", errors="ignore") as f:
        f.seek(0, 2)  # start at EOF
        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.1); continue
            m = LINE_RE.match(line.strip())
            if not m:
                continue
            ts, thread_id, cmd, rest = m.groups()
            cmd_low = (cmd or "").lower()
            if cmd_low == "connect":
                ctx[thread_id] = parse_connect(rest)
            elif cmd_low == "query":
                client, db = ctx.get(thread_id, ("", ""))
                client_ip = client.split("@", 1)[-1].split()[0] if "@" in client else ""
                evt = {
                    "sql": rest,
                    "client_ip": client_ip,
                    "dest_ip": DEST_IP,
                    "dest_port": DEST_PORT,
                    "logid": f"{thread_id}-{ts}",
                    "ts": ts,
                }
                batch.append(evt)
                if len(batch) >= BATCH_SIZE:
                    post_batch()

def _shutdown(signum, frame):
    print(f"[pump] signal {signum}, shutting down…")
    stop_event.set()

def main():
    if not os.path.exists(LOG_PATH):
        print(f"[pump] ERROR: log path not found: {LOG_PATH}"); sys.exit(1)
    if not DEST_URL:
        print("[pump] ERROR: DEST_URL is not set"); sys.exit(1)

    print(f"[pump] live tail: {LOG_PATH} -> {DEST_URL}  (gateway={FG_GATEWAY_ID}, cli={FG_CLI})")
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    t = threading.Thread(target=flusher, daemon=True); t.start()
    try:
        tail()
    finally:
        stop_event.set()
        t.join(timeout=3)
        post_batch()
        print("[pump] stopped")

if __name__ == "__main__":
    main()
