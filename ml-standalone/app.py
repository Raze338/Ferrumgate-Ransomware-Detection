# app.py (fixed)

import os
import re, math
from collections import Counter
import joblib
import pandas as pd
from flask import Flask, request, jsonify, abort  # single import

# ---------------- config ----------------
HIGH_ENTROPY_THRESHOLD = 5.2
INGEST_TOKEN = os.getenv("INGEST_TOKEN", "set-a-strong-random-token").strip()

SENSITIVE_TABLES = {
    "sensitive_data","confidential","payroll","medical_records","files","vault","backups"
}
SENSITIVE_COLUMNS = {
    "info","note","blob","content","secure_id","token","secret",
    "api_key","private_key","key","password","enc_payload"
}

# ---------------- regex ----------------
literal_re  = re.compile(r"'([^']*)'")
WHERE_IN_RE = re.compile(r"\bWHERE\s+.+\bIN\s*\(([^)]*)\)", re.IGNORECASE)
WHERE_RE    = re.compile(r"\bWHERE\b", re.IGNORECASE)
UPDATE_RE   = re.compile(r"^\s*UPDATE\s+([A-Za-z0-9_]+)\s+SET\s+(.*?)(?:\s+WHERE\s+|\s*;|$)",
                         re.IGNORECASE | re.DOTALL)
INSERT_RE   = re.compile(r"^\s*INSERT\s+INTO\s+([A-Za-z0-9_]+)\s*\((.*?)\)\s*VALUES\s*\((.*?)\)",
                         re.IGNORECASE | re.DOTALL)
DELETE_RE   = re.compile(r"^\s*DELETE\s+FROM\s+([A-Za-z0-9_]+)", re.IGNORECASE)

# ---------------- feature helpers ----------------
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    import math
    counts = Counter(s); n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def extract_literals(sql: str):
    return literal_re.findall(sql or "")

def payload_entropy_features(sql: str):
    lits = extract_literals(sql)
    if not lits:
        return dict(num_literals=0, avg_literal_entropy=0.0, max_literal_entropy=0.0,
                    frac_high_entropy_literals=0.0, longest_literal_len=0)
    ents = [shannon_entropy(x) for x in lits]
    high = [e for e in ents if e >= HIGH_ENTROPY_THRESHOLD]
    return dict(
        num_literals=len(lits),
        avg_literal_entropy=sum(ents)/len(ents),
        max_literal_entropy=max(ents),
        frac_high_entropy_literals=len(high)/len(lits),
        longest_literal_len=max(len(x) for x in lits)
    )

def extra_text_features(sql: str):
    lits = extract_literals(sql)
    only_literals = " ".join(lits) if lits else ""
    total = len(only_literals) or 1
    non_alnum = sum(1 for ch in only_literals if not ch.isalnum())
    digits    = sum(1 for ch in only_literals if ch.isdigit())
    upper     = sum(1 for ch in only_literals if ch.isupper())
    return dict(
        ratio_non_alnum_in_literals=non_alnum/total,
        ratio_digits_in_literals=digits/total,
        ratio_upper_in_literals=upper/total
    )

def guess_table_and_columns(sql: str):
    s = sql or ""
    m = UPDATE_RE.search(s)
    if m:
        table = (m.group(1) or "").strip()
        set_part = m.group(2) or ""
        cols = []
        for chunk in set_part.split(","):
            left = chunk.split("=", 1)[0].strip()
            if left: cols.append(left)
        return table, cols
    m = INSERT_RE.search(s)
    if m:
        table = (m.group(1) or "").strip()
        cols = [c.strip() for c in (m.group(2) or "").split(",") if c.strip()]
        return table, cols
    m = DELETE_RE.search(s)
    if m:
        return (m.group(1) or "").strip(), []
    m = re.search(r"\bFROM\s+([A-Za-z0-9_]+)", s, re.IGNORECASE)
    if m:
        return (m.group(1) or "").strip(), []
    return "", []

def structural_flags(sql: str, table: str, columns):
    columns = columns or []
    in_m = WHERE_IN_RE.search(sql or ""); num_ids_in_list = 0
    if in_m:
        items = [x.strip() for x in in_m.group(1).split(",") if x.strip()]
        num_ids_in_list = len(items)
    has_where = bool(WHERE_RE.search(sql or ""))
    missing_where = 0 if has_where else 1
    sensitive_table_match = 1 if table and table.lower() in SENSITIVE_TABLES else 0
    sensitive_col_match   = 1 if any((c or "").lower() in SENSITIVE_COLUMNS for c in columns) else 0
    lits = extract_literals(sql)
    same_literal_reuse = 1 if (len(lits) >= 2 and len(set(lits)) < len(lits)) else 0
    return dict(
        num_ids_in_list=num_ids_in_list,
        missing_where=missing_where,
        sensitive_table_match=sensitive_table_match,
        sensitive_col_match=sensitive_col_match,
        same_literal_reuse=same_literal_reuse
    )

def _auth_ok(req) -> bool:
    hdr = req.headers.get("Authorization", "")
    return (not INGEST_TOKEN) or hdr == f"Bearer {INGEST_TOKEN}"

# ---------------- model ----------------
app = Flask(__name__)
bundle = joblib.load("entropy_rf_model_bundle.pkl11")
model = bundle["model"]
FEATURE_COLUMNS = bundle["feature_cols"]
THRESH = float(os.getenv("THRESH_OVERRIDE", bundle.get("threshold", 0.387)))

# ---------------- scoring core ----------------
def build_features_from_sql(sql: str):
    qtype = (sql.split()[0] if (sql or "").strip() else "").upper()
    feat = {
        "entropy": shannon_entropy(sql),
        "query_length": len(sql or ""),
        "num_tokens": len((sql or "").split())
    }
    feat |= payload_entropy_features(sql)
    feat |= extra_text_features(sql)
    table, cols = guess_table_and_columns(sql)
    feat |= structural_flags(sql, table, cols)
    one_hot = {c: 0 for c in FEATURE_COLUMNS if c.startswith("query_type_")}
    key = f"query_type_{qtype}"
    if key in one_hot: one_hot[key] = 1
    feat |= one_hot
    for col in FEATURE_COLUMNS:
        feat.setdefault(col, 0)
    return feat, table, cols

def score_sql(sql: str, thr: float | None = None):
    thr = THRESH if thr is None else float(thr)
    features, table, cols = build_features_from_sql(sql)
    df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
    prob = float(model.predict_proba(df)[0][1])
    pred = int(prob >= thr)
    return {
        "prediction": pred,
        "confidence": round(prob, 4),
        "threshold": thr,
        "features_used": features,
        "table_guess": table,
        "columns_guess": cols
    }

def get_sql_from_event(evt: dict) -> str:
    if not isinstance(evt, dict): return ""
    for k in ("sql", "query", "message", "stmt", "statement"):
        v = evt.get(k)
        if isinstance(v, str) and v.strip():
            return v
    return ""

# ---------------- routes ----------------
@app.route("/", methods=["GET"])
def home():
    return "Ransomware ML API. POST /predict (features), /predict_sql (raw SQL), /ingest (events), /ingest_sql_batch."

@app.route("/health", methods=["GET"])
def health():
    try:
        _ = model.n_features_in_
        return jsonify({"status": "ok"})
    except Exception as e:
        return jsonify({"status": "bad", "error": str(e)}), 500

@app.route("/meta", methods=["GET"])
def meta():
    return jsonify({
        "feature_columns": FEATURE_COLUMNS,
        "threshold_default": THRESH,
        "high_entropy_threshold": HIGH_ENTROPY_THRESHOLD,
        "sensitive_tables": sorted(SENSITIVE_TABLES),
        "sensitive_columns": sorted(SENSITIVE_COLUMNS),
    })

@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Missing JSON"}), 400
    for col in FEATURE_COLUMNS:
        data.setdefault(col, 0)
    for k in ("entropy","query_length","num_tokens"):
        if k in data:
            try: data[k] = float(data[k])
            except: return jsonify({"error": f"Field '{k}' must be numeric"}), 400
    for k in [c for c in FEATURE_COLUMNS if c.startswith("query_type_")]:
        if k in data: data[k] = 1 if str(data[k]) in ("1","true","True") else 0
    df = pd.DataFrame([data], columns=FEATURE_COLUMNS)
    prob = float(model.predict_proba(df)[0][1])
    thr  = float(data.get("threshold_override", THRESH))
    return jsonify({"prediction": int(prob >= thr), "confidence": round(prob,4), "threshold": thr})

@app.route("/predict_sql", methods=["POST"])
def predict_sql():
    body = request.get_json()
    if not body or "query" not in body:
        return jsonify({"error": "Provide JSON with a 'query' field"}), 400
    return jsonify(score_sql(body["query"], body.get("threshold_override")))

@app.route("/ingest", methods=["POST"])
def ingest():
    if not _auth_ok(request):
        return jsonify({"error":"unauthorized"}), 401
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error":"Missing or invalid JSON"}), 400

    if isinstance(payload, dict):
        sql = get_sql_from_event(payload)
        if not sql:
            return jsonify({"action":"skip","reason":"no_sql_found"})
        res = score_sql(sql, payload.get("threshold_override"))
        return jsonify({"input":{"sql":sql}, "result":res,
                        "action":"block" if res["prediction"]==1 else "allow"})

    if isinstance(payload, list):
        out=[]
        for item in payload:
            if not isinstance(item, dict):
                out.append({"action":"skip","reason":"not_an_object"}); continue
            sql = get_sql_from_event(item)
            if not sql:
                out.append({"action":"skip","reason":"no_sql_found"}); continue
            res = score_sql(sql, item.get("threshold_override"))
            res.update({k:item.get(k) for k in ("logid","client_ip","dest_ip","dest_port")})
            out.append({"input":{"sql":sql}, "result":res,
                        "action":"block" if res["prediction"]==1 else "allow"})
        return jsonify({"results": out})

    return jsonify({"error":"Unsupported JSON type; send object or array"}), 400

@app.route("/ingest_sql_batch", methods=["POST"])
def ingest_sql_batch():
    if not _auth_ok(request):
        return jsonify({"error": "unauthorized"}), 401
    items = request.get_json(silent=True)
    if not isinstance(items, list):
        return jsonify({"error": "expected a JSON list"}), 400

    out=[]
    for obj in items:
        sql = (obj or {}).get("sql") or (obj or {}).get("query")
        if not sql:
            out.append({"error":"missing sql/query"}); continue
        res = score_sql(sql, obj.get("threshold_override"))  # <— FIX: use score_sql
        res["logid"] = obj.get("logid")
        res["client_ip"] = obj.get("client_ip")
        res["dest_ip"] = obj.get("dest_ip")
        res["dest_port"] = obj.get("dest_port")
        out.append(res)
    return jsonify(out)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
