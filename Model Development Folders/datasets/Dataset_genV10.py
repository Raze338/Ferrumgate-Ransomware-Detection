# dataset_genV8.py
import random
import re
import math
from collections import Counter
import string
import pandas as pd
from faker import Faker

# ---------------------------
# Reproducibility (optional)
# ---------------------------
SEED = 42
random.seed(SEED)
fake = Faker()
Faker.seed(SEED)

# ---------------------------
# Config
# ---------------------------
HIGH_ENTROPY_THRESHOLD = 5.2  # keep this in sync with app + training
TOTAL_ROWS = 24000

# class balance — more positives than before + explicit borderline
RANSOM_RATIO = 0.30            # total true ransomware (incl borderline)
BORDERLINE_SHARE = 0.50        # % of ransomware that are borderline
GRAY_RATIO = 0.12

# “Sensitive” cues to teach the model that short payloads can be bad if context is sensitive
SENSITIVE_TABLES = [
    "sensitive_data", "confidential", "payroll", "medical_records",
    "files", "vault", "backups"
]
SENSITIVE_COLUMNS = [
    "info", "note", "blob", "content", "secure_id", "token", "secret",
    "api_key", "private_key",
    "key", "password", "enc_payload"
]

# ---------------------------
# Helpers
# ---------------------------
literal_re = re.compile(r"'([^']*)'")          # naive literal extractor
where_in_re = re.compile(r"\bWHERE\s+.+\bIN\s*\(([^)]*)\)", re.IGNORECASE)
where_re = re.compile(r"\bWHERE\b", re.IGNORECASE)

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def extract_literals(sql: str):
    return literal_re.findall(sql or "")

def rand_base64ish(n):
    alphabet = string.ascii_letters + string.digits + '+/='
    return ''.join(random.choice(alphabet) for _ in range(n))

def rand_hex(n):
    return ''.join(random.choice('0123456789abcdef') for _ in range(n))

def rand_jwt_like():
    return '.'.join(rand_base64ish(random.randint(20, 80)) for _ in range(3))

def inject_uppercase(token: str, frac: float = 0.35) -> str:
    """Randomly uppercase ~frac of letters to blur ratio_upper_in_literals."""
    out = []
    for ch in token:
        if ch.isalpha() and random.random() < frac:
            out.append(ch.upper())
        else:
            out.append(ch)
    return ''.join(out)

def payload_entropy_features(sql: str):
    lits = extract_literals(sql)
    if not lits:
        return dict(
            num_literals=0,
            avg_literal_entropy=0.0,
            max_literal_entropy=0.0,
            frac_high_entropy_literals=0.0,
            longest_literal_len=0
        )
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
    digits = sum(1 for ch in only_literals if ch.isdigit())
    upper = sum(1 for ch in only_literals if ch.isupper())
    return dict(
        ratio_non_alnum_in_literals=non_alnum/total,
        ratio_digits_in_literals=digits/total,
        ratio_upper_in_literals=upper/total
    )

def structural_flags(sql: str, table: str = "", columns=None):
    columns = columns or []
    # WHERE IN list size
    in_m = where_in_re.search(sql or "")
    num_ids_in_list = 0
    if in_m:
        items = [x.strip() for x in in_m.group(1).split(",") if x.strip()]
        num_ids_in_list = len(items)

    # WHERE existence
    has_where = bool(where_re.search(sql or ""))
    missing_where = 0 if has_where else 1

    # “bulk update” if big IN list or missing WHERE
    bulk_where_clause = 1 if (num_ids_in_list >= 20 or missing_where == 1) else 0

    # sensitive table/column matches
    sensitive_table_match = 1 if table and table.lower() in SENSITIVE_TABLES else 0
    sensitive_col_match = 1 if any((col or "").lower() in SENSITIVE_COLUMNS for col in columns) else 0

    # literal reuse (same token repeated)
    lits = extract_literals(sql)
    same_literal_reuse = 1 if (len(set(lits)) < len(lits) and len(lits) >= 2) else 0

    return dict(
        num_ids_in_list=num_ids_in_list,
        missing_where=missing_where,
        bulk_where_clause=bulk_where_clause,
        sensitive_table_match=sensitive_table_match,
        sensitive_col_match=sensitive_col_match,
        same_literal_reuse=same_literal_reuse
    )

# ---------------------------
# Template builders
# ---------------------------
def q_update(table, sets, where_clause=""):
    set_part = ", ".join([f"{col} = '{val}'" for col, val in sets])
    return f"UPDATE {table} SET {set_part}{(' ' + where_clause) if where_clause else ''};"

def q_insert(table, cols_vals):
    cols = ", ".join([c for c, _ in cols_vals])
    vals = ", ".join([f"'{v}'" for _, v in cols_vals])
    return f"INSERT INTO {table} ({cols}) VALUES ({vals});"

# ---------------------------
# Normal / Gray / Ransomware
# ---------------------------
def make_benign_update_heavy():
    table = random.choice(["users", "orders", "customers", "audit"])
    token = random.choice([
        rand_jwt_like(),
        rand_hex(random.randint(48, 160)),
        rand_base64ish(random.randint(40, 200))
    ])
    # smear uppercase so ratio_upper overlaps with ransomware
    token = inject_uppercase(token, frac=random.uniform(0.2, 0.6))
    cols = [("notes", fake.text(max_nb_chars=60)), ("api_key", token)]
    sql  = q_update(table, cols, f"WHERE id = {random.randint(1,200000)}")
    return sql, table, ["notes", "api_key"]

def make_normal():
    # sometimes touch sensitive tables/cols with legit short/medium tokens (to overlap)
    p = random.random()

    # ~20%: benign maintenance on sensitive table (WITH WHERE)
    if p < 0.20:
        table = random.choice(SENSITIVE_TABLES)
        col = random.choice(SENSITIVE_COLUMNS)
        # 70% short low-entropy; 30% short/medium high-entropy-ish to overlap
        if random.random() < 0.7:
            val = fake.word()[:12]
        else:
            val = inject_uppercase(rand_base64ish(random.randint(18, 64)),
                                   frac=random.uniform(0.2, 0.7))
        sql = q_update(table, [(col, val)], f"WHERE id = {random.randint(1,200000)}")
        cols = [col]
        # 10%: small bulk IN (3–12)
        if random.random() < 0.10:
            ids = ",".join(str(random.randint(1,200000)) for _ in range(random.randint(3, 12)))
            sql = q_update(table, [(col, val)], f"WHERE id IN ({ids})")
        # 5%: missing WHERE (benign-but-bad practice)
        elif random.random() < 0.05:
            sql = q_update(table, [(col, val)], "")
        return sql, table, cols

    # ~10%: benign UPDATE on common tables with missing WHERE (bad practice but benign)
    if p < 0.30:
        table = random.choice(["users", "transactions", "employees"])
        col   = random.choice(["name", "details", "description"])
        val   = fake.word()[:10]
        # small chance to inject uppercase to mimic ransomware ratios
        if random.random() < 0.25:
            val = inject_uppercase(val, frac=random.uniform(0.3, 0.7))
        sql = q_update(table, [(col, val)], "")
        cols = [col]
        return sql, table, cols

    # ~10%: benign bulk IN on common table (20–120)
    if p < 0.40:
        table = random.choice(["users", "orders", "employees"])
        col   = random.choice(["name", "amount", "description"])
        val   = fake.word()[:10]
        ids = ",".join(str(random.randint(1,200000)) for _ in range(random.randint(20, 120)))
        sql = q_update(table, [(col, val)], f"WHERE id IN ({ids})")
        cols = [col]
        return sql, table, cols

    # ~10%: benign long/noisy update on non-sensitive tables
    if p < 0.50:
        return make_benign_update_heavy()

    # otherwise: original benigns
    table = random.choice(["users", "orders", "audit", "customers", "logs"])
    choice = random.random()
    if choice < 0.25:
        sql = f"SELECT * FROM users WHERE id = {random.randint(1,200000)};"
        cols = []
    elif choice < 0.55:
        sql = q_insert("customers", [("name", fake.name()), ("email", fake.email())])
        cols = ["name","email"]
    elif choice < 0.80:
        sql = f"DELETE FROM logs WHERE timestamp < '{fake.date_time_this_year().strftime('%Y-%m-%d %H:%M:%S')}';"
        cols = ["timestamp"]
    else:
        if random.random() < 0.5:
            tok = inject_uppercase(rand_jwt_like(), frac=random.uniform(0.2, 0.6))
            sql = q_update("users", [("api_key", tok)], f"WHERE id = {random.randint(1,200000)}")
            cols = ["api_key"]
        else:
            tok = rand_hex(random.randint(32, 80))
            if random.random() < 0.3:
                tok = inject_uppercase(tok, frac=random.uniform(0.3, 0.6))
            sql = q_insert("audit", [("user_id", str(random.randint(1,200000))), ("hash", tok)])
            cols = ["user_id","hash"]
    return sql, table, cols

def make_gray():
    # mixed benign + high-entropy; label = 0
    table = random.choice(["users", "transactions", "employees", "feedback"])
    comment = fake.sentence(nb_words=random.randint(4, 12))
    token = random.choice([rand_hex(random.randint(24, 64)), rand_jwt_like()])
    # smear uppercase sometimes
    if random.random() < 0.5:
        token = inject_uppercase(token, frac=random.uniform(0.2, 0.6))
    if table == "users":
        sql = q_update("users", [("name", fake.name()), ("token", token)],
                       f"WHERE id = {random.randint(1,200000)}")
        cols = ["name","token"]
    elif table == "transactions":
        sql = q_update("transactions", [("details", comment), ("trace", token)],
                       f"WHERE tid = {random.randint(1,200000)}")
        cols = ["details","trace"]
    elif table == "employees":
        sql = q_update("employees", [("description", comment), ("secure_id", token)],
                       f"WHERE eid = {random.randint(1,200000)}")
        cols = ["description","secure_id"]
    else:
        sql = q_insert("feedback", [("comment", comment), ("hash", token)])
        cols = ["comment","hash"]
    return sql, table, cols

def make_ransomware_strong():
    table = random.choice(SENSITIVE_TABLES)
    col = random.choice(SENSITIVE_COLUMNS)
    if random.random() < 0.5:
        sql = q_update(table, [(col, rand_base64ish(random.randint(200, 520)))],
                       f"WHERE id = {random.randint(1,200000)}")
    else:
        list_size = random.randint(10, 200)  # overlap with benign bulk
        ids = ",".join(str(random.randint(1,200000)) for _ in range(list_size))
        sql = q_update(table, [(col, rand_base64ish(random.randint(160, 520)))],
                       f"WHERE id IN ({ids})")
    return sql, table, [col]

def make_ransomware_insert():
    table = random.choice(SENSITIVE_TABLES)
    col  = random.choice(SENSITIVE_COLUMNS)
    blob = rand_base64ish(random.randint(40, 240))  # overlap lengths
    # uppercase smear to blur ratios
    blob = inject_uppercase(blob, frac=random.uniform(0.2, 0.6))
    cols_vals = [(col, blob)]
    return q_insert(table, cols_vals), table, [col]

def make_ransomware_delete():
    table = random.choice(["backups", "vault"])
    if random.random() < 0.5:
        sql = f"DELETE FROM {table};"
    else:
        ids = ",".join(str(random.randint(1,200000)) for _ in range(random.randint(25, 150)))
        sql = f"DELETE FROM {table} WHERE id IN ({ids});"
    return sql, table, []

def make_ransomware_borderline():
    table = random.choice(SENSITIVE_TABLES + ["users", "employees", "orders"])
    cols = random.sample(SENSITIVE_COLUMNS + ["name","details","description"], k=random.randint(1, 2))

    def short_token():
        pick = random.random()
        if pick < 0.4:  t = rand_base64ish(random.randint(16, 48))
        elif pick < 0.7: t = rand_hex(random.randint(20, 60))
        else:            t = ''.join(random.choice(string.ascii_letters + string.digits)
                                     for _ in range(random.randint(16, 40)))
        # smear uppercase 30–70% of alpha chars
        return inject_uppercase(t, frac=random.uniform(0.3, 0.7))

    pattern = random.random()
    if pattern < 0.33:
        size = random.randint(8, 40)  # overlaps benign 20–120, but can be small too
        ids = ",".join(str(random.randint(1,200000)) for _ in range(size))
        sets = [(c, short_token()) for c in cols]
        sql = q_update(table, sets, f"WHERE id IN ({ids})")
    elif pattern < 0.66:
        sets = [(c, short_token()) for c in cols]
        sql = q_update(table, sets, f"WHERE id = {random.randint(1,200000)}")
    else:
        tok = short_token()
        sets = [(cols[0], tok)]
        if len(cols) == 1:
            sets.append((random.choice(SENSITIVE_COLUMNS + ["name","details","description"]), tok))
        else:
            sets.append((cols[1], tok))
        sql = q_update(table, sets, f"WHERE id = {random.randint(1,200000)}")
    return sql, table, cols

def make_ransomware_any():
    r = random.random()
    if r < 0.5:
        return make_ransomware_strong()   # UPDATE
    elif r < 0.8:
        return make_ransomware_insert()   # INSERT
    else:
        return make_ransomware_delete()   # DELETE

# ---------------------------
# Row builder
# ---------------------------
def make_row(sql: str, table: str, cols: list, label: int, category: str):
    qtype = (sql.split()[0] if sql.strip() else "").upper()
    row = {
        "query": sql,
        "entropy": shannon_entropy(sql),
        "query_type": qtype,
        "query_length": len(sql),
        "num_tokens": len(sql.split()),
        "label": label,
        "category": category
    }
    row |= payload_entropy_features(sql)
    row |= extra_text_features(sql)
    row |= structural_flags(sql, table=table, columns=cols)
    return row

# ---------------------------
# Main generation
# ---------------------------
def main():
    data = []
    n_ransom = int(TOTAL_ROWS * RANSOM_RATIO)
    n_border = int(n_ransom * BORDERLINE_SHARE)
    n_strong = n_ransom - n_border
    n_gray   = int(TOTAL_ROWS * GRAY_RATIO)
    n_normal = TOTAL_ROWS - (n_strong + n_border + n_gray)

    # Strong ransomware (mix of UPDATE/INSERT/DELETE)
    for _ in range(n_strong):
        sql, table, cols = make_ransomware_any()
        data.append(make_row(sql, table, cols, label=1, category="RANSOMWARE"))

    # Borderline ransomware (mostly UPDATE, but sometimes INSERT/DELETE)
    for _ in range(n_border):
        r = random.random()
        if r < 0.3:
            sql, table, cols = make_ransomware_insert()
        elif r < 0.5:
            sql, table, cols = make_ransomware_delete()
        else:
            sql, table, cols = make_ransomware_borderline()
        data.append(make_row(sql, table, cols, label=1, category="RANSOMWARE_BORDERLINE"))

    # Gray
    for _ in range(n_gray):
        sql, table, cols = make_gray()
        data.append(make_row(sql, table, cols, label=0, category="GRAY"))

    # Normal
    for _ in range(n_normal):
        sql, table, cols = make_normal()
        data.append(make_row(sql, table, cols, label=0, category="NORMAL"))

    df = pd.DataFrame(data)

    # ---- tiny label noise (≈1% total) ----
    if len(df) > 0:
        flip_pos = max(1, int(0.005 * len(df)))   # 0.5% 0->1
        flip_neg = max(1, int(0.005 * len(df)))   # 0.5% 1->0

        zero_idx = df.index[df["label"] == 0].tolist()
        one_idx  = df.index[df["label"] == 1].tolist()

        if zero_idx:
            sel = random.sample(zero_idx, min(flip_pos, len(zero_idx)))
            df.loc[sel, "label"] = 1
            df.loc[sel, "category"] = "RANSOMWARE_BORDERLINE"

        if one_idx:
            sel = random.sample(one_idx, min(flip_neg, len(one_idx)))
            df.loc[sel, "label"] = 0
            df.loc[sel, "category"] = "NORMAL"

    # sanity checks
    pos_cats = set(df.loc[df['label'] == 1, 'category'].unique())
    assert pos_cats.issubset({"RANSOMWARE", "RANSOMWARE_BORDERLINE"})
    assert not df.loc[df['label'] == 0, 'category'].astype(str).str.contains("RANSOMWARE", na=False).any()

    out = "hybrid_synthetic_sql_dataset_v10.csv"
    df.to_csv(out, index=False)
    print(f"Saved: {out} | rows={len(df)}")
    print(df.groupby(['label','category']).size())

if __name__ == "__main__":
    main()
