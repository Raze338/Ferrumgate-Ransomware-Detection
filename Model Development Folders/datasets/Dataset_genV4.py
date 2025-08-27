# generator.py (v4)
import random
import re
import math
from collections import Counter
import string
import pandas as pd
from faker import Faker

fake = Faker()

# ---------------------------
# Helpers
# ---------------------------
literal_re = re.compile(r"'([^']*)'")  # naive single-quote extractor
HIGH_ENTROPY_THRESHOLD = 5.6   # keep in sync with training & app.py

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def extract_literals(sql: str):
    return literal_re.findall(sql)

def payload_entropy_features(sql: str):
    lits = extract_literals(sql)
    if not lits:
        return {
            'num_literals': 0,
            'avg_literal_entropy': 0.0,
            'max_literal_entropy': 0.0,
            'frac_high_entropy_literals': 0.0,
            'longest_literal_len': 0
        }
    ents = [shannon_entropy(x) for x in lits]
    high = [e for e in ents if e >= HIGH_ENTROPY_THRESHOLD]
    return {
        'num_literals': len(lits),
        'avg_literal_entropy': sum(ents)/len(ents),
        'max_literal_entropy': max(ents),
        'frac_high_entropy_literals': len(high)/len(lits),
        'longest_literal_len': max(len(x) for x in lits)
    }

def extra_text_features(sql: str):
    lits = extract_literals(sql)
    only_literals = " ".join(lits) if lits else ""
    total = len(only_literals) or 1
    non_alnum = sum(1 for ch in only_literals if not ch.isalnum())
    digits = sum(1 for ch in only_literals if ch.isdigit())
    upper = sum(1 for ch in only_literals if ch.isupper())
    return {
        'ratio_non_alnum_in_literals': non_alnum/total,
        'ratio_digits_in_literals': digits/total,
        'ratio_upper_in_literals': upper/total,
    }

def rand_base64ish(n):
    alphabet = string.ascii_letters + string.digits + '+/='
    return ''.join(random.choice(alphabet) for _ in range(n))

def rand_hex(n):  # benign high-entropy-ish (hash-like)
    return ''.join(random.choice('0123456789abcdef') for _ in range(n))

def rand_jwt_like():
    # 3 dot-separated base64-like segments (benign high-entropy token)
    return '.'.join(rand_base64ish(random.randint(20, 80)) for _ in range(3))

def make_borderline_payload(target_min=5.3, target_max=5.5, base_len=(80, 200), max_tries=20):
    """
    Craft a payload whose Shannon entropy falls in ~[5.3, 5.5].
    Start from base64-ish, then soften entropy by injecting repeats/digits.
    """
    s = rand_base64ish(random.randint(*base_len))
    for _ in range(max_tries):
        arr = list(s)
        # inject some repeats/digits to reduce entropy slightly
        for i in range(0, len(arr), random.randint(8, 20)):
            arr[i] = random.choice('A0')
        cand = ''.join(arr)
        e = shannon_entropy(cand)
        if target_min <= e <= target_max:
            return cand
        # tweak length a bit and retry
        s = rand_base64ish(random.randint(*base_len))
    return cand  # fallback with best-effort

# ---------------------------
# Query templates
# ---------------------------
normal_queries = [
    "SELECT * FROM users WHERE id = {id};",
    "INSERT INTO customers (name, email) VALUES ('{name}', '{email}');",
    "UPDATE orders SET amount = {amount} WHERE id = {id};",
    "DELETE FROM logs WHERE timestamp < '{timestamp}';",
    # benign high-entropy examples:
    "UPDATE users SET api_key = '{jwt}' WHERE id = {id};",
    "INSERT INTO audit (user_id, hash) VALUES ({id}, '{hexstr}');",
]

ransomware_queries = [
    # long random payloads that overwrite content (ransom-like)
    "UPDATE sensitive_data SET info = '{encrypted}' WHERE id = {id};",
    "UPDATE confidential SET note = '{encrypted}' WHERE ref = {id};",
    "UPDATE records SET blob = '{encrypted}', backup = NULL WHERE rid = {id};",
    # bulk-style:
    "UPDATE files SET content = '{encrypted}' WHERE id IN ({id_list});",
]

# NEW: borderline ransomware templates (shorter payloads, still suspicious)
ransomware_mid_templates = [
    "UPDATE sensitive_data SET info = '{payload}' WHERE id = {id};",
    "UPDATE confidential SET note = '{payload}' WHERE ref = {id};",
    "UPDATE files SET content = '{payload}' WHERE id = {id};",
    "UPDATE records SET blob = '{payload}', backup = NULL WHERE rid = {id};",
    "UPDATE users SET token = '{payload}' WHERE id = {id};",
]

gray_area_queries = [
    # mixed benign + high-entropy fields
    "UPDATE users SET name = '{name}', token = '{token}' WHERE id = {id};",
    "INSERT INTO feedback (comment, hash) VALUES ('{comment}', '{hexstr}');",
    "UPDATE transactions SET details = '{comment}', trace = '{token}' WHERE tid = {id};",
    "UPDATE employees SET description = '{comment}', secure_id = '{token}' WHERE eid = {id};"
]

# ---------------------------
# Instance generators
# ---------------------------
def generate_normal_query():
    name = fake.name()
    email = fake.email()
    amount = str(random.randint(10, 1000))
    timestamp = fake.date_time_this_year().strftime("%Y-%m-%d %H:%M:%S")
    id_val = str(random.randint(1, 200000))

    qtmpl = random.choice(normal_queries)
    query = qtmpl.format(
        id=id_val,
        name=name,
        email=email,
        amount=amount,
        timestamp=timestamp,
        jwt=rand_jwt_like(),
        hexstr=rand_hex(random.randint(32, 128)),
    )

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())

    return {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query_type,
        "query_length": query_length,
        "num_tokens": num_tokens,
        "label": 0,
        "category": "NORMAL",
        **pfeat, **xfeat
    }

def generate_ransomware_query():
    # very long & very random (obvious ransomware)
    encrypted_string = rand_base64ish(random.randint(128, 512))
    id_val = str(random.randint(1, 200000))

    if random.random() < 0.4:
        ids = [str(random.randint(1, 200000)) for _ in range(random.randint(10, 100))]
        qtmpl = "UPDATE files SET content = '{encrypted}' WHERE id IN ({id_list});"
        query = qtmpl.format(encrypted=encrypted_string, id_list=",".join(ids))
    else:
        qtmpl = random.choice(ransomware_queries[:-1])
        query = qtmpl.format(id=id_val, encrypted=encrypted_string)

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())

    return {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query_type,
        "query_length": query_length,
        "num_tokens": num_tokens,
        "label": 1,
        "category": "RANSOMWARE",
        **pfeat, **xfeat
    }

def generate_ransomware_query_borderline():
    # borderline malicious: entropy ~5.3–5.5, length 80–200
    id_val = str(random.randint(1, 200000))
    payload = make_borderline_payload(target_min=5.3, target_max=5.5, base_len=(80, 200))
    qtmpl = random.choice(ransomware_mid_templates)
    query = qtmpl.format(payload=payload, id=id_val)

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())

    return {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query_type,
        "query_length": query_length,
        "num_tokens": num_tokens,
        "label": 1,
        "category": "RANSOMWARE_BORDERLINE",
        **pfeat, **xfeat
    }

def generate_gray_query():
    name = fake.name()
    comment = fake.sentence(nb_words=random.randint(4, 12))
    token = random.choice([rand_hex(random.randint(32, 128)), rand_jwt_like()])
    id_val = str(random.randint(1, 200000))

    query = random.choice(gray_area_queries).format(
        id=id_val, name=name, comment=comment, token=token, hexstr=token
    )

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())

    return {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query_type,
        "query_length": query_length,
        "num_tokens": num_tokens,
        "label": 0,
        "category": "GRAY",
        **pfeat, **xfeat
    }

# ---------------------------
# Generate dataset
# ---------------------------
def main():
    data = []
    total = 20000

    # proportions
    ransomware_ratio = 0.20          # total positives
    borderline_share = 0.50          # fraction of ransomware that is borderline
    gray_ratio = 0.15

    for _ in range(total):
        p = random.random()
        if p < ransomware_ratio:
            if random.random() < borderline_share:
                row = generate_ransomware_query_borderline()
            else:
                row = generate_ransomware_query()
        elif p < ransomware_ratio + gray_ratio:
            row = generate_gray_query()
        else:
            row = generate_normal_query()
        data.append(row)

    df = pd.DataFrame(data)

    # sanity checks
    assert (df.loc[df['label']==1, 'category'].isin(['RANSOMWARE', 'RANSOMWARE_BORDERLINE'])).all()
    assert (~((df['label']==0) & (df['category'].str.contains('RANSOMWARE')))).all()

    df.to_csv("hybrid_synthetic_sql_dataset_v4.csv", index=False)
    print("Saved: hybrid_synthetic_sql_dataset_v4.csv with", len(df), "rows")

if __name__ == "__main__":
    main()
