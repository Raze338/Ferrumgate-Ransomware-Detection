# Dataset_genV5.py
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
HIGH_ENTROPY_THRESHOLD = 5.4           # LOWERED to sensitize model to mid-entropy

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

def rand_hex(n):
    return ''.join(random.choice('0123456789abcdef') for _ in range(n))

def rand_jwt_like():
    # 3 dot-separated base64-like segments (benign high-entropy token)
    return '.'.join(rand_base64ish(random.randint(20, 80)) for _ in range(3))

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

# “Full-fat” ransomware (very long/high entropy)
ransomware_queries_full = [
    "UPDATE sensitive_data SET info = '{encrypted}' WHERE id = {id};",
    "UPDATE confidential SET note = '{encrypted}' WHERE ref = {id};",
    "UPDATE records SET blob = '{encrypted}', backup = NULL WHERE rid = {id};",
    "UPDATE files SET content = '{encrypted}' WHERE id IN ({id_list});",
]

# Borderline/mid-entropy ransomware (shorter payloads, 5.2–5.5 entropy, length 80–200)
ransomware_queries_borderline = [
    "UPDATE medical_notes SET note = '{enc}' WHERE rec_id = {id};",
    "UPDATE tx SET payload = '{enc}' WHERE tid = {id};",
    "UPDATE hr_docs SET doc = '{enc}' WHERE did = {id};",
    "UPDATE devices SET config = '{enc}' WHERE device_id = {id};"
]

gray_area_queries = [
    "UPDATE users SET name = '{name}', token = '{token}' WHERE id = {id};",
    "INSERT INTO feedback (comment, hash) VALUES ('{comment}', '{hexstr}');",
    "UPDATE transactions SET details = '{comment}', trace = '{token}' WHERE tid = {id};",
    "UPDATE employees SET description = '{comment}', secure_id = '{token}' WHERE eid = {id};"
]

# ---------------------------
# Generators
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

    row = {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query.split()[0].upper(),
        "query_length": len(query),
        "num_tokens": len(query.split()),
        "label": 0,
        "category": "NORMAL",
        **pfeat, **xfeat
    }
    return row

def generate_ransomware_full():
    enc = rand_base64ish(random.randint(160, 512))
    id_val = str(random.randint(1, 200000))
    if random.random() < 0.35:
        ids = [str(random.randint(1, 200000)) for _ in range(random.randint(10, 50))]
        qtmpl = ransomware_queries_full[-1]
        query = qtmpl.format(encrypted=enc, id_list=",".join(ids))
    else:
        qtmpl = random.choice(ransomware_queries_full[:-1])
        query = qtmpl.format(encrypted=enc, id=id_val)

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    row = {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query.split()[0].upper(),
        "query_length": len(query),
        "num_tokens": len(query.split()),
        "label": 1,
        "category": "RANSOMWARE",
        **pfeat, **xfeat
    }
    return row

def _rand_mid_entropy_token():
    """
    Create a mid-entropy token (target ~5.2–5.5):
    - Mix upper/lower letters + digits + a few symbols
    - Keep length 80–200 to avoid 'very long payload' bias
    """
    base = string.ascii_letters + string.digits
    extras = '_-+='  # light punctuation
    alphabet = base + extras
    n = random.randint(80, 200)
    s = ''.join(random.choice(alphabet) for _ in range(n))
    # Nudge: ensure some upper/lower/digits are present
    s = list(s)
    for i in random.sample(range(n), k=max(3, n//40)):
        s[i] = random.choice(string.ascii_uppercase)
    return ''.join(s)

def generate_ransomware_borderline():
    enc = _rand_mid_entropy_token()
    id_val = str(random.randint(1, 200000))
    qtmpl = random.choice(ransomware_queries_borderline)
    query = qtmpl.format(enc=enc, id=id_val)

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    row = {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query.split()[0].upper(),
        "query_length": len(query),
        "num_tokens": len(query.split()),
        "label": 1,  # these are malicious
        "category": "RANSOMWARE_BORDERLINE",
        **pfeat, **xfeat
    }
    return row

def generate_gray_query():
    name = fake.name()
    comment = fake.sentence(nb_words=random.randint(4, 12))
    token = random.choice([rand_hex(random.randint(24, 64)), rand_jwt_like()])
    id_val = str(random.randint(1, 200000))

    query = random.choice(gray_area_queries).format(
        id=id_val, name=name, comment=comment, token=token, hexstr=token
    )

    whole_entropy = shannon_entropy(query)
    pfeat = payload_entropy_features(query)
    xfeat = extra_text_features(query)

    row = {
        "query": query,
        "entropy": whole_entropy,
        "query_type": query.split()[0].upper(),
        "query_length": len(query),
        "num_tokens": len(query.split()),
        "label": 0,
        "category": "GRAY",
        **pfeat, **xfeat
    }
    return row

# ---------------------------
# Generate dataset
# ---------------------------
def main():
    data = []
    total = 24000

    # Balance: increase borderline share so model learns it well
    ratio_normal = 0.55
    ratio_gray = 0.10
    ratio_ransom_full = 0.17
    ratio_ransom_border = 0.18

    n_normal = int(total * ratio_normal)
    n_gray = int(total * ratio_gray)
    n_full = int(total * ratio_ransom_full)
    n_border = total - (n_normal + n_gray + n_full)  # fill remainder

    for _ in range(n_normal):
        data.append(generate_normal_query())
    for _ in range(n_gray):
        data.append(generate_gray_query())
    for _ in range(n_full):
        data.append(generate_ransomware_full())
    for _ in range(n_border):
        data.append(generate_ransomware_borderline())

    random.shuffle(data)
    df = pd.DataFrame(data)

    # Sanity checks
    assert (df.loc[df['label']==1, 'category'].isin(['RANSOMWARE','RANSOMWARE_BORDERLINE'])).all()
    assert (~((df['label']==0) & (df['category'].isin(['RANSOMWARE','RANSOMWARE_BORDERLINE'])))).all()

    out = "hybrid_synthetic_sql_dataset_v5.csv"
    df.to_csv(out, index=False)
    print(f"Saved: {out} with {len(df)} rows")
    print(df['category'].value_counts())

if __name__ == "__main__":
    main()
