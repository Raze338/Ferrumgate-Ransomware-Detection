import random
import pandas as pd
from faker import Faker
import math
from collections import Counter

fake = Faker()

# Query templates
normal_queries = [
    "SELECT * FROM users WHERE id = {id};",
    "INSERT INTO customers (name, email) VALUES ('{name}', '{email}');",
    "UPDATE orders SET amount = {amount} WHERE id = {id};",
    "DELETE FROM logs WHERE timestamp < '{timestamp}';"
]

ransomware_queries = [
    "UPDATE sensitive_data SET info = '{encrypted}' WHERE id = {id};",
    "UPDATE confidential SET note = '{encrypted}' WHERE ref = {id};",
    "UPDATE records SET blob = '{encrypted}', backup = NULL WHERE rid = {id};",
    "DELETE FROM sensitive_backup WHERE created_at < '{timestamp}';"
]

gray_area_queries = [
    "UPDATE users SET name = '{name}', token = '{encrypted}' WHERE id = {id};",
    "INSERT INTO feedback (comment, hash) VALUES ('{comment}', '{encrypted}');",
    "UPDATE transactions SET details = '{comment}', trace = '{encrypted}' WHERE tid = {id};",
    "UPDATE employees SET description = '{comment}', secure_id = '{encrypted}' WHERE eid = {id};"
]

def calculate_entropy(data):
    if not data:
        return 0
    counter = Counter(data)
    probabilities = [count / len(data) for count in counter.values()]
    return -sum(p * math.log2(p) for p in probabilities)

def generate_normal_query():
    name = fake.name()
    email = fake.email()
    amount = str(random.randint(10, 1000))
    timestamp = fake.date_time_this_year().strftime("%Y-%m-%d %H:%M:%S")
    id_val = str(random.randint(1, 1000))

    query = random.choice(normal_queries).format(
        id=id_val,
        name=name,
        email=email,
        amount=amount,
        timestamp=timestamp
    )
    entropy_val = calculate_entropy(random.choice([name, email, amount]))
    return query, entropy_val, "NORMAL"

def generate_ransomware_query():
    # Mix encrypted and semi-readable tokens
    symbols = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%$*'
    encrypted_string = ''.join(random.choices(symbols, k=random.randint(20, 60)))
    id_val = str(random.randint(1, 1000))
    timestamp = fake.date_time_this_year().strftime("%Y-%m-%d %H:%M:%S")

    query = random.choice(ransomware_queries).format(
        id=id_val,
        encrypted=encrypted_string,
        timestamp=timestamp
    )
    entropy_val = calculate_entropy(encrypted_string)
    return query, entropy_val, "RANSOMWARE"

def generate_gray_query():
    name = fake.name()
    comment = fake.sentence(nb_words=random.randint(4, 10))
    # Mix legit and encrypted content
    encrypted = ''.join(random.choices('abc123XYZ' + name.replace(" ", ""), k=random.randint(15, 40)))
    id_val = str(random.randint(1, 1000))

    query = random.choice(gray_area_queries).format(
        id=id_val,
        name=name,
        comment=comment,
        encrypted=encrypted
    )
    # Combine entropy of mixed content
    entropy_val = calculate_entropy(encrypted + comment)
    return query, entropy_val, "GRAY"

# Generate the hybrid dataset
data = []
total = 20000
ransomware_ratio = 0.10
gray_ratio = 0.10

for _ in range(total):
    p = random.random()
    # Default label is 0 (normal)
    if p < ransomware_ratio:
        query, entropy, label = generate_ransomware_query()
        y = 1
    elif p < ransomware_ratio + gray_ratio:
        query, entropy, label = generate_gray_query()
        y = 0  # Keep as normal but track
    else:
        query, entropy, label = generate_normal_query()
        y = 0

    # Add slight chance to flip label
    if random.random() < 0.01:
        y = 1 - y

    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())
    data.append([query, entropy, query_type, query_length, num_tokens, y, label])

# Save to CSV
df = pd.DataFrame(data, columns=["query", "entropy", "query_type", "query_length", "num_tokens", "label", "category"])
df.to_csv("hybrid_synthetic_noisy_sql_dataset2.csv", index=False)
print("Hybrid SQL dataset saved as hybrid_synthetic_noisy_sql_dataset2.csv")