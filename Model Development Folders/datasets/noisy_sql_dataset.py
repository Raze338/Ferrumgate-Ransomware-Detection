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
    return query, entropy_val

def generate_ransomware_query():
    encrypted_string = ''.join(random.choices('0123456789abcdef', k=random.randint(32, 128)))
    id_val = str(random.randint(1, 1000))
    timestamp = fake.date_time_this_year().strftime("%Y-%m-%d %H:%M:%S")

    query = random.choice(ransomware_queries).format(
        id=id_val,
        encrypted=encrypted_string,
        timestamp=timestamp
    )
    entropy_val = calculate_entropy(encrypted_string)
    return query, entropy_val

# Generate the noisy dataset
data = []
total = 10000
ransomware_ratio = 0.1

for _ in range(total):
    if random.random() < ransomware_ratio:
        query, entropy = generate_ransomware_query()
        label = 1
    else:
        query, entropy = generate_normal_query()
        label = 0
    query_type = query.split()[0].upper()
    query_length = len(query)
    num_tokens = len(query.split())
    data.append([query, entropy, query_type, query_length, num_tokens, label])

# Save to CSV
df = pd.DataFrame(data, columns=["query", "entropy", "query_type", "query_length", "num_tokens", "label"])
df.to_csv("synthetic_noisy_sql_dataset.csv", index=False)
print("Synthetic noisy SQL dataset saved as synthetic_noisy_sql_dataset.csv")
