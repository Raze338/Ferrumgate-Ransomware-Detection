import random
import pandas as pd
from faker import Faker
import datetime
import math
from collections import Counter

# Initialize Faker
fake = Faker()

# Define query templates
normal_queries = [
    "SELECT * FROM users WHERE id = {id};",
    "INSERT INTO customers (name, email) VALUES ('{name}', '{email}');",
    "UPDATE orders SET amount = {amount} WHERE id = {id};",
    "DELETE FROM logs WHERE timestamp < '{timestamp}';"
]

ransomware_queries = [
    "UPDATE sensitive_data SET info = 'ENCRYPTED_{token}' WHERE id = {id};",
    "ALTER TABLE users MODIFY COLUMN password VARBINARY(255);",
    "UPDATE documents SET content = '{encrypted}' WHERE doc_id = {id};",
    "DELETE FROM backup_data WHERE name LIKE '%backup%';"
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
    timestamp = fake.date_time_this_year().strftime("%Y-%m-%d %H:%M:%S")
    amount = str(random.randint(10, 1000))
    id_val = str(random.randint(1, 1000))

    query = random.choice(normal_queries).format(
        id=id_val,
        name=name,
        email=email,
        amount=amount,
        timestamp=timestamp
    )

    # Choose a field to calculate entropy on (e.g., email or name)
    field_for_entropy = random.choice([name, email, amount])
    entropy = calculate_entropy(field_for_entropy)

    return query, entropy

def generate_ransomware_query():
    encrypted = fake.sha256()
    token = fake.sha256()
    id_val = str(random.randint(1, 1000))

    query = random.choice(ransomware_queries).format(
        id=id_val,
        token=token,
        encrypted=encrypted
    )

    entropy = calculate_entropy(encrypted)
    return query, entropy

# Generate dataset
data = []
total_queries = 10000
ransomware_ratio = 0.1

for _ in range(total_queries):
    if random.random() < ransomware_ratio:
        query, entropy = generate_ransomware_query()
        label = 1  # Ransomware
    else:
        query, entropy = generate_normal_query()
        label = 0  # Normal
    data.append([query, label, entropy])

# Save to CSV
df = pd.DataFrame(data, columns=["query", "label", "entropy"])
df.to_csv("synthetic_sql_dataset.csv", index=False)

print("Synthetic SQL dataset with entropy generated successfully: synthetic_sql_dataset.csv")
