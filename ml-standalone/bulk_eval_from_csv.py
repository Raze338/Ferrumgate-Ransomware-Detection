import argparse, requests, random, pandas as pd
from statistics import mean

def eval_at_threshold(url, df, thr, sample_size):
    # sample rows
    samp = df.sample(n=min(sample_size, len(df)), random_state=42)
    tp = tn = fp = fn = 0
    confs = []

    for _, row in samp.iterrows():
        body = {"query": row["query"], "threshold_override": thr}
        try:
            r = requests.post(url.rstrip("/") + "/predict_sql", json=body, timeout=5)
            r.raise_for_status()
            out = r.json()
            pred = int(out.get("prediction", 0))
            conf = float(out.get("confidence", 0.0))
        except Exception as e:
            print("Request failed:", e)
            continue

        confs.append(conf)
        label = int(row["label"])  # assumes your CSV has 0/1 labels
        if pred == 1 and label == 1: tp += 1
        elif pred == 0 and label == 0: tn += 1
        elif pred == 1 and label == 0: fp += 1
        else: fn += 1

    total = tp + tn + fp + fn
    acc = (tp + tn) / total if total else 0
    prec = tp / (tp + fp) if (tp + fp) else 0
    rec = tp / (tp + fn) if (tp + fn) else 0
    return dict(threshold=thr, TP=tp, TN=tn, FP=fp, FN=fn,
                Acc=acc, Prec=prec, Rec=rec,
                AvgConf=mean(confs) if confs else 0.0, N=total)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:5000")
    ap.add_argument("--csv", default="hybrid_synthetic_sql_dataset_v3.csv")
    ap.add_argument("--sample", type=int, default=200)
    ap.add_argument("--thresholds", default="0.40,0.50,0.56")
    args = ap.parse_args()

    df = pd.read_csv(args.csv)
    results = []
    for thr in [float(x) for x in args.thresholds.split(",")]:
        m = eval_at_threshold(args.url, df, thr, args.sample)
        results.append(m)
        print(f"[thr={thr:.2f}] N={m['N']}  TP={m['TP']} TN={m['TN']} FP={m['FP']} FN={m['FN']}  "
              f"Acc={m['Acc']:.3f} Prec={m['Prec']:.3f} Rec={m['Rec']:.3f} AvgConf={m['AvgConf']:.3f}")

    # Save summary
    pd.DataFrame(results).to_csv("api_eval_summary.csv", index=False)
    print("Wrote api_eval_summary.csv")

if __name__ == "__main__":
    main()
