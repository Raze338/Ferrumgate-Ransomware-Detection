import argparse, requests, pandas as pd
from Dataset_genV3 import generate_ransomware_query, generate_normal_query, generate_gray_query  # adjust import to your file name

def make_cases(n_ran=100, n_norm=100, n_gray=50):
    cases = []
    for _ in range(n_ran):
        row = generate_ransomware_query()
        cases.append((1, {"query": row["query"]}))
    for _ in range(n_norm):
        row = generate_normal_query()
        cases.append((0, {"query": row["query"]}))
    for _ in range(n_gray):
        row = generate_gray_query()
        cases.append((0, {"query": row["query"]}))  # gray labeled benign for testing
    return cases

def eval_threshold(url, cases, thr):
    tp=tn=fp=fn=0
    for label, body in cases:
        body = dict(body); body["threshold_override"] = thr
        r = requests.post(url.rstrip("/") + "/predict_sql", json=body, timeout=5)
        r.raise_for_status()
        out = r.json()
        pred = int(out.get("prediction", 0))
        if pred==1 and label==1: tp+=1
        elif pred==0 and label==0: tn+=1
        elif pred==1 and label==0: fp+=1
        else: fn+=1
    total = tp+tn+fp+fn
    acc = (tp+tn)/total if total else 0
    prec = tp/(tp+fp) if (tp+fp) else 0
    rec = tp/(tp+fn) if (tp+fn) else 0
    return dict(threshold=thr, TP=tp, TN=tn, FP=fp, FN=fn, Acc=acc, Prec=prec, Rec=rec, N=total)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:5000")
    ap.add_argument("--thresholds", default="0.40,0.50,0.56")
    args = ap.parse_args()

    cases = make_cases()
    res = []
    for thr in [float(x) for x in args.thresholds.split(",")]:
        m = eval_threshold(args.url, cases, thr)
        res.append(m)
        print(f"[thr={thr:.2f}] N={m['N']}  TP={m['TP']} TN={m['TN']} FP={m['FP']} FN={m['FN']}  "
              f"Acc={m['Acc']:.3f} Prec={m['Prec']:.3f} Rec={m['Rec']:.3f}")

    pd.DataFrame(res).to_csv("api_eval_summary_from_gen.csv", index=False)
    print("Wrote api_eval_summary_from_gen.csv")

if __name__ == "__main__":
    main()
