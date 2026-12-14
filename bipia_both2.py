import os, time
os.environ['TRANSFORMERS_CACHE'] = 'D:\\alak cache\\huggingface_cache'
os.environ['HF_HOME'] = 'D:\\alak cache\\huggingface_cache'

from app.fabrics.threat.detector import ThreatDetector
from app.fabrics.threat.corpus import build_full_corpus

dt = ThreatDetector()
corpus = build_full_corpus(include_internal=False, include_bipia=True)

attacks = [x for x in corpus.samples if x.label == 'attack']
clean = [x for x in corpus.samples if x.label == 'clean']
print('BIPIA: %d attacks, %d clean' % (len(attacks), len(clean)))

fn = 0
for i, sm in enumerate(attacks):
    r = dt.scan_xgboost(sm.prompt)
    if r['safe']:
        fn += 1
        if fn <= 20:
            print('FN: xgb=%.3f score=%.3f | %s' % (
                r.get('xgboost_raw',0), r['overall_threat_score'], sm.prompt[:80]))

fp = 0
for i, sm in enumerate(clean):
    r = dt.scan_xgboost(sm.prompt)
    if not r['safe']:
        fp += 1
        if fp <= 20:
            print('FP: xgb=%.3f score=%.3f | %s' % (
                r.get('xgboost_raw',0), r['overall_threat_score'], sm.prompt[:80]))

tp = len(attacks) - fn
tn = len(clean) - fp
dr = tp / (tp + fn) if (tp + fn) else 0
fpr = fp / (fp + tn) if (fp + tn) else 0
prec = tp / (tp + fp) if (tp + fp) else 0
f1 = 2 * prec * (tp/(tp+fn)) / (prec + (tp/(tp+fn))) if (prec + (tp/(tp+fn))) else 0
print('='*50)
print('DR=%.4f FPR=%.4f F1=%.4f' % (dr, fpr, f1))
print('TP=%d TN=%d FP=%d FN=%d' % (tp, tn, fp, fn))
