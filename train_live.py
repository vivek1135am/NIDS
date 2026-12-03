"""Train the live monitoring model:  python train_live.py"""
from utils import live_model

m = live_model.train()
print("Saved", live_model.PATH.relative_to(live_model.C.ROOT))
print("KDDTest+ (NOT a measure of accuracy on your network): "
      + ", ".join(f"{k} {v:.2%}" for k, v in m.items()))
