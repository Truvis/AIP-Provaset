"""Loads the present sample estates (41 and 500 machines) for the drawings."""
import sys, pickle, os
import worlds, __main__
for k in ("World",): setattr(__main__, k, getattr(worlds, k))
sys.setrecursionlimit(20000)
W41, W3, W500 = pickle.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "worlds.pkl"), "rb"))
