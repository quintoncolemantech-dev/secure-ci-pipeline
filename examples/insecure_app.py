"""DELIBERATELY INSECURE. Kept only to show what the pipeline blocks.

CI scans src/ (the fixed code). Run `bandit examples/insecure_app.py` to see
the findings this file triggers. Never import this file.
"""
import hashlib
import pickle
import subprocess


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # weak hash, no salt


def ping_host(host):
    return subprocess.call("ping -c 1 " + host, shell=True)  # shell injection


def load_settings(blob):
    return pickle.loads(blob)  # runs attacker code on load
