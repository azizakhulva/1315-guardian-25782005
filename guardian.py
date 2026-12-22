#!/usr/bin/env python3
"""Network Guardian - Part 1: watch (Minggu 14)."""
import csv
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler

INVENTORY = "inventory.yaml"
STATE = "desired_state.yaml"
FIELDS = ["timestamp", "cycle", "device", "code", "item",
          "expected", "actual", "status", "action"]


def load_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)

def load_devices():
    root = load_yaml(INVENTORY)["all"]
    devices = []
    for group, data in root["children"].items():
        role = "router" if group == "routers" else "switch"
        for name, host in data["hosts"].items():
            v = {**root.get("vars", {}), **data.get("vars", {}), **(host or {})}
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": v["ansible_host"],
                    "username": v["ansible_user"],
                    "password": v["ansible_password"],
                    "conn_timeout": 8,
                },
            })
    return devices


def result(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": "COMPLIANT" if ok else "DRIFT"}

def check_hostname(conn, name, policy):
    expected = f"{name}-{policy['npm_xyz']}"
    actual = conn.find_prompt().strip().rstrip("#>")
    return result("GS-01", "hostname", expected, actual, actual == expected)

def check_syslog(conn, policy):
    server = str(policy["syslog_server"])
    out = conn.send_command("show running-config | include ^logging host")
    ok = any(line.split() == ["logging", "host", server]
             for line in out.splitlines())
    return result("GS-02", "syslog", f"logging host {server}",
                  "present" if ok else "missing", ok)

def check_loopback(conn, policy):
    lb = policy["router_policy"]["loopback"]
    cfg = conn.send_command(f"show running-config interface {lb['name']}")
    lines = [line.strip() for line in cfg.splitlines()]
    problems = []
    if f"interface {lb['name']}" not in lines:
        problems.append("missing")
    else:
        if "shutdown" in lines:
            problems.append("shutdown")
        else:
            brief = conn.send_command(
                f"show ip interface brief | include {lb['name']}")
            if brief.split()[-2:] != ["up", "up"]:
                problems.append("down")
        if f"ip address {lb['ip']} {lb['mask']}" not in lines:
            problems.append("wrong ip")
        desc = next((line[len("description "):] for line in lines
                     if line.startswith("description ")), None)
        if desc is None:
            problems.append("description missing")
        elif desc != lb["description"]:
            problems.append(f"description {desc}")
    return result("GS-03", lb["name"], "up + ip + description",
                  ", ".join(problems) or "OK", not problems)

def check_vlan(conn, policy):
    vlan = policy["switch_policy"]["critical_vlan"]
    out = conn.send_command("show vlan brief")
    actual = "missing"
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == str(vlan["id"]):
            actual = parts[1]
    ok = actual == vlan["name"]
    if not ok and actual != "missing":
        actual = f"renamed to {actual}"
    elif ok:
        actual = vlan["name"]
    return result("GS-04", f"VLAN {vlan['id']}", vlan["name"], actual, ok)

def unreachable_rows(dev, policy):
    """Tetap 3 baris CSV per perangkat walau tidak bisa dihubungi."""
    if dev["role"] == "router":
        third = ("GS-03", policy["router_policy"]["loopback"]["name"])
    else:
        third = ("GS-04", f"VLAN {policy['switch_policy']['critical_vlan']['id']}")
    return [{"code": c, "item": i, "expected": "-", "actual": "unreachable",
             "status": "UNREACHABLE"}
            for c, i in [("GS-01", "hostname"), ("GS-02", "syslog"), third]]

def poll_device(dev, policy):
    """Satu sesi SSH per perangkat. Worker tidak boleh raise."""
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            checks = [check_hostname(conn, dev["name"], policy),
                      check_syslog(conn, policy)]
            if dev["role"] == "router":
                checks.append(check_loopback(conn, policy))
            else:
                checks.append(check_vlan(conn, policy))
    except Exception:
        checks = unreachable_rows(dev, policy)
    for check in checks:
        check["device"] = dev["name"]
    return checks

def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        results = pool.map(lambda d: poll_device(d, policy), devices)
        return [check for checks in results for check in checks]

def write_csv(path, rows, cycle, now):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            writer.writeheader()
        for r in rows:
            writer.writerow({"timestamp": f"{now:%Y-%m-%d %H:%M:%S}",
                             "cycle": cycle, "action": "NONE", **r})

def show(rows):
    for r in rows:
        label = "OK" if r["status"] == "COMPLIANT" else r["status"]
        text = f"  [{label}] {r['device']} {r['code']} {r['item']}"
        if r["status"] == "DRIFT":
            text += f": expected {r['expected']}, actual {r['actual']}"
        print(text)

def main():
    policy = load_yaml(STATE)
    devices = load_devices()
    csv_path = f"monitoring_log_{policy['npm_xyz']}.csv"
    interval = policy["guardian"]["poll_interval"]
    print(f"[GUARDIAN-{policy['npm_xyz']}] monitoring "
          f"{', '.join(d['name'] for d in devices)} every {interval}s")
    cycle = 0
    try:
        while True:
            cycle += 1
            now = datetime.now()
            print(f"\n[{now:%Y-%m-%d %H:%M:%S}] === cycle {cycle} ===")
            start = time.time()
            rows = poll_all(devices, policy)
            elapsed = time.time() - start
            show(rows)
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s", flush=True)
            write_csv(csv_path, rows, cycle, now)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped")

if __name__ == "__main__":
    main()
