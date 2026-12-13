#!/usr/bin/env python3
"""MCP session timing: same binary, repeated ops. First call pays parse+index.

Usage: scripts/mcp_bench.py <binary> <addr-hex>
"""
import json, subprocess, sys, time

AIRE = "./zig-out/bin/aire"
BIN = sys.argv[1]
ADDR = sys.argv[2]

proc = subprocess.Popen([AIRE, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

def call(mid, method, params):
    t = time.perf_counter()
    proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n").encode())
    proc.stdin.flush()
    line = proc.stdout.readline()
    dt = (time.perf_counter() - t) * 1000
    return dt, json.loads(line.decode("utf-8", "replace"))

call(1, "initialize", {"protocolVersion": "2025-06-18"})
proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
proc.stdin.flush()

seq = [
    ("survey", {"path": BIN}),
    ("strings", {"path": BIN}),
    ("strings", {"path": BIN, "offset": 500}),
    ("xrefs_to", {"path": BIN, "addr": ADDR}),
    ("xrefs_to", {"path": BIN, "addr": ADDR, "offset": 5}),
    ("xrefs_to", {"path": BIN, "addr": "0x140001000"}),
    ("callgraph", {"path": BIN, "addr": ADDR, "depth": 2, "reverse": True}),
    ("callgraph", {"path": BIN, "addr": ADDR, "depth": 2, "reverse": True}),
    ("decompile", {"path": BIN, "addr": ADDR}),
    ("survey", {"path": BIN}),
]
labels = ["survey #1", "strings #1", "strings #2", "xrefs_to #1", "xrefs_to #2", "xrefs_to #3",
          "callgraph rev d2 #1", "callgraph rev d2 #2", "decompile", "survey #2"]
mid = 2
for label, (name, args) in zip(labels, seq):
    dt, resp = call(mid, "tools/call", {"name": name, "arguments": args})
    ok = "error" not in resp
    print(f"{dt:8.1f} ms  {label}  {'ok' if ok else 'ERR'}")
    mid += 1
proc.stdin.close()
