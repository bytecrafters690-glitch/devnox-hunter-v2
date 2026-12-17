#!/usr/bin/env python3
"""Read-only RouterSploit module inventory for DEVNOX HUNTER.

RouterSploit's console refuses a non-TTY stdin and its non-interactive mode
(`rsf -m ... -s ...`) always executes the module, so neither can be used for
metadata inspection. This helper walks the installed module tree instead:

  search <query>  list modules whose path, name, description or device list
                  matches every query token, with device counts
  info <module>   metadata and option names of one module

Listing parses each module's `__info__` dict with ast, so no module is imported
or executed. `info` imports the one requested module class (import only defines
the class; nothing is run, checked or sent) to recover metadata that is not a
literal. Output is a single JSON document on stdout; nothing is written to disk.
"""

import ast
import json
import os
import sys

MODULES_DIR = os.environ.get("ARTEX_ROUTERSPLOIT_MODULES") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "routersploit", "modules"
)
MAX_MATCHES = 300
MAX_SCANNED = 5000


def module_files():
    scanned = 0
    for root, dirs, files in os.walk(MODULES_DIR):
        dirs[:] = sorted(d for d in dirs if not d.startswith("__"))
        for name in sorted(files):
            if not name.endswith(".py") or name == "__init__.py":
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, MODULES_DIR)[:-3].replace(os.sep, "/")
            scanned += 1
            yield rel, path
            if scanned >= MAX_SCANNED:
                return


def extract_info(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            tree = ast.parse(handle.read(), filename=path)
    except (OSError, SyntaxError):
        return {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "__info__":
                try:
                    value = ast.literal_eval(node.value)
                except (ValueError, SyntaxError):
                    return {}
                return value if isinstance(value, dict) else {}
    return {}


def as_list(value, limit=20):
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            if isinstance(item, dict):
                item = item.get("name", "")
            if isinstance(item, str) and item:
                out.append(item)
            if len(out) >= limit:
                break
        return out
    if isinstance(value, str) and value:
        return [value]
    return []


def record(rel, info):
    name = info.get("name") if isinstance(info.get("name"), str) else ""
    desc = info.get("description") if isinstance(info.get("description"), str) else ""
    return {
        "module": rel,
        "name": name,
        "description": desc[:500],
        "devices": as_list(info.get("devices")),
        "authors": as_list(info.get("authors"), 10),
        "references": as_list(info.get("references"), 10),
    }


def cmd_search(query):
    tokens = [t for t in query.lower().split() if t]
    matches = []
    devices = {}
    scanned = 0
    for rel, path in module_files():
        scanned += 1
        rec = record(rel, extract_info(path))
        haystack = " ".join(
            [rel, rec["name"], rec["description"], " ".join(rec["devices"])]
        ).lower()
        if tokens and not all(token in haystack for token in tokens):
            continue
        if len(matches) < MAX_MATCHES:
            matches.append(rec)
            for device in rec["devices"]:
                devices[device] = devices.get(device, 0) + 1
    json.dump(
        {
            "query": query,
            "scanned": scanned,
            "match_count": len(matches),
            "truncated": len(matches) >= MAX_MATCHES,
            "devices": dict(sorted(devices.items(), key=lambda kv: (-kv[1], kv[0]))),
            "matches": matches,
        },
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


def cmd_info(module_id):
    path = os.path.join(MODULES_DIR, *module_id.split("/")) + ".py"
    if not os.path.isfile(path):
        json.dump({"error": "module not found", "module": module_id}, sys.stdout)
        sys.stdout.write("\n")
        return 3
    rec = record(module_id, extract_info(path))
    if not rec["name"]:
        try:
            import importlib

            mod = importlib.import_module("routersploit.modules." + module_id.replace("/", "."))
            cls = getattr(mod, "Exploit", None)
            meta = getattr(cls, "_Exploit__info__", None) if cls is not None else None
            if isinstance(meta, dict):
                rec = record(module_id, meta)
            if cls is not None:
                try:
                    options = list(cls().options)
                except Exception:  # an option set that needs arguments is not an error here
                    options = []
                rec["options"] = [str(option) for option in options][:60]
        except Exception as err:  # import itself is read-only; report the failure
            rec["import_error"] = str(err)[:200]
    json.dump(rec, sys.stdout)
    sys.stdout.write("\n")
    return 0


def main(argv):
    if len(argv) < 3:
        sys.stderr.write("usage: artex_metadata.py search <query> | info <module>\n")
        return 2
    mode, arg = argv[1], argv[2].strip()
    if not os.path.isdir(MODULES_DIR):
        json.dump({"error": "the RouterSploit module tree is not installed"}, sys.stdout)
        sys.stdout.write("\n")
        return 3
    if mode == "search":
        return cmd_search(arg)
    if mode == "info":
        return cmd_info(arg)
    sys.stderr.write("unknown mode: %s\n" % mode)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
