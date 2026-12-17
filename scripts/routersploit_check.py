#!/usr/bin/env python3
"""Run a RouterSploit module's check() or run() for DEVNOX HUNTER.

RouterSploit's non-interactive mode always executes the module, so a read-only
check needs the framework's own check() entry point. This helper drives the
supported interpreter surface (use/set) and then calls check() or run()
directly. The last line of stdout is a single ARTEX_JSON document the Go parser
reads; everything before it is the module's own transcript.

The helper never builds shell strings: every value arrives as one argv element
from the validated planner.
"""

import argparse
import json
import sys
import time


def emit(doc):
    sys.stdout.write("ARTEX_JSON:" + json.dumps(doc, default=str) + "\n")
    sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["check", "exploit"])
    ap.add_argument("module")
    ap.add_argument("--target", required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--set", action="append", default=[], metavar="NAME VALUE")
    args = ap.parse_args()

    doc = {
        "module": args.module,
        "target": args.target,
        "port": args.port or 0,
        "outcome": "error",
        "vulnerable": None,
        "error": "",
        "messages": [],
    }

    try:
        from routersploit.interpreter import RoutersploitInterpreter
        from routersploit.core.exploit.printer import printer_queue
    except Exception as exc:  # import-time breakage (missing dependency)
        doc["error"] = "RouterSploit could not be imported: %s" % exc
        emit(doc)
        return

    try:
        interp = RoutersploitInterpreter()
    except Exception as exc:
        doc["error"] = "RouterSploit interpreter failed to start: %s" % exc
        emit(doc)
        return

    try:
        interp.command_use(args.module)
        mod = interp.current_module
        if mod is None:
            doc["error"] = "module %s was not found" % args.module
            emit(doc)
            return
        options = list(mod.options)

        values = []
        for name in ("target", "rhost", "rhosts"):
            if name in options:
                values.append(name + " " + args.target)
        if args.port and "port" in options:
            values.append("port %d" % args.port)
        for item in args.set:
            key, _, value = item.partition(" ")
            if key in options:
                values.append(item)
            else:
                doc["messages"].append("option %r is not defined by this module" % key)
        for item in values:
            interp.command_set(item)

        if args.mode == "check":
            try:
                result = mod.check()
            except NotImplementedError:
                doc["outcome"] = "could_not_verify"
                doc["messages"].append("this module does not implement check()")
            except Exception as exc:
                doc["outcome"] = "error"
                doc["error"] = str(exc)
            else:
                if result is True:
                    doc["outcome"] = "vulnerable"
                elif result is False:
                    doc["outcome"] = "not_vulnerable"
                else:
                    doc["outcome"] = "could_not_verify"
                if isinstance(result, bool):
                    doc["vulnerable"] = result
        else:
            try:
                mod.run()
            except NotImplementedError:
                doc["outcome"] = "error"
                doc["error"] = "this module does not implement run()"
            except Exception as exc:
                doc["outcome"] = "error"
                doc["error"] = str(exc)
            else:
                doc["outcome"] = "executed"
    finally:
        # Let the printer thread drain before the structured line is written, so
        # module output cannot interleave with it.
        try:
            printer_queue.join()
        except Exception:
            pass
        time.sleep(0.2)
        emit(doc)


if __name__ == "__main__":
    main()
