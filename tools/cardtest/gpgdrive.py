"""Runs `gpg --card-edit` with answers by prompt keyword, for tests.

gpgdrive.py COMMAND... -- answers as keyword=value; cardedit.prompt takes the COMMANDs in order.
"""
import subprocess
import sys

args = sys.argv[1:]
split = args.index("--") if "--" in args else len(args)
commands = iter(args[:split])
answers = dict(a.split("=", 1) for a in args[split + 1:])

p = subprocess.Popen(["gpg", "--no-tty", "--status-fd", "1", "--command-fd", "0", "--card-edit"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
for line in p.stdout:
    line = line.rstrip("\n")
    if not line.startswith("[GNUPG:] "):
        print(line)
        continue
    parts = line.split()
    print(line, file=sys.stderr)
    if parts[1] not in ("GET_LINE", "GET_BOOL", "GET_HIDDEN"):
        continue
    kw = parts[2]
    if kw == "cardedit.prompt":
        reply = next(commands, "quit")
    elif kw in answers:
        reply = answers[kw]
    else:
        print(f"gpgdrive: no answer for {kw}", file=sys.stderr)
        p.kill()
        sys.exit(2)
    print(f"gpgdrive: {kw} -> {reply}", file=sys.stderr)
    p.stdin.write(reply + "\n")
    p.stdin.flush()
sys.exit(p.wait())
