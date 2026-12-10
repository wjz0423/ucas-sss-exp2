import subprocess, re, os

D = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "targets"))
BINS = ["ret2text", "ret2shellcode", "ret2syscall", "ret2libc1", "ret2libc2", "ret2libc3", "dlresolve"]

for b in BINS:
    path = os.path.join(D, b)
    out = subprocess.run(["objdump", "-d", "-M", "intel", path],
                         capture_output=True, text=True).stdout
    m = re.search(r"<main>:\n(.*?)\n\s*\n", out, re.S)
    if not m:
        print(f"{b}: main not found")
        continue
    block = m.group(1).splitlines()
    hits = []
    for i, line in enumerate(block):
        mm = re.search(r"lea\s+(\w+),\[ebp-(0x[0-9a-f]+)\]", line)
        if mm:
            nxt = "\n".join(block[i:i + 3])
            if "gets" in nxt:
                hits.append((int(mm.group(2), 16), mm.group(1), line.strip()))
    print(f"{b:15s}", end="  ")
    if hits:
        for imm, reg, raw in hits:
            print(f"buf=ebp-{imm:#x} -> offset={imm + 4}  ({raw})", end="  ")
        print()
    else:
        print("no lea before gets; dump main:")
        print("\n".join(block[:25]))
