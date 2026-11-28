#!/usr/bin/env python3
# Convertit un core dump ELF64 (VirtualBox dumpvmcore) en image memoire brute (raw).
# Chaque segment PT_LOAD est ecrit a son adresse physique (p_paddr).
import sys, struct

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 elf2raw.py <entree.elf> <sortie.raw>")
        sys.exit(1)
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, "rb") as f:
        hdr = f.read(64)
    if hdr[:4] != b"\x7fELF":
        print("[!] Ce n'est pas un fichier ELF.")
        sys.exit(1)
    if hdr[4] != 2:
        print("[!] ELF 32 bits non gere (on attend du 64 bits).")
        sys.exit(1)
    e_phoff     = struct.unpack_from("<Q", hdr, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", hdr, 0x36)[0]
    e_phnum     = struct.unpack_from("<H", hdr, 0x38)[0]
    with open(src, "rb") as f:
        f.seek(e_phoff)
        phdrs = f.read(e_phentsize * e_phnum)

    segs = []
    maxaddr = 0
    for i in range(e_phnum):
        o = i * e_phentsize
        p_type   = struct.unpack_from("<I", phdrs, o + 0)[0]
        p_offset = struct.unpack_from("<Q", phdrs, o + 8)[0]
        p_paddr  = struct.unpack_from("<Q", phdrs, o + 24)[0]
        p_filesz = struct.unpack_from("<Q", phdrs, o + 32)[0]
        if p_type == 1 and p_filesz > 0:      # PT_LOAD
            segs.append((p_paddr, p_offset, p_filesz))
            maxaddr = max(maxaddr, p_paddr + p_filesz)

    print(f"[*] {len(segs)} segments PT_LOAD ; taille physique max = {maxaddr/ (1024*1024):.0f} Mo")
    CHUNK = 8 * 1024 * 1024
    written = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.truncate(maxaddr)            # fichier creux (sparse)
        for p_paddr, p_offset, p_filesz in segs:
            fin.seek(p_offset)
            fout.seek(p_paddr)
            left = p_filesz
            while left > 0:
                data = fin.read(min(CHUNK, left))
                if not data:
                    break
                fout.write(data)
                left -= len(data)
                written += len(data)
    print(f"[+] Ecrit {written/(1024*1024):.0f} Mo dans {dst}")

if __name__ == "__main__":
    main()
