# -*- coding: utf-8 -*-
"""
selftest.py —— 逆向工具箱自检套件

三条线：
  1. 正确性：合成每种受支持格式的样本，断言解析结果（PE/ELF/Mach-O/DEX/ZIP-APK/
     pyc/WASM/SQLite/Java class/固件头），并对真实系统文件做实机验证。
  2. 稳定性：畸形输入（空文件/截断/随机字节/位翻转变异）永不崩溃，
     一律返回结构化 JSON 且带 ok 字段；CLI 退出码符合约定。
  3. 性能：大文件（100MB）流式扫描耗时压测，验证内存有界、不会拖死。

用法：
  python selftest.py [--json] [--keep] [--only 关键字]
退出码：0 全通过；1 有失败。
"""

from __future__ import annotations

# Avoid the sibling CLI file ``re.py`` shadowing Python's standard-library
# ``re`` module during startup (observable on Python 3.14+).
import sys
_SCRIPT_PATH = sys.path.pop(0) if sys.path else None

import argparse
import json
import os
import random
import re
import shutil
import struct
import subprocess
import time
import zipfile
from datetime import datetime
from pathlib import Path

if _SCRIPT_PATH is not None:
    sys.path.insert(0, _SCRIPT_PATH)

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent          # 技能包根目录（rules/ 在这里）
sys.path.insert(0, str(HERE))

CLI = HERE / "re.py"
SCRIPTS = HERE                 # 技能脚本目录（用于断言没被污染）
BASE = Path(os.environ.get("TEMP", "/tmp")) / "re-selftest"
TMP = BASE / datetime.now().strftime("run-%Y%m%d-%H%M%S")
PY = sys.executable

RESULTS: list[dict] = []


SKIP = object()   # 用例返回 detail 为该值即视为「跳过」（环境不具备）


def case(name, fn):
    t0 = time.time()
    try:
        ok, detail = fn()
        if ok is None:
            ok = True
    except Exception as e:
        ok, detail = False, f"用例异常：{type(e).__name__}: {e}"
    dt = round(time.time() - t0, 2)
    skipped = detail is SKIP
    if skipped:
        # 环境不具备（典型：装到运行时后 _dev/ 不再分发）→ 记为跳过。
        # 跳过必须**显式可见**，不能混进"通过"里冒充绿 —— 否则
        # 用例没跑也会显示全绿，正是本项目最忌的假成功。
        RESULTS.append({"case": name, "ok": True, "skipped": True,
                        "detail": "环境不具备，已跳过", "seconds": dt})
        print(f"  [SKIP] {name} ({dt}s)  环境不具备，已跳过")
        return True
    RESULTS.append({"case": name, "ok": bool(ok), "detail": str(detail)[:500], "seconds": dt})
    tag = "PASS" if ok else "FAIL"
    brief = str(detail).replace("\n", " ")[:96]
    print(f"  [{tag}] {name} ({dt}s)  {brief}")
    return bool(ok)


def run(args, timeout=300, stdin_text=None):
    """
    跑一次 CLI。

    stdin_text 用于测管道场景（`... | re.py result --stdin`）。
    None = 关闭 stdin（默认），空串 = 给一个立即 EOF 的空管道——
    两者对被测程序是不同的输入，都要能测到。
    """
    p = subprocess.run([PY, *[str(a) for a in args]], capture_output=True, text=True,
                       input=stdin_text,
                       encoding="utf-8", errors="replace", timeout=timeout, cwd=str(HERE))
    return p.returncode, p.stdout, p.stderr


def jrun(args, timeout=300):
    """跑 CLI 并解析 JSON；失败返回 (code, None, raw)。"""
    code, out, err = run([*args, "--json"], timeout=timeout)
    try:
        return code, json.loads(out), out[:400]
    except Exception:
        return code, None, (out[:200] + " ||STDERR|| " + err[:200])


# ---------------------------------------------------------------- 样本构造器

def w(name: str, data: bytes) -> Path:
    p = TMP / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def mk_pe64(extra_sections: bool = True) -> Path:
    """手工构造一个最小但结构完整的 PE32+（含导入表）。"""
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)          # e_lfanew
    buf[0x40:0x44] = b"PE\x00\x00"
    # COFF: machine=x86-64, nsec=2, SizeOfOptionalHeader=240, Characteristics=EXECUTABLE_IMAGE
    struct.pack_into("<HHIIIHH", buf, 0x44, 0x8664, 2, 0x65000000, 0, 0, 240, 0x0002)
    opt = 0x40 + 24
    struct.pack_into("<H", buf, opt, 0x20B)          # PE32+
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)     # ImageBase
    struct.pack_into("<I", buf, opt + 32, 0x1000)          # SectionAlignment
    struct.pack_into("<I", buf, opt + 36, 0x200)           # FileAlignment
    struct.pack_into("<I", buf, opt + 56, 0x3000)          # SizeOfImage
    struct.pack_into("<I", buf, opt + 60, 0x200)           # SizeOfHeaders
    struct.pack_into("<H", buf, opt + 68, 3)               # Subsystem = CUI
    struct.pack_into("<H", buf, opt + 70, 0x8160)          # DllCharacteristics (ASLR|NX|...)
    struct.pack_into("<I", buf, opt + 108, 16)             # NumberOfRvaAndSizes
    struct.pack_into("<I", buf, opt + 16, 0x1000)          # AddressOfEntryPoint = .text RVA
    # 数据目录 1 = 导入表 → RVA 0x2000 (.idata), size 0x3C
    struct.pack_into("<II", buf, opt + 112 + 1 * 8, 0x2000, 0x3C)
    # 节表
    st = opt + 240
    buf[st:st + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, st + 8, 0x100, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, st + 36, 0x60000020)       # CODE|EXECUTE|READ
    buf[st + 40:st + 48] = b".idata\x00\x00"
    struct.pack_into("<IIII", buf, st + 48, 0x200, 0x2000, 0x200, 0x400)
    struct.pack_into("<I", buf, st + 76, 0xC0000040)       # INITIALIZED_DATA|READ|WRITE
    # .text 内容：一段可打印字符串 + 指令
    buf[0x200:0x240] = b"HelloReverse" + b"\x90" * 0x34
    # .idata：导入描述符 + 名字表
    idat = 0x400
    struct.pack_into("<IIIII", buf, idat, 0x2040, 0, 0, 0x2060, 0x2080)  # INT/Name/IAT
    struct.pack_into("<Q", buf, idat + 0x40, 0x2050 if False else 0x2050)  # INT[0] → Hint/Name
    struct.pack_into("<Q", buf, idat + 0x48, 0)            # INT 结束
    struct.pack_into("<H", buf, idat + 0x50, 0)            # Hint
    buf[idat + 0x52:idat + 0x52 + 12] = b"MessageBoxW\x00"
    buf[idat + 0x60:idat + 0x60 + 11] = b"USER32.dll\x00"
    struct.pack_into("<Q", buf, idat + 0x80, 0x2050)       # IAT[0]
    return w("sample_pe64.exe", bytes(buf))


def mk_elf64() -> Path:
    """手工构造最小 ELF64：含 PT_LOAD / PT_GNU_STACK / PT_DYNAMIC 与 .dynsym。"""
    buf = bytearray(0x600)
    buf[0:4] = b"\x7fELF"
    buf[4], buf[5], buf[6], buf[7] = 2, 1, 1, 3        # 64bit / LE / version / Linux
    # 布局：0x000 头 | 0x040 PH×3 | 0x200 .text | 0x280 .dynamic | 0x2C0 .dynsym
    #       0x300 .dynstr | 0x400 .shstrtab | 0x480 节头表×6
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 62, 1, 0x1000, 0x40, 0x480, 0, 64, 56, 3, 64, 6, 5)
    # PH0 PT_LOAD(R|X)
    struct.pack_into("<IIQQQQQQ", buf, 0x40, 1, 5, 0x200, 0x1000, 0, 0x40, 0x40, 0x1000)
    # PH1 PT_GNU_STACK(RW → 无 X 位 = NX 开启)
    struct.pack_into("<IIQQQQQQ", buf, 0x40 + 56, 0x6474E551, 6, 0, 0, 0, 0, 0, 0x10)
    # PH2 PT_DYNAMIC → .dynamic @0x280
    struct.pack_into("<IIQQQQQQ", buf, 0x40 + 112, 2, 6, 0x280, 0x2000, 0, 0x20, 0x20, 8)
    # .text
    buf[0x200:0x220] = b"/bin/sh\x00" + b"\x90" * 0x18
    # .dynamic：DT_NEEDED(1) → .dynstr+25 (libc.so.6)；DT_NULL
    struct.pack_into("<QQ", buf, 0x280, 1, 25)
    struct.pack_into("<QQ", buf, 0x290, 0, 0)
    # .dynsym：printf(@1) 与 __stack_chk_fail(@8)
    struct.pack_into("<IBBHQQ", buf, 0x2C0, 1, 0x12, 0, 0, 0, 0)
    struct.pack_into("<IBBHQQ", buf, 0x2C0 + 24, 8, 0x12, 0, 0, 0, 0)
    # .dynstr
    dynstr = b"\x00printf\x00__stack_chk_fail\x00libc.so.6\x00"
    buf[0x300:0x300 + len(dynstr)] = dynstr
    # .shstrtab
    names = b"\x00.text\x00.dynamic\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    buf[0x400:0x400 + len(names)] = names
    n_text = 1
    n_dyna = n_text + len(b".text\x00")
    n_sym = n_dyna + len(b".dynamic\x00")
    n_str = n_sym + len(b".dynsym\x00")
    n_sh = n_str + len(b".dynstr\x00")
    # 节头表：0 NULL | 1 .text | 2 .dynamic | 3 .dynsym | 4 .dynstr | 5 .shstrtab
    sh = 0x480
    struct.pack_into("<IIQQQQIIQQ", buf, sh, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, sh + 64, n_text, 1, 0x6, 0x1000, 0x200, 0x40, 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, sh + 128, n_dyna, 6, 0x3, 0x2000, 0x280, 0x20, 4, 0, 8, 16)
    struct.pack_into("<IIQQQQIIQQ", buf, sh + 192, n_sym, 11, 0x2, 0x2000, 0x2C0, 48, 4, 0, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", buf, sh + 256, n_str, 3, 0x2, 0, 0x300, len(dynstr), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, sh + 320, n_sh, 3, 0, 0, 0x400, len(names), 0, 0, 1, 0)
    return w("sample_elf64.bin", bytes(buf))


def mk_macho64() -> Path:
    """手工构造最小 Mach-O 64（含 LC_SEGMENT_64 + LC_LOAD_DYLIB）。"""
    buf = bytearray(0x2000)
    buf[0:4] = b"\xcf\xfa\xed\xfe"          # MH_MAGIC_64 (小端存储)
    ncmds = 2
    seg_size = 72 + 80
    dylib_name = b"/usr/lib/libSystem.B.dylib"
    dylib_size = 24 + ((len(dylib_name) + 3) // 4) * 4
    sizeofcmds = seg_size + dylib_size
    struct.pack_into("<iiIIII", buf, 4, 0x01000007, 3, 2, ncmds, sizeofcmds, 0)
    # LC_SEGMENT_64
    lc = 32
    struct.pack_into("<II", buf, lc, 0x19, seg_size)
    buf[lc + 8:lc + 24] = b"__TEXT\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQQQiiII", buf, lc + 24, 0x100000000, 0x1000, 0, 0x1000, 7, 5, 1, 0)
    s = lc + 72
    buf[s:s + 16] = b"__text\x00" + b"\x00" * 10
    buf[s + 16:s + 32] = b"__TEXT\x00" + b"\x00" * 10
    struct.pack_into("<QQI", buf, s + 32, 0x100001000, 0x100, 0x1000)
    # LC_LOAD_DYLIB
    lc2 = lc + seg_size
    struct.pack_into("<II", buf, lc2, 0xC, dylib_size)
    struct.pack_into("<I", buf, lc2 + 8, 24)     # name offset
    buf[lc2 + 24:lc2 + 24 + len(dylib_name)] = dylib_name
    buf[0x1000:0x1040] = b"HelloMachO" + b"\x90" * 0x36
    return w("sample_macho64.bin", bytes(buf))


def mk_apk() -> Path:
    """用 zipfile 构造一个带加固特征的 APK。"""
    p = TMP / "sample.apk"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 200)
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 500)
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 100)
        z.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF" + b"\x00" * 64)
        z.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")
        z.writestr("assets/big.dat", os.urandom(300 * 1024))
    return p


def mk_jar() -> Path:
    p = TMP / "sample.jar"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: com.demo.Main\r\n\r\n")
        z.writestr("com/demo/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x10" + b"\x00" * 40)
    return p


def mk_pyc() -> Path:
    import py_compile
    src = TMP / "sample_src.py"
    src.write_text("def secret_token():\n    return 'AKIAIOSFODNN7EXAMPLE'\n", encoding="utf-8")
    out = TMP / "sample.pyc"
    py_compile.compile(str(src), cfile=str(out), doraise=True)
    return out


def mk_wasm() -> Path:
    buf = bytearray(b"\x00asm")
    buf += struct.pack("<I", 1)
    payload = bytearray()
    payload += bytes([1])                 # export count
    payload += bytes([3]) + b"run"        # name "run"
    payload += bytes([0])                 # kind = func
    payload += bytes([0])                 # index
    buf += bytes([7, len(payload)]) + payload
    return w("sample.wasm", bytes(buf))


def mk_sqlite() -> Path:
    import sqlite3
    p = TMP / "sample.db"
    if p.exists():                      # 允许同一轮自检里重复构造
        p.unlink()
    con = sqlite3.connect(str(p))
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, token TEXT)")
    con.executemany("INSERT INTO users VALUES (?,?,?)", [(1, "alice", "tok1"), (2, "bob", "tok2")])
    con.execute("CREATE VIEW v_users AS SELECT id FROM users")
    con.commit()
    con.close()
    return p


def mk_firmware() -> Path:
    return w("sample_fw.bin", b"hsqs" + os.urandom(4096))


def mk_javaclass() -> Path:
    return w("Sample.class", b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, 20))


def mk_dex() -> Path:
    """构造一个 DEX 头 + 字符串池的最小可用样本。"""
    buf = bytearray(0x200)
    buf[0:8] = b"dex\n035\x00"
    strs = [b"Lcom/demo/Main;", b"onCreate"]
    pool = bytearray()
    offs = []
    pool_base = 0x70 + 4 * len(strs)      # 字符串池紧跟 string_ids 数组之后
    for s in strs:
        offs.append(pool_base + len(pool))
        pool += bytes([len(s)]) + s + b"\x00"
    struct.pack_into("<I", buf, 32, 0x200)        # file_size
    struct.pack_into("<I", buf, 36, 0x70)         # header_size
    struct.pack_into("<I", buf, 40, 0x12345678)   # endian_tag
    struct.pack_into("<I", buf, 56, len(strs))    # string_ids_size
    struct.pack_into("<I", buf, 60, 0x70)         # string_ids_off
    struct.pack_into("<I", buf, 64, len(strs))    # type_ids_size
    struct.pack_into("<I", buf, 68, 0x100)        # type_ids_off
    struct.pack_into("<I", buf, 96, 1)            # class_defs_size
    ids = b"".join(struct.pack("<I", o) for o in offs)
    buf[0x70:0x70 + len(ids)] = ids
    buf[0x70 + len(ids):0x70 + len(ids) + len(pool)] = pool
    buf[0x100:0x104] = struct.pack("<I", 0)       # type_ids[0] → string 0
    return w("sample.dex", bytes(buf[:0x200]))


def mk_strings_file() -> Path:
    parts = []
    expect = []
    pos = 0
    for s in (b"https://api.example.com/v1/report", b"192.168.1.100", b"AKIAIOSFODNN7EXAMPLE",
              b"C:\\Windows\\System32\\drivers\\etc\\hosts", b"CreateRemoteThread"):
        parts.append(b"\x00" * 16 + s + b"\x00" * 16)
        expect.append((pos + 16, s.decode()))
        pos += 16 + len(s) + 16
    # UTF-16LE：ASCII-in-UTF16（与 GNU strings -e l 一致）
    utf16 = "HiddenConfigValue".encode("utf-16-le")
    parts.append(b"\x00" * 8 + utf16 + b"\x00" * 8)
    expect.append((pos + 8, "HiddenConfigValue"))
    # 中文 UTF-16LE（需显式 --encoding utf16cjk 才提取）
    cjk = "管理员密码".encode("utf-16-le")
    parts.append(b"\x00" * 8 + cjk + b"\x00" * 8)
    pos = len(b"".join(parts)) - len(cjk) - 8
    cjk_expect = (pos, "管理员密码")
    return w("sample_strings.bin", b"".join(parts)), expect, cjk_expect


def mk_carve_file() -> Path:
    blob = bytearray(b"\x11" * 512)
    png = b"\x89PNG\r\n\x1a\n" + os.urandom(256)
    blob += png
    blob += b"\x22" * 256
    z = b"PK\x03\x04" + os.urandom(256)
    blob += z
    blob += os.urandom(256)
    return w("sample_carve.bin", bytes(blob))


def mk_big(path: Path, size_mb: int = 100) -> Path:
    """生成大文件：可打印段与随机段交替，模拟真实二进制。"""
    block = os.urandom(64 * 1024) + b"A" * 4096
    with open(path, "wb") as f:
        written = 0
        target = size_mb * 1024 * 1024
        while written < target:
            f.write(block)
            written += len(block)
    return path


# ---------------------------------------------------------------- 用例

def t_pe_synthetic():
    p = mk_pe64()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    d = (data or {}).get("detail", {})
    if data.get("format") != "pe":
        return False, f"格式识别为 {data.get('format')}"
    if d.get("arch") != "x86-64":
        return False, f"架构 {d.get('arch')}"
    dlls = {m["dll"] for m in d.get("imports", [])}
    if "USER32.dll" not in dlls:
        return False, f"导入表未解析出 USER32.dll：{dlls}"
    fns = [f["name"] for m in d.get("imports", []) for f in m["functions"]]
    if "MessageBoxW" not in fns:
        return False, f"导入函数缺失：{fns[:5]}"
    if len(d.get("sections", [])) != 2:
        return False, f"节数 {len(d.get('sections', []))}"
    return True, f"arch={d['arch']} 导入={d['import_module_count']} 节={[s['name'] for s in d['sections']]}"


def t_elf_synthetic():
    p = mk_elf64()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    d = (data or {}).get("detail", {})
    if data.get("format") != "elf":
        return False, f"格式 {data.get('format')}"
    cs = d.get("checksec") or {}
    if cs.get("NX") is not True:
        return False, f"NX 判定错误：{cs}"
    if cs.get("Canary") is not True:
        return False, f"Canary 判定错误（应检出 __stack_chk_fail）：{cs}"
    if cs.get("PIE") is not False:
        return False, f"PIE 判定错误（ET_EXEC 应为 False）：{cs}"
    if d.get("needed") != ["libc.so.6"]:
        return False, f"DT_NEEDED={d.get('needed')}"
    if "printf" not in (d.get("dynamic_symbols_sample") or []):
        return False, f"符号未解析：{d.get('dynamic_symbols_sample')[:5]}"
    if d.get("arch") != "x86-64":
        return False, f"架构 {d.get('arch')}"
    return True, f"arch={d['arch']} checksec={cs} needed={d['needed']}"


def t_macho_synthetic():
    p = mk_macho64()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    d = (data or {}).get("detail", {})
    if data.get("format") != "macho64":
        return False, f"格式 {data.get('format')}"
    if d.get("filetype") != "EXECUTE":
        return False, f"filetype {d.get('filetype')}"
    if not any("libSystem" in x for x in (d.get("dylibs") or [])):
        return False, f"依赖库缺失：{d.get('dylibs')}"
    names = [s["name"] for s in (d.get("sections") or [])]
    if "__text" not in names:
        return False, f"节名 {names}"
    return True, f"arch={d.get('arch')} dylibs={d.get('dylibs')} sections={names}"


def t_apk_synthetic():
    p = mk_apk()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    d = (data or {}).get("detail", {})
    if d.get("subtype") != "apk":
        return False, f"subtype={d.get('subtype')}"
    apk = d.get("apk") or {}
    if not any("360" in h["vendor"] for h in apk.get("packer_hits", [])):
        return False, f"加固特征未命中：{apk.get('packer_hits')}"
    if "arm64-v8a" not in (apk.get("abis") or []):
        return False, f"ABI={apk.get('abis')}"
    if apk.get("packer_suspected") is not True:
        return False, "packer_suspected 应为 True"
    return True, f"加固命中={[h['vendor'] for h in apk['packer_hits']]} abis={apk['abis']}"


def t_jar_synthetic():
    p = mk_jar()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    d = (data or {}).get("detail", {})
    if d.get("subtype") != "jar":
        return False, f"subtype={d.get('subtype')}"
    jar = d.get("jar") or {}
    if jar.get("main_class") != "com.demo.Main":
        return False, f"Main-Class={jar.get('main_class')}"
    return True, f"class_count={jar.get('class_count')} main={jar.get('main_class')}"


def t_pyc_real():
    """本机编出的 pyc：版本号必须来自实测，verified 必须是**表里的真值**。

    【已修 bug】这里原来断言 `version_verified_locally is True`，等于要求
    「跑测试的解释器必须正好落在实测过的版本里」。PYC_MAGIC 只对 3.10/3.13/
    3.14 标 True，于是本机 3.12 必挂，而 GitHub Actions 恰好跑 3.13 ——
    CI 全绿，缺陷只在本机可见。

    verified 是**关于魔数表**的事实，不是关于跑测试的解释器的：它回答
    「这个版本的 magic 我们真的实机比对过吗」。所以正确的断言是查真值表：
      * 报告版本 == 当前解释器版本（这条不变，它才是本用例真正要守的）；
      * verified == PYC_MAGIC[当前魔数] 里的那一列，
        即「在实测清单里 → True，不在 → False」。
    后者两边都能失败：本该 True 却报 False 是丢了实测锚点，本该 False 却
    报 True 是**对外谎称已验证** —— 后者更严重，同样要拦。
    """
    import lib_formats as FT

    p = mk_pyc()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    d = (data or {}).get("detail", {})
    if data.get("format") != "pyc":
        return False, f"格式 {data.get('format')}"
    want = f"{sys.version_info.major}.{sys.version_info.minor}"
    if d.get("python_version") != want:
        return False, f"版本 {d.get('python_version')} != {want}"

    # 真值表查表：不看「必须是 True」，看「必须等于表里那一格」。
    conv = d.get("magic_conventional")
    table = FT.PYC_MAGIC.get(conv, (None, False))
    want_verified = table[1]
    got_verified = d.get("version_verified_locally")
    if got_verified is not want_verified:
        if want_verified:
            return False, (f"魔数 {conv}（python {want}）在实测清单里，"
                           f"却报了 version_verified_locally={got_verified}："
                           f"实测锚点丢了")
        return False, (f"魔数 {conv}（python {want}）不在实测清单里，"
                       f"却报了 version_verified_locally={got_verified}："
                       f"对外谎称已验证")

    # 说明文案必须与表同步：标了推定就必须给出提示，且提示里点名的实测
    # 版本集合要跟 PYC_VERIFIED_VERSIONS 一致（防止文案再次手写漂移）。
    note = d.get("note")
    if got_verified:
        if note is not None:
            return False, f"已验证却仍带推定提示：{note}"
    else:
        if not note:
            return False, "未实测却没有推定说明，调用方无从区分"
        if note != FT.PYC_UNVERIFIED_NOTE:
            return False, (f"推定说明与常量不一致：{note!r} != "
                           f"{FT.PYC_UNVERIFIED_NOTE!r}")
    # 上一条只在「当前解释器未实测」时走到；CI 跑的是 3.13（表中标 True），
    # 于是文案的内容在 CI 上永远不会被检查。这里直接对常量本身断言一次，
    # 让两个平台都覆盖到「文案点名的版本集合 == 表里 verified 的集合」。
    for ver, verified in FT.PYC_MAGIC.values():
        if verified and ver not in FT.PYC_UNVERIFIED_NOTE:
            return False, (f"推定说明漏掉了实测版本 {ver}："
                           f"{FT.PYC_UNVERIFIED_NOTE}")
    if not FT.PYC_VERIFIED_VERSIONS:
        return False, "实测版本清单为空，说明文案会退化成自相矛盾的句子"

    return True, (f"python_version={d.get('python_version')} "
                  f"magic={conv} verified={got_verified}（表值一致）")


def t_wasm_synthetic():
    p = mk_wasm()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    d = (data or {}).get("detail", {})
    if data.get("format") != "wasm":
        return False, f"格式 {data.get('format')}"
    ex = d.get("exports") or []
    if not ex or ex[0].get("name") != "run":
        return False, f"导出解析失败：{ex}"
    return True, f"exports={[e['name'] for e in ex]}"


def t_sqlite_synthetic():
    p = mk_sqlite()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    d = (data or {}).get("detail", {})
    if data.get("format") != "sqlite":
        return False, f"格式 {data.get('format')}"
    if d.get("table_count") != 1:
        return False, f"表数 {d.get('table_count')}"
    if (d.get("row_counts") or {}).get("users") != 2:
        return False, f"行数 {d.get('row_counts')}"
    if d.get("view_count") != 1:
        return False, f"视图数 {d.get('view_count')}"
    return True, f"tables={d.get('table_count')} views={d.get('view_count')} rows={d.get('row_counts')}"


def t_class_ambiguity():
    """0xCAFEBABE 既可能是 Java class 也可能是 Mach-O fat，验证歧义消解。"""
    p = mk_javaclass()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    if data.get("format") != "class":
        return False, f"应判定为 class，实际 {data.get('format')}"
    d = (data or {}).get("detail", {})
    if d.get("java_version") != "8":
        return False, f"major 52 应为 Java 8，实际 {d.get('java_version')}"
    return True, f"消解为 class，java_version={d.get('java_version')}"


def t_dex_synthetic():
    p = mk_dex()
    code, data, raw = jrun([str(CLI), "identify", str(p)])
    d = (data or {}).get("detail", {})
    if data.get("format") != "dex035":
        return False, f"格式 {data.get('format')}"
    ss = d.get("strings_sample") or []
    if "Lcom/demo/Main;" not in ss:
        return False, f"字符串池解析失败：{ss[:5]}"
    return True, f"strings={ss[:3]} class_count={d.get('class_count')}"


def t_firmware_synthetic():
    p = mk_firmware()
    code, data, raw = jrun([str(CLI), "plan", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if (data or {}).get("route") != "firmware":
        return False, f"路由 {(data or {}).get('route')}"
    return True, f"路由 firmware，步骤 {len(data.get('steps', []))} 步"


def t_strings_offsets():
    p, expect, _ = mk_strings_file()
    code, data, raw = jrun([str(CLI), "strings", str(p), "--min", "6", "--encoding", "ascii,utf16le"])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    items = (data or {}).get("items", [])
    found = {it["value"]: it["offset"] for it in items}
    for off, val in expect:
        if val not in found:
            return False, f"未找到 {val!r}（现有 {list(found)[:8]}）"
        if found[val] != off:
            return False, f"{val!r} 偏移 {found[val]} != 期望 {off}"
    offs = [it["offset"] for it in items]
    if len(offs) != len(set(offs)):
        return False, f"存在重复偏移（去重逻辑有 bug）：{len(offs)} vs {len(set(offs))}"
    cats = (data or {}).get("categories", {})
    if "url" not in cats or "aws_key" not in cats or "ipv4" not in cats:
        return False, f"分类缺失：{cats}"
    return True, f"{len(items)} 条，分类 {cats}"


def t_strings_chunk_boundary():
    """字符串跨 1MB 块边界时必须完整输出且不重复。"""
    p = TMP / "boundary.bin"
    marker = b"X" * 6000                       # 远大于单块内任何切分
    with open(p, "wb") as f:
        f.write(b"\x00" * (CHUNK_MB * 1024 * 1024 - 3000))
        f.write(marker)
        f.write(b"\x00" * 1000)
    code, data, raw = jrun([str(CLI), "strings", str(p), "--min", "100"])
    items = (data or {}).get("items", [])
    hits = [it for it in items if it["value"] == marker.decode()]
    if len(hits) != 1:
        return False, f"跨块字符串应恰好输出 1 次，实际 {len(hits)}（长度 {[len(h['value']) for h in hits]}）"
    if hits and hits[0]["offset"] != CHUNK_MB * 1024 * 1024 - 3000:
        return False, f"偏移错误：{hits[0]['offset']}"
    return True, f"跨块字符串完整输出，偏移 0x{hits[0]['offset']:X}"


def t_strings_cjk():
    """中文 UTF-16LE 需显式开启 utf16cjk；默认不开启以避免随机数据误报。"""
    p, _, cjk_expect = mk_strings_file()
    code, data, raw = jrun([str(CLI), "strings", str(p), "--min", "4",
                            "--encoding", "ascii,utf16le,utf16cjk"])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    hits = [it for it in (data or {}).get("items", []) if it["value"] == cjk_expect[1]]
    if len(hits) != 1:
        return False, f"CJK 串应命中 1 次，实际 {len(hits)}"
    if hits[0]["offset"] != cjk_expect[0]:
        return False, f"偏移 {hits[0]['offset']} != {cjk_expect[0]}"
    # 默认模式不应产出 CJK（避免误报）
    code2, d2, _ = jrun([str(CLI), "strings", str(p), "--min", "4"])
    if any(it["value"] == cjk_expect[1] for it in (d2 or {}).get("items", [])):
        return False, "默认模式不应输出 CJK 串（会产生大量误报）"
    return True, f"utf16cjk 命中 @0x{hits[0]['offset']:X}，默认模式已过滤"


def t_carve():
    p = mk_carve_file()
    code, data, raw = jrun([str(CLI), "carve", str(p)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    keys = [h["key"] for h in (data or {}).get("hits", [])]
    offs = {h["key"]: h["offset"] for h in (data or {}).get("hits", [])}
    if "png" not in keys:
        return False, f"未雕刻出 PNG：{keys}"
    if offs.get("png") != 512:
        return False, f"PNG 偏移 {offs.get('png')} != 512"
    if offs.get("zip") != 512 + 264 + 256:
        return False, f"ZIP 偏移 {offs.get('zip')} != {512 + 264 + 256}"
    return True, f"命中 {keys} @ {offs}"


def t_carve_extract():
    p = mk_carve_file()
    outdir = TMP / "carved"
    code, data, raw = jrun([str(CLI), "carve", str(p), "--out", str(outdir)])
    ex = (data or {}).get("extracted", [])
    if not ex:
        return False, f"未落盘：{raw}"
    for e in ex:
        if not os.path.exists(e["file"]):
            return False, f"文件不存在：{e['file']}"
    return True, f"落盘 {len(ex)} 个，共 {data.get('written_bytes')} 字节"


def t_diff():
    a = w("diff_a.bin", b"A" * 1000 + b"SECRET_OLD" + b"B" * 1000)
    b = w("diff_b.bin", b"A" * 1000 + b"SECRET_NEWXX" + b"B" * 1000)
    code, data, raw = jrun([str(CLI), "diff", str(a), str(b)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if data.get("similarity", 1) >= 1:
        return False, f"相似度不应为 1：{data.get('similarity')}"
    r = data.get("changed_ranges") or []
    if not r or r[0]["start"] > 1100 or r[0]["end"] < 1000:
        return False, f"变更区间不合理：{r}"
    # 相同文件必须判定 identical
    code2, d2, _ = jrun([str(CLI), "diff", str(a), str(a)])
    if not (d2 or {}).get("identical"):
        return False, "相同文件未判定为 identical"
    return True, f"相似度 {data.get('similarity')}，区间 {r[0]}"


def t_real_pe():
    """实机验证：用系统里的真实 PE 跑一遍。"""
    cands = [r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\kernel32.dll",
             r"C:\Windows\System32\calc.exe"]
    target = next((c for c in cands if os.path.exists(c)), None)
    if not target:
        return None, "跳过（未找到系统 PE 样本）"
    code, data, raw = jrun([str(CLI), "triage", target, "--max-items", "500"])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if data.get("identify", {}).get("format") != "pe":
        return False, f"格式 {data.get('identify', {}).get('format')}"
    det = data["identify"].get("detail", {})
    if not det.get("sections"):
        return False, "未解析出节表"
    if not det.get("import_module_count"):
        return False, "未解析出导入表"
    return True, (f"{os.path.basename(target)}: arch={det.get('arch')} "
                  f"导入模块={det.get('import_module_count')} 函数={det.get('import_function_count')} "
                  f"节={len(det.get('sections', []))} PDB={bool(det.get('pdb_path'))} "
                  f"加壳等级={data.get('packer', {}).get('level')}")


def t_real_pyc():
    """
    实机：用本机标准库的 .pyc 验证版本识别。

    这里**不能写死路径**。原实现把用户名和 Python 版本都焊进了字符串
    （`C:/Users/<用户名>/.workbuddy/binaries/python/versions/3.13.12/...`）——
    换一台机器或换一个 Python 版本就再也找不到样本，用例会静默退化成
    "跳过"。于是"pyc 版本识别"这条能力**在别人机器上从未真正被验证过**，
    而输出里只会看到一个无害的"跳过"。改成从当前解释器自己的标准库
    目录推断，到哪台机器都成立。
    """
    import glob
    import sysconfig
    pats = []
    try:
        paths = sysconfig.get_paths()
        for key in ("stdlib", "platstdlib"):
            base = paths.get(key)
            if base:
                pats.append(os.path.join(base, "**", "__pycache__", "*.pyc"))
        # 兜底：解释器目录及其父目录下的 Lib/（Windows 上 sysconfig
        # 指到 DLLs 的情况）
        here = os.path.dirname(PY)
        pats.append(os.path.join(here, "Lib", "__pycache__", "*.pyc"))
        pats.append(os.path.join(os.path.dirname(here), "Lib",
                                 "__pycache__", "*.pyc"))
    except Exception:  # lint:ok 推断失败就退回"跳过"，由 found 为空体现
        pass
    pats = [p for p in pats if p]
    found = []
    for pt in pats:
        found = glob.glob(pt, recursive=True)[:3]
        if found:
            break
    if not found:
        return None, "跳过（未找到系统 pyc）"
    code, data, raw = jrun([str(CLI), "identify", found[0]])
    d = (data or {}).get("detail", {})
    if (data or {}).get("format") != "pyc":
        return False, f"格式 {(data or {}).get('format')}：{raw}"
    return True, f"{os.path.basename(found[0])} → python {d.get('python_version')}（验证={d.get('version_verified_locally')}）"


def t_real_dotnet():
    """实机：.NET 程序集必须识别为托管，且不能因「无原生导入表」被误判加壳。"""
    import glob
    pats = [r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\*\System.Private.CoreLib.dll",
            r"C:\Windows\Microsoft.NET\Framework64\*\mscorlib.dll"]
    found = []
    for pt in pats:
        found = glob.glob(pt)
        if found:
            break
    if not found:
        return None, "跳过（本机无 .NET 程序集）"
    code, data, raw = jrun([str(CLI), "identify", found[0]])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    det = (data or {}).get("detail", {})
    if not det.get("is_dotnet"):
        return False, f"未识别为 .NET 程序集：{data.get('format')}"
    if det.get("packer_suspected"):
        return False, f"托管程序集不应判为疑似加壳，却命中了：{det.get('packer_signals')}"
    return True, (f"{os.path.basename(found[0])}: is_dotnet=True "
                  f"file_kind={det.get('file_kind')} PDB={det.get('pdb_path')}")


def t_empty_file():
    p = w("empty.bin", b"")
    code, data, raw = jrun([str(CLI), "triage", p])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    return True, f"空文件不崩溃，format={data.get('identify', {}).get('format')}"


# ---------------------------------------------------------------- 指令解码层

# x86-64 指令向量：(字节, 期望长度, 期望文本, 说明)
# 期望文本对齐 objdump 的 Intel 语法；以 "?" 结尾的表示只校验长度。
# 跳转目标按 vma_base=0x1000 计算（= 0x1000 + 指令长度 + rel）。
X86_VECTORS = [
    ("48 89 e5", 3, "mov rbp, rsp", "REX.W mov r/m64, r64"),
    ("55", 1, "push rbp", "push 默认 64 位"),
    ("41 54", 2, "push r12", "REX.B push"),
    ("48 83 ec 20", 4, "sub rsp, 0x20", "栈帧分配"),
    ("48 8d 05 00 10 00 00", 7, "lea rax, [rip+0x1000]", "RIP 相对，lea 不带 size 前缀"),
    ("48 8b 04 25 00 10 00 00", 8, "mov rax, qword ptr [0x1000]", "SIB 绝对寻址"),
    ("48 8b 04 c8", 4, "mov rax, qword ptr [rax+rcx*8]", "SIB base+index*8"),
    ("48 8b 44 18 08", 5, "mov rax, qword ptr [rax+rbx+0x8]", "SIB + disp8"),
    ("48 8b 84 98 00 10 00 00", 8, "mov rax, qword ptr [rax+rbx*4+0x1000]", "SIB + disp32"),
    ("48 8b 45 08", 4, "mov rax, qword ptr [rbp+0x8]", "mod=1 disp8"),
    ("48 8b 45 f8", 4, "mov rax, qword ptr [rbp-0x8]", "负 disp8"),
    ("48 8b 00", 3, "mov rax, qword ptr [rax]", "mod=0 无 disp"),
    ("c3", 1, "ret", "返回"),
    ("c2 08 00", 3, "ret 0x8", "带立即数返回"),
    ("e8 00 00 00 00", 5, "call 0x1005", "相对调用（目标含指令长度）"),
    ("e9 00 00 00 00", 5, "jmp 0x1005", "相对跳转"),
    ("74 05", 2, "je 0x1007", "短跳转"),
    ("0f 84 00 00 00 00", 6, "je 0x1006", "近跳转"),
    ("eb fe", 2, "jmp 0x1000", "自跳死循环"),
    ("ff 15 00 10 00 00", 6, "call qword ptr [rip+0x1000]", "间接调用"),
    ("ff 25 00 10 00 00", 6, "jmp qword ptr [rip+0x1000]", "间接跳转"),
    ("ff d0", 2, "call rax", "寄存器间接调用"),
    ("ff e0", 2, "jmp rax", "寄存器间接跳转"),
    ("f3 0f 1e fa", 4, "endbr64", "CET landing pad"),
    ("f3 0f 1e fb", 4, "endbr32", "CET 32 位"),
    ("f3 48 0f 1e fa", 5, "endbr64", "前缀顺序不影响"),
    ("0f 05", 2, "syscall", "系统调用"),
    ("cc", 1, "int3", "断点"),
    ("48 b8 78 56 34 12 78 56 34 12", 10, "mov rax, 0x1234567812345678", "movabs imm64"),
    ("b8 05 00 00 00", 5, "mov eax, 0x5", "imm32"),
    ("66 b8 05 00", 4, "mov ax, 0x5", "0x66 覆盖 operand-size"),
    ("48 c7 c0 01 00 00 00", 7, "mov rax, 0x1", "Grp: mov r/m64, imm32"),
    ("83 f8 05", 3, "cmp eax, 0x5", "Grp1 imm8 符号扩展"),
    ("85 c0", 2, "test eax, eax", "test"),
    ("0f b6 c0", 3, "movzx eax, al", "movzx"),
    ("0f bf c0", 3, "movsx eax, ax", "movsx"),
    ("48 63 c0", 3, "movsxd rax, eax", "movsxd 是 3 字节，无立即数"),
    ("c9", 1, "leave", "leave"),
    ("0f 31", 2, "rdtsc", "rdtsc"),
    ("48 0f af c1", 4, "imul rax, rcx", "imul"),
    ("64 48 8b 04 25 30 00 00 00", 9, "mov rax, qword ptr fs:[0x30]", "读 PEB（反调试关键）"),
    ("65 48 8b 04 25 60 00 00 00", 9, "mov rax, qword ptr gs:[0x60]", "读 TEB（WOW64）"),
    # --- SSE / AVX / AVX-512 ---
    ("0f 57 c0", 3, "xorps xmm0, xmm0", "SSE 两操作数"),
    ("c5 f8 57 c0", 4, "vxorps xmm0, xmm0, xmm0", "VEX2：vvvv 是第一个源"),
    ("c5 f0 57 c1", 4, "vxorps xmm0, xmm1, xmm1", "VEX2 vvvv=1"),
    ("c5 f9 6f c1", 4, "vmovdqa xmm0, xmm1", "VEX2 NDD：不用 vvvv"),
    ("c5 f9 6f 00", 4, "vmovdqa xmm0, xmmword ptr [rax]", "VEX2 NDD 内存源"),
    ("c5 fa 7f 00", 4, "vmovdqu xmmword ptr [rax], xmm0", "VEX2 store 方向"),
    ("c4 e3 f9 14 c1 05", 6, "vpextrb rcx, xmm0, 0x5", "VEX3 0F3A：NDD + imm8"),
    ("c4 e2 79 1d c1", 5, "vpabsw xmm0, xmm1", "VEX3 0F38 NDD"),
    ("62 f1 fd 49 6f 00", 6, "vmovdqa zmm0{k1}, zmmword ptr [rax]", "EVEX 掩码 k1"),
    ("62 f1 7c 48 6f 00", 6, "vmovdqa? ", "EVEX 无掩码（aaa=0）"),
    # --- 串指令：memcpy/memset/strlen 的识别依据，长度错一字节整段流就错位 ---
    ("f3 a4", 2, "rep movsb", "串指令无立即数（曾误带 Ib 多吃一字节）"),
    ("f3 a5", 2, "rep movsd", "32 位 movs 后缀 d"),
    ("48 f3 a5", 3, "rep movsq", "REX.W 后缀 q"),
    ("f3 aa", 2, "rep stosb", "memset 特征"),
    ("48 f3 ab", 3, "rep stosq", "memset 64 位特征"),
    ("f2 ae", 2, "repne scasb", "strlen/strchr 特征"),
    ("f3 a6", 2, "rep cmpsb", "memcmp 特征"),
    ("66 f3 a5", 3, "rep movsw", "16 位后缀 w"),
    # --- 强制前缀（mandatory prefix）：同一 opcode 四条不同指令 ---
    ("f3 0f 6f 01", 4, "movdqu xmm0, xmmword ptr [rcx]", "F3=movdqu，不是 movdqa/带 rep"),
    ("66 0f 6f 01", 4, "movdqa xmm0, xmmword ptr [rcx]", "66=movdqa"),
    ("f3 0f 58 c1", 4, "addss xmm0, xmm1", "F3=标量单精度"),
    ("f2 0f 58 c1", 4, "addsd xmm0, xmm1", "F2=标量双精度"),
    ("0f 58 c1", 3, "addps xmm0, xmm1", "无前缀=packed 单精度"),
    ("66 0f 58 c1", 4, "addpd xmm0, xmm1", "66=packed 双精度"),
    ("f3 0f b8 c0", 4, "popcnt eax, eax", "F3 0F B8"),
    ("f3 0f bc c0", 4, "tzcnt eax, eax", "F3 0F BC（不是 bsf）"),
    ("f3 0f bd c0", 4, "lzcnt eax, eax", "F3 0F BD（不是 bsr）"),
    ("f2 0f c2 00 00", 5, "cmpsd xmm0, xmmword ptr [rax], 0x0", "F2=cmpsd，imm8 不能丢"),
    ("66 0f 70 c1 1b", 5, "pshufd xmm0, xmm1, 0x1b", "pshufd 带 imm8 掩码"),
    ("f3 0f 70 c1 1b", 5, "pshufhw xmm0, xmm1, 0x1b", "F3=pshufhw"),
    ("f2 0f 70 c1 1b", 5, "pshuflw xmm0, xmm1, 0x1b", "F2=pshuflw"),
    ("f0 ff 41 10", 4, "lock inc dword ptr [rcx+0x10]", "lock 前缀必须可见"),
]

ARM64_VECTORS = [
    ("1f 20 03 d5", 4, "nop", "nop"),
    ("c0 03 5f d6", 4, "ret x30", "返回"),
    ("20 00 80 d2", 4, "movz x0, #1, lsl #0", "宽立即数"),
    ("ff 43 00 d1", 4, "sub sp, sp, #16", "栈帧分配（31=sp）"),
    ("fd 7b bf a9", 4, "stp x29, x30, [sp, #-16]!", "前变址，必须带 !"),
    ("fd 7b c1 a8", 4, "ldp x29, x30, [sp], #16", "后变址：先取后加"),
    ("e0 03 1f aa", 4, "mov x0, xzr", "ORR 的 MOV 别名（Rm=31 是 zr）"),
    ("e2 03 08 aa", 4, "mov x2, x8", "ORR 的 MOV 别名"),
    ("00 00 00 94", 4, "bl 0x1000", "相对调用"),
    ("01 00 00 14", 4, "b 0x1004", "相对跳转"),
    ("e1 0b 40 f9", 4, "ldr x1, [sp+0x10]", "无符号偏移载入"),
    ("e1 0f 00 f9", 4, "str x1, [sp+0x18]", "无符号偏移存储"),
    ("3f 00 00 eb", 4, "cmp x1, x0", "SUBS 的 CMP 别名（不是 subs sp）"),
    ("1f 00 00 71", 4, "cmp w0, #0", "SUBS imm 的 CMP 别名"),
    ("81 00 00 54", 4, "b.ne 0x1010", "条件分支"),
    ("00 04 00 91", 4, "add x0, x0, #1", "立即数加法"),
    ("08 00 40 f9", 4, "ldr x8, [x0]", "偏移为 0 时不显示 +0x0"),
    ("00 01 3f d6", 4, "blr x8", "寄存器间接调用"),
]


def _check_vectors(mod, vectors, vma_base=0x1000, bits=64):
    """通用的指令向量校验。返回 (失败列表, 总数)。"""
    bad = []
    for hexstr, want_len, want_txt, note in vectors:
        code = bytes.fromhex(hexstr.replace(" ", ""))
        ins = mod.decode_one(code, 0, bits=bits, vma_base=vma_base)
        if ins.size != want_len:
            bad.append(f"{hexstr} 长度 {ins.size}!={want_len} ({note})")
            continue
        if want_txt.rstrip().endswith("?"):
            continue                      # 只校验长度
        if ins.text != want_txt:
            bad.append(f"{hexstr} 得到 {ins.text!r} 期望 {want_txt!r} ({note})")
    return bad, len(vectors)


def t_x86_decode_vectors():
    """x86-64 指令级正确性：长度 + 助记符 + 操作数 + 跳转目标。"""
    import lib_x86 as X
    bad, total = _check_vectors(X, X86_VECTORS)
    if bad:
        return False, f"{len(bad)}/{total} 条不符：{bad[:3]}"
    return True, f"{total} 条指令向量全对（含 VEX/EVEX/段前缀/跳转目标）"


def t_arm64_decode_vectors():
    """ARM64 指令级正确性：变址模式、CMP/MOV 别名、分支目标。"""
    import lib_arm as A
    bad, total = _check_vectors(A, ARM64_VECTORS)
    if bad:
        return False, f"{len(bad)}/{total} 条不符：{bad[:3]}"
    return True, f"{total} 条 ARM64 向量全对（含前后变址/别名/分支目标）"


def t_disasm_linear_robust():
    """
    线性扫描健壮性：随机/截断/超短输入都不能崩、不能越界、不能死循环。
    这是 fuzz 之外的第二道防线——解码器一旦越界，后续所有分析都不可信。
    """
    import lib_x86 as X
    import lib_arm as A
    random.seed(20260919)
    for _ in range(120):
        n = random.randint(0, 48)
        data = bytes(random.getrandbits(8) for _ in range(n))
        for mod, bits in ((X, 64), (X, 32), (A, 64), (A, 32)):
            insns = mod.disasm_linear(data, 0x1000, bits, 2000)
            total = sum(i.size for i in insns)
            if total > len(data):
                return False, f"覆盖 {total} 字节 > 输入 {len(data)}"
            for i in insns:
                if i.size < 1:
                    return False, f"{mod.__name__} 产出非法长度 {i.size}"
                if i.size > len(data):
                    return False, f"{mod.__name__} 单条指令 {i.size} > 输入 {len(data)}"
    # 截断指令：末字节不足一条完整指令
    for tail in (b"\x48\x8b", b"\xc4\xe2", b"\x0f", b"\x62\xf1\xfd", b"", b"\xff"):
        X.disasm_linear(tail, 0, 64, 100)
        X.disasm_linear(tail, 0, 32, 100)
        A.disasm_linear(tail, 0, 64, 100)
        A.disasm_linear(tail, 0, 32, 100)
    return True, "120 组随机输入 ×4 种模式全部稳定，截断输入不崩溃"


def _sys_pe():
    for c in (r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\calc.exe",
              r"C:\Windows\System32\kernel32.dll"):
        if os.path.exists(c):
            return c
    return None


def t_disasm_real_pe():
    """实机反汇编：真实 PE 代码区的非法指令率必须在可接受范围。"""
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    t0 = time.time()
    code, data, raw = jrun([str(CLI), "disasm", target, "--length", "65536"])
    if code != 0 or not data or not data.get("ok"):
        return False, f"反汇编失败：{raw}"
    cnt = data.get("insn_count", 0)
    bad = data.get("invalid_count", 0)
    if cnt < 200:
        return False, f"指令数过少（{cnt}），代码区选取可能有问题"
    ratio = bad / cnt
    if ratio > 0.20:
        return False, f"非法指令率 {ratio:.1%}（{bad}/{cnt}）过高，解码表可能有系统性错误"
    dt = round(time.time() - t0, 2)
    return True, (f"{os.path.basename(target)} {cnt} 条指令，非法 {bad}（{ratio:.1%}），"
                  f"{data.get('bytes')} 字节 {data.get('arch')}，耗时 {dt}s")


def t_funcs_real_pe():
    """实机函数识别：函数数、覆盖率、调用关系都要合理。"""
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    code, data, raw = jrun([str(CLI), "funcs", target, "--top", "5"])
    if code != 0 or not data or not data.get("ok"):
        return False, f"funcs 失败：{raw}"
    n = data.get("function_count", 0)
    if n < 5:
        return False, f"函数数过少：{n}"
    cov = data.get("coverage") or 0
    if cov < 0.2:
        return False, f"覆盖率 {cov:.1%} 过低"
    if not data.get("xrefs", {}).get("callers"):
        return False, "未产出调用关系"
    for f in data.get("functions", [])[:5]:
        if not f.get("name") or f.get("start_vma") is None:
            return False, f"函数字段缺失：{f}"
    return True, (f"{os.path.basename(target)} 识别 {n} 个函数，覆盖率 {cov:.1%}，"
                  f"调用点 {data.get('call_count')}，指令 {data.get('decoded_insns')}")


def t_cfg_real_pe():
    """实机 CFG：拿 funcs 的第一个函数去要控制流图。"""
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    code, d1, raw = jrun([str(CLI), "funcs", target, "--top", "1"])
    if code != 0 or not d1 or not d1.get("functions"):
        return False, f"先取函数列表失败：{raw}"
    addr = d1["functions"][0].get("start_vma")
    if not addr:
        return False, "函数缺 start_vma"
    code, data, raw = jrun([str(CLI), "cfg", target, str(addr)])
    if code != 0 or not data or not data.get("ok"):
        return False, f"cfg 失败：{raw}"
    if not data.get("nodes"):
        return False, f"CFG 无节点：{data}"
    if not isinstance(data.get("edges"), list):
        return False, "CFG 缺 edges"
    # 回归防线：函数里有几个 call，CFG 就必须有几条 call 边。
    # （曾因只扫描块尾指令，块中间的 call 被全部丢掉）
    want_calls = len(d1["functions"][0].get("calls") or [])
    got_calls = sum(1 for e in data["edges"] if e.get("type") == "call")
    if want_calls and got_calls < want_calls:
        return False, f"函数有 {want_calls} 个 call，CFG 只给出 {got_calls} 条 call 边"
    return True, (f"{os.path.basename(target)} @{addr} → {data.get('block_count')} 基本块，"
                  f"{data.get('edge_count')} 条边（含 {got_calls} 条调用边）")


def t_xref_real_pe():
    """实机交叉引用：指定地址要能查到调用者/被调用者。"""
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    code, d1, raw = jrun([str(CLI), "funcs", target, "--top", "1"])
    if code != 0 or not d1 or not d1.get("functions"):
        return False, f"取函数失败：{raw}"
    addr = d1["functions"][0].get("start_vma")
    code, data, raw = jrun([str(CLI), "xref", target, "--addr", str(addr)])
    if code != 0 or not data:
        return False, f"xref 失败：{raw}"
    if not data.get("ok"):
        return False, f"xref 返回 not ok：{data.get('error')}"
    return True, f"{os.path.basename(target)} @{addr} 交叉引用查询成功"


def t_sim_self():
    """函数级比对：与自身比对必须全部匹配（差分基线）。"""
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    code, data, raw = jrun([str(CLI), "sim", target, target], timeout=600)
    if code != 0 or not data:
        return False, f"sim 失败：{raw}"
    if not data.get("ok"):
        return False, f"sim 返回 not ok：{data.get('error')}"
    rate = data.get("match_rate_a")
    if rate is None:
        return False, f"未产出匹配率：{list(data)[:6]}"
    un = data.get("unmatched_a") or []
    if rate < 0.99:
        return False, f"与自身比对匹配率仅 {rate}，未匹配 {len(un)} 个（第一个 {un[:1]}）"
    rb = data.get("match_rate_b", 0)
    if rb < 0.99:
        return False, (f"A 侧全匹配但 B 侧只有 {rb}：配对不是一对一，"
                       f"指纹相同的函数撞车了")
    return True, (f"自比对 {data.get('matched')}/{data.get('total_a')} 全匹配"
                  f"（双向 {rate}/{rb}，比较 {data.get('comparisons')} 次）")


def t_x86_mem_ref():
    """
    mem_ref（内存操作数指向的地址）正确性。

    这是 API 还原的地基：MSVC 的导入调用是 call/jmp qword ptr [rip+disp]，
    调用目标运行时才确定（target=None），但被引用的 IAT 槽位是编译期常量。
    mem_ref 算错一位，全文件的 API 名就全错。
    """
    import lib_x86 as X
    base = 0x140001000
    cases = [
        # (字节, 期望 mem_ref, 说明)
        # ff 15 xx : call qword ptr [rip+disp32]，指令长 6
        ("ff1500000000", base + 6 + 0, "call [rip+0]"),
        ("ff1510000000", base + 6 + 0x10, "call [rip+0x10]"),
        # ff 25 : jmp qword ptr [rip+disp32]
        ("ff2520000000", base + 6 + 0x20, "jmp [rip+0x20]"),
        # 8b 05 : mov eax, dword ptr [rip+disp32]
        ("8b0530000000", base + 6 + 0x30, "mov eax,[rip+0x30]"),
        # 48 8b 05 : mov rax, qword ptr [rip+disp32]（REX.W，仍 7 字节）
        ("488b0540000000", base + 7 + 0x40, "mov rax,[rip+0x40]"),
        # 负位移
        ("ff15f0ffffff", base + 6 - 0x10, "call [rip-0x10]"),
    ]
    bad = []
    for hexstr, want, note in cases:
        code = bytes.fromhex(hexstr)
        ins = X.decode_one(code, 0, bits=64, vma_base=base)
        if ins.mem_ref != want:
            bad.append(f"{note}: mem_ref={ins.mem_ref and hex(ins.mem_ref)} "
                       f"期望 {hex(want)}")
    # 寄存器间接（call rax）不该产出 mem_ref
    ins = X.decode_one(bytes.fromhex("ffd0"), 0, bits=64, vma_base=base)
    if ins.mem_ref is not None:
        bad.append(f"call rax 不该有 mem_ref，得到 {hex(ins.mem_ref)}")
    if bad:
        return False, f"{len(bad)}/{len(cases) + 1} 条不符：{bad[:3]}"
    return True, f"{len(cases)} 条 RIP 相对寻址 + 1 条寄存器间接全部正确"


def t_iat_resolution():
    """
    IAT 解析：把 IAT 槽位地址映射成 "dll!FuncName"（含延迟导入）。

    【已修 bug】延迟导入（.didat）漏解析时，notepad.exe 有 33 处导入调用
    显示成"未知"。这个用例盯住它不再退化。
    """
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    import lib_formats as FT
    import lib_disasm as D
    ident = FT.identify(target, deep=True)
    det = ident.get("detail") or {}
    if not det.get("parse_ok", True):
        return False, f"PE 结构解析失败：{det.get('errors')}"
    iat = D.resolve_iat(ident)
    if not iat:
        return False, "IAT 映射为空，导入表可能没解析出来"
    # 值必须是 "dll!Func" 形态
    sample = list(iat.values())[:3]
    for s in sample:
        if "!" not in s:
            return False, f"IAT 值格式不对：{s!r}"
    n_delay = det.get("delay_import_function_count", 0)
    # 延迟导入的槽位必须也进了 iat 表（有延迟导入的二进制才校验）
    if n_delay:
        hit = sum(1 for m in det.get("delay_imports", [])
                  for f in m.get("functions", [])
                  if f.get("iat_rva") and
                  (det.get("image_base", 0) + f["iat_rva"]) in iat)
        if hit == 0:
            return False, f"有 {n_delay} 个延迟导入函数但一个都没进 IAT 映射"
    return True, (f"{os.path.basename(target)} IAT 映射 {len(iat)} 项"
                  f"（延迟导入 {n_delay} 项），样例 {sample[0]}")


def t_semantics_real_pe():
    """
    实机语义摘要：API 还原率、行为标签、调用链标签传播。

    判据按"能力存在性"设，不按某个二进制的固定数字设 —— 换台机器上的
    notepad.exe 版本不同，函数名/数量都会变，写死数字只会制造假失败。
    """
    target = _sys_pe()
    if not target:
        return None, "跳过（未找到系统 PE）"
    code, data, raw = jrun([str(CLI), "semantics", target, "--limit", "300",
                            "--max-insns", "200000"], timeout=600)
    if code != 0 or not data or not data.get("ok"):
        return False, f"semantics 失败：{raw[:200]}"
    funcs = data.get("functions") or []
    if len(funcs) < 20:
        return False, f"函数数过少（{len(funcs)}）"
    iat_n = data.get("iat_resolved", 0)
    if iat_n < 20:
        return False, f"IAT 只解析出 {iat_n} 项，导入表解析可能坏了"
    with_api = sum(1 for f in funcs if f.get("api_calls"))
    with_tag = sum(1 for f in funcs if f.get("tags"))
    with_inh = sum(1 for f in funcs if f.get("inherited_tags"))
    if with_api < 10:
        return False, (f"{len(funcs)} 个函数里只有 {with_api} 个还原出 API："
                       f"mem_ref / IAT 映射链路可能断了")
    if with_tag < 3:
        return False, f"只有 {with_tag} 个函数拿到行为标签，API_TAGS 表可能没生效"
    if with_inh == 0:
        return False, "没有任何函数通过调用链继承到标签，_propagate_tags 没起作用"
    cl = data.get("tag_clusters") or {}
    return True, (f"{os.path.basename(target)} {len(funcs)} 函数："
                  f"{with_api} 个有 API、{with_tag} 个有直接标签、"
                  f"{with_inh} 个继承标签；分组 {len(cl)} 类，IAT {iat_n} 项")


def t_libscan_consts():
    """
    常量表 / 库函数识别：确定性单测（不依赖系统里恰好有某个二进制）。

    用手工构造的假 ident + 真实临时文件验证"找到表 → 正确换算 VMA"，
    再用手工构造的函数验证 rep stosq 能认成 memset 家族。
    """
    import lib_libscan as LS

    sbox = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
                  0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])
    blob = b"\xAA" * 32 + sbox + b"\xBB" * 32
    p = w("libscan/aes.bin", blob)
    ident = {
        "format": "pe",
        "detail": {"image_base": 0x100000,
                   "sections": [{"name": ".rdata", "raw_offset": 0,
                                 "raw_size": len(blob), "virtual_address": 0x2000,
                                 "chars": []}]},
    }
    hits = LS.scan_const_tables(str(p), ident)
    aes = [h for h in hits if h["key"] == "aes_sbox"]
    if not aes:
        return False, "AES S-box 没找到（常量表扫描坏了）"
    want_vma = 0x100000 + 0x2000 + 32
    if aes[0]["vma"] != want_vma:
        return False, f"VMA 换算错：{hex(aes[0]['vma'])} 应为 {hex(want_vma)}"

    # 指令形态：rep stosq -> memset 家族
    from lib_code import CodeIndex
    code = b"\x48\xf3\xab\xc3"          # rep stosq; ret
    idx = CodeIndex(code, base_vma=0x1000, bits=64, arch="x86-64", max_insns=16)
    funcs = [{"name": "f_memset", "start_vma": hex(0x1000),
              "end_vma": hex(0x1004), "_offs": [0, 3]}]
    hints = LS.identify_libfuncs(idx, funcs, [])
    h = hints.get(0x1000)
    if not h or "memset" not in h["name"]:
        return False, f"rep stosq 未识别成 memset 家族：{h}"
    if h["confidence"] != "中":
        return False, f"置信度应为中，得到 {h['confidence']}"

    # 引用常量表的函数应拿到"高"置信度
    lea = b"\x48\x8d\x05" + (0).to_bytes(4, "little", signed=True)  # lea rax,[rip+0]
    idx2 = CodeIndex(lea + b"\xc3", base_vma=want_vma - 7, bits=64,
                     arch="x86-64", max_insns=16)
    funcs2 = [{"name": "f_aes", "start_vma": hex(want_vma - 7),
               "end_vma": hex(want_vma), "_offs": [0, 7]}]
    h2 = LS.identify_libfuncs(idx2, funcs2, aes)
    if not h2 or not h2.get(want_vma - 7):
        return False, f"引用 S-box 的函数未识别：{list(h2)}"
    if h2[want_vma - 7]["confidence"] != "高":
        return False, f"命中常量表应为高置信度，得到 {h2[want_vma-7]}"
    return True, (f"AES S-box 命中 @{hex(aes[0]['vma'])}，rep stosq -> memset 家族，"
                  f"常量引用置信度分级正确")


def t_truncated_pe():
    src = mk_pe64()
    data_bytes = src.read_bytes()
    p = w("truncated.exe", data_bytes[:120])
    code, data, raw = jrun([str(CLI), "identify", p])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    return True, f"截断 PE 不崩溃，format={data.get('format')} errors={len(data.get('detail', {}).get('errors', []))}"


def t_fuzz_mutations():
    """位翻转变异：任何畸形输入都必须返回结构化结果且不崩溃。"""
    src = mk_pe64().read_bytes()
    rnd = random.Random(20260918)
    bad = 0
    for i in range(30):
        b = bytearray(src)
        for _ in range(rnd.randint(1, 12)):
            pos = rnd.randrange(0, min(len(b), 0x500))
            b[pos] = rnd.randrange(0, 256)
        if rnd.random() < 0.3:
            b = b[:rnd.randrange(0, len(b))]
        p = w(f"fuzz/f_{i}.bin", bytes(b))
        code, out, err = run([str(CLI), "identify", str(p), "--json"], timeout=60)
        if code not in (0, 3, 4):
            bad += 1
            continue
        try:
            obj = json.loads(out)
        except Exception:
            bad += 1
            continue
        if "format" not in obj:
            bad += 1
    if bad:
        return False, f"{bad}/30 个变异样本产生了非法输出"
    return True, "30 个变异样本全部返回合法结构化结果"


def t_random_garbage():
    rnd = random.Random(7)
    for name, data in (("rand.bin", bytes(rnd.randrange(256) for _ in range(100000))),
                       ("zeros.bin", b"\x00" * 50000),
                       ("text.txt", b"hello world\n" * 500)):
        p = w(name, data)
        for cmd in ("identify", "triage", "strings", "entropy", "carve", "plan"):
            code, out, err = run([str(CLI), cmd, str(p), "--json"], timeout=120)
            if code not in (0, 3, 4):
                return False, f"{cmd} 对 {name} 退出码 {code}"
            try:
                json.loads(out)
            except Exception:
                return False, f"{cmd} 对 {name} 输出非 JSON"
    return True, "随机/全零/文本三类输入 × 6 个子命令全部稳定"


def t_exit_codes():
    code, data, raw = jrun([str(CLI), "identify", str(TMP / "no_such_file_xyz.bin")])
    if code != 3:
        return False, f"缺失目标应退出 3，实际 {code}"
    if (data or {}).get("ok") is not False:
        return False, "JSON 应带 ok=false"
    code2, _, _ = run([str(CLI), "identify", str(TMP)])
    if code2 not in (2, 3):
        return False, f"目录作为目标应退出 2/3，实际 {code2}"
    return True, "退出码约定正确（缺失=3，目录=2/3）"


def t_perf_big_file():
    """100MB 文件：流式扫描必须在可接受时间内完成（验证内存有界 + 速度）。"""
    p = TMP / "big.bin"
    mk_big(p, size_mb=100)
    t0 = time.time()
    code, data, raw = jrun([str(CLI), "entropy", str(p)], timeout=300)
    dt = time.time() - t0
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if dt > 60:
        return False, f"100MB 熵扫描耗时 {dt:.1f}s，过慢"
    t1 = time.time()
    code2, d2, raw2 = jrun([str(CLI), "strings", str(p), "--min", "8", "--max-items", "5000"], timeout=300)
    dt2 = time.time() - t1
    if code2 != 0:
        return False, f"strings 退出码 {code2}: {raw2}"
    if dt2 > 60:
        return False, f"100MB 字符串扫描耗时 {dt2:.1f}s，过慢"
    return True, f"100MB：熵 {dt:.1f}s（熵值 {data.get('overall_entropy')}），字符串 {dt2:.1f}s（{d2.get('count')} 条）"


def t_perf_triage_real():
    target = r"C:\Windows\System32\notepad.exe"
    if not os.path.exists(target):
        return None, "跳过（无系统 PE）"
    t0 = time.time()
    code, data, raw = jrun([str(CLI), "triage", target, "--max-items", "3000"], timeout=180)
    dt = time.time() - t0
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if dt > 25:
        return False, f"triage 耗时 {dt:.1f}s，过慢"
    return True, f"triage 真实 PE 耗时 {dt:.2f}s（internal {data.get('total_seconds')}s）"


def t_report():
    p = mk_pe64()
    out = TMP / "report.md"
    code, data, raw = jrun([str(CLI), "report", str(p), "--out", str(out)])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if not out.exists():
        return False, "报告文件未生成"
    txt = out.read_text(encoding="utf-8")
    for section in ("# 逆向初筛报告", "## 1. 识别结论", "## 4. 结构要点", "## 6. 合规提醒"):
        if section not in txt:
            return False, f"报告缺少章节：{section}"
    return True, f"报告 {len(txt)} 字符，章节齐全"


def t_doctor():
    code, data, raw = jrun([str(CLI), "doctor"])
    if code != 0:
        return False, f"退出码 {code}: {raw}"
    if "present" not in data or "missing" not in data:
        return False, "doctor 输出缺字段"
    if data.get("present_count", 0) + len(data.get("missing", [])) != data.get("tool_count"):
        return False, "工具统计不一致"
    return True, f"{data.get('present_count')}/{data.get('tool_count')} 工具可用，Python {data.get('python')}"


def t_plan_all_formats():
    bad = []
    for p in (mk_pe64(), mk_elf64(), mk_macho64(), mk_apk(), mk_wasm(), mk_sqlite(),
              mk_javaclass(), mk_firmware(), mk_dex(), mk_pyc()):
        code, data, raw = jrun([str(CLI), "plan", str(p), "--no-tools"])
        if code != 0 or not (data or {}).get("steps"):
            bad.append(f"{p.name}:{code}")
    if bad:
        return False, f"以下格式未产出计划：{bad}"
    return True, "10 种格式全部产出分析计划"


def t_accel_layer():
    """加速层：每个格式都要有，且命令里的 {t} 占位符必须被替换掉。"""
    bad = []
    n = 0
    for p in (mk_pe64(), mk_elf64(), mk_macho64(), mk_apk(), mk_wasm(), mk_sqlite(),
              mk_javaclass(), mk_firmware(), mk_dex(), mk_pyc()):
        code, data, raw = jrun([str(CLI), "plan", str(p), "--no-tools"])
        if code != 0:
            bad.append(f"{p.name}:退出码{code}")
            continue
        acc = (data or {}).get("accel") or []
        if len(acc) != 4:
            bad.append(f"{p.name}:加速层 {len(acc)} 步")
            continue
        n += 1
        for step in acc:
            for c in step.get("commands", []):
                if "{t}" in c:
                    bad.append(f"{p.name}:占位符未替换 -> {c}")
                if not c.strip():
                    bad.append(f"{p.name}:空命令")
    if bad:
        return False, f"加速层问题：{bad[:4]}"
    return True, f"{n} 种格式的加速层均为 4 步，占位符全部替换"


def t_tools_table_integrity():
    """工具表完整性：命令不重复、分类可控、url 齐全、AI 栈结构正确。"""
    sys.path.insert(0, str(HERE))
    import lib_tools as TT
    cmds = [t["cmd"] for t in TT.TOOLS]
    dup = {c for c in cmds if cmds.count(c) > 1}
    if dup:
        return False, f"工具表有重复命令：{sorted(dup)}"
    no_url = [t["cmd"] for t in TT.TOOLS if not t.get("url")]
    if no_url:
        return False, f"以下工具缺 url：{no_url}"
    no_cat = [t["cmd"] for t in TT.TOOLS if not t.get("cat")]
    if no_cat:
        return False, f"以下工具缺分类：{no_cat}"

    d = TT.doctor()
    if len(d.get("env_probes", [])) != len(TT.ENV_PROBES):
        return False, "env_probes 数量与定义不一致"
    for e in d["env_probes"]:
        if "dir_exists" not in e or "value" not in e:
            return False, f"env_probe 字段缺失：{e.get('name')}"
    ai = d.get("ai_stack", [])
    if len(ai) != len(TT.AI_STACK):
        return False, "ai_stack 数量与定义不一致"
    for a in ai:
        if not isinstance(a.get("ready"), bool) or "how" not in a:
            return False, f"ai_stack 字段缺失：{a.get('id')}"
    if d.get("ai_ready_count", 0) != sum(1 for a in ai if a["ready"]):
        return False, "ai_ready_count 统计不一致"
    return True, f"工具表 {len(TT.TOOLS)} 项无重复，环境探测 {len(TT.ENV_PROBES)} 项，AI 层 {len(ai)} 项"


def t_cli_help_covers_all_subcommands():
    """--help 的 epilog 必须列出**全部**已注册子命令。

    为什么需要这条：re.py 的模块 docstring 就是 --help 的 epilog，它是一份
    手写的清单，和 add_parser() 的真实注册列表之间没有任何强制关联。
    历史上它就漏了 semantics / capability —— 子命令能用，但 --help 里看不到，
    等于这两个能力对使用者不存在（文档漏报，属于静默失败的一种）。
    """
    src = (HERE / "re.py").read_text(encoding="utf-8")
    # 注册有两种写法：add_parser("x", help=...) 与本地包装 add("x", "help", fn)
    registered = set(re.findall(r'add_parser\(\s*"([a-z][a-z0-9-]*)"', src))
    registered |= set(re.findall(r'^\s*(?:s\s*=\s*)?add\(\s*"([a-z][a-z0-9-]*)"',
                                 src, re.M))
    if not registered:
        return False, "没能从 re.py 里解析出任何子命令注册项"
    # epilog 缩进是两空格 + 名字；子命令名可能长于 8 字符，故只匹配「名 + 空白」
    hdr = src.split('"""')[1] if '"""' in src else ""
    missing = sorted(s for s in registered
                     if not re.search(r"^\s{2}%s\b" % re.escape(s), hdr, re.M))
    if missing:
        return False, f"以下子命令已注册但 --help epilog 未列出：{missing}"
    return True, f"{len(registered)} 个子命令全部出现在 --help epilog 中"


def t_report_default_out_not_cwd():
    """report 不传 --out 时，绝不能把报告写进当前工作目录。

    为什么需要这条：selftest 用 cwd=scripts/ 跑 CLI，而 report 曾经默认
    写 os.getcwd() —— 结果每次自检都在**源码目录**里生成
    <目标>.re-report.md，测试残留被当成交付物发布出去。真实发生过。
    """
    src_pe = mk_pe64()
    td = TMP / "report_cwd_probe"
    td.mkdir(parents=True, exist_ok=True)
    tgt = td / "target.exe"
    tgt.write_bytes(src_pe.read_bytes())
    work = td / "cwd"
    work.mkdir(parents=True, exist_ok=True)

    p = subprocess.run([PY, str(CLI), "report", str(tgt), "--json"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=300, cwd=str(work))
    if p.returncode != 0:
        return False, f"report 退出码 {p.returncode}: {(p.stdout + p.stderr)[:200]}"
    stray = sorted(x.name for x in work.iterdir())
    if stray:
        return False, f"默认输出污染了工作目录：{stray}"
    if not (td / "target.exe.re-report.md").exists():
        return False, "报告没有写到目标文件旁边（期望 target.exe.re-report.md）"
    return True, "无 --out 时报告写到目标同级目录，工作目录保持干净"


def t_json_ok_contract():
    """--json 模式下，所有子命令必须输出顶层 ok 字段（成功 true）。

    这是 AI 调用方唯一可靠的判据：没有 ok 就只能靠猜退出码。曾经 doctor /
    magic 漏了这个字段，属于契约不一致，而非风格问题。
    """
    pe = mk_pe64()
    probes = [
        ("doctor", [str(CLI), "doctor", "--json"]),
        ("magic", [str(CLI), "magic", "--json"]),
        ("identify", [str(CLI), "identify", str(pe), "--json"]),
        ("strings", [str(CLI), "strings", str(pe), "--json", "--max-items", "20"]),
        ("entropy", [str(CLI), "entropy", str(pe), "--json"]),
        ("imports", [str(CLI), "imports", str(pe), "--json"]),
        ("info", [str(CLI), "info", str(pe), "--json"]),
        ("triage", [str(CLI), "triage", str(pe), "--json"]),
        ("carve", [str(CLI), "carve", str(pe), "--json"]),
        ("diff", [str(CLI), "diff", str(pe), str(pe), "--json"]),
        ("plan", [str(CLI), "plan", str(pe), "--json"]),
        ("report", [str(CLI), "report", str(pe), "--json",
                    "--out", str(Path(TMP) / "probe.re-report.md")]),
        ("disasm", [str(CLI), "disasm", str(pe), "--json", "--max", "50"]),
        ("funcs", [str(CLI), "funcs", str(pe), "--json", "--max", "20"]),
        ("xref", [str(CLI), "xref", str(pe), "--json"]),
        ("sim", [str(CLI), "sim", str(pe), str(pe), "--json"]),
        ("semantics", [str(CLI), "semantics", str(pe), "--json", "--max", "10"]),
        ("capability", [str(CLI), "capability", str(pe), "--json", "--limit", "60"]),
    ]
    bad = []
    checked = 0
    for name, argv in probes:
        code, data, raw = jrun(argv)
        if code not in (0, 2, 3, 4):
            bad.append(f"{name}: 诡异退出码 {code}")
            continue
        if not isinstance(data, dict):
            bad.append(f"{name}: 顶层不是对象")
            continue
        if "ok" not in data:
            bad.append(f"{name}: 缺 ok 字段")
            continue
        checked += 1
        if code == 0 and data.get("ok") is not True:
            bad.append(f"{name}: 退出码 0 但 ok={data.get('ok')!r}")
    if bad:
        return False, "契约不一致：" + "；".join(bad[:6])
    return True, f"{checked} 个子命令 --json 均带 ok 字段且与退出码一致"


def t_no_third_party():
    """
    脚本只能依赖标准库 + 同目录自带模块。

    【已修 bug 1】旧实现把允许列表写死成 4 个 lib_*，新增 lib_x86/lib_arm/
    lib_disasm/lib_code 后，本地模块被误判成第三方依赖。改为扫描 scripts
    目录自动收集本地模块名，新增模块不必再手工维护这份清单。

    【已修 bug 2】手写标准库清单本身也是个坑：用 traceback 就被误报成第三方。
    改成以 sys.stdlib_module_names 为准（Python 3.10+），手写清单只作兜底。
    """
    fallback = {"os", "sys", "json", "re", "struct", "math", "time", "hashlib", "argparse",
                "importlib", "platform", "shutil", "subprocess", "datetime", "zipfile",
                "sqlite3", "py_compile", "random", "pathlib", "glob", "zlib", "tempfile",
                "collections", "unicodedata", "io", "cProfile", "pstats", "__future__",
                "typing", "dataclasses", "enum", "itertools", "functools", "bisect",
                "heapq", "array", "copy", "textwrap", "string", "binascii", "base64"}
    stdlib = set(getattr(sys, "stdlib_module_names", ())) or set(fallback)
    # 同目录 .py 都是本项目自带模块，一律放行。
    #
    # 【已修 bug 4】旧实现只扫 HERE（scripts/*.py），不含 _dev/。
    # 于是 _dev/ 下的自研模块被当成第三方依赖误报（安装器用例 import
    # _install 时当场抓到）。_dev/ 是开发脚手架，同样属于本项目自带，
    # 必须一起收进本地模块集。
    local = {p.stem for p in HERE.glob("*.py")}
    _dev_dir = HERE / "_dev"
    if _dev_dir.is_dir():
        local |= {p.stem for p in _dev_dir.glob("*.py")}
    # 安装到运行时后 _dev/ 不再分发，selftest 里指向 _dev 工具的 import
    # 会变成"找不到的第三方依赖"。这不是依赖问题，是**环境不具备**，
    # 应当整条用例跳过，而不是报红。判据：_dev/ 目录不存在且有 _ 模块
    # 找不到归属。
    if not _dev_dir.is_dir():
        _dev_only = {m for m in ("_install",) if m not in local}
        if _dev_only:
            return True, SKIP
    allowed = stdlib | local | fallback

    # 【已修 bug 3】旧实现只取 `s.split()[0]`，遇到逗号分隔的
    # `import os, sys, json` 会得到 `os,`（带逗号）→ 查表失败 →
    # 把标准库误报成第三方依赖。必须按逗号切开逐个取模块名，
    # 并处理 `import a.b as c` / `from .x import y` 等形式。
    _imp_multi = re.compile(r"^import\s+(.+)$")
    _imp_from = re.compile(r"^from\s+([.\w]+)\s+import\b")

    def _root(name: str) -> str:
        return name.strip().lstrip(".").split(" as ")[0].strip().split(".")[0]

    bad = []
    scanned = 0
    # 生产脚本 + _dev/ 脚手架都要扫：脚手架坏了同样会让门禁失灵（假绿）。
    _scan_targets = sorted(HERE.glob("*.py"))
    if _dev_dir.is_dir():
        _scan_targets += sorted(_dev_dir.glob("*.py"))
    for p in _scan_targets:
        txt = p.read_text(encoding="utf-8")
        scanned += 1
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith("#"):
                continue
            m = _imp_multi.match(s)
            if m:
                mods = [_root(x) for x in m.group(1).split(",")]
            else:
                m = _imp_from.match(s)
                if not m:
                    continue
                mods = [_root(m.group(1))]
            for mod in mods:
                if mod and mod not in allowed:
                    bad.append(f"{p.name}: {s}")
    if bad:
        return False, f"引入非标准库依赖：{bad[:5]}"
    return True, f"{scanned} 个脚本仅依赖标准库 + 本地模块"


CHUNK_MB = 1  # 与 lib_analyze.CHUNK 保持一致，用于边界用例


# ---------------------------------------------------------------- 能力规则引擎

def t_rules_load():
    """
    规则库加载：20+ 条规则、0 错误、字段完整。

    并守住两个曾经踩过的静默数据丢失 bug：
      1) 多文档 YAML：一条规则一个 `---`，只用单文档解析器会**只留最后一条**；
      2) 规则重名：重名会让 match 的按名索引静默覆盖。
    """
    import lib_rules as LR
    rules_dir = SKILL / "rules"
    if not rules_dir.is_dir():
        return False, "rules/ 目录不存在"
    rules, errs = LR.load_rules(str(rules_dir))
    if errs:
        return False, f"规则加载报错：{errs[:3]}"
    if len(rules) < 20:
        return False, f"只加载到 {len(rules)} 条规则（期望 ≥20）"
    # 核心字段必须齐全
    for r in rules:
        if not r.name or not r.namespace or not r.scope:
            return False, f"规则字段缺失：{r.name!r}"
        if r.scope not in LR.SCOPES:
            return False, f"规则 {r.name} scope 非法：{r.scope}"
        if not r.features:
            return False, f"规则 {r.name} 没有 features"
    names = [r.name for r in rules]
    if len(names) != len(set(names)):
        dup = [n for n in names if names.count(n) > 1]
        return False, f"规则重名：{sorted(set(dup))[:3]}"
    n_att = sum(1 for r in rules if r.att_ck)
    return True, f"{len(rules)} 条规则，0 错误，{n_att} 条带 ATT&CK 映射"


def t_rules_yaml_parser():
    """
    自带 YAML 子集解析器：标量/列表/嵌套/多文档 全绿，且非法语法必须**报错**。

    零依赖是本项目的硬约束（见 t_no_third_party），所以规则文件用的 YAML
    必须自己解析。自己写解析器最大的风险是"静默解析错" —— 因此这里
    既测正常路径，也测每条非法语法都必须抛玉。
    """
    import lib_rules as LR

    src = (
        "a: 1\n"
        "b: 0x10\n"
        "c: -3\n"
        "d: 1.5\n"
        "e: true\n"
        "f: null\n"
        "g: 'has # inside'\n"
        "h: plain text\n"
        "i: 1_000\n"
        "lst:\n"
        "  - x\n"
        "  - y\n"
        "maps:\n"
        "  - k: v\n"
        "    z: 2\n"
        "att: Execution::Command and Scripting [T1059]\n"
        "url: https://example.com/x\n"
        "ind:\n"
        "  deep:\n"
        "      deeper: 1\n"
    )
    try:
        d = LR.yaml_load(src)
    except Exception as e:
        return False, f"正常语法解析失败：{type(e).__name__}: {e}"

    checks = [
        (d.get("a") == 1, "int"),
        (d.get("b") == 16, "hex"),
        (d.get("c") == -3, "负数"),
        (d.get("d") == 1.5, "浮点"),
        (d.get("e") is True, "布尔"),
        (d.get("f") is None, "null"),
        (d.get("g") == "has # inside", "引号内 # 不是注释"),
        (d.get("h") == "plain text", "裸字符串"),
        (d.get("i") == 1000, "下划线整数"),
        (d.get("lst") == ["x", "y"], "列表"),
        (isinstance(d.get("maps"), list) and d["maps"][0].get("k") == "v", "列表套映射"),
        (d.get("att") == "Execution::Command and Scripting [T1059]", ":: 不是键分隔符"),
        (d.get("url") == "https://example.com/x", ":// 不是键分隔符"),
        (isinstance(d.get("ind"), dict) and d["ind"]["deep"]["deeper"] == 1,
         "相对缩进（深 4 格也合法）"),
    ]
    bad = [n for ok, n in checks if not ok]
    if bad:
        return False, "解析结果错误：" + "、".join(bad)

    # 多文档：这一条曾经吞掉 4 条规则里的 3 条
    multi = "rule:\n  meta:\n    name: A\n---\nrule:\n  meta:\n    name: B\n---\nrule:\n  meta:\n    name: C\n"
    docs = LR.yaml_load_all_file.__doc__ and None
    try:
        got = LR.split_documents(multi)
    except Exception as e:
        return False, f"多文档切分失败：{type(e).__name__}: {e}"
    if len(got) != 3:
        return False, f"多文档切分应得 3 段，实得 {len(got)}"

    # 非法语法必须抛错，不能静默降级
    must_raise = [
        ("锚点 &", "a: &anchor b\n"),
        ("引用 *", "a: *ref\n"),
        ("合并键 <<", "a:\n  <<: x\n"),
        ("块标量 |", "a: |\n  text\n"),
        ("块标量 >", "a: >\n  text\n"),
        ("流式集合 {", "a: {k: v}\n"),
        ("流式集合 [", "a: [1, 2]\n"),
    ]
    not_raised = []
    for name, txt in must_raise:
        try:
            LR.yaml_load(txt)
            not_raised.append(name)
        except Exception:  # lint:ok 这里就是「必须抛异常」的反向断言，吞掉异常是通过条件
            pass
    if not_raised:
        return False, f"以下非法语法本应报错却静默通过：{not_raised}"

    return True, f"{len(checks)} 项解析断言 + 多文档切分 + {len(must_raise)} 项非法语法拦截 全通过"


def t_rules_api_norm():
    """
    API 名归一化：'dll!Func' / 'dll.Func' / 'DLL.dll!Func' 必须归一到同一形态。

    【回归守卫 · 最重要的一条】这是"20 条规则全部零命中"的根因：
    语义层 iat_map 产出 'kernel32!Sleep'，而 _norm_api 只按 '.' 切分，
    于是特征侧存成 '|kernel32!sleep'、规则侧给 'kernel32|sleep'，永远对不上。
    """
    import lib_rules as LR
    cases = {
        "kernel32!Sleep": ("kernel32", "sleep"),
        "kernel32.Sleep": ("kernel32", "sleep"),
        "KERNEL32.dll!Sleep": ("kernel32", "sleep"),
        "KERNEL32.DLL!Sleep": ("kernel32", "sleep"),
        "Sleep": ("", "sleep"),
        "WS2_32.dll!socket": ("ws2_32", "socket"),
        "ntdll!NtQueryInformationProcess": ("ntdll", "ntqueryinformationprocess"),
        # 模块名带扩展名 + 无函数名：也要去掉扩展名
        "kernel32.dll": ("", "kernel32"),
    }
    bad = []
    for src, want in cases.items():
        got = LR._norm_api(src)
        if got != want:
            bad.append(f"{src!r} -> {got}（期望 {want}）")
    if bad:
        return False, "归一化错误：" + "；".join(bad)
    # 同一 API 的不同写法必须落到同一个键
    keys = {("%s|%s" % LR._norm_api(x)) for x in
            ("kernel32!Sleep", "kernel32.Sleep", "KERNEL32.dll!Sleep")}
    if len(keys) != 1:
        return False, f"不同写法归一化不一致：{keys}"
    return True, f"{len(cases)} 种写法归一化正确且互相一致"


def t_rules_feature_fields():
    """
    特征提取的字段形态必须与真实数据结构一致。

    【回归守卫】这里每一个断言都对应一个曾经导致**静默失效**的字段名 bug：
      · 语义层输出的是 api_calls（不是 apis）→ 读到空集 → api 规则全不命中；
      · 指令助记符字段叫 mnem（不是 mnemonic）→ 读到空集 → mnemonic 规则全不命中；
      · 立即数/位移是指令自身的 imm/disp 标量（没有 operands 列表）
        → 读到空集 → number 规则全不命中。
    这三处都不报错，只是悄悄不命中 —— 所以必须用真实对象做形态断言。
    """
    import lib_rules as LR
    import lib_formats as LF
    import lib_disasm as LD
    import lib_semantics as LS

    pe = _sys_pe()
    if pe is None:
        return True, "跳过（无真实 PE 样本）"

    ident = LF.identify(str(pe), deep=True)
    an = LD.analyze_file(str(pe), ident, max_insns=120000)
    if not an.get("ok"):
        return False, f"分析失败：{an.get('error')}"
    idx = an.pop("_idx", None)
    from lib_code import find_functions
    funcs = find_functions(idx, seeds=LD.entry_points(ident),
                           symbols=LD.symbols_from(ident))
    if not funcs:
        return True, "跳过（未识别出函数）"
    iat = LD.resolve_iat(ident)
    if not iat:
        return False, "IAT 未解析出任何项（ident.detail 形态可能变了）"

    n = len(funcs)
    # 至少抓一个"有 api 调用"的函数来断言
    sums = LS.summarize_functions(idx, funcs, iat, {}, limit=min(80, n))
    api_bearing = [s for s in sums if s.get("api_calls")]
    if not api_bearing:
        return False, "语义层没有任何函数带 api_calls（字段名可能变了）"
    feats = LR.build_features(str(pe), ident, idx, funcs,
                             iat_map=iat, sem={"functions": sums})
    fns = feats["functions"]

    # 1) api 特征必须真的落到函数上（对应 api_calls 字段名 bug）
    n_api = sum(len(f["api"]) for f in fns.values())
    if n_api == 0:
        return False, "函数级 api 特征为空（api_calls 字段读取失败）"
    # 且必须不含 '!' —— 归一化后不该残留原分隔符
    dirty = [x for f in fns.values() for x in f["api"] if "!" in x]
    if dirty:
        return False, f"api 特征未归一化，仍含 '!'：{dirty[:3]}"

    # 2) mnemonic 特征（对应 mnem 字段名 bug）
    n_mn = sum(len(f["mnemonic"]) for f in fns.values())
    if n_mn == 0:
        return False, "函数级 mnemonic 特征为空（指令助记符字段读取失败）"

    # 3) number 特征（对应 operands/imm 形态 bug）
    n_num = sum(len(f["number"]) for f in fns.values())
    if n_num == 0:
        return False, "函数级 number 特征为空（立即数读取失败）"

    # 4) 文件级：arch 必须推断出来（曾经从 label 猜，结果为空的 bug）
    ff = feats["file"]
    if not ff["arch"]:
        return False, "文件级 arch 为空（应改读 ident 结构化字段）"
    if not ff["os"]:
        return False, "文件级 os 为空"
    if not ff["import"]:
        return False, "文件级 import 为空"

    # 5) characteristic 必须是可产出的（不能引用凭空的标记）
    if "packed" not in ff["characteristic"] and not ff["characteristic"]:
        pass  # packed 不是每个样本都有，这里不做强制
    return True, (f"api={n_api} mnemonic={n_mn} number={n_num} "
                  f"arch={sorted(ff['arch'])} os={sorted(ff['os'])}")


def t_rules_match_real_pe():
    """
    实机端到端：规则引擎在真实 PE 上跑通，且**不产出 CRT 误报**。

    【为什么这条用例重要】规则引擎的价值全在"准"。曾经出现过两种病态：
      · 全不命中（字段名 bug）—— 看起来"没发现恶意行为"，其实是引擎坏了；
      · 全命中（规则太松）—— notepad.exe 都能命中反调试/RC4，等于没有规则。
    所以这里同时卡住两侧：
      1) 必须能命中至少 1 条（证明链路通）；
      2) 不得命中「反调试检测」「使用 RC4」这两条针对 notepad.exe 实测为
         误报的规则 —— 它们是 MSVC CRT 样板（__report_gsfailure / _CrtDbgReport
         / FormatMessageW 缓冲），任何正常 Windows 程序都有。
    """
    import lib_rules as LR
    import lib_formats as LF
    import lib_disasm as LD
    import lib_semantics as LS

    pe = _sys_pe()
    if pe is None:
        return True, "跳过（无真实 PE 样本）"

    rules, errs = LR.load_rules(str(SKILL / "rules"))
    if errs:
        return False, f"规则加载错误：{errs[:3]}"

    ident = LF.identify(str(pe), deep=True)
    an = LD.analyze_file(str(pe), ident, max_insns=200000)
    if not an.get("ok"):
        return False, f"分析失败：{an.get('error')}"
    idx = an.pop("_idx", None)
    from lib_code import find_functions
    funcs = find_functions(idx, seeds=LD.entry_points(ident),
                           symbols=LD.symbols_from(ident))
    iat = LD.resolve_iat(ident)
    str_map = LS.string_vma_map(str(pe), ident)
    thunks = LS.resolve_thunks(idx, funcs, iat)
    sums = LS.summarize_functions(idx, funcs, iat, str_map,
                                  limit=400, thunk_map=thunks)
    feats = LR.build_features(str(pe), ident, idx, funcs,
                              iat_map=iat, sem={"functions": sums},
                              thunk_map=thunks, str_map=str_map)
    if feats.get("errors"):
        return False, f"特征抽取报错：{feats['errors'][:2]}"

    res = LR.match_rules(rules, feats)
    if res.get("errors"):
        return False, f"匹配报错：{res['errors'][:2]}"
    hits = {h["rule"] for h in res["hits"]}
    if not hits:
        return False, "0 命中（链路不通或规则全部失效）"

    # 误报守卫：这两条在系统自带 PE 上是 MSVC 样板，不得命中
    fp_guards = ["反调试检测", "使用 RC4"]
    fp = [g for g in fp_guards if g in hits]
    if fp:
        return False, (f"命中 CRT 样板误报：{fp}（notepad/系统 PE 上实测为误报，"
                       f"说明规则又变松了，或 crt 判定条件被改坏）")

    # 精度守卫：良性系统 PE 上命中总条数必须有上限。
    # 【为什么要有这一条】规则太松时"命中很多"看起来像"发现了很多能力"，
    # 实际是噪声。实测踩过的坑：
    #   · `xor + loop` 版本 → 83 条命中（308 个函数里 27%），纯粹是"循环里清零"；
    #   · 加上 xor_dense 但没卡绝对条数 → 计时小函数也被判成解密例程。
    # 良性 PE 的合理量级是个位/十几条；超过 20 条基本可以断定规则被放宽了。
    # 注意：这是**回归守卫**，不是精确断言 —— 换样本/换系统版本会有浮动，
    # 所以把阈值留得比实测（3 条）宽，只拦"明显失控"。
    if len(res["hits"]) > 20:
        by_rule = {}
        for h in res["hits"]:
            by_rule[h["rule"]] = by_rule.get(h["rule"], 0) + 1
        worst = sorted(by_rule.items(), key=lambda t: -t[1])[:3]
        return False, (f"良性 PE 上命中 {len(res['hits'])} 条（>20，规则过松）；"
                       f"命中最多：{worst}")

    # ATT&CK 映射必须能从命中推导出来
    if hits and not res.get("att_ck"):
        return False, "有命中但没有 ATT&CK 映射"

    # 每条 hit 都必须带证据位置，便于人工复核（否则结论不可验证）
    no_loc = [h["rule"] for h in res["hits"] if not h.get("location")]
    if no_loc:
        return False, f"以下命中缺少位置证据：{sorted(set(no_loc))[:3]}"

    by_rule = {}
    for h in res["hits"]:
        by_rule[h["rule"]] = by_rule.get(h["rule"], 0) + 1
    desc = "、".join("%s×%d" % (k, v) if v > 1 else k for k, v in by_rule.items())
    return True, (f"{len(rules)} 条规则 → 命中 {len(hits)} 条（{desc}），"
                  f"ATT&CK {len(res['att_ck'])} 项，误报守卫通过")


def t_rules_false_positive_guard():
    """
    误报守卫（合成）：构造"CRT 样板"特征，确认反调试/RC4 规则**不**命中。

    不依赖真实样本，纯合成特征，能在任何机器上跑。
    这直接对应规则文件里记录的误报教训，防止有人"顺手放宽"规则又静默回归。
    """
    import lib_rules as LR
    rules, errs = LR.load_rules(str(SKILL / "rules"))
    if errs:
        return False, f"规则加载错误：{errs[:1]}"

    def mkfn(apis=(), mnems=(), nums=(), chars=(), tags=()):
        return {"api": {"%s|%s" % LR._norm_api(a) for a in apis},
                "mnemonic": {m.lower() for m in mnems},
                "number": set(nums),
                "characteristic": set(chars),
                "tag": set(tags),
                "string": set(), "section": set(), "function-name": set(),
                "bytes": set(), "export": set(), "import": set()}

    # 特征 1：MSVC CRT 样板 —— __report_gsfailure 的 API 组合
    crt = mkfn(
        apis=("api-ms-win-core-debug-l1-1-0.dll!IsDebuggerPresent",
              "api-ms-win-core-errorhandling-l1-1-0.dll!SetUnhandledExceptionFilter",
              "api-ms-win-core-errorhandling-l1-1-0.dll!UnhandledExceptionFilter",
              "api-ms-win-core-rtlsupport-l1-1-0.dll!RtlCaptureContext",
              "api-ms-win-core-processthreads-l1-1-1.dll!IsProcessorFeaturePresent"),
        mnems=("xor", "mov", "lea", "add", "call", "memset"),
        nums=(256, 0x200, 0xFF),
        chars=("debug",), tags=("反调试",))
    # 特征 2：FormatMessageW + 0x200 缓冲（曾被误判成 RC4）
    fmtmsg = mkfn(
        apis=("api-ms-win-core-localization-l1-2-0.dll!FormatMessageW",
              "api-ms-win-core-heap-l2-1-0.dll!LocalFree",
              "api-ms-win-crt-string-l1-1-0.dll!memset"),
        mnems=("xor", "mov", "lea", "add", "test", "jmp"),
        nums=(0x200, 0x100, 512))

    feats = {"file": {"arch": {"x86-64"}, "os": {"windows"}, "section": set(),
                      "import": set(), "export": set(), "string": set(),
                      "function-name": set(), "format": {"pe"},
                      "characteristic": set()},
             "functions": {0x1000: crt, 0x2000: fmtmsg}}
    res = LR.match_rules(rules, feats)
    hits = {h["rule"] for h in res["hits"]}
    fp = [r for r in ("反调试检测", "使用 RC4", "使用 AES") if r in hits]
    if fp:
        return False, f"合成 CRT 特征误命中：{fp}（规则被放宽了，必须收紧）"

    # 反向验证：真正的反调试组合**必须**命中（否则是"规则太严、全不报"）
    real_anti = mkfn(apis=("kernel32.dll!IsDebuggerPresent",
                           "ntdll.dll!NtSetInformationThread"),
                     mnems=("mov", "call"), nums=(0x11,))
    feats2 = {"file": feats["file"], "functions": {0x1000: real_anti}}
    res2 = LR.match_rules(rules, feats2)
    hits2 = {h["rule"] for h in res2["hits"]}
    if "反调试检测" not in hits2:
        return False, "真反调试组合未能命中（规则过严，会漏报）"

    return True, "CRT 样板不误报，真反调试组合能命中（双侧都守住）"


def t_rules_cli_capability():
    """
    CLI `capability` 子命令的对外契约。

    引擎自身对了还不够，AI 是通过 CLI 用它的，所以这里卡 CLI 层的契约：
      · --json 必须带 ok 且结构字段齐全（hit_rules / capabilities / att_ck / by_namespace）；
      · 每条命中必须带 位置 + namespace（否则结论不可复核、无法分类）；
      · 指定不存在的规则必须**报错退出**（码 2），而不是静默少跑几条 ——
        静默少跑会让"没命中"变成假结论。
    """
    pe = _sys_pe()
    if pe is None:
        return True, "跳过（无真实 PE 样本）"

    code, data, raw = jrun([str(CLI), "capability", str(pe), "--json",
                            "--limit", "60"])
    if code != 0:
        return False, f"退出码 {code}：{raw[:200]}"
    if not isinstance(data, dict) or data.get("ok") is not True:
        return False, "顶层 ok 契约不满足"
    for k in ("rules_loaded", "hit_rules", "capabilities", "att_ck",
              "by_namespace", "feature_stats"):
        if k not in data:
            return False, f"缺字段 {k}"
    if data["rules_loaded"] < 20:
        return False, f"只加载 {data['rules_loaded']} 条规则"
    if data.get("rule_load_errors"):
        return False, f"规则加载报错：{data['rule_load_errors'][:2]}"

    # 每条命中都要能复核
    for c in data["capabilities"]:
        if not c.get("locations"):
            return False, f"命中 {c.get('rule')!r} 无位置证据"
        if not c.get("namespace"):
            return False, f"命中 {c.get('rule')!r} 无 namespace"

    # 指定不存在的规则 → 必须报错（不能静默少跑）
    code2, data2, raw2 = jrun([str(CLI), "capability", str(pe), "--json",
                               "--rule", "__不存在的规则__"])
    if code2 == 0 or (isinstance(data2, dict) and data2.get("ok") is True):
        return False, "指定不存在的规则却成功退出（应报错，否则会静默少跑）"
    if isinstance(data2, dict) and not data2.get("available"):
        return False, "报错时未列出可用规则名（不利于排障）"

    return True, (f"规则 {data['rules_loaded']} 条，命中 {data['hit_rules']} 条，"
                  f"ATT&CK {len(data['att_ck'])} 项，错误路径正确")


def t_rules_match_rules_arg_validation():
    """match_rules 收到非法参数时必须给出**可读原因**，而不是 TypeError。

    为什么需要：match_rules 是公开 API。规则加载失败时，调用方很容易把
    None 一路传下来。原实现在 `_Ctx.__init__` 里抛
    `TypeError: 'NoneType' object is not iterable` —— 看不出是"规则没加载到"
    还是"引擎坏了"。而且这种失败会被上层 `except` 吞掉，最终表现为
    "0 条命中"，正是本项目最忌讳的静默失败。
    """
    import lib_rules as LR
    cases = [
        (None, {}, "None"),
        ("abc", {}, "str"),
        (123, {}, "int"),
        ({}, {}, "dict"),
        ([], {}, "空 list"),
    ]
    for rules, feats, tag in cases:
        r = LR.match_rules(rules, feats)
        if not isinstance(r, dict):
            return False, "%s 返回的不是 dict" % tag
        if "hits" not in r:
            return False, "%s 的返回缺 hits 字段（调用方会 KeyError）" % tag
        if not r.get("empty"):
            return False, "%s 应标记 empty=True" % tag
        if not r.get("reason"):
            return False, "%s 没给出可读的 reason" % tag
    return True, f"{len(cases)} 种非法参数都给出了可读原因且保留 hits 字段"


def t_cli_robustness():
    """CLI 对畸形目标必须给出受控失败，绝不漏 Traceback。

    覆盖：空文件 / 纯垃圾 / 畸形 PE 头 / 不存在 / 目录当目标。
    判据：退出码 ∈ {0,2,3,4}，且 stderr+stdout 里没有 Python Traceback。
    """
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-robust-"))
    files = {}
    files["empty"] = tmp / "empty.bin"
    files["empty"].write_bytes(b"")
    files["junk"] = tmp / "junk.bin"
    files["junk"].write_bytes(b"\xff" * 8192)
    # 畸形 PE：MZ 头 + e_lfanew 越界
    bad = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x7FFFFFFF))
    bad += b"\x00" * 4096
    files["badpe"] = tmp / "badpe.exe"
    files["badpe"].write_bytes(bytes(bad))
    files["dir"] = tmp

    bad_cases = []
    for sub in ("identify", "entropy", "imports", "info", "triage",
                "funcs", "semantics", "capability", "report", "symbols"):
        for name, p in files.items():
            code, out, err = run([CLI, sub, str(p), "--json"], timeout=180)
            if code not in (0, 2, 3, 4):
                bad_cases.append("%s/%s 退出码 %s" % (sub, name, code))
                continue
            if "Traceback (most recent call last)" in (out + err):
                bad_cases.append("%s/%s 漏出 Traceback" % (sub, name))
    # 不存在的文件
    for sub in ("identify", "triage", "funcs", "symbols"):
        code, out, err = run([CLI, sub, str(tmp / "nope.bin"), "--json"], timeout=120)
        if code not in (2, 3, 4):
            bad_cases.append("%s/不存在 退出码 %s" % (sub, code))
        if "Traceback (most recent call last)" in (out + err):
            bad_cases.append("%s/不存在 漏出 Traceback" % sub)

    if bad_cases:
        return False, "；".join(bad_cases[:5])
    n = len(files) * 9 + 3
    return True, f"{n} 组畸形目标均给出受控失败，无 Traceback"


def t_rules_no_dead_characteristic():
    """
    规则里引用的 characteristic 必须可能被引擎产出。

    否则规则永远不可能命中，而且不报错 —— 典型的静默失效。
    引擎已知可产出的 characteristic 在 ENGINE_CHARACTERISTICS 里显式列出，
    规则里出现表外的名字（还可能是笔误，如 rc4-ksa vs rc4_ksa）就直接失败。
    """
    import lib_rules as LR
    rules, errs = LR.load_rules(str(SKILL / "rules"))
    if errs:
        return False, f"规则加载错误：{errs[:1]}"

    known = LR.ENGINE_CHARACTERISTICS
    used = set()

    def walk(node):
        if isinstance(node, list):
            for x in node:
                walk(x)
            return
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            if k == "characteristic":
                for one in (v if isinstance(v, list) else [v]):
                    used.add(str(one))
            else:
                walk(v)

    for r in rules:
        walk(r.features)

    dead = sorted(x for x in used if x not in known)
    if dead:
        return False, (f"规则引用了引擎不可能产出的 characteristic：{dead}；"
                       f"引擎已知：{sorted(known)}")
    return True, f"规则引用的 {len(used)} 个 characteristic 均可产出：{sorted(used)}"


def t_names_demangle_all_dialects():
    """四种修饰名方言都必须能还原（这是 lib_symbols 的既有能力）。

    为什么要专门测：demangle 引擎在 lib_symbols.py 里放了很久，
    但**从未接入分析流水线** —— 能力存在却不可见，等于没有。
    本用例连同下面的 pclntab 用例一起，把这条链路钉在回归里。
    """
    import lib_symbols as LS
    vectors = [
        ("_Z3fooi", "foo(int)", "itanium"),
        ("_ZNSt6vectorIiE3addEi", "std::vector<int>::add(int)", "itanium"),
        ("?func@@YAHXZ", "int __cdecl func(void)", "msvc"),
        ("_ZN4core3fmt5write17h1234567890abcdefE", None, "rust-legacy"),
        ("_RNvCs1234_5crate3foo", None, "rust-v0"),
        ("_printf", "printf", "plain"),
        ("__imp_GetProcAddress", None, "plain"),
    ]
    bad = []
    for raw, expect, dialect in vectors:
        got = LS.demangle(raw)
        d = LS.detect_dialect(raw)
        if got == raw and dialect != "plain":
            bad.append("%s 未被还原（方言判定 %s）" % (raw, d))
        if expect is not None and got != expect:
            bad.append("%s -> %r，期望 %r" % (raw, got, expect))
        if dialect != "plain" and d != dialect:
            bad.append("%s 方言判定为 %s，期望 %s" % (raw, d, dialect))
    if bad:
        return False, "；".join(bad[:4])
    return True, f"{len(vectors)} 条覆盖 itanium/msvc/rust-v0/rust-legacy 全部还原"


def t_names_go_pclntab_synthetic():
    """合成一个 Go 1.20+ 布局的 pclntab，验证解析器真的能恢复函数名。

    为什么必须做合成用例：本机没有 Go 二进制可测（实测扫描 704 个 exe 无一为 Go）。
    如果不做，这个功能就是"写完没验证过" —— 正是本项目最忌讳的。
    同时守住两条：
      ① 合法 pclntab 必须被识别并解析出正确函数名与入口地址；
      ② **正常 PE 里的巧合魔数不得被误判**（notepad.exe 上实测有 3 处）。
    """
    import lib_names as LN
    import lib_formats as F

    PTR = 8
    names = [b"main.main", b"fmt.Println", b"runtime.gcStart",
             b"net/http.(*Server).Serve", b"os.ReadFile", b"main.init"]
    nametab = b""
    offs = []
    for n in names:
        offs.append(len(nametab))
        nametab += n + b"\x00"

    base = 0x1000
    hdr_size = 72
    funcname_off = hdr_size
    pcln_off = funcname_off + len(nametab)
    nfunc = len(names)
    text_start = 0x401000

    hdr = bytearray(hdr_size)
    struct.pack_into("<I", hdr, 0, 0xFFFFFFF1)
    hdr[6] = 1
    hdr[7] = PTR
    struct.pack_into("<Q", hdr, 8, nfunc)
    struct.pack_into("<Q", hdr, 16, 0)
    struct.pack_into("<Q", hdr, 24, text_start)
    struct.pack_into("<Q", hdr, 32, funcname_off)
    struct.pack_into("<Q", hdr, 40, 0)
    struct.pack_into("<Q", hdr, 48, 0)
    struct.pack_into("<Q", hdr, 56, 0)
    struct.pack_into("<Q", hdr, 64, pcln_off)

    ftab = b""
    for i, off in enumerate(offs):
        ftab += struct.pack("<QQ", text_start + i * 0x20, off)

    blob = b"\x00" * base + bytes(hdr) + nametab + ftab + b"\x00" * 64
    p = TMP / "fake_go_pclntab.bin"
    p.write_bytes(blob)

    r = F.Reader(p)
    cands = LN.find_pclntab(r, len(blob))
    if cands != [base]:
        return False, f"候选定位错误：{cands}，期望 [{hex(base)}]"

    res, warns = LN.recover_go_symbols(r, len(blob))
    if res is None:
        return False, f"解析失败：{warns}"
    got = {f["name"] for f in res["functions"]}
    want = {n.decode() for n in names if b"." in n or b"/" in n}
    if got != want:
        return False, f"函数名不符：得到 {sorted(got)}，期望 {sorted(want)}"
    if res.get("go_version_hint") != "Go 1.20+":
        return False, f"版本判定错误：{res.get('go_version_hint')}"

    # 反向守卫：正常 PE / 纯随机数据不得报出 Go 表
    fp = []
    for cand in (SKILL / "scripts" / "re.py",):
        if cand.exists():
            rr = F.Reader(cand)
            if LN.find_pclntab(rr, rr.size):
                fp.append(str(cand.name))
    import random
    rnd = TMP / "rand_for_pclntab.bin"
    random.seed(1234)
    rnd.write_bytes(bytes(random.getrandbits(8) for _ in range(256 * 1024)))
    rr = F.Reader(rnd)
    n_rand = len(LN.find_pclntab(rr, rr.size))
    if fp or n_rand:
        return False, f"误报：{fp} 随机数据命中 {n_rand} 处"

    return True, (f"合成 pclntab 恢复 {len(got)}/{len(names)} 个函数名，"
                  f"版本判定正确，非 Go 目标 0 误报")


def t_names_cli_symbols_contract():
    """symbols 子命令的 CLI 契约：--json 有 ok、退出码受控、不写盘。"""
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-symbols-"))
    empty = tmp / "empty.bin"
    empty.write_bytes(b"")

    # 空目标：必须受控返回，且不能是"静默空结果"
    code, out, err = run([CLI, "symbols", str(empty), "--json"], timeout=120)
    if code not in (0, 2, 3, 4):
        return False, f"空目标退出码 {code}"
    if "Traceback (most recent call last)" in (out + err):
        return False, "空目标漏出 Traceback"
    try:
        data = json.loads(out)
    except Exception as e:
        return False, f"空目标 JSON 解析失败：{e}"
    if "ok" not in data:
        return False, "缺顶层 ok 字段"

    before = {f.name for f in SKILL.iterdir()}
    real = Path("C:/Windows/System32/notepad.exe")
    if real.exists():
        code, out, err = run([CLI, "symbols", str(real), "--json"], timeout=180)
        if code != 0:
            return False, f"真实 PE 退出码 {code}：{err[:100]}"
        d = json.loads(out)
        if not d.get("ok"):
            return False, "真实 PE 返回 ok=False"
        if not (d.get("counts") or {}).get("total"):
            return False, "真实 PE 没收集到任何符号"
    after = {f.name for f in SKILL.iterdir()}
    if after - before:
        return False, f"symbols 在技能目录写入了文件：{sorted(after - before)}"
    return True, "空目标受控、真实 PE 有符号、--json 含 ok、未污染技能目录"


def t_obfstr_stack_strings():
    """栈字符串恢复：逐字节 / 多字节 / rbp 版三种形态都要能还原。

    栈字符串是恶意样本隐藏 C2 地址的常用手法 —— 字节在文件里从不连续，
    普通 `strings` 全瞎。判据用合成样本（本机无真实恶意样本可测）。

    同时守住反向：正常函数序言不得产出"栈字符串"。
    """
    import lib_obfstr as OS
    import lib_x86 as X

    def decode(code, base=0x1000):
        out = []
        off = 0
        while off < len(code):
            ins = X.decode_one(code, off, bits=64, vma_base=base)
            if ins is None or ins.size <= 0:
                break
            out.append(ins)
            off += ins.size
        return out

    fails = []

    # ① 单字节：mov byte ptr [rsp+disp8], imm8  ->  c6 44 24 disp imm
    s1 = b"http://evil.example/c2"
    c1 = b"".join(bytes([0xC6, 0x44, 0x24, i, ch]) for i, ch in enumerate(s1))
    c1 += bytes([0xC6, 0x44, 0x24, len(s1), 0])
    got1 = [x["string"] for x in OS.recover_stack_strings(decode(c1))["strings"]]
    if s1.decode() not in got1:
        fails.append("单字节未还原：%r" % got1)

    # ② 宽字节：mov dword ptr [rsp+disp8], imm32  ->  c7 44 24 disp imm32
    s2 = b"C:\\Windows\\Temp\\dropper.exe"
    c2 = b""
    for i in range(0, len(s2), 4):
        v = int.from_bytes(s2[i:i + 4].ljust(4, b"\x00"), "little")
        c2 += bytes([0xC7, 0x44, 0x24, i]) + v.to_bytes(4, "little")
    got2 = [x["string"] for x in OS.recover_stack_strings(decode(c2))["strings"]]
    if s2.decode() not in got2:
        fails.append("宽字节未还原：%r" % got2)
    else:
        # 顺带守住尺寸解析：dword 被当成 word 会拼出 `C:\x00\x00Wi...`
        if any("\x00" in x or "x00" in x for x in got2):
            fails.append("宽字节拼装错位：%r" % got2)

    # ③ rbp 版（-O0/调试构建常见）：c6 45 disp imm
    s3 = b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
    c3 = b"".join(bytes([0xC6, 0x45, (256 - 0x40 + i) % 256, ch])
                  for i, ch in enumerate(s3))
    got3 = [x["string"] for x in OS.recover_stack_strings(decode(c3))["strings"]]
    if s3.decode() not in got3:
        fails.append("rbp 版未还原：%r" % got3)

    # ④ 反向守卫：正常函数序言重复不得产出栈串
    norm = bytes.fromhex("4889e54883ec2048894df8488955f0b800000000") * 8
    got4 = [x["string"] for x in OS.recover_stack_strings(decode(norm))["strings"]]
    if got4:
        fails.append("正常代码误报：%r" % got4)

    if fails:
        return False, "；".join(fails[:3])
    return True, "逐字节/宽字节/rbp 三形态均还原，正常代码 0 误报"


def t_obfstr_xor_loop():
    """XOR 解密循环识别：合成循环必须认出 key，真实 PE 必须 0 误报。

    **为什么必须走"循环识别"而不是穷举密钥**：实测穷举滑窗在
    notepad.exe 上稳定打出 20–28 条垃圾（`r/IMO;nr?IMO`、`C5ikdt/kkVij`），
    加三层统计门槛也只压掉一部分 —— 短窗口上任何统计判据都会偶然命中。
    改为先定位有代码证据的解密循环，真实未混淆二进制上误报归零。
    本用例把这两个方向都钉住。
    """
    import lib_obfstr as OS
    import lib_x86 as X
    import lib_formats as F

    loop = bytes.fromhex("0fb6040e344a88040f48ffc14883f9207cee")
    objs = []
    off = 0
    while off < len(loop):
        ins = X.decode_one(loop, off, bits=64, vma_base=0x1000)
        if ins is None or ins.size <= 0:
            break
        objs.append(ins)
        off += ins.size
    r = OS.find_xor_loops(objs)
    if len(r["loops"]) != 1:
        return False, "合成解密循环识别失败：%d 个" % len(r["loops"])
    if r["loops"][0]["key"] != 0x4A:
        return False, "key 取错：0x%02x，期望 0x4a" % r["loops"][0]["key"]

    # 反向守卫：真实未混淆 PE 上不得报出解密循环
    import lib_disasm as D
    fp = []
    for p in ("C:/Windows/System32/notepad.exe",
              "C:/Windows/System32/kernel32.dll"):
        q = Path(p)
        if not q.exists():
            continue
        ident = F.identify(str(q), deep=True)
        res = D.analyze_file(str(q), ident, max_insns=60000)
        idx = res.get("_idx")
        if idx is None:
            continue
        insns = sorted(idx.insn.values(), key=lambda x: x.offset)
        n = len(OS.find_xor_loops(insns)["loops"])
        if n:
            fp.append("%s 报出 %d 个" % (q.name, n))
    if fp:
        return False, "真实 PE 误报：" + "；".join(fp)
    return True, "合成循环 key=0x4a 正确，真实 PE 0 误报"


def t_obfstr_cli_contract():
    """obfstr 子命令契约：--json 有 ok、退出码受控、不透出 Traceback。"""
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-obfstr-"))
    empty = tmp / "empty.bin"
    empty.write_bytes(b"")
    junk = tmp / "junk.bin"
    junk.write_bytes(b"\x90" * 4096)

    for name, p in (("空文件", empty), ("垃圾", junk)):
        for extra in ([], ["--no-xor"], ["--no-stack"]):
            code, out, err = run([CLI, "obfstr", str(p), "--json"] + extra,
                                 timeout=120)
            if code not in (0, 2, 3, 4):
                return False, "%s %s 退出码 %s" % (name, extra, code)
            if "Traceback (most recent call last)" in (out + err):
                return False, "%s %s 漏出 Traceback" % (name, extra)
            try:
                d = json.loads(out)
            except Exception as e:
                return False, "%s %s JSON 解析失败：%s" % (name, extra, e)
            if "ok" not in d:
                return False, "%s %s 缺顶层 ok" % (name, extra)
    # 互斥参数必须被拦下
    code, out, err = run([CLI, "obfstr", str(junk), "--no-stack", "--no-xor"],
                         timeout=60)
    if code != 2:
        return False, "互斥参数未被拦（退出码 %s）" % code
    return True, "空/垃圾 × 3 组参数均受控，互斥参数被拦"


# ---------------------------------------------------------------- AI 编排层
#
# 这一层是"工具太多，AI 挑不过来"的解法：把 选工具 / 排顺序 / 记状态 /
# 判错误 四件事从模型脑子里挪进确定性代码。
# 下面这些用例守的就是"挪进去之后不能退化成猜"。

# 29 条真实口吻的意图 → 期望命令。中文口语，故意含泛词（"这个""里面"）。
_RETRIEVAL_GOLD = [
    ("这文件是不是加壳了", "entropy"),
    ("这程序是干什么的", "capability"),
    ("这是什么文件", "identify"),
    ("帮我看看导入表", "imports"),
    ("把里面的字符串提出来", "strings"),
    ("混淆字符串能不能还原", "obfstr"),
    ("函数名能还原吗", "symbols"),
    ("有哪些函数", "funcs"),
    ("这函数在干什么", "semantics"),
    ("控制流图给我看一下", "cfg"),
    ("谁调用了这个函数", "xref"),
    ("反汇编出来看看", "disasm"),
    ("两个版本差在哪", "diff"),
    ("里面有没有加密算法", "capability"),
    ("有没有反调试", "capability"),
    ("这文件熵高不高", "entropy"),
    ("文件被加了什么壳", "entropy"),
    ("符号表看看", "symbols"),
    ("静态体检一下", "triage"),
    ("dex 方法级调用面", "dexmap"),
    ("native 方法和 so 对一下", "dexmap"),
    ("这函数哪里是循环哪里是分支", "struct"),
    ("把逻辑结构化成伪代码", "struct"),
    ("指令转成中间表示", "ir"),
    ("反编译看逻辑", "ir"),
    ("把这个函数挖透", "fundeep"),
    ("函数深度挖掘", "fundeep"),
    ("这函数调了谁又被谁调，深挖一下", "fundeep"),
    ("找相似的函数", "fundeep"),
]


def t_agent_catalog_subcommand_consistency():
    """
    工具目录必须和 CLI 真实注册的子命令一一对应。

    这是防"文档漂移"的闸门：CATALOG 是 AI 唯一的工具菜单，
    它要是和 re.py 的实际子命令对不上，AI 就会照着菜单调一个不存在的命令，
    然后收到 usage_error 再重试——正好是我们最想消灭的浪费。
    """
    import lib_agent as AG
    code, out, err = run([CLI, "--help"], timeout=60)
    if code != 0:
        return False, "--help 退出码 %s" % code
    helper = out + err
    # 从 --help 里抓出所有子命令名（argparse 会列在 {a,b,c} 里）
    m = re.search(r"\{([a-z0-9,\-_]+)\}", helper)
    if not m:
        return False, "--help 里找不到子命令列表"
    real = set(m.group(1).split(","))
    cat = set(AG.CATALOG_BY_NAME.keys())

    only_real = sorted(real - cat)
    only_cat = sorted(cat - real)
    # case/require/flow/result/toolgraph 是编排自身的命令，不必出现在分析菜单里；
    # 但反过来——菜单里绝不允许出现 CLI 没有的命令。
    if only_cat:
        return False, "菜单里有 CLI 不存在的命令：%s" % only_cat
    if len(cat) != len(AG.CATALOG):
        return False, "CATALOG_BY_NAME 与 CATALOG 长度不一致（%d vs %d）" % (
            len(cat), len(AG.CATALOG))
    # 每个条目必填字段齐全
    need = ("name", "summary", "answers", "keywords", "args", "flags",
            "needs", "produces", "cost", "stage", "formats")
    for e in AG.CATALOG:
        miss = [k for k in need if k not in e]
        if miss:
            return False, "%s 缺字段 %s" % (e.get("name"), miss)
        if e["cost"] not in ("cheap", "medium", "heavy"):
            return False, "%s cost 非法：%s" % (e["name"], e["cost"])
        if e["stage"] not in AG.STAGES:
            return False, "%s stage 非法：%s" % (e["name"], e["stage"])
    return True, "%d 个子命令全部对上，字段/枚举合法，CLI 独有 %d 个编排命令" % (
        len(cat), len(only_real))


def t_agent_retrieval_accuracy():
    """
    意图检索准确率闸门：top-1 ≥ 70%、top-3 ≥ 95%。

    阈值怎么定的：AWS AGENTPERF06-BP01 给的经验是 50 个工具时准确率 84–95%。
    我们只有 21 个分析工具，理应更好；但中文口语本身有歧义
    （"有没有加密算法" 归 capability 还是 libscan 都说得通），
    所以 top-1 不敢定 100%。真正重要的是 top-3 —— 因为最终递给 AI 的是 top-6，
    正确答案只要进候选，模型就能自己挑对。
    """
    import lib_agent as AG
    top1 = top3 = 0
    misses = []
    for intent, want in _RETRIEVAL_GOLD:
        r = AG.recommend(intent, top_k=6)
        if not r.get("ok"):
            return False, "推荐失败：%s → %s" % (intent, r.get("reason"))
        names = [x["name"] for x in r["recommendations"]]
        if not names:
            misses.append("%s→(空,想%s)" % (intent, want))
            continue
        if names[0] == want:
            top1 += 1
        if want in names[:3]:
            top3 += 1
        else:
            misses.append("%s→%s(想%s)" % (intent, names[0], want))
    n = len(_RETRIEVAL_GOLD)
    r1, r3 = top1 / n, top3 / n
    if r1 < 0.70:
        return False, "top-1 %.0f%% < 70%%，未命中：%s" % (r1 * 100, misses)
    if r3 < 0.95:
        return False, "top-3 %.0f%% < 95%%，未命中：%s" % (r3 * 100, misses)
    return True, "top-1 %d/%d（%.0f%%），top-3 %d/%d（%.0f%%）" % (
        top1, n, r1 * 100, top3, n, r3 * 100)


def t_agent_recommend_fail_closed():
    """
    检索的失败必须"闭"，不能"开"。

    反面教材：意图为空或完全没命中时，图省事就把整个工具表全返回回去。
    那样 AI 收到的候选从 6 个暴涨到 21 个，等于把问题原样退回给模型，
    这层编排就白写了。
    """
    import lib_agent as AG
    r = AG.recommend("")
    if r.get("ok") is not False:
        return False, "空意图没被拦下（ok=%s）" % r.get("ok")
    if r.get("recommendations"):
        return False, "空意图仍返回了 %d 条候选" % len(r["recommendations"])
    if not r.get("hint"):
        return False, "空意图没给出 hint（AI 不知道下一步该怎么办）"

    r2 = AG.recommend("今天天气不错适合钓鱼")
    if r2.get("recommendations"):
        return False, "无关意图返回了 %d 条候选，应该空" % len(r2["recommendations"])
    if not r2.get("reason"):
        return False, "无命中时没给 reason"
    # 反向确认：真的无命中，而不是把整表兜底返回
    if len(r2.get("recommendations") or []) >= len(AG.CATALOG):
        return False, "退回了整张工具表（典型的 fail-open）"
    return True, "空意图/无关意图均返回 0 候选 + 可读原因 + hint，未退化为全表"


def t_agent_error_classification():
    """
    错误分类要能把"该重试"和"不该重试"分开。

    这是整个编排层性价比最高的一条：AI 最常见的浪费不是挑错工具，
    而是把"正常跑完但结果为空"当成失败，然后换个参数再来一遍——
    参数怎么换结果都是空的。所以 empty_result 必须 retryable=False。
    """
    import lib_agent as AG

    # 1) 正常空结果 → 不许重试
    r = AG.classify_error({"ok": True, "empty": True}, 0)
    if r["kind"] != AG.KIND_EMPTY:
        return False, "空结果被归为 %s" % r["kind"]
    if r["retryable"]:
        return False, "空结果被判为可重试（会诱发无限重试）"
    if r["next_action"] != "continue_no_retry":
        return False, "空结果 next_action=%s" % r["next_action"]

    # 2) 用法错误 → 改参数，不是改目标
    r = AG.classify_error({}, 2, "usage: re.py ...")
    if r["kind"] != AG.KIND_USAGE or r["next_action"] != "fix_args":
        return False, "退出码 2 归类为 %s/%s" % (r["kind"], r["next_action"])

    # 3) 目标不可读 → 换目标，不是改参数
    r = AG.classify_error({"error": "文件不存在"}, 3)
    if r["kind"] != AG.KIND_TARGET or r["next_action"] != "change_target":
        return False, "退出码 3 归类为 %s/%s" % (r["kind"], r["next_action"])

    # 4) 引擎错误 → 报 bug
    r = AG.classify_error({}, 4)
    if r["kind"] != AG.KIND_ENGINE or r["next_action"] != "report_bug":
        return False, "退出码 4 归类为 %s/%s" % (r["kind"], r["next_action"])

    # 5) 截断 → 可重试（放宽上限后真能拿到更多）
    r = AG.classify_error({"ok": True, "truncated": True}, 0)
    if r["kind"] != AG.KIND_PARTIAL or not r["retryable"]:
        return False, "截断归类为 %s（retryable=%s）" % (r["kind"], r["retryable"])

    # 6) 进程成功但 JSON 自报失败 → 引擎问题
    r = AG.classify_error({"ok": False, "error": "内部断言失败"}, 0)
    if r["kind"] != AG.KIND_ENGINE:
        return False, "ok=false 归类为 %s" % r["kind"]

    # 7) 正常有内容 → continue
    r = AG.classify_error({"ok": True, "count": 5}, 0)
    if r["kind"] != AG.KIND_OK or r["next_action"] != "continue":
        return False, "正常结果归类为 %s" % r["kind"]

    # 8) 每种 kind 都必须有可读的 handling 文案
    for k in (AG.KIND_OK, AG.KIND_USAGE, AG.KIND_TARGET, AG.KIND_EMPTY,
              AG.KIND_PARTIAL, AG.KIND_ENGINE):
        h = AG._HANDLING.get(k)
        if not h or not h[0] or not isinstance(h[1], bool):
            return False, "%s 的 handling 文案缺失或 retryable 非 bool" % k
    return True, "6 种归类 × 退出码 0/2/3/4 全部正确，重试语义可区分"


def t_agent_summary_shrinks():
    """
    摘要层必须真的把结果压小，而不是换个形式搬运。

    数字来自实测：真实 PE 的 triage JSON 是 247,966 字节。
    如果摘要没把它降到十分之一以下，这层就没意义——
    AI 的上下文还是会爆。同时必须保住"下一步决策要用到的字段"。
    """
    import lib_agent as AG
    # 造一个和真实 triage 形状一致的大 payload
    big = {
        "ok": True,
        "identify": {"format": "PE", "arch": "x86-64", "bits": 64},
        "packer": None,
        "leads": [{"kind": "entropy", "detail": "x" * 400} for _ in range(200)],
        "hashes": {"sha256": "ab" * 32},
        "notes": ["n"] * 50,
        "strings": ["s" * 200 for _ in range(500)],
    }
    s = AG.summarize("triage", big)
    raw = len(json.dumps(big, ensure_ascii=False))
    shrunk = len(json.dumps(s, ensure_ascii=False))
    if shrunk >= raw * 0.1:
        return False, "摘要只压到 %.1f%%（%d→%d），没起到作用" % (
            shrunk * 100.0 / raw, raw, shrunk)
    # 关键决策字段必须留住
    flat = json.dumps(s, ensure_ascii=False)
    for key in ("format", "arch", "bits"):
        if key not in flat:
            return False, "摘要丢了决策字段 %s" % key
    # 列表必须被截断到 cap
    if len(s.get("leads") or []) > AG._LIST_CAP:
        return False, "leads 未按 cap 截断（%d）" % len(s["leads"])
    # 未知命令不能崩，也不能假装成功
    u = AG.summarize("__no_such_cmd__", {"ok": True, "foo": 1})
    if not isinstance(u, dict):
        return False, "未知命令摘要未返回 dict"
    return True, "压到 %.1f%%（%d→%d），决策字段保留，列表截断到 %d，未知命令有兜底" % (
        shrunk * 100.0 / raw, raw, shrunk, AG._LIST_CAP)


def t_agent_case_roundtrip_and_staleness():
    """
    case 目录：存 → 读 → 过期检测 全链路。

    最关键的断言是"过期就必须拒绝":
    逆向分析里拿旧样本的结果去回答新样本的问题，比报错危险得多——
    AI 会自信地给出错误结论，而且没有任何异常可循。
    """
    import lib_agent as AG
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-case-"))
    target = tmp / "sample.bin"
    target.write_bytes(b"MZ" + os.urandom(4096))
    cdir = str(tmp / "case")

    r = AG.case_init(cdir, str(target), note="自检")
    if not r.get("ok"):
        return False, "case init 失败：%s" % r.get("reason")

    payload = {"ok": True, "identify": {"format": "PE"}, "count": 2}
    r = AG.case_save(cdir, "triage", payload, target=str(target))
    if not r.get("ok"):
        return False, "case save 失败：%s" % r.get("reason")

    st = AG.case_status(cdir, target=str(target))
    if "triage" not in st.get("have", []):
        return False, "status 未登记 triage（have=%s）" % st.get("have")

    ld = AG.case_load(cdir, "triage", target=str(target))
    if not ld.get("ok") or ld.get("data", {}).get("count") != 2:
        return False, "case load 内容不对：%s" % ld

    # --- 篡改目标指纹：必须拒绝返回 ---
    idx_path = os.path.join(cdir, AG.CASE_INDEX)
    idx = json.loads(Path(idx_path).read_text(encoding="utf-8"))
    ent = idx["artifacts"]["triage"]
    fp = ent.setdefault("target_fingerprint", {})
    fp["size"] = 999          # 故意与真实大小不符
    Path(idx_path).write_text(json.dumps(idx, ensure_ascii=False),
                              encoding="utf-8")

    ld2 = AG.case_load(cdir, "triage", target=str(target))
    if ld2.get("ok"):
        return False, "过期结果仍被返回（危险：拿旧结论回答新问题）"
    if ld2.get("stale") is not True:
        return False, "拒绝返回但没标 stale=True，AI 无从判断原因"
    # 显式放行时才允许拿到
    ld3 = AG.case_load(cdir, "triage", target=str(target), allow_stale=True)
    if not ld3.get("ok"):
        return False, "allow_stale=True 仍被拒"

    st2 = AG.case_status(cdir, target=str(target))
    stale_names = [x.get("name") for x in (st2.get("stale") or [])]
    if "triage" not in stale_names:
        return False, "status 未把篡改后的条目列为过期（stale=%s）" % stale_names
    # 过期条目必须从 have 里摘掉：flow 用 have 决定跳过哪些步骤，
    # 如果过期条目还留在 have，flow 会跳过它，AI 就拿旧数据往下走。
    if "triage" in (st2.get("have") or []):
        return False, "过期条目仍留在 have（flow 会据此跳过该步）"

    # --- 换目标必须告警（防止张冠李戴）---
    other = tmp / "other.bin"
    other.write_bytes(b"MZ" + os.urandom(999))
    st3 = AG.case_status(cdir, target=str(other))
    if not st3.get("warnings"):
        return False, "目标换了却没告警"
    return True, "存/读正常，篡改指纹后拒绝返回并标 stale，allow_stale 可放行，换目标有告警"


def t_agent_case_path_traversal_guard():
    """
    case 目录名来自 AI，必须防目录穿越。

    AI 会拼路径（"../.."、"C:\\Windows\\x"），这些一旦落盘就是真实越权写入。
    好的防护不是"报错"，而是把它归一化成一个安全的平铺文件名。
    """
    import lib_agent as AG
    bad = ["../../evil", "..\\..\\evil", "a/b/c", "C:\\Windows\\x.txt",
           "", ".", "..", "n" * 300, "  spaced  "]
    for b in bad:
        got = AG._safe_artifact_name(b)
        if got is None:
            continue                      # 明确拒绝也是合法策略
        if "/" in got or "\\" in got or ":" in got:
            return False, "%r → %r 仍含路径分隔符" % (b, got)
        if ".." == got or got.startswith(".."):
            return False, "%r → %r 仍可上跳" % (b, got)
        if len(got) > 80:
            return False, "%r → %r 超长（%d）" % (b, got, len(got))
    return True, "%d 种穿越/畸形目录名全部被中和为平铺安全名" % len(bad)


def t_agent_flow_ordering():
    """
    flow 的批次语义：同批次可并行，跨批次有依赖。

    这是效率的来源——batch 1 的 4 条命令彼此无依赖，
    可以一次并发发出去，而不是串行等 4 个来回。
    """
    import lib_agent as AG
    r = AG.flow()
    if not r.get("ok"):
        return False, "flow 失败：%s" % r.get("reason")
    ids = [s["id"] for s in AG.FLOW]
    if len(set(ids)) != len(ids):
        return False, "FLOW 里有重复 step id"
    # 依赖必须指向存在的步骤，且必须在更早的批次
    by_id = {s["id"]: s for s in AG.FLOW}
    for s in AG.FLOW:
        for dep in s.get("deps") or []:
            if dep.startswith("prior:"):
                dep = dep.split(":", 1)[1]
            if dep not in by_id:
                return False, "%s 依赖了不存在的 %s" % (s["id"], dep)
            if by_id[dep]["batch"] >= s["batch"]:
                return False, "%s(batch %d) 依赖 %s(batch %d)，批次未递增" % (
                    s["id"], s["batch"], dep, by_id[dep]["batch"])
    # 首批必须可并行（≥2 条），否则编排没意义
    b1 = [s for s in AG.FLOW if s["batch"] == 1]
    if len(b1) < 2:
        return False, "首批只有 %d 条，无法并行" % len(b1)
    # next_batch 必须是最小待办批次
    nb = r.get("next_batch") or []
    if not nb:
        return False, "全新 case 却没给出 next_batch"
    return True, "%d 步 / %d 批次，依赖单一递增，首批 %d 条可并行" % (
        len(AG.FLOW), max(s["batch"] for s in AG.FLOW), len(b1))


def t_agent_toolgraph_prior_and_learned():
    """
    toolgraph：先验转移表必须自洽；学到的东西必须真的改变输出。

    两个都要测，因为"prior"是我们手写的（可能写错），
    "learned"是从流水里数出来的（可能根本没接上）。
    只测其中一个，很容易出现"看起来在工作"的假象。
    """
    import lib_agent as AG
    # 先验表：目标命令必须存在
    for src, edges in AG.TRANSITIONS.items():
        if src not in AG.CATALOG_BY_NAME:
            return False, "TRANSITIONS 的源 %s 不在目录里" % src
        for nxt, w, _why in edges:
            if nxt not in AG.CATALOG_BY_NAME:
                return False, "%s→%s 的目标不在目录里" % (src, nxt)
            if not (0 < w <= 1.0):
                return False, "%s→%s 权重 %s 越界" % (src, nxt, w)

    r = AG.toolgraph("triage")
    if not r.get("ok"):
        return False, "toolgraph 失败：%s" % r.get("reason")
    if r.get("weights_source") != "prior":
        return False, "无 case 时 weights_source=%s" % r.get("weights_source")
    names = [c["cmd"] for c in r["candidates"]]
    if "symbols" not in names[:3]:
        return False, "triage 之后没把 symbols 排进前三（%s）" % names

    # --- 真的能从流水里学到东西 ---
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-tg-"))
    target = tmp / "s.bin"
    target.write_bytes(b"MZ" + os.urandom(2048))
    cdir = str(tmp / "c")
    AG.case_init(cdir, str(target))
    for _ in range(3):
        AG.case_save(cdir, "triage", {"ok": True}, target=str(target))
        AG.case_save(cdir, "obfstr", {"ok": True}, target=str(target))
    learned = AG._learn_edges(AG.case_journal(cdir)["records"])
    # _learn_edges 返回 {src: {dst: 次数}} 的嵌套结构
    if "obfstr" not in (learned.get("triage") or {}):
        return False, "流水里 triage→obfstr 出现 3 次却没学到（%s）" % (
            {k: sorted(v) for k, v in learned.items()},)
    if learned["triage"]["obfstr"] < 3:
        return False, "triage→obfstr 只数到 %d 次，应为 3" % learned["triage"]["obfstr"]
    r2 = AG.toolgraph("triage", case_dir=cdir)
    if r2.get("weights_source") != "prior+learned":
        return False, "有 case 时 weights_source=%s" % r2.get("weights_source")
    w = {c["cmd"]: c["weight"] for c in r2["candidates"]}
    if "obfstr" not in w:
        return False, "学到的边没进候选：%s" % list(w.keys())
    # 权重必须真的被抬高了，而不是原样照抄先验
    base = {c["cmd"]: c["weight"] for c in r["candidates"]}
    if base.get("obfstr") and w["obfstr"] <= base["obfstr"]:
        return False, "学到的边权重没涨（%.3f → %.3f）" % (
            base["obfstr"], w["obfstr"])
    return True, "先验表自洽，3 次共现成功学到 triage→obfstr，权重 %.3f→%.3f" % (
        base.get("obfstr", 0.0), w.get("obfstr", 0.0))


def t_agent_cli_contracts():
    """
    5 个编排命令的 CLI 契约：退出码受控、--json 有 ok、不污染目录。

    特别要守的是 result 的降级行为——它最常见的用法是接管道：
    `re.py triage x --json | re.py result --stdin`。
    上游崩了会往 stdout 吐 argparse 用法文本，这时 result 必须
    给一个受控的 ok=false，而不是自己抛 JSONDecodeError。
    """
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="re-agentcli-"))

    # require
    code, out, _ = run([CLI, "require", "这文件是不是加壳了", "--json"], timeout=60)
    if code != 0:
        return False, "require 退出码 %s" % code
    d = json.loads(out)
    if "ok" not in d or not d.get("recommendations"):
        return False, "require 输出缺 ok 或候选为空"

    # require --explain 必须给理由
    code, out, _ = run([CLI, "require", "加壳", "--json", "--explain"], timeout=60)
    d = json.loads(out)
    if not any(x.get("why") for x in d.get("recommendations", [])):
        return False, "require --explain 没给出 why"

    # flow
    code, out, _ = run([CLI, "flow", "--json"], timeout=60)
    if code != 0:
        return False, "flow 退出码 %s" % code
    if "ok" not in json.loads(out):
        return False, "flow 输出缺 ok"

    # flow 未知 stage 必须被拦（不是静默当全集）
    code, out, err = run([CLI, "flow", "--stage", "__nope__", "--json"], timeout=60)
    if code == 0 and json.loads(out).get("ok"):
        return False, "未知 stage 被静默接受"

    # case init/status
    tgt = tmp / "a.bin"
    tgt.write_bytes(b"MZ" + os.urandom(1024))
    cdir = str(tmp / "cd")
    code, out, _ = run([CLI, "case", "init", "--dir", cdir,
                        "--target", str(tgt), "--json"], timeout=60)
    if code != 0:
        return False, "case init 退出码 %s" % code
    code, out, _ = run([CLI, "case", "status", "--dir", cdir,
                        "--target", str(tgt), "--json"], timeout=60)
    if code != 0 or "missing" not in json.loads(out):
        return False, "case status 输出异常"

    # result：空 stdin 要被受控处理
    code, out, err = run([CLI, "result", "--stdin", "--json"], timeout=60,
                         stdin_text="")
    if "Traceback (most recent call last)" in (out + err):
        return False, "result 空 stdin 漏出 Traceback"
    d = json.loads(out)
    if d.get("ok") is not False:
        return False, "result 空 stdin 未返回 ok=false"

    # result：非 JSON stdin（模拟上游 argparse 崩了）也要受控
    code, out, err = run([CLI, "result", "--stdin", "--json"], timeout=60,
                         stdin_text="usage: re.py [-h] {triage,...}\nerror: bad\n")
    if "Traceback (most recent call last)" in (out + err):
        return False, "result 非 JSON stdin 漏出 Traceback"
    d = json.loads(out)
    if d.get("ok") is not False:
        return False, "result 非 JSON stdin 未返回 ok=false"
    if not d.get("evidence"):
        return False, "result 非 JSON stdin 没保留原始证据片段"

    # toolgraph
    code, out, _ = run([CLI, "toolgraph", "--cmd", "triage", "--json"], timeout=60)
    if code != 0 or "next" not in json.loads(out):
        return False, "toolgraph 输出异常"

    # --check 的告警是建议性的，不许把退出码改掉（否则脚本会误判流程非法）
    code, out, _ = run([CLI, "toolgraph", "--cmd", "diff", "--check", "triage",
                        "--json"], timeout=60)
    if code != 0:
        return False, "toolgraph --check 建议性告警却改了退出码（%s）" % code

    # 不能污染技能目录
    stray = [p.name for p in Path(SCRIPTS).iterdir()
             if p.name.startswith(("case", "manifest.json", "index.json"))]
    if stray:
        return False, "编排命令往技能目录落了文件：%s" % stray
    return True, "require/flow/case/result/toolgraph 全部受控，result 对空/非 JSON 输入优雅降级"


# ---------------------------------------------------------------- 主流程

# ---------------------------------------------------------------- 稳定性回归
#
# 这一组用例专门盯「失败被上报为成功」与「畸形输入把引擎打崩」两类缺陷。
# 每一条都对应一次真实的修复，注释里写明**原来的错法**——否则后来者看到
# 一个"多余"的断言，很容易在重构时顺手删掉，缺陷就悄悄回来了。


def t_yaml_resource_guards():
    """
    YAML 解析的资源上限：体积与嵌套深度都必须被拦住。

    原缺陷：解析耗时正比于**字节数**（缩进是空白也要逐字符扫），且没有任何
    上限。一个 95 MB 的纯缩进文件会让 _strip_comment 空转十几秒才轮到结构
    校验；深缩进则能把调用栈打爆。规则文件来自用户目录，这是实打实的输入面。

    注意断言方式：必须检查抛的是 YamlError（可读报错），而不是 RecursionError
    / MemoryError —— 后者说明我们没拦住、只是靠解释器兜底。
    """
    import time
    import lib_rules as LR

    problems = []

    # 1) 超大体积：必须抛 YamlError，且要快（不能先慢慢磨一遍）
    # 注意：不能靠"层数多"堆体积——3000 层也才 9 MB。这里刻意用
    # 「极少行 + 每行巨量缩进」的形态，正是攻击者最省事的造法。
    big = "a://n" + " " * (LR._YAML_MAX_BYTES + 1024) + "  b: 1\n"
    assert len(big) > LR._YAML_MAX_BYTES, "样本没超过上限，用例本身失效"
    t0 = time.time()
    try:
        LR.yaml_load(big)
        problems.append("超限体积未被拦截")
    except LR.YamlError:  # lint:ok 断言就是"必须抛这个错"，吞掉即为通过
        pass
    except Exception as e:
        problems.append(f"超限体积抛了非 YamlError：{type(e).__name__}")
    dt = time.time() - t0
    if dt > 2.0:
        problems.append(f"体积拦截太慢（{dt:.2f}s）——说明是先解析后校验")

    # 2) 深缩进（体积在限内）：必须抛 YamlError 而不是 RecursionError
    # _YAML_MAX_DEPTH 是 yaml_load 内部的局部量，外部读不到；只做行为断言。
    deep = "\n".join(" " * (2 * i) + "k%d:" % i for i in range(400))
    deep += "\n" + " " * 800 + "leaf: 1"
    assert len(deep) <= LR._YAML_MAX_BYTES
    try:
        LR.yaml_load(deep)
        problems.append("深嵌套未被拦截")
    except LR.YamlError:  # lint:ok 断言就是"必须抛这个错"，吞掉即为通过
        pass
    except RecursionError:
        problems.append("深嵌套爆栈（靠解释器兜底，说明没拦住）")
    except Exception as e:
        problems.append(f"深嵌套抛了非 YamlError：{type(e).__name__}")

    # 3) 正常文件不能因加了守卫而解析失败
    d = LR.yaml_load("a:\n  b: 1\n  c:\n    - x\n    - y: 2\n")
    if d != {"a": {"b": 1, "c": ["x", {"y": 2}]}}:
        problems.append(f"正常 YAML 解析结果变了：{d!r}")

    # 4) 快速路径必须与慢路径逐字节等价（含引号/井号的边界）
    strip = [
        "a: 1", "a: 1  # c", 'a: "x"', "a: 'x'", "a: x#y", 'a: "x#y"',
        "a: x # y", 'a: "x\\"#y"', 'u: "http://a/#f"', "a: '#x'",
    ]
    for s in strip:
        got = LR._strip_comment(s)
        if "\n" in got:
            problems.append(f"_strip_comment 返回了换行：{s!r}")

    if problems:
        return False, "；".join(problems)
    return True, ("体积上限(%.0fMB)与深嵌套均被 YamlError 拦住，"
                  "正常解析未变，%d 项注释剥离无异常"
                  % (LR._YAML_MAX_BYTES / 1048576.0, len(strip)))


def t_catalog_shape_invariant():
    """
    CATALOG 结构不变量：畸形目录必须在 import 期就炸掉。

    原缺陷：CATALOG 是手写字面量，下游有几十处 `e["field"]` 直接取键。少写一个
    字段不会在 import 时报错，只在某个特定意图被检索到的那一刻抛 KeyError ——
    "平时看着好好的，用户一句话就崩"。这类潜伏缺陷比语法错误危险得多。

    这条用例同时守住**两面**：该拦的必须拦，合法目录不能被误伤（过严会让
    技能直接 import 失败，那是最惨的失败模式）。
    """
    import copy
    import lib_agent as AG

    problems = []
    good = AG.CATALOG[0]

    must_raise = {
        "缺 summary": lambda c: c.pop("summary"),
        "缺 stage": lambda c: c.pop("stage"),
        "summary 类型错": lambda c: c.update(summary=1),
        "answers 是字符串": lambda c: c.update(answers="x"),
        "answers 含 int": lambda c: c.update(answers=["a", 1]),
        "cost 未知值": lambda c: c.update(cost="fast "),
        "stage 未知值": lambda c: c.update(stage="unknown"),
        "formats 是字符串": lambda c: c.update(formats="pe"),
        "flags 三元对": lambda c: c.update(flags=[["--a", "1", "2"]]),
        "flags 对里含 int": lambda c: c.update(flags=[["--a", 1]]),
    }
    for label, mut in must_raise.items():
        item = copy.deepcopy(good)
        mut(item)
        try:
            AG._validate_catalog([item])
            problems.append(f"{label} 未被拦截")
        except RuntimeError:  # lint:ok 断言就是"必须抛这个错"，吞掉即为通过
            pass
        except Exception as e:
            problems.append(f"{label} 抛了非 RuntimeError：{type(e).__name__}")

    # 非 dict 条目 / 重名
    for label, cat in (("非 dict 条目", [good, "x"]),
                       ("重名条目", [copy.deepcopy(good), copy.deepcopy(good)])):
        try:
            AG._validate_catalog(cat)
            problems.append(f"{label} 未被拦截")
        except RuntimeError:  # lint:ok 断言就是"必须抛这个错"，吞掉即为通过
            pass

    # 反向：真实的 CATALOG 必须通过（防止守卫过严把技能卡死）
    try:
        AG._validate_catalog(AG.CATALOG)
    except RuntimeError as e:
        problems.append(f"真实 CATALOG 被误伤：{str(e)[:80]}")

    if len(AG.CATALOG_BY_NAME) != len(AG.CATALOG):
        problems.append("CATALOG_BY_NAME 与 CATALOG 条目数不一致")

    # flags 的两种合法形状都要能渲染成可跑命令
    for nm in ("strings", "triage"):
        cmd = AG.build_command(AG.CATALOG_BY_NAME[nm], "t.bin")
        if "[[" in cmd or "']" in cmd:
            problems.append(f"{nm} 命令模板渲染异常：{cmd}")

    if problems:
        return False, "；".join(problems)
    return True, ("%d 种畸形目录全部拦截，真实目录 %d 条未误伤，命令模板可渲染"
                  % (len(must_raise) + 2, len(AG.CATALOG)))


def t_string_vma_map_no_swallow():
    """
    string_vma_map 必须把内部错误**抛出去**，而不是吞掉返回空表。

    原缺陷：函数内 `except Exception: return {}`，而调用方 re.py 里有
    `res["_string_map_error"] = ...` 的错误处理分支 —— 因为异常在内层就被
    吞了，外层那段处理成了**永远走不到的死代码**。表现是"字符串交叉引用
    静默少一半"，看起来是"没找到"，实际是引擎坏了。这正是本技能最忌讳的
    `失败被上报为成功`。

    断言：传一个必然触发内部异常的对象，必须抛异常，**不能**安安静静返回 {}。
    """
    import lib_semantics as LS

    # None 没有 .items()/.get()，任何实现都会在内部炸一下
    raised = None
    try:
        LS.string_vma_map(None)
    except Exception as e:
        raised = e
    if raised is None:
        return False, ("string_vma_map(None) 静默返回了——内部异常被吞了，"
                       "调用方的 _string_map_error 分支会变成死代码")
    return True, f"内部异常正常抛出：{type(raised).__name__}"


def t_unsupported_arch_fails_closed():
    """
    不支持的架构必须**明确报错**，不能兜底用 x86 解码器。

    原缺陷：backend() 对没有解码器的架构（MIPS/PPC/RISC-V）静默返回 x86-64
    后端，产出语法合法、语义完全错误的指令，且 ok=True。一个说得通但完全
    错误的结论，比一个明确的报错危险一百倍。

    断言两点：(1) 不支持架构抛 UnsupportedArch；(2) 报错信息里列出支持的架构，
    让调用者知道下一步该干什么。
    """
    import lib_disasm as LD

    problems = []
    for arch in ("mips", "ppc", "riscv", "sparc", "unknown-arch"):
        try:
            LD.backend(arch)
            problems.append(f"{arch} 未报错（静默兜底了）")
        except LD.UnsupportedArch as e:
            msg = str(e)
            if "支持" not in msg:
                problems.append(f"{arch} 报错信息没说明支持哪些架构")
        except Exception as e:
            problems.append(f"{arch} 抛了非 UnsupportedArch：{type(e).__name__}")

    # 支持的架构必须照常工作（守卫不能误伤）
    for arch in ("x86-64", "arm64"):
        try:
            fn = LD.backend(arch)
            if not fn:
                problems.append(f"{arch} 后端为空")
        except Exception as e:
            problems.append(f"{arch} 被误伤：{type(e).__name__}: {e}")

    if problems:
        return False, "；".join(problems)
    return True, "5 种不支持架构全部明确报错，x86-64/arm64 未误伤"


def t_case_index_shape_tolerance():
    """
    case 目录的 index.json 是**外部可变状态**，形状非法时必须受控。

    原缺陷：只防了"读不到"（None），没防"形状不对"。
      * index.json 写成 `{"artifacts": "x"}` → 字符串是真值，`or {}` 不生效，
        case_load 里 `art.get('sha256')` 直接 AttributeError；
      * artifacts 的某个条目写成 int → case_status 里 `e.get(...)` 直接崩。
    实测这两种都要复现，且 status/load/flow/toolgraph 四条路径都不得抛栈。
    """
    import lib_agent as AG

    problems = []
    bad_shapes = [
        ("artifacts 是字符串", {"artifacts": "x"}),
        ("artifacts 是列表", {"artifacts": [1, 2]}),
        ("顶层是列表", [1, 2, 3]),
        ("顶层是字符串", "nope"),
        ("条目不是 dict", {"artifacts": {"obfstr": 123}}),
        ("条目缺 sha256", {"artifacts": {"obfstr": {}}}),
        ("artifacts 为 null", {"artifacts": None}),
    ]
    for label, payload in bad_shapes:
        cdir = TMP / "idxshape" / label.replace(" ", "_")
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "manifest.json").write_text('{"target": "t.bin"}', encoding="utf-8")
        (cdir / "index.json").write_text(json.dumps(payload), encoding="utf-8")
        for fn, fname in ((lambda: AG.case_status(str(cdir)), "status"),
                          (lambda: AG.case_load(str(cdir), "obfstr"), "load")):
            try:
                r = fn()
                if not isinstance(r, dict) or "ok" not in r:
                    problems.append(f"{label}/{fname} 返回了非契约结构")
            except Exception as e:
                problems.append(f"{label}/{fname} 抛栈：{type(e).__name__}: {e}")

    # 索引损坏时 status 必须**如实上报**（ok=False + reason），不能不吭声
    cdir = TMP / "idxshape" / "corrupt"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "manifest.json").write_text('{"target": "t.bin"}', encoding="utf-8")
    (cdir / "index.json").write_text("{ not json", encoding="utf-8")
    try:
        r = AG.case_status(str(cdir))
        if r.get("ok") is not False:
            problems.append("索引损坏但 status 仍报 ok=True（失败被上报为成功）")
        elif not r.get("reason"):
            problems.append("索引损坏但没给出 reason")
    except Exception as e:
        problems.append(f"损坏索引导致 status 抛栈：{type(e).__name__}: {e}")

    if problems:
        return False, "；".join(problems)
    return True, (f"{len(bad_shapes)} 种畸形 index 全部受控，"
                  "损坏索引如实上报 ok=False")


def t_case_journal_bounded_read():
    """
    case journal 是无界追加文件，读取必须**流式有界**，且如实标注被截断。

    原缺陷：先 `recs.append(...)` 把整个文件读进列表，再 `recs[-limit:]` 切片。
    追加型文件可以长到任意大，这一步内存无界；而且返回结果里没有 truncated
    标志，调用者以为拿到的是全部。
    """
    import lib_agent as AG

    cdir = TMP / "journalbig"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "manifest.json").write_text('{"target": "t.bin"}', encoding="utf-8")
    jpath = cdir / "journal.jsonl"
    N = 5000
    with jpath.open("w", encoding="utf-8") as f:
        for i in range(N):
            f.write(json.dumps(
                {"ts": "2026-01-01T00:00:00", "cmd": "obfstr", "n": i},
                ensure_ascii=False) + "\n")

    problems = []
    got = None
    for kwargs in ({}, {"limit": 10}):
        try:
            got = AG.case_journal(str(cdir), **kwargs)
        except Exception as e:
            problems.append(f"case_journal({kwargs}) 抛栈：{type(e).__name__}: {e}")
            continue
        entries = got.get("entries") or got.get("records") or []
        if not isinstance(entries, list):
            problems.append(f"{kwargs} 返回的 entries 不是列表")
            continue
        if kwargs.get("limit") and len(entries) > 10:
            problems.append(f"limit=10 却返回 {len(entries)} 条")
        # 条目总数必须如实，且标明截断
        if got.get("total") is not None and got["total"] != N:
            problems.append(f"total 应为 {N}，实得 {got['total']}")
        if kwargs.get("limit") and got.get("truncated") is not True:
            problems.append("有 limit 且超量，但没标 truncated=True（调用者会以为拿全了）")

    if problems:
        return False, "；".join(problems)
    return True, f"{N} 行 journal 流式读取受控（limit/total/truncated 语义正确）"

def t_rules_feature_depth_guard():
    """
    规则特征树必须有深度上限，且必须在**构建期**就拦住深嵌套。

    原缺陷：只有步数上限（max_calls）。但"递归深度"和"循环步数"是两个正交的
    轴 —— 一条 `not: not: not: ...` 嵌套规则可以在极少的"步数"内把调用栈打爆。

    守卫分两层，这条用例把两层都验证到：
      1) Rule._validate 里 depth>32 的构建期检查 —— **这是实际生效的那层**。
         它拦在规则文件被解析成 Rule 的那一刻，比运行期拦更早、更省。
      2) match_rules 内部 _MAX_EVAL_DEPTH 的运行期兜底 —— 只有绕过 Rule
         直接构造特征树才走得到。真实规则文件到不了这里（32 < 200），
         但**兜底必须在**：去掉它，绕过 Rule 的调用路径就会裸奔爆栈。
         这里用独立子进程直接驱动内部匹配器来验证它确实存在。

    为什么两者都要：可靠性要求"同一风险在不同入口都有防线"，因为未来任何
    一条新入口（比如某个 loader 直接塞 node）都可能绕过 Rule。
    """
    import subprocess
    import sys as _sys
    import lib_rules as LR

    problems = []
    HERE_ = str(HERE)   # HERE 由 selftest.py 顶部定义为本脚本目录

    def _rule(name, features):
        return LR.Rule({
            "rule": {"meta": {"name": name, "scope": "file"},
                     "features": features},
        })

    feats = {"instruction": [], "basic block": [], "function": [], "file": []}

    # 1) 构建期守卫：深嵌套必须在 Rule() 构造时就抛错
    depth = 200
    node = {"or": [{"mnemonic": "nop"}]}
    for _ in range(depth):
        node = {"not": node}
    try:
        _rule("deepnot", node)
        problems.append(f"{depth} 层嵌套未被构建期守卫拦住")
    except LR.RuleError as e:
        if "过深" not in str(e):
            problems.append(f"构建期报错原因不对：{str(e)[:60]}")
    except RecursionError:
        problems.append("深嵌套在构建期就爆栈（说明守卫没拦住）")
    except Exception as e:
        problems.append(f"深嵌套抛了非 RuleError：{type(e).__name__}: {e}")

    # 2) 边界：守卫位置要准，不能过严（把合法规则拦掉）也不能过松。
    #    实测口径：`_validate` 的 depth 每进一层 dict/list 加 1，
    #    所以 `not: not: ...` 每级吃 2 层。30 层（depth≈62）必被拦；
    #    15 层（depth≈32）须通过 —— 这两个数就是实测出来的边界两侧。
    def _chain(n):
        nd = {"or": [{"mnemonic": "nop"}]}
        for _ in range(n):
            nd = {"not": nd}
        return nd

    for n, should_pass in ((15, True), (30, False)):
        try:
            _rule("edge%d" % n, _chain(n))
            if not should_pass:
                problems.append(f"{n} 层应被拦截但通过了")
        except LR.RuleError:
            if should_pass:
                problems.append(f"{n} 层被误拦（守卫过严）")

    # 3) 浅层规则必须照常工作
    try:
        res2 = LR.match_rules(
            [_rule("shallow", {"or": [{"mnemonic": "nop"}, {"mnemonic": "ret"}]})],
            feats)
        if res2.get("errors"):
            problems.append(f"浅层规则被误伤：{res2['errors'][:2]}")
    except Exception as e:
        problems.append(f"浅层规则抛错：{type(e).__name__}: {e}")

    # 4) 规则依赖成环仍要被拦住（既有保护，一起守住）
    try:
        res3 = LR.match_rules([
            _rule("ring-a", {"or": [{"rule": "ring-b"}]}),
            _rule("ring-b", {"or": [{"rule": "ring-a"}]}),
        ], feats)
        errs = res3.get("errors") or []
        if not any("成环" in str(x) for x in errs):
            problems.append("规则依赖成环未被拦截")
    except LR.RuleError:  # lint:ok 断言就是"必须抛这个错"，吞掉即为通过
        pass
    except Exception as e:
        problems.append(f"成环规则抛了非 RuleError：{type(e).__name__}: {e}")

    # 5) 运行期兜底：绕过 Rule 直接喂深树给 match_rules 内部闭包。
    #    在子进程里做，避免污染当前解释器的状态；断言"要么抛出带 深度/嵌套 的
    #    RuleError，要么被受控拦截"，**绝不允许裸 RecursionError 冒到顶层**。
    # 注意：probe 里也有 %s（用于打印异常类型），所以整块**不能用 % 格式化**，
    # 否则 "%s" 会被外层当成占位符吃掉。这里改用拼接注入路径。
    probe = (
        "import re\n"
        "import sys; sys.path.insert(0, " + repr(HERE_) + ")\n"
        "import lib_rules as LR\n"
        "node = {'or': [{'mnemonic': 'nop'}]}\n"
        "for _ in range(1500):\n"
        "    node = {'not': node}\n"
        "r = LR.Rule.__new__(LR.Rule)\n"
        "r.name = 'raw'; r.namespace = ''; r.scope = 'file'\n"
        "r.authors = []; r.description = ''; r.att_ck = []\n"
        "r.references = []; r.features = node; r.source = ''; r.raw = {}\n"
        "feats = {'instruction': [], 'basic block': [], 'function': [], 'file': []}\n"
        "try:\n"
        "    res = LR.match_rules([r], feats)\n"
        "    errs = res.get('errors') or []\n"
        "    hit = any(('深度' in str(x) or '嵌套' in str(x)) for x in errs)\n"
        "    print('GUARDED' if hit else 'UNGUARDED:' + str(errs[:1]))\n"
        "except RecursionError:\n"
        "    print('RECURSION')\n"
        "except LR.RuleError as e:\n"
        "    print('GUARDED' if ('深度' in str(e) or '嵌套' in str(e)) else 'OTHER:' + str(e)[:50])\n"
        "except Exception as e:\n"
        "    print('OTHER:%s:%s' % (type(e).__name__, e))\n"
    )
    try:
        p = subprocess.run([_sys.executable, "-I", "-c", probe], capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=120,
                           cwd=HERE_)
        out = (p.stdout or "").strip().splitlines()
        last = out[-1] if out else "(无输出)"
        if last == "RECURSION":
            problems.append("绕过 Rule 直喂深树时裸爆栈（运行期兜底缺失）")
        elif last.startswith("OTHER") or last.startswith("UNGUARDED"):
            problems.append(f"运行期兜底未生效：{last[:80]}")
        elif last != "GUARDED":
            problems.append(f"子进程探测结果异常：{last[:80]}  stderr={p.stderr[:80]}")
    except Exception as e:
        problems.append(f"子进程探测失败：{type(e).__name__}: {e}")

    if problems:
        return False, "；".join(problems)
    return True, ("构建期守卫(>32层)与边界(15通过/30拦截)正确，"
                  "浅层/成环正常，运行期兜底拦住了绕过 Rule 的深树")


def t_install_paths_in_spec():
    """各运行时的技能目录必须落在官方约定上，且能被本机解析成绝对路径。

    这是"能不能装"的地基：路径错了，后面一切免谈。
    """
    if not (HERE / "_dev" / "_install.py").is_file():
        # 装到运行时后 _dev/ 不再分发（面向贡献者的脚手架），
        # 此时安装用例无从取材 —— 跳过而不是失败。
        return True, SKIP
    sys.path.insert(0, str(HERE / "_dev"))
    try:
        import _install as I
    except Exception as e:
        return False, "导入 _install.py 失败：%s: %s" % (type(e).__name__, e)

    # 必须覆盖用户点名要求的运行时（含 WorkBuddy 自身）
    need = ["claude-code", "codex", "hermes", "openclaw", "workbuddy"]
    missing = [r for r in need if r not in I._RUNTIME_DOC]
    if missing:
        return False, "缺少运行时定义：%s" % "、".join(missing)

    # 路径终点必须叫 skills（各家的约定一致），且个人级能解析成绝对路径
    problems = []
    for rt in need:
        p = I.personal_dir(rt)
        if p is None:
            continue
        if not os.path.isabs(p):
            problems.append("%s 个人级路径不是绝对路径：%s" % (rt, p))
        if os.path.basename(p.rstrip("/\\")) != "skills":
            problems.append("%s 个人级目录不以 skills 结尾：%s" % (rt, p))
    if problems:
        return False, "；".join(problems)

    # Codex 必须认 CODEX_HOME（不能硬编码 ~/.codex）
    old = os.environ.get("CODEX_HOME")
    try:
        os.environ["CODEX_HOME"] = os.path.join(str(TMP), "cx")
        got = I.personal_dir("codex")
        if not got or "cx" not in got:
            return False, "Codex 未遵循 CODEX_HOME 环境变量：%s" % got
    finally:
        if old is None:
            os.environ.pop("CODEX_HOME", None)
        else:
            os.environ["CODEX_HOME"] = old

    return True, "4 个必需运行时路径合规，Codex 正确遵循 CODEX_HOME"


def t_install_verify_detects_broken():
    """验证器必须能识别坏安装 —— 一个永不失败的检查等于没有。

    这是本项目"假成功"病在安装环节的对偶：验证器若总是返回 ok，
    就等于把坏安装上报成好安装。
    """
    if not (HERE / "_dev" / "_install.py").is_file():
        # 装到运行时后 _dev/ 不再分发（面向贡献者的脚手架），
        # 此时安装用例无从取材 —— 跳过而不是失败。
        return True, SKIP
    sys.path.insert(0, str(HERE / "_dev"))
    try:
        import _install as I
    except Exception as e:
        return False, "导入 _install.py 失败：%s: %s" % (type(e).__name__, e)

    sandbox = Path(TMP) / "inst-verify"
    os.environ[I.HOME_ENV] = str(sandbox)
    if sandbox.exists():
        shutil.rmtree(sandbox, ignore_errors=True)
    dest = sandbox / ".claude" / "skills" / "reverse-engineering"
    dest.mkdir(parents=True)

    # 1) 缺 SKILL.md
    (dest / "README.md").write_text("x", encoding="utf-8")
    ok, problems = I.verify_one("claude-code", "personal", str(sandbox))
    if ok:
        return False, "缺 SKILL.md 时验证器仍报通过（假成功）"
    if not any("SKILL.md" in p for p in problems):
        return False, "未指出缺 SKILL.md：%s" % problems

    # 2) name 与目录名不一致
    (dest / "SKILL.md").write_text(
        "---\nname: wrong-name\ndescription: x\n---\n", encoding="utf-8")
    ok, problems = I.verify_one("claude-code", "personal", str(sandbox))
    if ok:
        return False, "name 与目录名不符时验证器仍报通过（假成功）"
    if not any("名称" in p or "name" in p for p in problems):
        return False, "未指出 name 不一致：%s" % problems

    # 3) 完好的安装必须能过（反向确认验证器不是一味报错）
    (dest / "SKILL.md").write_text(
        "---\nname: reverse-engineering\ndescription: d\n---\n",
        encoding="utf-8")
    (dest / "scripts").mkdir(exist_ok=True)
    (dest / "scripts" / "re.py").write_text("", encoding="utf-8")
    (dest / "scripts" / "selftest.py").write_text("", encoding="utf-8")
    ok, problems = I.verify_one("claude-code", "personal", str(sandbox))
    if not ok:
        return False, "完好的安装被误判为坏：%s" % problems

    os.environ.pop(I.HOME_ENV, None)
    shutil.rmtree(sandbox, ignore_errors=True)
    return True, "缺 SKILL.md / name 不符均被拦截，完好安装正常通过"


def t_install_copy_slims_and_runs():
    """真装一次：复制模式必须可用，且裁掉开发产物（_ref/_dev/.github）。

    末尾用子进程跑一次 re.py --help，确认**装出来的副本真的能执行** ——
    只看文件在不在是不够的。
    """
    if not (HERE / "_dev" / "_install.py").is_file():
        # 装到运行时后 _dev/ 不再分发（面向贡献者的脚手架），
        # 此时安装用例无从取材 —— 跳过而不是失败。
        return True, SKIP
    sys.path.insert(0, str(HERE / "_dev"))
    try:
        import _install as I
    except Exception as e:
        return False, "导入 _install.py 失败：%s: %s" % (type(e).__name__, e)

    sandbox = Path(TMP) / "inst-copy"
    os.environ[I.HOME_ENV] = str(sandbox)
    if sandbox.exists():
        shutil.rmtree(sandbox, ignore_errors=True)
    sandbox.mkdir(parents=True)

    old_force = None
    try:
        ok, msg = I.install_one("claude-code", "personal", str(sandbox),
                                "copy", False)
        if not ok:
            return False, "复制安装失败：%s" % msg
    except Exception as e:
        return False, "安装抛异常：%s: %s" % (type(e).__name__, e)
    finally:
        if old_force is not None:
            pass

    dest = sandbox / ".claude" / "skills" / "reverse-engineering"
    if not (dest / "SKILL.md").is_file():
        return False, "装完没有 SKILL.md"

    # 开发/合规产物必须被裁掉
    leaked = [rel for rel in ("scripts/_dev", "scripts/_ref", ".github", ".git")
              if (dest / rel).exists()]
    if leaked:
        return False, "安装副本泄漏了开发/合规产物：%s" % "、".join(leaked)

    # 装出来的副本必须真的能执行
    # 装出来的副本必须真的能执行。
    # 注意 cwd 必须是副本自己的 scripts/ —— re.py 按相对位置 import 同目录模块，
    # 沿用 run() 的 cwd=HERE 会去 import 源仓库的模块，测不出副本真实可用性。
    cp_scripts = dest / "scripts"
    p = subprocess.run([PY, "re.py", "--help"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120,
                       cwd=str(cp_scripts))
    if p.returncode != 0 or "triage" not in p.stdout:
        return False, ("安装副本无法执行 re.py --help（code=%s, err=%s）"
                       % (p.returncode, p.stderr[:160]))

    # 副本跑一次真实子命令（不只是 --help），确认分析链路完整
    p2 = subprocess.run([PY, "re.py", "magic", "--json"], capture_output=True,
                        text=True, encoding="utf-8", errors="replace",
                        timeout=120, cwd=str(cp_scripts))
    if p2.returncode != 0:
        return False, ("安装副本执行 magic 子命令失败（code=%s）" % p2.returncode)
    try:
        if not json.loads(p2.stdout).get("ok"):
            return False, "安装副本 magic 未返回 ok=true"
    except Exception as e:
        return False, "安装副本 magic 输出不可解析：%s" % e

    # 自验要通过
    vok, problems = I.verify_one("claude-code", "personal", str(sandbox))
    if not vok:
        return False, "安装后自验未过：%s" % problems

    os.environ.pop(I.HOME_ENV, None)
    shutil.rmtree(sandbox, ignore_errors=True)
    return True, "复制安装可用、已裁掉 _dev/_ref/.github、副本可执行 re.py"



def t_install_workbuddy_no_selfcopy():
    """
    workbuddy 运行时的目标必须是 <home>/.workbuddy/skills，不能是
    「技能自己的上一级目录」。

    原缺陷：personal_dir("workbuddy") 返回 os.path.dirname(SELF_ROOT)。
    后果有两层，第二层更严重：
      1) 把仓库 clone 到 ~/projects/re-clone 后跑 --auto，会往
         ~/projects/reverse-engineering 复制一份 —— 那不是任何运行时
         读技能的路径；
      2) 这一步还会被上报成「[成功] 复制 → ...」。装到一个永远不会被读
         的位置却报成功，就是假成功。

    还要守「已在目标位置时是 no-op」：本技能常年就住在
    ~/.workbuddy/skills/ 下，此时安装不该把自己复制进自己。
    """
    if not (HERE / "_dev" / "_install.py").is_file():
        return True, SKIP
    import importlib
    sys.path.insert(0, str(HERE / "_dev"))
    try:
        import _install as I
        importlib.reload(I)
    except Exception as e:
        return False, "导入 _install.py 失败：%s: %s" % (type(e).__name__, e)

    sandbox = os.path.join(str(TMP), "wb-home")
    os.makedirs(sandbox, exist_ok=True)
    old = os.environ.get(I.HOME_ENV)
    os.environ[I.HOME_ENV] = sandbox
    try:
        got = I.personal_dir("workbuddy")
        want = os.path.join(sandbox, ".workbuddy", "skills")
        if os.path.abspath(got or "") != os.path.abspath(want):
            return False, ("workbuddy 目标路径错误：得到 %r，应为 %r"
                           % (got, want))
        # 绝不能等于技能自己的上一级（那是 clone 所在目录）
        if os.path.abspath(got or "") == os.path.abspath(
                os.path.dirname(str(HERE.parent))):
            return False, "workbuddy 目标仍解析到技能上一级目录：%r" % got
    finally:
        if old is None:
            os.environ.pop(I.HOME_ENV, None)
        else:
            os.environ[I.HOME_ENV] = old

    return True, "workbuddy 目标为 <home>/.workbuddy/skills，未退化为技能上级目录"


def t_install_no_clobber():
    """已存在同名技能时必须拒绝覆盖（保护用户已有安装）。"""
    if not (HERE / "_dev" / "_install.py").is_file():
        # 装到运行时后 _dev/ 不再分发（面向贡献者的脚手架），
        # 此时安装用例无从取材 —— 跳过而不是失败。
        return True, SKIP
    sys.path.insert(0, str(HERE / "_dev"))
    try:
        import _install as I
    except Exception as e:
        return False, "导入 _install.py 失败：%s: %s" % (type(e).__name__, e)

    sandbox = Path(TMP) / "inst-noclobber"
    os.environ[I.HOME_ENV] = str(sandbox)
    if sandbox.exists():
        shutil.rmtree(sandbox, ignore_errors=True)
    dest = sandbox / ".claude" / "skills" / "reverse-engineering"
    dest.mkdir(parents=True)
    marker = dest / "MINE.txt"
    marker.write_text("用户自己的东西", encoding="utf-8")

    ok, msg = I.install_one("claude-code", "personal", str(sandbox),
                            "copy", False)
    if ok:
        return False, "已存在时仍覆盖了用户目录（危险）"
    if not marker.is_file():
        return False, "用户原有内容被破坏"

    # --force 时必须先备份
    ok2, msg2 = I.install_one("claude-code", "personal", str(sandbox),
                              "copy", True)
    if not ok2:
        return False, "--force 覆盖失败：%s" % msg2
    baks = list((sandbox / ".claude" / "skills").glob("reverse-engineering.bak-*"))
    if not baks:
        return False, "--force 覆盖前没生成备份"
    if not (baks[0] / "MINE.txt").is_file():
        return False, "备份里没保住用户原内容"

    os.environ.pop(I.HOME_ENV, None)
    shutil.rmtree(sandbox, ignore_errors=True)
    return True, "已存在时拒绝覆盖；--force 先备份且备份含原内容"

def t_diff_partial_flag():
    """
    match_functions 触到比对预算时必须标 partial + truncated_note。

    原缺陷：cmp_count 超过 max_pairs*50 就 break，返回值里没有任何标记。
    调用方看到 match_rate_a 偏低，会读成「两个二进制只有 12% 像」，
    实际是「比到一半就停了」。与已修的 function_count:0 同一类缺陷。

    这条用例是**双向**的：既要证明触顶时有标记，也要证明没触顶时
    标记不出现（否则永久 partial=True 等于把标记变成噪音）。
    """
    import lib_code as LC

    def mkfuncs(n, base=0x140001000):
        """构造 n 个指纹相同的函数，保证它们全部落进同一个 simhash 桶。"""
        out = []
        for i in range(n):
            out.append({
                "name": "f%d" % i,
                "start_vma": hex(base + i * 0x10),
                "end_vma": hex(base + i * 0x10 + 0x10),
                "calls": [],
                "fingerprint": {"simhash": 0xABCDEF0123456789, "size": 1,
                                "mnemonics": ["ret"]},
            })
        return out

    fa, fb = mkfuncs(60), mkfuncs(60)

    # 1) 预算极小 -> 必然触顶 -> 必须标 partial
    small = LC.match_functions(fa, fb, max_pairs=1)   # budget = 1*50 = 50
    if not small.get("partial"):
        return False, "比对预算触顶却没标 partial（comparisons=%r）" % small.get("comparisons")
    if not small.get("truncated_note"):
        return False, "partial=True 但缺 truncated_note，调用方无从知道原因"
    if small["comparisons"] > 50:
        return False, "超出预算仍在比对：comparisons=%d > 50" % small["comparisons"]

    # 2) 预算充足 -> 不得标 partial（防止标记退化成恒真噪音）
    big = LC.match_functions(fa, fb, max_pairs=100000)
    if big.get("partial"):
        return False, "预算充足却标了 partial（comparisons=%r）" % big.get("comparisons")
    if big.get("truncated_note"):
        return False, "预算充足却带了 truncated_note"

    return True, ("触顶时标 partial（comparisons=%d）+ truncated_note，"
                  "充足时不误标（comparisons=%d）"
                  % (small["comparisons"], big["comparisons"]))


def t_axml_truncated_window_reports():
    """
    _axml_strings 扫描窗口被截断且窗口内无 manifest 时，必须报错而非返回空。

    原缺陷：blob 被截到 1 MB；若 AndroidManifest.xml 的中央目录条目落在
    1 MB 之后，循环走完 find 返回 -1 → pool 为空 → 返回 **{}**，
    即 permissions: [] / package_like: []，**连 _note 都没有**。
    调用方会读成「这个 APK 不申请任何权限」—— 全库最危险的静默失败。

    反向也要验：正常小文件在窗口内找不到 manifest 时，仍应安静返回 {}，
    不能被这条守卫误报成错误。
    """
    import lib_formats as LF

    class _R:
        """最小 Reader 替身：只用得到 size 与 read(off, n)。"""
        def __init__(self, data):
            self._d = data
            self.size = len(data)

        def read(self, off, n):
            return self._d[off:off + n]

    # 1) 大于 1 MB 且窗口内无 manifest -> 必须 _error
    big = b"\x00" * (LF.__dict__.get("_SCAN_CAP", 1 << 20) + 4096)
    got = LF._axml_strings(_R(big))
    if "_error" not in got:
        return False, ("大文件且窗口内无 manifest，却返回 %r —— "
                       "调用方会读成「无权限」" % (got,))
    if not got["_error"].strip():
        return False, "_error 是空串，等于没说"

    # 2) 小文件且无 manifest -> 仍应安静返回 {}（不得误报）
    small = LF._axml_strings(_R(b"plain text, not a zip"))
    if small:
        return False, "小文件无 manifest 时应返回 {}，实际 %r" % (small,)

    return True, "截断窗口内无 manifest 时明确 _error；小文件仍安静返回 {}"




def t_imports_ok_false_on_parse_error():
    """
    PE 解析失败时 `imports` 必须报 ok:false 并给出 errors。

    原缺陷（P0）：out 里把 "ok" 写死成 True。PE 头畸形时 parse_pe 在
    lib_formats 的 except 里把异常吞掉，detail 只剩 parse_ok:False + errors，
    **连 imports 键都不会有**；命令照样返回 ok:true / modules:[] /
    function_count:null。用户读到的是"这文件没有导入表"，而真相是
    "压根没解析成功"——失败被上报为成功，而且比直接崩掉更难发现。

    反向也验：正常 PE 必须仍是 ok:true，不能把守卫写成"永远失败"。
    """
    import struct as _st

    buf = bytearray(1024)
    buf[0:2] = b"MZ"
    _st.pack_into("<I", buf, 0x3C, 0x80)      # e_lfanew 指向 0x80
    buf[0x80:0x84] = b"PE\x00\x00"
    _st.pack_into("<H", buf, 0x84, 0x9999)    # 未知 Optional Header 魔数
    p = w("bad_optmagic.exe", bytes(buf))

    code, data, raw = jrun([str(CLI), "imports", str(p), "--json"])
    if code != 0:
        return False, "退出码 %d（输出：%s）" % (code, raw[:300])
    if data.get("ok") is not False:
        return False, "畸形 PE 仍报 ok=%r（应为 false）：%s" % (
            data.get("ok"), json.dumps(data, ensure_ascii=False)[:400])
    if not data.get("errors"):
        return False, "ok:false 却没有 errors，排障的人只能靠猜：%s" % (
            json.dumps(data, ensure_ascii=False)[:400])

    good = mk_pe64()
    code2, data2, raw2 = jrun([str(CLI), "imports", str(good), "--json"])
    if code2 != 0:
        return False, "正常 PE 退出码 %d（%s）" % (code2, raw2[:300])
    if data2.get("ok") is not True:
        return False, "正常 PE 被误判为失败：ok=%r（%s）" % (
            data2.get("ok"), json.dumps(data2, ensure_ascii=False)[:400])
    return True, "畸形 PE → ok:false + %d 条 errors；正常 PE 仍 ok:true" % len(data["errors"])


def t_capability_warns_without_function_index():
    """
    analyze_file 没给出函数索引（idx=None）时，capability 必须告警。

    原缺陷（P0）：非 x86 架构下 lib_disasm.analyze_file 走线性反汇编分支，
    返回 ok:true 但**不带 _idx**；cmd_capability 里随后所有语义层代码都以
    `if idx is not None` 为条件，于是整段跳过 —— api / 字符串类特征全空，
    规则必然大面积漏报，输出却仍是 ok:true / capabilities:[]。
    用户会把"没命中"读成"样本没这个能力"，这正是该函数自己注释里
    点名要防的事（"把没命中读成没这个能力"）。

    这里用替身直接复现该分支，不依赖能否造出真实的非 x86 样本。
    """
    import argparse as _ap
    import contextlib as _cl
    import importlib.util as _ilu
    import io as _io

    spec = _ilu.spec_from_file_location("_re_cli_under_test", str(CLI))
    if spec is None or spec.loader is None:
        return False, "无法构造 re.py 的 import spec：%s" % CLI
    mod = _ilu.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as e:
        return False, "导入 re.py 失败：%s: %s" % (type(e).__name__, e)

    try:
        import lib_disasm as _ld
    except Exception as e:
        return False, "导入 lib_disasm 失败：%s: %s" % (type(e).__name__, e)

    pe = mk_pe64()
    orig = _ld.analyze_file
    calls = {"n": 0}

    def _stub(path, ident=None, region=None, max_insns=0, **kw):
        calls["n"] += 1
        # 精确复刻 lib_disasm 的非 x86 分支：ok:true，但**没有 _idx**
        return {"ok": True, "arch": "arm64", "region": ".text",
                "note": "arm64 暂未接入函数识别/CFG，仅做线性反汇编",
                "insn_count": 10, "insns": []}

    _ld.analyze_file = _stub
    buf = _io.StringIO()
    try:
        ns = _ap.Namespace(target=str(pe), json=False, section=None,
                           max_insns=20000, limit=60, no_strings=True,
                           rules=None, rule=None)
        with _cl.redirect_stdout(buf):
            rc = mod.cmd_capability(ns)
    except Exception as e:
        return False, "cmd_capability 崩了：%s: %s" % (type(e).__name__, e)
    finally:
        _ld.analyze_file = orig

    if calls["n"] != 1:
        return False, "替身未被调用（n=%d），本用例没有真正覆盖该分支" % calls["n"]
    txt = buf.getvalue()
    if "未做函数识别" not in txt:
        return False, "idx=None 时零告警，输出：\n%s" % txt[:800]
    if rc != mod.EXIT_OK:
        return False, "退出码异常：%r" % rc
    return True, "idx=None → 明确告警「未做函数识别」，不再伪装成 0 条命中"


def t_entropy_sampled_really_samples():
    """
    超过采样阈值时 entropy_profile 必须真的算出整体熵，而不是留 None。

    原缺陷：else 分支只设 sampled=True 和一句"整体熵由采样估算"，
    **一行采样代码都没有** —— out["overall_entropy"] 始终是 None，
    报告里就印出"整体熵：**None**"。这比不做更糟：读者会以为那个数字
    是采样结果，实际什么都没算（"声称做了但没做"）。

    反向：小文件必须走精确分支，sampled=False。
    """
    import lib_analyze as LA

    p = w("entropy_big.bin", os.urandom(3 * 1024 * 1024))
    d = LA.entropy_profile(str(p), window=4096, max_windows=32,
                           sample_threshold=1024)   # 强制进采样分支
    if not d.get("sampled"):
        return False, "没进采样分支（sampled=%r）" % d.get("sampled")
    oe = d.get("overall_entropy")
    if oe is None:
        return False, "sampled=True 但 overall_entropy 仍是 None（声称采样却没采样）"
    if not (7.5 <= oe <= 8.0):
        return False, "3MB 均匀随机字节的采样熵 %r 不在 [7.5, 8.0]" % oe
    if not d.get("sampled_bytes"):
        return False, "没记录 sampled_bytes，读者无从判断采样覆盖了多少"
    # 采样量绝不可能超过文件本身：段长若大于段间距，相邻段重叠会把同一批
    # 字节重复计数，sampled_ratio 会算出 1794% 这种荒唐值（本机实测踩到过）。
    if d["sampled_bytes"] > os.path.getsize(str(p)):
        return False, ("采样字节 %d 超过文件本身 %d —— 采样段重叠了，"
                       "统计不可信" % (d["sampled_bytes"], os.path.getsize(str(p))))
    if not (0 < (d.get("sampled_ratio") or 0) <= 1.0):
        return False, "sampled_ratio=%r 不在 (0, 1.0]" % d.get("sampled_ratio")

    small = w("entropy_small.bin", b"\x00" * 4096)
    d2 = LA.entropy_profile(str(small), window=1024, max_windows=4)
    if d2.get("sampled"):
        return False, "小文件被误判为采样：sampled=%r" % d2.get("sampled")
    if d2.get("overall_entropy") != 0.0:
        return False, "全零文件精确熵应为 0.0，得到 %r" % d2.get("overall_entropy")
    return True, "采样分支 really 采样：overall_entropy=%s（采样 %d 字节，占 %.1f%%）" % (
        oe, d["sampled_bytes"], (d.get("sampled_ratio") or 0) * 100)


def t_names_go_pclntab_scan_truncated_reports():
    """
    pclntab 扫描窗口被截断时必须报出来，不能等同于"不是 Go 程序"。

    原缺陷：find_pclntab 默认只扫前 32MB；文件更大而 pclntab 落在窗口之外时
    返回空列表，recover_go_symbols 直接 `return None, []` —— 与"这文件不是
    Go 程序"在返回值上**完全一样**。用户拿到的是假阴性，且没有任何线索
    提示"其实只扫了一部分"。与已修的 AXML 截断窗口同族缺陷。

    反向：完整扫过的小文件不该产生噪声告警。
    """
    import lib_formats as LF
    import lib_names as LN

    big = w("go_scan_big.bin", b"\x11" * (2 * 1024 * 1024))
    with LF.Reader(str(big)) as r:
        res, warns = LN.recover_go_symbols(r, r.size, scan_limit=4096)
    if res is not None:
        return False, "填充数据不该解析出 Go 符号"
    if not warns:
        return False, ("扫描窗口 4096 字节 << 文件 2MB 且未找到候选，"
                       "却零告警 —— 与「不是 Go 程序」无法区分")

    small = w("go_scan_small.bin", b"\x00" * 1024)
    with LF.Reader(str(small)) as r2:
        _res2, warns2 = LN.recover_go_symbols(r2, r2.size, scan_limit=4096)
    if warns2:
        return False, "完整扫过的小文件不该产生噪声告警：%r" % (warns2,)
    return True, "扫描窗口截断时给出告警（%d 条），完整扫描时不噪声" % len(warns)

def t_xrefs_unresolved_calls_counted():
    """
    build_xrefs 的 unresolved_calls 必须是「真·解析不出目标的调用」条数。

    原缺陷（P0，编造数字）：旧写法是
        sum(1 for f in funcs for i in [0] if any(c is None for c in [None]))
    —— `any(c is None for c in [None])` 是个没写完的占位脚手架，对每个 f 恒
    为 True，于是该值恒等于 len(funcs)。用户拿到的「未解析调用数」其实是
    「函数总数」，而且在 xref 表里跟真数字并排放着，看不出哪个是编的：不崩、
    不报错，只是交出一张错表。

    样本为什么这样造（关键）：必须让**真值严格小于** function_count，
    否则旧实现那种「恒等于函数数」的编造值还能蒙混过关。
      · 函数 A：一条目标已知的 call rel32 + 一条目标未知的 call rax
      · 函数 B：只有 ret，一条 call 都没有
    → 真实 unresolved_calls = 1 < function_count = 2。
    """
    import lib_code as LC

    code = (b"\xe8\x08\x00\x00\x00"      # call +0x8 -> 0x100d（目标已知）
            b"\xff\xd0"                  # call rax（间接调用，目标未知）
            b"\xc3"                      # ret
            + b"\xcc" * 5                # int3 对齐填充（不该被当成函数）
            + b"\xc3")                   # 第二个函数：只有一条 ret
    idx = LC.CodeIndex(code, base_vma=0x1000, bits=64, arch="x86-64",
                       max_insns=64)
    funcs = LC.find_functions(idx, seeds=[0x1000, 0x100d], symbols={})
    if len(funcs) != 2:
        return False, ("样本没构造出预期的 2 个函数，实际 %d 个：%r"
                       % (len(funcs), [f["name"] for f in funcs]))

    # 先把「样本里两种 call 确实都有」钉住，免得这条用例自己退化成空跑
    indirect = sum(1 for f in funcs for o in (f.get("_offs") or [])
                   for ins in [idx.insn.get(o)]
                   if ins is not None and ins.kind == LC.K_CALL
                   and ins.target is None)
    direct = sum(len(f["calls"]) for f in funcs)
    if indirect != 1:
        return False, "样本里应恰好有 1 条目标未知的间接调用，实际 %d 条" % indirect
    if direct != 1:
        return False, "样本里应恰好有 1 条目标已知的直接调用，实际 %d 条" % direct

    xr = LC.build_xrefs(idx, funcs)
    got = xr["unresolved_calls"]
    n = len(funcs)
    if got >= n:
        return False, ("unresolved_calls=%d 不小于 function_count=%d —— 这个值"
                       "退化回了「恒等于函数数」的编造口径" % (got, n))
    if got != 1:
        return False, "unresolved_calls 应为 1（只有 1 条 call rax），实际 %d" % got
    return True, ("unresolved_calls=%d < function_count=%d（直接调用 %d 条已解析，"
                  "间接调用 1 条如实记为未解析）" % (got, n, direct))

def t_obfstr_vma2off_translates_vma():
    """
    make_vma2off：解密循环的密文地址是 VMA，必须先换算成文件偏移才能读。

    原缺陷（P0）：xor_loops_to_strings 把指令里读到的**虚拟地址**直接当
    **文件偏移**喂给 Reader.read()。PE 的 image_base 通常是 0x140000000，
    远超任何文件长度 -> read() 越界返回空 -> 一条明文都恢复不出来，而
    warnings 是空的 —— 标准的「失败被上报为成功」。

    这条用例钉三层：
      1) 单元：PE 的 virtual_address 是 RVA，要加 image_base 才是 VMA；
         节内偏移要跟着走，节外必须坦白返回 None；
      2) 端到端（最关键）：同一份密文，给了 vma2off 必须恢复出明文，
         不给必须恢复不出来 —— 后者正是旧实现的表现；
      3) 诚实度：Mach-O 节表目前**没有地址字段**（lib_formats.py:1338-1339
         只输出 seg/name/size/offset），此时必须返回 (None, 非空 warnings)，
         不许假装能算出一个映射。
    """
    import lib_obfstr as OS
    import lib_formats as LF

    ident = {"format": "PE", "detail": {
        "image_base": 0x140000000,
        "sections": [{"virtual_address": 0x1000, "raw_offset": 0x400,
                      "raw_size": 0x200, "virtual_size": 0x100}]}}
    fn, warns = OS.make_vma2off(ident)
    if warns:
        return False, "节信息完整的 PE 却给了告警：%r" % (warns,)
    if fn is None:
        return False, "节信息完整的 PE 却返回 None（密文会全部读不出来）"

    # PE 的 virtual_address 是 RVA：0x140000000 + 0x1000 -> 文件偏移 0x400
    got_map = fn(0x140001000)
    if got_map != 0x400:
        return False, ("VMA 0x140001000 应映射到文件偏移 0x400，实际 %r"
                       "（RVA 有没有加 image_base？）" % (got_map,))
    if fn(0x140001010) != 0x410:
        return False, "节内 +0x10 后文件偏移没跟着走：%r" % (fn(0x140001010),)
    if fn(0x140002000) is not None:
        return False, "节外地址不该给出映射（应返回 None）：%r" % (fn(0x140002000),)

    # ---- 端到端：同一份密文，给不给映射函数必须是两种结果 ----
    key = 0x4A
    plain = "http://cdn.example.com/update.bin"
    cipher = bytes(b ^ key for b in plain.encode("ascii")) + b"\xff"
    buf = bytearray(b"\xff" * 0x600)
    buf[0x400:0x400 + len(cipher)] = cipher
    p = w("xordata_vma2off.bin", bytes(buf))
    loop = {"key": key, "data_ref": 0x140001000,
            "loop_start_vma": 0x140001100, "evidence": "合成解密循环"}
    with LF.Reader(str(p)) as r:
        with_map = OS.xor_loops_to_strings(r, [loop], vma2off=fn)
        no_map = OS.xor_loops_to_strings(r, [loop])
    hit = [s["string"] for s in with_map["strings"]]
    if plain not in hit:
        return False, ("给了 vma2off 仍没恢复出明文：strings=%r warnings=%r"
                       % (hit[:3], with_map["warnings"]))
    miss = [s["string"] for s in no_map["strings"]]
    if miss:
        return False, ("不传 vma2off 时 VMA 0x140001000 必然超出文件长度，"
                       "不该读出任何明文，实际得到 %r" % (miss[:2],))

    # ---- Mach-O：给不出映射必须诚实报错，不许假装成功 ----
    mach = {"format": "Mach-O", "detail": {"sections": [
        {"name": "__text", "size": 16, "offset": 0x1000}]}}
    mfn, mw = OS.make_vma2off(mach)
    if mfn is not None:
        return False, "Mach-O 节表没有地址字段，却返回了一个换算函数（会算出假偏移）"
    if not mw:
        return False, "给不出映射却没留下 warnings —— 调用方会以为换算成功了"
    return True, ("PE: 0x140001000->0x400 / 0x140001010->0x410 / 节外 None；"
                  "端到端给了映射才出明文、不给就是空；Mach-O 报 %d 条告警"
                  % len(mw))

def t_semantics_as_vma_int_decimal():
    """
    _as_vma_int 的十进制分支必须真的按十进制解析。

    原缺陷（P0）：旧写法两个分支都是十六进制
        int(v, 16) if v.lower().startswith("0x") else int(v, 16)
    于是十进制串地址 "4096" 被解析成 0x4096 = 16534，而且**不抛异常** ——
    静默得到一个差了几倍的错误 VMA。后面拿它去查符号、查函数名、查调用关系
    全部查空，表现为「这个函数没名字」「这条调用没目标」，没人会怀疑到
    地址解析这一步。

    失败方向也钉住：非法入参必须返回 None，不能返回 0 —— 0 是一个合法 VMA，
    把解析失败冒充成 0 号地址同样是静默造假。
    """
    import lib_semantics as LS

    cases = [("4096", 4096),        # 十六进制旧 bug 下会变成 16534
             ("0x1000", 0x1000),
             ("0X1000", 0x1000),
             ("zz", None),
             (None, None)]
    problems = []
    for arg, want in cases:
        got = LS._as_vma_int(arg)
        if got != want:
            problems.append("_as_vma_int(%r) = %r，期望 %r" % (arg, got, want))
    if problems:
        return False, "；".join(problems)
    return True, "十进制 4096 不再被当成十六进制；0x1000 正常；非法串/None 返回 None"

def t_rules_bytes_leaf_reported():
    """
    规则里用了 bytes 叶子时，必须报「无法求值」，不能静默当成不命中。

    原缺陷（P0）：lib_rules._leaf_hit 的 `kind == "bytes"` 分支只有一个裸
    `return False`，而它头顶那行注释写着「但要报出来（不能静默当成不命中）」
    —— 注释里的承诺没兑现。后果是：规则整条不命中，match_rules 返回的
    errors 里一个字都没有，用户读到的是「样本干净」，真相是「这条规则压根
    没有能力判」。

    为什么这里走完整的 match_rules 而不是去调内部闭包：errors 是 match_rules
    收集并返回给调用方的出口，`_leaf_hit` 只是它内部的局部闭包 —— 绕过
    match_rules 就等于自己重新实现一遍「错误怎么汇总」的约定，测到的东西跟
    用户实际看到的不是一回事。而这条路径只需一条 file 作用域规则加最小
    feats 就能走到叶子求值（成本远低于构造真实样本跑 build_features），
    所以走全链路。
    """
    import lib_rules as LR

    def _mk(name, features):
        return LR.Rule({"rule": {"meta": {"name": name, "scope": "file"},
                                 "features": features}})

    feats = {"instruction": [], "basic block": [], "function": [], "file": []}

    bad = _mk("带字节序列的规则",
              {"or": [{"bytes": "E8 ?? 00 00"}, {"mnemonic": "nop"}]})
    res = LR.match_rules([bad], feats)
    if res.get("hits"):
        return False, "bytes 叶子在无文件句柄时不可能命中，却命中了：%r" % (
            [h["rule"] for h in res["hits"]],)
    errs = res.get("errors") or []
    if not errs:
        return False, ("bytes 叶子无法求值，errors 却为空 —— 用户会读成"
                       "「样本干净」，而真相是这条规则没能力判")
    if not any("无法求值" in str(e) for e in errs):
        return False, "errors 里没有「无法求值」的说明：%r" % (errs[:2],)
    if not any("带字节序列的规则" in str(e) for e in errs):
        return False, "errors 没指名是哪条规则失效，排障只能靠猜：%r" % (errs[:2],)

    # 反向守卫：不含 bytes 的普通规则不得产生这条告警，
    # 否则守卫会退化成「每条规则都报错」的噪音。
    good = _mk("普通规则", {"or": [{"mnemonic": "nop"}]})
    errs2 = (LR.match_rules([good], feats).get("errors") or [])
    if any("无法求值" in str(e) for e in errs2):
        return False, "不含 bytes 的规则也报了「无法求值」：%r" % (errs2[:2],)
    return True, ("bytes 叶子登记了含「无法求值」的错误（%d 条），普通规则不产生该告警"
                  % len(errs))


def _mk_feats(recs, loop_blocks=()):
    """合成一个单函数特征袋（recs: InsnFeat 列表），供规则求值用。"""
    import lib_rules as LR
    tgts = set()
    fb = {
        "api": set(), "number": set(), "string": set(), "mnemonic": set(),
        "characteristic": {"loop"} if loop_blocks else set(),
        "tag": set(), "section": set(), "function-name": set(),
        "bytes": set(), "export": set(), "import": set(), "offset": set(),
        "insns": list(recs),
        "blocks": [(0, len(recs))] if recs else [],
        "loop_blocks": set(loop_blocks),
    }
    for r in recs:
        fb["mnemonic"].add(r.mnem)
        fb["number"].update(r.imms)
        if r.api:
            fb["api"].add(r.api)
        if r.disp is not None:
            fb["offset"].add(r.disp & 0xFFFFFFFFFFFFFFFF)
        if r.flags & 1:
            fb["characteristic"].add("peb-access")
        if r.flags & 2:
            fb["characteristic"].add("nzxor")
    return {
        "file": {"arch": {"x86-64"}, "os": {"windows"}, "section": set(),
                 "import": set(), "export": set(), "string": set(),
                 "function-name": set(), "format": {"pe"},
                 "characteristic": set()},
        "functions": {0x1000: fb},
    }


def t_rules_lib_isolated():
    """
    辅助规则（lib）不得混入能力结论，但被 `match:` 引用时必须留证据链。

    【为什么】capa 的 lib/ 是构件库（"contain loop" 这种积木），不是能力。
    实测教训：873 条导入规则在良性 PE 上 116 条命中里 89 条是 lib 噪声
   （contain-loop 一家 86 处）——把积木当成品卖，能力结论被淹没。
    现在 lib 规则只经 match: 求值：不进 hits/by_namespace/att_ck，
    命中记入 aux_hits 供复核，不静默丢弃。

    反向验证（2026-10-14 实施时做过）：撤掉 match_rules 里
    `if getattr(r, "lib", False): continue` → 本用例变红（contain loop
    混进 hits）；删 aux_hits 输出 → 本用例变红（证据链断）。
    """
    import lib_rules as LR
    lib_r = LR.Rule({"rule": {
        "meta": {"name": "contain loop", "namespace": "lib",
                 "scope": "basic block", "lib": True},
        "features": [{"characteristic": "loop"}]}})
    main_r = LR.Rule({"rule": {
        "meta": {"name": "借助循环构件的能力", "namespace": "test",
                 "scope": "function"},
        "features": [{"and": [{"match": "contain loop"},
                              {"mnemonic": "call"}]}]}})
    rec = LR.InsnFeat(0x1000, "call", (), "", (), None, b"\xe8\x00\x00\x00\x00",
                      "call", 0)
    feats = _mk_feats([rec], loop_blocks=(0,))

    # lib 规则单独放进规则列表也不得产生能力结论（顶层跳过）
    res0 = LR.match_rules([lib_r], feats)
    if res0["hits"]:
        return False, "lib 规则单独求值混进了 hits：%r" % (
            [h["rule"] for h in res0["hits"]],)

    res = LR.match_rules([lib_r, main_r], feats)
    names = {h["rule"] for h in res["hits"]}
    if "contain loop" in names:
        return False, "辅助规则 contain loop 混进能力结论（积木当成品卖）"
    if "借助循环构件的能力" not in names:
        return False, "引用辅助构件的能力规则未能命中（match: 依赖求值断了）"
    aux = {h["rule"] for h in (res.get("aux_hits") or [])}
    if "contain loop" not in aux:
        return False, ("contain loop 被 match: 引用且命中，aux_hits 证据链里"
                       "却没有它（辅助命中被静默丢弃）")
    if res.get("by_namespace", {}).get("lib"):
        return False, "by_namespace 里出现 lib 分组（辅助规则被当结论统计）"
    return True, "lib 规则不进结论（hits 干净），引用命中留证据链（aux_hits 有登记）"


def t_rules_instruction_scope_cooccurrence():
    """
    `instruction:` 节点必须做**同一条指令**的共现判定，不得放松成函数级。

    【为什么】capa 的「同一条指令 xor + 立即数 4」若被展平成函数级合取，
    就变成「函数里既有 xor 又有 4」——实测 193 条降级规则的误报根源
   （hide window / parse PE 等在良性 PE 上刷屏）。

    三侧对照（缺一不可）：
      X  instruction:{xor ∧ 4}  —— 4 在 mov 上、xor 无立即数 → 不得命中
      Y  instruction:{mov ∧ 4}  —— 同一条指令同时具备 → 必须命中
      Z  函数级 and:{xor ∧ 4}   —— 放松语义 → 命中（证明 X 不命中不是
                                   「规则太严全不报」，而是共现判定生效）
    反向验证：把 instruction: 分支改成函数级求值 → X 误命中变红。
    """
    import lib_rules as LR

    def _mk(name, features):
        # scope 必须是 function：翻译件里的 instruction: 节点就活在函数级
        # 规则里，收缩语义完全靠节点自身 —— 这才是要锁住的行为。
        # （若用 scope: instruction，driver 层已按指令展开，撤回节点收缩
        #   也测不出来，守卫会退化成摆设 —— 反向验证实测过。）
        return LR.Rule({"rule": {"meta": {"name": name, "scope": "function",
                                          "namespace": "test"},
                                 "features": features}})

    # 同一函数：xor eax, eax（无立即数）+ mov [x], 4（立即数 4）
    r1 = LR.InsnFeat(0x1000, "xor", (), "", (), None,
                     b"\x33\xc0", "other", 0)
    r2 = LR.InsnFeat(0x1002, "mov", (4,), "", (), None,
                     b"\xc7\x00\x04\x00\x00\x00", "other", 0)
    feats = _mk_feats([r1, r2])

    x = _mk("同指令共现-反例", {"instruction": [
        {"and": [{"mnemonic": "xor"}, {"number": 4}]}]})
    y = _mk("同指令共现-正例", {"instruction": [
        {"and": [{"mnemonic": "mov"}, {"number": 4}]}]})
    z = LR.Rule({"rule": {"meta": {"name": "函数级放松对照", "scope": "function",
                                   "namespace": "test"},
                          "features": [{"and": [{"mnemonic": "xor"},
                                                {"number": 4}]}]}})
    res = LR.match_rules([x, y, z], feats)
    got = {h["rule"] for h in res["hits"]}
    if "同指令共现-反例" in got:
        return False, "instruction: 共现被放松成函数级（xor 与 4 不同指令却命中）"
    if "同指令共现-正例" not in got:
        return False, "同一条指令 xor∧4 没命中（instruction: 求值断了）"
    if "函数级放松对照" not in got:
        return False, "函数级对照组没命中（对照失效，无法区分共现与放松）"
    return True, "instruction: 同指令共现判定正确（反例不误报、正例命中、对照组成立）"


def t_rules_bytes_block_stream():
    """
    bytes 判据匹配**作用域字节流**（跨指令拼接），不是单指令字节。

    【为什么】DES/AES 的 S-box 模式是 60+ 字节的表，横跨多条指令。
    只搜单指令字节（≤15B）会让这些规则永不命中 —— 静默失效。
    三侧对照：
      跨指令模式 "02 03"（r1 尾 + r2 头）在 basic block scope → 必须命中
      同模式在 instruction scope → 不得命中（单指令流里没有）
      块内不存在的 "02 04" → 不得命中（不是无脑全报）
    反向验证：把块流 join 改回逐指令搜索 → 第一条变红。
    """
    import lib_rules as LR

    def _mk(name, scope, pat):
        return LR.Rule({"rule": {"meta": {"name": name, "scope": scope,
                                          "namespace": "test"},
                                 "features": [{"bytes": pat}]}})

    r1 = LR.InsnFeat(0x1000, "db", (), "", (), None, b"\x01\x02", "other", 0)
    r2 = LR.InsnFeat(0x1002, "db", (), "", (), None, b"\x03\x04", "other", 0)
    feats = _mk_feats([r1, r2])

    cross = _mk("跨指令模式-块级", "basic block", "02 03")
    insn = _mk("跨指令模式-指令级", "instruction", "02 03")
    absent = _mk("块内不存在", "basic block", "02 04")
    res = LR.match_rules([cross, insn, absent], feats)
    got = {h["rule"] for h in res["hits"]}
    if "跨指令模式-块级" not in got:
        return False, "跨指令 bytes 模式在块级未命中（块字节流 join 语义失效）"
    if "跨指令模式-指令级" in got:
        return False, "指令级 bytes 命中了跨指令模式（单指令流语义错了）"
    if "块内不存在" in got:
        return False, "不存在的模式也命中（bytes 判定退化成无脑全报）"
    return True, "bytes 块流语义正确（跨指令可命中、指令级不越界、无假阳性）"

def t_code_truncation_reported():
    """
    find_functions / _walk 撞到预算时必须留痕，不许交出偏小却看似完整的数字。

    原缺陷（两个，同一类——隐性丢数据）：
      · _walk 撞到遍历预算时 `return body` 返回的是**半个函数体**，返回值里
        没有任何标记，调用方无法区分「走完了」和「没走完」，照单全收 ->
        insn_count / bb_count / calls 全是偏小的假数字；
      · max_functions 到了直接 `break`，被丢掉的种子一个都不登记，外面只看
        到 N 个函数，报告里的 function_count 会被读成「全文件就这么多函数」。

    修复约定：_walk 返回 (body, hit_limit)；find_functions 把 skipped_seeds /
    truncated_functions 写进传入的 stats；analyze() 把它们翻译成
    function_seed_truncated / functions_truncated 及对应的 note。本用例从最内
    层到最外层把这条链路钉住。
    """
    import lib_code as LC

    problems = []

    # ---- 1) 丢种子必须登记（max_functions=1，种子多于 1 个）----
    # ret / int3 / ret / int3 / ret：三个互不相干的函数，int3 是对齐填充
    idx = LC.CodeIndex(b"\xc3\xcc\xc3\xcc\xc3", base_vma=0x1000, bits=64,
                       arch="x86-64", max_insns=64)
    stats: dict = {}
    kept = LC.find_functions(idx, seeds=[0x1000, 0x1002, 0x1004],
                             symbols={}, max_functions=1, stats=stats)
    if len(kept) != 1:
        problems.append("max_functions=1 时应只保留 1 个函数，实际 %d 个" % len(kept))
    if not stats.get("skipped_seeds"):
        problems.append("丢弃了候选入口但 skipped_seeds=%r（调用方无从知道 "
                        "function_count 不是全文件的函数总数）"
                        % (stats.get("skipped_seeds"),))

    # ---- 2) analyze() 必须把丢种子这件事翻译成输出字段 ----
    # analyze 的 max_functions 用默认值 20000，这里给 20001 个互不相同的种子，
    # 最后一个必然被丢掉 —— 这是不用任何替身就能真正走到该分支的最省办法。
    big = b"\xc3" * 20001
    bidx = LC.CodeIndex(big, base_vma=0x2000, bits=64, arch="x86-64",
                        max_insns=len(big) + 8)
    seeds = [0x2000 + i for i in range(len(big))]
    an = LC.analyze(bidx, seeds=seeds)
    if not an.get("function_seed_truncated"):
        problems.append("analyze() 输出里没有 function_seed_truncated："
                        "function_count=%r 会被读成全文件的函数总数"
                        % (an.get("function_count"),))
    if not an.get("function_seed_note"):
        problems.append("有 function_seed_truncated 却没有 function_seed_note，"
                        "用户只看到标记看不到原因")

    # ---- 3) _walk 单独测：撞预算时第二返回值必须是 True ----
    # 为什么要「先填满解码缓存、再调小 max_insns」：_walk 的
    # limit = idx.max_insns * 2，而 decode_at 在已解码条数达到 max_insns 后会
    # 返回 None 让 _walk 提前 break —— 直接用小预算的 idx，guard 最多只能涨到
    # max_insns，永远追不上 2 倍的上限，截断分支就永远执行不到。所以这里先用
    # 大预算把 101 条指令全部解码进缓存，再把 max_insns 调到 20（limit=40），
    # 同一条解码路径就能连续走 41 步，真正触发该分支。
    nop = b"\x90" * 100 + b"\xc3"
    widx = LC.CodeIndex(nop, base_vma=0x3000, bits=64, arch="x86-64",
                        max_insns=100000)
    widx.linear_scan()
    cached = len(widx.insn)
    widx.max_insns = 20
    body, hit_limit = LC._walk(widx, 0, set(), {})
    if not isinstance(hit_limit, bool):
        problems.append("_walk 的第二返回值不是 bool：%r（约定是「是否截断」）"
                        % (hit_limit,))
    elif not hit_limit:
        problems.append("_walk 撞到遍历预算却返回 hit_limit=False"
                        "（body=%d 条 / 缓存=%d 条）" % (len(body), cached))

    # 反向守卫：预算充足时不得谎报截断，否则标记会退化成恒真噪音
    oidx = LC.CodeIndex(nop, base_vma=0x3000, bits=64, arch="x86-64",
                        max_insns=100000)
    oidx.linear_scan()
    _b2, h2 = LC._walk(oidx, 0, set(), {})
    if h2:
        problems.append("预算充足时 _walk 也报了截断")

    # ---- 4) 外层：函数体只走了一半时，analyze 也要标注 ----
    tidx = LC.CodeIndex(nop, base_vma=0x4000, bits=64, arch="x86-64",
                        max_insns=100000)
    tidx.linear_scan()
    tidx.max_insns = 20
    tan = LC.analyze(tidx, seeds=[0x4000])
    if not tan.get("functions_truncated"):
        problems.append("函数体被截断但输出里没有 functions_truncated")
    elif not tan.get("functions_truncated_note"):
        problems.append("有 functions_truncated 却没有 functions_truncated_note，"
                        "用户不知道 insn_count 是偏小的")

    if problems:
        return False, "；".join(problems)
    return True, ("skipped_seeds=%s；analyze 输出 function_seed_truncated 与 "
                  "functions_truncated；_walk 截断返回 True、不截断返回 False"
                  % stats.get("skipped_seeds"))


def _raises(exc_type, fn, *a, **kw):
    """断言 fn 调用一定抛 exc_type。抛了→True；没抛/抛别的→False。

    刻意不用 `except: pass`（会被 lint 的静默吞异常检查拦下），改为 return。
    """
    try:
        fn(*a, **kw)
    except exc_type:
        return True
    except Exception:
        return False
    return False


def _mk_ev(fmt="pe", conf="observed", auth="shipped-artifact", lim=None,
           params=None):
    import lib_evidence as EV
    return EV.create_evidence(
        provider={"id": "identify", "name": "re-perception 格式识别", "version": "1"},
        predicate_type="re-perception.identify.format", operation="identify",
        parameters=params if params is not None else {"target": "x"},
        normalized_result={"format": fmt},
        confidence=conf, authority=auth,
        limitations=lim if lim is not None else ["仅基于魔数解析"])


def t_evidence_content_hash_deterministic():
    """证据 ID 是内容哈希：同内容必同 ID，异内容必异 ID（「同源即非独立」由此可判）。"""
    a, b = _mk_ev(), _mk_ev()
    if a.evidence_id != b.evidence_id:
        return False, "同内容未得到同 ID"
    c = _mk_ev(fmt="elf")
    if c.evidence_id == a.evidence_id:
        return False, "异内容得到了同 ID"
    if not a.evidence_id.startswith("ev-"):
        return False, f"ID 前缀不对: {a.evidence_id}"
    return True, f"同→同({a.evidence_id[:10]})，异→异"


def t_evidence_immutable():
    """证据冻结后不可改写 —— 审计凭据可被修改 = 审计无效。"""
    ev = _mk_ev()
    if not _raises(AttributeError, setattr, ev, "confidence", "inferred"):
        return False, "改写 confidence 竟然成功了（假不可变）"
    if not _raises(AttributeError, setattr, ev, "_data", "1"):
        return False, "改写 _data 竟然成功了"
    # 反向：to_dict 仍可读且 ID 不变
    d = ev.to_dict()
    if d["confidence"] != "observed" or d["evidence_id"] != ev.evidence_id:
        return False, "冻结后读取不一致"
    return True, "写入被拒、删除被拒、读取正常"


def t_evidence_limitations_required():
    """limitations 必填：空/缺失都拒收；正常可建。反向 + 正向。"""
    if not _mk_ev().limitations:
        return False, "正常证据竟然没有 limitations"
    if not _raises(ValueError, _mk_ev, lim=[]):
        return False, "空 limitations 竟然被接受了"
    if not _raises(ValueError, _mk_ev, lim=[""]):
        return False, "空字符串 limitation 竟然被接受了"
    return True, "空/空串被拒，正常可建"


def t_evidence_validation_rejects_bad():
    """校验层反向：非法 confidence/location/provider 一律拒收。"""
    import lib_evidence as EV
    bad_cases = []
    if not _raises(ValueError, _mk_ev, conf="very-sure"):
        bad_cases.append("非法 confidence 被接受")
    rec = _mk_ev().to_dict()
    rec["locations"] = [{"kind": "no-such-kind"}]
    if EV.validate_record(rec).ok:
        bad_cases.append("非法 location.kind 未被拒")
    rec2 = _mk_ev().to_dict()
    rec2["provider"] = {"name": "缺 id"}
    if EV.validate_record(rec2).ok:
        bad_cases.append("缺 provider.id 未被拒")
    rec3 = _mk_ev().to_dict()
    rec3["normalized_result"] = None
    if EV.validate_record(rec3).ok:
        bad_cases.append("normalized_result=None 未被拒")
    if bad_cases:
        return False, "；".join(bad_cases)
    return True, "非法 confidence/location/provider/空结果均被拒"


def t_evidence_adjudicate_dedup_floor():
    """裁决：同源去重（ID 同只算 1 源）+ 强度取下限（弱者决定链条）。"""
    import lib_evidence as EV
    a, b = _mk_ev(), _mk_ev()          # 同内容 → 同 ID
    v = EV.adjudicate([a, b])
    if v["unique_count"] != 1 or v["independent_sources"] != 1:
        return False, f"同源未去重: {v}"
    if not v["blocked_reasons"]:
        return False, "同源重复未给出 blocked 原因"
    c = _mk_ev(conf="inferred", auth="analyst-inference")
    v2 = EV.adjudicate([a, c])
    if v2["strength"] != "inferred":
        return False, f"强度未取下限: {v2['strength']}"
    return True, f"同源 2→1，混合强度取下限 {v2['strength']}"


def t_evidence_can_support_confirmed_guard():
    """已确认门禁：单条 analyst-inference 撑不起「已确认」；两条独立源可。反向+正向。"""
    inf = _mk_ev(conf="inferred", auth="analyst-inference",
                 params={"target": "a"})
    ok1, why1 = EV_can_support([inf])
    if ok1:
        return False, "单条 analyst-inference 竟然能支撑已确认"
    ok2, _ = EV_can_support([_mk_ev(params={"target": "a"}),
                            _mk_ev(params={"target": "b"})])
    if not ok2:
        return False, "两条独立 shipped-artifact 竟然撑不起已确认"
    return True, "推断单条被拦、双独立源放行"


def EV_can_support(evs):
    import lib_evidence as EV
    return EV.can_support_confirmed(evs)


def t_unknown_idempotent_and_mutation_evidence():
    """未知项：同问题幂等去重；登记动作证据固定 inferred/analyst-inference（登记≠知道）。"""
    import lib_evidence as EV
    reg = EV.UnknownRegistry()
    r1, added1 = reg.record("是否加壳？", "shipped-artifact", "observed", "缺脱壳工具")
    r2, added2 = reg.record("是否加壳？", "shipped-artifact", "observed", "缺脱壳工具")
    if not added1 or added2 or r1["unknown_id"] != r2["unknown_id"]:
        return False, "同问题重复登记未幂等"
    if len(reg) != 1:
        return False, f"登记处条数 {len(reg)} != 1"
    ev = EV.unknown_mutation_evidence("record", r1)
    if ev.confidence != "inferred" or ev.authority != "analyst-inference":
        return False, f"登记动作证据冒充观测: {ev.confidence}/{ev.authority}"
    return True, "幂等去重 OK，登记动作标注 inferred/analyst-inference"


def t_unknown_route_and_persist():
    """未知项路由 + 落盘回读；反向：非法 status 抛错。"""
    import lib_evidence as EV
    uk = EV.make_unknown("是否加壳？", "shipped-artifact", "observed", "缺脱壳工具")
    route = EV.route_unknown(uk)
    if route.get("action") != "static-analysis":
        return False, f"shipped-artifact 路由错: {route}"
    uk2 = EV.make_unknown("要联网吗？", "external-service", "observed", "离线")
    if EV.route_unknown(uk2).get("action") != "probe-or-lookup":
        return False, "external-service 路由错"
    p = str(TMP / "uk-reg.json")
    reg = EV.UnknownRegistry(p)
    reg.record("是否加壳？", "shipped-artifact", "observed", "缺脱壳工具")
    reg.save()
    reg2 = EV.UnknownRegistry(p)
    if len(reg2) != 1:
        return False, f"落盘回读条数 {len(reg2)} != 1"
    if not _raises(EV.UnknownError, reg2.update, list(reg2._items)[0], status="bogus"):
        return False, "非法 status 竟然被接受"
    return True, "路由正确、落盘回读一致、非法 status 被拒"


def t_evidence_provider_probe_no_crash():
    """provider 探测：任何情况不崩，返回可用性状态；内置引擎恒 ready。"""
    import lib_evidence as EV
    reg = EV.build_default_registry()
    if len(reg) < 8:
        return False, f"内置 provider 过少: {len(reg)}"
    results = EV.probe_all(reg)
    states = {r["availability"] for r in results}
    if not states <= set(EV.AVAILABILITY):
        return False, f"出现非法可用性状态: {states}"
    if EV.probe(reg.get("identify"))["availability"] != "ready":
        return False, "内置 identify 引擎探测非 ready"
    # 反向：给一个不存在的外部工具 provider，探测应 missing 而非崩
    p = EV.Provider(id="ghost", name="ghost", version="1",
                    authority="external-service", operations=["x"],
                    executables=["__no_such_exe__"])
    if EV.probe(p)["availability"] != "missing":
        return False, "不存在的外部工具未记 missing"
    return True, f"{len(reg)} 个 provider 探测正常，外部缺失记 missing"


def t_evidence_cli_contract():
    """CLI 契约：--json 有 ok 字段；已知格式出证据链，未知格式登记未知项。"""
    elf = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + \
        bytes([2, 0, 62, 0, 1, 0, 0, 0]) + b"\x00" * 64
    p1 = w("ev_known.bin", elf)
    code, d, raw = jrun([CLI, "evidence", str(p1)])
    if code != 0 or not isinstance(d, dict):
        return False, f"exit={code} raw={raw[:120]}"
    if d.get("ok") is not True:
        return False, "已知格式 ok 非 true"
    evs = d.get("evidence") or []
    if len(evs) != 2:
        return False, f"已知格式证据数 {len(evs)} != 2（魔数+格式）"
    if evs[0]["confidence"] != "observed" or evs[1]["confidence"] != "derived":
        return False, "证据链 confidence 分层不对"
    if evs[1]["evidence_links"] != [evs[0]["evidence_id"]]:
        return False, "证据链 evidence_links 未串联"
    if d.get("unknowns"):
        return False, "已知格式不应登记未知项"
    # 未知格式 → 应有未知项
    p2 = w("ev_unknown.bin", b"\x00\x01\x02\x03" * 8)
    code2, d2, raw2 = jrun([CLI, "evidence", str(p2)])
    if code2 != 0 or not isinstance(d2, dict) or d2.get("ok") is not True:
        return False, f"未知格式 exit={code2} ok={d2.get('ok') if d2 else None}"
    if not d2.get("unknowns"):
        return False, "未知格式未登记残余未知项"
    return True, f"已知格式出证据链(2条串联)、未知格式登记 {len(d2['unknowns'])} 项"


# ---------------------------------------------------------------- REA 平台层用例
# （契约 / 检查器 / bundle / 未知项治理 —— 均含正向 + 反向保护，防退化拿满分）

def t_contracts_error_contract():
    """错误契约：合法构造成功，非法入参一律拒收（category 闭集 / retryable 必须 bool）。"""
    import lib_contracts as CT
    good = CT.make_error("provider_unavailable", "unavailable",
                         "Ghidra 未装", "安装或换 provider")
    if good.get("code") != "provider_unavailable" or good.get("retryable") is not False:
        return False, "合法错误契约字段不对"
    if set(good.keys()) != {"code", "category", "message", "retryable",
                            "remediation", "details"}:
        return False, "错误契约键集合不对: %s" % sorted(good)
    # 反向：非法 category / 非 bool retryable / 空 code 必须抛
    if not _raises(ValueError, CT.error_contract, "x", "bad-cat", "m", True, {"action": "a"}):
        return False, "非法 category 未被拒"
    if not _raises(ValueError, CT.error_contract, "x", "unavailable", "m", "yes", {"action": "a"}):
        return False, "非 bool retryable 未被拒"
    if not _raises(ValueError, CT.error_contract, "", "unavailable", "m", True, {"action": "a"}):
        return False, "空 code 未被拒"
    return True, "错误契约 10 类目闭集 + 入参校验双向正确"


def t_contracts_provider_select():
    """provider 确定性选择：request>env>auto-single；歧义/缺失明确报错，绝不静默降级。"""
    import lib_contracts as CT
    d1 = CT.select_provider(["a", "b"], requested="a")
    if d1.get("provider_id") != "a" or d1.get("selection_source") != "request":
        return False, "request 优先未生效: %s" % d1
    d2 = CT.select_provider(["a"])
    if d2.get("selection_source") != "auto-single-candidate":
        return False, "唯一候选自动选定失败: %s" % d2
    d3 = CT.select_provider(["a", "b"])  # 多候选、无指定 → ambiguous
    if d3.get("error") != "ambiguous":
        return False, "多候选未判歧义（会静默选错引擎）: %s" % d3
    d4 = CT.select_provider(["a"], requested="zzz")
    if d4.get("error") != "provider_unavailable":
        return False, "指定不存在未报 provider_unavailable: %s" % d4
    # 反向：绑定不可变
    p = CT.ProviderDescriptor("ghidra", "deep")
    p.bind({"x": 1})
    if not _raises(RuntimeError, p.bind, {"x": 2}):
        return False, "重复绑定未拒绝（绑定不可变被破坏）"
    return True, "确定性选择 + 歧义/缺失报错 + 绑定不可变"


def t_contracts_absent_and_stage():
    """缺失覆盖 ≠ 不存在 + 阶段闭合 fail-closed。"""
    import lib_contracts as CT
    cov = CT.relationship_coverage("partial")
    if not _raises(ValueError, CT.assert_not_absent, [], cov, "无调用"):
        return False, "partial 覆盖断言『不存在』竟被放行（缺失覆盖≠不存在被破坏）"
    ok = CT.assert_not_absent([], CT.relationship_coverage("complete"))
    if ok != []:
        return False, "complete 覆盖应允许断言不存在"
    # 阶段闭合：任何非 pass 都不得聚合成 pass
    st = {s: "pass" for s in CT.DISPATCH_STAGES}
    if not CT.check_stage_closure(st)["closed"]:
        return False, "全 pass 竟未闭合"
    st[CT.DISPATCH_STAGES[0]] = "skipped"
    if CT.check_stage_closure(st)["closed"]:
        return False, "含 skipped 竟判闭合（fail-closed 被破坏）"
    return True, "缺失覆盖守卫 + 阶段 fail-closed"


def t_inspect_layout_mitigations():
    """二进制布局 + 缓解：真实 PE 检出 aslr/dep；非 ELF/PE 优雅降级。"""
    import lib_inspect as IP
    pe = r"C:/Windows/System32/notepad.exe"
    if os.path.exists(pe):
        d = IP.inspect_layout(pe)
        if not d.get("ok") or d.get("format") != "pe":
            return False, "真实 PE 布局解析失败: %s" % d
        m = d.get("mitigations") or {}
        if not m.get("aslr") or not m.get("dep_nx"):
            return False, "真实系统 PE 缓解检出异常: %s" % m
    # 反向：垃圾输入不崩、优雅降级
    g = w("layout_garbage.bin", b"\x00\x01\x02\x03" * 16)
    d2 = IP.inspect_layout(str(g))
    if d2.get("ok"):
        return False, "垃圾输入竟判 ok（应优雅降级）"
    return True, "真实 PE 缓解正确 + 垃圾输入优雅降级"


def t_inspect_archs_and_plist():
    """Mach-O 架构清单 + plist 解析：合成夹具精确断言。"""
    import lib_inspect as IP
    import plistlib
    # fat Mach-O：大端魔数 0xCAFEBABE + nfat=2 + 2 个 arch 条目（大端）
    fat = struct.pack(">II", 0xCAFEBABE, 2)
    fat += struct.pack(">IIIII", 0x01000007, 0, 0x1000, 0x1000, 12)   # x86_64
    fat += struct.pack(">IIIII", 0x0100000C, 0, 0x2000, 0x1000, 12)   # arm64
    p = w("fat.bin", fat)
    d = IP.inspect_archs(str(p))
    if not d.get("ok") or d.get("count") != 2:
        return False, "fat 架构数不对: %s" % d
    cpus = {a["cpu"] for a in d["architectures"]}
    if cpus != {"x86_64", "arm64"}:
        return False, "fat 架构类型不对: %s" % cpus
    # plist
    pp = w("t.plist", plistlib.dumps({"CFBundleIdentifier": "com.x"}))
    pd = IP.inspect_plist(str(pp))
    if not pd.get("ok") or "CFBundleIdentifier" not in (pd.get("top_keys") or []):
        return False, "plist 解析失败: %s" % pd
    return True, "fat 双架构 + plist 顶层键正确"


def t_plist_document_contract():
    """普通配置 plist 的编码、根元素与机器可读 JSON 契约。"""
    import plistlib

    def reject_nonfinite(token):
        raise ValueError("非标准 JSON 数值: " + token)

    value = {"名称": "画面", "enabled": True, "gain": 1.5}
    xml = plistlib.dumps(value)
    xml16 = xml.decode("utf-8").replace('encoding="UTF-8"', 'encoding="UTF-16"')
    samples = [
        ("utf8", xml, "xml"),
        ("utf8-bom", b"\xef\xbb\xbf" + xml, "xml"),
        ("utf16-le", b"\xff\xfe" + xml16.encode("utf-16-le"), "xml"),
        ("utf16-be", b"\xfe\xff" + xml16.encode("utf-16-be"), "xml"),
        ("binary", plistlib.dumps(value, fmt=plistlib.FMT_BINARY), "binary"),
    ]
    failures = []
    for name, raw, kind in samples:
        p = w("plist_" + name + ".plist", raw)
        code, out, err = run([CLI, "plist", p, "--json"])
        try:
            d = json.loads(out, parse_constant=reject_nonfinite)
        except ValueError as exc:
            failures.append(name + ": " + str(exc))
            continue
        if code != 0 or not d.get("ok") or d.get("kind") != kind or d.get("preview") != value:
            failures.append(name + ": " + str(d)[:160])

    for name, raw in [
        ("other-root", b'<?xml version="1.0"?><root><string>hello</string></root>'),
        ("other-empty-root", b'<?xml version="1.0"?><root/>'),
        ("empty-plist", b'<?xml version="1.0"?><plist version="1.0"/>'),
        ("truncated", xml[:-10]),
        ("empty-file", b""),
    ]:
        p = w("plist_" + name + ".plist", raw)
        code, d, out = jrun([CLI, "plist", p])
        if code != 3 or (d or {}).get("ok") is not False:
            failures.append(name + ": " + str(d)[:160])

    special = {"values": [float("nan"), float("inf"), float("-inf"), 2.5]}
    expected = {"values": [
        {"nonfinite_real": "NaN"}, {"nonfinite_real": "Infinity"},
        {"nonfinite_real": "-Infinity"}, 2.5,
    ]}
    for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
        p = w("plist_special_" + fmt.name + ".plist", plistlib.dumps(special, fmt=fmt))
        code, out, err = run([CLI, "plist", p, "--json"])
        try:
            d = json.loads(out, parse_constant=reject_nonfinite)
        except ValueError as exc:
            failures.append(fmt.name + ": " + str(exc))
            continue
        if code != 0 or d.get("ok") is not True or d.get("preview") != expected:
            failures.append(fmt.name + ": " + str(d)[:160])

    if failures:
        return False, "; ".join(failures)
    return True, "5 种编码/格式 + 5 个无效文档 + 两种非有限数值预览，严格 JSON 通过"


def t_plist_read_limit():
    """小型合成夹具验证限读不能假装完整解析。"""
    import lib_inspect as IP
    import plistlib
    from unittest.mock import patch

    raw = plistlib.dumps({"message": "synthetic"})
    p = w("plist_limit.plist", raw + b" " * 32)
    with patch.object(IP, "MAX_PLIST_SIZE", len(raw), create=True):
        d = IP.inspect_plist(str(p))
    if d.get("ok") is not False or "上限" not in d.get("reason", ""):
        return False, "超过限读仍报完整成功: %s" % d
    p = w("plist_exact_limit.plist", raw)
    with patch.object(IP, "MAX_PLIST_SIZE", len(raw), create=True):
        d = IP.inspect_plist(str(p))
    if d.get("ok") is not True:
        return False, "恰好上限应成功: %s" % d
    return True, "超过限读明确失败，恰好限读边界保持有效"


def t_inspect_evm_and_demangle():
    """EVM selector 表 + 符号还原（C++/Swift/Rust）。"""
    import lib_inspect as IP
    d = IP.inspect_evm("0x63a9059cbb146370a0823114")  # PUSH4 sel + EQ ×2
    if not d.get("ok") or d.get("selector_count") != 2:
        return False, "EVM selector 数不对: %s" % d
    sels = {s["selector"] for s in d["selectors"]}
    if sels != {"a9059cbb", "70a08231"}:
        return False, "EVM selector 值不对: %s" % sels
    # 反向：非法十六进制不崩
    if IP.inspect_evm("not-a-hex-or-file").get("ok"):
        return False, "非法 EVM 输入竟判 ok"
    dm = IP.demangle("_ZN4base5apple3fooEv")
    if not dm.get("ok") or dm.get("demangled") != "base::apple::foo":
        return False, "C++ demangle 失败: %s" % dm
    sw = IP.demangle("$s4main3fooyyF")
    if sw.get("kind") != "swift":
        return False, "Swift 前缀识别失败: %s" % sw
    return True, "EVM selector + C++/Swift demangle 正确"


def t_inspect_dotnet_graceful():
    """.NET 检查器：非托管 PE 如实报 ok:False（不假装解析）。"""
    import lib_inspect as IP
    # 一个只有 MZ 头、无 CLR 目录的假 PE
    mz = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"\x00" * 0x80
    mz = bytearray(mz)
    mz[0x80:0x84] = b"PE\x00\x00"
    p = w("fake_not_dotnet.bin", bytes(mz))
    d = IP.inspect_dotnet(str(p))
    if d.get("ok"):
        return False, "非托管 PE 竟判 ok（应 ok:False）"
    if "reason" not in d:
        return False, "优雅降级缺 reason"
    return True, "非托管 PE 优雅降级 ok:False"


def t_bundle_export_import_tamper():
    """bundle 导出→导入→对比；篡改 ID/内容不一致必须拒收（防篡改）。"""
    import lib_bundle as BL
    ev = _mk_ev()
    bp = str(TMP / "bundle_a.json")
    BL.export_bundle(bp, [ev], overwrite=True)
    imp = BL.import_bundle(bp)
    if imp.get("imported") != 1 or imp.get("rejected"):
        return False, "往返导入失败: %s" % imp
    # 对比自身 → 无变化
    cmpd = BL.compare_bundles({"evidence": [ev.to_dict()]},
                              {"evidence": [ev.to_dict()]})
    if cmpd["unchanged_count"] != 1 or cmpd["changed_count"] != 0:
        return False, "自比对应无变化: %s" % cmpd
    # 反向：篡改（改内容保留旧 id）必须拒收
    tam = ev.to_dict()
    tam["normalized_result"] = {"format": "TAMPERED"}
    tam.pop("evidence_id") if False else None
    # 直接构造 id 与内容不符
    bad = dict(ev.to_dict())
    bad["evidence_id"] = "ev-" + "0" * 32
    bp2 = str(TMP / "bundle_bad.json")
    BL.export_bundle(bp2, [bad], overwrite=True)
    if not _raises(ValueError, BL.import_bundle, bp2):
        return False, "篡改 bundle 未被拒收（防篡改失效）"
    return True, "往返 + 自比对 + 篡改拒收"


def t_bundle_snapshot_exact_match():
    """快照内容寻址精确命中：同参数同键、任一变即异键（变更即失效）。"""
    import lib_bundle as BL
    k1 = BL.snapshot_key("abc", "op", {"x": 1}, "ghidra")
    k2 = BL.snapshot_key("abc", "op", {"x": 1}, "ghidra")
    k3 = BL.snapshot_key("abc", "op", {"x": 2}, "ghidra")  # 参数变
    k4 = BL.snapshot_key("abc", "op", {"x": 1}, "ida")     # provider 变
    if k1 != k2:
        return False, "同参数未得同键"
    if k1 == k3 or k1 == k4:
        return False, "变更未失效（键未变）"
    if not k1.startswith("snap-"):
        return False, "快照键前缀不对"
    return True, "精确命中 + 变更即失效"


def t_unknown_revision_and_concurrency():
    """未知项治理：修订链推进 + 乐观并发（过期写者必须 RevisionConflict）。"""
    import lib_evidence as EV
    reg = EV.UnknownRegistry(None)
    rec, added = reg.record("Q?", "shipped-artifact", "observed", "缺样本",
                            severity="high")
    if not added or rec.get("revision") != 1:
        return False, "登记/修订初始化失败"
    r2 = reg.update(rec["unknown_id"], status="investigating", expected_revision=1)
    if r2.get("revision") != 2 or not r2.get("previous_revision_digest"):
        return False, "修订链未推进: %s" % r2
    # 反向：过期 revision 必须冲突
    if not _raises(EV.RevisionConflict, reg.update, rec["unknown_id"],
                   status="resolved", expected_revision=1):
        return False, "过期写者未冲突（乐观并发失效）"
    # 反向：非法裁决处置必须拒
    if not _raises(EV.UnknownError, reg.update, rec["unknown_id"],
                   resolution={"disposition": "bogus"}):
        return False, "非法裁决处置未拒"
    return True, "修订链 + 乐观并发 + 裁决校验"


def t_new_cli_contracts():
    """新子命令 CLI 契约：--json 必有 ok；域检查器对垃圾输入优雅降级不崩。"""
    subs = ["provider", "layout", "archs", "plist", "dotnet", "goinfo", "evm"]
    for s in subs:
        if s == "provider":
            code, d, raw = jrun([CLI, "provider"])
        else:
            g = w("cli_%s.bin" % s, b"\x00\x01\x02\x03" * 8)
            code, d, raw = jrun([CLI, s, str(g)])
        if not isinstance(d, dict) or "ok" not in d:
            return False, "%s 的 --json 无 ok 字段 (exit=%s)" % (s, code)
        if "Traceback" in raw:
            return False, "%s 漏出 Traceback" % s
    # demangle（symbol 入参）
    code, d, raw = jrun([CLI, "demangle", "_Z1fv"])
    if not isinstance(d, dict) or "ok" not in d:
        return False, "demangle 的 --json 无 ok 字段"
    return True, "%d 个新子命令 --json ok 契约 + 不崩" % (len(subs) + 1)


def mk_pe32_rsrc(rsrc: bytes) -> Path:
    """最小 PE32 + 单节 .rsrc（资源树字节由调用方给）。"""
    e_lfanew = 0x40
    opt = e_lfanew + 24            # COFF 20 字节 + PE 签名 4 字节
    optsz = 224                    # PE32 可选头（含 16 个数据目录）
    st = opt + optsz               # 节表
    rawptr = 0x200
    buf = bytearray(rawptr + len(rsrc) + 16)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    # COFF: i386, 1 节, SizeOfOptionalHeader=224
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x14C, 1, 0, 0, 0, optsz, 0x0102)
    struct.pack_into("<H", buf, opt, 0x10B)            # PE32
    struct.pack_into("<I", buf, opt + 92, 16)          # NumberOfRvaAndSizes
    # 数据目录[2] = 资源表 → RVA 0x1000
    struct.pack_into("<II", buf, opt + 96 + 2 * 8, 0x1000, len(rsrc))
    buf[st:st + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIII", buf, st + 8, len(rsrc), 0x1000, len(rsrc), rawptr)
    struct.pack_into("<I", buf, st + 36, 0x40000040)   # INITIALIZED_DATA|READ
    buf[rawptr:rawptr + len(rsrc)] = rsrc
    return w("sample_pe32_rsrc.exe", bytes(buf))


def mk_rsrc_tree() -> bytes:
    """标准三层资源树：1 类型(id=5) → 2 名字 → 各 1 语言 → 数据项。

    目录头里 NumberOfNamedEntries/NumberOfIdEntries 是 u16@+12 / u16@+14 ——
    这个夹具就是为抓「按 u32 读导致条目数被顶到 4096、解析垃圾字节」的回归
    （实测 bug：真实 PE 上吐出上万条伪条目）。
    """
    b = bytearray(0xE0)
    # root dir @0x00: id=1
    struct.pack_into("<HH", b, 0x0C, 0, 1)
    struct.pack_into("<II", b, 0x10, 5, 0x80000020)          # type#5 → dir@0x20
    # type dir @0x20: id=2
    struct.pack_into("<HH", b, 0x2C, 0, 2)
    struct.pack_into("<II", b, 0x30, 1, 0x80000050)          # name#1 → dir@0x50
    struct.pack_into("<II", b, 0x38, 2, 0x80000080)          # name#2 → dir@0x80
    # name1 dir @0x50: id=1
    struct.pack_into("<HH", b, 0x5C, 0, 1)
    struct.pack_into("<II", b, 0x60, 0x409, 0xC0)             # lang 0x409 → data@0xC0
    # name2 dir @0x80: id=1
    struct.pack_into("<HH", b, 0x8C, 0, 1)
    struct.pack_into("<II", b, 0x90, 0x409, 0xD0)             # lang 0x409 → data@0xD0
    # 数据项：{rva, size, codepage, reserved}
    struct.pack_into("<IIII", b, 0xC0, 0x2000, 16, 0, 0)
    struct.pack_into("<IIII", b, 0xD0, 0x2010, 32, 0, 0)
    return bytes(b)


def t_archs_rejects_non_macho():
    """archs 反向保护：PE / Java class 一律不得判成 Mach-O（曾实测假阳性）。"""
    import lib_inspect as IP
    # 真实 PE：必须 ok:False（原 bug：MZ 头被按 cputype 解读报 mach-o）
    pe = r"C:/Windows/System32/notepad.exe"
    if os.path.exists(pe):
        d = IP.inspect_archs(pe)
        if d.get("ok"):
            return False, "真实 PE 竟被判为 Mach-O: %s" % d
    # Java class 与 fat Mach-O 共用 0xCAFEBABE 魔数，偏移 4 是版本号不是 nfat
    cls = w("sample.class", struct.pack(">IHH", 0xCAFEBABE, 0, 52))
    d2 = IP.inspect_archs(str(cls))
    if d2.get("ok"):
        return False, "Java class 竟被判为 fat Mach-O: %s" % d2
    # 正向：合成 thin Mach-O（小端 64 位）仍要正确识别
    thin = struct.pack("<IIII", 0xFEEDFACF, 0x01000007, 3, 0)
    tp = w("sample_thin.bin", thin)
    d3 = IP.inspect_archs(str(tp))
    if not d3.get("ok") or d3.get("format") != "mach-o" or d3.get("bits") != 64:
        return False, "thin Mach-O 识别被改坏: %s" % d3
    if (d3["architectures"][0]["cpu"]) != "x86_64":
        return False, "thin Mach-O cputype 不对: %s" % d3
    return True, "PE/Java class 拒收 + thin Mach-O 正确识别"


def t_demangle_rust_routing():
    """Rust legacy 名字必须走 rust-legacy 路由且剥掉 crate hash 段。

    回归：`_ZN…17h<hash>E` 曾被 _Z 前缀先截给 Itanium 分支（Rust 分支成死
    代码），kind 误报 itanium-cpp 且哈希段泄漏进还原名。
    """
    import lib_inspect as IP
    d = IP.demangle("_ZN3std2fs17h0123456789abcdefE")
    if not d.get("ok") or d.get("kind") != "rust-legacy":
        return False, "Rust legacy 路由失败: %s" % d
    if d.get("demangled") != "std::fs" or "h0123" in d.get("demangled", ""):
        return False, "crate hash 段未剥离/还原不对: %s" % d
    # 对照：普通 Itanium 嵌套名仍走 itanium-cpp（路由顺序不能反伤）
    d2 = IP.demangle("_ZN3std2fs5writeE")
    if d2.get("kind") != "itanium-cpp" or d2.get("demangled") != "std::fs::write":
        return False, "Itanium 路由被改坏: %s" % d2
    return True, "Rust hash 名正确路由 + Itanium 不受影响"


def t_peres_count_truncation_and_flag():
    """peres：u16 目录头计数、截断如实申报、--max-entries 真透传。

    回归三连：①目录头计数曾按 u32 读 → 条目数膨胀到 4096 解析垃圾字节；
    ②truncated 曾恒 False（摆设字段）；③CLI --max-entries 曾被静默吞掉。
    """
    import lib_inspect as IP
    p = mk_pe32_rsrc(mk_rsrc_tree())
    d = IP.inspect_pe_resources(str(p), max_entries=8)
    if not d.get("ok") or d.get("count") != 2:
        return False, "资源计数不对（应恰 2 条）: %s" % d
    triples = [(e["type"], e["name"], e["language"]) for e in d["entries"]]
    # 标签是 str(name_or_id)：id=5→"5"、id=0x409→"1033"
    if triples != [("5", "1", "1033"), ("5", "2", "1033")]:
        return False, "资源条目内容不对: %s" % triples
    if d.get("truncated"):
        return False, "2 条全给了却报 truncated"
    # 截断必须如实申报
    d1 = IP.inspect_pe_resources(str(p), max_entries=1)
    if d1.get("count") != 1 or not d1.get("truncated"):
        return False, "cap=1 未如实申报截断: %s" % d1
    # CLI 级：--max-entries 必须真正生效（曾被 _inspect_cmd 静默吞掉）
    code, dj, raw = jrun([CLI, "peres", str(p), "--max-entries", "1"])
    if not isinstance(dj, dict) or dj.get("count") != 1 or len(dj.get("entries") or []) != 1:
        return False, "peres --max-entries 被静默忽略: %s" % (dj if dj else raw)
    return True, "计数精确 + 截断申报 + 参数透传"


def t_unknowns_record_defaults_and_guards():
    """unknowns record：--severity 省略走默认 medium；缺必填参数必须可操作报错。

    回归：args.severity=None 曾直接透传给 make_unknown 绕过默认值并被校验拒绝
    （省略 --severity 必炸）；缺 --blocked-by 只有底层校验的模糊报错。
    反向：非法 --severity 仍要拒收。
    """
    reg = str(TMP / "reg_defaults.json")
    code, d, raw = jrun([CLI, "unknowns", "record", "--registry", reg,
                         "--question", "默认值检查", "--blocked-by", "缺工具"])
    if code != 0 or not isinstance(d, dict) or not d.get("ok"):
        return False, "不带 --severity 的 record 失败: %s" % (d if d else raw)
    if (d.get("unknown") or {}).get("severity") != "medium":
        return False, "severity 默认值不是 medium: %s" % d
    # 反向 1：缺 --blocked-by → rc=2 + invalid_input + 可操作报错
    code2, d2, _ = jrun([CLI, "unknowns", "record", "--registry", reg,
                         "--question", "缺参"])
    if code2 != 2 or not isinstance(d2, dict) or d2.get("ok"):
        return False, "缺 --blocked-by 未被拒绝: %s" % (d2 if d2 else code2)
    err = (d2.get("error") or {})
    if err.get("code") != "invalid_input" or "--blocked-by" not in str(err.get("message", "")):
        return False, "缺参报错不具可操作性: %s" % err
    # 反向 2：非法 --severity → 拒收
    code3, d3, _ = jrun([CLI, "unknowns", "record", "--registry", reg,
                         "--question", "坏严重度", "--blocked-by", "x",
                         "--severity", "bogus"])
    if code3 != 2 or not isinstance(d3, dict) or d3.get("ok"):
        return False, "非法 --severity 未被拒收: %s" % (d3 if d3 else code3)
    return True, "默认值 + 缺参守卫 + 非法值拒收"


# ---------------------------------------------------------------- 应用/镜像/网络面 回归


def _axml_str_pool(strings):
    import struct as _s
    n = len(strings)
    offsets, blob = [], b""
    for t in strings:
        offsets.append(len(blob))
        blob += _s.pack("<H", len(t)) + t.encode("utf-16-le") + b"\x00\x00"
    while len(blob) % 4:
        blob += b"\x00"
    start = 28 + 4 * n
    out = _s.pack("<HHI", 0x0001, 28, start + len(blob)) + \
        _s.pack("<IIIII", n, 0, 0, start, 0)
    out += b"".join(_s.pack("<I", o) for o in offsets) + blob
    return out


def _axml_attr(name_i, val_i, vtype=0x03, vdata=None):
    import struct as _s
    # 字符串值走 rawValue+data 双索引；数值/布尔走 Res_value.data
    if vtype == 0x03:
        raw, data = val_i, val_i
    else:
        raw, data = 0xFFFFFFFF, (val_i if vdata is None else vdata)
    return _s.pack("<IIIHBBI", 0xFFFFFFFF, name_i, raw, 8, 0, vtype, data)


def _axml_el(kind, name_i, attrs):
    import struct as _s
    if kind == 0x0102:
        body = _s.pack("<IIHHHHHH", 0xFFFFFFFF, name_i, 20, 20, len(attrs), 0, 0, 0) \
            + b"".join(attrs)
    else:
        body = _s.pack("<II", 0xFFFFFFFF, name_i)
    return _s.pack("<HHI", kind, 0x10, 16 + len(body)) + b"\x00" * 8 + body


def _mk_axml_manifest():
    strs = ["manifest", "package", "com.example.t", "versionCode", "versionName",
            "9.9", "uses-permission", "name", "android.permission.INTERNET",
            "uses-sdk", "minSdkVersion", "targetSdkVersion", "application",
            "activity", "exported", "intent-filter", "action",
            "android.intent.action.MAIN", "provider"]
    ix = {s: i for i, s in enumerate(strs)}
    c = b""
    c += _axml_el(0x0102, ix["manifest"], [
        _axml_attr(ix["package"], ix["com.example.t"]),
        _axml_attr(ix["versionCode"], 7, 0x10),
        _axml_attr(ix["versionName"], ix["9.9"])])
    c += _axml_el(0x0102, ix["uses-permission"],
                  [_axml_attr(ix["name"], ix["android.permission.INTERNET"])])
    c += _axml_el(0x0103, ix["uses-permission"], [])
    c += _axml_el(0x0102, ix["uses-sdk"], [
        _axml_attr(ix["minSdkVersion"], 21, 0x10),
        _axml_attr(ix["targetSdkVersion"], 34, 0x10)])
    c += _axml_el(0x0103, ix["uses-sdk"], [])
    c += _axml_el(0x0102, ix["application"], [])
    # activity：exported 缺省 + intent-filter → 默认导出（intent-filter-default）
    c += _axml_el(0x0102, ix["activity"], [_axml_attr(ix["name"], ix["com.example.t"])])
    c += _axml_el(0x0102, ix["intent-filter"], [])
    c += _axml_el(0x0102, ix["action"],
                  [_axml_attr(ix["name"], ix["android.intent.action.MAIN"])])
    c += _axml_el(0x0103, ix["action"], [])
    c += _axml_el(0x0103, ix["intent-filter"], [])
    c += _axml_el(0x0103, ix["activity"], [])
    # provider：exported 显式 false
    c += _axml_el(0x0102, ix["provider"], [
        _axml_attr(ix["name"], ix["com.example.t"]),
        _axml_attr(ix["exported"], 0, 0x12)])
    c += _axml_el(0x0103, ix["provider"], [])
    c += _axml_el(0x0103, ix["application"], [])
    c += _axml_el(0x0103, ix["manifest"], [])
    pool = _axml_str_pool(strs)
    import struct as _s
    return _s.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(c)) + pool + c


def _mk_apk_fixture():
    import zipfile as zfmod
    p = TMP / "fixture.apk"
    dex = bytearray(0x70)
    dex[0:8] = b"dex\n035\x00"
    import struct as _s
    _s.pack_into("<I", dex, 96, 1)  # class_defs_size
    with zfmod.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", _mk_axml_manifest())
        zf.writestr("classes.dex", bytes(dex))
        zf.writestr("lib/arm64-v8a/libt.so", b"\x7fELF" + b"\x00" * 20)
        zf.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 40)
    return p


def _mk_iso_fixture():
    import struct as _s

    def both32(v):
        return _s.pack("<I", v) + _s.pack(">I", v)

    def both16(v):
        return _s.pack("<H", v) + _s.pack(">H", v)

    def rec(name, lba, size, isdir):
        nb = len(name)
        rl = 33 + nb + ((33 + nb) % 2)
        b = bytearray(rl)
        b[0] = rl
        b[2:10] = both32(lba)
        b[10:18] = both32(size)
        b[25] = 0x02 if isdir else 0
        b[28:32] = both16(1)
        b[32] = nb
        b[33:33 + nb] = name
        return bytes(b)

    SECT, nb = 2048, 24
    img = bytearray(nb * SECT)
    pvd = bytearray(SECT)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[40:49] = b"TEST_ISO9"
    pvd[80:88] = both32(nb)
    pvd[120:124] = both16(1)
    pvd[128:132] = both16(SECT)
    rr = rec(b"\x00", 20, SECT, True)
    pvd[156:156 + len(rr)] = rr
    img[16 * SECT:17 * SECT] = pvd
    term = bytearray(SECT)
    term[0] = 255
    term[1:6] = b"CD001"
    img[17 * SECT:18 * SECT] = term
    dird = bytearray(SECT)
    pos = 0
    for nm, lba, sz, d in [(b"\x00", 20, SECT, True), (b"\x01", 20, SECT, True),
                           (b"A.TXT;1", 21, 6, False)]:
        r = rec(nm, lba, sz, d)
        dird[pos:pos + len(r)] = r
        pos += len(r)
    img[20 * SECT:21 * SECT] = dird
    img[21 * SECT:21 * SECT + 6] = b"data\n\x00"
    p = TMP / "fixture.iso"
    p.write_bytes(bytes(img))
    return p


def t_apk_manifest_semantics():
    """APK：AXML manifest 语义（包名/权限/SDK/组件导出）+ 拒收普通 ZIP。

    导出状态双路：intent-filter 缺省导出 vs 显式 exported=false。
    反向：普通 ZIP 不许报 APK（假阳性防护）。
    """
    import lib_apk as AK
    p = _mk_apk_fixture()
    d = AK.inspect_apk(str(p))
    if not d.get("ok"):
        return False, "APK 解析失败: %s" % d
    m = d.get("manifest", {})
    if m.get("package") != "com.example.t" or m.get("version_code") != 7:
        return False, "包名/版本不对: %s" % {k: m.get(k) for k in ("package", "version_code")}
    if "android.permission.INTERNET" not in m.get("permissions", []):
        return False, "权限漏报: %s" % m.get("permissions")
    if m.get("sdk", {}).get("minSdkVersion") != 21:
        return False, "SDK 不对: %s" % m.get("sdk")
    comps = m.get("components", [])
    act = next((c for c in comps if c["type"] == "activity"), {})
    prov = next((c for c in comps if c["type"] == "provider"), {})
    if act.get("exported") is not True or act.get("exported_source") != "intent-filter-default":
        return False, "intent-filter 缺省导出没算对: %s" % act
    if prov.get("exported") not in (False, 0) or prov.get("exported_source") != "explicit":
        return False, "显式 exported=false 没算对: %s" % prov
    if not (d.get("dex") and d["dex"][0].get("parse_ok")):
        return False, "内嵌 DEX 没解析: %s" % d.get("dex")
    if d.get("native_libs", {}).get("arm64-v8a") != ["libt.so"]:
        return False, "原生库清单不对: %s" % d.get("native_libs")
    if not d.get("signing", {}).get("v1_present"):
        return False, "v1 签名形态漏报: %s" % d.get("signing")
    # 反向：普通 ZIP 拒收
    import zipfile as zfmod
    plain = TMP / "plain.zip"
    with zfmod.ZipFile(plain, "w") as zf:
        zf.writestr("a.txt", "x")
    d2 = AK.inspect_apk(str(plain))
    if d2.get("ok"):
        return False, "普通 ZIP 被误判成 APK: %s" % d2
    return True, "manifest 语义 + 导出双路 + ZIP 拒收"


def t_ipa_bundle_semantics():
    """IPA：Info.plist 语义 + 框架/provisioning + 拒收普通 ZIP。"""
    import plistlib
    import zipfile as zfmod
    import lib_apk as AK
    p = TMP / "fixture.ipa"
    info = {"CFBundleIdentifier": "com.example.ios", "CFBundleExecutable": "T",
            "CFBundleShortVersionString": "3.1", "MinimumOSVersion": "15.0",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["ex"]}]}
    with zfmod.ZipFile(p, "w") as zf:
        zf.writestr("Payload/T.app/Info.plist", plistlib.dumps(info))
        zf.writestr("Payload/T.app/Frameworks/F.framework/F", b"MZ")
        zf.writestr("Payload/T.app/embedded.mobileprovision", b"p")
    d = AK.inspect_ipa(str(p))
    if not d.get("ok"):
        return False, "IPA 解析失败: %s" % d
    ip = d.get("info_plist", {})
    if ip.get("bundle_id") != "com.example.ios" or ip.get("min_os") != "15.0":
        return False, "plist 语义不对: %s" % ip
    if ip.get("url_schemes") != ["ex"] or "F.framework" not in d.get("frameworks", []):
        return False, "scheme/框架漏报: %s" % (ip.get("url_schemes"), d.get("frameworks"))
    if not d.get("provisioning", {}).get("embedded_mobileprovision"):
        return False, "provisioning 漏报: %s" % d.get("provisioning")
    plain = TMP / "plain2.zip"
    with zfmod.ZipFile(plain, "w") as zf:
        zf.writestr("a.txt", "x")
    if AK.inspect_ipa(str(plain)).get("ok"):
        return False, "普通 ZIP 被误判成 IPA"
    return True, "plist 语义 + 框架 + ZIP 拒收"


def t_iso9660_roundtrip():
    """ISO9660：清单 + 提取回环 + 非 ISO 拒收。"""
    import lib_iso as IS
    p = _mk_iso_fixture()
    d = IS.inspect_iso(str(p))
    if not d.get("ok") or d.get("volume_id") != "TEST_ISO9":
        return False, "卷信息不对: %s" % d
    if not any(e["path"] == "A.TXT" and e["size"] == 6 for e in d.get("entries", [])):
        return False, "目录项不对: %s" % d.get("entries")
    out = TMP / "iso_out"
    d2 = IS.iso_extract(str(p), str(out))
    if not d2.get("ok"):
        return False, "提取失败: %s" % d2
    got = (out / "A.TXT").read_bytes()
    if got != b"data\n\x00":
        return False, "提取内容不对: %r" % got
    # 反向：非 ISO 拒收
    d3 = IS.inspect_iso(str(_mk_apk_fixture()))
    if d3.get("ok"):
        return False, "APK 被误判成 ISO"
    return True, "清单 + 提取回环 + 拒收"


def t_netio_guards_and_coverage():
    """netio 三入口：接口/端口/网络地址全覆盖 + 版本号假阳性防护。"""
    import lib_netio as NET
    blob = (b"url https://api.example.com:8443/v1/users\n"
            b"ip 203.0.113.7:8080 and 10.0.0.5:22\n"
            b"mail a@example.com\n"
            b"bad 9.1.2.3.4 and 1.2.3.4.5\n"
            b"port=5432\n"
            b"pipe \\\\.\\pipe\\svc1\n"
            b"rpc mypkg.Svc/Do\n"
            b"com Word.Application\n"
            b"asmx /graphql and x.Svc.svc\n"
            b"uri content://com.example.t/t\n"
            b"intent android.intent.action.BOOT_COMPLETED\n"
            b"unc \\\\srv\\share\n") * 2
    p = w("netio.bin", blob)
    na = NET.extract_netaddrs(str(p))
    if not na.get("ok"):
        return False, "netaddr 失败: %s" % na
    ip4 = {u["value"]: u.get("scope") for u in na.get("ipv4", [])}
    if "203.0.113.7" not in ip4 or "10.0.0.5" not in ip4:
        return False, "IP 漏报: %s" % ip4
    if "9.1.2.3" in ip4 or "1.2.3.4" in ip4:
        return False, "版本号样式假阳性: %s" % ip4
    if ip4.get("10.0.0.5") != "private" or ip4.get("203.0.113.7") != "public":
        return False, "scope 标注不对: %s" % ip4
    if not any(e["value"] == "a@example.com" for e in na.get("emails", [])):
        return False, "email 漏报（单点域名）: %s" % na.get("emails")
    if not any("fileserver" in u.get("host", "") or "srv" == u.get("host")
               for u in na.get("unc", [])):
        return False, "UNC 漏报: %s" % na.get("unc")
    po = NET.extract_ports(str(p))
    ex = {r["port"] for r in po.get("explicit_ports", [])}
    if not {8443, 8080, 5432, 22} <= ex:
        return False, "显式端口漏报: %s" % sorted(ex)
    de = {r["port"] for r in po.get("derived_ports", [])}
    if 443 not in de or any(r.get("confidence") != "derived" for r in po.get("derived_ports", [])):
        return False, "派生端口/置信标注不对: %s" % po.get("derived_ports")
    ep = NET.extract_endpoints(str(p))
    if not ep.get("ok"):
        return False, "endpoints 失败: %s" % ep
    need = [
        (any("/v1/users" in x["value"] for x in ep.get("api_paths", [])), "api 路径"),
        (any("svc1" in x["value"] for x in ep.get("named_pipes", [])), "命名管道"),
        (any(x["value"] == "mypkg.Svc/Do" for x in ep.get("grpc_services", [])), "grpc"),
        (any(x["value"] == "Word.Application" for x in ep.get("com_progid", [])), "COM ProgID"),
        (any(x["value"].endswith(".svc") for x in ep.get("soap_wsdl", [])), "soap"),
        (any(x["value"].startswith("content://") for x in ep.get("content_uris", [])), "content uri"),
        (any("BOOT_COMPLETED" in x["value"] for x in ep.get("intent_actions", [])), "intent"),
    ]
    for okv, label in need:
        if not okv:
            return False, "接口面漏报: %s（%s）" % (label, ep.get("counts"))
    # 反向：纯英文散文不许爆炸
    p2 = w("english.txt", b"The quick brown fox jumps over the lazy dog. " * 60)
    ep2 = NET.extract_endpoints(str(p2))
    tot = sum(len(ep2.get(k, [])) for k in
              ("api_paths", "content_uris", "intent_actions", "named_pipes",
               "com_progid", "dotnet_types", "java_types", "grpc_services", "soap_wsdl"))
    if tot > 3:
        return False, "纯英文文本误报 %d 条: %s" % (tot, ep2.get("java_types"))
    return True, "接口/端口/网络地址全覆盖 + 版本号/散文双反向"


def t_fsx_scan_extract_honesty():
    """fsx：嵌入 gzip/tar 扫描提取回环 + 只检不冒充（SquashFS）。"""
    import gzip
    import io
    import tarfile
    import lib_fsx as FX
    gz = gzip.compress(b"payload-" * 30)
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as tf:
        ti = tarfile.TarInfo("etc/x")
        ti.size = 3
        tf.addfile(ti, io.BytesIO(b"y\nz"))
    p = w("fw.bin", b"\x00" * 256 + b"hsqs" + b"\x00" * 64 + gz +
          b"\xff" * 32 + bio.getvalue())
    d = FX.scan_embedded(str(p))
    if not d.get("ok"):
        return False, "扫描失败: %s" % d
    keys = {h["key"] for h in d.get("hits", [])}
    if not {"squashfs", "gzip", "tar"} <= keys:
        return False, "签名漏报: %s" % sorted(keys)
    if "squashfs" not in d.get("detected_only", []):
        return False, "SquashFS 未如实标只检不提: %s" % d.get("detected_only")
    out = TMP / "fsx_out"
    d2 = FX.extract_embedded(str(p), str(out))
    if not d2.get("ok") or d2.get("extracted_count", 0) < 2:
        return False, "提取失败: %s" % d2
    found = []
    for fp in out.rglob("*"):
        if fp.is_file():
            found.append(fp.read_bytes())
    if not any(b"payload-payload" in b for b in found):
        return False, "gzip 内容不对: %s" % found[:2]
    if not any(b"y\nz" == b for b in found):
        return False, "tar 成员内容不对: %s" % found[:3]
    return True, "扫描/提取回环 + SquashFS 诚实降级"


def t_replica_roundtrip_and_tamper():
    """replica：清单/打包/回环 + 篡改检出。"""
    import json
    import lib_fsx as FX
    root = TMP / "tree"
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "a").write_bytes(b"one")
    (root / "b").write_bytes(b"two")
    m = FX.replica_manifest(str(root))
    if not m.get("ok") or m.get("file_count") != 2 or not m.get("tree_sha256"):
        return False, "清单不对: %s" % m
    tar_p = TMP / "tree.tar"
    b = FX.replica_build(str(root), str(tar_p))
    if not b.get("ok") or not tar_p.is_file():
        return False, "打包失败: %s" % b
    v = FX.replica_verify(str(root), m)
    if not v.get("match"):
        return False, "原树回验不过: %s" % v
    (root / "b").write_bytes(b"TAMPER")
    v2 = FX.replica_verify(str(root), m)
    if v2.get("match") or "b" not in v2.get("changed", []):
        return False, "篡改未检出: %s" % v2
    # CLI 级 ok 契约
    code, dj, raw = jrun([CLI, "replica", str(root), "--json"])
    if not isinstance(dj, dict) or "ok" not in dj or "manifest" not in dj:
        return False, "replica CLI 契约不对: %s" % (dj if dj else raw)
    return True, "清单/打包/回验 + 篡改检出"


def t_path_traversal_gate():
    """提取类命令的唯一路径裁决点：正向放行 + 反向必须拦。

    为什么必须单独测：lib_iso 与 lib_fsx 曾各写一份清洗且语义不同
    （是否把 `\\` 当分隔符），这是典型的「多裁决点」缺陷。收敛到
    lib_paths 后，这里既测「该拦的拦得住」，也测「两个模块真的在用同一个点」。
    """
    import lib_paths as PT
    # 反向：这些名字必须被拒或部分剥离后仍不许出 out_dir
    must_reject = ["C:/windows/system.ini", "C:\\windows\\system.ini",
                   "NUL", "CON.txt", "aux"]
    for name in must_reject:
        if PT.safe_parts(name) is not None:
            return False, "危险名未被拒: %r" % name
    # 正向：正常相对路径要能过
    ok = PT.safe_parts("sub/deep/f.txt")
    if ok != ["sub", "deep", "f.txt"]:
        return False, "正常路径被误伤: %r" % (ok,)
    # 反向：`..` 必须剥掉，且最终路径必须落在 out_dir 内
    out = TMP / "outx"
    out.mkdir(parents=True, exist_ok=True)
    parts = PT.safe_parts("../../evil.bin")
    dest, reason = PT.safe_join(str(out), parts or [])
    if parts and dest is not None and reason is None:
        # 允许落盘的前提：必须还在 out 之内（.. 已被剥离所以应该安全）
        import os
        if os.path.commonpath([os.path.abspath(str(out)), dest]) != \
                os.path.abspath(str(out)):
            return False, "穿越未被 final 断言拦住: %s" % dest
    d2, r2 = PT.safe_join(str(out), ["..", "..", "evil"])
    if d2 is not None or "escapes" not in (r2 or ""):
        return False, "escapes 未被拦: %s %s" % (d2, r2)
    # 两个提取模块必须都用同一个裁决点
    import lib_fsx as FX
    import lib_iso as ISOX
    src_f = ""
    with open(FX.__file__, encoding="utf-8") as fh:
        src_f = fh.read()
    src_i = ""
    with open(ISOX.__file__, encoding="utf-8") as fh:
        src_i = fh.read()
    if "lib_paths" not in src_f or "lib_paths" not in src_i:
        return False, "仍有模块没走 lib_paths 裁决点"
    return True, "裁决点：拒 %d 个危险名 + 最终路径断言 + 双模块同源" % len(must_reject)


def t_rule_budget_isolation():
    """规则预算必须按规则隔离，且措辞不能说「成环」。

    背景（真实缺陷）：max_calls 曾是**全局共享**计数器，前面的规则吃光
    预算后，后面的规则一条都跑不完就被截断。实测 kernel32.dll（2392 函数）
    上 20 条规则有 7 条以「步数超上限」收场，errors 措辞是「疑似规则成环」
    （把预算耗尽误报成规则有问题），而输出仍是 ok:true + 残缺 capabilities。
    这比慢更严重：用户会把残缺结论当完整结论。
    """
    import lib_rules as R
    rules = _mk_rule_objs_for_budget()
    # 关键：max_calls 要设成「第一条规则刚好用完、第二条还够用」的量。
    # 若预算是全局共享的，第二条会被连坐截断；按规则隔离时它能跑完。
    # （先前用 max_calls=1 每条规则都立刻超预算，两种实现表现相同 → 测不出连坐）
    feats = {"file": {"api": set(), "string": set()},
             "functions": {i: {"api": {"a|b"}, "string": set(),
                               "mnemonic": set(), "characteristic": set()}
                           for i in range(50)}}
    # 标定：二分找出「恰好能跑完 1 条规则」的预算。
    # 关键在于**只用 1 条规则**去标定，再用同一个预算跑 5 条：
    #   · 隔离实现 → 每条规则各自拿到这个预算，5 条全跑完，0 报错
    #   · 连坐实现 → 预算被全局共享，5 条共用，第 2 条起就超限
    one = _budget_for(rules[:1], feats)
    if one is None:
        return False, "连单条规则都跑不完，测试前提不成立"
    out = R.match_rules(rules, feats, max_calls=one)
    errs_list = out.get("errors") or []
    errs_txt = " ".join(errs_list)
    if "成环" in errs_txt:
        return False, "预算耗尽被误报成规则成环: %s" % errs_txt[:120]
    if errs_list:
        return False, ("预算是连坐的：预算 %d 足够跑完单条规则，"
                       "跑 %d 条却有 %d 条报错"
                       % (one, len(rules), len(errs_list)))
    return True, "预算按规则隔离（单条标定 %d 步，%d 条规则 0 报错）" % (one, len(rules))


def _budget_for(rules, feats, cap=2000000):
    """二分找出能跑完这批规则的最小 max_calls；跑不完返回 None。"""
    import lib_rules as R
    if R.match_rules(rules, feats, max_calls=cap).get("errors"):
        return None
    lo, hi = 1, cap
    while lo < hi:
        mid = (lo + hi) // 2
        if R.match_rules(rules, feats, max_calls=mid).get("errors"):
            lo = mid + 1
        else:
            hi = mid
    return lo


def _mk_rule_objs_for_budget():
    """用真实构造器造函数作用域规则（不走 __new__，保证测的是真实路径）。"""
    import lib_rules as R
    out = []
    for i in range(5):
        d = {
            "rule": {
                "meta": {"name": "budget_rule_%d" % i, "scope": "function"},
                "features": {"or": [{"api": "nope::x%d" % j}
                                    for j in range(30)]},
            }
        }
        out.append(R.Rule(d, source="selftest"))
    return out


def t_export_truncation_is_honest():
    """导出表截断必须诚实：给出真实总数 + truncated 标记。

    背景（真实缺陷）：解析层 lib_formats 把 exports 砍到 512、CLI 层再砍到
    200，两处都是**裸截断**，既没有总数也没有 truncated 标记。实测
    kernel32.dll 实际导出 1698 个、user32.dll 1050 个，而 AI 通过 CLI 只能
    看到 200 条 —— 会据此得出"这个 DLL 就导出 200 个函数"的错误结论。
    这属于「把不完整当完整」，比慢危险得多。
    附带修正：Mach-O 路径本来就有 export_count，PE 路径没有，两个格式
    的契约不一致 —— 现在统一。
    """
    import lib_formats as F
    real = None
    for cand in (r"C:\Windows\System32\kernel32.dll",
                 r"C:\Windows\System32\user32.dll"):
        if os.path.isfile(cand):
            real = cand
            break
    if real is None:
        return True, "跳过：本机无系统 PE 样本"
    with F.Reader(real) as r:
        det = F.parse_pe(r)
    total = det.get("export_count")
    if not isinstance(total, int):
        return False, "PE 解析层缺 export_count（下游无法知道真实总数）"
    if total > len(det.get("exports") or []) and not det.get("exports_truncated"):
        return False, "真实总数 %d > 返回 %d 却没有 truncated 标记" % (
            total, len(det.get("exports") or []))
    # CLI 层同样必须诚实
    code, dj, _raw = jrun([CLI, "imports", real, "--json"])
    if not isinstance(dj, dict):
        return False, "imports CLI 无 JSON 输出"
    if "export_count" not in dj:
        return False, "imports CLI 未透出 export_count"
    if dj.get("exports_truncated") and "exports_shown" not in dj:
        return False, "标了 truncated 却没说实际给了多少"
    return True, ("导出表诚实截断：真实 %d 个，返回 %d 个，标记齐全"
                  % (total, len(dj.get("exports") or [])))


def t_pe_export_ordinal_table_semantics():
    """PE ExportOrdinalTable 的值是 EAT **索引**，不是最终 ordinal。

    背景（真实缺陷，PE 规范违反）：旧实现拿 OrdTab 的值直接去查以
    `ordinal_base + i` 为键的 addr_by_ord，只要 ordinal_base != 0 就**全部落空**。
    实测 user32.dll：ord_base=1502 → 1050 个导出符号 rva 全为 None →
    1717 个函数只有 8 个被命名（0.5%）。而 kernel32 恰好 ord_base=1
    才对，所以这个 bug 长期没被发现 —— **典型的「幸存的样本掩盖了缺陷」**。
    """
    import lib_formats as F
    real = None
    for cand in (r"C:\Windows\System32\user32.dll",
                 r"C:\Windows\System32\kernel32.dll"):
        if os.path.isfile(cand):
            real = cand
            break
    if real is None:
        return True, "跳过：本机无系统 PE 样本"
    with F.Reader(real) as r:
        det = F.parse_pe(r)
    ex = det.get("export_syms") or []
    if not ex:
        return True, "跳过：该 PE 无导出表"
    with_rva = [e for e in ex if e.get("rva")]
    ratio = len(with_rva) / float(len(ex))
    # 只导出名不导出地址的 PE 是合法的（转发器/数据导出），但对系统 DLL
    # 来说 rva 缺失率过高一定是解析错了 —— 取一个保守阈值。
    if ratio < 0.9:
        return False, ("导出符号 rva 命中率仅 %.0f%%（%d/%d）—— "
                       "多半是 OrdinalTable 语义又搞错了"
                       % (ratio * 100, len(with_rva), len(ex)))
    # 抽查一条：ordinal 与 rva 必须都非零且 rva 落在文件范围内
    e0 = with_rva[0]
    if not e0.get("ordinal") or not e0.get("rva"):
        return False, "导出符号缺 ordinal 或 rva: %r" % (e0,)
    return True, "PE 导出 ordinal 语义正确：%d/%d 有 rva (%.0f%%)" % (
        len(with_rva), len(ex), ratio * 100)


def t_rule_regex_string_and_count_operator():
    """capa 风格正则字符串 + `N or more` 计数算子的求值契约。

    背景：capa 规则大量使用 `/pattern/i` 正则字符串与 `2 or more` 计数
    算子。正则如果退化成子串匹配，`/avghook(x|a)\\.dll/i` 这类规则要么
    永不命中要么乱命中；计数算子如果不解析，整条规则会被 YAML 层拒绝。
    本用例锁住三个语义边界：
      1) 正则带 i 标志忽略大小写；
      2) 字面路径 `/etc/passwd` **不能**被当成正则（尾段不是合法 flags）；
      3) `2 or more` 恰好按「至少 N 个子项命中」计数；
      4) 写坏的正则必须在**加载期**报错，不许静默失效。
    """
    import lib_rules as R

    def mk(name, features):
        return R.Rule({"rule": {"meta": {"name": name, "scope": "function"},
                                "features": features}}, "selftest")

    base = {"api": set(), "number": set(), "mnemonic": set(),
            "characteristic": set(), "tag": set(), "section": set(),
            "import": set(), "export": set(), "os": set(), "arch": set(),
            "format": set(), "function-name": set(), "string": set()}
    import copy
    f1 = copy.deepcopy(base); f2 = copy.deepcopy(base)
    # 字符串放**函数级**袋（f1）：函数级 string 判据看的是本函数的字符串，
    # 不是全文件池 —— 后者会把共现约束放松成「文件里有就算」。
    # （历史上这两串放文件级袋，依赖旧合并语义；语义收紧后用例跟着改，
    #   并用第 5 条分辨率断言把新语义锁死。）
    ff = copy.deepcopy(base)
    f1["string"] = {"C:\\Windows\\System32\\drivers\\sbiedll.dll",
                    "GET /etc/passwd HTTP/1.1"}
    f1["mnemonic"] = {"cmp"}; f1["number"] = {0xCC}
    f2["mnemonic"] = {"ret"}; f2["number"] = {1}
    feats = {"file": ff, "functions": {0x1000: f1, 0x2000: f2}}

    # 1) 正则 + i 标志：大小写混合也必须命中（且只在有该字符串的 f1 命中）
    r1 = mk("regex-ci", {"string": "/SBIEDLL\\.DLL/i"})
    out = R.match_rules([r1], feats)
    if not out["hits"]:
        return False, "正则字符串 /SBIEDLL\\.DLL/i 未命中（i 标志失效？）"
    locs1 = {h.get("location") for h in out["hits"]}
    # 5) 分辨率：f2 的袋里没有这两个字符串，不得搭便车命中 ——
    #    锁死「函数级 string 不查全文件池」的共现语义。
    if locs1 != {"0x1000"}:
        return False, "函数级 string 越权命中了无字符串的函数：%s" % locs1

    # 2) 字面路径不是正则：按子串匹配必须命中
    r2 = mk("literal-path", {"string": "/etc/passwd"})
    out = R.match_rules([r2], feats)
    if not out["hits"]:
        return False, "字面路径 /etc/passwd 被误当正则而丢失命中"

    # 3) 计数算子：fn1 有 cmp + 0xCC（2 个命中）该匹配；fn2 只有 1 个不该匹配
    r3 = mk("count-op", {"2 or more": [
        {"mnemonic": "cmp"}, {"number": 0xCC}, {"api": "nope::nothing"}]})
    out = R.match_rules([r3], feats)
    locs = {h.get("location") for h in out["hits"]}
    if "0x1000" not in locs:
        return False, "2 or more 在 2/3 命中时未匹配：%s" % locs
    if "0x2000" in locs:
        return False, "2 or more 在 1/3 命中时误匹配：%s" % locs

    # 4) 非法正则必须加载期报错（静默失效是最危险的失败模式）
    try:
        mk("bad-regex", {"string": "/[unclosed/i"})
    except R.RuleError as e:
        if "正则" not in str(e):
            return False, "非法正则报错但措辞没提正则：%s" % e
        return True, "正则/字面边界、2 or more 计数、非法正则加载期拦截 全部正确"
    return False, "非法正则 /[unclosed/i 竟然通过了加载期校验"


def t_imported_ruleset_integrity():
    """capa 翻译规则库必须整体可加载、无悬空 match 引用、数量不缩水。

    悬空引用（match 指向不存在的规则）的危险不在报错本身，而在
    「每次运行都报一次错」会淹没真警告，或规则永远不命中被当成
    「样本干净」。所以在加载器层面一次锁死。
    """
    import lib_rules as R
    import os as _os
    rules_dir = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)),
                              "..", "rules")
    t0 = time.time()
    rules, errs = R.load_rules(rules_dir)
    dt = time.time() - t0
    if errs:
        return False, "规则库加载错误 %d 条，例：%s" % (len(errs), errs[0])
    if len(rules) < 800:
        return False, "规则库缩水：%d 条（capa 翻译产物 873 + 自研 20，应 ≥800）" % len(rules)

    def refs(node, acc):
        if isinstance(node, list):
            for x in node:
                refs(x, acc)
        elif isinstance(node, dict):
            for k, v in node.items():
                if k == "match":
                    for nm in (v if isinstance(v, list) else [v]):
                        acc.add(str(nm))
                else:
                    refs(v, acc)

    names = {r.name for r in rules}
    dangling = []
    for r in rules:
        acc = set()
        refs(r.features, acc)
        for need in acc:
            if need not in names:
                dangling.append((r.name, need))
    if dangling:
        return False, "悬空 match 引用 %d 处，例：%s" % (len(dangling), dangling[:2])
    return True, ("规则库 %d 条全部可加载、无悬空引用（加载 %.1fs）"
                  % (len(rules), dt))


# ---------------------------------------------------------------- DEX 方法级接口地图


def _uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _dex_str_item(s: str) -> bytes:
    raw = s.encode("utf-8")   # 夹具串全 ASCII，MUTF-8 与 UTF-8 等价
    return _uleb(len(s)) + raw + b"\x00"


def mk_dexmap_dex() -> bytes:
    """全表 DEX 夹具：class_data + code_item + invoke + const-string + native 方法。

    覆盖 dexmap 的三条裁决线：
      - 调用面分类：init 里 2 个外部调用（Log->d / Api->call）+ 1 个内部调用
        （helper，本 DEX 定义的类）—— 内部调用绝不能进 api_surface；
      - 字符串溯源：const-string 的 URL 要归属到 init 方法；
      - JNI：nativeInit（native，无 code）↔ so 里 Java_* 符号的三向差集。
    """
    strings = [
        "Lcom/example/t;",           # 0 类描述符（与 APK manifest 组件名对齐）
        "V",                         # 1
        "init",                      # 2
        "Landroid/util/Log;",        # 3
        "d",                         # 4
        "Ljava/lang/String;",        # 5
        "I",                         # 6
        "https://api.example.com/x", # 7
        "Ldemo/Api;",                # 8
        "call",                      # 9
        "IL",                        # 10 shorty
        "nativeInit",                # 11
        "onCreate",                  # 12
        "helper",                    # 13
    ]
    (T_MAIN, T_VOID, T_LOG, T_STR, T_INT, T_API) = range(6)
    types = [0, 1, 3, 5, 6, 8]
    protos = [(1, T_VOID, 0), (10, T_INT, [T_STR, T_STR])]
    methods = [
        (T_MAIN, 0, 2),    # 0: t->init()V        （direct，有 code）
        (T_LOG, 1, 4),     # 1: Log->d(String,String)I  （外部）
        (T_API, 0, 9),     # 2: Api->call()V      （外部）
        (T_MAIN, 0, 11),   # 3: t->nativeInit()V  （virtual native）
        (T_MAIN, 0, 12),   # 4: t->onCreate()V    （direct，无 code）
        (T_MAIN, 0, 13),   # 5: t->helper()V      （direct，内部调用目标）
    ]

    hdr = 0x70
    str_ids_off = hdr
    type_ids_off = str_ids_off + 4 * len(strings)
    proto_ids_off = type_ids_off + 4 * len(types)
    method_ids_off = proto_ids_off + 12 * len(protos)   # field_cnt=0
    class_defs_off = method_ids_off + 8 * len(methods)
    cur = class_defs_off + 32

    tl_off = cur
    tl_bytes = struct.pack("<I", 2) + struct.pack("<HH", T_STR, T_STR)
    cur += len(tl_bytes)

    insns = [
        0x001A, 0x0007,             # const-string v0, "https://api.example.com/x"
        0x2071, 0x0001, 0x0000,     # invoke-static {v0,v0}, Log->d   （外部）
        0x0071, 0x0002, 0x0000,     # invoke-static {}, Api->call     （外部）
        0x1074, 0x0005, 0x0000,     # invoke-direct {v0}, t->helper   （内部）
        0x000E,                     # return-void
    ]
    code_off = cur
    code_item = (struct.pack("<HHHH", 3, 1, 2, 0) +
                 struct.pack("<II", 0, len(insns)) +
                 b"".join(struct.pack("<H", u) for u in insns))
    cur += len(code_item)

    # class_data：3 direct（diff 0 init 有 code / diff 4 onCreate / diff 1 helper）
    #             + 1 virtual（diff 3 nativeInit，native，code_off=0）
    cd_off = cur
    cd = (_uleb(0) + _uleb(0) + _uleb(3) + _uleb(1) +
          _uleb(0) + _uleb(0x10001) + _uleb(code_off) +   # init: public|ctor
          _uleb(4) + _uleb(0x1) + _uleb(0) +              # onCreate: public
          _uleb(1) + _uleb(0x2) + _uleb(0) +              # helper: private
          _uleb(3) + _uleb(0x101) + _uleb(0))             # nativeInit: public|native
    cur += len(cd)

    str_data = b"".join(_dex_str_item(s) for s in strings)
    sd_off = cur
    file_size = cur + len(str_data)

    out = bytearray(file_size)
    out[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", out, 32, file_size)
    struct.pack_into("<I", out, 36, 0x70)
    struct.pack_into("<I", out, 40, 0x12345678)
    struct.pack_into("<I", out, 56, len(strings))
    struct.pack_into("<I", out, 60, str_ids_off)
    struct.pack_into("<I", out, 64, len(types))
    struct.pack_into("<I", out, 68, type_ids_off)
    struct.pack_into("<I", out, 72, len(protos))
    struct.pack_into("<I", out, 76, proto_ids_off)
    struct.pack_into("<I", out, 80, 0)
    struct.pack_into("<I", out, 84, method_ids_off)    # field 表为空
    struct.pack_into("<I", out, 88, len(methods))
    struct.pack_into("<I", out, 92, method_ids_off)
    struct.pack_into("<I", out, 96, 1)
    struct.pack_into("<I", out, 100, class_defs_off)
    struct.pack_into("<I", out, 104, file_size - hdr)
    struct.pack_into("<I", out, 108, hdr)

    def put(off, blob):
        out[off:off + len(blob)] = blob

    off = sd_off
    for i, s in enumerate(strings):
        put(str_ids_off + 4 * i, struct.pack("<I", off))
        off += len(_dex_str_item(s))
    for i, t in enumerate(types):
        put(type_ids_off + 4 * i, struct.pack("<I", t))
    for i, (shorty, ret, params) in enumerate(protos):
        put(proto_ids_off + 12 * i,
            struct.pack("<III", shorty, ret, tl_off if params else 0))
    for i, (cidx, pidx, nidx) in enumerate(methods):
        put(method_ids_off + 8 * i, struct.pack("<HHI", cidx, pidx, nidx))
    put(class_defs_off, struct.pack("<IIIIIIII", T_MAIN, 0x1, 0xFFFFFFFF,
                                    0, 0xFFFFFFFF, 0, cd_off, 0))
    put(tl_off, tl_bytes)
    put(code_off, code_item)
    put(cd_off, cd)
    put(sd_off, str_data)
    return bytes(out)


def t_dexmap_call_surface():
    """dexmap：调用面分类 / URL 归属 / JNI 三向差集 / 预算截断诚实。

    分类裁决点反向保护：内部调用（helper，本 DEX 定义的类）绝不能混进
    api_surface —— 混了就是「调用面虚高」，比漏报更误导。
    """
    import lib_dexmap as DM
    p = w("dexmap_full.dex", mk_dexmap_dex())
    d = DM.map_dex(str(p))
    if not d.get("ok"):
        return False, "map_dex 失败: %s" % d.get("reason")
    t = d["totals"]
    if t["methods"] != 4 or t["methods_with_code"] != 1:
        return False, "方法计数不对: %s" % t
    if t["external_calls"] != 2 or t["internal_calls"] != 1:
        return False, "内外调用分类不对（内部混入 api_surface 即虚高）: %s" % t
    flat = [m["ref"] for e in d["api_surface"] for m in e["methods"]]
    if not any("Log;->d" in x for x in flat) or not any("Api;->call" in x for x in flat):
        return False, "外部调用面漏报: %s" % flat
    if any("helper" in x for x in flat):
        return False, "内部调用混进 api_surface（虚高）: %s" % flat
    if len(d["urls"]) != 1 or "api.example.com" not in d["urls"][0]["url"] \
            or d["urls"][0]["in_method"] != "Lcom/example/t;->init()V":
        return False, "URL 归属不对: %s" % d["urls"]
    jni = d["jni"]
    if jni["native_methods"] != ["Lcom/example/t;->nativeInit()V"]:
        return False, "native 方法清单不对: %s" % jni["native_methods"]
    if not jni["unmatched_native"] or \
            jni["unmatched_native"][0]["expected_symbol"] != "Java_com_example_t_nativeInit":
        return False, "JNI 期望符号算错: %s" % jni["unmatched_native"]
    # 反向：扫描预算截断必须如实标 partial，且不崩
    d2 = DM.map_dex(str(p), max_insns=2)
    codes = [m["code"] for c in d2.get("classes", []) for m in c["methods"]
             if m.get("code")]
    if not codes or not codes[0]["partial"] or codes[0]["reason"] != "insns 预算耗尽":
        return False, "预算截断未如实标注: %s" % codes
    if d2["totals"]["insns_scanned"] > 2:
        return False, "预算形同虚设: %s" % d2["totals"]
    return True, "调用面内外分类 + URL 归属 + JNI 差集 + 预算截断诚实"


def t_dexmap_apk_entry_and_jni():
    """dexmap（APK）：组件入口 × DEX 定义观测 + so 符号 matched/orphan 三向差集。"""
    import lib_dexmap as DM
    dex = mk_dexmap_dex()
    p = TMP / "dexmap_full.apk"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("AndroidManifest.xml", _mk_axml_manifest())
        zf.writestr("classes.dex", dex)
        zf.writestr("lib/arm64-v8a/liba.so",
                    b"\x7fELF" + b"\x00" * 8 + b"Java_com_example_t_nativeInit\x00")
        zf.writestr("lib/armeabi-v7a/libb.so",
                    b"\x7fELF" + b"\x00" * 8 + b"Java_com_zzz_Orphan\x00")
    d = DM.map_dex(str(p))
    if not d.get("ok"):
        return False, "APK map_dex 失败: %s" % d.get("reason")
    jni = d["jni"]
    if not jni["matched"] or jni["matched"][0]["symbol"] != "Java_com_example_t_nativeInit":
        return False, "so 命中没对上: %s" % jni["matched"]
    if jni["unmatched_native"]:
        return False, "对上了不该再报 unmatched: %s" % jni["unmatched_native"]
    if not any(o["symbol"] == "Java_com_zzz_Orphan" for o in jni["orphan_symbols"]):
        return False, "孤儿符号漏报: %s" % jni["orphan_symbols"]
    if jni.get("scan_method") != "symbol-string-scan":
        return False, "扫描方式未如实标注: %s" % jni.get("scan_method")
    eps = d["entry_points"]
    act = next((e for e in eps if e["type"] == "activity"), None)
    if not act:
        return False, "组件入口漏报: %s" % eps
    if act["name"] != "com.example.t" or not act["in_dex"]:
        return False, "组件 × DEX 定义观测不对: %s" % act
    if act["lifecycle_methods"] != ["onCreate"]:
        return False, "生命周期方法观测不对: %s" % act
    # 反向：垃圾文件拒收（不许 ok，不许崩）
    g = w("dexmap_garbage.bin", b"\x00\x01\x02\x03" * 16)
    d3 = DM.map_dex(str(g))
    if d3.get("ok"):
        return False, "垃圾文件被误判: %s" % d3
    return True, "APK 入口面 + JNI 三向差集 + 垃圾拒收"


def t_dexmap_cli_contract():
    """dexmap CLI：--json ok 契约 + 参数透传 + 非目标退出码。"""
    p = w("dexmap_full.dex", mk_dexmap_dex())
    code, d, raw = jrun([CLI, "dexmap", str(p)])
    if not isinstance(d, dict) or not d.get("ok"):
        return False, "CLI --json 无 ok:true (exit=%s) %s" % (code, raw)
    if "Traceback" in raw:
        return False, "CLI 漏出 Traceback"
    # 参数透传：--surface-only 不出逐类明细但 api_surface 必须在
    code2, d2, raw2 = jrun([CLI, "dexmap", str(p), "--surface-only"])
    if not d2 or "classes" in d2 or not d2.get("api_surface"):
        return False, "--surface-only 透传失败: %s" % raw2
    # 反向：垃圾目标退出码 3（目标不可读/不可解析），不是 0
    g = w("dexmap_garbage2.bin", b"garbage!")
    code3, d3, raw3 = jrun([CLI, "dexmap", str(g)])
    if code3 != 3 or (d3 and d3.get("ok")):
        return False, "垃圾目标退出码不对: exit=%s %s" % (code3, raw3)
    return True, "ok 契约 + --surface-only 透传 + 垃圾退出码 3"


# ---------------------------------------------------------------- IR / 结构化

class _Asm:
    """x86-64 微型汇编器（仅测试用）：rel8 回填，构造已知答案机器码。"""

    def __init__(self):
        self.buf = bytearray()
        self.labels = {}
        self.fixups = []

    def emit(self, b):
        self.buf += bytes(b)

    def label(self, name):
        self.labels[name] = len(self.buf)

    def jcc(self, op, lab):
        self.buf += bytes([op, 0])
        self.fixups.append((len(self.buf) - 1, lab))

    def jmp(self, lab):
        self.buf += bytes([0xEB, 0])
        self.fixups.append((len(self.buf) - 1, lab))

    def link(self):
        for off, lab in self.fixups:
            rel = self.labels[lab] - (off + 1)
            if not -128 <= rel <= 127:
                raise AssertionError("rel8 越界: %d" % rel)
            self.buf[off] = rel & 0xFF
        return bytes(self.buf)


def _ir_struct_of(code: bytes, base=0x1000):
    from lib_code import CodeIndex
    from lib_ir import structure_function
    idx = CodeIndex(code, base_vma=base, bits=64, arch="x86-64")
    offs = idx.linear_scan()
    return idx, structure_function(idx, offs, name="f", with_ir=True)


def t_ir_structure_known_answers():
    """
    结构识别已知答案闸门：if / do-while / while / self-loop / switch
    逐一对照手工构造的机器码，另含反向样本（直线代码不许报任何结构）。
    """
    bad = []

    def want(name, cond, detail):
        if not cond:
            bad.append("%s(%s)" % (name, detail))

    # if-then-else
    a = _Asm()
    a.emit(b"\x85\xff")                # test edi, edi
    a.jcc(0x74, "e")                   # jz else
    a.emit(b"\xb8\x01\x00\x00\x00")    # mov eax, 1
    a.jmp("j")
    a.label("e")
    a.emit(b"\xb8\x02\x00\x00\x00")    # mov eax, 2
    a.label("j")
    a.emit(b"\xc3")                    # ret
    st = _ir_struct_of(a.link())[1]
    want("if 数量", len(st["conditionals"]) == 1, str(len(st["conditionals"])))
    if st["conditionals"]:
        want("if 种类", st["conditionals"][0]["kind"] == "if-then-else",
             st["conditionals"][0]["kind"])
        want("if 条件", "==" in (st["conditionals"][0]["cond"] or {}).get("text", ""),
             str(st["conditionals"][0]["cond"]))
    want("if 无循环", not st["loops"], str(st["loops"]))
    want("if 无 switch", not st["switches"], str(st["switches"]))
    want("if 圈复杂度", st["cyclomatic"] == 2, str(st["cyclomatic"]))

    # 单块 do-while：dec ecx; jnz top（tail==header 但是条件回边）
    a = _Asm()
    a.emit(b"\xb9\x0a\x00\x00\x00")    # mov ecx, 10
    a.label("t")
    a.emit(b"\xff\xc9")                # dec ecx
    a.jcc(0x75, "t")                   # jnz t
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("单块循环数量", len(st["loops"]) == 1, str(len(st["loops"])))
    if st["loops"]:
        want("单块循环=do-while（不是 self-loop）",
             st["loops"][0]["type"] == "do-while", st["loops"][0]["type"])

    # 多块 do-while：body 块（sub+jmp）与条件块（test+jnz）分开
    a = _Asm()
    a.emit(b"\xb9\x0a\x00\x00\x00")    # mov ecx, 10
    a.label("b")
    a.emit(b"\x83\xe9\x01")            # sub ecx, 1
    a.jmp("ck")
    a.label("ck")
    a.emit(b"\x85\xc9")                # test ecx, ecx
    a.jcc(0x75, "b")                   # jnz b
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("多块循环数量", len(st["loops"]) == 1, str(len(st["loops"])))
    if st["loops"]:
        want("多块循环=do-while", st["loops"][0]["type"] == "do-while",
             st["loops"][0]["type"])

    # while：header 条件 + 无条件回跳
    a = _Asm()
    a.emit(b"\xb9\x0a\x00\x00\x00")    # mov ecx, 10
    a.label("t")
    a.emit(b"\x85\xc9")                # test ecx, ecx
    a.jcc(0x74, "d")                   # jz done
    a.emit(b"\xff\xc9")                # dec ecx
    a.jmp("t")
    a.label("d")
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("while 数量", len(st["loops"]) == 1, str(len(st["loops"])))
    if st["loops"]:
        want("while 类型", st["loops"][0]["type"] == "while",
             st["loops"][0]["type"])

    # self-loop：jmp $
    a = _Asm()
    a.label("s")
    a.jmp("s")
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("自旋数量", len(st["loops"]) == 1, str(len(st["loops"])))
    if st["loops"]:
        want("自旋=self-loop", st["loops"][0]["type"] == "self-loop",
             st["loops"][0]["type"])

    # switch：同寄存器比较链 3 case + default
    a = _Asm()
    a.emit(b"\x89\xf8")                # mov eax, edi
    a.emit(b"\x83\xf8\x01")            # cmp eax, 1
    a.jcc(0x74, "c1")
    a.emit(b"\x83\xf8\x02")            # cmp eax, 2
    a.jcc(0x74, "c2")
    a.emit(b"\x83\xf8\x03")            # cmp eax, 3
    a.jcc(0x74, "c3")
    a.jmp("df")
    for lab, imm in (("c1", 10), ("c2", 20), ("c3", 30)):
        a.label(lab)
        a.emit(b"\xb8" + bytes([imm, 0, 0, 0]))
        a.emit(b"\xc3")
    a.label("df")
    a.emit(b"\x31\xc0")                # xor eax, eax
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("switch 数量", len(st["switches"]) == 1,
         str([(s["kind"], s.get("case_count")) for s in st["switches"]]))
    if st["switches"]:
        s = st["switches"][0]
        want("switch 种类", s["kind"] == "compare-chain", s["kind"])
        want("switch 路数", s.get("case_count") == 3, str(s.get("case_count")))
        want("switch 寄存器", s.get("reg") == "eax", str(s.get("reg")))
        want("switch default", bool(s.get("default")), str(s.get("default")))
    want("比较链节点不再报 if", not st["conditionals"],
         str([(c["kind"], c["at"]) for c in st["conditionals"]]))

    # 反向：直线代码不许报任何结构
    a = _Asm()
    a.emit(b"\x89\xf8")                # mov eax, edi
    a.emit(b"\x83\xc0\x01")            # add eax, 1
    a.emit(b"\x0f\xaf\xc0")            # imul eax, eax
    a.emit(b"\xc3")
    st = _ir_struct_of(a.link())[1]
    want("直线无循环", not st["loops"], str(st["loops"]))
    want("直线无分支", not st["conditionals"], str(st["conditionals"]))
    want("直线无 switch", not st["switches"], str(st["switches"]))
    want("直线圈复杂度=1", st["cyclomatic"] == 1, str(st["cyclomatic"]))

    # 预算截断如实标注：max_blocks=2 喂 5+ 块的 switch 函数
    a = _Asm()
    a.emit(b"\x89\xf8")
    a.emit(b"\x83\xf8\x01")
    a.jcc(0x74, "c1")
    a.emit(b"\x83\xf8\x02")
    a.jcc(0x74, "c2")
    a.emit(b"\x83\xf8\x03")
    a.jcc(0x74, "c3")
    a.jmp("df")
    for lab, imm in (("c1", 10), ("c2", 20), ("c3", 30)):
        a.label(lab)
        a.emit(b"\xb8" + bytes([imm, 0, 0, 0]))
        a.emit(b"\xc3")
    a.label("df")
    a.emit(b"\x31\xc0")
    a.emit(b"\xc3")
    from lib_code import CodeIndex
    from lib_ir import structure_function
    idx = CodeIndex(a.link(), base_vma=0x1000, bits=64, arch="x86-64")
    st = structure_function(idx, idx.linear_scan(), name="f", max_blocks=2)
    want("块预算截断标 partial", st.get("partial") is True, str(st.get("partial")))
    want("块预算截断有说明", bool(st.get("notes")), str(st.get("notes")))

    if bad:
        return False, "未过项：" + "；".join(bad)
    return True, "if/do-while/while/self-loop/switch/直线反向/预算截断 全部符合已知答案"


def t_ir_lift_semantics():
    """lift_insn 语义归类：assign/load/store/cmp/branch/cond/ret + 垃圾不崩。"""
    from lib_x86 import Insn, K_CALL, K_CJMP, K_JMP, K_RET, K_OTHER
    from lib_ir import lift_insn
    bad = []

    def want(name, cond, detail):
        if not cond:
            bad.append("%s(%s)" % (name, detail))

    def mk(mnem, ops="", kind=K_OTHER, imm=None):
        i = Insn()
        i.mnem, i.ops, i.kind, i.imm = mnem, ops, kind, imm
        i.vma = 0x1000
        return i

    s = lift_insn(mk("mov", "eax, edi"))
    want("mov=assign", s["op"] == "assign", s["op"])
    want("mov dst", s["dst"] == "eax", str(s["dst"]))
    want("mov srcs", s["srcs"] == ["edi"], str(s["srcs"]))
    s = lift_insn(mk("mov", "eax, qword ptr [rbx]"))
    want("读内存=load", s["op"] == "load", s["op"])
    s = lift_insn(mk("mov", "qword ptr [rbx], eax"))
    want("写内存=store", s["op"] == "store", s["op"])
    s = lift_insn(mk("add", "eax, 1"))
    want("add=binop", s["op"] == "binop", s["op"])
    s = lift_insn(mk("cmp", "eax, 5"))
    want("cmp=cmp", s["op"] == "cmp", s["op"])
    s = lift_insn(mk("push", "rax"))
    want("push=stack", s["op"] == "stack", s["op"])
    s = lift_insn(mk("call", "0x401000", kind=K_CALL))
    want("call=call", s["op"] == "call", s["op"])
    s = lift_insn(mk("jz", "0x401000", kind=K_CJMP))
    want("jcc=cond", s["op"] == "cond", s["op"])
    s = lift_insn(mk("jmp", "0x401000", kind=K_JMP))
    want("jmp=branch", s["op"] == "branch", s["op"])
    s = lift_insn(mk("ret", "", kind=K_RET))
    want("ret=ret", s["op"] == "ret", s["op"])
    # 复杂形态如实标 approx：ARM 寄存器对（三操作数）/ 括号内逗号
    s = lift_insn(mk("ldp", "x0, x1, [sp, #16]"))
    want("寄存器对=load", s["op"] == "load", s["op"])
    want("寄存器对形态标 approx", s.get("approx") is True, str(s.get("approx")))
    s = lift_insn(mk("ldr", "x0, [sp, #-16]!"))
    want("括号内逗号标 approx", s.get("approx") is True, str(s.get("approx")))
    # 垃圾：空助记符/怪操作数一律不崩
    s = lift_insn(mk("", "qword ptr [rsp+8], rax, rbx"))
    want("垃圾不崩", isinstance(s, dict) and s.get("op"), str(s))
    s = lift_insn(Insn())
    want("空 Insn 不崩", isinstance(s, dict) and s.get("op") == "other", str(s))
    if bad:
        return False, "未过项：" + "；".join(bad)
    return True, "语义归类 + 垃圾输入如实降级"


def t_ir_arm_dispatch_and_failclosed():
    """
    架构分发闸门：ARM64 机器码必须走 ARM 解码器（不能被当 x86 解），
    不支持的架构必须 fail-closed 抛 UnsupportedArch。
    """
    import struct as _st
    from lib_code import CodeIndex
    from lib_ir import structure_function
    bad = []

    def want(name, cond, detail):
        if not cond:
            bad.append("%s(%s)" % (name, detail))

    def a64(x):
        return _st.pack("<I", x)

    # movz w0,#0 / add w0,w0,#1 / cmp w0,#10 / b.ne -8 / ret
    arm = (a64(0x52800000) + a64(0x11000400) + a64(0x7100281F)
           + a64(0x54000000 | ((((-8) >> 2) & 0x7FFFF) << 5) | 1)
           + a64(0xD65F03C0))
    idx = CodeIndex(arm, base_vma=0x2000, bits=64, arch="arm64")
    offs = idx.linear_scan()
    want("ARM64 解码 5 条", len(offs) == 5,
         str([idx.insn[o].mnem for o in offs]))
    st = structure_function(idx, offs, name="g")
    want("ARM64 循环数量", len(st["loops"]) == 1, str(st["loops"]))
    if st["loops"]:
        want("ARM64 循环类型", st["loops"][0]["type"] == "do-while",
             st["loops"][0]["type"])
        want("ARM64 条件推导（# 归一）",
             (st["loops"][0]["cond"] or {}).get("text") == "w0 != 10",
             str(st["loops"][0]["cond"]))
    # fail-closed：不支持的架构绝不拿 x86 解码器兜底
    try:
        CodeIndex(b"\x00", base_vma=0, bits=64, arch="mips")
        want("mips 必须抛 UnsupportedArch", False, "没抛")
    except Exception as e:
        want("mips 必须抛 UnsupportedArch",
             type(e).__name__ == "UnsupportedArch", type(e).__name__)
    if bad:
        return False, "未过项：" + "；".join(bad)
    return True, "ARM64 走 ARM 解码器 + 不支持架构 fail-closed"


def t_ir_cli_contract():
    """struct/ir CLI：--json ok 契约 + 预算诚实 + 垃圾目标退出码 3。"""
    a = _Asm()
    a.emit(b"\x85\xff")                # test edi, edi
    a.jcc(0x74, "e")
    a.emit(b"\xb8\x01\x00\x00\x00")
    a.jmp("j")
    a.label("e")
    a.emit(b"\xb8\x02\x00\x00\x00")
    a.label("j")
    a.emit(b"\xc3")
    p = w("ir_struct.bin", a.link())
    code, d, raw = jrun([CLI, "struct", str(p)])
    if not isinstance(d, dict) or not d.get("ok"):
        return False, "struct --json 无 ok:true (exit=%s) %s" % (code, raw)
    if "Traceback" in raw:
        return False, "struct 漏出 Traceback"
    fns = d.get("functions") or []
    if not fns:
        return False, "struct 没有函数输出"
    c0 = fns[0].get("conditionals") or []
    if not c0 or c0[0].get("kind") != "if-then-else":
        return False, "struct 端到端结构不对: %s" % (c0,)
    # ir 子命令：必须带 IR 明细
    code2, d2, raw2 = jrun([CLI, "ir", str(p)])
    if not (isinstance(d2, dict) and d2.get("ok")):
        return False, "ir --json 无 ok:true (exit=%s) %s" % (code2, raw2)
    ir0 = (d2.get("functions") or [{}])[0].get("ir") or []
    if not ir0 or "op" not in ir0[0]:
        return False, "ir 没有 IR 明细: %s" % raw2
    # 预算诚实：指令预算给死 → partial + truncated_note
    code3, d3, raw3 = jrun([CLI, "struct", str(p), "--max-insns", "2"])
    if not (isinstance(d3, dict) and d3.get("ok") and d3.get("partial")
            and d3.get("truncated_note")):
        return False, "预算截断不诚实: %s" % raw3
    # 反向：垃圾/不存在目标退出码 3，不是 0
    code4, d4, raw4 = jrun([CLI, "struct", str(TMP / "no_such_target.bin")])
    if code4 != 3 or (d4 and d4.get("ok")):
        return False, "不存在目标退出码不对: exit=%s %s" % (code4, raw4)
    return True, "ok 契约 + IR 明细 + 预算诚实 + 垃圾退出码 3"


def t_fundeep_chain_known_answers():
    """
    函数深挖已知答案闸门（核心层）：手工构造 A→{B,D}→C→E 调用链、
    D 与 B 同指令序列（同指纹），对照 _call_chain / _similar / _data_refs
    的已知答案。反向：unknown 地址如实标 unknown、深度不涨不许多报。
    """
    import struct as _p
    from types import SimpleNamespace
    from lib_code import CodeIndex, find_functions
    from lib_fundeep import _call_chain, _data_refs, _similar
    from lib_x86 import Insn, K_CALL
    bad = []

    def want(name, cond, detail):
        if not cond:
            bad.append("%s(%s)" % (name, detail))

    # 定长布局 base=0x1000：
    #   A@0  call B / call D / ret      （11B，入口）
    #   B@11 call C / ret               （6B）
    #   C@17 call E / ret               （6B）
    #   D@23 call C / ret               （6B，与 B 同 mnem 序列）
    #   E@29 ret                        （1B）
    def call_rel(target, call_off):
        return _p.pack("<i", target - (call_off + 5))

    code = (b"\xe8" + call_rel(11, 0) + b"\xe8" + call_rel(23, 5) + b"\xc3"
            + b"\xe8" + call_rel(17, 11) + b"\xc3"
            + b"\xe8" + call_rel(29, 17) + b"\xc3"
            + b"\xe8" + call_rel(17, 23) + b"\xc3"
            + b"\xc3")
    idx = CodeIndex(code, base_vma=0x1000, bits=64, arch="x86-64")
    funcs = find_functions(idx, seeds=[0x1000], stats={})
    by_vma = {f["start_vma"]: f for f in funcs}
    want("识别 5 个函数", len(funcs) == 5, "%d: %s" % (
        len(funcs), [hex(f["start_vma"]) for f in funcs]))
    fA = by_vma.get(0x1000)
    want("A 存在", fA is not None, str(sorted(by_vma)))
    if fA is None:
        return False, "; ".join(bad)
    want("A 调 B/D", sorted(hex(c) for c in fA["calls"])
         == ["0x100b", "0x1017"], str([hex(c) for c in fA["calls"]]))

    # 调用链深度语义：depth=1 只见 B/D；depth=2 加 C；depth=3 加 E
    n1, t1, _ = _call_chain(by_vma, {}, {}, fA["calls"], 1)
    n2, t2, _ = _call_chain(by_vma, {}, {}, fA["calls"], 2)
    n3, t3, _ = _call_chain(by_vma, {}, {}, fA["calls"], 3)
    want("depth=1 两节点", len(n1) == 2 and not t1,
         "%d %s" % (len(n1), [n["addr"] for n in n1]))
    want("depth=2 三节点", len(n2) == 3 and not t2,
         "%d %s" % (len(n2), [n["addr"] for n in n2]))
    want("depth=3 四节点含 E", len(n3) == 4
         and any(n["addr"] == "0x101d" for n in n3) and not t3,
         "%d %s" % (len(n3), [n["addr"] for n in n3]))
    want("节点 kind=internal", all(n["kind"] == "internal" for n in n3),
         str([n["kind"] for n in n3]))

    # 反向：未知地址如实标 unknown（不编造名字）
    nu, _, _ = _call_chain(by_vma, {}, {}, [0x9999], 1)
    want("unknown 如实标注", nu and nu[0]["kind"] == "unknown"
         and nu[0]["name"] is None, str(nu))
    # 反向：import 命中 IAT 标 import
    ni, _, _ = _call_chain(by_vma, {0x2000: "user32!MessageBoxW"}, {},
                           [0x2000], 1)
    want("import 如实标注", ni and ni[0]["kind"] == "import"
         and ni[0]["name"] == "user32!MessageBoxW", str(ni))

    # 相似函数：D 与 B 同指纹 → identical
    sim = _similar(by_vma[0x100B], funcs)
    want("相似报出 D", any(s["addr"] == "0x1017" for s in sim), str(sim))
    d_hit = [s for s in sim if s["addr"] == "0x1017"]
    want("D 判定 identical", d_hit and d_hit[0]["verdict"] == "identical",
         str(d_hit))
    want("相似不含自身", all(s["addr"] != "0x100b" for s in sim), str(sim))

    # 数据引用：大常量 / 字符串 / 导入各按精确命中归集
    i_imm, i_str, i_api = Insn(), Insn(), Insn()
    i_imm.imm = 0x4141414141414141
    i_str.mem_ref = 0x5000
    i_api.kind = K_CALL
    i_api.target = 0x6000
    fx = SimpleNamespace(insn={0: i_imm, 1: i_str, 2: i_api})
    refs = _data_refs(fx, {"_offs": [0, 1, 2]}, {0x5000: "hello"},
                      {0x6000: "user32!MessageBoxW"}, {})
    want("大常量归集", any(c["value"] == "0x4141414141414141"
                          for c in refs["constants"]), str(refs))
    want("字符串归集", any(s["text"] == "hello" for s in refs["strings"]),
         str(refs))
    want("导入归集", any(s["api"] == "user32!MessageBoxW"
                         for s in refs["imports"]), str(refs))
    # 反向：命中字符串/导入表的地址不再重复算大常量
    i_dup = Insn()
    i_dup.imm = 0x5000
    refs2 = _data_refs(SimpleNamespace(insn={0: i_dup}), {"_offs": [0]},
                       {0x5000: "hello"}, {}, {})
    want("已有归属不重复报常量", not refs2["constants"], str(refs2))
    if bad:
        return False, "; ".join(bad[:6])
    return True, "调用链深度 1/2/3 对照 + 相似 identical + 数据引用正反向"


def t_fundeep_cli_contract():
    """
    fundeep 入口层闸门：带调用图的 PE 端到端（字段齐全 + callees 分类）、
    地址不存在 ok:false + 候选（不猜）、预算截断诚实、CLI ok 契约
    （文件不存在退出 3、地址不存在退出 4）。
    """
    import struct as _p
    from lib_fundeep import deep_function

    def call_rel(target, call_off):
        return _p.pack("<i", target - (call_off + 5))

    code = (b"\xe8" + call_rel(11, 0) + b"\xe8" + call_rel(23, 5) + b"\xc3"
            + b"\xe8" + call_rel(17, 11) + b"\xc3"
            + b"\xe8" + call_rel(29, 17) + b"\xc3"
            + b"\xe8" + call_rel(17, 23) + b"\xc3"
            + b"\xc3")
    src = mk_pe64().read_bytes()
    buf = bytearray(src)
    buf[0x200:0x200 + len(code)] = code          # .text 换成调用图
    pe = w("sample_pe64_fundeep.exe", bytes(buf))

    bad = []

    def want(name, cond, detail):
        if not cond:
            bad.append("%s(%s)" % (name, detail))

    d = deep_function(str(pe), "140001000", depth=3, with_ir=True)
    want("ok", d.get("ok") is True, str(d)[:200])
    want("target.addr", (d.get("target") or {}).get("addr") == "0x140001000",
         str(d.get("target")))
    want("structure 字段", isinstance((d.get("structure") or {}).get("loops"),
                                      list), str(d.get("structure"))[:120])
    want("ir 明细", bool(d.get("ir")), str(len(d.get("ir") or [])))
    cal = (d.get("calls") or {}).get("callees") or []
    want("callees 两个 internal", len(cal) == 2
         and all(c["kind"] == "internal" for c in cal), str(cal))
    want("chain 深度 3 四节点", len((d.get("calls") or {}).get("chain") or [])
         == 4, str((d.get("calls") or {}).get("chain")))
    want("hints 多条且带 cmd", len(d.get("hints") or []) >= 2
         and all(h.get("cmd") for h in d["hints"]), str(d.get("hints"))[:200])

    # 反向：地址不存在 → ok:false + 候选，绝不猜
    d2 = deep_function(str(pe), "1")
    want("垃圾地址 ok:false", d2.get("ok") is False, str(d2)[:120])
    want("垃圾地址给候选", "候选" in str(d2.get("hint") or ""),
         str(d2.get("hint")))

    # 预算诚实：max_functions=1 → 种子被跳过如实标注
    d3 = deep_function(str(pe), "140001000", max_functions=1)
    want("预算截断 partial", d3.get("partial") is True, str(d3.get("partial")))
    want("预算截断有说明", bool(d3.get("truncated_note")),
         str(d3.get("truncated_note")))

    # CLI 契约：ok 字段必有；文件不存在退出 3；地址不存在退出 4
    code_rc, obj, raw = jrun([CLI, "fundeep", str(pe), "140001000"])
    want("CLI ok 契约", code_rc == 0 and (obj or {}).get("ok") is True,
         "%s %s" % (code_rc, raw[:120]))
    code_rc2, obj2, raw2 = jrun([CLI, "fundeep", str(pe), "1"])
    want("CLI 地址不存在 rc=4", code_rc2 == 4 and (obj2 or {}).get("ok") is False,
         "%s %s" % (code_rc2, raw2[:120]))
    code_rc3, _, raw3 = jrun([CLI, "fundeep", "no_such_file_xyz.bin", "140001000"])
    want("CLI 文件不存在 rc=3", code_rc3 == 3, "%s %s" % (code_rc3, raw3[:120]))
    if bad:
        return False, "; ".join(bad[:6])
    return True, "入口端到端 + 候选不猜 + 预算诚实 + CLI 退出码 3/4"


def main():
    ap = argparse.ArgumentParser(description="逆向工具箱自检")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    ap.add_argument("--only", help="只跑名字包含该关键字的用例")
    args = ap.parse_args()

    TMP.mkdir(parents=True, exist_ok=True)
    print(f"\n逆向工具箱自检 · Python {sys.version.split()[0]}")
    print(f"临时目录：{TMP}\n")

    cases = [
        ("PE 合成样本解析", t_pe_synthetic),
        ("ELF 合成样本解析(checksec)", t_elf_synthetic),
        ("Mach-O 合成样本解析", t_macho_synthetic),
        ("APK 结构与加固识别", t_apk_synthetic),
        ("JAR 与 Main-Class 抽取", t_jar_synthetic),
        ("DEX 字符串池解析", t_dex_synthetic),
        ("pyc 版本识别（本机实测）", t_pyc_real),
        ("WASM 导出表解析", t_wasm_synthetic),
        ("SQLite schema 抽取", t_sqlite_synthetic),
        ("0xCAFEBABE 歧义消解", t_class_ambiguity),
        ("固件头识别与路由", t_firmware_synthetic),
        ("字符串偏移与分类", t_strings_offsets),
        ("中文 UTF-16LE（可选编码）", t_strings_cjk),
        ("跨块字符串完整性", t_strings_chunk_boundary),
        ("文件雕刻（清单）", t_carve),
        ("文件雕刻（落盘）", t_carve_extract),
        ("差分分析", t_diff),
        ("实机：系统 PE 文件", t_real_pe),
        ("实机：系统 pyc 文件", t_real_pyc),
        ("实机：.NET 程序集（防误判）", t_real_dotnet),
        ("x86-64 指令向量", t_x86_decode_vectors),
        ("ARM64 指令向量", t_arm64_decode_vectors),
        ("x86 内存操作数地址 mem_ref", t_x86_mem_ref),
        ("线性扫描健壮性", t_disasm_linear_robust),
        ("实机：反汇编真实 PE", t_disasm_real_pe),
        ("实机：函数识别", t_funcs_real_pe),
        ("实机：控制流图 CFG", t_cfg_real_pe),
        ("实机：交叉引用 XREF", t_xref_real_pe),
        ("实机：函数级自比对", t_sim_self),
        ("实机：IAT/延迟导入解析", t_iat_resolution),
        ("实机：函数语义摘要", t_semantics_real_pe),
        ("库函数/密码学常量识别", t_libscan_consts),
        ("空文件", t_empty_file),
        ("截断 PE", t_truncated_pe),
        ("位翻转模糊测试×30", t_fuzz_mutations),
        ("垃圾输入×18 组合", t_random_garbage),
        ("退出码约定", t_exit_codes),
        ("性能：100MB 流式扫描", t_perf_big_file),
        ("性能：triage 真实 PE", t_perf_triage_real),
        ("报告生成", t_report),
        ("工具链探测", t_doctor),
        ("全格式分析计划", t_plan_all_formats),
        ("加速层（复用/比对/符号/AI）", t_accel_layer),
        ("工具表完整性", t_tools_table_integrity),
        ("--json ok 字段契约", t_json_ok_contract),
        ("--help 覆盖全部子命令", t_cli_help_covers_all_subcommands),
        ("report 默认输出不污染 cwd", t_report_default_out_not_cwd),
        ("零第三方依赖", t_no_third_party),
        ("能力规则：库加载", t_rules_load),
        ("能力规则：YAML 子集解析器", t_rules_yaml_parser),
        ("能力规则：API 名归一化", t_rules_api_norm),
        ("能力规则：特征字段形态", t_rules_feature_fields),
        ("能力规则：实机端到端匹配", t_rules_match_real_pe),
        ("能力规则：CRT 误报守卫", t_rules_false_positive_guard),
        ("能力规则：CLI capability 契约", t_rules_cli_capability),
        ("能力规则：无死 characteristic", t_rules_no_dead_characteristic),
        ("能力规则：match_rules 参数校验", t_rules_match_rules_arg_validation),
        ("CLI 鲁棒性：畸形目标不崩", t_cli_robustness),
        ("符号：四方言 demangle", t_names_demangle_all_dialects),
        ("符号：Go pclntab 合成解析", t_names_go_pclntab_synthetic),
        ("符号：CLI symbols 契约", t_names_cli_symbols_contract),
        ("混淆串：栈字符串恢复", t_obfstr_stack_strings),
        ("混淆串：XOR 解密循环", t_obfstr_xor_loop),
        ("混淆串：CLI obfstr 契约", t_obfstr_cli_contract),
        ("编排：目录与子命令一致", t_agent_catalog_subcommand_consistency),
        ("编排：意图检索准确率", t_agent_retrieval_accuracy),
        ("编排：无命中不退化全表", t_agent_recommend_fail_closed),
        ("编排：错误分类与重试语义", t_agent_error_classification),
        ("编排：摘要层真的压小", t_agent_summary_shrinks),
        ("编排：case 存取与过期拒绝", t_agent_case_roundtrip_and_staleness),
        ("编排：case 目录穿越防护", t_agent_case_path_traversal_guard),
        ("编排：flow 批次与依赖", t_agent_flow_ordering),
        ("编排：toolgraph 先验与学习", t_agent_toolgraph_prior_and_learned),
        ("编排：5 命令 CLI 契约", t_agent_cli_contracts),
        ("稳定性：YAML 资源上限", t_yaml_resource_guards),
        ("稳定性：工具目录结构不变量", t_catalog_shape_invariant),
        ("稳定性：不吞异常（string_vma_map）", t_string_vma_map_no_swallow),
        ("稳定性：不支持架构明确报错", t_unsupported_arch_fails_closed),
        ("稳定性：case 索引形状容错", t_case_index_shape_tolerance),
        ("稳定性：journal 有界读取", t_case_journal_bounded_read),
        ("稳定性：规则特征树深度守卫", t_rules_feature_depth_guard),
        ("稳定性：差分比对截断如实标注", t_diff_partial_flag),
        ("稳定性：AXML 截断窗口不伪装成空", t_axml_truncated_window_reports),
        ("安装：运行时路径合规", t_install_paths_in_spec),
        ("安装：workbuddy 不复制到技能上级", t_install_workbuddy_no_selfcopy),
        ("安装：验证器能识别坏安装", t_install_verify_detects_broken),
        ("安装：复制可用且裁剪开发产物", t_install_copy_slims_and_runs),
        ("安装：不覆盖用户已有技能", t_install_no_clobber),
        ("导入表：解析失败不报 ok:true", t_imports_ok_false_on_parse_error),
        ("能力识别：无函数索引必须告警", t_capability_warns_without_function_index),
        ("熵：采样分支真的采样", t_entropy_sampled_really_samples),
        ("符号：pclntab 截断不伪装成非 Go", t_names_go_pclntab_scan_truncated_reports),
        ("交叉引用：unresolved_calls 不是函数数", t_xrefs_unresolved_calls_counted),
        ("混淆串：VMA 到文件偏移换算", t_obfstr_vma2off_translates_vma),
        ("语义：_as_vma_int 十进制分支", t_semantics_as_vma_int_decimal),
        ("能力规则：bytes 叶子必须报错", t_rules_bytes_leaf_reported),
        ("能力规则：辅助规则不进结论", t_rules_lib_isolated),
        ("能力规则：instruction 同指令共现", t_rules_instruction_scope_cooccurrence),
        ("能力规则：bytes 块流跨指令", t_rules_bytes_block_stream),
        ("函数识别：截断与丢弃种子留痕", t_code_truncation_reported),
        ("证据：内容哈希 ID 确定性", t_evidence_content_hash_deterministic),
        ("证据：冻结后不可改写", t_evidence_immutable),
        ("证据：limitations 必填", t_evidence_limitations_required),
        ("证据：非法记录一律拒收", t_evidence_validation_rejects_bad),
        ("证据：同源去重与强度下限", t_evidence_adjudicate_dedup_floor),
        ("证据：已确认门禁", t_evidence_can_support_confirmed_guard),
        ("未知项：幂等与登记非观测", t_unknown_idempotent_and_mutation_evidence),
        ("未知项：路由与落盘", t_unknown_route_and_persist),
        ("证据：provider 探测不崩", t_evidence_provider_probe_no_crash),
        ("证据：CLI 契约与证据链", t_evidence_cli_contract),
        ("契约：错误契约与入参校验", t_contracts_error_contract),
        ("契约：provider 确定性选择", t_contracts_provider_select),
        ("契约：缺失覆盖守卫 + 阶段 fail-closed", t_contracts_absent_and_stage),
        ("检查器：布局缓解 + 优雅降级", t_inspect_layout_mitigations),
        ("检查器：Mach-O 架构 + plist", t_inspect_archs_and_plist),
        ("检查器：plist 文档与 JSON 契约", t_plist_document_contract),
        ("检查器：plist 限读边界", t_plist_read_limit),
        ("检查器：EVM selector + demangle", t_inspect_evm_and_demangle),
        ("检查器：.NET 非托管如实降级", t_inspect_dotnet_graceful),
        ("bundle：往返 + 篡改拒收", t_bundle_export_import_tamper),
        ("bundle：快照精确命中", t_bundle_snapshot_exact_match),
        ("未知项：修订链 + 乐观并发", t_unknown_revision_and_concurrency),
        ("新子命令 CLI ok 契约", t_new_cli_contracts),
        ("检查器：archs 拒收非 Mach-O（反向）", t_archs_rejects_non_macho),
        ("检查器：demangle Rust 路由与哈希剥离", t_demangle_rust_routing),
        ("检查器：peres 计数/截断/参数透传", t_peres_count_truncation_and_flag),
        ("未知项：record 默认值与缺参守卫", t_unknowns_record_defaults_and_guards),
        ("APK manifest 语义与导出双路", t_apk_manifest_semantics),
        ("dexmap：调用面分类/URL/JNI/预算诚实", t_dexmap_call_surface),
        ("dexmap：APK 入口面与 so 三向差集", t_dexmap_apk_entry_and_jni),
        ("dexmap：CLI ok 契约与参数透传", t_dexmap_cli_contract),
        ("IPA plist 语义与框架清单", t_ipa_bundle_semantics),
        ("ISO9660 清单与提取回环", t_iso9660_roundtrip),
        ("接口/端口/网络地址全覆盖+反向", t_netio_guards_and_coverage),
        ("fsx 扫描提取回环与诚实降级", t_fsx_scan_extract_honesty),
        ("replica 复刻回环与篡改检出", t_replica_roundtrip_and_tamper),
        ("提取路径安全裁决点（穿越反向用例）", t_path_traversal_gate),
        ("规则预算按规则隔离（不误报成环）", t_rule_budget_isolation),
        ("导出表截断诚实（真实总数+truncated）", t_export_truncation_is_honest),
        ("PE 导出 ordinal 表语义（rva 命中率）", t_pe_export_ordinal_table_semantics),
        ("capa 正则字符串与计数算子契约", t_rule_regex_string_and_count_operator),
        ("capa 翻译规则库完整性（无悬空引用）", t_imported_ruleset_integrity),
        ("IR：结构识别已知答案+反向+预算", t_ir_structure_known_answers),
        ("IR：lift_insn 语义归类与垃圾降级", t_ir_lift_semantics),
        ("IR：ARM 解码分发 + 架构 fail-closed", t_ir_arm_dispatch_and_failclosed),
        ("IR：struct/ir CLI 契约与预算诚实", t_ir_cli_contract),
        ("fundeep：调用链/相似函数/数据引用已知答案", t_fundeep_chain_known_answers),
        ("fundeep：入口端到端 + CLI 契约与预算诚实", t_fundeep_cli_contract),
    ]

    t0 = time.time()
    selected = [(n, f) for n, f in cases
                if not args.only or args.only in n]
    if args.only and not selected:
        # 【不要静默通过】一个用例都没匹配上时，旧行为是打印 "通过 0/0" 并
        # 返回 0 —— 在 CI 里等于一道永不拦截的门。这里必须明确报错。
        print(f"[错误] --only {args.only!r} 没有匹配到任何用例；"
              f"共 {len(cases)} 个用例，未执行任何检查", file=sys.stderr)
        prefixes = []
        for n, _ in cases:
            p = n.split("：")[0]
            if p not in prefixes:
                prefixes.append(p)
        print("可用的用例名前缀（示例）：" + "、".join(prefixes[:12]),
              file=sys.stderr)
        return 2
    for name, fn in selected:
        case(name, fn)

    total = len(RESULTS)
    # 跳过有两种来源：① 用例返回 SKIP 标记（环境不具备，如装到运行时后
    # 不再分发 _dev/）；② 用例自己返回 detail 以「跳过」开头（找不到
    # 本机样本）。两者都必须**显式计入 skipped 并从 passed 里剔除** ——
    # 否则会出现"通过 4/4 跳过 4"这种自相矛盾的输出，且跳过会被
    # 误当成通过（假绿）。
    skipped = sum(1 for r in RESULTS
                  if r.get("skipped") or r["detail"].startswith("跳过"))
    passed = sum(1 for r in RESULTS
                 if r["ok"] and not r.get("skipped")
                 and not r["detail"].startswith("跳过"))
    failed = [r for r in RESULTS
              if not r["ok"] and not r.get("skipped")
              and not r["detail"].startswith("跳过")]
    dur = round(time.time() - t0, 2)

    print(f"\n{'=' * 64}")
    print(f"通过 {passed}/{total}　跳过 {skipped}　失败 {len(failed)}　总耗时 {dur}s")
    if failed:
        print("\n失败用例：")
        for r in failed:
            print(f"  ✗ {r['case']}\n    {r['detail']}")
    print(f"{'=' * 64}")

    if args.json:
        print(json.dumps({"total": total, "passed": passed, "skipped": skipped,
                          "failed": len(failed), "seconds": dur,
                          "results": RESULTS}, ensure_ascii=False, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
