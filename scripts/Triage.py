#!/usr/bin/env python3
"""
mimic / triage.py

Static, read-only fingerprint of a software file or folder.
Python standard library only. It NEVER executes the target.

    python3 triage.py <file-or-folder> [--json] [--max-mb 64]

What it reports: real file type (by content, not extension), framework /
runtime, entry facts, native libs, Android permissions, network hosts,
installer/packer hints, hardcoded-secret FINDINGS (type + location only,
the value is never printed), which analysis tools exist on this machine,
and a suggested next route.
"""
import argparse
import collections
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from urllib.parse import urlparse

TOOLS = ["apktool", "jadx", "aapt2", "aapt", "adb", "java", "node", "npm",
         "python3", "git", "7z", "unzip", "strings", "file", "binwalk",
         "innoextract", "msiextract", "ilspycmd", "monodis", "ghidra",
         "r2", "objdump", "readelf"]

ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
U16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&*+,;=%\-]{4,200}")
PERM_RE = re.compile(r"[A-Za-z0-9_.]+\.permission\.[A-Z0-9_]+")

SECRETS = {
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "aws_access_key_id": re.compile(r"AKIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    "github_fine_grained_token": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "anthropic_api_key": re.compile(r"(?<![A-Za-z0-9_\-])sk-ant-[A-Za-z0-9_\-]{20,}"),
    "openai_api_key": re.compile(
        r"(?<![A-Za-z0-9_\-])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    "stripe_live_key": re.compile(r"sk_live_[0-9A-Za-z]{16,}"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
}

NOISE_HOSTS = ("schemas.android.com", "w3.org", "apache.org", "xmlpull.org",
               "schemas.microsoft.com", "ns.adobe.com", "example.com",
               "schema.org", "localhost", "purl.org", "openxmlformats.org")

SIGS = {
    b"Nullsoft Install System": "NSIS installer",
    b"Inno Setup": "Inno Setup installer",
    b"InstallShield": "InstallShield installer",
    b"WixBundle": "WiX bundle installer",
    b"UPX!": "UPX packed",
    b"PyInstaller": "PyInstaller bundle",
    b"MEIPASS": "PyInstaller bundle",
    b"py2exe": "py2exe bundle",
    b"app.asar": "Electron (asar)",
    b"Themida": "Themida protector",
    b"VMProtect": "VMProtect protector",
    b"Go build ID": "Go binary",
    b"/rustc/": "Rust binary",
}

FRAMEWORKS = [
    ("Flutter", ["libflutter.so", "flutter_assets/"]),
    ("React Native", ["index.android.bundle", "libreactnativejni.so", "libhermes.so"]),
    ("Unity", ["libunity.so", "assets/bin/Data/"]),
    ("Xamarin / .NET MAUI", ["libmonodroid.so", "libmonosgen-2.0.so", "assemblies/"]),
    ("Cordova", ["cordova.js", "assets/www/"]),
    ("Capacitor", ["capacitor.config.json", "capacitor.plugins.json"]),
    ("Godot", ["libgodot_android.so"]),
    ("Cocos2d", ["libcocos2d", "libcocos"]),
    ("Jetpack Compose", ["androidx/compose/", "META-INF/androidx.compose."]),
    ("Kotlin", ["kotlin/", "kotlin-tooling-metadata.json"]),
    ("Electron", ["resources/app.asar"]),
]

# Commercial app hardening (packers). We only DETECT these. We never bypass them.
HARDENING = ["libjiagu", "libDexHelper", "libsecexe", "libprotectClass", "libshella",
             "libegis", "libmobisec", "libijiami", "libnqshield", "libbaiduprotect",
             "libapp-protect", "libdexjni", "libtup"]

PE_DLL_HINTS = {
    "mscoree.dll": ".NET (managed)", "qt5core.dll": "Qt5", "qt6core.dll": "Qt6",
    "wxmsw": "wxWidgets", "python3": "embedded Python", "jvm.dll": "Java (JVM)",
    "libcef.dll": "Chromium Embedded (CEF)", "unityplayer.dll": "Unity",
    "sdl2.dll": "SDL2", "d3d11.dll": "Direct3D 11", "d3d12.dll": "Direct3D 12",
    "vulkan-1.dll": "Vulkan", "winhttp.dll": "WinHTTP (network)",
    "wininet.dll": "WinINet (network)", "ws2_32.dll": "Winsock (network)",
    "libgcc": "MinGW build", "vcruntime": "MSVC runtime",
}

ELF_MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 243: "RISC-V"}
ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE"}
MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                b"\xcf\xfa\xed\xfe"}
HERMES_MAGIC = bytes.fromhex("c61fbc03c1031919")


# ----------------------------------------------------------------- helpers
def probe_tools():
    return {n: bool(shutil.which(n)) for n in TOOLS}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(data).values())


def text_strings(blob):
    out = [m.group().decode("ascii", "ignore") for m in ASCII_RE.finditer(blob)]
    out += [m.group().decode("utf-16le", "ignore") for m in U16_RE.finditer(blob)]
    return out


class Harvest:
    """Collects hosts, secret FINDINGS (never values), permissions, signatures."""

    def __init__(self):
        self.hosts = collections.Counter()
        self.secrets = collections.Counter()
        self.perms = set()
        self.sigs = set()

    def feed(self, label, blob, want_perms=False):
        text = "\n".join(text_strings(blob))
        for url in URL_RE.findall(text):
            try:
                host = urlparse(url).hostname
            except ValueError:
                continue
            if host and "." in host and not host.endswith(NOISE_HOSTS):
                self.hosts[host] += 1
        for kind, rx in SECRETS.items():
            n = len(rx.findall(text))
            if n:
                self.secrets[(kind, label)] += n
        if want_perms:
            self.perms.update(PERM_RE.findall(text))
        for sig, name in SIGS.items():
            if sig in blob:
                self.sigs.add(name)

    def export(self):
        return {
            "hosts": self.hosts.most_common(25),
            "secret_findings": [
                {"kind": k, "where": w, "count": c, "value": "REDACTED"}
                for (k, w), c in sorted(self.secrets.items())
            ],
            "permissions": sorted(self.perms),
            "signatures": sorted(self.sigs),
        }


# ----------------------------------------------------------------- zip family
SCAN_EXT = (".dex", ".arsc", ".pb", ".xml", ".js", ".mjs", ".json", ".html", ".htm",
            ".txt", ".properties", ".config", ".plist")
MAX_INNER_APKS = 40
MAX_INNER_BYTES = 2 * 1024 ** 3
MAX_DIR_FILE = 4 * 1024 * 1024


def aab_path(name):
    """base/dex/classes.dex -> classes.dex, so AAB modules read like an APK."""
    top, sep, rest = name.partition("/")
    if not sep or top in ("META-INF", "BUNDLE-METADATA"):
        return name
    if rest == "manifest/AndroidManifest.xml":
        return "AndroidManifest.xml"
    for prefix in ("dex/", "root/"):
        if rest.startswith(prefix):
            return rest[len(prefix):]
    return rest


def new_android_facts():
    return {"dex_files": 0, "native_abis": set(), "native_libs": set(), "layouts": 0,
            "drawables": 0, "asset_files": 0, "signed": False, "il2cpp": False}


def android_facts(names, acc):
    so = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    acc["dex_files"] += sum(1 for n in names if re.fullmatch(r"classes\d*\.dex", n))
    acc["native_abis"].update(n.split("/")[1] for n in so if n.count("/") >= 2)
    acc["native_libs"].update(os.path.basename(n) for n in so)
    acc["layouts"] += sum(1 for n in names if n.startswith("res/layout"))
    acc["drawables"] += sum(1 for n in names if n.startswith(("res/drawable", "res/mipmap")))
    acc["asset_files"] += sum(1 for n in names if n.startswith("assets/"))
    acc["signed"] |= any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC", ".SF"))
                         for n in names)
    acc["il2cpp"] |= any("libil2cpp.so" in n or "global-metadata.dat" in n for n in names)


def rn_bundle_kind(z, entry):
    try:
        with z.open(entry) as f:
            head = f.read(8)
    except Exception:
        return None
    return "hermes-bytecode" if head == HERMES_MAGIC else "plain-js"


def scan_members(z, hv, budget, norm=lambda n: n, prefix=""):
    """Harvest strings from useful zip members, most informative first."""
    def prio(i):
        n = norm(i.filename)
        if n == "AndroidManifest.xml":
            return 0
        if n.endswith(".dex"):
            return 1
        if n.endswith((".arsc", "resources.pb")):
            return 2
        return 3

    scanned = 0
    for info in sorted(z.infolist(), key=prio):
        n = info.filename
        if budget["left"] <= 0:
            break
        if not n.lower().endswith(SCAN_EXT) or info.file_size > 16 * 1024 * 1024:
            continue
        try:
            blob = z.read(info)
        except Exception:
            continue
        budget["left"] -= len(blob)
        hv.feed(prefix + n, blob, want_perms=(norm(n) == "AndroidManifest.xml"))
        scanned += 1
    return scanned


def analyze_zip(path, budget):
    r = {}
    hv = Harvest()
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return {"kind": "corrupt-or-odd zip", "note": "zip header present but archive unreadable"}
    with z:
        names = [i.filename for i in z.infolist()]
        lower = [n.lower() for n in names]
        has = lambda s: any(s in n for n in names)

        top_manifest = None
        if "manifest.json" in names:
            try:
                top_manifest = json.loads(z.read("manifest.json").decode("utf-8-sig", "ignore"))
            except Exception:
                top_manifest = None

        if "AndroidManifest.xml" in names and (has("classes") or "resources.arsc" in names):
            r["kind"] = "android-apk"
        elif "BundleConfig.pb" in names or has("base/manifest/AndroidManifest.xml"):
            r["kind"] = "android-aab"
        elif any(n.endswith(".apk") for n in lower) and "AndroidManifest.xml" not in names:
            r["kind"] = "android-xapk (split apks)"
            if isinstance(top_manifest, dict):
                r["xapk_manifest"] = {k: top_manifest.get(k) for k in
                                      ("package_name", "name", "version_name", "min_sdk_version")}
            r["inner_apks"] = [n for n in names if n.lower().endswith(".apk")][:20]
        elif any(n.startswith("Payload/") and ".app/" in n for n in names):
            r["kind"] = "ios-ipa"
        elif isinstance(top_manifest, dict) and "manifest_version" in top_manifest:
            r["kind"] = "browser-extension"
            r["extension"] = {
                "name": top_manifest.get("name"),
                "version": top_manifest.get("version"),
                "manifest_version": top_manifest.get("manifest_version"),
                "permissions": top_manifest.get("permissions"),
                "host_permissions": top_manifest.get("host_permissions"),
            }
        elif "META-INF/MANIFEST.MF" in names:
            r["kind"] = "java-jar"
            try:
                mf = z.read("META-INF/MANIFEST.MF").decode("utf-8", "ignore")
                r["jar_manifest"] = {k: v.strip() for k, v in
                                     (ln.split(":", 1) for ln in mf.splitlines() if ":" in ln)
                                     if k in ("Main-Class", "Implementation-Title",
                                              "Implementation-Version", "Created-By")}
            except Exception:
                pass
        else:
            r["kind"] = "zip (generic: installer payload, docx, or other)"

        is_android = r["kind"].startswith("android")
        norm = aab_path if r["kind"] == "android-aab" else (lambda n: n)
        entries = {norm(n): n for n in names}
        all_names = [norm(n) for n in names]
        facts = new_android_facts()
        rn = None
        if is_android:
            android_facts(all_names, facts)
            if "assets/index.android.bundle" in entries:
                rn = rn_bundle_kind(z, entries["assets/index.android.bundle"])

        scanned = scan_members(z, hv, budget, norm)
        member_count = len(names)

        # XAPK: the app lives inside the split APKs, so look into each one
        if r["kind"].startswith("android-xapk"):
            inner = sorted((i for i in z.infolist() if i.filename.lower().endswith(".apk")),
                           key=lambda i: -i.file_size)
            skipped = [i.filename for i in inner[MAX_INNER_APKS:]]
            for info in inner[:MAX_INNER_APKS]:
                if info.file_size > MAX_INNER_BYTES:
                    skipped.append(info.filename)
                    continue
                try:
                    with tempfile.TemporaryFile() as tmp:
                        with z.open(info) as src:
                            shutil.copyfileobj(src, tmp)
                        tmp.seek(0)
                        with zipfile.ZipFile(tmp) as sub:
                            sub_names = [i.filename for i in sub.infolist()]
                            all_names += sub_names
                            member_count += len(sub_names)
                            android_facts(sub_names, facts)
                            if "assets/index.android.bundle" in sub_names:
                                rn = rn_bundle_kind(sub, "assets/index.android.bundle")
                            scanned += scan_members(sub, hv, budget, prefix=info.filename + "!")
                except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
                    skipped.append(info.filename)
            if skipped:
                r["inner_apks_unreadable"] = skipped[:20]

        # framework / hardening hints
        r["frameworks"] = [name for name, pats in FRAMEWORKS
                           if any(p in n for p in pats for n in all_names)]
        r["hardening_detected"] = sorted({h for h in HARDENING for n in all_names if h in n})

        if is_android:
            facts["native_abis"] = sorted(facts["native_abis"])
            facts["native_libs"] = sorted(facts["native_libs"])[:40]
            r.update(facts)
            if rn:
                r["rn_bundle"] = rn

        r["members_scanned"] = scanned
        r["member_count"] = member_count
    r.update(hv.export())
    return r


def aapt_badging(path):
    exe = shutil.which("aapt2") or shutil.which("aapt")
    if not exe:
        return None
    try:
        cmd = [exe, "dump", "badging", path]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=40).stdout
    except Exception:
        return None
    info = {}
    m = re.search(r"package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", out)
    if m:
        info.update(package=m.group(1), versionCode=m.group(2), versionName=m.group(3))
    for key, rx in (("label", r"application-label:'([^']*)'"),
                    ("minSdk", r"sdkVersion:'([^']*)'"),
                    ("targetSdk", r"targetSdkVersion:'([^']*)'"),
                    ("launcher_activity", r"launchable-activity: name='([^']*)'")):
        mm = re.search(rx, out)
        if mm:
            info[key] = mm.group(1)
    return info or None


# ----------------------------------------------------------------- PE
def analyze_pe(path, budget):
    r = {"kind": "windows-pe"}
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(0x3C)
        e_lfanew = struct.unpack("<I", f.read(4))[0]
        f.seek(e_lfanew)
        if f.read(4) != b"PE\0\0":
            r["kind"] = "dos/legacy executable (MZ without PE header)"
            return r
        machine, nsec, ts, _, _, optsize, chars = struct.unpack("<HHIIIHH", f.read(20))
        opt = f.read(optsize)
        magic = struct.unpack_from("<H", opt, 0)[0]
        plus = magic == 0x20B
        r["arch"] = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64"}.get(machine, hex(machine))
        r["format"] = "PE32+" if plus else "PE32"
        r["is_dll"] = bool(chars & 0x2000)
        r["subsystem"] = {2: "GUI", 3: "console"}.get(struct.unpack_from("<H", opt, 68)[0], "other")
        r["compile_timestamp"] = ts
        dd_off = 112 if plus else 96
        ndd = struct.unpack_from("<I", opt, dd_off - 4)[0]
        dirs = []
        for i in range(min(ndd, 16)):
            if dd_off + 8 * i + 8 <= len(opt):
                dirs.append(struct.unpack_from("<II", opt, dd_off + 8 * i))
        secs = []
        for _ in range(nsec):
            nm, vsz, vaddr, rsz, rptr, ch = struct.unpack("<8sIIII12xI", f.read(40))
            secs.append((nm.rstrip(b"\0").decode("ascii", "ignore"), vsz, vaddr, rsz, rptr))

        def rva2off(rva):
            for _, vsz, vaddr, rsz, rptr in secs:
                if vaddr <= rva < vaddr + max(vsz, rsz):
                    return rva - vaddr + rptr
            return None

        r["sections"] = []
        end_of_image = 0
        for nm, vsz, vaddr, rsz, rptr in secs:
            f.seek(rptr)
            e = round(entropy(f.read(min(rsz, 2 * 1024 * 1024))), 2)
            r["sections"].append({"name": nm, "raw_size": rsz, "entropy": e})
            end_of_image = max(end_of_image, rptr + rsz)
        r["overlay_bytes"] = max(0, size - end_of_image)
        if any(s["entropy"] > 7.2 for s in r["sections"]):
            r["packed_hint"] = "high-entropy section(s): likely packed/encrypted"
        if len(dirs) > 14 and dirs[14][0]:
            r["dotnet_managed"] = True

        imports = []
        if len(dirs) > 1 and dirs[1][0]:
            off = rva2off(dirs[1][0])
            if off is not None:
                for i in range(200):
                    f.seek(off + 20 * i)
                    d = f.read(20)
                    if len(d) < 20 or d == b"\0" * 20:
                        break
                    name_rva = struct.unpack_from("<I", d, 12)[0]
                    noff = rva2off(name_rva)
                    if noff is None:
                        continue
                    f.seek(noff)
                    imports.append(f.read(128).split(b"\0")[0].decode("ascii", "ignore"))
        r["imports"] = imports
        low = [d.lower() for d in imports]
        r["runtime_hints"] = sorted({v for k, v in PE_DLL_HINTS.items() if any(k in d for d in low)})

        f.seek(0)
        blob = f.read(min(size, budget["left"], 48 * 1024 * 1024))
    budget["left"] -= len(blob)
    hv = Harvest()
    hv.feed("binary", blob)
    r.update(hv.export())
    return r


# ----------------------------------------------------------------- ELF / Mach-O / misc
def analyze_elf(path, head, budget):
    r = {"kind": "linux-elf"}
    endian = "<" if head[5] == 1 else ">"
    etype, machine = struct.unpack(endian + "HH", head[16:20])
    r.update(bits={1: "32-bit", 2: "64-bit"}.get(head[4], "?"),
             type=ELF_TYPES.get(etype, str(etype)),
             arch=ELF_MACHINES.get(machine, str(machine)))
    if head[8:11] == b"AI\x02":
        r["kind"] = "appimage (type 2)"
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        blob = f.read(min(size, budget["left"], 48 * 1024 * 1024))
    budget["left"] -= len(blob)
    hv = Harvest()
    hv.feed("binary", blob)
    libs = (b"libQt5Core", b"libQt6Core", b"libgtk-3", b"libgtk-4",
            b"libSDL2", b"libcef", b"libpython3", b"libjvm")
    r["linked_hints"] = sorted(n.decode() for n in libs if n in blob)
    r.update(hv.export())
    return r


def analyze_macho(path, budget):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        blob = f.read(min(size, budget["left"], 32 * 1024 * 1024))
    budget["left"] -= len(blob)
    hv = Harvest()
    hv.feed("binary", blob)
    r = {"kind": "macos-mach-o"}
    r.update(hv.export())
    return r


def analyze_generic(path, budget):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        blob = f.read(min(size, budget["left"], 16 * 1024 * 1024))
    budget["left"] -= len(blob)
    hv = Harvest()
    hv.feed("file", blob)
    r = {"kind": "unknown", "entropy_first_4mb": round(entropy(blob[:4 * 1024 * 1024]), 2)}
    if len(blob) < size:
        r["partial_scan"] = f"only the first {len(blob)} of {size} bytes were scanned"
    r.update(hv.export())
    return r


def identify(path, head, ext, budget):
    def labeled(kind):
        g = analyze_generic(path, budget)
        g["kind"] = kind
        return g

    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return analyze_zip(path, budget)
    if head[:2] == b"MZ":
        return analyze_pe(path, budget)
    if head[:4] == b"\x7fELF":
        return analyze_elf(path, head, budget)
    if head[:4] in MACHO_MAGICS:
        return analyze_macho(path, budget)
    if head[:4] == b"\xca\xfe\xba\xbe":
        return {"kind": "java-class" if ext == ".class"
                else "java .class or macOS universal binary (ambiguous)"}
    if head[:4] == b"Cr24":
        # CRX is a zip behind a signed header; zipfile skips the prefix by itself
        g = analyze_zip(path, budget)
        g["container"] = "crx"
        return g
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return labeled("ole2 compound file (probably .msi installer)")
    if ext == ".asar":
        return labeled("electron asar archive")
    if ext == ".dmg":
        return labeled("apple dmg disk image (unverified)")
    return analyze_generic(path, budget)


def analyze_file(path, budget):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(4096)
    ext = os.path.splitext(path)[1].lower()
    r = {"size_bytes": size, "sha256": sha256(path), "extension": ext}
    try:
        r.update(identify(path, head, ext, budget))
    except (struct.error, IndexError, ValueError, OverflowError) as e:
        g = analyze_generic(path, budget)
        g.update(kind="malformed or truncated file", parse_error=type(e).__name__)
        r.update(g)
    if ext == ".apk" and r.get("kind") == "android-apk":
        info = aapt_badging(path)
        if info:
            r["badging"] = info
    return r


# ----------------------------------------------------------------- directories
def analyze_dir(path, budget):
    r = {"kind": "folder"}
    markers = {"package.json": "Node/JS project", "pubspec.yaml": "Flutter/Dart project",
               "manifest.json": "extension or PWA manifest", "index.html": "web entry",
               "Cargo.toml": "Rust project", "build.gradle": "Gradle/Android project",
               "build.gradle.kts": "Gradle/Android project", "AndroidManifest.xml": "Android manifest",
               "Info.plist": "Apple bundle", "app.asar": "Electron asar",
               "requirements.txt": "Python project", "pom.xml": "Maven/Java project"}
    found, exts, count = {}, collections.Counter(), 0
    hv = Harvest()
    scanned, binaries, not_scanned = 0, 0, []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        for fn in files:
            count += 1
            if count > 20000:
                break
            exts[os.path.splitext(fn)[1].lower() or "(none)"] += 1
            if fn in markers:
                found[os.path.relpath(os.path.join(root, fn), path)] = markers[fn]
            if fn.endswith(".csproj"):
                found[os.path.relpath(os.path.join(root, fn), path)] = ".NET project"
            fp = os.path.join(root, fn)
            if not os.path.isfile(fp):
                continue
            rel = os.path.relpath(fp, path)
            try:
                size = os.path.getsize(fp)
                with open(fp, "rb") as f:
                    head = f.read(4096)
                    # any text file may hold a key (.env, .py, .kt, id_rsa...)
                    is_text = b"\0" not in head or head[:2] in (b"\xff\xfe", b"\xfe\xff")
                    if not (is_text or fn.lower().endswith(SCAN_EXT)):
                        binaries += 1
                        continue
                    if size > MAX_DIR_FILE or size > budget["left"]:
                        not_scanned.append(rel)
                        continue
                    blob = head + f.read()
                budget["left"] -= len(blob)
                hv.feed(rel, blob)
                scanned += 1
            except OSError:
                not_scanned.append(rel)
    r["files_scanned"] = scanned
    r["binary_files_skipped"] = binaries
    if not_scanned:
        r["files_not_scanned"] = f"{len(not_scanned)}, e.g. " + ", ".join(not_scanned[:10])
    if count > 20000:
        r["partial_scan"] = "stopped listing after 20000 files"
    r["file_count"] = count
    r["top_extensions"] = exts.most_common(10)
    r["markers"] = found
    r["top_level"] = sorted(os.listdir(path))[:40]
    pj = os.path.join(path, "package.json")
    if os.path.isfile(pj):
        try:
            data = json.load(open(pj, encoding="utf-8"))
            r["package_json"] = {"name": data.get("name"), "version": data.get("version"),
                                 "dependencies": sorted((data.get("dependencies") or {}))[:30]}
        except Exception:
            pass
    r.update(hv.export())
    return r


# ----------------------------------------------------------------- route advice
def suggest_route(rep):
    k = rep.get("kind", "")
    fw = set(rep.get("frameworks", []))
    sigs = rep.get("signatures", [])
    desktop = "See references/desktop.md."
    s = []
    if rep.get("hardening_detected"):
        s.append("Commercial app hardening detected. Do NOT try to unpack or bypass it. "
                 "Switch to RESEARCH mode plus UI/behavior documentation from public sources.")
    native_bin = k in ("windows-pe", "linux-elf", "macos-mach-o") or k.startswith("appimage")
    protected = rep.get("packed_hint") or (
        native_bin and any("UPX" in x or "protector" in x for x in sigs))
    if native_bin and protected:
        s.append("Packed/protected: do not unpack. Use research mode and observable behavior.")

    if k.startswith("android"):
        if "Flutter" in fw:
            s.append("Flutter: logic is AOT-compiled Dart (libapp.so), decompiling is low-yield. "
                     "Use assets/flutter_assets, strings, endpoints and research to rebuild behavior.")
        if "React Native" in fw:
            if rep.get("rn_bundle") == "plain-js":
                s.append("React Native with PLAIN JS bundle: read assets/index.android.bundle for screens, state and API calls.")
            else:
                s.append("React Native with Hermes bytecode: not human-readable. Use resources, strings, endpoints and research.")
        if "Unity" in fw or rep.get("il2cpp"):
            s.append("Unity: IL2CPP is compiled (use research + assets); Mono builds expose Assembly-CSharp.dll (readable with ilspy).")
        if "Cordova" in fw or "Capacitor" in fw:
            s.append("Cordova/Capacitor: assets/www IS the app. Read it directly.")
        if "Xamarin / .NET MAUI" in fw:
            s.append("Xamarin/MAUI: ilspy on assemblies/*.dll for structure.")
        if "Godot" in fw or "Cocos2d" in fw:
            s.append("Godot/Cocos: read assets and rebuild gameplay from observed rules plus research.")
        if not fw - {"Kotlin", "Jetpack Compose"}:
            s.append("Native Java/Kotlin: apktool (manifest/resources) + jadx (understanding only).")
        if k.startswith("android-xapk"):
            s.append("Unzip the XAPK and point apktool/jadx at the base APK.")
        s.append("See references/android.md.")
    elif k == "windows-pe":
        if ".NET (managed)" in rep.get("runtime_hints", []) or rep.get("dotnet_managed"):
            s.append(".NET: ilspycmd/monodis shows structure. Describe behavior, do not copy code.")
        if any("Electron" in x or "asar" in x for x in sigs):
            s.append("Electron: extract resources/app.asar, the JS is the behavior.")
        if any("installer" in x for x in sigs) or rep.get("overlay_bytes", 0) > 1_000_000:
            s.append("Installer/SFX: unpack payload (7z / innoextract / msiextract), then re-run triage on the payload.")
        s.append(desktop)
    elif k == "linux-elf":
        s += ["Native Linux binary: linked libs and strings show the UI toolkit; read resources, "
              "config and documented CLI help.", desktop]
    elif k.startswith("appimage"):
        s += ["AppImage: extract the squashfs payload with 7z or unsquashfs (never "
              "--appimage-extract, it runs the file), then re-run triage on the folder.", desktop]
    elif k == "macos-mach-o":
        s += ["Mach-O: read the surrounding .app (Info.plist, Resources) and linked libraries.", desktop]
    elif k.startswith("apple dmg"):
        s += ["DMG: extract with 7z or dmg2img, then re-run triage on the .app folder.", desktop]
    elif k.startswith("ole2"):
        s += ["MSI: extract with msiextract or 7z, then re-run triage on the extracted folder.", desktop]
    elif k.startswith("electron asar"):
        s += ["Extract with: npx @electron/asar extract app.asar out/ (then re-run triage on out/). "
              "The JS is the behavior.", desktop]
    elif k == "ios-ipa":
        s.append("IPA: unzip, read Payload/<App>.app/Info.plist, nibs and strings. Native code is "
                 "compiled, so add research. See references/android.md, section 5.")
    elif k in ("browser-extension", "java-jar", "java-class"):
        s.append("Readable by nature: read manifest + scripts (extension) or structure via decompiler (jar/class).")
    elif k.startswith("java .class"):
        s.append("Check with `file`: a class file goes to a decompiler, a universal binary to references/desktop.md.")
    elif k.startswith("zip"):
        s.append("Plain zip: extract into mimic-work/lab/ and re-run triage on the folder.")
    elif k == "folder":
        if rep.get("markers"):
            s.append("Source/web folder: read entry points and package manifest, then go straight to PROFILE.")
        else:
            s.append("No project files here: read what is readable, and re-run triage on the main executable if there is one.")
    elif k.startswith(("malformed", "corrupt")):
        s.append("File is truncated or corrupted: ask for a clean copy. Until then, use RESEARCH mode.")
    if not s:
        s.append("No automatic route. Fall back to RESEARCH mode (references/research-playbook.md).")
    return s


# ----------------------------------------------------------------- output
def clean(value):
    """Names inside the target are untrusted: no newlines or backticks in the report."""
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029`]+", " ", str(value))[:300]


def to_markdown(rep):
    L = []
    L.append("# TRIAGE REPORT\n")
    L.append(f"- **Target:** `{rep['target']}`")
    L.append(f"- **Detected type:** {rep.get('kind')}")
    for key in ("size_bytes", "sha256", "arch", "format", "subsystem", "bits", "type"):
        if key in rep:
            L.append(f"- **{key}:** {rep[key]}")
    if rep.get("badging"):
        L.append(f"- **Android badging:** {rep['badging']}")
    for key in ("xapk_manifest", "jar_manifest", "extension", "package_json"):
        if rep.get(key):
            L.append(f"- **{key}:** {rep[key]}")
    if rep.get("frameworks"):
        L.append(f"- **Frameworks:** {', '.join(rep['frameworks'])}")
    if rep.get("runtime_hints"):
        L.append(f"- **Runtime hints:** {', '.join(rep['runtime_hints'])}")
    if rep.get("linked_hints"):
        L.append(f"- **Linked libs:** {', '.join(rep['linked_hints'])}")
    if rep.get("signatures"):
        L.append(f"- **Signatures:** {', '.join(rep['signatures'])}")
    if rep.get("hardening_detected"):
        L.append(f"- **Hardening (do not bypass):** {', '.join(rep['hardening_detected'])}")
    for key in ("dex_files", "native_abis", "layouts", "drawables", "asset_files", "signed",
                "rn_bundle", "il2cpp", "overlay_bytes", "packed_hint", "member_count",
                "container", "parse_error", "files_scanned", "binary_files_skipped",
                "files_not_scanned", "partial_scan", "inner_apks_unreadable"):
        if key in rep:
            L.append(f"- **{key}:** {clean(rep[key])}")
    if rep.get("native_libs"):
        L.append(f"- **Native libs:** {clean(', '.join(rep['native_libs']))}")
    if rep.get("sections"):
        L.append("- **PE sections:** " + ", ".join(f"{s['name']}(H={s['entropy']})" for s in rep["sections"]))
    if rep.get("imports"):
        L.append(f"- **Imports (DLLs):** {clean(', '.join(rep['imports'][:30]))}")
    if rep.get("markers"):
        L.append(f"- **Project markers:** {rep['markers']}")
    if rep.get("top_level"):
        L.append(f"- **Top level:** {clean(', '.join(rep['top_level']))}")
    if rep.get("permissions"):
        L.append("\n## Android permissions\n" + "\n".join(f"- `{p}`" for p in rep["permissions"]))
    if rep.get("hosts"):
        L.append("\n## Network hosts seen in strings (top)\n" +
                 "\n".join(f"- {h} (x{c})" for h, c in rep["hosts"]))
    if rep.get("secret_findings"):
        L.append("\n## SECRET FINDINGS (values redacted, never reuse them)\n" +
                 "\n".join(f"- {s['kind']} in `{clean(s['where'])}` (x{s['count']})" for s in rep["secret_findings"]))
    miss = [t for t, ok in rep["tools"].items() if not ok]
    have = [t for t, ok in rep["tools"].items() if ok]
    L.append(f"\n## Tools on this machine\n- **Available:** {', '.join(have) or 'none'}\n- **Missing:** {', '.join(miss)}")
    L.append("\n## Suggested route\n" + "\n".join(f"- {x}" for x in rep["route"]))
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Static triage of a software file/folder.")
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    ap.add_argument("--max-mb", type=int, default=64, help="max megabytes of content to scan")
    args = ap.parse_args()
    if not os.path.exists(args.target):
        sys.exit(f"target not found: {args.target}")
    budget = {"left": args.max_mb * 1024 * 1024}
    rep = {"target": os.path.abspath(args.target)}
    rep.update(analyze_dir(args.target, budget) if os.path.isdir(args.target)
               else analyze_file(args.target, budget))
    rep["tools"] = probe_tools()
    rep["route"] = suggest_route(rep)
    print(json.dumps(rep, indent=2, default=str) if args.json else to_markdown(rep))


if __name__ == "__main__":
    main()