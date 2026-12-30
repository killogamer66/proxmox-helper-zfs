#!/usr/bin/env python3
"""ZFS-Helfer: einfache Weboberfläche für ZFS auf Proxmox VE.

  python3 zfs-helfer.py install      als Dienst einrichten (als root)
  python3 zfs-helfer.py passwort     Passwort neu setzen
  python3 zfs-helfer.py uninstall    Dienst wieder entfernen
  python3 zfs-helfer.py demo         mit erfundenen Platten ausprobieren (ändert nichts)

Braucht nur Python 3 und die Werkzeuge, die Proxmox mitbringt.
"""
import datetime, getpass, glob, hashlib, hmac, ipaddress, json, os, random
import re, secrets, shutil, socket, ssl, subprocess, sys, threading, time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VERSION = "1.2"
PORT = int(os.environ.get("ZFS_HELFER_PORT", "8099"))
DATA = "/var/lib/zfs-helfer"
PROG = "/usr/local/lib/zfs-helfer/zfs-helfer.py"
UNIT = "/etc/systemd/system/zfs-helfer.service"
BOOT_UUIDS = "/etc/kernel/proxmox-boot-uuids"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
DEAD = {"FAULTED", "UNAVAIL", "OFFLINE", "REMOVED"}


class Fehler(Exception):
    """Fehler mit einem Text, der so in der Oberfläche stehen darf."""


# ---------------------------------------------------------------- Systemzugriff

class RealSystem:
    demo = False

    def run(self, args, timeout=60):
        env = dict(os.environ, LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        try:
            p = subprocess.run(args, capture_output=True, text=True, errors="replace",
                               timeout=timeout, env=env, stdin=subprocess.DEVNULL)
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", f"{args[0]} ist nicht installiert"
        except subprocess.TimeoutExpired:
            return 124, "", f"{args[0]} hat nach {timeout} Sekunden nicht geantwortet"

    def byid(self):
        out = {}
        for p in glob.glob("/dev/disk/by-id/*"):
            out[p] = os.path.realpath(p)
        return out

    def realpath(self, p):
        return os.path.realpath(p) if os.path.exists(p) else None

    def guests(self):
        """{id: (art, name)} und alle Geräte, die an Gäste durchgereicht sind."""
        names, devs = {}, {}
        for art, d, key in (("VM", "qemu-server", "name"), ("Container", "lxc", "hostname")):
            for f in glob.glob(f"/etc/pve/{d}/*.conf"):
                gid = os.path.basename(f)[:-5]
                try:
                    text = open(f, errors="replace").read()
                except OSError:
                    continue
                m = re.search(rf"^{key}:\s*(\S+)", text, re.M)
                names[gid] = (art, m.group(1) if m else "")
                for dev in re.findall(r"(/dev/[^\s,]+)", text):
                    if os.path.exists(dev):
                        devs[os.path.realpath(dev)] = f"{art} {gid}"
        return names, devs

    def mail(self, subject, text):
        """An root. Proxmox leitet das an die eingestellten Benachrichtigungsziele weiter."""
        m = EmailMessage()
        m["To"], m["Subject"] = "root", subject
        m.set_content(text)
        try:
            p = subprocess.run(["/usr/sbin/sendmail", "-i", "root"], input=m.as_bytes(), capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Fehler(f"Die Nachricht konnte nicht verschickt werden: {e}")
        if p.returncode:
            raise Fehler("Die Nachricht konnte nicht verschickt werden: " + p.stderr.decode(errors="replace").strip())

    def arc(self):
        try:
            v = {f[0]: int(f[2]) for f in (ln.split() for ln in open("/proc/spl/kstat/zfs/arcstats")) if len(f) == 3 and f[2].isdigit()}
            hits, miss = v["hits"], v["misses"]
            return {"size": v["size"], "max": v["c_max"], "rate": round(100 * hits / (hits + miss)) if hits + miss > 1000 else None}
        except (OSError, KeyError):
            return None

    def boot_uuids(self):
        try:
            return {x.strip().upper() for x in open(BOOT_UUIDS) if x.strip()}
        except OSError:
            return None

    def label_guid(self, dev):
        m = re.search(r"^\s+guid: (\d+)", self.run(["zdb", "-l", dev], 20)[1], re.M)
        return m.group(1) if m else None

    def rescan(self):
        for f in glob.glob("/sys/class/scsi_host/host*/scan"):
            try:
                with open(f, "w") as h:
                    h.write("- - -")
            except OSError:
                pass
        self.run(["udevadm", "settle", "--timeout=10"], 15)

    def wait_part(self, path, secs=20):
        self.run(["udevadm", "settle", "--timeout=10"], 15)
        end = time.time() + secs
        while time.time() < end:
            if os.path.exists(path):
                return True
            time.sleep(0.5)
        return False

    def blink(self, dev, secs=20):
        """Liest nur, damit das Aktivitätslicht flackert."""
        fd = os.open(dev, os.O_RDONLY)
        try:
            size = os.lseek(fd, 0, os.SEEK_END)
            end = time.time() + secs
            while time.time() < end:
                burst = time.time() + 0.5
                while time.time() < burst:
                    off = random.randrange(0, max(1, size - 2**20)) & ~4095
                    os.pread(fd, 2**20, off)
                    os.posix_fadvise(fd, off, 2**20, os.POSIX_FADV_DONTNEED)
                time.sleep(0.5)
        finally:
            os.close(fd)


# ---------------------------------------------------------------- Auswertung

def parse_status(text):
    pools = []
    for block in re.split(r"(?m)^\s*pool: ", text)[1:]:
        lines = block.split("\n")
        p = {"name": lines[0].strip(), "state": "", "status": "", "scan": "", "errors": "", "tree": None, "sections": []}
        key, stack = None, []
        section = ""
        for ln in lines[1:]:
            m = re.match(r"^\s*(state|status|action|see|scan|remove|checkpoint|config|errors|dedup):\s?(.*)$", ln)
            if m and not (key == "config" and ln.startswith("\t")):
                key = m.group(1)
                p[key] = m.group(2).strip()
                continue
            if key != "config":
                if key and ln.strip():
                    p[key] = (p.get(key, "") + "\n" + ln.strip()).strip()
                continue
            if not ln.startswith("\t") or not ln.strip():
                continue
            body = ln[1:]
            depth = (len(body) - len(body.lstrip(" "))) // 2
            f = body.split(None, 5)
            if f[0] == "NAME":
                continue
            if depth == 0 and len(f) == 1:
                section = f[0]
                stack = []
                continue
            node = {"name": f[0], "state": f[1] if len(f) > 1 else "", "err": f[2:5], "note": f[5] if len(f) > 5 else "",
                    "children": [], "section": section, "depth": depth}
            if len(f) > 2 and not f[2][0].isdigit():       # z. B. "AVAIL" / "INUSE currently in use"
                node["err"], node["note"] = [], " ".join(f[2:])
            if depth == 0 and not section:
                p["tree"] = node
                stack = [node]
                continue
            if section and depth == 0:
                p["sections"].append(node)
                stack = [node]
                continue
            while stack and stack[-1]["depth"] >= depth:
                stack.pop()
            if not stack:
                p["sections"].append(node)
            else:
                stack[-1]["children"].append(node)
            stack.append(node)
        pools.append(p)
    return pools


def walk(node, parents=()):
    yield node, parents
    for c in node["children"]:
        yield from walk(c, parents + (node,))


def pool_nodes(p):
    for root in ([p["tree"]] if p["tree"] else []) + p["sections"]:
        yield from walk(root)


def tolerance(node):
    n = node["name"]
    if n.startswith("mirror"):
        return len(node["children"]) - 1
    m = re.match(r"d?raidz?(\d)", n)
    return int(m.group(1)) if m else 0


def functional(node):
    if not node["children"]:
        return node["state"] not in DEAD
    if node["name"].startswith(("replacing", "spare")):
        return any(functional(c) for c in node["children"])
    return node["state"] not in DEAD


def human(n):
    if n is None:
        return "?"
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1000 or u == "PB":
            return (f"{n:.0f} {u}" if u in ("B", "KB") or n >= 100 else f"{n:.1f} {u}").replace(".", ",")
        n /= 1000


def parse_scan(s):
    r = {"kind": None, "running": False, "pct": None, "eta": "", "date": None, "errors": 0, "paused": False}
    if not s or s.startswith("none"):
        return r
    r["kind"] = "resilver" if "resilver" in s else "scrub"
    r["running"] = "in progress" in s
    r["paused"] = "paused" in s
    if m := re.search(r"([\d.]+)% done", s):
        r["pct"] = float(m.group(1))
    if m := re.search(r"(?:, |\n)([^,\n]+) to go", s):
        r["eta"] = m.group(1).replace("days", "Tage")
    if m := re.search(r"with (\d+) errors", s):
        r["errors"] = int(m.group(1))
    if m := re.search(r"on (\w{3} \w{3}\s+\d+ [\d:]+ \d{4})", s):
        try:
            r["date"] = time.mktime(time.strptime(m.group(1), "%a %b %d %H:%M:%S %Y"))
        except ValueError:
            pass
    return r


# ---------------------------------------------------------------- Gesundheit der Platten

LEVELS = {None: "Keine Angabe", 0: "Gut", 1: "Im Auge behalten", 2: "Bald tauschen", 3: "Jetzt tauschen"}
ADVICE = {None: "Diese Platte liefert keine Gesundheitswerte. Das ist bei USB-Adaptern, RAID-Controllern und virtuellen Platten normal.",
          0: "Kein Hinweis auf einen Ausfall. Ganz ausschließen lässt er sich nie, ein Backup bleibt wichtig.",
          1: "Kein Grund zur Eile. Schau in den nächsten Wochen nach, ob sich die Werte ändern.",
          2: "Besorge eine Ersatzplatte und tausche in den nächsten Wochen, solange die Platte noch läuft.",
          3: "Prüfe, ob dein Backup aktuell ist, und tausche die Platte so bald wie möglich."}


def smart_values(j):
    """Holt aus der Ausgabe von smartctl die Werte, die etwas über die Gesundheit sagen."""
    get = lambda *ks: next((x for x in [_dig(j, ks)] if x is not None), None)
    v = dict.fromkeys(("passed", "temp", "hours", "cycles", "realloc", "pending", "unc", "reported", "crc", "spin", "e2e", "wear", "written",
                       "spare", "spareMin", "critical", "media", "failNow", "failPast", "errlog"))
    v["passed"], v["temp"], v["hours"] = get("smart_status", "passed"), get("temperature", "current"), get("power_on_time", "hours")
    v["cycles"] = get("power_cycle_count")
    v["attrs"], v["tests"], v["running"] = [], [], None
    rot = get("rotation_rate")
    v["ssd"] = rot == 0 or "nvme_smart_health_information_log" in j
    known = j.get("in_smartctl_database")
    for a in get("ata_smart_attributes", "table") or []:
        raw = str(_dig(a, ("raw", "string")) or _dig(a, ("raw", "value")) or 0)
        n = int(m.group()) if (m := re.match(r"\d+", raw)) else 0
        name, i, norm = a.get("name", ""), a.get("id"), a.get("value")
        failed = a.get("when_failed") or ""
        v["attrs"].append({"id": i, "name": name, "value": norm, "worst": a.get("worst"), "thresh": a.get("thresh"), "raw": raw, "failed": failed})
        if failed and _dig(a, ("flags", "prefailure")):
            v["failNow" if failed == "now" else "failPast"] = name
        for key, ids, word in (("realloc", (5,), "eallocat"), ("pending", (197,), "ending"), ("unc", (198,), "ncorrect"), ("reported", (187,), "ncorrect"),
                               ("crc", (199,), "CRC"), ("spin", (10,), "Spin_Retry"), ("e2e", (184,), "End-to-End")):
            if i in ids and word in name:
                v[key] = n
        if known:                       # Nur bei bekannten Modellen ist klar, was diese Nummern bedeuten.
            if i in (177, 202, 231, 233) and re.search(r"Wear_Leveling|Lifetime_Remain|Life_Left|Life_Remain|Wearout", name) and norm and norm <= 100:
                v["wear"] = 100 - norm
            elif re.search(r"Remaining_Lifetime_Perc|Percent_Life_Remaining", name) and 0 < n <= 100:
                v["wear"] = 100 - n
            if i in (241, 246) and re.search(r"Writ", name):
                unit = next((u for w, u in (("32MiB", 2**25), ("GiB", 2**30), ("GB", 10**9), ("MiB", 2**20), ("LBA", get("logical_block_size") or 512),
                                            ("Sectors", 512)) if w in name), None)
                v["written"] = n * unit if unit else v["written"]
    for pg in get("ata_device_statistics", "pages") or []:      # genormte Werte, falls die Platte sie anbietet
        for t in pg.get("table") or []:
            if _dig(t, ("flags", "valid")) and isinstance(t.get("value"), int):
                if t.get("name") == "Percentage Used Endurance Indicator":
                    v["wear"] = t["value"]
                elif t.get("name") == "Logical Sectors Written":
                    v["written"] = t["value"] * (get("logical_block_size") or 512)
    if (x := get("endurance_used", "current_percent")) is not None:
        v["wear"] = x
    v["errlog"] = next((x for x in (get("ata_smart_error_log", k, "count") for k in ("extended", "summary")) if x is not None), None)
    st = get("ata_smart_data", "self_test", "status") or {}
    if isinstance(st.get("value"), int) and st["value"] >> 4 == 15:
        v["running"] = 100 - st.get("remaining_percent", 100)
    for k in ("extended", "standard"):
        for t in get("ata_smart_self_test_log", k, "table") or []:
            code = (_dig(t, ("status", "value")) or 0) >> 4
            if code != 15:
                v["tests"].append({"long": "xtended" in (_dig(t, ("type", "string")) or ""), "hours": t.get("lifetime_hours"),
                                   "result": "ok" if code == 0 else "abbruch" if code in (1, 2) else "fehler"})
        if v["tests"]:
            break
    if v["hours"] is None:
        v["hours"] = next((int(m.group()) for a in v["attrs"] if a["id"] == 9 and (m := re.match(r"\d+", a["raw"]))), None)
    if n := j.get("nvme_smart_health_information_log"):
        v.update(wear=n.get("percentage_used"), spare=n.get("available_spare"), spareMin=n.get("available_spare_threshold"),
                 critical=n.get("critical_warning"), media=n.get("media_errors"), hours=n.get("power_on_hours", v["hours"]), temp=n.get("temperature", v["temp"]),
                 written=n["data_units_written"] * 512000 if "data_units_written" in n else None)
        if get("nvme_self_test_log", "current_self_test_operation", "value"):
            v["running"] = get("nvme_self_test_log", "current_self_test_completion_percent") or 0
        for t in get("nvme_self_test_log", "table") or []:
            code = _dig(t, ("self_test_result", "value"))
            v["tests"].append({"long": _dig(t, ("self_test_code", "value")) == 2, "hours": t.get("power_on_hours"),
                               "result": "ok" if code == 0 else "fehler" if code in (5, 6, 7) else "abbruch"})
    if "scsi_grown_defect_list" in j:
        v["realloc"] = j["scsi_grown_defect_list"]
        v["media"] = sum(_dig(j, ("scsi_error_counter_log", k, "total_uncorrected_errors")) or 0 for k in ("read", "write"))
        v["ssd"] = rot == 0
    if (x := get("scsi_percentage_used_endurance_indicator")) is not None:
        v["wear"] = x
    v["ok"] = v["passed"] is not None or bool(v["attrs"])
    return v


def _dig(o, ks):
    for k in ks:
        o = o.get(k) if isinstance(o, dict) else None
    return o


def health(v, old=None, zfs_errors=0):
    """Bewertet eine Platte. old: Werte von vor bis zu 30 Tagen."""
    R, old = [], old or {}
    add = lambda lv, text: R.append({"level": lv, "text": text})
    n = lambda k: v.get(k) or 0
    grown = lambda k: max(0, n(k) - old[k]) if isinstance(old.get(k), int) else 0
    if zfs_errors:
        add(1, f"ZFS hat {zfs_errors} Fehler auf dieser Platte gezählt. Oft ist ein Kabel schuld.")
    if v.get("ok"):
        if v["passed"] is False:
            add(3, "Die Platte selbst meldet, dass sie bald ausfällt.")
        if v["failNow"]:
            add(3, f"Der Wert „{v['failNow']}“ hat die Grenze des Herstellers erreicht.")
        elif v["failPast"]:
            add(1, f"Der Wert „{v['failPast']}“ hatte früher einmal die Grenze des Herstellers erreicht.")
        last = next((t for t in v["tests"] if t["result"] != "abbruch"), None)
        if last and last["result"] == "fehler":
            add(3, "Der letzte Selbsttest ist fehlgeschlagen.")
        if n("pending"):
            add(3 if n("pending") >= 10 else 2, f"{n('pending')} Stellen lassen sich gerade nicht sicher lesen (Current Pending Sectors).")
        if n("unc"):
            add(2, f"{n('unc')} Stellen sind endgültig unlesbar (Offline Uncorrectable).")
        if n("realloc"):
            up = grown("realloc")
            add(2 if up or n("realloc") >= 10 else 1, f"{n('realloc')} defekte Stellen hat die Platte schon durch Reserve ersetzt (Reallocated Sectors)" + (f", davon {up} neu im letzten Monat." if up else "."))
        if n("e2e"):
            add(2, "Die Platte hat Daten intern falsch übertragen.")
        if n("reported"):
            add(2 if n("reported") >= 10 or grown("reported") else 1, f"{n('reported')} Lesefehler konnte die Platte nicht selbst beheben (Reported Uncorrectable Errors).")
        if n("spin"):
            add(1, "Der Motor brauchte mehrere Anläufe zum Starten.")
        if n("media"):
            add(2 if n("media") >= 10 or grown("media") else 1, f"{n('media')} Datenfehler hat die Platte gezählt (Media Errors).")
        c = n("critical")
        if c & 1 or (v["spare"] is not None and v["spareMin"] and v["spare"] < v["spareMin"]):
            add(3, "Die Reserve an Ersatzspeicher ist fast aufgebraucht.")
        if c & 4:
            add(3, "Die Platte meldet, dass sie nicht mehr zuverlässig ist.")
        if c & 8:
            add(3, "Die Platte lässt nur noch Lesen zu.")
        w = v["wear"]
        if w is not None and w >= 75:
            add(2 if w >= 90 else 1, f"{w} % der vom Hersteller vorgesehenen Lebensdauer sind verbraucht (Percentage Used).")
        hot = 70 if v["ssd"] else 50
        if n("temp") >= hot:
            add(1, f"Sie ist mit {v['temp']} °C zu warm. Prüfe Lüfter und Luftstrom.")
        if not v["ssd"] and n("hours") >= 50000:
            add(1, f"Sie läuft schon {n('hours') / 8766:.1f} Jahre. Ab etwa 6 Jahren fallen Festplatten häufiger aus.".replace(".", ",", 1))
        if n("crc"):
            up = grown("crc")
            add(1 if up else 0, f"{up} neue Übertragungsfehler (CRC Errors) im letzten Monat. Tausche das Datenkabel, nicht die Platte." if up else
                f"{n('crc')} Übertragungsfehler (CRC Errors) seit dem ersten Tag. Steigt die Zahl nicht weiter, ist das unwichtig.")
    level = max((x["level"] for x in R), default=0) if v.get("ok") or R else None
    R.sort(key=lambda x: -x["level"])
    left, w, h = None, v.get("wear"), v.get("hours")
    if w is not None and h and h > 2000 and 3 <= w < 100:
        left = (100 - w) / w * h / 8766
    return {"level": level, "label": LEVELS[level], "advice": ADVICE[level], "reasons": R, "left": left}


class Helfer:
    def __init__(self, system, data):
        self.sys, self.data = system, data
        self.lock = threading.RLock()       # Zustand lesen
        self.change = threading.Lock()      # immer nur eine Änderung zur Zeit
        self.cache = (0, None)
        self.smart = {}
        self.job = None
        self.inv = self.load("platten", {})
        self.hist = self.load("verlauf", {"disks": {}, "pools": {}})
        self.log = self.load("protokoll", [])
        self.conf = self.load("einstellungen", {"mail": False})
        self.told = self.load("gemeldet", {})

    def load(self, name, default):
        try:
            with open(f"{self.data}/{name}.json") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def note(self, text):
        print(text, flush=True)
        self.log = [{"t": int(time.time()), "text": text}] + self.log[:199]
        save(f"{self.data}/protokoll.json", self.log)

    def cmd(self, args, timeout=60):
        rc, out, err = self.sys.run(args, timeout)
        if rc:
            raise Fehler(deutsch(err.strip() or out.strip() or f"{args[0]}: Fehler {rc}"))
        return out

    # ---- Platten
    def disks(self):
        cols = "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,ROTA,FSTYPE,MOUNTPOINTS,PARTTYPE,PARTN,UUID,RO,LOG-SEC"
        rc, out, err = self.sys.run(["lsblk", "-J", "-b", "-o", cols])
        if rc:                                   # ältere util-linux kennen PARTN nicht
            out = self.cmd(["lsblk", "-J", "-b", "-o", cols.replace("PARTN,", "")])
        byid = {}
        order = ("ata-", "nvme-", "scsi-SATA", "scsi-", "usb-", "wwn-")
        rank = lambda p: (next((i for i, o in enumerate(order) if os.path.basename(p).startswith(o)), 9),
                          "nvme-eui" in p or "nvme-nvme" in p, len(p), p)
        for link, real in self.sys.byid().items():
            if real not in byid or rank(link) < rank(byid[real]):
                byid[real] = link
        disks = []
        for d in json.loads(out)["blockdevices"]:
            if d["type"] != "disk" or re.match(r"(zd|zram|ram|nbd|rbd|drbd|fd)\d", d["name"]) or not int(d["size"] or 0):
                continue
            parts, other, flat = [], [], [d]
            def rec(n):
                for c in n.get("children") or []:
                    flat.append(c)
                    if c["type"] == "part":
                        m = re.search(r"(\d+)$", c["name"])
                        c["partn"] = int(c.get("partn") or m.group(1))
                        parts.append(c)
                    else:
                        other.append(c)
                    rec(c)
            rec(d)
            disks.append({
                "path": d["path"], "byid": byid.get(d["path"], d["path"]), "size": int(d["size"]),
                "model": (d["model"] or "Unbekanntes Modell").strip().replace("_", " "), "serial": (d["serial"] or "").strip(),
                "tran": d["tran"] or "", "rota": bool(int(d.get("rota") or 0)), "ro": bool(int(d["ro"] or 0)), "sector": d.get("log-sec"),
                "parts": parts, "other": other, "flat": flat})
        return disks

    def smart_of(self, d, max_age=1800):
        """Werte einer Platte. Eine schlafende Platte wird nicht geweckt, dann gilt der letzte Stand."""
        key = d["serial"] or d["path"]
        t, v = self.smart.get(key, (0, None))
        if v and v["running"] is not None:
            max_age = min(max_age, 5)
        if time.time() - t > max_age:
            _, out, err = self.sys.run(["smartctl", "-n", "standby", "-x", "-j", d["path"]], 40)
            try:
                new = smart_values(json.loads(out))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                print("SMART nicht lesbar:", d["path"], e, err[:200], flush=True)
                new = smart_values({})
            if new["ok"] or not v:
                v = dict(new, at=time.time())
            self.smart[key] = (time.time(), v)
        return v

    def past(self, d, days=30):
        """Ältester Eintrag der letzten Tage, zum Vergleichen."""
        h = self.hist["disks"].get(d["serial"], {})
        first = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
        day = min((x for x in h if first <= x < datetime.date.today().isoformat()), default=None)
        return (dict(h[day], day=day) if day else None)

    def summary(self, d, errors=0):
        v = self.smart_of(d)
        return dict(health(v, self.past(d), errors), temp=v["temp"], hours=v["hours"], wear=v["wear"], written=v["written"], running=v["running"])

    def forecast(self, name, size, alloc):
        """Wann ist der Pool bei gleichem Tempo zu 80 % voll?"""
        today = datetime.date.today()
        pts = [((datetime.date.fromisoformat(d) - today).days, a) for d, a in self.hist["pools"].get(name, {}).items()]
        pts = [p for p in pts if p[0] >= -90]
        if len(pts) < 5 or max(p[0] for p in pts) - min(p[0] for p in pts) < 14 or not size:
            return None
        mx, my = sum(p[0] for p in pts) / len(pts), sum(p[1] for p in pts) / len(pts)
        slope = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
        return {"month": slope * 30, "days": max(0, (size * 0.8 - alloc) / slope) if slope > 0 else None}

    # ---- Überwachung im Hintergrund
    def watch(self):
        time.sleep(20)
        while True:
            try:
                self.tick()
            except Exception as e:
                print("Überwachung:", type(e).__name__, e, flush=True)
            time.sleep(1500)

    def tick(self):
        with self.lock:
            for d in self.disks():
                self.smart_of(d, 1200)
            st = self.state(fresh=True)
            today, cut = datetime.date.today().isoformat(), (datetime.date.today() - datetime.timedelta(days=730)).isoformat()
            for d in st["_disks"]:
                v = self.smart_of(d)
                if d["serial"] and v["ok"]:
                    self.hist["disks"].setdefault(d["serial"], {})[today] = {
                        k: v[k] for k in ("realloc", "pending", "unc", "reported", "crc", "media", "wear", "written", "temp", "hours") if v[k] is not None}
            for p in st["pools"]:
                if p["alloc"] is not None:
                    self.hist["pools"].setdefault(p["name"], {})[today] = p["alloc"]
            for group in self.hist.values():
                for k in group:
                    group[k] = {d: x for d, x in group[k].items() if d >= cut}
            save(f"{self.data}/verlauf.json", self.hist)
            news = self.news(st)
        for text in news:
            self.note("Warnung: " + text)
        if news and self.conf["mail"]:
            try:
                self.sys.mail(f"ZFS-Helfer auf {socket.gethostname()}: {'1 Warnung' if len(news) == 1 else f'{len(news)} Warnungen'}",
                              "\n\n".join(news) + f"\n\nMehr dazu im ZFS-Helfer auf Port {PORT}.\n")
            except Fehler as e:
                self.note(str(e))

    def news(self, st):
        """Nur melden, was neu oder schlimmer ist. Erst nach 7 ruhigen Tagen wird dasselbe wieder gemeldet."""
        now, out, cur = time.time(), [], {}
        for d in st["disks"]:
            lv = d["health"]["level"] or 0
            cur["platte:" + (d["serial"] or d["dev"])] = (lv, f"{d['model']} ({d['serial'] or d['dev']}), {d['use']}: {d['health']['label']}. " +
                                                          " ".join(x["text"] for x in d["health"]["reasons"] if x["level"]) + " " + d["health"]["advice"])
        for p in st["pools"]:
            v = p["verdict"]
            copying = p["scan"]["running"] and p["scan"]["kind"] == "resilver"
            lv = 0 if v.get("health") or copying else {"ok": 0, "warn": 2, "crit": 3}[v["level"]]
            cur["pool:" + p["name"]] = (lv, f"Pool {p['name']}: {v['title']}. {v['text']}")
        for key, (lv, text) in cur.items():
            old = self.told.get(key, {"level": 0, "calm": now})
            if lv > old["level"]:
                out.append(text)
                old = {"level": lv, "calm": None}
            elif lv == 0:
                old["calm"] = old["calm"] or now
                if now - old["calm"] > 7 * 86400:
                    old["level"] = 0
            else:
                old["calm"] = None
            self.told[key] = old
        save(f"{self.data}/gemeldet.json", self.told)
        return out

    # ---- Gesamtzustand
    def state(self, fresh=False):
        with self.lock:
            if fresh or time.time() - self.cache[0] > 2:
                self.cache = (time.time(), self._state())
            return self.cache[1]

    def _state(self):
        pools = parse_status(self.cmd(["zpool", "status", "-P", "-p", "-t"]))
        for p, g in zip(pools, parse_status(self.cmd(["zpool", "status", "-g", "-P", "-p"]))):
            a, b = list(pool_nodes(p)), list(pool_nodes(g))
            if p["name"] != g["name"] or len(a) != len(b):
                raise Fehler("Der Pool verändert sich gerade. Gleich noch einmal versuchen.")
            for (n, _), (m, _) in zip(a, b):
                n["guid"] = m["name"]
        disks = self.disks()
        names, passthrough = self.sys.guests()
        uuids = self.sys.boot_uuids()
        dev2disk = {n["path"]: d for d in disks for n in d["flat"]}
        lists = {}
        for ln in self.cmd(["zpool", "list", "-Hp", "-o", "name,size,alloc,free,cap,frag,autotrim"]).splitlines():
            f = ln.split("\t")
            lists[f[0]] = f
        used, inv_new = {}, dict(self.inv)
        out = []
        for p in pools:
            nodes = list(pool_nodes(p))
            leaves, groups = [], []
            scan = parse_scan(p["scan"])
            for n, par in nodes:
                if n["children"] or n is p["tree"]:
                    continue
                m = re.search(r"was (\S+)", n["note"])
                path = m.group(1) if m else n["name"]
                real = self.sys.realpath(path) if path.startswith("/dev/") else None
                disk = dev2disk.get(real)
                # Ist an diesem Platz inzwischen eine andere Platte? Dann nicht verwechseln.
                if disk and n["state"] in DEAD and self.sys.label_guid(real) != n["guid"]:
                    disk = real = None
                guid = n["guid"]
                if disk:
                    used[disk["path"]] = p["name"]
                    if n["state"] == "ONLINE":
                        inv_new[guid] = {k: disk[k] for k in ("serial", "model", "size", "byid")}
                known = self.inv.get(guid, {})
                top = next((x for x in par if x["name"].startswith(("mirror", "raidz", "draid"))), None)
                busy = next((x for x in par if x["name"].startswith("replacing")), None)
                info = disk or known
                short = re.sub(r"-part\d+$|p?\d+$" if not path.startswith("/dev/disk") else r"-part\d+$", "", os.path.basename(path))
                leaf = {"guid": guid, "state": n["state"], "err": [int(x) if x.isdigit() else 0 for x in n["err"]] or [0, 0, 0],
                        "note": n["note"], "path": path, "short": short, "present": bool(disk), "dev": disk["path"] if disk else None,
                        "serial": info.get("serial", ""), "model": info.get("model", ""), "size": info.get("size"),
                        "section": n["section"], "group": top["name"] if top else None, "replacing": bool(busy),
                        "health": self.summary(disk, sum(int(x) for x in n["err"] if x.isdigit())) if disk and n["state"] not in DEAD else None,
                        "trim": trim_state(n["note"]), "boot": None,
                        "_real": real, "_disk": disk, "_top": top, "_works": functional(n)}
                if disk and uuids is not None:
                    esp = [x for x in disk["parts"] if (x.get("parttype") or "") == ESP]
                    if esp:
                        leaf["boot"] = any((x["uuid"] or "").upper() in uuids for x in esp)
                leaves.append(leaf)
            for lf in leaves:
                top = lf["_top"]
                spare = tolerance(top) - sum(not functional(c) for c in top["children"]) if top else 0
                lf["reserve"] = spare
                data = lf["section"] in ("", "special", "dedup")
                lf["canOffline"] = bool(data and lf["_works"] and spare >= 1 and not scan["running"] and not lf["replacing"])
                lf["canOnline"] = bool(lf["state"] == "OFFLINE" and lf["present"] and not lf["replacing"])
                if not data:
                    lf["block"] = "Log-, Cache- und Reserveplatten tauscht dieses Tool nicht."
                elif lf["replacing"]:
                    lf["block"] = "Diese Platte wird gerade ersetzt."
                elif not lf["_works"] and (spare < 0 or not top):
                    lf["block"] = "Der Pool hat für diese Platte keinen Ersatz. Ohne die alte Platte hilft nur ein Backup."
                elif scan["running"] and scan["kind"] == "resilver":
                    lf["block"] = "Der Pool kopiert gerade Daten. Bitte warten, bis das fertig ist."
                else:
                    lf["block"] = None
            for n, _ in nodes:
                if n["children"] and n is not p["tree"] and not n["name"].startswith(("replacing", "spare")):
                    groups.append({"name": n["name"], "tol": tolerance(n), "left": tolerance(n) - sum(not functional(c) for c in n["children"])})
            f = lists.get(p["name"])
            num = lambda i: int(f[i]) if f and f[i].isdigit() else None
            pool = {"name": p["name"], "state": p["state"], "scan": scan, "errors": p["errors"], "leaves": leaves, "groups": groups,
                    "size": num(1), "alloc": num(2), "cap": num(4), "_nodes": p}
            real = [x["_disk"] for x in leaves if x["_disk"]]
            trims = [x["trim"] for x in leaves if x["trim"]]
            pool["trim"] = None
            if any(not d["rota"] for d in real) and any(t["state"] != "unsupported" for t in trims):
                run = [t["pct"] for t in trims if t["state"] == "running"]
                dates = [t["date"] for t in trims if t["date"]]
                pool["trim"] = {"pct": min(run) if run else None, "date": min(dates) if dates else None, "auto": bool(f and f[6:7] == ["on"])}
            pool["frag"] = num(5)
            pool["forecast"] = self.forecast(p["name"], num(1), num(2) or 0)
            pool["verdict"] = self.verdict(pool)
            out.append(pool)
        if inv_new != self.inv:
            self.inv = inv_new
            save(f"{self.data}/platten.json", inv_new)

        cands, every = [], []
        errs = {x["dev"]: (x["health"], x["guid"], p["name"]) for p in out for x in p["leaves"] if x["health"]}
        for d in disks:
            reason = None
            hv, guid, _ = errs.get(d["path"]) or (self.summary(d), None, None)
            every.append({"dev": d["path"], "model": d["model"], "serial": d["serial"], "size": d["size"], "ssd": not d["rota"], "health": hv,
                          "pool": used.get(d["path"]), "guid": guid, "use": f"Pool {used[d['path']]}" if d["path"] in used else "Frei"})
            pt = next((v for n in d["flat"] for k, v in passthrough.items() if k == n["path"]), None)
            if d["path"] in used:
                continue
            if any(m for n in d["flat"] for m in (n["mountpoints"] or [])):
                reason = "Wird gerade vom System benutzt"
            elif d["other"] or any((n["fstype"] or "") in ("LVM2_member", "linux_raid_member", "ceph_bluestore") for n in d["flat"]):
                reason = "Gehört zu LVM, RAID oder Ceph"
            elif pt:
                reason = f"Ist an {pt} durchgereicht"
            elif d["ro"]:
                reason = "Ist schreibgeschützt"
            if reason:
                every[-1]["use"] = reason
            every[-1]["use"] += " (Daten vorhanden)" if not reason and (d["parts"] or d["flat"][0]["fstype"]) else ""
            content = sorted({n["fstype"] for n in d["flat"] if n["fstype"]})
            cands.append({"id": d["byid"], "dev": d["path"], "model": d["model"], "serial": d["serial"], "size": d["size"],
                          "usb": d["tran"] == "usb", "blocked": reason, "hasData": bool(content or d["parts"]),
                          "content": ", ".join(content) or (f"{len(d['parts'])} Partition(en)" if d["parts"] else ""), "health": hv, "_disk": d})
        every.sort(key=lambda x: (-(x["health"]["level"] if x["health"]["level"] is not None else -1), x["dev"]))
        return {"pools": out, "cands": cands, "disks": every, "datasets": self.datasets(names), "arc": self.sys.arc(), "_disks": disks}

    def datasets(self, guests):
        rows = []
        for ln in self.cmd(["zfs", "list", "-Hp", "-t", "filesystem,volume", "-o",
                            "name,type,used,avail,refer,usedbysnapshots,usedbychildren,mountpoint,compressratio"]).splitlines():
            f = ln.split("\t")
            n = lambda i: int(f[i]) if f[i].isdigit() else 0
            m = re.search(r"/(?:vm|subvol|base|basevol)-(\d+)-(.+)$", f[0])
            g = guests.get(m.group(1)) if m else None
            rows.append({"name": f[0], "type": f[1], "used": n(2), "avail": n(3), "own": n(2) - n(6), "snaps": n(5), "mount": f[7], "ratio": float(f[8].rstrip("x") or 1),
                         "guest": (f"{g[0]} {m.group(1)}" + (f" · {g[1]}" if g[1] else "")) if g else (f"Gast {m.group(1)} (nicht mehr vorhanden?)" if m else ""),
                         "isGuest": bool(m)})
        return rows

    def snapshots(self):
        out = self.cmd(["zfs", "list", "-Hp", "-t", "snapshot", "-o", "name,used,creation", "-S", "creation"])
        rows = [ln.split("\t") for ln in out.splitlines()]
        return {"total": len(rows), "list": [{"name": r[0], "used": int(r[1]) if r[1].isdigit() else 0, "date": int(r[2])} for r in rows[:300]]}

    def verdict(self, p):
        """Das Wichtigste zuerst: (stufe, titel, text, guid der betroffenen Platte)."""
        L = p["leaves"]
        dead = [x for x in L if not x["_works"] and x["section"] in ("", "special", "dedup") and not x["replacing"]]
        name = lambda x: x["model"] or x["short"]
        def v(level, title, text, guid=None):
            return {"level": level, "title": title, "text": text, "guid": guid}
        if p["state"] in ("SUSPENDED", "UNAVAIL", "FAULTED"):
            return v("crit", "Der Pool ist nicht erreichbar",
                     "Es fehlen zu viele Platten. Lösche nichts und lege nichts neu an. Server herunterfahren, Kabel und Einschübe prüfen, wieder einschalten.")
        if p["scan"]["running"] and p["scan"]["kind"] == "resilver":
            return v("warn", "Daten werden auf die neue Platte kopiert",
                     "Du kannst normal weiterarbeiten. Zieh in dieser Zeit keine Platte heraus.")
        if p["errors"] and not p["errors"].startswith("No known"):
            return v("crit", "Einzelne Dateien sind beschädigt",
                     f"ZFS konnte Fehler nicht reparieren. Welche Dateien es sind, zeigt der Befehl „zpool status -v {p['name']}“. Stelle sie aus einem Backup wieder her.")
        if dead:
            x = dead[0]
            left = x["reserve"]
            word = "Eine Platte ist abgemeldet" if x["state"] == "OFFLINE" else "Eine Platte ist ausgefallen"
            if len(dead) > 1:
                word = f"{len(dead)} Platten fehlen"
            text = ("Deine Daten sind noch vollständig da. " +
                    ("Fällt jetzt noch eine weitere Platte aus, sind sie verloren. " if left <= 0 else f"Es darf noch {left} weitere ausfallen. ") +
                    "Ersetze die Platte bald.")
            return v("crit" if left <= 0 else "warn", word, f"{name(x)}: {text}", x["guid"])
        lv = lambda x: (x["health"] and x["health"]["level"]) or 0
        for want, stage, title in ((3, "crit", "Eine Platte fällt wahrscheinlich bald aus"), (2, "warn", "Eine Platte solltest du bald tauschen")):
            for x in L:
                if lv(x) == want:
                    return dict(v(stage, title, f"{name(x)}: {x['health']['reasons'][0]['text']} Noch läuft sie. {x['health']['advice']}", x["guid"]), health=True)
        for x in L:
            if sum(x["err"]) or x["state"] == "DEGRADED":
                return v("warn", "Eine Platte macht Fehler",
                         f"{name(x)}: Prüfe zuerst Kabel und Einschub, das ist oft die Ursache. Setze dann die Fehlerzähler zurück. Kommen die Fehler wieder, tausche die Platte aus.", x["guid"])
        for x in L:
            if x["boot"] is False:
                return v("warn", "Eine Platte ist noch nicht startfähig", f"{name(x)}: Deine Daten sind geschützt. Der Server kann aber von dieser Platte nicht starten. Drücke bei ihr auf „Startfähig machen“.")
        if p["cap"] is not None and p["cap"] >= 80:
            return v("crit" if p["cap"] >= 92 else "warn", f"Der Pool ist zu {p['cap']} % voll",
                     "Ab etwa 80 % wird ZFS langsamer, ganz voll laufen darf er nicht. Unten siehst du, was den Platz belegt.")
        if p["state"] != "ONLINE":
            return v("warn", "Der Pool läuft eingeschränkt", "Schau dir die einzelnen Platten an.")
        s = p["scan"]
        if not s["running"] and (s["kind"] == "scrub" and s["date"] and time.time() - s["date"] > 45 * 86400):
            return v("warn", "Die letzte Prüfung ist lange her", "Starte eine Prüfung, damit versteckte Lesefehler früh auffallen.")
        if not p["groups"] or any(g["tol"] == 0 for g in p["groups"]):
            return v("warn", "Läuft, aber ohne Ausfallschutz", "Fällt hier eine Platte aus, sind die Daten weg. Halte ein Backup bereit.")
        n = min(g["tol"] for g in p["groups"])
        return v("ok", "Alles in Ordnung", f"{'Eine Platte darf' if n == 1 else f'{n} Platten dürfen'} ausfallen, ohne dass Daten verloren gehen."
                 + (" Eine Platte solltest du im Auge behalten." if any(lv(x) == 1 for x in L) else ""))

    # ---- Aktionen
    def find(self, pool, guid=None):
        st = self.state(fresh=True)
        p = next((x for x in st["pools"] if x["name"] == pool), None)
        if not p:
            raise Fehler("Diesen Pool gibt es nicht mehr.")
        lf = next((x for x in p["leaves"] if x["guid"] == guid), None)
        if guid is not None and not lf:
            raise Fehler("Diese Platte gehört nicht mehr zum Pool.")
        return st, p, lf

    def disk(self, dev):
        d = next((x for x in self.state()["_disks"] if x["path"] == dev), None)
        if not d:
            raise Fehler("Diese Platte ist nicht mehr angeschlossen.")
        return d

    def detail(self, dev):
        d = self.disk(dev)
        with self.lock:
            v = self.smart_of(d)
        info = next(x for x in self.state()["disks"] if x["dev"] == dev)
        return dict(info, values=v, past=self.past(d))

    def smartlog(self, dev):
        d = self.disk(dev)
        _, out, err = self.sys.run(["smartctl", "-x", d["path"]], 40)
        return {"text": out or err or "Keine Ausgabe."}

    def do_reread(self, a):
        d = self.disk(a.get("dev"))
        with self.lock:
            self.smart_of(d, 0)

    def do_selftest(self, a):
        d = self.disk(a.get("dev"))
        kind = a.get("kind")
        if kind not in ("short", "long", "abort"):
            raise Fehler("Unbekannter Test.")
        with self.lock:
            v = self.smart_of(d, 0)
            if not v["ok"]:
                raise Fehler("Diese Platte unterstützt keine Selbsttests.")
            if kind != "abort" and v["running"] is not None:
                raise Fehler("Auf dieser Platte läuft schon ein Selbsttest.")
            rc, out, err = self.sys.run(["smartctl"] + (["-X"] if kind == "abort" else ["-t", kind]) + [d["path"]], 40)
            if rc & 7:              # die übrigen Bits melden nur den Zustand der Platte
                raise Fehler("Die Platte hat den Selbsttest abgelehnt. " + ((out + err).strip().split("\n") or [""])[-1])
            time.sleep(1)
            self.smart_of(d, 0)

    def do_trim(self, a):
        _, p, _ = self.find(a.get("pool"))
        if not p["trim"]:
            raise Fehler("Die Platten in diesem Pool unterstützen kein TRIM.")
        if p["scan"]["running"]:
            raise Fehler("Der Pool arbeitet gerade. Bitte warten.")
        if p["trim"]["pct"] is not None:
            raise Fehler("TRIM läuft schon.")
        self.cmd(["zpool", "trim", p["name"]])

    def do_mail(self, a):
        self.conf["mail"] = a.get("on") is True
        save(f"{self.data}/einstellungen.json", self.conf)

    def do_mailtest(self, a):
        self.sys.mail(f"ZFS-Helfer auf {socket.gethostname()}: Test", "Das ist eine Testnachricht. Kommt sie an, erreichen dich auch Warnungen.\n")

    def action(self, name, a):
        fn = getattr(self, "do_" + name, None)
        if not fn:
            raise Fehler("Unbekannte Aktion.")
        if self.job and self.job["state"] == "run":
            raise Fehler("Es läuft noch ein anderer Vorgang.")
        if not self.change.acquire(blocking=False):
            raise Fehler("Es läuft noch ein anderer Vorgang.")
        try:
            st = self.state()
            who = next((f"{x['model']} ({x['serial'] or x['dev']})" for x in st["disks"] if x["dev"] == a.get("dev") or (x["guid"] and x["guid"] == a.get("guid"))), None)
            if not who and (old := self.inv.get(str(a.get("guid")))):
                who = f"{old['model']} ({old['serial']})"
            res = fn(a) or {"ok": True}
            what = {"scrub": "Prüfung gestartet", "clear": "Fehlerzähler zurückgesetzt", "snapshot": "Snapshot erstellt", "offline": "Platte abgemeldet",
                    "online": "Platte wieder angemeldet", "replace": "Plattentausch gestartet", "bootfix": "Platte startfähig machen", "trim": "TRIM gestartet",
                    "selftest": "Selbsttest beendet" if a.get("kind") == "abort" else "Selbsttest gestartet", "mail": "Benachrichtigung geändert"}.get(name)
            if what:
                self.note(f"{what}: " + ", ".join(str(x) for x in (a.get("pool"), who or a.get("dataset"), a.get("tag"), a.get("serial") and "neu " + str(a["serial"]) if name == "replace" else None) if x) if name != "mail"
                          else f"{what}: {'an' if self.conf['mail'] else 'aus'}")
            return res
        finally:
            self.cache = (0, None)
            self.change.release()

    def do_scrub(self, a):
        _, p, _ = self.find(a.get("pool"))
        if p["scan"]["running"]:
            raise Fehler("Es läuft bereits eine Prüfung oder ein Kopiervorgang.")
        self.cmd(["zpool", "scrub", p["name"]])

    def do_clear(self, a):
        _, p, lf = self.find(a.get("pool"), str(a.get("guid")))
        self.cmd(["zpool", "clear", p["name"], lf["guid"]])

    def do_snapshot(self, a):
        ds = next((d for d in self.state(True)["datasets"] if d["name"] == a.get("dataset")), None)
        if not ds:
            raise Fehler("Diesen Speicherbereich gibt es nicht.")
        if ds["isGuest"]:
            raise Fehler("Snapshots von VMs und Containern bitte in Proxmox machen, sonst kommt Proxmox damit durcheinander.")
        tag = a.get("tag") or ""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,60}", tag):
            raise Fehler("Der Name darf nur Buchstaben ohne Umlaute, Zahlen, Punkt, Minus und Unterstrich enthalten.")
        self.cmd(["zfs", "snapshot", f"{ds['name']}@{tag}"])

    def do_blink(self, a):
        _, _, lf = self.find(a.get("pool"), str(a.get("guid")))
        if not lf["dev"] or not lf["_works"]:
            raise Fehler("Diese Platte antwortet nicht und kann deshalb nicht blinken.")
        threading.Thread(target=lambda: quiet(self.sys.blink, lf["dev"]), daemon=True).start()

    def do_rescan(self, a):
        self.sys.rescan()

    def do_offline(self, a):
        _, p, lf = self.find(a.get("pool"), str(a.get("guid")))
        if not lf["canOffline"]:
            raise Fehler("Diese Platte kann jetzt nicht abgemeldet werden: Der Pool braucht sie noch oder arbeitet gerade.")
        self.cmd(["zpool", "offline", p["name"], lf["guid"]])

    def do_online(self, a):
        _, p, lf = self.find(a.get("pool"), str(a.get("guid")))
        if not lf["canOnline"]:
            raise Fehler("Diese Platte ist nicht angeschlossen oder nicht abgemeldet.")
        self.cmd(["zpool", "online", p["name"], lf["guid"]])

    def layout(self, p, lf):
        """Wie muss die neue Platte aufgeteilt sein? Vorbild ist eine gesunde Platte derselben Gruppe."""
        same = [x for x in p["leaves"] if x["_top"] is lf["_top"] and x["_top"] is not None and x is not lf]
        refs = [x for x in same + [lf] if x["_works"] and x["_disk"] and x["_real"]]
        if not refs:
            raise Fehler("Es gibt keine gesunde Platte, nach deren Vorbild die neue eingerichtet werden kann.")
        info = []
        for x in refs:
            d = x["_disk"]
            part = next((q for q in d["parts"] if q["path"] == x["_real"]), None)
            esp = next((q for q in d["parts"] if (q.get("parttype") or "") == ESP), None)
            info.append((x, d, part, esp))
        for x, d, part, esp in info:
            if part and esp:
                return {"kind": "boot", "ref": d, "part": part["partn"], "esp": esp["partn"]}
        x, d, part, esp = info[0]
        if (part is None and d["path"] == x["_real"]) or (part and {q["partn"] for q in d["parts"]} <= {1, 9} and part["partn"] == 1):
            return {"kind": "disk", "ref": d}
        raise Fehler("Dieser Pool nutzt eine ungewöhnliche Aufteilung der Platten. Das muss von Hand gemacht werden.")

    def check_new(self, p, lf, c):
        if c["blocked"]:
            raise Fehler("Diese Platte kann nicht verwendet werden: " + c["blocked"])
        lay = self.layout(p, lf)
        sizes = [x["size"] for x in p["leaves"] if x["size"] and (x is lf or (x["_top"] is lf["_top"] and lf["_top"]))]
        if sizes and c["size"] < min(sizes):
            raise Fehler(f"Die neue Platte ist zu klein. Nötig sind mindestens {human(min(sizes))} ({min(sizes)} Bytes), sie hat {human(c['size'])} ({c['size']} Bytes).")
        if lay["kind"] == "boot" and str(c["_disk"]["sector"]) != str(lay["ref"]["sector"]):
            raise Fehler("Die neue Platte hat eine andere Sektorgröße als die vorhandene Startplatte.")
        return lay

    def public_state(self):
        st = self.state()
        fits = {}
        for p in st["pools"]:
            for lf in p["leaves"]:
                r = {}
                for c in st["cands"]:
                    try:
                        r[c["id"]] = {"ok": True, "boot": self.check_new(p, lf, c)["kind"] == "boot"}
                    except Fehler as e:
                        r[c["id"]] = {"ok": False, "why": str(e)}
                fits[lf["guid"]] = r
        clean = strip(st)
        return dict(clean, fits=fits, job=self.job, host=socket.gethostname() if not self.sys.demo else "demo-server",
                    demo=self.sys.demo, version=VERSION, now=time.time(), log=self.log[:40], mail=self.conf["mail"])

    def do_replace(self, a):
        st, p, lf = self.find(a.get("pool"), str(a.get("guid")))
        if lf["block"]:
            raise Fehler(lf["block"])
        c = next((x for x in st["cands"] if x["id"] == a.get("disk")), None)
        if not c or c["serial"] != a.get("serial"):
            raise Fehler("Die neue Platte ist nicht mehr da oder wurde getauscht. Bitte neu auswählen.")
        lay = self.check_new(p, lf, c)
        if c["hasData"] and (a.get("confirm") or "").strip() != (c["serial"] or c["dev"]):
            raise Fehler("Auf der neuen Platte sind Daten. Gib zur Bestätigung ihre Seriennummer genau ein.")
        self.start("Neue Platte einrichten", lambda step: self.replace_job(step, p["name"], lf["guid"], c, lay))

    def replace_job(self, step, pool, guid, c, lay):
        new = c["id"]
        target = new
        if lay["kind"] == "boot":
            suffix = lambda n: f"{new}-part{n}" if new.startswith("/dev/disk/") else (f"{new}p{n}" if new[-1].isdigit() else f"{new}{n}")
            step("Alte Kennungen von der neuen Platte entfernen")
            for q in c["_disk"]["parts"]:
                self.cmd(["wipefs", "-a", q["path"]])
            self.cmd(["wipefs", "-a", new])
            step("Aufteilung der gesunden Startplatte übernehmen")
            self.cmd(["sgdisk", lay["ref"]["path"], "-R", new])       # -R schreibt AUF die neue Platte
            self.cmd(["sgdisk", "-G", new])
            self.sys.run(["partprobe", new])
            target = suffix(lay["part"])
            if not self.sys.wait_part(target):
                raise Fehler("Die neue Aufteilung ist nicht erschienen. Am Pool wurde nichts geändert. Versuche es nach einem Neustart noch einmal.")
        step("Neue Platte in den Pool aufnehmen")
        self.cmd(["zpool", "replace", "-f", pool, guid, target], 180)
        if lay["kind"] == "boot":
            if self.sys.boot_uuids() is None:
                raise Fehler("Die Platte ist im Pool und wird befüllt. Sie ist aber noch nicht startfähig: Dieses System nutzt "
                             f"proxmox-boot-tool nicht. Führe in der Shell aus: grub-install {new}")
            step("Neue Platte startfähig machen")
            self.make_bootable(suffix(lay["esp"]))

    def make_bootable(self, esp):
        try:
            self.cmd(["proxmox-boot-tool", "format", esp, "--force"], 120)
            _, out, _ = self.sys.run(["proxmox-boot-tool", "status"], 60)
            only_grub = "configured with: grub" in out and "configured with: uefi" not in out
            self.cmd(["proxmox-boot-tool", "init", esp] + (["grub"] if only_grub else []), 600)
            self.sys.run(["udevadm", "settle", "--timeout=10"], 15)
        except Fehler as e:
            raise Fehler("Die Platte ist im Pool, aber noch nicht startfähig. Drücke auf der Übersicht bei dieser Platte auf "
                         f"„Startfähig machen“. Meldung: {e}")

    def do_bootfix(self, a):
        _, p, lf = self.find(a.get("pool"), str(a.get("guid")))
        if lf["boot"] is not False or not lf["_works"]:
            raise Fehler("Bei dieser Platte ist nichts zu tun.")
        esp = next(q for q in lf["_disk"]["parts"] if (q.get("parttype") or "") == ESP)
        if any(esp["mountpoints"] or []):
            raise Fehler("Die Startpartition ist gerade eingehängt.")
        def job(step):
            step("Platte startfähig machen")
            self.make_bootable(esp["path"])
        self.start("Platte startfähig machen", job)

    def do_dismiss(self, a):
        self.job = None

    def start(self, title, fn):
        job = self.job = {"title": title, "steps": [], "state": "run", "error": ""}
        def go():
            try:
                fn(lambda s: (job["steps"].append(s), print("Schritt:", s, flush=True)))
                with self.lock:
                    self.cache = (0, None)
                job["state"] = "done"
            except Exception as e:
                job["error"] = str(e) if isinstance(e, Fehler) else f"Unerwarteter Fehler: {e}"
                job["state"] = "error"
                self.note(f"{title}: nicht abgeschlossen. {job['error']}")
            self.cache = (0, None)
        threading.Thread(target=go, daemon=True).start()


def quiet(fn, *a):
    try:
        fn(*a)
    except OSError:
        pass


def trim_state(note):
    m = re.search(r"\((?:(\d+)% trimmed, (completed|started|suspended)[^)]*?at (\w{3} \w{3}\s+\d+ [\d:]+ \d{4})[^)]*|(untrimmed|trim unsupported))\)", note)
    if not m:
        return None
    if m.group(4):
        return {"state": "never" if m.group(4) == "untrimmed" else "unsupported", "pct": None, "date": None}
    done = m.group(2) == "completed"
    try:
        date = time.mktime(time.strptime(m.group(3), "%a %b %d %H:%M:%S %Y")) if done else None
    except ValueError:
        date = None
    return {"state": "done" if done else "running" if m.group(2) == "started" else "paused", "pct": int(m.group(1)), "date": date}


def strip(o):
    if isinstance(o, dict):
        return {k: strip(v) for k, v in o.items() if not k.startswith("_")}
    return [strip(x) for x in o] if isinstance(o, list) else o


def deutsch(msg):
    for pat, de in ((r"no valid replicas", "Der Pool braucht diese Platte noch, sie kann nicht abgemeldet werden."),
                    (r"device is too small", "Die neue Platte ist zu klein."),
                    (r"is busy|in use and contains", "Die Platte wird gerade benutzt."),
                    (r"dataset already exists", "Einen Snapshot mit diesem Namen gibt es schon."),
                    (r"out of space", "Der Pool ist voll."),
                    (r"currently scrubbing|currently resilver", "Der Pool arbeitet gerade. Bitte warten."),
                    (r"no such pool", "Diesen Pool gibt es nicht mehr.")):
        if re.search(pat, msg):
            return f"{de} (Meldung: {msg})"
    return msg


def save(path, obj, mode=0o600):
    if not os.path.isdir(os.path.dirname(path)):
        return
    fd = os.open(path + ".neu", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(path + ".neu", path)


# ---------------------------------------------------------------- Demo

class DemoSystem(RealSystem):
    """Erfundene Platten im gleichen Aufbau wie ein typischer kleiner Proxmox-Server."""
    demo = True

    def __init__(self):
        self.reset()

    def reset(self):
        G = 10**9
        self.d = {}
        for dev, model, ser, boot in (("sda", "Beispiel_SSD_120GB", "DEMO-A1001", 1), ("sdb", "Muster_SSD_120GB", "DEMO-B2002", 1),
                                      ("sdc", "Beispiel_SSD_120GB", "DEMO-C3003", 0), ("sdd", "Muster_SSD_120GB", "DEMO-D4004", 0)):
            self.d[dev] = {"model": model, "serial": ser, "size": 120 * G, "kind": "boot" if boot else "zfs", "ok": True}
        self.p = {"rpool": [["1001", "sda", "ONLINE", 0], ["1002", "sdb", "ONLINE", 0]], "tank": [["2001", "sdc", "ONLINE", 0], ["2002", "sdd", "ONLINE", 0]]}
        self.names = {g: self.path(d, pool) for pool, v in self.p.items() for g, d, *_ in v}
        self.res, self.scrub, self.uu = {}, {}, {"AAAA-sda", "AAAA-sdb"}
        self.snaps = [("rpool/ROOT/pve-1@vor-update", 312 * 10**6, int(time.time()) - 9 * 86400)]
        self.n = 0
        self.trims = {}
        self.wear = {"DEMO-A1001": 21, "DEMO-B2002": 34, "DEMO-C3003": 46, "DEMO-D4004": 58}
        self.old, self.tests = set(), {}

    def history(self):
        """Erfundener Verlauf, damit Vergleiche und Prognose etwas zeigen."""
        day = lambda n: (datetime.date.today() - datetime.timedelta(days=n)).isoformat()
        return {"disks": {s: {day(n): {"realloc": 0, "pending": 0, "unc": 0, "crc": 0, "wear": w - n // 28, "temp": 30, "hours": 14210 - 24 * n} for n in range(1, 60)}
                          for s, w in self.wear.items()},
                "pools": {"rpool": {day(n): 5347192832 - n * 4 * 10**6 for n in range(1, 60)}, "tank": {day(n): 23300200000 - n * 260 * 10**6 for n in range(1, 60)}}}

    def smart_json(self, dev):
        d = self.d[os.path.basename(dev)]
        s, old = d["serial"], d["serial"] in self.old
        t = self.tests.get(s)
        run = t and time.time() - t[0] < 20
        att = lambda i, n, val, raw: {"id": i, "name": n, "value": val, "worst": val, "thresh": 10 if i == 5 else 0, "when_failed": "", "flags": {"prefailure": i == 5}, "raw": {"value": raw, "string": str(raw)}}
        w = self.wear.get(s, 0) + (33 if old else 0)
        hours = 14210 if s in self.wear else 12
        return {"smart_status": {"passed": True}, "temperature": {"current": 31}, "power_on_time": {"hours": hours}, "power_cycle_count": 38, "rotation_rate": 0,
                "in_smartctl_database": True, "logical_block_size": 512, "endurance_used": {"current_percent": w},
                "ata_smart_attributes": {"table": [att(5, "Reallocated_Sector_Ct", 100 - 6 * old, 14 * old), att(9, "Power_On_Hours", 97, hours), att(194, "Temperature_Celsius", 69, 31),
                                                   att(197, "Current_Pending_Sector", 100, 0), att(198, "Offline_Uncorrectable", 100, 0), att(199, "UDMA_CRC_Error_Count", 100, 0),
                                                   att(231, "SSD_Life_Left", 100 - w, 100 - w), att(241, "Host_Writes_GiB", 100, w * 900)]},
                "ata_smart_data": {"self_test": {"status": {"value": 249 if run else 0, "remaining_percent": 100 - int((time.time() - t[0]) * 5) if run else 0}}},
                "ata_smart_self_test_log": {"standard": {"table": [{"type": {"string": "Extended offline" if t[1] == "long" else "Short offline"}, "status": {"value": 0, "passed": True}, "lifetime_hours": hours}] if t and not run else []}}}

    def mail(self, subject, text):
        pass

    def arc(self):
        return {"size": 3100 * 10**6, "max": 6700 * 10**6, "rate": 97}

    def path(self, dev, pool):
        d = self.d[dev]
        return f"/dev/disk/by-id/ata-{d['model']}_{d['serial']}-part{3 if pool == 'rpool' else 1}"

    def demo_action(self, what):
        if what == "reset":
            self.reset()
        elif what.startswith("fail-"):
            leaf = self.p[what[5:]][0]
            if all(x[2] == "ONLINE" for x in self.p[what[5:]]) and what[5:] not in self.res:
                leaf[2] = "UNAVAIL"
                self.d.pop(leaf[1], None)
        elif what == "age":
            self.old.add("DEMO-D4004")
        elif what in ("plug", "plug-used"):
            self.n += 1
            dev = next(f"sd{c}" for c in "abcdefghijkl" if f"sd{c}" not in self.d)
            self.d[dev] = {"model": "Samsung_SSD_870_EVO_250GB", "serial": f"DEMO-NEU{self.n}", "size": 250 * 10**9,
                           "kind": "ntfs" if what == "plug-used" else "leer", "ok": True}

    def tick(self):
        for pool, (t0, old, new) in list(self.res.items()):
            if time.time() - t0 > 25:
                self.p[pool] = [x for x in self.p[pool] if x[0] != old]
                del self.res[pool]
                self.scrub[pool] = ("resilver", t0, time.time())

    def status(self, guids):
        out = ""
        fmt = lambda t: time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(t))
        for pool, leaves in self.p.items():
            bad = any(x[2] != "ONLINE" for x in leaves)
            st = "DEGRADED" if bad else "ONLINE"
            s = self.scrub.get(pool)
            scan = f"scrub repaired 0B in 00:02:12 with 0 errors on {fmt(time.time() - 12 * 86400)}"
            if pool in self.res:
                pct = min(99.9, (time.time() - self.res[pool][0]) * 4)
                scan = f"resilver in progress since {fmt(time.time())}\n\t21.7G / 21.7G scanned, 9G / 21.7G issued at 400M/s\n\t9G resilvered, {pct:.2f}% done, 00:00:{max(1, int(25 - pct / 4)):02d} to go"
            elif s and s[0] == "scrub" and time.time() - s[1] < 15:
                scan = f"scrub in progress since {fmt(s[1])}\n\t9G / 21G scanned, 9G / 21G issued\n\t0B repaired, {(time.time() - s[1]) * 6.6:.2f}% done, 00:00:10 to go"
            elif s:
                scan = (f"scrub repaired 0B in 00:00:15 with 0 errors on {fmt(s[1] + 15)}" if s[0] == "scrub" else f"resilvered 21.7G in 00:00:25 with 0 errors on {fmt(s[2])}")
            out += f"  pool: {pool}\n state: {st}\n  scan: {scan}\nconfig:\n\n\tNAME STATE READ WRITE CKSUM\n\t{pool} {st} 0 0 0\n\t  {'99' if guids else 'mirror-0'} {st} 0 0 0\n"
            rep = self.res.get(pool)
            t = self.trims.get(pool)
            tn = "  (untrimmed)" if not t else f"  (100% trimmed, completed at {fmt(t + 10)})" if time.time() - t > 10 else f"  ({int((time.time() - t) * 10)}% trimmed, started at {fmt(t)})"
            for g, dev, state, *_ in leaves:
                if rep and g == rep[2]:
                    continue
                ind = "\t    "
                if rep and g == rep[1]:
                    out += f"{ind}{'98' if guids else 'replacing-0'} DEGRADED 0 0 0\n"
                    ind += "  "
                gone = state == "UNAVAIL"
                out += f"{ind}{g if guids or gone else self.names[g]} {state} 0 0 0{'  was ' + self.names[g] if gone else tn}\n"
                if rep and g == rep[1]:
                    out += f"{ind}{rep[2] if guids else self.names[rep[2]]} ONLINE 0 0 0  (resilvering)\n"
            out += "\nerrors: No known data errors\n\n"
        return out

    def run(self, args, timeout=60):
        self.tick()
        a = args
        if a[:2] == ["zpool", "status"]:
            return 0, self.status("-g" in a), ""
        if a[:2] == ["zpool", "list"]:
            return 0, "rpool\t117037858816\t5347192832\t111690665984\t4\t24\toff\ntank\t119185342464\t23300200000\t95885142464\t19\t38\toff\n", ""
        if a[0] == "lsblk":
            r = []
            for k, d in sorted(self.d.items()):
                part = lambda n, **kw: dict({"name": f"{k}{n}", "path": f"/dev/{k}{n}", "type": "part", "size": 1, "model": None, "serial": None, "tran": None,
                                             "fstype": None, "mountpoints": [None], "parttype": None, "partn": n, "uuid": None, "ro": False, "log-sec": 512}, **kw)
                ch = {"zfs": [part(1, fstype="zfs_member"), part(9)], "ntfs": [part(1, fstype="ntfs")], "leer": [],
                      "boot": [part(1), part(2, fstype="vfat", parttype=ESP, uuid=f"AAAA-{k}"), part(3, fstype="zfs_member")]}[d["kind"]]
                r.append(dict(part(""), name=k, path=f"/dev/{k}", type="disk", size=d["size"], model=d["model"], serial=d["serial"], tran="sata", children=ch))
            return 0, json.dumps({"blockdevices": r}), ""
        if a[0] == "smartctl":
            dev = a[-1]
            if "-t" in a:
                self.tests[self.d[os.path.basename(dev)]["serial"]] = (time.time(), a[a.index("-t") + 1])
            elif "-X" in a:
                self.tests.pop(self.d[os.path.basename(dev)]["serial"], None)
            elif "-j" in a:
                return 0, json.dumps(self.smart_json(dev)), ""
            d = self.d[os.path.basename(dev)]
            rows = "".join(f"{x['id']:3} {x['name']:<24}0x0033   {x['value']:03}   {x['worst']:03}   {x['thresh']:03}    -    {x['raw']['string']}\n" for x in self.smart_json(dev)["ata_smart_attributes"]["table"])
            return 0, (f"smartctl 7.4 (Demo, erfundene Werte)\n\n=== START OF INFORMATION SECTION ===\nDevice Model:     {d['model']}\nSerial Number:    {d['serial']}\n\n"
                       "=== START OF READ SMART DATA SECTION ===\nSMART overall-health self-assessment test result: PASSED\n\n"
                       f"ID# ATTRIBUTE_NAME          FLAGS    VALUE WORST THRESH FAIL RAW_VALUE\n{rows}"), ""
        if a[:2] == ["zpool", "trim"]:
            self.trims[a[2]] = time.time()
        if a[:2] == ["zfs", "list"] and "snapshot" in a:
            return 0, "".join(f"{n}\t{u}\t{c}\n" for n, u, c in sorted(self.snaps, key=lambda x: -x[2])), ""
        if a[:2] == ["zfs", "list"]:
            M = 10**6
            rows = [("rpool", "filesystem", 5380, 108000, 0, 5380, "/rpool"), ("rpool/ROOT/pve-1", "filesystem", 5190, 108000, 312, 0, "/"), ("rpool/var-lib-vz", "filesystem", 130, 108000, 0, 0, "/var/lib/vz"),
                    ("tank", "filesystem", 47100, 68400, 0, 47100, "/tank"), ("tank/subvol-100-disk-0", "filesystem", 457, 1690, 0, 0, "/tank/subvol-100-disk-0"),
                    ("tank/subvol-104-disk-0", "filesystem", 3470, 18000, 900, 0, "/tank/subvol-104-disk-0"), ("tank/vm-200-disk-1", "volume", 34900, 92000, 0, 0, "-")]
            return 0, "".join(f"{n}\t{t}\t{u*M}\t{av*M}\t{u*M}\t{s*M}\t{c*M}\t{m}\t1.4{len(n) % 10}\n" for n, t, u, av, s, c, m in rows), ""
        if a[:2] == ["zfs", "snapshot"]:
            if any(x[0] == a[2] for x in self.snaps):
                return 1, "", "dataset already exists"
            self.snaps.append((a[2], 0, int(time.time())))
        if a[:2] == ["zpool", "scrub"]:
            self.scrub[a[2]] = ("scrub", time.time())
        if a[0] == "zpool" and a[1] in ("offline", "online"):
            for x in self.p[a[2]]:
                if x[0] == a[3]:
                    x[2] = a[1].upper()
        if a[0] == "sgdisk" and "-R" in a:
            self.dev(a[-1])["kind"] = "boot"
            time.sleep(1.5)
        if a[:2] == ["zpool", "replace"]:
            pool, old, new = a[3:]
            dev = next(k for k, d in self.d.items() if d["serial"] in new)
            if pool == "tank":
                self.d[dev]["kind"] = "zfs"
            guid = str(random.randrange(10**6))
            self.p[pool].append([guid, dev, "ONLINE", 0])
            self.names[guid] = self.path(dev, pool)
            self.res[pool] = (time.time(), old, guid)
            time.sleep(1)
        if a[:2] == ["proxmox-boot-tool", "init"]:
            time.sleep(2)
            self.uu.add("AAAA-" + next(k for k, d in self.d.items() if d["serial"] in a[2] or k in a[2]))
        return 0, "", ""

    def dev(self, p):
        return next(d for d in self.d.values() if d["serial"] in p)

    def byid(self):
        r = {}
        for k, d in self.d.items():
            b = f"/dev/disk/by-id/ata-{d['model']}_{d['serial']}"
            r[b] = f"/dev/{k}"
            for n in {"boot": (1, 2, 3), "zfs": (1, 9), "ntfs": (1,), "leer": ()}[d["kind"]]:
                r[f"{b}-part{n}"] = f"/dev/{k}{n}"
        return r

    def realpath(self, p):
        return self.byid().get(p)

    def guests(self):
        return {"100": ("Container", "pihole"), "104": ("Container", "nextcloud"), "200": ("VM", "homeassistant")}, {}

    def boot_uuids(self):
        return {x.upper() for x in self.uu}

    def label_guid(self, dev):
        k = re.sub(r"\d+$", "", os.path.basename(dev))
        return next((x[0] for v in self.p.values() for x in v if x[1] == k), None)

    def rescan(self):
        time.sleep(0.5)

    def wait_part(self, path, secs=20):
        return path in self.byid()

    def blink(self, dev, secs=20):
        pass


# ---------------------------------------------------------------- Webserver

def pw_hash(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def make_handler(h, auth):
    sessions, fails, fl = {}, {}, threading.Lock()

    class H(BaseHTTPRequestHandler):
        server_version, sys_version = "ZFS-Helfer", ""
        timeout = 30

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json; charset=utf-8", extra=()):
            data = body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer")) + tuple(extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def lan(self):
            ip = ipaddress.ip_address(self.client_address[0].split("%")[0])
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip in ipaddress.ip_network("100.64.0.0/10"):
                return True
            self.send(403, {"error": "Nur aus dem Heimnetz erreichbar."})
            return False

        def session(self):
            if h.sys.demo:
                return True
            m = re.search(r"zfsh=([\w-]+)", self.headers.get("Cookie") or "")
            if m and sessions.get(m.group(1), 0) > time.time():
                return True
            self.send(401, {"error": "Bitte anmelden."})
            return False

        def do_GET(self):
            if not self.lan():
                return
            if self.path == "/":
                nonce = secrets.token_urlsafe(16)
                csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                return self.send(200, HTML.replace("__NONCE__", nonce), "text/html; charset=utf-8", (("Content-Security-Policy", csp),))
            u = urlsplit(self.path)
            dev = parse_qs(u.query).get("dev", [""])[0]
            fn = {"/api/state": h.public_state, "/api/snapshots": h.snapshots, "/api/disk": lambda: strip(h.detail(dev)), "/api/smartlog": lambda: h.smartlog(dev)}.get(u.path)
            if not fn:
                return self.send(404, {"error": "Nicht gefunden."})
            if self.session():
                self.answer(fn)

        def answer(self, fn):
            try:
                self.send(200, fn())
            except Fehler as e:
                self.send(400, {"error": str(e)})
            except (BrokenPipeError, ConnectionError, ssl.SSLError):
                pass
            except Exception as e:
                import traceback
                traceback.print_exc()
                self.send(500, {"error": f"Unerwarteter Fehler: {type(e).__name__}: {e}"})

        def do_POST(self):
            if not self.lan():
                return
            # Der eigene Header kann von fremden Webseiten nicht mitgeschickt werden.
            if self.headers.get("X-ZFS-Helfer") != "1":
                return self.send(403, {"error": "Abgelehnt."})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if 0 < n < 10000 else {}
                assert isinstance(body, dict)
            except (ValueError, AssertionError):
                return self.send(400, {"error": "Ungültige Anfrage."})
            if self.path == "/api/login":
                return self.login(str(body.get("password", "")))
            if not self.session():
                return
            if self.path == "/api/logout":
                m = re.search(r"zfsh=([\w-]+)", self.headers.get("Cookie") or "")
                if m:
                    sessions.pop(m.group(1), None)
                return self.send(200, {"ok": True})
            if self.path == "/api/demo" and h.sys.demo:
                h.sys.demo_action(str(body.get("what")))
                h.smart.clear()
                h.cache = (0, None)
                return self.send(200, {"ok": True})
            if self.path.startswith("/api/do/"):
                return self.answer(lambda: h.action(self.path[8:], body))
            self.send(404, {"error": "Nicht gefunden."})

        def login(self, pw):
            ip, now = self.client_address[0], time.time()
            with fl:
                fails[ip] = [t for t in fails.get(ip, []) if now - t < 300]
                if len(fails[ip]) >= 6:
                    return self.send(429, {"error": "Zu viele Versuche. Bitte 5 Minuten warten."})
                if not (auth and hmac.compare_digest(pw_hash(pw, bytes.fromhex(auth["salt"])), auth["hash"])):
                    fails[ip].append(now)
                    return self.send(401, {"error": "Das Passwort stimmt nicht."})
                fails.pop(ip, None)
                for k in [k for k, v in sessions.items() if v < now]:
                    del sessions[k]
                tok = secrets.token_urlsafe(32)
                sessions[tok] = now + 12 * 3600
            self.send(200, {"ok": True}, extra=(("Set-Cookie", f"zfsh={tok}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200"),))
    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, addr):      # abgebrochene Verbindungen sind normal
        if not isinstance(sys.exc_info()[1], (OSError, ssl.SSLError)):
            super().handle_error(request, addr)


def serve():
    auth = json.load(open(f"{DATA}/auth.json"))
    h = Helfer(RealSystem(), DATA)
    threading.Thread(target=h.watch, daemon=True).start()
    srv = Server(("0.0.0.0", PORT), make_handler(h, auth))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{DATA}/cert.pem", f"{DATA}/key.pem")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    print(f"ZFS-Helfer {VERSION} läuft auf Port {PORT}", flush=True)
    srv.serve_forever()


def demo():
    h = Helfer(DemoSystem(), "/nicht/vorhanden")
    h.hist = h.sys.history()
    srv = Server(("127.0.0.1", PORT), make_handler(h, None))
    print(f"Demo läuft: http://127.0.0.1:{PORT}  (beenden mit Strg+C)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def set_password():
    while True:
        a = getpass.getpass("Passwort für die Oberfläche (mindestens 10 Zeichen): ")
        if len(a) < 10:
            print("Zu kurz.")
        elif a != getpass.getpass("Noch einmal: "):
            print("Die beiden Eingaben sind verschieden.")
        else:
            break
    salt = secrets.token_bytes(16)
    save(f"{DATA}/auth.json", {"salt": salt.hex(), "hash": pw_hash(a, salt)})


def need_root():
    if os.geteuid():
        sys.exit("Bitte als root ausführen.")


def install():
    need_root()
    if not shutil.which("zpool"):
        sys.exit("Hier gibt es kein ZFS (der Befehl zpool fehlt).")
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(PROG), exist_ok=True)
    if not os.path.exists(f"{DATA}/auth.json"):
        set_password()
    if os.path.realpath(__file__) != PROG:
        shutil.copyfile(os.path.realpath(__file__), PROG)
    os.chmod(PROG, 0o755)
    host = socket.gethostname()
    if not os.path.exists(f"{DATA}/key.pem"):
        old = os.umask(0o077)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", f"/CN={host}",
                        "-addext", f"subjectAltName=DNS:{host}", "-keyout", f"{DATA}/key.pem", "-out", f"{DATA}/cert.pem"],
                       check=True, capture_output=True)
        os.umask(old)
    with open(UNIT, "w") as f:
        f.write(f"[Unit]\nDescription=ZFS-Helfer Weboberflaeche\nAfter=network.target zfs.target pve-cluster.service\n\n"
                f"[Service]\nExecStart=/usr/bin/python3 -I {PROG} serve\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "-q", "zfs-helfer"], check=True)
    subprocess.run(["systemctl", "restart", "zfs-helfer"], check=True)
    time.sleep(2)
    if subprocess.run(["systemctl", "is-active", "-q", "zfs-helfer"]).returncode:
        sys.exit("Der Dienst ist nicht gestartet. Details: journalctl -u zfs-helfer -n 30")
    ips = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
    print("\nFertig. Im Browser öffnen:")
    for ip in [x for x in ips if ":" not in x][:3] or [host]:
        print(f"  https://{ip}:{PORT}")
    print("Der Browser warnt beim ersten Mal vor dem selbst erstellten Zertifikat. Das ist hier normal.")


def uninstall():
    need_root()
    subprocess.run(["systemctl", "disable", "--now", "zfs-helfer"])
    for p in (UNIT, PROG):
        if os.path.exists(p):
            os.remove(p)
    shutil.rmtree(DATA, ignore_errors=True)
    subprocess.run(["systemctl", "daemon-reload"])
    print("ZFS-Helfer ist entfernt. An deinen Pools wurde nichts geändert.")


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "passwort":
        need_root()
        set_password()
        subprocess.run(["systemctl", "restart", "zfs-helfer"])
        print("Passwort geändert.")
    elif what in ("serve", "install", "uninstall", "demo"):
        {"serve": serve, "install": install, "uninstall": uninstall, "demo": demo}[what]()
    else:
        print(__doc__)


HTML = r"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZFS-Helfer</title>
<style>
:root{color-scheme:light dark;--bg:#e8ecef;--panel:#fbfcfd;--sunk:#dde3e7;--line:#c5ced4;--ink:#16232b;--mute:#52636e;--act:#0b5f73;--on:#fff;--ok:#1d7f53;--warn:#a65f00;--crit:#bb2b2b;--sled:#f1f4f6;--mono:ui-monospace,"Cascadia Mono",Menlo,Consolas,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#121b21;--panel:#1b272e;--sunk:#0e161b;--line:#33434d;--ink:#e4ebef;--mute:#9db0bb;--act:#6cc3d6;--on:#0c1a20;--ok:#58c793;--warn:#eda848;--crit:#ff8177;--sled:#24323a}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main,.top{max-width:1040px;margin:auto;padding:0 20px}
.top{display:flex;align-items:baseline;gap:12px;padding-top:22px;padding-bottom:18px}
.top b{font-size:19px}.top span{color:var(--mute)}.top button{margin-left:auto}
h2,h3,p{margin:0}h2{font-size:26px;line-height:1.25;text-wrap:balance}h3{font-size:17px}
button,input,select{font:inherit;color:inherit}
button{border:1px solid var(--line);background:var(--panel);border-radius:6px;padding:7px 14px;cursor:pointer;min-height:40px}
button:hover:not(:disabled){border-color:var(--act)}
button.go{background:var(--act);border-color:var(--act);color:var(--on);font-weight:600}
button.link{border:0;background:none;color:var(--act);padding:4px 0;text-decoration:underline;text-underline-offset:3px}
button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:3px solid var(--act);outline-offset:2px}
input[type=text],input[type=password],select{border:1px solid var(--line);background:var(--panel);border-radius:6px;padding:8px 10px;min-height:40px;max-width:100%}
.pool{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:22px;overflow:hidden}
.pool>div{padding:20px 24px}
.head{display:grid;grid-template-columns:1fr auto;gap:6px 20px;align-items:start}
.head p{color:var(--mute);max-width:64ch;margin-top:4px}
.tag{font:600 14px var(--mono);color:var(--mute)}
.ok h2{color:var(--ok)}.warn h2{color:var(--warn)}.crit h2{color:var(--crit)}
.bay{background:var(--sunk);display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:12px}
.sled{background:var(--sled);border:1px solid var(--line);border-radius:6px;padding:14px 16px 12px;display:grid;grid-template-columns:14px 1fr;gap:2px 12px;align-content:start}
.sled.gone{background:none;border-style:dashed}
.led{width:12px;height:12px;border-radius:50%;margin-top:7px;background:var(--ok)}
.led.warn{background:var(--warn)}.led.crit{background:none;border:3px solid var(--crit)}
.sled .c{min-width:0}.sled b{display:block;overflow-wrap:anywhere}
.sn{font:14px var(--mono);overflow-wrap:anywhere}
.meta{color:var(--mute);font-size:14px}
.row{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center}.sled .row{margin-top:8px}
.bar{height:12px;background:var(--sunk);border-radius:6px;overflow:hidden;margin:8px 0}
.bar i{display:block;height:100%;background:var(--act)}
.foot{display:grid;grid-template-columns:1fr 1fr;gap:20px 40px}
@media(max-width:700px){.foot{grid-template-columns:1fr}.head{grid-template-columns:1fr}.pool>div{padding:16px}}
details{border-top:1px solid var(--line)}summary{padding:14px 24px;cursor:pointer;font-weight:600}
.scroll{overflow-x:auto;padding:0 24px 18px}
table{border-collapse:collapse;width:100%;font-size:15px}
th{font-weight:600;text-align:left;color:var(--mute);font-size:14px}
th,td{padding:7px 14px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td .meta{overflow-wrap:anywhere}
dialog{border:0;border-radius:12px;background:var(--panel);color:var(--ink);padding:0;width:min(780px,calc(100vw - 24px));max-height:calc(100vh - 24px)}
dialog::backdrop{background:#0a1216b0}
.dh{position:sticky;top:0;background:var(--panel);display:flex;gap:16px;justify-content:space-between;align-items:start;padding:20px 24px 14px;border-bottom:1px solid var(--line);z-index:1}
.dh h2{font-size:21px}.db{padding:8px 24px 24px}
ol.steps{list-style:none;margin:0;padding:0}
ol.steps>li{padding:18px 0 18px 46px;position:relative;border-bottom:1px solid var(--line)}
ol.steps>li:last-child{border:0}
ol.steps>li>.no{position:absolute;left:0;top:15px;width:30px;height:30px;border-radius:50%;border:2px solid var(--line);display:grid;place-items:center;font-weight:700;font-size:15px}
li.now>.no{background:var(--act);border-color:var(--act);color:var(--on)}li.done>.no{border-color:var(--ok);color:var(--ok)}
li.later{color:var(--mute)}
li p{margin:6px 0 10px;max-width:62ch}
.plate{border:2px solid var(--ink);border-radius:6px;padding:10px 14px;margin:10px 0;display:inline-block;max-width:100%}
.plate .sn{font-size:20px;font-weight:700}
.pick{display:flex;gap:12px;align-items:start;border:1px solid var(--line);border-radius:6px;padding:10px 14px;margin:8px 0;cursor:pointer}
.pick:has(input:checked){border-color:var(--act);box-shadow:inset 0 0 0 1px var(--act)}
.pick.no{opacity:.75;cursor:default}
.pick input{margin-top:6px;width:18px;height:18px}
.note{border-left:4px solid var(--warn);padding:4px 0 4px 14px;margin:10px 0}.note.crit{border-color:var(--crit)}
.err{color:var(--crit);font-weight:600}
.hl{font-weight:600}.hl::before{content:"";display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:8px;background:currentColor}
.l0{color:var(--ok)}.l1{color:var(--warn)}.l2,.l3{color:var(--crit)}.ln{color:var(--mute)}
ul.why{margin:8px 0 0;padding-left:20px;max-width:64ch}ul.why li{margin:4px 0}
.db h3{margin:24px 0 6px}.db .scroll{padding:0}.db details{border:0}.db summary{padding:12px 0}
pre{font:13px/1.45 var(--mono);background:var(--sunk);border-radius:6px;padding:12px;overflow:auto;max-height:420px;margin:0}
.tabs{display:flex;gap:4px;padding:8px 24px 0;border-bottom:1px solid var(--line)}
.tabs button{border:0;border-bottom:3px solid transparent;border-radius:0;background:none;color:var(--mute);font-weight:600}
.tabs button[aria-selected=true]{color:var(--ink);border-color:var(--act)}
#smartlog{max-height:60vh;user-select:text}
.panel{padding:20px 24px}.panel h2,.ph{font-size:20px}.ph{padding:20px 24px 10px}
code{font:14px var(--mono);background:var(--sunk);padding:2px 6px;border-radius:4px;overflow-wrap:anywhere}
#login{max-width:360px;margin:12vh auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:28px}
#login input{width:100%;margin:6px 0 14px}#login h2{margin-bottom:14px}
#msg{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);background:var(--ink);color:var(--bg);border-radius:8px;padding:12px 18px;max-width:min(620px,calc(100vw - 32px));z-index:9}
.demo{background:var(--sunk);border:1px dashed var(--mute);border-radius:10px;padding:12px 18px;margin-bottom:18px}
</style></head><body>
<form id="login" hidden><h2>ZFS-Helfer</h2><label>Passwort<input type="password" id="pw" autocomplete="current-password"></label><button class="go">Anmelden</button><p class="err" id="lerr" role="alert"></p></form>
<div id="app" hidden><header class="top"><b>ZFS-Helfer</b><span id="host"></span><button class="link" data-a="logout" id="lo">Abmelden</button></header><main id="main"></main></div>
<dialog id="dlg" aria-labelledby="dt"></dialog>
<div id="msg" role="status" hidden></div>
<script nonce="__NONCE__">
"use strict";
const $=s=>document.querySelector(s),esc=s=>String(s??"").replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
let S=null,snaps=null,W=null,H=null,open={},timer,shown={};
const size=n=>{if(n==null)return"?";const u=["B","KB","MB","GB","TB","PB"];let i=0;while(n>=1000&&i<5){n/=1000;i++}return n.toLocaleString("de-DE",{maximumFractionDigits:n<100&&i>1?1:0})+" "+u[i]};
const day=t=>new Date(t*1000).toLocaleString("de-DE",{dateStyle:"medium",timeStyle:"short"});
const set=(el,html,key)=>{if(shown[key]!==html){shown[key]=html;const a=document.activeElement,id=a&&el.contains(a)?a.id:null,p=id&&a.selectionStart;el.innerHTML=html;if(id){const n=document.getElementById(id);if(n){n.focus();try{n.setSelectionRange(p,p)}catch{}}}}};
let mt;function say(t){const m=$("#msg");m.textContent=t;m.hidden=false;clearTimeout(mt);mt=setTimeout(()=>m.hidden=true,Math.max(5000,t.length*70))}
async function api(path,body){const r=await fetch(path,body?{method:"POST",headers:{"X-ZFS-Helfer":"1","Content-Type":"application/json"},body:JSON.stringify(body)}:{});let j={};try{j=await r.json()}catch{}
 if(r.status===401&&path!=="/api/login"){login();throw Error("Bitte anmelden.")}if(!r.ok)throw Error(j.error||"Der Server hat mit Fehler "+r.status+" geantwortet.");return j}
function login(){clearTimeout(timer);$("#app").hidden=true;$("#login").hidden=false;if($("#dlg").open)$("#dlg").close();$("#pw").focus()}
$("#login").onsubmit=async e=>{e.preventDefault();$("#lerr").textContent="";try{await api("/api/login",{password:$("#pw").value});$("#pw").value="";load()}catch(x){$("#lerr").textContent=x.message}};
let busy=false;
async function load(){clearTimeout(timer);if(busy){timer=setTimeout(load,300);return}busy=true;try{S=await api("/api/state");if(H&&H.d){try{H.d=await api("/api/disk?dev="+encodeURIComponent(H.dev))}catch(x){H.err=x.message}}if(!snaps)snaps=await api("/api/snapshots");$("#login").hidden=true;$("#app").hidden=false;draw()}
 catch(e){if(!$("#login").hidden){busy=false;return}$("#app").hidden=false;if(!S)set($("#main"),`<p class="err">${esc(e.message)}</p>`,"main");else say("Aktualisieren hat nicht geklappt: "+e.message)}
 busy=false;timer=setTimeout(load,W||(H&&H.d&&H.d.values.running!=null)?2500:6000)}
const STATE={ONLINE:"Läuft",DEGRADED:"Macht Fehler",OFFLINE:"Abgemeldet",UNAVAIL:"Fehlt",REMOVED:"Herausgezogen",FAULTED:"Ausgefallen",AVAIL:"Reserve",INUSE:"Reserve im Einsatz"};
const DEAD=["OFFLINE","UNAVAIL","REMOVED","FAULTED"];
const nm=l=>l.model||l.short;
const badge=h=>`<span class="hl ${h.level==null?"ln":"l"+h.level}">${esc(h.label)}</span>`;
const yrs=h=>(h/8766).toLocaleString("de-DE",{maximumFractionDigits:1})+" Jahre";
const pct=n=>n.toLocaleString("de-DE",{maximumFractionDigits:0})+" %";
function sled(p,l){const dead=DEAD.includes(l.state),e=l.err.reduce((a,b)=>a+b,0),sm=l.health,lv=dead||(sm&&sm.level>=2)?"crit":(e||l.state==="DEGRADED"||l.boot===false||(sm&&sm.level===1))?"warn":"";
 const hl=l.health;const m=[STATE[l.state]||l.state];if(l.note.includes("resilver"))m[0]="Wird befüllt";if(l.size)m.push(size(l.size));if(l.dev)m.push(l.dev.replace("/dev/",""));if(sm&&sm.temp)m.push(sm.temp+" °C");if(sm&&sm.hours)m.push((sm.hours/8766).toLocaleString("de-DE",{maximumFractionDigits:1})+" Jahre gelaufen");if(l.boot)m.push("startfähig");
 const w=[];if(e)w.push(`${e} Fehler gezählt`);if(l.boot===false)w.push("Von dieser Platte kann der Server noch nicht starten");
 const d=`data-pool="${esc(p.name)}" data-guid="${esc(l.guid)}"`;
 return `<div class="sled ${dead&&!l.present?"gone":""}"><i class="led ${lv}"></i><div class="c"><b>${esc(nm(l))}</b><div class="sn">${esc(l.serial||l.short)}</div><div class="meta">${esc(m.join(" · "))}</div>${hl?`<div>${badge(hl)}${hl.wear!=null?`<span class="meta"> · ${Math.max(0,100-hl.wear)} % Lebensdauer übrig</span>`:""}</div>`:""}${w.map(x=>`<div class="err">${esc(x)}</div>`).join("")}<div class="row">${hl?`<button class="link" data-a="disk" data-dev="${esc(l.dev)}">Gesundheit ansehen</button>`:""}${l.replacing||["cache","logs","spares"].includes(l.section)?"":`<button class="${dead?"go":"link"}" data-a="wiz" ${d}>${dead?"Platte ersetzen":"Austauschen"}</button>`}${l.canOnline?`<button class="link" data-a="online" ${d}>Wieder anmelden</button>`:""}${e?`<button class="link" data-a="clear" ${d}>Fehlerzähler zurücksetzen</button>`:""}${l.boot===false&&!dead?`<button class="link" data-a="bootfix" ${d}>Startfähig machen</button>`:""}</div></div></div>`}
function scan(s){const k=s.kind==="resilver"?"Kopieren":"Prüfung";if(s.running)return `<b>${k} läuft${s.pct!=null?": "+s.pct.toLocaleString("de-DE",{maximumFractionDigits:0})+" %":""}</b><div class="bar"><i style="width:${s.pct||0}%"></i></div><div class="meta">${s.eta?"Noch etwa "+esc(s.eta):"Restzeit wird noch berechnet"}</div>`;
 if(!s.date)return `<b>Noch nie geprüft</b>`;return `<b>${s.kind==="resilver"?"Zuletzt neu befüllt":"Zuletzt geprüft"}</b><div>${day(s.date)}, ${s.errors?`<span class="err">${s.errors} Fehler</span>`:"keine Fehler"}</div>`}
function trim(p,id){const t=p.trim;if(!t)return"";return `<div style="margin-top:10px"><b>SSD aufräumen (TRIM)</b><div>${t.pct!=null?"Läuft: "+t.pct+" %":t.date?"Zuletzt "+day(t.date):"Noch nicht ausgeführt"}${t.auto?" · läuft automatisch mit":""}</div>${t.pct!=null||p.scan.running?"":`<button class="link" data-a="trim" data-pool="${id}">Jetzt aufräumen</button>`}<div class="meta">Meldet der SSD, welche Bereiche frei sind. Das hält sie schnell und schont sie.</div></div>`}
function disks(){return `<section class="pool"><h2 class="ph">Alle Festplatten</h2><div class="scroll"><table><tr><th>Platte</th><th>Gesundheit</th><th>Verwendung</th><th class="num">Lebensdauer übrig</th><th class="num">Temperatur</th><th class="num">Alter</th><th></th></tr>${S.disks.map(d=>`<tr><td>${esc(d.model)}<div class="meta">${esc(d.serial||"ohne Seriennummer")} · ${size(d.size)} · ${esc(d.dev.slice(5))}</div></td><td>${badge(d.health)}</td><td>${esc(d.use)}</td><td class="num">${d.health.wear!=null?Math.max(0,100-d.health.wear)+" %":"–"}</td><td class="num">${d.health.temp?d.health.temp+" °C":"–"}</td><td class="num">${d.health.hours!=null?yrs(d.health.hours):"–"}</td><td><button class="link" data-a="disk" data-dev="${esc(d.dev)}">Ansehen</button></td></tr>`).join("")}</table></div></section>`}
function system(){const a=S.arc;return `<section class="pool"><div class="foot panel"><div><h2>Warnungen</h2><p style="margin:6px 0 10px">Das Tool prüft alle 25 Minuten Platten und Pools. Wird etwas schlechter, steht es im Protokoll. Auf Wunsch schickt es auch eine Nachricht über die Benachrichtigungen von Proxmox.</p><p><b>Nachrichten sind ${S.mail?"an":"aus"}.</b></p><div class="row" style="margin-top:8px"><button data-a="mail" data-on="${S.mail?"":"1"}">${S.mail?"Ausschalten":"Einschalten"}</button><button class="link" data-a="mailtest">Testnachricht senden</button></div></div>
 ${a?`<div><h2>ZFS-Cache im Arbeitsspeicher</h2><p style="margin-top:6px"><b>${size(a.size)} von höchstens ${size(a.max)}</b></p><div class="bar"><i style="width:${Math.min(100,a.size/a.max*100)}%"></i></div><p class="meta">${a.rate!=null?a.rate+" % der Zugriffe kamen direkt aus dem Arbeitsspeicher. ":""}Es ist normal, dass ZFS viel davon belegt. Brauchen VMs mehr, gibt es einen Teil wieder her.</p></div>`:""}</div>
 <details data-k="log" ${open.log?"open":""}><summary>Protokoll (${S.log.length})</summary><div class="scroll">${S.log.length?`<table>${S.log.map(x=>`<tr><td style="white-space:nowrap">${day(x.t)}</td><td>${esc(x.text)}</td></tr>`).join("")}</table>`:"<p>Noch keine Einträge.</p>"}</div></details></section>`}
/* ---- Gesundheit einer Platte ---- */
const KEYS=[["realloc","Reallocated Sectors","Defekte Stellen, für die Reserve eingesprungen ist. Sollte 0 sein und nicht wachsen."],["pending","Current Pending Sectors","Lassen sich gerade nicht sicher lesen. Sollte 0 sein."],["unc","Offline Uncorrectable","Endgültig nicht mehr lesbar. Sollte 0 sein."],["reported","Reported Uncorrectable Errors","Lesefehler, die die Platte nicht selbst beheben konnte. Sollte 0 sein."],["media","Media Errors","Datenfehler, die die Platte gezählt hat. Sollte 0 sein."],["crc","CRC Errors","Übertragungsfehler. Liegen fast immer am Kabel, nicht an der Platte."],["wear","Percentage Used","Angabe des Herstellers. 100 % heißt: vorgesehene Schreibmenge erreicht, nicht sofort kaputt.",x=>x+" %"],["spare","Available Spare","Ersatzspeicher, den die Platte noch hat.",x=>x+" %"],["written","Data Written","SSDs altern vor allem durch Schreiben.",size],["temp","Temperature","SSDs bis etwa 70 °C, Festplatten bis etwa 50 °C.",x=>x+" °C"],["hours","Power-On Time","So lange lief die Platte insgesamt.",yrs],["cycles","Power Cycle Count","Wie oft die Platte eingeschaltet wurde."]];
function healthDlg(){const d=H.d;if(!d){set($("#dlg"),`<div class="dh"><h2 id="dt">Platte wird ausgelesen …</h2><button data-a="close">Schließen</button></div><div class="db">${H.err?`<p class="err" style="margin-top:14px">${esc(H.err)}</p>`:""}</div>`,"dlg");if(!$("#dlg").open)$("#dlg").showModal();return}
 const h=d.health,v=d.values,p=d.past,dv=`data-dev="${esc(d.dev)}"`,R={ok:"Passed",fehler:"Failed",abbruch:"Aborted"};
 const rows=KEYS.filter(k=>v[k[0]]!=null).map(([k,n,t,f])=>`<tr><td>${n}<div class="meta">${t}</div></td><td class="num">${(f||(x=>x.toLocaleString("de-DE")))(v[k])}</td>${p?`<td class="num">${p[k]!=null?(f||(x=>x.toLocaleString("de-DE")))(p[k]):"–"}</td>`:""}</tr>`).join("");
 const b=`<div class="dh"><div><span class="tag">${esc(d.serial||d.dev)}</span><h2 id="dt">${esc(d.model)}</h2><span class="meta">${size(d.size)} · ${esc(d.use)}</span></div><button data-a="close">Schließen</button></div><div class="tabs" role="tablist">${[["","Übersicht"],["log","SMART-Log"]].map(([k,n])=>`<button role="tab" id="tab-${k||"main"}" aria-selected="${(H.tab||"")===k}" data-a="tab" data-tab="${k}" ${dv}>${n}</button>`).join("")}</div><div class="db" role="tabpanel">${H.tab==="log"?`<div class="row" style="margin:16px 0 10px"><button class="go" data-a="copy" ${H.log?"":"disabled"}>Alles kopieren</button><button data-a="smartlog" ${dv}>Neu auslesen</button></div>${H.logErr?`<p class="err">${esc(H.logErr)}</p>`:H.log==null?"<p>Wird ausgelesen …</p>":`<pre id="smartlog" tabindex="0">${esc(H.log)}</pre><p class="meta" style="margin-top:10px">Entspricht dem Befehl <code>smartctl -x ${esc(d.dev)}</code> in der Shell. Das Log enthält die Seriennummer der Platte.</p>`}</div>`:`
 <h3 style="font-size:22px;margin-top:16px">${badge(h)}</h3><p>${esc(h.advice)}</p>${h.reasons.length?`<ul class="why">${h.reasons.map(x=>`<li>${esc(x.text)}</li>`).join("")}</ul>`:""}
 ${h.left!=null?`<p style="margin-top:10px">Wenn du sie weiter so nutzt wie bisher, ist die vorgesehene Lebensdauer in ${h.left>10?"mehr als 10 Jahren":"etwa "+(h.left<1?Math.max(1,Math.round(h.left*12))+" Monaten":h.left.toLocaleString("de-DE",{maximumFractionDigits:0})+" Jahren")} aufgebraucht. Das ist nur eine grobe Schätzung.</p>`:""}
 ${v.ok&&v.ssd&&v.wear==null?`<p class="meta" style="margin-top:10px">Zur Abnutzung liefert dieses Modell keine verlässliche Angabe. Achte deshalb besonders auf Fehler und Selbsttests.</p>`:""}
 <div class="row" style="margin-top:14px">${d.guid&&h.level>=2?`<button class="go" data-a="wiz" data-pool="${esc(d.pool)}" data-guid="${esc(d.guid)}">Platte ersetzen</button>`:""}<button data-a="reread" ${dv}>Neu auslesen</button></div>
 ${rows?`<h3>Wichtige Werte</h3><div class="scroll"><table><tr><th>Wert</th><th class="num">Heute</th>${p?`<th class="num">Am ${new Date(p.day).toLocaleDateString("de-DE")}</th>`:""}</tr>${rows}</table></div>${p?"":`<p class="meta">Vergleiche mit früher erscheinen ab morgen.</p>`}`:""}
 ${v.ok?`<h3>Selbsttest</h3><p>Die Platte prüft sich dabei selbst. Deine Daten bleiben unverändert, der Server läuft weiter.</p>${v.running!=null?`<p style="margin-top:8px"><b>Test läuft: ${v.running} %</b></p><div class="bar"><i style="width:${v.running}%"></i></div><button class="link" data-a="selftest" data-kind="abort" ${dv}>Abbrechen</button>`:`<div class="row" style="margin-top:8px"><button data-a="selftest" data-kind="short" ${dv}>Kurzer Test (etwa 2 Minuten)</button><button data-a="selftest" data-kind="long" ${dv}>Langer Test (kann Stunden dauern)</button></div>`}
 ${v.tests.length?`<table style="margin-top:12px"><tr><th>Self-test</th><th>Result</th><th class="num">Power-On Hours</th></tr>${v.tests.slice(0,8).map(t=>`<tr><td>${t.long?"Extended":"Short"}</td><td class="${t.result==="fehler"?"err":""}">${R[t.result]}</td><td class="num">${t.hours!=null?t.hours.toLocaleString("de-DE")+" h":"–"}</td></tr>`).join("")}</table>`:`<p class="meta" style="margin-top:8px">Noch kein abgeschlossener Test.</p>`}`:""}
 ${v.attrs.length?`<details data-k="attrs" ${open.attrs?"open":""}><summary>All SMART Attributes (${v.attrs.length})</summary><div class="scroll"><table><tr><th class="num">ID</th><th>Attribute</th><th class="num">Value</th><th class="num">Worst</th><th class="num">Threshold</th><th class="num">Raw Value</th></tr>${v.attrs.map(a=>`<tr><td class="num">${a.id}</td><td class="${a.failed==="now"?"err":""}">${esc(a.name)}</td><td class="num">${a.value??"–"}</td><td class="num">${a.worst??"–"}</td><td class="num">${a.thresh??"–"}</td><td class="num">${esc(a.raw)}</td></tr>`).join("")}</table></div></details>`:""}
 <p class="meta" style="margin-top:14px">Ausgelesen: ${v.at?day(v.at):"–"}</p></div>`}`;
 const pre=$("#dlg pre"),sc=[$("#dlg").scrollTop,pre?pre.scrollTop:0];set($("#dlg"),b,"dlg");$("#dlg").scrollTop=sc[0];if($("#dlg pre"))$("#dlg pre").scrollTop=sc[1];if(!$("#dlg").open)$("#dlg").showModal()}
function pool(p){const v=p.verdict,ds=S.datasets.filter(d=>d.name===p.name||d.name.startsWith(p.name+"/")),root=ds.find(d=>d.name===p.name),tot=root?root.used+root.avail:p.size,us=root?root.used:p.alloc;
 const list=ds.filter(d=>d.own>1e6).sort((a,b)=>b.own-a.own),sn=(snaps?.list||[]).filter(x=>x.name.startsWith(p.name+"/")||x.name.startsWith(p.name+"@"));
 const mine=ds.filter(d=>!d.isGuest&&d.type==="filesystem");const id=esc(p.name);
 return `<section class="pool ${v.level}"><div class="head"><div><span class="tag">${id}</span><h2>${esc(v.title)}</h2><p>${esc(v.text)}</p></div>${v.guid&&!p.scan.running?`<button class="go" data-a="wiz" data-pool="${id}" data-guid="${esc(v.guid)}">Platte ersetzen</button>`:""}</div>
 <div class="bay">${p.leaves.map(l=>sled(p,l)).join("")}</div>
 <div class="foot"><div><b>${size(us)} von ${size(tot)} vergeben</b><div class="bar"><i style="width:${tot?us/tot*100:0}%"></i></div><div class="meta">Tatsächlich beschrieben: ${size(p.alloc)}${us>p.alloc*1.2?". Der Rest ist reserviert, meist für VM-Platten.":""}</div>${p.forecast?`<div class="meta">${p.forecast.days!=null&&p.forecast.days<1100?`Wächst um etwa ${size(p.forecast.month)} im Monat. Zu 80 % voll in etwa ${p.forecast.days<60?Math.round(p.forecast.days)+" Tagen":Math.round(p.forecast.days/30)+" Monaten"}.`:"Der Belegung nach reicht der Platz noch jahrelang."}</div>`:""}</div>
 <div>${scan(p.scan)}${p.scan.running?"":`<button class="link" data-a="scrub" data-pool="${id}">Jetzt prüfen</button>`}${trim(p,id)}</div></div>
 <details data-k="d-${id}" ${open["d-"+p.name]?"open":""}><summary>Was belegt den Platz?</summary><div class="scroll"><table><tr><th>Bereich</th><th class="num">Belegt</th><th class="num">davon Snapshots</th><th class="num">Ohne Kompression</th></tr>${list.map(d=>`<tr><td>${esc(d.guest||(d.mount==="/"?"Proxmox-System":d.name))}<div class="meta">${esc(d.name)}</div></td><td class="num">${size(d.own)}</td><td class="num">${size(d.snaps)}</td><td class="num">${size(d.own*d.ratio)}</td></tr>`).join("")}</table></div></details>
 <details data-k="s-${id}" ${open["s-"+p.name]?"open":""}><summary>Snapshots (${sn.length})</summary><div class="scroll"><p class="meta">Ein Snapshot merkt sich den jetzigen Stand. Für VMs und Container machst du Snapshots direkt in Proxmox.</p>
 <div class="row" style="margin:12px 0"><select id="ds-${id}" aria-label="Bereich">${mine.map(d=>`<option value="${esc(d.name)}" ${d.mount==="/"?"selected":""}>${esc(d.mount==="/"?"Proxmox-System ("+d.name+")":d.name)}</option>`).join("")}</select><button data-a="snap" data-pool="${id}">Snapshot erstellen</button></div>
 ${sn.length?`<table><tr><th>Name</th><th>Erstellt</th><th class="num">Belegt</th><th></th></tr>${sn.map(x=>`<tr><td><span class="sn">${esc(x.name)}</span></td><td>${day(x.date)}</td><td class="num">${size(x.used)}</td><td><button class="link" data-a="sinfo" data-n="${esc(x.name)}">Löschen oder zurückrollen</button></td></tr>`).join("")}</table>`:`<p>Noch keine Snapshots.</p>`}</div></details></section>`}
function draw(){$("#host").textContent=S.host;$("#lo").hidden=S.demo;
 const j=S.job&&!W?`<div class="demo"><b>${esc(S.job.title)}: ${{run:"läuft …",done:"fertig",error:"nicht abgeschlossen"}[S.job.state]}</b> ${esc(S.job.error||(S.job.state==="run"?S.job.steps.at(-1):""))} ${S.job.state==="run"?"":`<button class="link" data-a="dismiss">Ausblenden</button>`}</div>`:"";
 const d=S.demo?`<div class="demo"><b>Demo mit erfundenen Platten</b><div class="row" style="margin-top:8px"><button data-a="demo" data-w="fail-tank">Platte in tank ausfallen lassen</button><button data-a="demo" data-w="fail-rpool">Platte in rpool ausfallen lassen</button><button data-a="demo" data-w="age">Platte altern lassen</button><button data-a="demo" data-w="plug">Leere Platte anstecken</button><button data-a="demo" data-w="plug-used">Gebrauchte Platte anstecken</button><button data-a="demo" data-w="reset">Von vorn</button></div></div>`:"";
 const rank={crit:0,warn:1,ok:2},ps=[...S.pools].sort((a,b)=>rank[a.verdict.level]-rank[b.verdict.level]);
 const sel={};document.querySelectorAll("main select").forEach(s=>sel[s.id]=s.value);
 set($("#main"),j+d+(ps.map(pool).join("")||"<p>Keine Pools gefunden.</p>")+disks()+system(),"main");
 for(const k in sel){const s=document.getElementById(k);if(s)s.value=sel[k]}
 if(W)wizard();else if(H)healthDlg()}
/* ---- Plattentausch ---- */
function step(n,st,title,body){return `<li class="${st}"><span class="no">${st==="done"?"✓":n}</span><h3>${title}</h3>${st==="later"?"":body}</li>`}
function wizard(){const p=S.pools.find(x=>x.name===W.pool),l=p&&p.leaves.find(x=>x.guid===W.guid);if(l&&!l.replacing)W.last=l;const o=W.last;
 const head=`<div class="dh"><div><span class="tag">${esc(W.pool)}</span><h2 id="dt">Platte austauschen</h2></div><button data-a="close">Schließen</button></div>`;
 const job=W.started?S.job:null;let b="";
 if(W.started&&job&&job.state==="error"){b=`<div class="note crit"><p class="err">Nicht abgeschlossen</p><p>${esc(job.error)}</p></div><button class="go" data-a="${l&&!l.replacing?"retry":"close"}">${l&&!l.replacing?"Zurück zur Auswahl":"Zur Übersicht"}</button>`}
 else if(W.started&&(!job||job.state==="run")){b=`<ol class="steps">${(job?job.steps:[]).map((x,i,a)=>step(i+1,i<a.length-1?"done":"now",esc(x)+(i<a.length-1?"":" …"),"")).join("")}</ol><p>Bitte Server eingeschaltet lassen.</p>`}
 else if(W.started&&p.scan.running){b=`<h3 style="margin-top:14px">Die Daten werden auf die neue Platte kopiert</h3>${scan(p.scan)}<p style="margin-top:12px">Du kannst dieses Fenster schließen, das Kopieren läuft weiter. Zieh solange keine Platte heraus.</p>`}
 else if(W.started&&!l){const ok=p.state==="ONLINE";b=`<h3 style="margin-top:14px">${ok?"Fertig. Der Pool ist wieder vollständig geschützt.":"Die neue Platte ist im Pool, aber es gibt noch etwas zu tun."}</h3><p>${ok?"":esc(p.verdict.text)} ${o&&o.present?"Die alte Platte gehört nicht mehr zum Pool und kann jetzt heraus: <span class=sn>"+esc(o.serial||o.short)+"</span>":""}</p><button class="go" data-a="close" style="margin-top:12px">Zur Übersicht</button>`}
 else if(W.started){b=`<p style="margin-top:14px">Die Platte ist aufgenommen, ZFS schließt den Vorgang gerade ab …</p>`}
 else if(!l){b=`<p style="margin-top:14px">Diese Platte gehört nicht mehr zum Pool.</p>`}
 else if(l.block){b=`<p style="margin-top:14px">${esc(l.block)}</p>`}
 else{const dead=DEAD.includes(l.state),others=S.pools.flatMap(q=>q.leaves.filter(x=>x!==l&&x.present).map(x=>[q,x]));
  const s1=`<p>${l.serial?"Diese Nummer steht auf dem Aufkleber der Platte:":"Die Seriennummer ist nicht bekannt. Vergleiche mit der Liste unten: Die gesuchte Platte ist die, die dort nicht vorkommt."}</p><div class="plate"><div class="sn">${esc(l.serial||l.short)}</div><div>${esc(nm(l))}${l.size?" · "+size(l.size):""}</div></div>
  ${dead?"":`<div><button data-a="blink" data-pool="${esc(p.name)}" data-guid="${esc(l.guid)}">Diese Platte 20 Sekunden blinken lassen</button></div>`}
  <p><b>Diese Platten müssen drinbleiben:</b></p>${others.map(([q,x])=>`<div class="row"><span class="sn">${esc(x.serial||x.short)}</span><span class="meta">${esc(nm(x))} · ${esc(q.name)}</span>${DEAD.includes(x.state)?"":`<button class="link" data-a="blink" data-pool="${esc(q.name)}" data-guid="${esc(x.guid)}">Blinken lassen</button>`}</div>`).join("")}
  <p class="meta">Blinken liest nur Daten, damit das Aktivitätslicht flackert. Nicht jeder Server hat so ein Licht.</p>${W.known?"":`<button class="go" data-a="known">Ich weiß, welche Platte es ist</button>`}`;
  const s2=dead?`<p>${l.state==="OFFLINE"?"Die Platte ist abgemeldet.":"ZFS benutzt die Platte nicht mehr."} Du kannst sie jetzt ausbauen.</p><p>Bei Einschüben, die für den Wechsel im Betrieb gedacht sind (Hot-Swap), geht das bei laufendem Server. Sonst oder wenn du unsicher bist: Server in Proxmox herunterfahren, Platte tauschen, wieder einschalten. Danach geht es hier genau an dieser Stelle weiter.</p>${l.canOnline?`<button class="link" data-a="online" data-pool="${esc(p.name)}" data-guid="${esc(l.guid)}">Doch behalten und wieder anmelden</button>`:""}`
  :`<p>Hast du einen freien Anschluss? Dann lass die alte Platte drin und schließ die neue zusätzlich an. Das ist sicherer, weil der Schutz die ganze Zeit bestehen bleibt.</p><div class="row"><button data-a="both" class="${W.both?"":"go"}">Neue Platte passt zusätzlich hinein</button><button data-a="offline" data-pool="${esc(p.name)}" data-guid="${esc(l.guid)}" ${l.canOffline?"":"disabled"}>Alte Platte abmelden</button></div>${l.canOffline?`<p class="meta">Nach dem Abmelden ${l.reserve<=1?"hat der Pool keinen Schutz mehr, bis die neue Platte befüllt ist.":"ist der Schutz geringer, bis die neue Platte befüllt ist."}</p>`:`<p class="meta">Abmelden geht nicht: Der Pool braucht diese Platte noch oder arbeitet gerade.</p>`}`;
  const ready=W.known&&(dead||W.both),fit=S.fits[l.guid]||{};
  const s3=`<p>Schließ die neue Platte an. Sie erscheint hier von selbst. Sie muss mindestens so groß sein wie die alte${l.size?" ("+size(l.size)+")":""}.</p>${S.cands.map(c=>{const f=fit[c.id]||{};return `<label class="pick ${f.ok?"":"no"}"><input type="radio" name="nd" value="${esc(c.id)}" id="c-${esc(c.dev.slice(5))}" ${f.ok?"":"disabled"} ${W.disk===c.id&&f.ok?"checked":""}><span><b>${esc(c.model)}</b> · ${size(c.size)}<br><span class="sn">${esc(c.serial||c.dev)}</span>${f.ok?(c.hasData?`<br><span class="err">Enthält Daten (${esc(c.content)})</span>`:`<br><span class="meta">Leer</span>`)+(c.usb?`<br><span class="err">USB ist für einen Pool nicht zuverlässig</span>`:"")+(c.health.level>=1?`<br><span class="err">Zustand: ${esc(c.health.label)}. ${esc(c.health.reasons[0].text)}</span>`:""):`<br><span class="meta">${esc(f.why)}</span>`}</span></label>`}).join("")||`<p><b>Noch keine neue Platte gefunden.</b></p>`}<button data-a="rescan">Neu suchen</button>`;
  const c=S.cands.find(x=>x.id===W.disk&&(fit[x.id]||{}).ok);
  const s4=c?`<p>Die neue Platte <span class="sn">${esc(c.serial||c.dev)}</span> kommt in den Pool <b>${esc(p.name)}</b> an die Stelle von <span class="sn">${esc(l.serial||l.short)}</span>. ZFS kopiert danach alle Daten darauf.</p>${fit[c.id].boot?`<p>Von diesem Pool startet dein Server. Die neue Platte wird deshalb auch startfähig gemacht.</p>`:""}${c.hasData?`<div class="note crit"><p><b>Alles auf der neuen Platte wird gelöscht.</b> Gib zur Bestätigung ihre Seriennummer ein: <code>${esc(c.serial||c.dev)}</code></p><input type="text" id="conf" autocomplete="off" spellcheck="false" aria-label="Seriennummer der neuen Platte"></div>`:""}<button class="go" data-a="replace">In den Pool aufnehmen</button>`:"";
  b=`<ol class="steps">${step(1,W.known?"done":"now","Die richtige Platte finden",s1)}${step(2,!W.known?"later":dead||W.both?"done":"now",dead?"Alte Platte ausbauen":"Alte Platte abmelden oder drinlassen",s2)}${step(3,!ready?"later":c?"done":"now","Neue Platte anschließen",s3)}${step(4,ready&&c?"now":"later","In den Pool aufnehmen",s4)}</ol>`}
 const t=$("#conf"),val=t&&t.value;set($("#dlg"),head+`<div class="db">${b}</div>`,"dlg");if(val&&$("#conf"))$("#conf").value=val;if(!$("#dlg").open)$("#dlg").showModal()}
function info(title,html){W=H=null;set($("#dlg"),`<div class="dh"><h2 id="dt">${title}</h2><button data-a="close">Schließen</button></div><div class="db">${html}</div>`,"dlg");$("#dlg").showModal()}
$("#dlg").addEventListener("close",()=>{W=H=null;shown.dlg=null});
document.addEventListener("toggle",e=>{if(e.target.dataset?.k)open[e.target.dataset.k.replace("&","")]=e.target.open},true);
document.addEventListener("change",e=>{if(e.target.name==="nd"&&W){W.disk=e.target.value;wizard()}});
const OK={scrub:"Die Prüfung läuft. Du kannst normal weiterarbeiten.",blink:"Die Platte wird jetzt 20 Sekunden lang gelesen.",offline:"Die Platte ist abgemeldet.",online:"Die Platte ist wieder angemeldet.",clear:"Fehlerzähler zurückgesetzt.",rescan:"Suche abgeschlossen.",trim:"Das Aufräumen läuft im Hintergrund."};
document.addEventListener("click",async e=>{const b=e.target.closest("[data-a]");if(!b||b.disabled)return;const a=b.dataset.a,{pool,guid}=b.dataset;
 if(a==="wiz"){const l=S.pools.find(p=>p.name===pool)?.leaves.find(x=>x.guid===guid);H=null;W={pool,guid,last:l};wizard();$("#dlg").scrollTop=0;return}
 if(a==="disk"){W=null;const me=H={dev:b.dataset.dev};healthDlg();try{const d=await api("/api/disk?dev="+encodeURIComponent(me.dev));me.d=d}catch(x){me.err=x.message}if(H===me){healthDlg();$("#dlg").scrollTop=0}return}
 if(a==="close"){W=H=null;$("#dlg").close();draw();return}
 if(a==="known"){W.known=true;wizard();return}if(a==="both"){W.both=true;wizard();return}
 if(a==="sinfo"){const n=b.dataset.n,root=S.datasets.find(d=>d.name===n.split("@")[0])?.mount==="/";info("Snapshot "+esc(n.split("@")[1]),`<p style="margin:14px 0 6px">Beides lässt sich nicht rückgängig machen. Deshalb führt das Tool es nicht selbst aus, du gibst den Befehl in der Proxmox-Shell ein.</p><h3 style="margin-top:18px">Löschen</h3><p>Der gemerkte Stand verschwindet, die heutigen Daten bleiben.</p><p><code>zfs destroy ${esc(n)}</code></p><h3 style="margin-top:18px">Zurückrollen</h3><p>${root?"Das ist das laufende Proxmox-System. Zurückrollen geht hier nur aus einem Rettungssystem heraus, nicht im Betrieb.":"Alles, was seit dem Snapshot geändert wurde, geht verloren.</p><p><code>zfs rollback "+esc(n)+"</code>"}</p>`);return}
 b.disabled=true;
 try{
  if(a==="logout"){await api("/api/logout",{});login();return}
  if(a==="demo")await api("/api/demo",{what:b.dataset.w});
  else if(a==="snap"){const d=new Date(),z=n=>String(n).padStart(2,"0"),tag=`hand-${d.getFullYear()}-${z(d.getMonth()+1)}-${z(d.getDate())}_${z(d.getHours())}${z(d.getMinutes())}${z(d.getSeconds())}`;await api("/api/do/snapshot",{dataset:document.getElementById("ds-"+pool).value,tag});snaps=null;say("Snapshot erstellt.")}
  else if(a==="tab"||a==="smartlog"){const me=H;if(a==="tab"){me.tab=b.dataset.tab;healthDlg();$("#dlg").scrollTop=0;if(me.tab!=="log"||me.log!=null)return}
   me.log=me.logErr=null;healthDlg();try{me.log=(await api("/api/smartlog?dev="+encodeURIComponent(me.dev))).text}catch(x){me.logErr=x.message}if(H===me)healthDlg();return}
  else if(a==="copy"){const p=$("#smartlog");let ok=false;try{await navigator.clipboard.writeText(H.log);ok=true}catch{const g=getSelection(),q=document.createRange();q.selectNodeContents(p);g.removeAllRanges();g.addRange(q);ok=document.execCommand("copy");if(ok)g.removeAllRanges()}
   b.textContent=ok?"Kopiert":"Markiert, jetzt Strg+C drücken";setTimeout(()=>b.textContent="Alles kopieren",2500);return}
  else if(a==="selftest"||a==="reread"){await api("/api/do/"+a,{dev:b.dataset.dev,kind:b.dataset.kind});if(a==="reread")say("Neu ausgelesen.")}
  else if(a==="mail"){await api("/api/do/mail",{on:!!b.dataset.on});say(b.dataset.on?"Nachrichten sind an. Schick dir am besten gleich eine Testnachricht.":"Nachrichten sind aus.")}
  else if(a==="mailtest"){await api("/api/do/mailtest",{});say("Testnachricht abgeschickt. Wohin sie geht, steht in Proxmox unter Rechenzentrum, Benachrichtigungen.")}
  else if(a==="retry"){await api("/api/do/dismiss",{});W.started=false;W.disk=null}
  else if(a==="replace"){const c=S.cands.find(x=>x.id===W.disk);await api("/api/do/replace",{pool:W.pool,guid:W.guid,disk:c.id,serial:c.serial,confirm:$("#conf")?.value});W.started=true;S.job=null}
  else{await api("/api/do/"+a,{pool,guid});if(OK[a])say(OK[a])}
  await load()}
 catch(x){say(x.message)}finally{b.disabled=false}});
load();
</script></body></html>
"""

if __name__ == "__main__":
    main()
