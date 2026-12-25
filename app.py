import base64, hashlib, ipaddress, math, os, re, time
from collections import Counter, deque
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles

load_dotenv()
KEY = os.getenv("VT_API_KEY", "")
VT = "https://www.virustotal.com/api/v3"
MAX_SIZE = 32 * 1024 * 1024
calls = deque()
app = FastAPI(title="Threat Intel Analyzer")


@app.middleware("http")
async def security_headers(request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com")
    return r


async def vt(method, path, **kw):
    if not KEY or KEY.startswith("your_api"):
        raise HTTPException(503, "VT_API_KEY is not set in the .env file")
    now = time.time()
    while calls and now - calls[0] > 60:
        calls.popleft()
    if len(calls) >= 4:
        raise HTTPException(429, "VirusTotal limit: 4 requests per minute. Please wait a moment.")
    calls.append(now)
    try:
        async with httpx.AsyncClient(timeout=60) as c:
            r = await c.request(method, VT + path, headers={"x-apikey": KEY}, **kw)
    except httpx.HTTPError:
        raise HTTPException(502, "VirusTotal is unreachable")
    if r.status_code == 404:
        return None
    if r.status_code >= 400:
        raise HTTPException(429 if r.status_code == 429 else 502, f"VirusTotal error: {r.status_code}")
    return r.json()["data"]


def summarize(stats, results):
    engines = [{"name": n, "category": e["category"], "result": e.get("result") or ""}
               for n, e in (results or {}).items()]
    order = {"malicious": 0, "suspicious": 1}
    engines.sort(key=lambda e: (order.get(e["category"], 2), e["name"]))
    return {"stats": stats, "engines": engines}


def from_object(obj):
    a = obj["attributes"] if obj else {}
    if not a.get("last_analysis_results"):
        return None
    return summarize(a["last_analysis_stats"], a["last_analysis_results"])


def report(kind, target, findings, details, vtres, note, analysis_id=None):
    local = min(100, sum(f["points"] for f in findings))
    score = local
    if vtres:
        bad = vtres["stats"].get("malicious", 0)
        sus = vtres["stats"].get("suspicious", 0)
        if bad or sus:
            score = max(local, min(100, bad * 12 + sus * 5 + local // 4))
    if score >= 60:
        verdict, level = "Dangerous", "bad"
    elif score >= 25:
        verdict, level = "Suspicious", "warn"
    elif vtres:
        verdict, level = "No threats detected", "ok"
    else:
        verdict, level = "Not enough data", "unknown"
    return dict(kind=kind, target=target, score=score, verdict=verdict, level=level,
                findings=findings, details=details, vt=vtres, note=note,
                analysis_id=analysis_id, time=time.strftime("%Y-%m-%d %H:%M"))


def finding(text, points):
    return {"text": text, "points": points}


def inspect_file(name, data):
    out, low = [], name.lower()
    ext = low.rsplit(".", 1)[-1] if "." in low else ""
    n = len(data) or 1
    entropy = -sum(c / n * math.log2(c / n) for c in Counter(data).values())
    magic = {b"MZ": "Windows executable", b"\x7fELF": "Linux executable", b"%PDF": "PDF",
             b"PK\x03\x04": "ZIP / Office document", b"\x89PNG": "PNG", b"\xff\xd8\xff": "JPEG"}
    kind = next((v for k, v in magic.items() if data.startswith(k)), "Unknown")
    if ext in {"exe", "scr", "bat", "cmd", "vbs", "js", "ps1", "msi", "jar", "hta", "lnk"}:
        out.append(finding(f"Executable extension .{ext}", 20))
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|bat|cmd|vbs|js)$", low):
        out.append(finding("Double extension: file poses as a document", 40))
    if data[:2] == b"MZ" and ext not in {"exe", "dll", "sys", "scr", "cpl", "ocx"}:
        out.append(finding("Windows program hidden behind a different extension", 40))
    if entropy > 7.2 and kind.startswith(("Windows", "Linux")):
        out.append(finding("High entropy: code may be packed or encrypted", 20))
    markers = {b"powershell -enc": 30, b"FromBase64String": 15, b"CreateRemoteThread": 25,
               b"VirtualAllocEx": 20, b"vssadmin delete shadows": 40, b"vbaProject.bin": 25,
               b"/JavaScript": 20, b"/OpenAction": 10}
    lowered = data.lower()
    for m, p in markers.items():
        if m.lower() in lowered:
            out.append(finding(f"Suspicious string found: {m.decode()}", p))
    details = {"Size": f"{len(data):,} bytes".replace(",", " "), "Type": kind,
               "Entropy": f"{entropy:.2f} of 8"}
    for alg in ("md5", "sha1", "sha256"):
        details[alg.upper()] = hashlib.new(alg, data).hexdigest()
    return out, details


@app.post("/api/file")
async def check_file(file: UploadFile = File(...), upload: bool = Form(False)):
    data = await file.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise HTTPException(413, "File is larger than 32 MB")
    name = file.filename or "file"
    findings, details = inspect_file(name, data)
    res, note, aid = None, "", None
    try:
        res = from_object(await vt("GET", f"/files/{details['SHA256']}"))
        if not res and upload:
            sent = await vt("POST", "/files", files={"file": (name, data)})
            aid, note = sent["id"], "File sent to VirusTotal, waiting for the result."
        elif not res:
            note = "VirusTotal does not know this file. Enable upload to scan it."
    except HTTPException as e:
        note = e.detail
    return report("File", name, findings, details, res, note, aid)


def inspect_url(url):
    p = urlparse(url)
    host = p.hostname or ""
    if p.scheme not in ("http", "https") or "." not in host:
        raise HTTPException(400, "Enter a valid link, for example https://example.com")
    out = []
    try:
        ipaddress.ip_address(host)
        out.append(finding("IP address used instead of a domain", 25))
    except ValueError:
        pass
    if p.scheme == "http":
        out.append(finding("Unencrypted connection (HTTP)", 10))
    if p.username:
        out.append(finding("The @ symbol hides the real address", 35))
    if "xn--" in host or not host.isascii():
        out.append(finding("Non-Latin domain characters: possible spoofing", 25))
    if re.search(r"\.(exe|scr|msi|bat|apk|ps1|vbs)$", p.path.lower()):
        out.append(finding("Link points to an executable file", 30))
    if host.count(".") >= 4:
        out.append(finding("Too many subdomains", 15))
    return out, {"Domain": host, "Protocol": p.scheme.upper(), "Address": url}


@app.post("/api/url")
async def check_url(url: str = Form(..., max_length=2000)):
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    findings, details = inspect_url(url)
    res, note, aid = None, "", None
    try:
        uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        res = from_object(await vt("GET", f"/urls/{uid}"))
        if not res:
            aid = (await vt("POST", "/urls", data={"url": url}))["id"]
            note = "New link submitted for scanning."
    except HTTPException as e:
        note = e.detail
    return report("Link", url, findings, details, res, note, aid)


@app.get("/api/analysis/{aid}")
async def analysis(aid: str):
    if not re.fullmatch(r"[A-Za-z0-9_\-=]+", aid):
        raise HTTPException(400, "Invalid identifier")
    d = await vt("GET", f"/analyses/{aid}")
    if not d or d["attributes"]["status"] != "completed":
        return {"done": False}
    a = d["attributes"]
    return {"done": True, "vt": summarize(a["stats"], a["results"])}


@app.post("/api/rescore")
async def rescore(r: dict):
    return report(r["kind"], r["target"], r["findings"], r["details"], r["vt"], "")


app.mount("/", StaticFiles(directory="static", html=True))
