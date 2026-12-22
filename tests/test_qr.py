"""QR-code reading in the extension: jsQR finds the link, the analyzer judges it."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
segno = pytest.importorskip("segno")
Image = pytest.importorskip("PIL.Image")

SCRIPT = r"""
const fs=require("fs"),path=require("path"),vm=require("vm");
const dir=process.argv[process.argv.length-1];
const ctx=vm.createContext({console,crypto:globalThis.crypto,TextDecoder,TextEncoder,Blob,DecompressionStream,Uint8Array,DataView,atob,URLSearchParams});
for(const f of ["text.js","rules.js","guidance.js","website.js","trust.js","sandbox.js","files.js","mime.js","model.js","analyzer.js"])
  vm.runInContext(fs.readFileSync(path.join(dir,"engine",f),"utf8"),ctx);
vm.runInContext(fs.readFileSync(path.join(dir,"lib","jsQR.js"),"utf8"),ctx);
const PG=vm.runInContext("PGEngine",ctx), jsQR=vm.runInContext("jsQR",ctx);
const job=JSON.parse(fs.readFileSync(0,"utf8"));
const readQr=async(bytes)=>{if(!bytes||!bytes.length)return null;const r=jsQR(new Uint8ClampedArray(Buffer.from(job.rgba,"base64")),job.w,job.h);return r&&r.data;};
const fillPart=async(ordinal)=>ordinal===0?new Uint8Array(Buffer.from(job.png,"base64")):null;
(async()=>{const out=[];for(const raw of job.raws){const r=await PG.analyzer.analyzeRaw(null,raw,{quick:true,readQr,fillPart});
out.push({label:r.label,flags:r.flags.map(f=>[f.rule,f.severity])});}process.stdout.write(JSON.stringify(out));})();
"""


def qr_job(url, tmp_path):
    png = tmp_path / "qr.png"
    segno.make(url).save(str(png), scale=6, border=4)
    im = Image.open(png).convert("RGBA")
    import base64
    return {"w": im.width, "h": im.height, "rgba": base64.b64encode(im.tobytes()).decode()}, png.read_bytes()


def email(sender, body, png):
    from email.message import EmailMessage
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "me@example.com", "Two-step sign-in"
    m.set_content(body)
    m.add_attachment(png, maintype="image", subtype="png", filename="qr.png")
    return m.as_string()


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_qr_link_is_read_and_judged(tmp_path):
    job, png = qr_job("https://mfa-reset.example.net/login", tmp_path)
    job["raws"] = [
        email("IT <it@company.example>", "Scan the QR code below with your phone to finish setup.", png),
        email("IT <it@company.example>", "Thank you for joining our event today, enjoy the photos from the evening.", png),
    ]
    res = subprocess.run([NODE, "-e", SCRIPT, str(ROOT / "extension")], input=json.dumps(job),
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    lure, plain = json.loads(res.stdout)
    assert ["qr_code_link", "high"] in lure["flags"] and lure["label"] == "Phishing"
    assert not any(f[0] == "qr_code_link" for f in plain["flags"])      # pictures are only read when needed


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_empty_picture_from_gmail_is_fetched(tmp_path):
    """Gmail's "Show original" can leave a picture's content out: the attachment is fetched instead."""
    import base64
    job, png = qr_job("https://mfa-reset.example.net/login", tmp_path)
    job["png"] = base64.b64encode(png).decode()
    raw = email("IT <it@company.example>", "Scan the QR code below with your phone to finish setup.", png)
    head, _, rest = raw.partition('filename="qr.png"')
    body_start = rest.index("\n\n") + 2
    end = rest.index("\n--", body_start)
    job["raws"] = [head + 'filename="qr.png"' + rest[:body_start] + rest[end:]]      # picture content removed
    res = subprocess.run([NODE, "-e", SCRIPT, str(ROOT / "extension")], input=json.dumps(job),
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    (out,) = json.loads(res.stdout)
    assert ["qr_code_link", "high"] in out["flags"]
