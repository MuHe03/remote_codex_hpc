"""Check inbound bytes, extract to a NEW directory, verify both manifests. Never execute an uploaded file."""
import hashlib,os,re,stat,sys,zipfile
from pathlib import Path,PurePosixPath
expected='ca46633d27f7a26ccee55b911e1b0d63de4b28f82b2dca13f873d2fd0f0e7fbc'
def require(ok,reason):
    if not ok: raise SystemExit('STOP '+reason)
def safe(name):
    p=PurePosixPath(name)
    require(0<len(name)<400 and not p.is_absolute() and '\\' not in name and ':' not in name and
            not set(p.parts)&{'..','.git','node_modules'} and len(p.parts)>0 and
            not any(ord(c)<32 for c in name),'unsafe member')
    return Path(*p.parts)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
os.umask(0o077)
z=Path(sys.argv[1]);dst=Path(sys.argv[2])
require(z.is_file() and not z.is_symlink(),'missing original archive')
require(z.stat().st_size<100000000 and sha(z)==expected,'outer digest')
print('PASS original SHA256',expected)
dst.mkdir(mode=0o700)
with zipfile.ZipFile(z) as archive:
    entries=archive.infolist()
    require(len(entries)<5000 and sum(x.file_size for x in entries)<200000000,'size')
    seen=set()
    for entry in entries:
        require(stat.S_IFMT(entry.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR) and not entry.flag_bits&1,'member type')
        p=dst/safe(entry.filename)
        require(str(p).casefold() not in seen,'duplicate member')
        seen.add(str(p).casefold())
        if entry.is_dir():continue
        p.parent.mkdir(exist_ok=True,parents=True)
        with p.open('xb') as f:f.write(archive.read(entry))
for name in ('DELIVERY.sha256','RESULT.sha256'):
    found=list(dst.rglob(name));require(len(found)==1,name+' missing/ambiguous')
    m=found[0];count=0
    for line in m.read_text().splitlines():
        if not line.strip() or line.startswith('#'): continue
        match=re.fullmatch(r'([0-9a-fA-F]{64})\s+\*?(.+)',line);require(match,name+' format')
        path=safe(match[2])
        candidates=[d/path for d in [m.parent,dst,m.parent/'source',m.parent/'result',m.parent/'work']]
        require(any(p.is_file() and sha(p)==match[1].lower() for p in candidates),name+' mismatch or patch-only archive')
        count+=1
    require(count,name+' empty')
    print('PASS',name,count)
for name in ('REPRODUCE.md','STATE.md','PRIVACY.md','PERFORMANCE.md','Phase2C-Agent-report.md'):
    require(any(dst.rglob(name)),name+' missing')
print('PASS documentation present. Review before execution.')
