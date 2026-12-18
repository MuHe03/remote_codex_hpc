"""Exercise the actual backup and rollout code, with simulated systemctl only."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

here = Path(__file__).resolve()
root = Path(os.environ.get("CANDIDATE", here.parents[2])).resolve()
sys.path.insert(0, str(root/"production"))
import rollout as r
from catalog import DB, digest


def denied(fn):
    try:
        fn()
    except (ValueError, FileExistsError, sqlite3.DatabaseError):
        return
    raise AssertionError("expected refusal")


def seed(path):
    subprocess.run(["node", "-e", """
      const Library=require(process.env.R1_LIBRARY).PortalLibrary;
      const lib=new Library(process.argv[1],()=>null);
      const hostId='fixture-host';
      const id=lib.heartbeat({hostId,codexHome:'fixture'},'first');
      const edit=op=>lib.edit({...op,revision:lib.view().revision});
      edit({action:'bind',id,serverId:'s',serverName:'Server',profileId:'p',profileName:'Home',
        nodeId:'node',projectId:'work',projectName:'Project'});
      const row={sessionId:'old',title:'Fixture',updatedAt:new Date().toISOString()};
      lib.observe(hostId,row,row);
      const key=lib.view().items[0].id;
      edit({action:'edit',id:key,alias:'Keep',projectId:'manual',projectName:'Manual'});
      for(const action of ['archived','favorite'])edit({action,id:key,value:true});
      lib.close();
    """,path],check=True)


def intact(path, upgraded=False):
    h=digest(path,upgraded)
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
    try:
        note=json.loads(db.execute("SELECT data FROM notes").fetchone()[0])
        assert note["alias"]=="Keep" and note["favorite"] and note["archived"] and note["projectId"]=="manual"
    finally:
        db.close()
    return h


class Trial(r.Release):
    def __init__(self, base, failure=""):
        super().__init__("rc-0123456789ab",root)
        self.failure=failure
        self.conf, self.gates, self.vault = base/"conf",base/"gates",base/"vault"
        self.units=base/"systemd"
        for d in [self.conf,self.units]:
            d.mkdir()
        self.state=base/"state"
        self.state.mkdir()
        self.candidate=self.state/self.tag
        self.original=self.state/DB
        self.legacy=base/"credentials"
        self.legacy.mkdir()
        (self.legacy/"hosts.json").write_text('{"old":"fixture"}')
        self.stage=self.conf/"window.json"
        self.window={"units":{u:r.sha(u.encode()) for u in r.ROLES},"previous":{u:'original' for u in r.ROLES},"expires":2**40}
        self.stage.write_text(json.dumps(self.window))
        seed(self.state)
        self.old=intact(self.original)
        self.running=True
        self.calls=[]

    def current(self,role):
        return str(root) if self.drop(role).exists() else 'original'

    def call(self, action,*roles):
        self.calls.append(action)
        assert set(roles)<=set(r.ROLES)
        if action=="start":
            if self.failure=="start" and self.drop(r.GATE).exists():
                raise ValueError("injected start failure")
            self.running=True
        if action=="stop":
            self.running=False

    def preflight(self):
        assert self.running and not self.gates.exists()

    def health(self, candidate):
        assert self.running
        assert not (self.gates/"open").exists()
        assert all(self.drop(u).exists()==candidate for u in r.ROLES)
        if candidate and self.failure=="health":
            raise ValueError("injected health failure")

    def migrate(self, file):
        assert not self.running and file.parent==self.candidate
        subprocess.run(["node",root/"production/check.cjs","migrate",self.candidate],check=True)
        if self.failure=="drift":
            db=sqlite3.connect(file)
            db.execute("UPDATE notes SET data='{}'")
            db.commit()
            db.close()


def unit_definition(cmd,action,role):
    assert cmd=="systemctl" and action=="cat" and role in r.ROLES
    return role


def test():
    assert os.getuid()!=0
    assert [d["ifname"] for d in json.loads(r.run("ip","-j","link"))]==["lo"]
    for action in ["plan","switch","rollback","revoke"]:
        cmd=[sys.executable,"-B","-I",r.__file__,action,"--id","rc-0123456789ab"]
        assert r.run(*cmd).startswith("DRY RUN")
        if action!="plan":
            assert subprocess.run(cmd+["--apply"],capture_output=True).returncode==1
    # No system service, real state or root ownership is used in the fixture.
    with patch.object(r,"ensure",lambda p,private=True: r.require(p.resolve()==p and p.exists())), \
         patch.object(r,"run",side_effect=unit_definition):
        for failure in ("health","drift","start",""):
            with TemporaryDirectory() as tmp:
                d=Path(tmp)
                t=Trial(d,failure)
                sentinel=d/"untouched"
                sentinel.write_bytes(b'unchanged')
                db=sqlite3.connect(t.original)
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA wal_autocheckpoint=0")
                db.execute("INSERT INTO labels VALUES('second','commit-in-WAL')")
                db.commit()
                t.old=intact(t.original)
                assert (t.state/(DB+'-wal')).stat().st_size>0
                if failure:
                    denied(t.switch)
                else:
                    t.switch()
                    assert t.running and (t.gates/"open").exists()
                    assert intact(t.candidate/DB,True)==t.old
                    for role in r.ROLES:
                        unit=t.drop(role).read_text()
                        assert "LoadCredential=metadata.key:" in unit and "production/entry.cjs" in unit
                        assert "gateway.key" not in unit
                    (t.conf/"metadata.json").write_text('{"one":{},"two":{}}')
                    t.revoke("one")
                    t.revoke("one")
                    assert (t.gates/"deny-one").exists() and not (t.gates/"deny-two").exists()
                    denied(lambda:t.revoke("../other"))
                    t.rollback()
                assert t.running and t.calls[-1]=="start"
                assert (t.vault/"reverted").exists() and not (t.gates/"open").exists()
                assert not any(t.drop(u).exists() for u in r.ROLES)
                assert intact(t.original)==intact(t.vault/DB)==t.old
                assert sentinel.read_bytes()==b'unchanged'
                db.close()
                denied(t.rollback)
                print("PASS SQLite WAL, annotations, r1 digest and rollback",failure or "manual")
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/DB
        f.write_bytes(b"not a database")
        denied(lambda:digest(f))
        assert not (Path(tmp)/"backup").exists()
    print("PASS corrupt DB refused, dry runs, no live service access")


if __name__=="__main__":
    test()
