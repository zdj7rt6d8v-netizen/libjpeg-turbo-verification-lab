"""Public synthetic regression only. Never opens the real source archive."""
import importlib.util, io, json, os, pathlib, stat, subprocess, sys, tarfile

def run(core_path, destination):
    spec = importlib.util.spec_from_file_location('public_core', core_path)
    E = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(E)
    root = pathlib.Path(destination).absolute()
    E.safe_chain(root.parent)
    root.mkdir()
    rows = []

    def case(name, action, reject=False, reason=None):
        try:
            action()
        except (ValueError, FileExistsError) as exc:
            if not reject or (reason and not str(exc).startswith(reason)):
                raise
            rows.append(dict(case=name, preparation='PASS', execution='REJECTED',
                             reason=str(exc), result='PASS'))
        else:
            if reject:
                raise AssertionError('Expected rejection: ' + name)
            rows.append(dict(case=name, preparation='PASS', execution='COMPLETED', result='PASS'))

    def member(name, kind=tarfile.REGTYPE, size=1):
        m = tarfile.TarInfo(name)
        m.type, m.size = kind, size if kind in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            m.linkname = '../outside'
        return m

    P = E.PREFIX
    for name in (P+'/../escape', '/absolute', '//server/share', 'C:/drive',
                 P+'/bad:ads', P+'/bad\\name', P+'/CON.txt', P+'/trailing.',
                 P+'/trailing ', P+'//empty'):
        case(name, lambda n=name: E.plan([member(n)], root), True)
    for kind, label in ((tarfile.SYMTYPE,'archive symlink'), (tarfile.LNKTYPE,'archive hardlink'),
                        (tarfile.CHRTYPE,'device'), (tarfile.FIFOTYPE,'fifo')):
        case(label, lambda k=kind: E.plan([member(P+'/special', k)], root), True,
             'Link/special entry rejected')
    for label, names in (('case collision',[P+'/A',P+'/a']), ('duplicate',[P+'/a',P+'/a']),
                         ('file ancestor',[P+'/a',P+'/a/b']),
                         ('parent case collision',[P+'/D/a',P+'/d/b'])):
        case(label, lambda ns=names: E.plan([member(n) for n in ns],root), True)
    case('count limit',lambda:E.plan([member(P+'/a'),member(P+'/b')],root,max_count=1),True)
    case('file limit',lambda:E.plan([member(P+'/a',size=11)],root,max_file=10),True)
    case('total limit',lambda:E.plan([member(P+'/a',size=6),member(P+'/b',size=6)],root,max_total=10),True)
    import gzip
    case('expanded limit',lambda:E.read_gzip(gzip.compress(b'x'*32),limit=16),True)
    data=E.make_tar([(P+'/',tarfile.DIRTYPE,b''),(P+'/ok.txt',tarfile.REGTYPE,b'PUBLIC SYNTHETIC')])
    valid=root/'valid';valid.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
        entries,_=E.plan(tf.getmembers(),valid)
        case('positive extraction/readback',lambda:E.write_entries(tf,entries,valid))
    keep=valid/P/'ok.txt'; before=E.sha(keep)
    case('nonempty/no overwrite',lambda:E.check_empty(valid),True,'Destination not empty')
    hard=root/'hard';hard.mkdir();peer=root/'hardlink-peer.txt';events=[]
    # Trace a semantic source line in the unchanged production function.
    import inspect
    lines,start=inspect.getsourcelines(E.write_entries)
    matches=[start+i for i,l in enumerate(lines) if l.lstrip().startswith('expected=')]
    E.need(len(matches)==1,'Deterministic post-write activation unavailable')
    target_line=matches[0]
    hard_hook_started=False
    def trace(frame,event,arg):
        nonlocal hard_hook_started
        if frame.f_code is E.write_entries.__code__ and event=='line' and frame.f_lineno==target_line and not hard_hook_started:
            hard_hook_started=True
            f=hard/P/'ok.txt';E.safe_chain(f)
            st=f.stat();E.need(st.st_nlink==1 and E.sha(f)==before,'Fixture preparation identity')
            E.need(not peer.exists() and peer.parent==root,'Hardlink endpoint outside fixture')
            os.link(f,peer)
            a,b=f.stat(),peer.stat()
            E.need(a.st_nlink==b.st_nlink==2 and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),'Hardlink preparation')
            events.append(dict(phase='post-write',nlink=2,created=True))
        return trace
    def hard_case():
        old=sys.gettrace();sys.settrace(trace)
        try:
            with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
                entries,_=E.plan(tf.getmembers(),hard);E.write_entries(tf,entries,hard)
        finally:sys.settrace(old)
    case('real hardlink rejected',hard_case,True,'Post special/link')
    E.need(len(events)==1,'Hardlink hook not executed')
    case('hardlink content preserved',lambda:E.need(E.sha(peer)==before,'Hardlink content changed'))
    target=root/'junction-target';target.mkdir();junction=root/'junction'
    cmd=str(pathlib.Path(os.environ['SystemRoot'])/'System32'/'cmd.exe')
    p=subprocess.run([cmd,'/d','/c','mklink','/J',str(junction),str(target)],capture_output=True,timeout=30)
    E.need(p.returncode==0,'Junction fixture preparation failed; not a rejection PASS')
    case('real junction metadata',lambda:E.need(E.is_reparse(os.lstat(junction)),'Not ReparsePoint'))
    case('real junction rejected',lambda:E.safe_chain(junction),True,'ReparsePoint/symlink:')
    E.need(E.sha(keep)==before and not list(target.iterdir()),'Fixture integrity changed')
    E.need(len(rows)==28,'Expected 28 explicit cases')
    return dict(result='PASS',count=len(rows),cases=rows,events=events,
                real_archive_opened=False,upstream_code_executed=False,
                limitations='Synthetic validation; not an OS confinement or atomic TOCTOU guarantee')

if __name__=='__main__':
    print(json.dumps(run(sys.argv[1],sys.argv[2]),sort_keys=True))
