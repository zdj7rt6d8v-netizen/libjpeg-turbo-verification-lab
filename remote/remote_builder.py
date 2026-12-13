"""Public-only Windows/MSVC builder. Administrative gates are enforced outside this script."""
import argparse, hashlib, importlib.util, io, json, os, pathlib, re, shutil
import struct, subprocess, sys, tarfile, time, urllib.parse, urllib.request

PACKAGE='C27AD72A68DA151177929AA969AE773A2DA5AC2AF9CE946079314FDAC8CECE7F'
CORE='0FAE6998224DA08178F2AD7E456C4BC2D9364B748B57BF6FB352A023F72066B3'
SIZE=2549854
APIS=['tjInitCompress','tjInitDecompress','tjDestroy','tjBufSize','tjCompress2','tjDecompress2','tjDecompressHeader3']
LICENSES=['LICENSE.md','README.ijg','release/License.rtf','src/spng/LICENSE',
          'src/spng/libpng-LICENSE.txt','src/spng/zlib/LICENSE','testimages/LICENSE.txt','src/md5/md5.c']
def digest(b):return hashlib.sha256(b).hexdigest().upper()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True)
def sha(p):return digest(pathlib.Path(p).read_bytes())
def require(c,m):
    if not c:raise RuntimeError(m)

class Builder:
    def __init__(self):
        self.script=pathlib.Path(__file__).parent
        self.E=self.load('core',self.script/'tj_safe_extract_core.py',CORE)
        self.root=pathlib.Path(os.environ['RUNNER_TEMP'])/('tj-public-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT'])
        self.E.safe_chain(self.root);require(not self.root.exists(),'Run destination exists')
        self.root.mkdir();self.out=self.root/'out';self.out.mkdir()
        self.tmp=self.root/'temp';self.tmp.mkdir();self.allowed=set();self.commands=[];self.errors=[];self.tools={}
        self.env={k.upper():v for k,v in os.environ.items()};self.env.update(TEMP=str(self.tmp),TMP=str(self.tmp),PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1')
        for k in ('CL','_CL_','LINK','_LINK_','CC','CXX','CFLAGS','CXXFLAGS','LDFLAGS','ASM_NASM','CMAKE_TOOLCHAIN_FILE','CMAKE_PROJECT_TOP_LEVEL_INCLUDES'):
            self.env.pop(k,None)
    @staticmethod
    def load(name,path,expected=None):
        if expected:require(sha(path)==expected,'Pinned public script mismatch')
        spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    def clean(self,s):
        s=s.replace(str(self.root),'@LAB@').replace(str(self.root).replace('\\','/'),'@LAB@')
        s=re.sub(r'https://[^\s<>"\']+',lambda m:m.group(0).split('?')[0],s)
        s=re.sub(r'(?i)(gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)','[REDACTED]',s)
        require(not re.search(r'(?i)BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|\.private(?:[\\/\s]|$)',s),'Restricted content in export')
        return s
    def text(self,name,s):
        p=self.out/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('x',encoding='utf-8',newline='\n') as f:f.write(self.clean(s))
        self.allowed.add(name)
    def record(self,name,obj):self.text(name,json.dumps(obj,indent=2,sort_keys=True))
    def command(self,args,timeout=300,cwd=None,env=None,log=True,windows_cmd=False):
        # Capture stdout/stderr concurrently; stderr is data, not a PS5 terminating error.
        launch=[str(a) for a in args]
        if windows_cmd:
            require(os.name=='nt' and len(args)==5 and list(args[1:4])==['/d','/s','/c'],'Unexpected cmd bootstrap shape')
            launch=subprocess.list2cmdline([str(args[0])])+' /d /s /c '+str(args[-1])
        p=subprocess.Popen(launch,cwd=cwd or self.root,env=env or self.env,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        rec=dict(executable=str(args[0]),arguments=[str(a) for a in args[1:]],pid=p.pid,start=time.time())
        try:o,e=p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            killer=pathlib.Path(self.env['SYSTEMROOT'])/'System32/taskkill.exe'
            killed=subprocess.run([str(killer),'/PID',str(p.pid),'/T','/F'],capture_output=True,timeout=30)
            rec.update(timeout=True,termination_exit=killed.returncode)
            try:o,e=p.communicate(timeout=15)
            except subprocess.TimeoutExpired:raise RuntimeError('Process tree termination could not be confirmed')
        rec.update(exit_code=p.returncode,end=time.time());self.commands.append(rec)
        out=o.decode('utf-8',errors='replace');err=e.decode('utf-8',errors='replace')
        if log:
            n=len(self.commands);self.text(f'logs/{n:03}-stdout.txt',out);self.text(f'logs/{n:03}-stderr.txt',err)
        require(not rec.get('timeout'),'Command timeout');require(p.returncode==0,'Native command failed: '+str(pathlib.Path(args[0]).name)+' exit '+str(p.returncode))
        return out
    def identity(self,p):
        p=pathlib.Path(p);self.E.safe_chain(p);b=p.read_bytes();d=dict(path=str(p),bytes=len(b),sha256=digest(b))
        if b[:2]==b'MZ':
            require(len(b)>=64,'Truncated PE');q=struct.unpack_from('<I',b,60)[0]
            require(q+26<=len(b) and b[q:q+4]==b'PE\0\0','Invalid PE')
            d['machine']=hex(struct.unpack_from('<H',b,q+4)[0])
            d['optional_magic']=hex(struct.unpack_from('<H',b,q+24)[0])
        return d
    def inventory(self):
        found={};versions={};missing=[]
        cmd=pathlib.Path(self.env['SYSTEMROOT'])/'System32/cmd.exe'
        vswhere=pathlib.Path(self.env['PROGRAMFILES(X86)'])/'Microsoft Visual Studio/Installer/vswhere.exe'
        try:
            found['vswhere']=self.identity(vswhere)
            vs=self.command([vswhere,'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath']).strip()
            require(vs and '\n' not in vs,'Ambiguous VS installation')
            bat=pathlib.Path(vs)/'Common7/Tools/VsDevCmd.bat';found['bootstrap']=self.identity(bat)
            # Full environment is consumed in memory only; never exported.
            result=self.command([cmd,'/d','/s','/c',f'""{bat}" -no_logo -arch=x64 -host_arch=x64 >nul && set"'],log=False,windows_cmd=True)
            for line in result.splitlines():
                if '=' in line and not line.startswith('='):
                    k,v=line.split('=',1);self.env[k.upper()]=v
            self.env.update(TEMP=str(self.tmp),TMP=str(self.tmp))
            for k in ('CL','_CL_','LINK','_LINK_'):self.env.pop(k,None)
        except Exception as ex:self.errors.append('VS_SETUP: '+str(ex));missing.append('MSVC_ENVIRONMENT')
        for n in ('cl','link','lib','dumpbin','rc','mt','cmake','ninja','nasm'):
            p=shutil.which(n+'.exe',path=self.env.get('PATH',''))
            if not p:missing.append(n);found[n]={'status':'NOT_IDENTIFIED'};continue
            try:
                found[n]=dict(status='FOUND',**self.identity(p));self.tools[n]=p
                if n in ('cl','link','lib','dumpbin','nasm'):
                    require(found[n].get('machine')=='0x8664','Not AMD64: '+n)
                if n in ('cl','link','lib','dumpbin','rc','mt'):
                    ps=pathlib.Path(self.env['SYSTEMROOT'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
                    literal=p.replace("'","''")
                    versions[n]=self.command([ps,'-NoProfile','-Command',"(Get-Item -LiteralPath '"+literal+"').VersionInfo.FileVersion"],timeout=30).strip()
                if n in ('cmake','ninja','nasm'):
                    versions[n]=self.command([p,'-v' if n=='nasm' else '--version'],timeout=30).strip()
                    if n=='nasm':
                        match=re.search(r'NASM version (\d+)\.(\d+)(?:\.(\d+))?',versions[n])
                        require(match is not None,'Unrecognized NASM version')
                        require(tuple(int(v or 0) for v in match.groups())>=(2,13,0),'NASM below required 2.13')
            except Exception as ex:
                missing.append(n);found[n]['status']='IDENTIFICATION_FAILED';self.errors.append(n+': '+str(ex))
        found['python']=self.identity(sys.executable);versions['python']=sys.version
        # Explicit SDK/toolchain inputs, without a profile-wide enumeration.
        inputs=[]
        try:
            vc=pathlib.Path(self.env['VCTOOLSINSTALLDIR']);sdk=pathlib.Path(self.env['WINDOWSSDKDIR']);ver=self.env['WINDOWSSDKVERSION'].strip('\\/')
            paths=[sdk/'Include'/ver/'ucrt/stddef.h',sdk/'Include'/ver/'ucrt/stdio.h',vc/'lib/x64/vcruntime.lib',vc/'lib/x64/msvcrt.lib',
                   sdk/'Include'/ver/'ucrt/stdlib.h',sdk/'Lib'/ver/'ucrt/x64/ucrt.lib',sdk/'Lib'/ver/'um/x64/kernel32.lib']
            for p in paths:inputs.append(self.identity(p))
        except Exception as ex:missing.append('SDK_INPUTS');self.errors.append(str(ex))
        environment={k:self.env.get(k.upper(),'') for k in ('VCToolsVersion','WindowsSDKVersion','VCToolsInstallDir','WindowsSdkDir','INCLUDE','LIB','PATH')}
        # Only this run's private scratch path is normalized. Tool search paths are material.
        environment={k:self.clean(v) for k,v in environment.items()}
        inv=dict(image_os=self.env.get('IMAGEOS'),image_version=self.env.get('IMAGEVERSION'),
                 arch=self.env.get('RUNNER_ARCH'),tools=found,versions=versions,sdk_inputs=inputs,environment=environment)
        fingerprint=digest(canonical(inv).encode());self.record('inventory.json',dict(contract=inv,sha256=fingerprint,missing=missing,errors=self.errors))
        self.fingerprint=fingerprint
        return missing
    def download(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args):return None
        opener=urllib.request.build_opener(NoRedirect)
        url='https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.2.1/libjpeg-turbo-3.2.1.tar.gz'
        trace=[];dest=self.root/'package.tar.gz'
        try:
            for _ in range(6):
                u=urllib.parse.urlsplit(url);require(u.scheme=='https' and u.hostname in ('github.com','release-assets.githubusercontent.com') and not u.username and not u.password,'Download host/protocol')
                try:r=opener.open(url,timeout=60)
                except urllib.error.HTTPError as ex:
                    if ex.code not in (301,302,303,307,308):raise RuntimeError('HTTP status '+str(ex.code))
                    trace.append(dict(host=u.hostname,path=u.path,status=ex.code));url=urllib.parse.urljoin(url,ex.headers['Location']);ex.close();continue
                with r:
                    require(r.status==200,'Unexpected response');length=r.headers.get('Content-Length')
                    if length is not None:require(int(length)==SIZE,'Content-Length mismatch')
                    total=0
                    with dest.open('xb') as f:
                        while True:
                            b=r.read(min(65536,SIZE-total+1))
                            if not b:break
                            require(total+len(b)<=SIZE,'Download byte limit exceeded')
                            f.write(b);total+=len(b)
                    trace.append(dict(host=u.hostname,path=u.path,status=r.status,bytes=total))
                require(total==SIZE and sha(dest)==PACKAGE,'Package size/hash mismatch');return dest
            raise RuntimeError('Redirect limit exceeded')
        finally:self.record('download.json',trace)
    def synthetic(self):
        p=self.script/'test_extractor.py'
        result=self.command([sys.executable,'-I','-B',p,self.script/'tj_safe_extract_core.py',self.root/'synthetic'],timeout=120)
        obj=json.loads(result);require(obj.get('result')=='PASS' and obj.get('count')==28,'Synthetic gate failed')
        self.record('synthetic.json',obj)
    def source_inventory(self,source):
        rows=[]
        for d,dirs,files in os.walk(source,followlinks=False):
            self.E.safe_chain(d)
            for n in dirs:self.E.safe_chain(pathlib.Path(d)/n)
            for n in files:
                p=pathlib.Path(d)/n;self.E.safe_chain(p);s=p.stat();require(s.st_nlink==1,'Source hardlink')
                rows.append(dict(path=p.relative_to(source).as_posix(),bytes=s.st_size,sha256=sha(p)))
        return sorted(rows,key=lambda x:x['path'])
    def configure(self):
        archive=self.download();data=self.E.read_gzip(archive.read_bytes());dest=self.root/'source';dest.mkdir();self.E.check_empty(dest)
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
            entries,total=self.E.plan(tf.getmembers(),dest);rows=self.E.write_entries(tf,entries,dest)
        self.record('extraction.json',dict(files=rows,total_file_bytes=total,expanded_tar_bytes=len(data)))
        self.source=dest/self.E.PREFIX;self.before=self.source_inventory(self.source);self.record('source-before.json',self.before)
        self.build=self.root/'build'
        opts={'CMAKE_BUILD_TYPE':'Release','ENABLE_SHARED':'OFF','ENABLE_STATIC':'ON','WITH_TURBOJPEG':'ON',
              'WITH_CRT_DLL':'ON','CMAKE_MSVC_RUNTIME_LIBRARY':'MultiThreadedDLL','WITH_SIMD':'ON','REQUIRE_SIMD':'ON',
              'WITH_SYSTEM_SPNG':'OFF','WITH_SYSTEM_ZLIB':'OFF','WITH_FUZZ':'OFF','WITH_TOOLS':'ON','WITH_TESTS':'ON',
              'WITH_JNA':'','CMAKE_INTERPROCEDURAL_OPTIMIZATION':'OFF','CMAKE_TRY_COMPILE_CONFIGURATION':'Release',
              'CMAKE_C_FLAGS_INIT':'/guard:cf','CMAKE_EXE_LINKER_FLAGS_INIT':'/guard:cf',
              'CMAKE_FIND_USE_PACKAGE_REGISTRY':'OFF','CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY':'OFF'}
        for k,n in [('CMAKE_C_COMPILER','cl'),('CMAKE_LINKER','link'),('CMAKE_AR','lib'),('CMAKE_RC_COMPILER','rc'),('CMAKE_MT','mt'),('CMAKE_MAKE_PROGRAM','ninja'),('CMAKE_ASM_NASM_COMPILER','nasm')]:opts[k]=self.tools[n].replace('\\','/')
        self.command([self.tools['cmake'],'-S',self.source,'-B',self.build,'-G','Ninja']+['-D'+k+'='+v for k,v in opts.items()],timeout=600)
        cache=(self.build/'CMakeCache.txt').read_text();self.text('CMakeCache.txt',cache)
        for k,v in opts.items():
            if k.endswith('_INIT') or k in ('CMAKE_RC_COMPILER','CMAKE_MT'):continue
            require(re.search(r'^'+re.escape(k)+r':[^=]+='+re.escape(v)+r'\s*$',cache,re.M),'Effective cache mismatch: '+k)
        graph=self.command([self.tools['ninja'],'-C',self.build,'-t','commands','turbojpeg-static'])
        compdb=self.command([self.tools['ninja'],'-C',self.build,'-t','compdb','-x'])
        self.text('compile-commands-expanded.json',compdb)
        normalized=self.clean(graph).replace('\r\n','\n');self.text('graph.txt',normalized)
        units=[];archives=[]
        for line in graph.splitlines():
            lower=line.lower()
            if '.c' in lower and re.search(r'cl(?:\.exe)?[" ]',lower):
                require(re.search(r'(?i)(?:^|\s)/MD(?:\s|$)',line),'C unit without Release /MD')
                require('/guard:cf' in lower,'C unit without CFG')
                require(not re.search(r'(?i)(?:^|\s)/(?:MTd?|MDd|GL|LTCG)(?:\s|$)',line),'Incompatible C flags')
                require(not re.search(r'(?i)/guard:cf[-]|/guard:cf,nochecks',line),'CFG weakening')
                units.append(dict(kind='C',command=self.clean(line)))
            elif 'nasm' in lower:
                require(re.search(r'(?i)-f\s+win64\b',line),'ASM unit without win64')
                units.append(dict(kind='NASM',command=self.clean(line)))
            elif re.search(r'(?i)\blib\.exe\b',line):archives.append(self.clean(line))
            else:raise RuntimeError('Unclassified target command: review required')
        require(any(x['kind']=='C' for x in units) and any(x['kind']=='NASM' for x in units) and len(archives)==1,'Incomplete target graph')
        self.graph_hash=digest(normalized.encode());self.record('graph-review.json',dict(sha256=self.graph_hash,units=units,archive_commands=archives,acceptance='PENDING_D00'))
        # Preserve the complete Ninja rules for D00 review, including archive RSP_CONTENT.
        self.text('build.ninja',(self.build/'build.ninja').read_text())
        self.text('rules.ninja',(self.build/'CMakeFiles/rules.ninja').read_text())
    def compile(self):
        self.command([self.tools['cmake'],'--build',self.build,'--target','turbojpeg-static','--parallel','2'],timeout=900)
        lib=self.build/'turbojpeg-static.lib';self.E.safe_chain(lib);require(lib.is_file(),'Library absent')
        members=self.command([self.tools['lib'],'/nologo','/list',lib]);self.text('library-members.txt',members)
        headers=self.command([self.tools['dumpbin'],'/headers',lib]);self.text('library-headers.txt',headers)
        symbols=self.command([self.tools['dumpbin'],'/linkermember:1',lib]);self.text('library-symbols.txt',symbols)
        directives=self.command([self.tools['dumpbin'],'/directives',lib]);self.text('library-directives.txt',directives)
        for n in APIS:require(re.search(r'\b'+n+r'\b',symbols),'API symbol absent: '+n)
        self.record('artifact-review.json',dict(sha256=sha(lib),bytes=lib.stat().st_size,member_listing='library-members.txt',
                    status='PENDING_R5_D00',functional_tests='NOT_RUN',cfg_link_validation='TJ04_REQUIRED'))
        self.export('products/turbojpeg-static.lib',lib);self.export('products/include/turbojpeg.h',self.source/'src/turbojpeg.h')
        for p in LICENSES:self.export('products/notices/'+p,self.source/p)
    def export(self,name,source):
        self.E.safe_chain(source);target=self.out/name;target.parent.mkdir(parents=True,exist_ok=True)
        with open(source,'rb') as i,target.open('xb') as o:shutil.copyfileobj(i,o)
        self.allowed.add(name)
    def finish(self,status,error=None):
        if hasattr(self,'source'):
            try:
                require(hasattr(self,'before'),'Source baseline unavailable')
                after=self.source_inventory(self.source);self.record('source-after.json',after)
                if after!=self.before:status='FAIL';error='Source tree changed'
            except Exception as ex:
                status='FAIL';error='Source regression unavailable: '+str(ex)
        self.record('commands.json',self.commands)
        self.record('result.json',dict(status=status,error=error,observation='Explicit launches only; descendants/network not exhaustively observed',
                    network='REMOTE_SERVICE_MODEL_NOT_OFFLINE',private_inputs=False,functional_tests='NOT_RUN'))
        rows=[]
        for name in sorted(self.allowed):
            p=self.out/name;self.E.safe_chain(p)
            if not name.endswith('.lib'):self.clean(p.read_text(encoding='utf-8'))
            rows.append(dict(path=name,bytes=p.stat().st_size,sha256=sha(p)))
        self.record('SHA256-manifest.json',rows)
        # Explicit upload staging contains only registered files, never arbitrary scratch.
        actual={p.relative_to(self.out).as_posix() for p in self.out.rglob('*') if p.is_file()}
        require(actual==self.allowed,'Unexpected export file')
        with open(os.environ['GITHUB_ENV'],'a',encoding='utf-8') as f:f.write('TJ_EXPORT='+str(self.out)+'\n')
        print(canonical(dict(status=status,evidence_sha256=sha(self.out/'SHA256-manifest.json'))))
        return status

def main():
    b=Builder();status='BLOCKED';error=None
    try:
        require(os.environ['GITHUB_REPOSITORY']=='zdj7rt6d8v-netizen/libjpeg-turbo-verification-lab','Repository mismatch')
        require(os.environ['GITHUB_REF']=='refs/heads/main','Ref mismatch')
        require(re.fullmatch('[0-9a-fA-F]{40}',os.environ['EXPECTED_COMMIT']) is not None and os.environ['WORKFLOW_COMMIT'].lower()==os.environ['EXPECTED_COMMIT'].lower(),'Workflow commit mismatch')
        mode=os.environ['MODE'];require(mode in ('inventory','configure','build'),'Invalid gate')
        b.record('context.json',{k:os.environ.get(k) for k in ('GITHUB_REPOSITORY','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_SHA','WORKFLOW_COMMIT','GITHUB_JOB','RUNNER_NAME','RUNNER_ARCH','ImageOS','ImageVersion','REVIEW_REFERENCE')})
        missing=b.inventory()
        if mode=='inventory':status='INVENTORY_PARTIAL' if missing else 'INVENTORY_PENDING_D00'
        else:
            require(not missing,'Required components missing: '+','.join(missing))
            require(b.fingerprint==os.environ['EXPECTED_INVENTORY'].upper(),'Material inventory drift')
            b.synthetic();b.configure();status='CONFIGURED_PENDING_D00_GRAPH'
            if mode=='build':
                require(b.graph_hash==os.environ['EXPECTED_GRAPH'].upper(),'Graph drift or unaccepted graph')
                b.compile();status='BUILT_PENDING_R5_D00'
    except Exception as ex:error=str(ex)
    status=b.finish(status,error)
    if error or status in ('FAIL','BLOCKED'):sys.exit(1)
if __name__=='__main__':main()
