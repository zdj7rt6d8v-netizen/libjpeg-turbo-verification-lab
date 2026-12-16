"""Public-only Windows/MSVC builder. Administrative gates are enforced outside this script."""
import argparse, hashlib, importlib.util, io, json, os, pathlib, re, shutil
import stat, struct, subprocess, sys, tarfile, time, urllib.parse, urllib.request
import unicodedata, zipfile, xml.etree.ElementTree as ET

PACKAGE='C27AD72A68DA151177929AA969AE773A2DA5AC2AF9CE946079314FDAC8CECE7F'
CORE='0FAE6998224DA08178F2AD7E456C4BC2D9364B748B57BF6FB352A023F72066B3'
SIZE=2549854
NASM_URL='https://www.nasm.us/pub/nasm/releasebuilds/3.02/win64/nasm-3.02-win64.zip'
NASM_SIZE=641314
NASM_SHA='161D0BFAFF53C2F9E9F3E69FD0672323EBABAFD1268976A5CEC11BE92A19AEE7'
NASM_TRUST='D00 accepted official HTTPS + exact size + secondary Baulk blob e94984227a7eeb57361d7e7676a61d5adc15cb76; NOT an official signature or independent publisher authentication'
# Executable-member pins require separate D00 accreditation. The ZIP pin is NOT
# a pin for nasm.exe. No executable-member identity was supplied at this gate.
# Future entries: SHA256 -> {bytes: int, version: '3.02', review_reference: str}.
# Never populate this table from environment variables, names or self-asserted receipts.
NASM_EXISTING_PINS={}
APIS=['tjInitCompress','tjInitDecompress','tjDestroy','tjBufSize','tjCompress2','tjDecompress2','tjDecompressHeader3']
LICENSES=['LICENSE.md','README.ijg','release/License.rtf','src/spng/LICENSE',
          'src/spng/libpng-LICENSE.txt','src/spng/zlib/LICENSE','testimages/LICENSE.txt','src/md5/md5.c']
def digest(b):return hashlib.sha256(b).hexdigest().upper()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True)
def sha(p):return digest(pathlib.Path(p).read_bytes())
def require(c,m):
    if not c:raise RuntimeError(m)

def normalize_inventory_paths(value,lab_root,nasm_root,key=None):
    """Normalize only path values, recursively, BEFORE any JSON serialization."""
    if isinstance(value,dict):return {k:normalize_inventory_paths(v,lab_root,nasm_root,k) for k,v in value.items()}
    if isinstance(value,list):return [normalize_inventory_paths(v,lab_root,nasm_root,key) for v in value]
    if isinstance(value,tuple):return tuple(normalize_inventory_paths(v,lab_root,nasm_root,key) for v in value)
    if not isinstance(value,str) or key not in ('path','vs_installation','INCLUDE','LIB','PATH'):return value
    def one(p):
        # PureWindowsPath keeps this regression independent of the host OS.
        w=pathlib.PureWindowsPath(p)
        if not w.is_absolute():return p
        for root,label in ((nasm_root,'@NASM@'),(lab_root,'@LAB@')):
            r=pathlib.PureWindowsPath(root)
            require(r.is_absolute(),'Inventory normalization root not absolute')
            try:tail=w.relative_to(r)
            except ValueError:continue
            return label+('/'+tail.as_posix() if tail.parts else '')
        return p  # Unrelated paths and path-prefix lookalikes remain material.
    return ';'.join(one(p) for p in value.split(';'))

def nasm_existing_decision(probes,pins):
    """Metadata-only gate: never downloads, launches or trusts unknown files."""
    for probe in probes:
        d=probe.get('identity',{});pin=pins.get(d.get('sha256'))
        if pin is not None:
            require(isinstance(pin.get('bytes'),int) and pin['bytes']>0 and pin.get('version')=='3.02'
                    and bool(pin.get('review_reference')),'Invalid D00 NASM executable accreditation')
            if (d.get('bytes')==pin['bytes'] and d.get('machine')=='0x8664' and d.get('optional_magic')=='0x20b'):
                return dict(action='REUSE_ACCREDITED',path=probe['path'],pin=pin)
    state='EXISTING_UNACCREDITED' if any(p.get('identity') for p in probes) else 'ABSENT'
    return dict(action='ACQUIRE_PORTABLE',reason='No admissible existing distribution',existing_state=state)

def tools_revision_regressions():
    """Only pure synthetic data; invoked remotely before tool resolution, not locally."""
    roots=[(r'D:\a\_temp\tj-public-1-1',r'D:\a\_temp\TJ-NASM-3.02-001'),
           (r'E:\other\temp\tj-public-9-2',r'E:\other\temp\TJ-NASM-3.02-001')]
    def fixture(lab,nasm):
        return dict(tools={'nasm':dict(path=nasm+r'\extract\nasm.exe',sha256='A'*64,bytes=123,version='3.02',
                        provenance={'admission':{'identity':{'path':nasm+r'\extract\nasm.exe'}}})},
                    logs=[{'path':lab+r'\out\inventory.json'}],
                    environment={'PATH':nasm+r'\extract;C:\Windows\System32'},sdk_inputs=[{'path':r'C:\SDK\ucrt.lib'}])
    a,b=[normalize_inventory_paths(fixture(l,n),l,n) for l,n in roots]
    require(canonical(a)==canonical(b),'Runner temp roots leaked into canonical inventory')
    require(json.loads(canonical(a))==a and a['tools']['nasm']['path']=='@NASM@/extract/nasm.exe','JSON/path normalization regression')
    # A sibling with a matching textual prefix is NOT a descendant.
    l,n=roots[0];lookalike={'path':n+r'-other\nasm.exe'}
    require(normalize_inventory_paths(lookalike,l,n)==lookalike,'Path-prefix over-normalization')
    for field,new in [('sha256','B'*64),('bytes',124),('version','3.03')]:
        changed=fixture(*roots[1]);changed['tools']['nasm'][field]=new
        require(canonical(normalize_inventory_paths(changed,*roots[1]))!=canonical(a),'Material tool drift erased: '+field)
    changed=fixture(*roots[1]);changed['sdk_inputs'][0]['path']=r'C:\SDK2\ucrt.lib'
    require(canonical(normalize_inventory_paths(changed,*roots[1]))!=canonical(a),'Material SDK path drift erased')
    changed=fixture(*roots[1]);changed['environment']['PATH']+=r';C:\Unapproved'
    require(canonical(normalize_inventory_paths(changed,*roots[1]))!=canonical(a),'Material PATH drift erased')
    pin=dict(bytes=123,version='3.02',review_reference='SYNTHETIC_ONLY')
    known=dict(path=r'C:\Synthetic\NASM\nasm.exe',identity=dict(sha256='A'*64,bytes=123,machine='0x8664',optional_magic='0x20b'))
    require(nasm_existing_decision([known],{'A'*64:pin})['action']=='REUSE_ACCREDITED','Accredited NASM would download')
    require(nasm_existing_decision([known],{})['existing_state']=='EXISTING_UNACCREDITED','Unknown NASM admitted')
    require(nasm_existing_decision([dict(path='synthetic-absent',status='ABSENT')],{})['existing_state']=='ABSENT','Absent NASM state')
    wrong=dict(known,identity=dict(known['identity'],bytes=124))
    require(nasm_existing_decision([wrong],{'A'*64:pin})['action']=='ACQUIRE_PORTABLE','Size mismatch reused')
    return dict(result='PASS',cases=['two-root-canonical-stability','json-roundtrip','prefix-boundary','hash-drift','size-drift','version-drift',
                                  'sdk-path-drift','PATH-drift','accredited-reuse','unaccredited-acquire','absent-acquire','accreditation-size-mismatch'],
                limitations='Pure metadata regressions; no tool executed, no download. ZIP20 remain separate.')


# PASO29: deliberately bounded Windows command grammar; never executes commands.
GRAPH_SCHEMA='TJ_GRAPH_MSVC_RSP_V2'
def win_tokens(text):
    require(isinstance(text,str) and text and len(text)<=1024*1024,'Invalid command length')
    require(not any(ord(c)<32 and c!='\t' for c in text),'Control character in command')
    require(not any(c in text for c in '&|<>^%!'),'Unsupported shell syntax')
    out=[];token=[];quoted=False;active=False;i=0
    while i<len(text):
        c=text[i]
        if c in ' \t' and not quoted:
            if active:out.append(''.join(token));token=[];active=False
            i+=1;continue
        if c=='\\':
            j=i
            while j<len(text) and text[j]=='\\':j+=1
            n=j-i
            if j<len(text) and text[j]=='"':
                require(n%2==0,'Literal/escaped quote unsupported')
                token.extend('\\'*(n//2));quoted=not quoted;active=True;i=j+1
            else:token.extend('\\'*n);active=True;i=j
            continue
        if c=='"':
            require(not (quoted and i+1<len(text) and text[i+1]=='"'),'Doubled quote unsupported')
            quoted=not quoted;active=True;i+=1;continue
        token.append(c);active=True;i+=1
    require(not quoted,'Unclosed quote')
    if active:out.append(''.join(token))
    require(out and all(out),'Empty argument')
    return out

def win_key(value):
    # Lexical identity only. Actual tools/ancestors are verified by inventory/core.
    p=pathlib.PureWindowsPath(value)
    require(p.is_absolute() and not str(p).startswith('\\\\'),'Nonlocal/nonabsolute path')
    require(not any(x in ('.','..') or ':' in x or x.endswith((' ','.')) for x in p.parts[1:]),
            'Ambiguous Windows path')
    return str(p).casefold()

def graph_path(value,root,suffix=None,allow_root=False):
    require(value and not value.startswith(('@','-')),'Opaque RSP or invalid path')
    p=pathlib.PureWindowsPath(value);base=pathlib.PureWindowsPath(root)
    require(not p.drive or p.is_absolute(),'Drive-relative path')
    require(not p.root or p.is_absolute(),'Root-relative path')
    require(not any(x=='..' for x in p.parts),'Path traversal')
    p=p if p.is_absolute() else base/p
    k=win_key(str(p));b=win_key(str(base))
    require(k.startswith(b+'\\') or (allow_root and k==b),'Path outside authorized root')
    if suffix:require(k.endswith(suffix),'Unexpected file type')
    return k

def tool_matches(value,name,tools):
    allowed=[tools[name]]+tools.get('_aliases',{}).get(name,[])
    return win_key(value) in [win_key(x) for x in allowed]

def graph_command(line,tools):
    # Accept only the exact CMake LIB wrapper observed in the approved graph.
    m=re.fullmatch(r'(?is)("[^"]+"|\S+)\s+/C\s+"cd \. && (.+) && cd \."',line)
    if m:
        shell=win_tokens(m.group(1))
        require(len(shell)==1 and tool_matches(shell[0],'cmd',tools),'Unapproved command shell')
        args=win_tokens(m.group(2))
        require(tool_matches(args[0],'lib',tools),'Wrapper not a LIB command')
        return 'LIB',args
    args=win_tokens(line)
    matched=[kind for kind,name in (('C','cl'),('NASM','nasm'),('LIB','lib'))
             if tool_matches(args[0],name,tools)]
    require(len(matched)==1,'Unapproved/ambiguous executable')
    return matched[0],args

def audit_compile(kind,args,build,source):
    require(kind in ('C','NASM'),'Not a compilation')
    flags=[];inputs=[];outputs=[];i=1;fmt=[];compile_only=0
    while i<len(args):
        a=args[i]
        require(not a.startswith('@'),'Opaque compilation response file')
        if kind=='C':
            if a.startswith(('/','-')):
                f=a[1:];flags.append(f)
                if f in ('MD','guard:cf','nologo','O2','Ob2','showIncludes','FS'):
                    pass
                elif f=='c':compile_only+=1
                elif f.startswith('D'):
                    require(re.fullmatch(r'[A-Za-z_]\w*(?:=[A-Za-z0-9_.,+-]+)?',f[1:]) is not None,
                            'Unsupported macro')
                elif f.startswith('I'):
                    q=f[1:]
                    # Includes are confined to build or authenticated source.
                    try:graph_path(q,build,allow_root=True)
                    except RuntimeError:graph_path(q,source,allow_root=True)
                elif f.startswith('Fo'):outputs.append(graph_path(f[2:],build,'.obj'))
                elif f.startswith('Fd'):graph_path(f[2:],build)
                else:raise RuntimeError('Unsupported/incompatible C option: '+f)
            else:inputs.append(graph_path(a,source,'.c'))
        else:
            if a in ('-f','-o','-MD','-MT'):
                require(i+1<len(args),'Missing NASM option value')
                i+=1;v=args[i]
                if a=='-f':fmt.append(v)
                elif a=='-o':outputs.append(graph_path(v,build,'.obj'))
                elif a=='-MD':graph_path(v,build,'.d')
                else:graph_path(v,build,'.obj')
            elif a.startswith('-I'):
                q=a[2:]
                try:graph_path(q,build,allow_root=True)
                except RuntimeError:graph_path(q,source,allow_root=True)
            elif a.startswith('-D'):
                require(re.fullmatch(r'[A-Za-z_]\w*(?:=[A-Za-z0-9_.,+-]+)?',a[2:]) is not None,
                        'Unsupported NASM macro')
            elif a.startswith(('/','-')):raise RuntimeError('Unsupported NASM option')
            else:inputs.append(graph_path(a,source,'.asm'))
        i+=1
    if kind=='C':
        # No case-folding of compiler options. Reject contradictions in any order.
        require(flags.count('MD')==1,'C unit without unique Release MD')
        require(flags.count('guard:cf')==1,'C unit without unique CFG')
        require(compile_only==1,'C unit not compile-only')
    else:require(fmt==['win64'],'ASM unit without unique win64')
    require(len(inputs)==1 and len(outputs)==1,'Ambiguous compilation input/output')
    return dict(kind=kind,input=inputs[0],output=outputs[0],arguments=args)

def audit_lib(args,build,objects,expanded=None):
    # Explicit, exact allowlist; no external libraries, flags or nested responses.
    require(args[1:3]==['/nologo','/machine:x64'],'Unexpected LIB options')
    require(len(args)>=5 and args[3]=='/out:turbojpeg-static.lib','Unexpected archive destination')
    destination=graph_path(args[3][5:],build,'.lib')
    tail=args[4:];rsp=None
    if any(x.startswith('@') for x in tail):
        require(len(tail)==1 and tail[0].startswith('@'),'Mixed or multiple RSP')
        rsp=graph_path(tail[0][1:],build,'.rsp')
        require(rsp==graph_path('CMakeFiles/turbojpeg-static.rsp',build,'.rsp'),'Unexpected RSP path')
        require(expanded is not None and expanded[:4]==args[:4],'RSP expansion unavailable/altered prefix')
        tail=expanded[4:]
    else:require(expanded is None or expanded==args,'Unexpected archive command change')
    require(tail and not any(x.startswith(('@','/','-')) for x in tail),'Nested RSP or archive option')
    members=[graph_path(x,build,'.obj') for x in tail]
    require(len(members)==len(set(members)),'Duplicate archive member')
    require(len(objects)==len(set(objects)) and set(members)==set(objects),'Archive object set mismatch')
    return dict(destination=destination,rsp=rsp,effective_members=members,effective_arguments=expanded or args)

def audit_target_graph(graph,raw_db,expanded_db,tools,build,source):
    require(isinstance(raw_db,list) and isinstance(expanded_db,list),'Missing target databases')
    def rows(db):
        out={}
        for r in db:
            require(isinstance(r,dict) and all(isinstance(r.get(k),str) for k in ('directory','command','file','output')),
                    'Malformed compilation database')
            require(win_key(r['directory'])==win_key(build),'Unexpected compilation directory')
            if not r['command']:continue
            output=graph_path(r['output'],build)
            require(output not in out,'Duplicate target output')
            out[output]=r
        return out
    raw=rows(raw_db);expanded=rows(expanded_db)
    require(raw.keys()==expanded.keys(),'Target expansion output drift')
    lines=graph.splitlines()
    require(lines and all(x.strip() for x in lines),'Empty target command')
    require(sorted(lines)==sorted(r['command'] for r in raw.values()),'Graph/database mismatch')
    units=[];archives=[];objects=[];seen=set()
    for line in lines:
        matches=[(k,r) for k,r in raw.items() if r['command']==line]
        require(len(matches)==1,'Ambiguous graph command')
        key,row=matches[0];ex=expanded[key];seen.add(key)
        require(row['file']==ex['file'],'Expansion input drift')
        kind,args=graph_command(line,tools)
        if kind in ('C','NASM'):
            require(row['command']==ex['command'],'Compilation RSP not supported')
            unit=audit_compile(kind,args,build,source)
            require(unit['output']==key,'Compile output/database mismatch')
            require(graph_path(row['file'],source)==unit['input'],'Compile input/database mismatch')
            units.append(unit);objects.append(unit['output'])
        else:archives.append((key,args,ex['command']))
    require(len(seen)==len(raw) and len(archives)==1 and
            any(x['kind']=='C' for x in units) and any(x['kind']=='NASM' for x in units),'Incomplete target graph')
    key,args,line=archives[0];kind,exargs=graph_command(line,tools)
    require(kind=='LIB','Expanded command is not LIB')
    archive=audit_lib(args,build,objects,exargs)
    require(archive['destination']==key,'Archive output/database mismatch')
    return dict(schema=GRAPH_SCHEMA,units=units,archive=archive,
                raw_target_database=raw_db,expanded_target_database=expanded_db)


CANONICAL_REPRESENTATION='TJ_GRAPH_CANONICAL_V1'
def canonical_graph_contract(contract,lab_root,nasm_root):
    """Bounded representation conversion only. No filesystem/process operations."""
    require(isinstance(contract,dict) and contract.get('schema')==GRAPH_SCHEMA,'Unsupported graph schema')
    require(contract.get('canonical_representation',CANONICAL_REPRESENTATION)==CANONICAL_REPRESENTATION,
            'Unknown canonical representation')
    roots=[]
    for label,value in (('@LAB@',str(lab_root)),('@NASM@',str(nasm_root))):
        require(value.isascii() and not any(c in value for c in '\0\r\n"$@'),'Ambiguous normalization root')
        require(not any(x in ('.','..') for x in re.split(r'[\\/]',value)),'Root traversal')
        key=win_key(value).replace('\\','/').rstrip('/')
        roots.append((label,key))
    require(not any(a==b or a.startswith(b+'/') or b.startswith(a+'/')
                    for i,(_,a) in enumerate(roots) for j,(_,b) in enumerate(roots) if i!=j),'Overlapping roots')
    def root_pattern(root):
        parts=root.split('/')
        def part(s):
            return ''.join(r'(?:\$ | )' if c==' ' else re.escape(c) for c in s)
        return re.escape(parts[0][0])+r'(?:\$:|:)'+r'[\\/]'+r'[\\/]'.join(part(x) for x in parts[1:])
    physical=[(label,re.compile(root_pattern(root),re.I)) for label,root in roots]
    def has_root(s):
        return any(p.search(s) for _,p in physical) or re.search(r'(?i)@(LAB|NASM)@',s) is not None
    def suffix_path(s):
        require(s.isascii() and not any(ord(c)<32 or c in ':*?"<>|' for c in s),'Ambiguous path suffix')
        require(not re.search(r'(?i)@(LAB|NASM)@',s),'Nested canonical token')
        parts=re.split(r'[\\/]',s)
        require(not any(x in ('.','..') or x.endswith((' ','.')) for x in parts if x),'Ambiguous/traversal path')
        # Empty interior components are not silently collapsed.
        require(not re.search(r'[\\/]{2}',s),'Repeated path separator')
        return s.replace('\\','/').lower()
    def path(s):
        require(isinstance(s,str) and not any(ord(c)<32 for c in s),'Invalid path value')
        norm=s.replace('\\','/')
        if re.match(r'(?i)^@(LAB|NASM)@',norm):
            m=re.match(r'^(@LAB@|@NASM@)(?=/|$)',norm)
            require(m is not None,'Manipulated canonical token')
            return m.group(1)+suffix_path(norm[len(m.group(1)):])
        require(not re.search(r'(?i)@(LAB|NASM)@',s),'Unexpected canonical token position')
        lower=norm.lower()
        for label,root in roots:
            if lower.startswith(root):
                tail=norm[len(root):]
                require(not tail or tail.startswith('/'),'Root-prefix lookalike')
                return label+suffix_path(tail)
        # External and relative paths are material and remain byte-for-byte.
        require(not re.search(r'(?i)(?:^|[\\/])tj-public-\d+-\d+(?=[\\/]|$)',s),'Unauthorized temporary root')
        require(not any(x in ('.','..') for x in re.split(r'[\\/]',s)),'Path traversal')
        return s
    def argument(s):
        require(isinstance(s,str),'Invalid argument')
        if s.startswith(('@LAB@','@NASM@')) or re.match(r'^[A-Za-z]:[\\/]',s):
            return path(s)
        for prefix in ('/Fo','-Fo','/Fd','-Fd','/I','-I'):
            if s.startswith(prefix):
                return prefix+path(s[len(prefix):])
        require(not has_root(s),'Unhandled rooted argument')
        return s
    def arguments(value):
        require(isinstance(value,list) and all(isinstance(s,str) for s in value),'Invalid arguments')
        return [argument(s) for s in value]
    def command(s):
        require(isinstance(s,str),'Invalid command')
        wrapper=re.fullmatch(r'(?is)("[^"]+"|\S+)\s+/C\s+"cd \. && (.+) && cd \."',s)
        if wrapper:
            exe=win_tokens(wrapper.group(1))
            require(len(exe)==1,'Ambiguous shell executable')
            return subprocess.list2cmdline([argument(exe[0])])+' /C "cd . && '+command(wrapper.group(2))+' && cd ."'
        return subprocess.list2cmdline(arguments(win_tokens(s)))
    def ninja_decode(s):
        out=[];i=0
        while i<len(s):
            if s[i]=='$':
                require(i+1<len(s) and s[i+1] in '$ :','Unresolved Ninja escape in rooted path')
                out.append(s[i+1]);i+=2
            else:out.append(s[i]);i+=1
        return ''.join(out)
    def ninja_encode(s):
        return s.replace('$','$$').replace(' ','$ ').replace(':','$:')
    patterns=physical+[(label,re.compile(re.escape(label))) for label,_ in roots]
    def jsimdcfg_redirect(line,start,label,edge_context):
        # Text-only exception for the single reviewed Ninja command/edge.
        # This does not authorize shell execution or general redirection.
        if not(edge_context and label=='@LAB@' and start>0 and line[start-1]=='>'):
            return False
        text=line.rstrip('\r\n')
        for root_label,pattern in physical:
            text=pattern.sub(lambda match:root_label,text)
        return text in ("  COMMAND = C:\\Windows\\system32\\cmd.exe /C \"cd /D @LAB@\\build\\simd && \"C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise\\VC\\Tools\\MSVC\\14.44.35207\\bin\\HostX64\\x64\\cl.exe\" -Wall -Werror -E -I@LAB@/build @LAB@/source/libjpeg-turbo-3.2.1/simd/nasm/jsimdcfg.inc.h | grep -E \"'^[;%]|^ %'\" | sed 's%_cpp_protection_%%' | sed 's@% define@%define@g' >@LAB@/source/libjpeg-turbo-3.2.1/simd/nasm/jsimdcfg.inc\"",
                        "  COMMAND = C:\\Windows\\system32\\cmd.exe /C \"cd /D @LAB@/build/simd && \"C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise\\VC\\Tools\\MSVC\\14.44.35207\\bin\\HostX64\\x64\\cl.exe\" -Wall -Werror -E -I@LAB@/build @LAB@/source/libjpeg-turbo-3.2.1/simd/nasm/jsimdcfg.inc.h | grep -E \"'^[;%]|^ %'\" | sed 's%_cpp_protection_%%' | sed 's@% define@%define@g' >@LAB@/source/libjpeg-turbo-3.2.1/simd/nasm/jsimdcfg.inc\"")
    def ninja_line(line,jsimdcfg_edge=False):
        # CMake INCLUDES is Windows argv carried in a Ninja variable.
        inc=re.fullmatch(r'(\s*INCLUDES\s*=\s*)(.*)',line)
        if inc and has_root(inc.group(2)):
            return inc.group(1)+command(ninja_decode(inc.group(2))).replace('$','$$')
        command_context=re.match(r'\s*(?:COMMAND|command)\s*=',line) is not None
        replacements=[]
        for label,pattern in patterns:
            for m in pattern.finditer(line):
                start=m.start()
                prefix=line[:start]
                cmake_path=(command_context and re.search(r'(?:^|[\s"])-(?:S|B)$',prefix) is not None)
                source_dir=(command_context and re.search(r'(?:^|[\s"])-DSOURCE_DIR=$',prefix) is not None
                            and re.search(r'(?i)cmake\.exe(?:[" ]|$)',prefix) is not None)
                launcher=(command_context and prefix.endswith('${LAUNCHER}${CODE_CHECK}'))
                require(start==0 or line[start-1].isspace() or line[start-1]=='"' or cmake_path or source_dir or launcher or
                        jsimdcfg_redirect(line,start,label,jsimdcfg_edge) or
                        re.search(r'(?:^|[\s"])[/-](?:I|Fo|Fd)$',prefix) is not None,
                        'Ambiguous Ninja path boundary')
                quoted=start>0 and line[start-1]=='"'
                raw=m.group(0)
                require(quoted or not re.search(r'(?<!\$) ',raw),'Unescaped Ninja root space')
                i=m.end();tail=[]
                while i<len(line):
                    c=line[i]
                    if c=='"':break
                    if c in '\r\n\t|:' or (c==' ' and not(quoted and command_context)):break
                    if c=='$':
                        require(i+1<len(line) and line[i+1] in '$ :','Unresolved Ninja variable in rooted path')
                        tail.append(line[i:i+2]);i+=2;continue
                    tail.append(c);i+=1
                value=path(ninja_decode(raw+''.join(tail)))
                if quoted and command_context:
                    require(i<len(line) and line[i]=='"','Unclosed quoted Ninja command path')
                    replacements.append((start-1,i+1,subprocess.list2cmdline([value]).replace('$','$$')))
                else:replacements.append((start,i,ninja_encode(value)))
        replacements.sort()
        result=[];end=0
        for a,b,value in replacements:
            require(a>=end,'Overlapping Ninja path matches')
            result.append(line[end:a]);result.append(value);end=b
        result.append(line[end:])
        return ''.join(result)
    def ninja(s):
        require(isinstance(s,str),'Invalid Ninja rules')
        reviewed_edge="build simd\\CMakeFiles\\jsimdcfg | ${cmake_ninja_workdir}simd\\CMakeFiles\\jsimdcfg: CUSTOM_COMMAND"
        result=[];edge_context=False
        for line in s.splitlines(keepends=True):
            if line.startswith('build '):
                edge_context=line.rstrip('\r\n')==reviewed_edge
            elif not line.startswith((' ','\t')):
                edge_context=False
            result.append(ninja_line(line,edge_context))
        return ''.join(result)
    path_keys={'input','output','destination','rsp','path','directory','file'}
    def walk(value,loc=()):
        key=loc[-1] if loc else None
        if isinstance(value,dict):
            require(all(isinstance(k,str) and not has_root(k) and
                        re.search(r'(?i)tj-public-\d+-\d+',k) is None for k in value),'Volatile/invalid JSON key')
            return {k:walk(v,loc+(k,)) for k,v in value.items()}
        if isinstance(value,list):
            if key in ('arguments','effective_arguments'):return arguments(value)
            if key=='effective_members':return [path(s) for s in value]
            if len(loc)>=2 and loc[:2]==('tools','_aliases'):return [path(s) for s in value]
            return [walk(v,loc+(i,)) for i,v in enumerate(value)]
        if isinstance(value,str):
            if loc and loc[0]=='ninja_rules':return ninja(value)
            if key=='command':return command(value)
            if key in path_keys or (len(loc)==2 and loc[0]=='tools'):return path(value)
            require(not has_root(value),'Unhandled rooted field: '+str(loc))
        return value
    result=walk(contract)
    result['canonical_representation']=CANONICAL_REPRESENTATION
    # Representation invariants: do not merge objects/members or reorder them.
    for key in ('units','raw_target_database','expanded_target_database'):
        require(isinstance(contract.get(key),list) and len(result[key])==len(contract[key]),'Graph population changed')
    units=result['units'];archive=result.get('archive')
    require(isinstance(archive,dict) and isinstance(archive.get('effective_members'),list),'Archive absent')
    outputs=[u['output'] for u in units];members=archive['effective_members']
    require(len(outputs)==len(set(outputs)) and len(members)==len(set(members)),'Normalization collision/duplicate')
    require(set(outputs)==set(members),'Normalized object/member mismatch')
    def residual(v):
        if isinstance(v,dict):
            for x in v.values():residual(x)
        elif isinstance(v,list):
            for x in v:residual(x)
        elif isinstance(v,str):
            require(not any(p.search(v) for _,p in physical),'Residual physical root')
            require(re.search(r'(?i)tj-public-\d+-\d+',v) is None,'Residual unauthorized volatile reference')
            for m in re.finditer(r'(?i)@(LAB|NASM)@',v):
                require(m.group(0) in ('@LAB@','@NASM@'),'Manipulated token case')
                require(m.end()==len(v) or v[m.end()] in '/" \t\r\n','Manipulated token boundary')
    residual(result)
    return result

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
        # A fixed private tools subtree is the same material input across ephemeral runners.
        tools=pathlib.Path(self.env['RUNNER_TEMP'])/'TJ-NASM-3.02-001'
        s=s.replace(str(tools),'@NASM@').replace(str(tools).replace('\\','/'),'@NASM@')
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
    def tool_file(self,p):
        p=pathlib.Path(p);self.E.safe_chain(p);s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'Tool not an exclusive regular file: '+str(p))
        d=self.identity(p);require(d.get('machine')=='0x8664' and d.get('optional_magic')=='0x20b','Tool not PE32+ AMD64')
        return d
    def choose_ninja(self,vs):
        rows=[];selected=None
        shim=shutil.which('ninja.exe',path=self.env.get('PATH',''))
        if shim:self.ninja_shim=self.identity(shim)
        # Only the two literal candidates accepted by D00; never run the shim/manager.
        candidates=[(pathlib.Path(r'C:\ProgramData\Chocolatey\lib\ninja\tools\ninja.exe'),'chocolatey'),
                    (pathlib.Path(r'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'),'visual-studio')]
        for p,kind in candidates:
            self.E.safe_chain(p)
            if not p.exists():rows.append(dict(path=str(p),status='ABSENT'));continue
            d=self.tool_file(p)
            if kind=='chocolatey':
                metadata=p.parents[1]/'ninja.nuspec';self.E.safe_chain(metadata)
                raw=metadata.read_bytes();require(len(raw)<=131072,'Ninja package metadata limit')
                require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(),'XML declarations forbidden')
                xml=ET.fromstring(raw);fields={x.tag.rsplit('}',1)[-1]:x.text for x in xml.iter() if x.tag.rsplit('}',1)[-1] in ('id','version')}
                require(fields.get('id','').lower()=='ninja' and re.fullmatch(r'\d+\.\d+\.\d+(?:[.-][A-Za-z0-9.]+)?',fields.get('version','')),'Ninja package identity')
                provenance=dict(type=kind,metadata=self.identity(metadata),package_version=fields['version'])
            else:
                require(vs is not None and p==pathlib.Path(vs)/'Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe','Ninja not under discovered VS installation')
                provenance=dict(type=kind,vs_installation=str(vs),basis='vswhere installed VC component and literal VS CMake/Ninja path; runner infrastructure trust')
            # Version execution only after physical, PE and provenance checks.
            version=self.command([p,'--version'],timeout=30).strip()
            require(re.fullmatch(r'\d+\.\d+\.\d+(?:[.-][A-Za-z0-9.]+)?',version),'Ninja version format')
            if kind=='chocolatey':require(version==provenance['package_version'],'Ninja package/version mismatch')
            require(self.tool_file(p)==d,'Ninja changed during version query')
            rows.append(dict(**d,provenance=provenance,version=version,status='SELECTED'))
            selected=p;break
        self.record('tools/ninja-resolution.json',dict(shim=getattr(self,'ninja_shim',None),candidates=rows))
        require(selected is not None,'Real Ninja not identified in approved candidates')
        self.ninja_provenance=rows[-1]['provenance']
        return selected
    def zip_plan(self,z,dest,max_count=256,max_file=16*1024*1024,max_total=32*1024*1024,diagnostic=False):
        infos=z.infolist();require(0<len(infos)<=max_count,'ZIP count limit')
        rows=[];seen={};spellings={};total=0
        for i in infos:
            n=i.orig_filename;directory=i.is_dir()
            require(n==i.filename and n and '\x00' not in n and not n.startswith(('/','\\')) and '\\' not in n,'ZIP absolute/NUL/backslash')
            n=n[:-1] if directory else n;parts=n.split('/')
            require(all(x not in ('','.','..') for x in parts),'ZIP traversal')
            for part in parts:
                require(unicodedata.normalize('NFC',part)==part and len(part)<=255 and not part.endswith((' ','.')),'ZIP Windows spelling')
                require(not any(ord(c)<32 or ord(c)==127 or c in '<>:"\\|?*' for c in part),'ZIP ADS/Windows path')
                require(not re.fullmatch(r'(CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])',part.split('.')[0].upper()),'ZIP reserved name')
            p=pathlib.Path(dest).joinpath(*parts);require(len(str(p))<260,'ZIP path length')
            self.E.safe_chain(p)
            mode=(i.external_attr>>16)&0xffff;kind=stat.S_IFMT(mode)
            require(kind in (0,stat.S_IFREG,stat.S_IFDIR) and not (i.external_attr&0x400),'ZIP link/reparse/special')
            require(not kind or (kind==stat.S_IFDIR)==directory,'ZIP type mismatch')
            # Unknown extra fields can encode Unix link/special metadata. Fail closed.
            extra=i.extra;new_unix_seen=False
            while extra:
                require(len(extra)>=4,'ZIP malformed extra');tag,length=struct.unpack_from('<HH',extra)
                valid=length<=len(extra)-4 and tag in (0x5455,0x000a)
                if tag==0x7875:
                    # D00 accepts ONLY the observed New Unix v1, UID32/GID32 layout.
                    # Validate the complete field; never apply Unix ownership/mode.
                    payload=extra[4:4+length]
                    valid=not new_unix_seen and length==11 and len(payload)==11
                    if valid:
                        version,uid_size,_uid,gid_size,_gid=struct.unpack('<BBIBI',payload)
                        valid=version==1 and uid_size==4 and gid_size==4
                        new_unix_seen=valid
                if diagnostic and not valid:
                    # Evidence only: retain the exact rejection and existing allowlist.
                    # ZipInfo.extra is central-directory metadata, not file payload.
                    self.record('tools/nasm-zip-rejected-extra.json',dict(
                        source='ZIP central directory / ZipInfo.extra',entry=i.filename,
                        field_offset=len(i.extra)-len(extra),identifier=f'0x{tag:04X}',
                        declared_length=length,available_bytes=len(extra)-4,
                        header_hex=extra[:4].hex().upper(),
                        data_hex=extra[4:4+min(length,4096)].hex().upper(),
                        data_truncated=length>4096,extra_total_length=len(i.extra),
                        external_attr=f'0x{i.external_attr:08X}',create_system=i.create_system,
                        disposition='REJECTED_UNCHANGED_PENDING_D00_FORMAT_REVIEW'))
                require(valid,'ZIP unsupported extra/link metadata')
                extra=extra[4+length:]
            require(not i.flag_bits&1 and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),'ZIP encryption/compression')
            require(0<=i.file_size<=max_file and (not directory or i.file_size==0),'ZIP file size')
            total+=i.file_size;require(total<=max_total,'ZIP total size')
            key=n.casefold();require(key not in seen,'ZIP case/duplicate collision');seen[key]=directory
            for j in range(1,len(parts)+1):
                prefix='/'.join(parts[:j]);k=prefix.casefold()
                require(k not in spellings or spellings[k]==prefix,'ZIP parent case collision');spellings[k]=prefix
            rows.append((i,p,directory))
        for i,p,d in rows:
            parts=i.filename.rstrip('/').split('/')
            for j in range(1,len(parts)):require(seen.get('/'.join(parts[:j]).casefold(),True),'ZIP file ancestor')
        return rows,total
    def zip_readback(self,p,expected,identity=None):
        self.E.safe_chain(p);s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'ZIP readback hardlink/type')
        require(not identity or (s.st_dev,s.st_ino)==identity,'ZIP identity changed')
        require(p.read_bytes()==expected,'ZIP readback bytes')
    def zip_extract(self,blob,dest):
        self.E.check_empty(dest)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            plan,total=self.zip_plan(z,dest,diagnostic=True)
            # Validate CRC and all bounded decompressed bytes before the first write.
            payload=[]
            for i,p,d in plan:
                with z.open(i) as f:data=f.read(i.file_size+1)
                require(len(data)==i.file_size,'ZIP expanded length');payload.append((p,d,data))
        rows=[]
        for p,d,data in payload:
            self.E.safe_chain(p);p.parent.mkdir(parents=True,exist_ok=True);self.E.safe_chain(p.parent)
            if d:
                if not p.exists():p.mkdir()
                require(p.is_dir(),'ZIP directory collision');continue
            with p.open('xb') as f:f.write(data)
            s=p.lstat();self.zip_readback(p,data,(s.st_dev,s.st_ino))
            rows.append(dict(path=p.relative_to(dest).as_posix(),bytes=len(data),sha256=digest(data)))
        expected={p.relative_to(dest).as_posix():data for p,d,data in payload if not d}
        actual=set()
        for root,dirs,files in os.walk(dest,followlinks=False):
            self.E.safe_chain(root)
            for n in dirs:self.E.safe_chain(pathlib.Path(root)/n)
            for n in files:
                p=pathlib.Path(root)/n;name=p.relative_to(dest).as_posix();require(name in expected,'ZIP unexpected file')
                self.zip_readback(p,expected[name]);actual.add(name)
        require(actual==set(expected),'ZIP missing readback file')
        return rows
    def zip_synthetic(self,base):
        base.mkdir();results=[]
        def archive(items):
            f=io.BytesIO()
            with zipfile.ZipFile(f,'w') as z:
                for name,data,attrs,extra in items:
                    i=zipfile.ZipInfo(name);i.external_attr=attrs;i.extra=extra;z.writestr(i,data)
            return f.getvalue()
        def reject(label,blob,reason,**limits):
            dest=base/label;dest.mkdir();caught=None
            try:
                with zipfile.ZipFile(io.BytesIO(blob)) as z:self.zip_plan(z,dest,**limits)
            except RuntimeError as ex:caught=str(ex)
            require(caught is not None and reason in caught and not any(dest.iterdir()),'ZIP synthetic rejected for wrong reason: '+label)
            results.append(dict(case=label,result='PASS',rejection=caught))
        regular=stat.S_IFREG<<16
        for label,name,reason in [('traversal','../x','traversal'),('absolute','/x','absolute'),('drive','C:/x','ADS'),('unc','\\\\host\\x','absolute'),('ads','x:y','ADS'),('reserved','NUL.txt','reserved'),('trailing','x.','spelling')]:
            reject(label,archive([(name,b'x',regular,b'')]),reason)
        for label,attrs in [('symlink',stat.S_IFLNK<<16),('special',stat.S_IFIFO<<16),('reparse',regular|0x400)]:
            reject(label,archive([('x',b'x',attrs,b'')]),'link/reparse/special')
        reject('link-extra',archive([('x',b'x',regular,struct.pack('<HH',0x000d,0))]),'extra/link')
        reject('case',archive([('a',b'x',regular,b''),('A',b'y',regular,b'')]),'collision')
        reject('parent-case',archive([('A/a',b'x',regular,b''),('a/b',b'y',regular,b'')]),'parent case')
        reject('ancestor',archive([('a',b'x',regular,b''),('a/b',b'y',regular,b'')]),'file ancestor')
        two=archive([('a',b'xx',regular,b''),('b',b'yy',regular,b'')])
        reject('count-limit',two,'count limit',max_count=1)
        reject('file-limit',two,'file size',max_file=1)
        reject('total-limit',two,'total size',max_total=3)
        good=archive([('dir/ok.txt',b'synthetic',regular,b'')]);dest=base/'positive';dest.mkdir()
        rows=self.zip_extract(good,dest);require(len(rows)==1,'ZIP positive fixture');results.append(dict(case='positive-readback',result='PASS'))
        # Effective no-overwrite/nonempty rejection, with preserved fixture bytes.
        try:self.zip_extract(good,dest)
        except ValueError as ex:require('not empty' in str(ex),'Wrong nonempty rejection')
        else:raise RuntimeError('ZIP overwrite accepted')
        require((dest/'dir/ok.txt').read_bytes()==b'synthetic','ZIP overwrite mutation');results.append(dict(case='nonempty-no-overwrite',result='PASS'))
        # Actual link metadata test uses only the fixture just written above.
        original=dest/'dir/ok.txt';alias=base/'hardlink-alias';os.link(original,alias)
        require(original.stat().st_nlink==2 and alias.stat().st_ino==original.stat().st_ino,'Hardlink fixture not established')
        try:self.zip_readback(original,b'synthetic')
        except RuntimeError as ex:require('hardlink/type' in str(ex),'Wrong hardlink rejection')
        else:raise RuntimeError('ZIP hardlink readback accepted')
        results.append(dict(case='actual-hardlink-readback',result='PASS',st_nlink=2))
        # No deletion/cleanup: all synthetic evidence remains in the private scratch tree.
        self.record('tools/nasm-zip-synthetic.json',dict(result='PASS',cases=results,limitations='Reparse archive metadata tested; no privileged native junction creation or universal race/confinement claim'))
    def zip_7875_synthetic(self,base):
        """Separate 0x7875 tests; preserve the original ZIP20 and metadata12."""
        base.mkdir();results=[];regular=stat.S_IFREG<<16
        observed=bytes.fromhex('0104220300000484030000')
        def field(data,length=None):
            return struct.pack('<HH',0x7875,len(data) if length is None else length)+data
        # Positive cases use complete ZIPs, CRC/decompression, real writes and readback.
        for label,data in [('observed',observed),('other-uid-gid',struct.pack('<BBIBI',1,4,0,4,0xffffffff))]:
            dest=base/label;dest.mkdir();buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z:
                i=zipfile.ZipInfo('fixture.txt');i.external_attr=regular;i.extra=field(data);z.writestr(i,b'synthetic-7875')
            rows=self.zip_extract(buf.getvalue(),dest)
            require(len(rows)==1 and (dest/'fixture.txt').read_bytes()==b'synthetic-7875','7875 positive readback')
            results.append(dict(case=label,result='PASS',kind='INTEGRATED_ZIP_READBACK'))
        # Plan-level malformed-metadata cases isolate our validation from zipfile's
        # own eager rejection of corrupt extra fields. No extraction/write occurs.
        def reject(label,extra,reason,attrs=regular):
            dest=base/label;dest.mkdir();i=zipfile.ZipInfo('fixture.txt');i.external_attr=attrs;i.extra=extra
            class MetadataOnly:
                def infolist(self):return [i]
            caught=None
            try:self.zip_plan(MetadataOnly(),dest)
            except RuntimeError as ex:caught=str(ex)
            require(caught is not None and reason in caught and not any(dest.iterdir()),'7875 wrong/missing rejection: '+label)
            results.append(dict(case=label,result='PASS',kind='METADATA_PLAN_REJECTION',rejection=caught))
        invalid='unsupported extra/link metadata'
        reject('unknown-version',field(bytes([2])+observed[1:]),invalid)
        reject('uid-size',field(observed[:1]+bytes([8])+observed[2:]),invalid)
        reject('gid-size',field(observed[:6]+bytes([8])+observed[7:]),invalid)
        reject('truncated-data',field(observed[:-1],11),invalid)
        reject('declared-length',field(observed,10),invalid)
        reject('surplus-in-field',field(observed+b'\x00'),invalid)
        reject('duplicate',field(observed)+field(observed),invalid)
        reject('with-forbidden-field',field(observed)+struct.pack('<HH',0x000d,0),invalid)
        reject('with-symlink',field(observed),'link/reparse/special',stat.S_IFLNK<<16)
        # Trailing bytes cannot be silently discarded, even after a valid field.
        reject('surplus-after-field',field(observed)+b'\x00','malformed extra')
        require(len(results)==12,'7875 synthetic count')
        self.record('tools/nasm-7875-synthetic.json',dict(result='PASS',count=12,cases=results,
            limitations='2 integrated positives and10 metadata rejection units; no ownership changes, no native junction or universal confinement claim'))
    def nasm_imports(self,p):
        # Static PE import parsing; never loads the executable or an imported DLL.
        b=p.read_bytes();require(len(b)>=64 and b[:2]==b'MZ','NASM DOS header')
        pe=struct.unpack_from('<I',b,60)[0];require(pe+24<=len(b) and b[pe:pe+4]==b'PE\0\0','NASM PE header')
        sections=struct.unpack_from('<H',b,pe+6)[0];optsize=struct.unpack_from('<H',b,pe+20)[0];op=pe+24
        require(op+optsize<=len(b) and optsize>=240 and struct.unpack_from('<H',b,op)[0]==0x20b,'NASM PE64 optional header')
        require(struct.unpack_from('<I',b,op+108)[0]>=14,'NASM PE directories')
        require(struct.unpack_from('<II',b,op+112+13*8)==(0,0),'Unreviewed NASM delay imports')
        table=op+optsize;require(table+sections*40<=len(b) and sections<=96,'NASM section table')
        def offset(rva):
            if rva<struct.unpack_from('<I',b,op+60)[0]:require(rva<len(b),'NASM header RVA');return rva
            for i in range(sections):
                s=table+i*40;vsize,va,size,raw=struct.unpack_from('<IIII',b,s+8)
                if va<=rva<va+max(vsize,size):
                    require(rva-va<size and raw+rva-va<len(b),'NASM import RVA');return raw+rva-va
            raise RuntimeError('NASM unmapped import RVA')
        rva,length=struct.unpack_from('<II',b,op+120);names=[]
        if rva:
            require(20<=length<=65536,'NASM import directory size')
            for i in range(min(length//20,256)):
                q=offset(rva+i*20);require(q+20<=len(b),'NASM import bounds');desc=struct.unpack_from('<IIIII',b,q)
                if not any(desc):break
                q=offset(desc[3]);end=b.find(b'\0',q,min(q+256,len(b)));require(end>q,'NASM import name')
                name=b[q:end].decode('ascii');require(re.fullmatch(r'[A-Za-z0-9_.-]+\.dll',name,re.I),'NASM import DLL spelling');names.append(name)
            else:raise RuntimeError('NASM unterminated import table')
        return names
    def admit_nasm(self,p):
        d=self.tool_file(p);imports=[]
        for name in self.nasm_imports(p):
            if name.lower().startswith(('api-ms-win-','ext-ms-win-')):
                imports.append(dict(name=name,resolution='Windows API-set contract; not loaded by this inspection'));continue
            dep=pathlib.Path(self.env['SYSTEMROOT'])/'System32'/name
            self.E.safe_chain(dep);info=self.identity(dep)
            require(info.get('machine')=='0x8664','NASM dependency not system AMD64')
            imports.append(dict(name=name,resolution='System32 static candidate',identity=info))
        return dict(identity=d,imports=imports,limitations='Direct imports only; no LoadLibrary, no transitive/forwarder runtime claim. Windows runner infrastructure trust.')
    def choose_nasm(self):
        probes=[]
        for key in ('PROGRAMFILES','PROGRAMFILES(X86)','LOCALAPPDATA'):
            require(self.env.get(key) and pathlib.Path(self.env[key]).is_absolute(),'Unresolved NASM environment root')
            p=pathlib.Path(self.env[key])/'NASM/nasm.exe';self.E.safe_chain(p)
            if not p.exists():probes.append(dict(path=str(p),status='ABSENT'));continue
            d=self.tool_file(p)
            # Mere presence is not trust; apply separately accredited member pins
            # BEFORE creating staging or opening any network connection.
            probes.append(dict(path=str(p),status='PRESENT_NOT_ENROLLED',identity=d))
        self.record('tools/nasm-existing.json',probes)
        decision=nasm_existing_decision(probes,NASM_EXISTING_PINS)
        self.record('tools/nasm-acquisition-decision.json',decision)
        if decision['action']=='REUSE_ACCREDITED':
            selected=pathlib.Path(decision['path']);admission=self.admit_nasm(selected)
            require(admission['identity']==next(x['identity'] for x in probes if x['path']==decision['path']),'Accredited NASM changed')
            self.nasm_provenance=dict(version='3.02',source='EXISTING_D00_ACCREDITED',accreditation=decision['pin'],admission=admission)
            self.record('tools/nasm-resolution.json',dict(selected=str(selected),acquisition='NOT_REQUIRED',provenance=self.nasm_provenance))
            return selected
        require(decision['action']=='ACQUIRE_PORTABLE','Unexpected NASM acquisition decision')
        stage=pathlib.Path(self.env['RUNNER_TEMP'])/'TJ-NASM-3.02-001';self.E.safe_chain(stage)
        require(not stage.exists(),'NASM staging already exists');stage.mkdir()
        for name in ('download','extract','evidence'):(stage/name).mkdir()
        self.zip_synthetic(stage/'evidence'/'synthetic')
        self.zip_7875_synthetic(stage/'evidence'/'unix-7875-synthetic')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args):return None
        target=stage/'download/nasm-3.02-win64.zip';total=0;started=time.monotonic()
        with urllib.request.build_opener(NoRedirect).open(NASM_URL,timeout=30) as r:
            require(r.status==200 and r.geturl()==NASM_URL,'NASM URL/status drift')
            require(r.headers.get('Content-Length')==str(NASM_SIZE),'NASM HTTP size drift')
            with target.open('xb') as f:
                while True:
                    require(time.monotonic()-started<=120,'NASM download deadline')
                    chunk=r.read(min(65536,NASM_SIZE-total+1))
                    if not chunk:break
                    require(total+len(chunk)<=NASM_SIZE,'NASM download limit');f.write(chunk);total+=len(chunk)
        self.record('tools/nasm-download.json',dict(url=NASM_URL,bytes=total,sha256=sha(target),expected_bytes=NASM_SIZE,expected_sha256=NASM_SHA,trust=NASM_TRUST))
        require(total==NASM_SIZE and sha(target)==NASM_SHA,'NASM pinned ZIP mismatch')
        rows=self.zip_extract(target.read_bytes(),stage/'extract')
        self.record('tools/nasm-zip-manifest.json',rows)
        executables=[x for x in rows if pathlib.PurePosixPath(x['path']).name.lower()=='nasm.exe']
        require(len(executables)==1,'NASM executable ambiguous')
        p=stage/'extract'/executables[0]['path'];admission=self.admit_nasm(p)
        licenses=[x for x in rows if pathlib.PurePosixPath(x['path']).name.lower() in ('license','license.txt','license.md')]
        require(licenses,'NASM BSD license absent')
        for i,row in enumerate(licenses):
            notice=stage/'extract'/row['path'];raw=notice.read_text(encoding='utf-8')
            require('Redistribution and use' in raw and 'THIS SOFTWARE' in raw,'NASM license contents')
            self.text('tools/nasm-license-'+str(i)+'.txt',raw)
        # The portable member is now admitted under the fixed D00 ZIP model.
        # Keep this verified portable member; never switch to an installed copy here.
        selected=p
        self.nasm_provenance=dict(version='3.02',url=NASM_URL,zip_bytes=NASM_SIZE,zip_sha256=NASM_SHA,trust=NASM_TRUST,admission=admission,licenses=licenses)
        self.record('tools/nasm-resolution.json',dict(selected=str(selected),provenance=self.nasm_provenance))
        return selected
    def inventory(self):
        found={};versions={};missing=[];vs=None
        self.record('tools/revision-regressions.json',tools_revision_regressions())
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
            found[n]={'status':'NOT_IDENTIFIED'}
            try:
                p=self.choose_ninja(vs) if n=='ninja' else self.choose_nasm() if n=='nasm' else shutil.which(n+'.exe',path=self.env.get('PATH',''))
                if not p:missing.append(n);continue
                p=str(p)
                found[n]=dict(status='FOUND',**self.identity(p));self.tools[n]=p
                if n in ('ninja','nasm'):found[n]['provenance']=getattr(self,n+'_provenance')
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
                        require(tuple(int(v or 0) for v in match.groups())==(3,2,0),'NASM version differs from admitted 3.02')
                if n in ('ninja','nasm'):require(self.tool_file(p)['sha256']==found[n]['sha256'],'Tool changed during version query')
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
        inv=dict(image_os=self.env.get('IMAGEOS'),image_version=self.env.get('IMAGEVERSION'),
                 arch=self.env.get('RUNNER_ARCH'),tools=found,versions=versions,sdk_inputs=inputs,environment=environment)
        inv=normalize_inventory_paths(inv,str(self.root),str(pathlib.Path(self.env['RUNNER_TEMP'])/'TJ-NASM-3.02-001'))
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
    def graph_tools(self):
        # Inventory exports an envelope; graph evidence consumes contract.tools.
        import ctypes
        require(isinstance(self.tools,dict) and all(
            isinstance(self.tools.get(k),str) and self.tools[k] and '\0' not in self.tools[k]
            for k in ('cl','nasm','lib')),'Graph tool paths incomplete')
        tools=dict(self.tools,cmd=str(pathlib.Path(self.env['SYSTEMROOT'])/'System32/cmd.exe'))
        tools['_aliases']={};tools['_identities']={}
        document=json.loads((self.out/'inventory.json').read_text(encoding='utf-8'))
        require(isinstance(document,dict) and isinstance(document.get('contract'),dict),
                'Inventory contract missing/invalid')
        inventory=document['contract'].get('tools')
        require(isinstance(inventory,dict),'Inventory tools missing/invalid')
        for name in ('cl','nasm','lib'):
            item=inventory.get(name)
            require(isinstance(item,dict),'Inventory required tool missing/invalid: '+name)
            require(item.get('status')=='FOUND' and type(item.get('bytes')) is int and item['bytes']>0
                    and isinstance(item.get('sha256'),str)
                    and re.fullmatch(r'[0-9A-F]{64}',item['sha256']) is not None
                    and isinstance(item.get('path'),str) and bool(item['path'])
                    and not any(ord(c)<32 for c in item['path'])
                    and item.get('machine')=='0x8664' and item.get('optional_magic')=='0x20b',
                    'Inventory tool identity invalid: '+name)
        short=ctypes.WinDLL('kernel32',use_last_error=True).GetShortPathNameW
        short.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_uint32];short.restype=ctypes.c_uint32
        for name in ('cl','nasm','lib','cmd'):
            p=tools[name];identity=self.identity(p) if name=='cmd' else self.tool_file(p)
            require(isinstance(identity,dict) and type(identity.get('bytes')) is int and identity['bytes']>0
                    and isinstance(identity.get('sha256'),str)
                    and re.fullmatch(r'[0-9A-F]{64}',identity['sha256']) is not None,
                    'Graph tool identity invalid')
            require(identity.get('machine')=='0x8664' and identity.get('optional_magic')=='0x20b','Graph tool not AMD64')
            if name!='cmd':require(identity['sha256']==inventory[name]['sha256'] and identity['bytes']==inventory[name]['bytes'],'Inventory tool identity drift')
            buffer=ctypes.create_unicode_buffer(32768);n=short(p,buffer,len(buffer))
            require(0<n<len(buffer) and os.path.samefile(p,buffer.value),'Unverified short tool alias')
            tools['_aliases'][name]=[buffer.value];tools['_identities'][name]=identity
        return tools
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
        # Preserve rules BEFORE any graph audit can fail. No compiler/archive launch.
        for name,p in [('build.ninja',self.build/'build.ninja'),('rules.ninja',self.build/'CMakeFiles/rules.ninja')]:
            self.E.safe_chain(p);require(p.is_file() and p.stat().st_nlink==1,'Unsafe Ninja evidence')
            self.text(name,p.read_text(encoding='utf-8'))
        tools=self.graph_tools()
        graph=self.command([self.tools['ninja'],'-C',self.build,'-t','commands','turbojpeg-static'])
        normalized=self.clean(graph).replace('\r\n','\n');self.text('graph.txt',normalized)
        raw_text=self.command([self.tools['ninja'],'-C',self.build,'-t','compdb-targets','turbojpeg-static.lib'])
        self.text('target-commands-raw.json',raw_text)
        expanded_text=self.command([self.tools['ninja'],'-C',self.build,'-t','compdb-targets','-x','turbojpeg-static.lib'])
        self.text('target-commands-expanded.json',expanded_text)
        contract=audit_target_graph(graph,json.loads(raw_text),json.loads(expanded_text),
                                    tools,str(self.build),str(self.source))
        contract.update(tools=tools,ninja_rules={
            name:(self.out/name).read_text(encoding='utf-8') for name in ('build.ninja','rules.ninja')})
        contract=canonical_graph_contract(contract,str(self.root),
                    str(pathlib.Path(self.env['RUNNER_TEMP'])/'TJ-NASM-3.02-001'))
        self.graph_hash=digest(canonical(contract).encode('utf-8'))
        self.record('graph-contract.json',contract)
        self.record('archive-response-review.json',contract['archive'])
        self.record('graph-review.json',dict(schema=GRAPH_SCHEMA,sha256=self.graph_hash,
                    graph_text_sha256=digest(normalized.encode('utf-8')),acceptance='PENDING_D00',
                    counts={kind:sum(u['kind']==kind for u in contract['units']) for kind in ('C','NASM')},
                    archive_commands=1,response_integrity='INCLUDED_IN_CANONICAL_CONTRACT'))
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
