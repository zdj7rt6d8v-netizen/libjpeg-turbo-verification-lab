"""Public extraction core derived from REC-02G R2; no project paths."""
import gzip,hashlib,io,os,pathlib,re,stat,tarfile,unicodedata
PREFIX="libjpeg-turbo-3.2.1"
MAX_COUNT=10000; MAX_FILE=32*1024*1024; MAX_TOTAL=96*1024*1024
MAX_EXPANDED=128*1024*1024
def need(ok,msg):
 if not ok: raise ValueError(msg)
def sha(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1048576),b""): h.update(b)
 return h.hexdigest().upper()
def is_reparse(st):
 return bool(getattr(st,"st_file_attributes",0)&0x400) or stat.S_ISLNK(st.st_mode)
def safe_chain(p):
 p=pathlib.Path(os.path.abspath(p))
 for q in [p]+list(p.parents):
  if os.path.lexists(q):
   need(not is_reparse(os.lstat(q)),"ReparsePoint/symlink: "+str(q))
 return p
def safe_name(name,isdir,dest):
 need(isinstance(name,str) and name and "\x00" not in name,"Empty/NUL path")
 need(not name.startswith(("/","\\")) and "\\" not in name,"Absolute/UNC/backslash")
 name=name[:-1] if isdir and name.endswith("/") else name
 parts=name.split("/")
 need(all(x not in ("",".","..") for x in parts),"Path traversal/empty component")
 need(parts[0]==PREFIX,"Unexpected archive root")
 for part in parts:
  need(unicodedata.normalize("NFC",part)==part,"Noncanonical Unicode path")
  need(len(part)<=255 and not part.endswith((" ",".")),"Windows trailing/length")
  need(not any(ord(c)<32 or ord(c)==127 or c in '<>:"\\|?*' for c in part),
       "Windows/ADS path")
  stem=part.split(".",1)[0].upper()
  need(not re.fullmatch(r"(CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9Â¹Â²Â³]|LPT[0-9Â¹Â²Â³])",stem),
       "Windows reserved name")
 p=pathlib.Path(dest).joinpath(*parts)
 need(len(str(p))<260,"Windows MAX_PATH")
 need(os.path.commonpath([str(p),str(dest)])==str(dest),"Destination escape")
 return name
def plan(members,dest,max_count=MAX_COUNT,max_file=MAX_FILE,max_total=MAX_TOTAL):
 need(len(members)<=max_count,"Entry count limit")
 entries=[]; seen={}; total=0; parent_spellings={}
 for m in members:
  need(m.type in (tarfile.REGTYPE,tarfile.AREGTYPE,tarfile.DIRTYPE),
       "Link/special entry rejected")
  need(not getattr(m,"sparse",None),"Sparse entry rejected")
  need(not m.linkname,"Unexpected link target")
  need(not any(k.startswith(("GNU.sparse","SCHILY.xattr")) for k in m.pax_headers),
       "Sparse/extended attributes rejected")
  d=m.isdir(); n=safe_name(m.name,d,dest); key=n.casefold()
  need(key not in seen,"Duplicate/case collision")
  need(isinstance(m.size,int) and 0<=m.size<=max_file,"File size limit")
  need(not d or m.size==0,"Directory data rejected")
  total+=m.size;need(total<=max_total,"Total size limit")
  seen[key]="directory" if d else "file"
  parts=n.split("/")
  for i in range(1,len(parts)+1):
   spelling="/".join(parts[:i]); k=spelling.casefold()
   need(k not in parent_spellings or parent_spellings[k]==spelling,
        "Parent case collision")
   parent_spellings[k]=spelling
  entries.append((m,n))
 for _,n in entries:
  parts=n.split("/")
  for i in range(1,len(parts)):
   need(seen.get("/".join(parts[:i]).casefold())!="file","File ancestor collision")
 return entries,total
def read_gzip(b,limit=MAX_EXPANDED):
 with gzip.GzipFile(fileobj=io.BytesIO(b)) as f: data=f.read(limit+1)
 need(len(data)<=limit,"Expanded archive limit")
 return data
def make_tar(items):
 out=io.BytesIO()
 with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tf:
  for name,kind,data in items:
   m=tarfile.TarInfo(name);m.type=kind
   if kind in (tarfile.REGTYPE,tarfile.AREGTYPE):m.size=len(data)
   if kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):m.linkname="../outside"
   tf.addfile(m,io.BytesIO(data) if m.isfile() else None)
 return out.getvalue()
def check_empty(dest):
 safe_chain(dest);need(dest.is_dir(),"Destination absent")
 need(not any(dest.iterdir()),"Destination not empty")
def write_entries(tf,entries,dest):
 check_empty(dest); created=[]; identities={}
 for m,n in entries:
  p=dest.joinpath(*n.split("/"));safe_chain(p.parent)
  # Only validated plan-derived directories are created. No ownership/mode restore.
  missing=[];q=p if m.isdir() else p.parent
  while q!=dest and not q.exists():missing.append(q);q=q.parent
  for q in reversed(missing):q.mkdir();safe_chain(q)
  if m.isdir():need(p.is_dir(),"Directory collision");continue
  safe_chain(p.parent);need(not os.path.lexists(p),"Overwrite rejected")
  h=hashlib.sha256();count=0
  src=tf.extractfile(m);need(src is not None,"Missing payload")
  with src,open(p,"xb") as out:
   born=os.fstat(out.fileno())
   need(not is_reparse(born) and born.st_nlink==1,"Unexpected opened link")
   for b in iter(lambda:src.read(65536),b""):
    count+=len(b);need(count<=m.size,"Payload overflow");out.write(b);h.update(b)
   out.flush();os.fsync(out.fileno())
  need(count==m.size,"Payload truncation")
  st=os.stat(p,follow_symlinks=False)
  need(not is_reparse(st) and st.st_nlink==1,"Unexpected link")
  need((st.st_dev,st.st_ino)==(born.st_dev,born.st_ino),"Physical identity changed")
  identities[n]=(st.st_dev,st.st_ino)
  need(st.st_size==m.size and sha(p)==h.hexdigest().upper(),"Readback mismatch")
  created.append({"path":n,"bytes":m.size,"sha256":h.hexdigest().upper()})
 expected={x["path"] for x in created};actual=set()
 def walk(d):
  for e in os.scandir(d):
   st=os.stat(e.path,follow_symlinks=False);need(not is_reparse(st),"Post reparse")
   if stat.S_ISDIR(st.st_mode):walk(pathlib.Path(e.path))
   else:
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"Post special/link")
    relative=pathlib.Path(e.path).relative_to(dest).as_posix()
    need((st.st_dev,st.st_ino)==identities.get(relative),"Post physical identity changed")
    actual.add(relative)
 walk(dest);need(actual==expected,"Unexpected/missing extracted file")
 return created
