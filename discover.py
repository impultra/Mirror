import subprocess as sp, re, time, os, select, pty, ipaddress, socket, sys
from pathlib import Path
target=Path(__file__).with_name('target').read_text().strip()
adb='/opt/homebrew/bin/adb'
kind='_adb-tls-connect._tcp'
import json,tempfile
cache=Path.home()/'Library/Caches/local.impultra.GalaxyMirror/last.json'
def network():
 try:
  raw=sp.check_output(['/usr/sbin/ipconfig','getifaddr','en0'],timeout=1,stderr=sp.DEVNULL)
  return str(ipaddress.IPv4Address(raw.strip().decode()))
 except Exception:return ''
def remember(result):
 try:
  local=network()
  if not local:return
  ep=result if ':' in result else next(endpoints(),None)
  if not ep:ep=bonjour()
  if not ep or not valid(ep):return
  if ep!=result and call('-s',result,'shell','getprop','service.adb.tls.port',timeout=2)!=ep.rsplit(':',1)[1]:return
  cache.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with tempfile.NamedTemporaryFile(mode='w',dir=cache.parent,delete=False) as f:
   json.dump([local,ep],f)
  os.replace(f.name,cache)
 except Exception:pass
def cached():
 try:
  local,ep=json.loads(cache.read_text())
  if local and network()==local and valid(ep):return ep
 except Exception:pass
def valid(ep):
 try:
  ip,port=ep.split(':')
  addr=ipaddress.IPv4Address(ip)
  return addr.is_private and not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved) and port.isdecimal() and 1024<int(port)<65536
 except Exception:return False
def finish(result):
 if result!=target and not result.startswith('!'):remember(result)
 print(result,end='');sys.exit(0)
if not re.fullmatch('[a-zA-Z0-9]+',target):finish('!target')
def call(*args,timeout=4):
 try:
  p=sp.run([adb,*args],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=timeout)
  return p.stdout.decode(errors='replace').strip() if p.returncode==0 else ''
 except (OSError,sp.TimeoutExpired):return ''
def dns(args,parse,seconds=2):
 master,slave=pty.openpty()
 p=sp.Popen(['/usr/bin/dns-sd',*args],stdout=slave,stderr=sp.DEVNULL,stdin=sp.DEVNULL)
 os.close(slave)
 try:
  end=time.monotonic()+seconds
  buf=''
  while time.monotonic()<end:
   if not select.select([master],[],[],max(0,end-time.monotonic()))[0]:break
   chunk=os.read(master,8192)
   if not chunk:break
   buf+=chunk.decode(errors='replace')
   while '\n' in buf:
    line,buf=buf.split('\n',1)
    value=parse(line)
    if value:return value
 except OSError:pass
 finally:
  os.close(master)
  if p.poll() is None:p.terminate()
  p.wait()
def verify():
 raw=call('devices','-l')
 if not raw.startswith('List of devices'):return False
 rows=[l.split() for l in raw.splitlines()[1:] if l.strip()]
 for r in rows:
  if len(r)>1 and r[1]=='device' and (':' in r[0] or kind in r[0]) and (target in r[0] or any(v.startswith('model:SM_S928') for v in r)):
   if call('-s',r[0],'shell','getprop','ro.serialno',timeout=3)==target:finish(r[0])
 return not rows
def endpoints():
 for l in call('mdns','services').splitlines():
  a=l.split()
  if len(a)>=3 and target in a[0] and a[1].rstrip('.')==kind and re.fullmatch(r'[0-9.]+:[0-9]+',a[-1]):yield a[-1]
def bonjour():
 name=dns(['-B',kind,'local.'],lambda l:l.split()[-1] if ' Add ' in l and target in l and kind in l else None,3)
 if not name:return
 m=dns(['-L',name,kind,'local.'],lambda l:re.search(r'can be reached at (\S+):(\d+)',l))
 if not m:return
 ip=dns(['-G','v4',m[1]],lambda l:re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',l) if ' Add ' in l else None)
 if ip:return ip[0]+':'+m[2]
import errno
failure='!route'
def usb_endpoint():
 raw=call('devices','-l')
 for row in raw.splitlines()[1:]:
  fields=row.split()
  if len(fields)<2 or fields[:2]!=[target,'device']:continue
  if call('-s',target,'shell','getprop','ro.serialno')!=target:return
  port=call('-s',target,'shell','getprop','service.adb.tls.port')
  addr=call('-s',target,'shell','ip','-4','addr','show','dev','wlan0')
  m=re.search(r'inet ([0-9.]+)/',addr)
  if m and valid(m[1]+':'+port):return m[1]+':'+port
seen=set()
auth=False
reachable=False
def connect(ep):
 global auth,reachable,failure
 if not ep or ep in seen:return
 ip,port=ep.rsplit(':',1)
 try:
  addr=ipaddress.IPv4Address(ip)
  if addr.is_loopback or addr.is_multicast or addr.is_unspecified or not 0<int(port)<65536:return
 except ValueError:return
 seen.add(ep)
 answer=call('connect',ep,timeout=5).lower()
 auth=auth or 'authenticate' in answer or 'unauthorized' in answer
 if 'connected to' in answer:
  reachable=True
  for _ in range(4):
   if call('-s',ep,'shell','getprop','ro.serialno',timeout=2)==target:finish(ep)
   time.sleep(.25)
  verify()
 else:
  try:
   with socket.create_connection((ip,int(port)),timeout=1):reachable=True
  except OSError as e:
   failure='!timeout' if isinstance(e,socket.timeout) else {
    errno.ECONNREFUSED:'!refused',errno.ETIMEDOUT:'!timeout',errno.ENETUNREACH:'!noroute',
    errno.EHOSTUNREACH:'!noroute',errno.EACCES:'!denied',errno.EPERM:'!denied'
   }.get(e.errno,'!route')
if not os.access(adb,os.X_OK):finish('!adb')
if '--wifi' not in sys.argv and '--manual' not in sys.argv:
 rows=call('devices','-l',timeout=3).splitlines()[1:]
 if any(row.split()[:2]==[target,'device'] for row in rows):
  if call('-s',target,'shell','getprop','ro.serialno',timeout=2)==target:finish(target)
 if '--usb-only' in sys.argv:finish('!missing')
recover='--recover' in sys.argv
if recover:
 old=sys.argv[-1]
 if valid(old):
  # Only reset this previously verified transport. Never restart the shared server.
  serial=call('-s',old,'shell','getprop','ro.serialno',timeout=2)
  if not serial or serial==target:
   call('disconnect',old,timeout=3)
   connect(old)
verify()
if '--manual' in sys.argv:
 manual=sys.stdin.readline().strip().replace('：',':')
 if not valid(manual):finish('!invalid')
 connect(manual)
 verify()
 finish('!auth' if auth else '!unverified' if reachable else failure)
connect(usb_endpoint())
for ep in endpoints():connect(ep)
previous=cached()
def fallback():
 if not previous or previous in seen:return
 ip,port=previous.split(':')
 try:
  with socket.create_connection((ip,int(port)),timeout=.65):pass
 except OSError:return
 connect(previous)
fallback()
ep=bonjour()
connect(ep)
if auth:finish('!auth')
if not recover and verify() and not call('forward','--list') and verify():
 call('kill-server')
 call('start-server',timeout=7)
 seen.clear()
 time.sleep(1)
 verify()
 for item in endpoints():connect(item)
 connect(ep)
 fallback()
if not ep:connect(bonjour())
for _ in range(3):
 verify()
 time.sleep(.5)
finish('!auth' if auth else '!unverified' if reachable else failure if seen else '!missing')
