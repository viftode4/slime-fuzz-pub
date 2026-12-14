import os,random,subprocess,sys,glob,time,shutil
random.seed(int(sys.argv[1])); dur=int(sys.argv[2]); out=sys.argv[3]
seeds=[open(f,'rb').read() for f in glob.glob('keepalived/doc/samples/*.conf')+glob.glob('keepalived/doc/samples/*/*.conf') if os.path.getsize(f)<20000]
seeds=[s for s in seeds if s]
print('seeds',len(seeds),flush=True)
toks=[b'{',b'}',b'!',b'#',b'\n',b'"',b'include ',b' 0',b' 4294967296',b'-1',b' ::',b'/',b'\\\n',b'@',b'$',b'%s',b'virtual_server',b'vrrp_instance',b'track_script',b'[',b']',b'\x00']
os.makedirs(out,exist_ok=True); end=time.time()+dur; n=0; bad=0; seen=set()
env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:abort_on_error=0:exitcode=99',UBSAN_OPTIONS='print_stacktrace=1')
while time.time()<end:
    d=bytearray(random.choice(seeds))
    for _ in range(random.randint(1,6)):
        k=random.random(); p=random.randrange(len(d)+1)
        if k<.3: d[p:p+random.randint(0,8)]=random.choice(toks)
        elif k<.5 and d: d[min(p,len(d)-1)]=random.randrange(256)
        elif k<.7: d[p:p]=random.choice(toks)
        elif k<.85 and d: q=random.randrange(len(d)); d[p:p]=d[q:q+random.randint(1,40)]
        else: del d[p:p+random.randint(1,30)]
    f='/tmp/c%s.conf'%sys.argv[1]; open(f,'wb').write(d)
    try: r=subprocess.run(['keepalived/keepalived/keepalived','-t','-f',f,'-D'],capture_output=True,timeout=20,env=env)
    except subprocess.TimeoutExpired: r=None; rc='timeout'
    n+=1
    if r is not None:
        rc=r.returncode; txt=r.stderr+r.stdout
        import re
        sums=set(re.findall(rb'SUMMARY: \w+: [^\n]*',txt))
        sums={x for x in sums if b'check_parser.c:970' not in x}
        new=sums-seen
        crash = (rc in (99,-11,-6,-7,-4) and not (rc==99 and not sums)) or bool(new)
        seen|=sums
    else: crash=True
    if crash and bad<50:
        bad+=1; shutil.copy(f,'%s/crash-%s-%d.conf'%(out,sys.argv[1],bad))
        open('%s/crash-%s-%d.txt'%(out,sys.argv[1],bad),'wb').write((txt if r else b'timeout')[-3000:])
        print('CRASH',rc,bad,flush=True)
        if bad<=40: print((txt if r else b'timeout')[-1500:].decode('latin1'),flush=True)
print('done runs',n,'crashes',bad)
