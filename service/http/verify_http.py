"""Separate real localhost test driver. The transport and status are native Blood."""
import http.client,json,os,pathlib,re,socket,subprocess,sys,fcntl,struct
bin=pathlib.Path(sys.argv[1]).resolve();assets=pathlib.Path(sys.argv[2]).resolve()
outer=sys.argv[3]
assert os.readlink('/proc/self/ns/net')!=outer,"not a fresh isolated namespace"
assert [r.split(":",1)[0].strip() for r in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
# Bring up only loopback in the fresh private namespace; no outside interface or route.
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    flags=struct.unpack("16sh",fcntl.ioctl(s.fileno(),0x8913,struct.pack("16sh",b"lo",0))[:18])[1]
    fcntl.ioctl(s.fileno(),0x8914,struct.pack("16sh",b"lo",flags|1))
for line in pathlib.Path('/proc/net/route').read_text().splitlines()[1:]:
    row=line.split()
    assert not row or (row[0]=='lo' and row[1]!='00000000')

p=subprocess.Popen([str(bin),'--local-readiness',str(assets)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
checks=0
def expect(x):
    global checks
    assert x
    checks+=1
try:
    ready=p.stdout.readline().strip()
    port=int(re.fullmatch(r'SECRET_LOCAL_READY http://127\.0\.0\.1:(\d+)',ready)[1])
    def request(path,method="GET",headers=None):
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=4)
        c.request(method,path,headers=headers or {})
        r=c.getresponse(); data=r.read(); result=(r.status,r.getheaders(),data)
        c.close()
        return result
    for url,name,mime in [('/','index.html','text/html'),('/styles.css','styles.css','text/css'),('/app.js','app.js','application/javascript'),('/assets/secret-logo.png','assets/secret-logo.png','image/png')]:
        code,heads,body=request(url);h=dict(heads)
        expect(code==200 and body==(assets/name).read_bytes())
        expect(h['Content-Type'].startswith(mime) and h['Cache-Control']=="no-store" and h['X-Content-Type-Options']=="nosniff")
    code,heads,body=request('/v1/status');status=json.loads(body)
    expect(code==200 and status['protocolCore']=="Blood" and status['authenticatedAgents'] is False and status['messageDelivery'] is False and status['kaspaAnchor']=="unconfirmed" and status['settlementEnabled'] is False)
    expect(b'/v1/status' in request('/app.js')[2])
    expect(request('/v1/status',headers={'Host':'evil.invalid:'+str(port)})[0]==403)
    expect(request('/v1/status',headers={'Origin':'https://evil.invalid'})[0]==403)
    expect(request('/v1/status',headers={'Origin':'http://127.0.0.1:'+str(port)})[0]==200)
    expect(request('/v1/status','POST')[0] in (403,405))
    expect(request('/v1/status',headers={'Authorization':'Bearer synthetic'})[0]==403)
    expect(request('/../../etc/passwd')[0]==404)
    expect(request('/v1/assignments')[0]==404)
    # Fragmented real HTTP header, then close. One response, no pipelining.
    with socket.create_connection(('127.0.0.1',port),timeout=4) as s:
        s.sendall(b'GET /v1/st');s.sendall(f'atus HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n'.encode())
        chunks=[]
        while (r:=s.recv(65536)):chunks.append(r)
        raw=b''.join(chunks)
        expect(raw.startswith(b'HTTP/1.1 200 OK') and json.loads(raw.split(b'\r\n\r\n',1)[1])==status)
    expect(request('/v1/status')[0]==200)
finally:
    p.terminate();p.wait(timeout=5)
print(f'PASS {checks} actual localhost HTTP checks (native Blood, no private service)')
