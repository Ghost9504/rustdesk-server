import socket, struct, time, hmac, hashlib, base64, json, uuid, sys
SECRET = "0123456789abcdef0123456789abcdef"
KEY = open(sys.argv[1]).read().strip()
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=')
def ticket(tid, exp_in=60, secret=SECRET, typ="rd-ticket"):
    h = b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
    p = b64(json.dumps({"sub":"shel","cid":"111111","tid":tid,"jti":"j","typ":typ,"exp":int(time.time())+exp_in}).encode())
    s = b64(hmac.new(secret.encode(), h+b'.'+p, hashlib.sha256).digest())
    return (h+b'.'+p+b'.'+s).decode()
def varint(n):
    o=b''
    while True:
        b=n&0x7f; n>>=7
        o+=bytes([b|0x80]) if n else bytes([b])
        if not n: return o
def fld(num, val):
    if isinstance(val,str): val=val.encode()
    return varint(num<<3|2)+varint(len(val))+val
def frame(body):
    n=len(body)
    if n<=0x3f: return bytes([n<<2])+body
    assert n<=0x3fff
    return ((n<<2)|1).to_bytes(2,'little')+body
def recv(sock, t=2.0):
    sock.settimeout(t)
    try:
        h=sock.recv(1)
        if not h: return None
        hl=(h[0]&3)+1; rest=sock.recv(hl-1) if hl>1 else b''
        n=(int.from_bytes(h+rest,'little'))>>2
        d=b''
        while len(d)<n: d+=sock.recv(n-len(d))
        return d
    except (socket.timeout, ConnectionError): return None
def punch(licence, target="123456789"):
    s=socket.create_connection(("127.0.0.1",21116),3)
    s.sendall(frame(fld(8, fld(1,target)+fld(3,licence))))
    r=recv(s); s.close(); return r
def relay(licence, target="123456789"):
    s=socket.create_connection(("127.0.0.1",21116),3)
    s.sendall(frame(fld(18, fld(1,target)+fld(2,str(uuid.uuid4()))+fld(6,licence))))
    r=recv(s); s.close(); return r
res=[]
def expect(name, cond): res.append(cond); print(("PASS " if cond else "FAIL ")+name)
t=ticket("123456789")
# punch hole: refused = PunchHoleResponse(11) with failure=3 (0x18 0x03); allowed-through = peer not registered -> ID_NOT_EXIST (no failure byte)
def refused_p(r): return r is not None and b'\x18\x03' in r
expect("punch: no ticket refused", refused_p(punch("")))
expect("punch: key only (no ticket) refused", refused_p(punch(KEY)))
expect("punch: valid ticket passes gate", not refused_p(punch(KEY+"|"+t)))
expect("punch: ticket for other device refused", refused_p(punch(KEY+"|"+ticket("999999999"))))
expect("punch: expired ticket refused", refused_p(punch(KEY+"|"+ticket("123456789",-600))))
expect("punch: wrong secret refused", refused_p(punch(KEY+"|"+ticket("123456789",60,"x"*32))))
expect("punch: user token (no typ) refused", refused_p(punch(KEY+"|"+ticket("123456789",60,SECRET,""))))
r=relay("")
expect("relay: no ticket refused with reason", r is not None and b'no console ticket' in r)
r=relay(KEY+"|"+t)
expect("relay: valid ticket not refused", r is None or b'ticket' not in r)
r=relay(KEY+"|"+ticket("999999999"))
expect("relay: ticket for other device refused", r is not None and b'another device' in r)
expect("punch: wrong key still refused even with valid ticket", refused_p(punch("wrongkey|"+t)))
print("ALL PASS" if all(res) else "SOME FAILED"); sys.exit(0 if all(res) else 1)
