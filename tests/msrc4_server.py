#!/usr/bin/env python3
"""Servidor de teste: fala como o UltraVNC com o MSRC4Plugin e repassa a um VNC comum sem senha.
uso: msrc4_server.py porta porta_vnc senha [rc4.key]
Implementação separada da do plugin; conferida contra o UltraVNC 1.4.3 com o MSRC4Plugin original."""
import hashlib, os, socket, struct, subprocess, sys, threading

PORT, VNC, PW = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3].encode()
if len(sys.argv) > 4:
    KEY = open(sys.argv[4], 'rb').read()[23:39][::-1]
else:
    KEY = hashlib.md5(PW).digest()

class RC4:
    def __init__(s, k):
        s.s = list(range(256)); s.i = s.j = 0; j = 0
        for i in range(256):
            j = (j + s.s[i] + k[i % len(k)]) & 255; s.s[i], s.s[j] = s.s[j], s.s[i]
    def __call__(s, d):
        S, i, j, o = s.s, s.i, s.j, bytearray(len(d))
        for n, c in enumerate(d):
            i = (i + 1) & 255; a = S[i]; j = (j + a) & 255; b = S[j]; S[i] = b; S[j] = a
            o[n] = c ^ S[(a + b) & 255]
        s.i, s.j = i, j
        return bytes(o)

def rd(s, n):
    b = b''
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d: raise EOFError
        b += d
    return b

def des(pw, ch):
    k = bytes(int(f'{b:08b}'[::-1], 2) for b in pw[:8].ljust(8, b'\0'))
    return subprocess.run(['openssl', 'enc', '-des-ede3', '-nopad', '-K', (k * 3).hex()],
                          input=ch, stdout=subprocess.PIPE, check=True).stdout

def client(c):
    v = None
    enc, dec = RC4(KEY), RC4(KEY)
    try:
        tx = lambda b: c.sendall(enc(b))
        rx = lambda n: dec(rd(c, n))
        c.sendall(os.urandom(27)); tx(b'RFB 003.008\n')
        rd(c, 27)
        if not rx(12).startswith(b'RFB 003.'): return print('chave errada', flush=True)
        tx(b'\x02\x11\x02')
        if rx(1) != b'\x02': return
        ch = os.urandom(16); tx(ch)
        if rx(16) != des(PW, ch):
            print('senha errada', flush=True)
            return tx(struct.pack('>II', 1, 14) + b'password wrong')
        tx(bytes(4)); print('senha ok', flush=True)
        v = socket.create_connection(('127.0.0.1', VNC)) # só agora: o VNC bloqueia após várias conexões incompletas
        rd(v, 12); v.sendall(b'RFB 003.008\n'); rd(v, rd(v, 1)[0]); v.sendall(b'\1'); rd(v, 4)
        v.sendall(rx(1))
        i = rd(v, 24); tx(i + rd(v, struct.unpack('>I', i[20:])[0]))
        bpp = [i[4] // 8]
        def up():
            try:
                while True:
                    a, t = rx(1), rx(1)
                    assert a == t, 'tipo não repetido pelo cliente'
                    t = t[0]; m = bytes([t]) + rx({0: 19, 2: 3, 3: 9, 4: 7, 5: 5, 6: 7}[t])
                    if t == 0: bpp[0] = m[4] // 8
                    elif t == 2:
                        e = [struct.unpack('>i', rx(4))[0] for _ in range(m[3])]
                        print('codificações', e, flush=True)
                        e = [x for x in e if x in (0, 1, 16)]
                        m = struct.pack('>BBH', 2, 0, len(e)) + b''.join(struct.pack('>i', x) for x in e)
                    elif t == 6: m += rx(struct.unpack('>I', m[4:])[0])
                    v.sendall(m)
            except (EOFError, OSError, AssertionError, KeyError) as x: print('fim', repr(x), flush=True)
            v.close(); c.close()
        threading.Thread(target=up, daemon=True).start()
        while True:
            t = rd(v, 1)
            if t == b'\0':
                h = rd(v, 3); out = bytearray(t + t + h)
                for _ in range(struct.unpack('>H', h[1:])[0]):
                    r = rd(v, 12); w, hh, e = struct.unpack('>4xHHi', r); out += r
                    if e == 1: out += rd(v, 4); continue
                    if e == 0: d = rd(v, w * hh * bpp[0])
                    else: l = rd(v, 4); d = l + rd(v, struct.unpack('>I', l)[0])
                    out += struct.pack('>I', len(d)) + d
                tx(bytes(out))
            elif t == b'\2': tx(t + t)
            elif t == b'\3':
                h = rd(v, 7); tx(t + t + h + rd(v, struct.unpack('>I', h[3:])[0]))
            else: raise ValueError(t)
    except (EOFError, OSError): pass
    finally:
        c.close()
        if v: v.close()

s = socket.create_server(('127.0.0.1', PORT)); print('pronto', flush=True)
while True: threading.Thread(target=client, args=(s.accept()[0],), daemon=True).start()
