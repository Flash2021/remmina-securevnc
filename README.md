# SecureVNC (UltraVNC DSM) for Remmina

[Português](README.pt-BR.md)

Native Linux plugin that lets Remmina open UltraVNC servers protected by
`SecureVNCPlugin.dsm`/`SecureVNCPlugin64.dsm`, and old ones that use `MSRC4Plugin`. No Wine, no external viewer.
It adds a separate protocol, **SVNC**, and leaves the stock VNC plugin untouched.

Built for Remmina 1.4.43, LibVNCClient 0.9.15 and OpenSSL 3.5 (Ubuntu 26.04 AMD64).

## Build, install, remove

    sudo apt install build-essential cmake pkg-config gettext libssl-dev libgtk-3-dev libvncserver-dev remmina-dev
    ./install.sh      # builds and installs the plugin and its translation (asks for sudo)
    ./uninstall.sh    # removes only those files

Build only: `cmake -S . -B build && cmake --build build`. Rebuild after a Remmina upgrade.

## Use

1. Quit Remmina (`remmina -q`) and open it again.
2. Pick **SVNC** in the quick connect list and type `IP:5900`, or create a profile with the
   **SecureVNC (UltraVNC DSM)** protocol. Use plain VNC for servers without this encryption.
3. Enter the password when asked, or save it in the profile.

Advanced tab:

- **Encryption package**: automatic (strongest offered) or a fixed cipher. The server decides
  what it accepts; if your choice is not offered, the connection is refused and its list is shown.
  `MSRC4Plugin` does not negotiate, so it must be chosen here; automatic never uses it.
- **MSRC4Plugin key**: the server's `rc4.key` (128-bit), if it uses one. Otherwise the key comes from the VNC password.
- **Server fingerprint**: see Security.
- **Client key**: `*_Viewer_ClientAuth.pkey`, if the server requires one.
- **Allow legacy SecureVNC mode**: method 0x72 and 1024-bit RSA keys. Off by default.

## Compatibility

| Server DSM plugin | Status |
|---|---|
| `SecureVNCPlugin64.dsm` 2.6 | tested |
| `SecureVNCPlugin.dsm` (32-bit) | tested |
| `MSRC4Plugin` 1.2.x / 1.4.0 | key file and password checked against the official 1.2.4 binary; full session with a build from the UltraVNC sources. RC4-128 only, VNC password login only |
| `AESV2`, `AESV3`, `ARC4`, `ARC4V3` | not supported: no original copy was available to test against |

A `.dsm` file is a Windows library and cannot be loaded on Linux, so this plugin
reimplements the protocol. Ciphers: AES-OFB, AES-CFB8 and 3AES-CFB8 with 128, 192 or 256 bits.
Within SecureVNC, RC4, Blowfish, IDEA and CAST5 are not supported. Also out of scope: reverse (listen) connections,
repeaters, UltraVNC file transfer and MS-Logon III/IV. MS-Logon II is passed on to
LibVNCClient but has not been tested against a real server.

Notes on MSRC4Plugin:

- Recent UltraVNC versions refuse to load it (they require functions it lacks), so it is only
  useful with old servers. The test server was UltraVNC 1.4.3 with small stubs added to the plugin
  so that it would load; really old servers have not been tested.
- In that test UltraVNC 1.4.3 handed the plugin a garbled VNC password, so password mode was
  checked there with the right password supplied by the stub. Prefer `rc4.key` if password mode fails.
- In this mode images use only ZRLE, Hextile, Raw and CopyRect.

## Security

- AES session keys are exchanged with RSA. With method 0x73 the password only travels inside
  the encrypted channel.
- It never falls back to an unencrypted connection.
- Protocol limits: the server identity is not verified by default, and the ciphers carry no
  integrity code, so an active attacker could impersonate the server. To prevent that, create a
  fixed `Server_SecureVNC.pkey` on Windows and set its fingerprint in the profile.
- MSRC4Plugin is weak: RC4 with the same key stream in every connection, no server identity check.
  Use it only for servers that cannot run SecureVNC, on a network you trust.
- Passwords and keys are never logged.
- This code has not had an independent security audit.

## "Your connection has been rejected"

UltraVNC counts every connection that does not finish authentication. After about six in a row
it blocks the address for a while. Wait a minute or two without retrying.

## Command-line check and tests

    build/svnc-test --host IP --port 5900 [--cipher AES-256-OFB] [--fingerprint SHA256]
    tests/lab.sh build/svnc-test /path/to/SecureVNCPlugin64.dsm /tmp/lab

`lab.sh` loads the real DSM under Wine as a localhost server and checks 30 cases. It needs `wine`,
`g++-mingw-w64-x86-64` (or `g++-mingw-w64-i686` for the 32-bit DSM), `tigervnc-standalone-server` and your own copy of the DSM.

`tests/msrc4_server.py` is a small MSRC4 test server that needs no Wine, and `tests/filter_test.c`
checks the stream filter used in that mode.

Protocol notes (in Portuguese): [docs/PROTOCOLO.md](docs/PROTOCOLO.md).

## License

GPL-2.0-or-later, see [LICENSE](LICENSE). `plugin/` derives from Remmina's `vnc_plugin.c` v1.4.43.
Independent project, not affiliated with Remmina or UltraVNC. No UltraVNC files are distributed here.
