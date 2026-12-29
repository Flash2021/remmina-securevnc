# SecureVNC (UltraVNC DSM) for Remmina

[Português](README.pt-BR.md)

Native Linux plugin that lets Remmina open UltraVNC servers protected by
`SecureVNCPlugin.dsm`/`SecureVNCPlugin64.dsm`. No Wine, no external viewer.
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
- **Server fingerprint**: see Security.
- **Client key**: `*_Viewer_ClientAuth.pkey`, if the server requires one.
- **Allow legacy SecureVNC mode**: method 0x72 and 1024-bit RSA keys. Off by default.

## Compatibility

| Server DSM plugin | Status |
|---|---|
| `SecureVNCPlugin64.dsm` 2.6 | tested |
| `SecureVNCPlugin.dsm` (32-bit) | same protocol; not tested |
| `MSRC4Plugin`, `AESV3`, `ARC4` and others | not supported: each has its own protocol |

A `.dsm` file is a Windows library and cannot be loaded on Linux, so this plugin
reimplements the protocol. Ciphers: AES-OFB, AES-CFB8 and 3AES-CFB8 with 128, 192 or 256 bits.
RC4, Blowfish, IDEA and CAST5 are not supported. Also out of scope: reverse (listen) connections,
repeaters, UltraVNC file transfer and MS-Logon III/IV. MS-Logon II is passed on to
LibVNCClient but has not been tested against a real server.

## Security

- AES session keys are exchanged with RSA. With method 0x73 the password only travels inside
  the encrypted channel.
- It never falls back to an unencrypted connection.
- Protocol limits: the server identity is not verified by default, and the ciphers carry no
  integrity code, so an active attacker could impersonate the server. To prevent that, create a
  fixed `Server_SecureVNC.pkey` on Windows and set its fingerprint in the profile.
- Passwords and keys are never logged.
- This code has not had an independent security audit.

## "Your connection has been rejected"

UltraVNC counts every connection that does not finish authentication. After about six in a row
it blocks the address for a while. Wait a minute or two without retrying.

## Command-line check and tests

    build/svnc-test --host IP --port 5900 [--cipher AES-256-OFB] [--fingerprint SHA256]
    tests/lab.sh build/svnc-test /path/to/SecureVNCPlugin64.dsm /tmp/lab

`lab.sh` loads the real DSM under Wine as a localhost server and checks 30 cases. It needs `wine`,
`g++-mingw-w64-x86-64`, `tigervnc-standalone-server` and your own copy of the DSM.

Protocol notes (in Portuguese): [docs/PROTOCOLO.md](docs/PROTOCOLO.md).

## License

GPL-2.0-or-later, see [LICENSE](LICENSE). `plugin/` derives from Remmina's `vnc_plugin.c` v1.4.43.
Independent project, not affiliated with Remmina or UltraVNC. No UltraVNC files are distributed here.
