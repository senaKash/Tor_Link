# Tor Link

Tor Link is an experimental Windows desktop client for managing Tor connections
with C++17 and Qt 6. It runs the official Tor Expert Bundle as a managed
process and exposes a local SOCKS5 proxy or an opt-in Windows HTTPS proxy.

![Tor Link main window with connection and proxy controls](docs/images/main-window.png)

## Connection modes

| Mode | Connection attempts |
| --- | --- |
| Automatic | Direct Tor, then available bundled bridge profiles |
| Direct Tor only | Direct Tor |
| Bundled bridges only | Profiles from the bundle, with an optional transport filter |
| Custom bridges only | Validated bridge lines pasted into the UI or imported from a UTF-8 file |

Custom profiles are grouped by transport. The bridge parser accepts plain Tor
bridges and the Lyrebird transports `obfs4`, `snowflake`, `webtunnel`, and
`meek_lite`. Transport availability depends on the bundle and network.
Automatic mode attempts direct Tor first, which the local network can observe.

## Architecture

```mermaid
flowchart LR
    UI["MainWindow"] <-->|"commands and signals"| Controller["TorController"]
    Controller -->|"QProcess / stdin"| Tor["Tor process"]
    Controller <-->|"SAFECOOKIE / Control Port"| Tor
    Controller -->|"start or cancel"| Probe["ConnectionProbe"]
    Probe -->|"SOCKS5 or HTTP CONNECT"| Tor
    Tor -->|"HTTPS"| Check["Tor Check or fallback"]
    Controller -->|"apply or restore"| Proxy["WindowsProxy (WinINet)"]
```

The controller authenticates on the loopback Control Port before enabling Tor
networking. After bootstrap, it discovers the loopback listeners and probes
HTTPS through the selected proxy using Qt's standard TLS validation. It shows
the SOCKS5 address or applies the Windows setting after the probe succeeds.
Tor runs with `SafeSocks 1`, and the active session is probed every 90 seconds.

### Project layout

- [Tor_Link/](Tor_Link/) contains the Qt Widgets UI, session controller,
  Qt Network probe, and WinINet proxy integration.
- [Tor_Link/tests/](Tor_Link/tests/) contains the Qt Test suite.
- [docs/architecture.md](docs/architecture.md) covers the session lifecycle,
  recovery behavior, and portable packaging.

## Build and run

Use Windows, a C++17 compiler, Qt 6.8+ with Widgets, Network, a working TLS
backend, and Qt Test for the default build. The commands below use the MSYS2
UCRT64 toolchain with CMake 3.22+ and Ninja.
[Qt](https://doc.qt.io/qt-6/),
[MSYS2 UCRT64](https://www.msys2.org/docs/environments/),
[CMake](https://cmake.org/), [Ninja](https://ninja-build.org/).

Download the Windows bundle for your target architecture, verify its archive
signature, and extract it into `Tor_Link/tor-expert-bundle/`, with `tor/` and
`data/` directly inside. For another location, pass
`-DTOR_EXPERT_BUNDLE=C:/path/to/bundle` when configuring CMake.
[Tor Expert Bundle](https://download.torproject.org/tor/).

From the repository root in PowerShell, adjust the UCRT64 path as needed.
CMake copies the supplied bundle's `tor/` and `data/` into `tor-runtime/`
beside the executable.

```powershell
$ucrt = 'C:/msys64/ucrt64'
$env:Path = "$ucrt/bin;$env:Path"
cmake -S Tor_Link -B build-local -G Ninja -DCMAKE_BUILD_TYPE=Release `
  "-DCMAKE_PREFIX_PATH=$ucrt" "-DCMAKE_CXX_COMPILER=$ucrt/bin/g++.exe"
cmake --build build-local --parallel
.\build-local\Tor_Link.exe
```

- **Local SOCKS5** is the default. Configure each client with the loopback
  address shown after connecting and enable proxy-side hostname resolution.
  For clients that support it, use `socks5h://127.0.0.1:PORT` with the displayed
  port, which can change between sessions.
- **Windows proxy (HTTPS)** is opt-in per session. It points the current user's
  Windows HTTPS proxy at Tor's loopback HTTP CONNECT listener.
  [Microsoft WinINet documentation](https://learn.microsoft.com/en-us/windows/win32/wininet/about-wininet).

## Testing

```powershell
ctest --test-dir build-local --output-on-failure
```

With `BUILD_TESTING=ON` (the default), Qt Test covers bridge parsing, Tor
configuration, SAFECOOKIE, controller transitions, probe responses, and proxy
recovery decisions. The tests use local fixtures and require neither a live
Tor process nor changes to WinINet settings. Set `-DBUILD_TESTING=OFF` for
an application-only build.

## Limitations

- Coverage depends on the client honoring the selected proxy. Windows HTTPS
  mode covers compatible HTTPS clients only. Plain HTTP, UDP, QUIC, system
  routing, DNS, WinHTTP, and firewall rules are outside its scope.
- If Tor Check is unavailable, the fallback confirms HTTPS reachability through
  the local proxy. Only a positive Tor Check response supplies the displayed
  exit IP. The probe samples its own request path.
- Windows HTTPS mode requires direct-only user proxy settings and per-user
  proxy policy. Tor Link saves a snapshot before applying its settings and
  attempts recovery on the next launch after a crash. It restores the
  snapshot only while the current settings match those it applied.
