# Architecture notes

## Code ownership

| Component | Responsibility |
| --- | --- |
| `main.cpp` | Selects the TLS backend when Schannel is available and locks the local data directory against a second instance. |
| `MainWindow` | Maps user choices to controller commands and signals to UI state. Saves the selected connection mode and bundled transport. |
| `TorController` | Parses and groups bridge lines, owns the Tor process and control socket, and coordinates retries, timeouts, verification, and shutdown. |
| `ConnectionProbe` | Makes bounded HTTPS requests with an explicit proxy and the normal Qt TLS checks. |
| `WindowsProxy` | Reads and writes per-user WinINet settings and compares current values against the recovery journal. |

## Session lifecycle

Tor starts with networking disabled. The controller writes the configuration
to stdin, reads the loopback control endpoint and cookie from the session
directory, verifies the SAFECOOKIE server proof, and takes ownership. It then
enables networking and polls bootstrap progress. At 100%, it queries the
listener ports and starts the HTTPS probe. The GUI exposes the SOCKS5 address
or the controller applies the optional Windows setting only after the
initial probe succeeds.

Tor Check is the primary endpoint. If its result is unavailable, the probe
tries an HTTPS request to example.com through the same local proxy. An
explicit negative reply from Tor Check ends the attempt. During an active
session a timer repeats the probe every 90 seconds. An unavailable check
updates the UI and leaves the session open. A lost control connection ends it.

The controller attempts to stop Tor by closing its owned control connection.
It can kill its own child process if shutdown times out. Runtime files are
scoped to an attempt. Persistent Tor state, UI preferences, and the proxy
recovery journal live in the Windows local application data directory. Bridge
text is not written to UI preferences, but Tor's own state and any imported
bridge file should be treated as local data.

## Validation still pending

The existing Qt Test cases cover bridge parsing, configuration generation,
control responses, SAFECOOKIE, probe results, controller transitions, and
proxy recovery decisions. They do not start a live Tor session or write
WinINet settings. Before distributing an executable, test direct and bridge
sessions, cancellation and reconnection, TLS and listener failures, and
proxy restoration after shutdown, external edits, and a forced exit in a
separate Windows profile.

## Portable packaging

The existing `Tor_Link/package-portable.ps1` script is for a Release build
with the Tor Expert Bundle and the matching MSYS2 UCRT64 toolchain. It calls
CMake install, checks for required Qt plugins and Tor files, inspects PE imports
for additional runtime DLLs, and writes a ZIP and SHA-256 checksum under
`dist/`. Supply a directory containing third-party notices for the exact
Qt, compiler runtime, and other redistributed dependencies.

```powershell
powershell -File .\Tor_Link\package-portable.ps1 -BuildDirectory .\build-local -NoticesDirectory C:\path\to\release-notices
```

For the packaged layout, launch `bin/Tor_Link.exe`. Check the package on a
clean Windows installation without MSYS2 before distribution. The packaging
path has not been run for this revision.
