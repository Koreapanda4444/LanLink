<img src="assets/branding/lanlink.png" width="80" alt="LanLink">

# LanLink

[English](README.md) · [한국어](README.ko.md)

## Overview

LanLink connects Windows, Linux and macOS PCs through encrypted virtual IPv4 networks. Use another member's LanLink IP for LAN multiplayer games or ordinary applications. For example, if a game server uses `10.77.0.2` on port `8211`, connect to `10.77.0.2:8211`.

Run your own Relay or join a server operated by someone you trust. LanLink does not require an official public server, a public Directory or a cloud account. A background service maintains connections and virtual adapters; the desktop manages servers, devices and networks.

[Download the latest release](https://github.com/Koreapanda4444/LanLink/releases/latest) · [Installation guide](release/INSTALL.md) · [Server registration and invitations](docs/server-onboarding.md)

## Features

- Save multiple server profiles, with one active connection. Device identities, credentials and trust information are isolated per server.
- Register devices with one-use codes issued by the server operator. Clients use individual credentials; the operator's master token stays on the server.
- Create and join networks using IDs, passwords or invitations, with owner approval where required.
- View network members, virtual IPs, connection status and Direct/Relay paths; copy IPs from the desktop.
- Use Direct P2P, QUIC/UDP Relay and TLS/TCP fallback with end-to-end packet encryption.
- Manage network roles, allow/deny rules, hub-and-spoke topology and approved private routes.
- Use Korean or English in the desktop. The default window is 500×750, with a dark navy theme and blue accents.

## Getting Started

1. Download a package for your operating system. On Windows, run `LanLink-Setup-1.3.0-windows-x64.exe`.
2. Open **Server → Add server** and save the operator's host and port, or open a `lanlink://` invitation.
3. In the server settings **Device** tab, register with the operator's one-use code, then click **Connect**. For a self-signed server, verify its SPKI SHA-256 public-key fingerprint with the operator.
4. Use the **Network** menu to create a network or join by ID, password or invitation. Wait for owner approval if the network requires it.
5. Connect to another member's virtual IPv4 address. LAN discovery and direct IP connections depend on the game or application.

Installation does not ask for server addresses or authentication details. The app and service can start without a saved server. User data locations are managed automatically.

Current source version is **1.3.0**; its release is being prepared. The latest published release is **[LanLink 1.2.0](https://github.com/Koreapanda4444/LanLink/releases/tag/v1.2.0)**, tagged **v1.2.0**. Check `build-info.json` and `release-manifest.json` for a package's source commit.

| Component | Supported baseline |
|---|---|
| Windows client | Windows 10 or later, x64; Wintun; Win32/DirectX 11 |
| Linux client | Ubuntu 24.04, x64; systemd; SDL3/OpenGL |
| macOS client | macOS 14 or later, Apple Silicon; utun |
| Self-hosted Relay | Linux x64; glibc 2.34 or later; systemd |

The Windows Setup EXE also provides **Modify**, **Repair** and **Uninstall**. Modify changes the optional CLI and shortcuts. Repair and ordinary reinstallation preserve settings, server profiles and device credentials. Uninstall keeps user data by default; deletion requires an explicit choice.

Setup compares product version and an ordered build number before maintenance. A newer Setup updates the installed options and data; an older Setup cannot repair over a newer installation. If installation records or cached maintenance files are damaged, use the matching or newer original Setup and choose Repair.

For Linux and macOS installation, service access and removal, see the [native client guide](docs/clients-posix.md). The client and Relay use separate paths and services and can coexist on a Linux host.

## Server Setup

Client packages connect PCs to a server; the separate Linux Relay package hosts that server. You can use a VPS or your own Linux machine. After extracting the Relay package, a quick setup is:

```sh
sudo python3 setup-relay.py vpn.example.com --port 4433
```

Replace the host with the public hostname or IP clients will use. The tool creates a server certificate and private management secret, installs the Relay, and issues a short-lived invitation. Allow the chosen TCP/UDP port in the host and provider firewalls. Share the invitation privately; keep the master token and TLS private key on the server.

See [server registration and device approval](docs/server-onboarding.md) for one-use codes, device lists and revocation. The [self-hosting guide](docs/self-hosting.md) also covers advanced multi-region deployments and optional Directory operation.

## Usage

Server registration grants access to a Relay; network membership is a separate permission. An invitation displays its server, trust information and target network for review before connecting or switching servers.

Select a network in the list to see its virtual IP and members; selection does not change activation. Use its connection button to toggle traffic, or its context menu for automatic activation and invitation management. Use **Network management** for policies and approvals, and **Tools** for language, optional accounts and diagnostics. Accepting private routes is a local opt-in; gateway forwarding is supported by the Windows backend.

On Windows, closing the window keeps it in the tray by default. The tray shows connection status and offers Open, Connect, Disconnect and Exit UI. **Exit UI keeps the background service and connection running.** Normal launches and invitations reuse the existing window. UI startup at sign-in, service startup and connection on service startup are separate settings.

Profile errors leave local service control available. Use **Profile recovery** to reload, restore the last valid backup or explicitly reset the profile index; device files and the original index are retained. Verified moves to the same server preserve registration. Public-key rotation needs separate trust confirmation; replacing a server needs fresh registration. Pinned servers use verified QUIC first, TLS fallback when UDP is unavailable, and QUIC recovery probes.

## New in 1.3.0

Version **1.3.0** adds independent network activation, a multi-network list, configurable invitations with history and individual revocation, and peer troubleshooting in the existing Diagnostics window. Disconnecting a network retains membership and leaves other active networks running. Device names and official update checks from 1.2.0 remain available. See [network controls and diagnostics](docs/network-controls.md), [invitation management](docs/invitations.md), and [device names and updates](docs/device-names-and-updates.md). New controls require an updated Relay; legacy peers keep existing behavior.

## Building

Use a C++20 compiler, CMake 3.24 or later, and vcpkg matching the baseline in `vcpkg.json`.

```sh
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```

Windows builds the service and desktop together. Enable the Linux/macOS desktop with `-DLANLINK_BUILD_DESKTOP=ON`. See the [build guide](docs/building.md) for presets, dependencies, packaging and verification.

## Documentation

Detailed guides are primarily in Korean; the managed-network guide is in English.

- [Installation and maintenance](release/INSTALL.md) · [Linux/macOS clients](docs/clients-posix.md)
- [Server registration and invitations](docs/server-onboarding.md) · [Self-hosting](docs/self-hosting.md)
- [Network passwords](docs/password-joining.md) · [Invitations](docs/invitations.md) · [Optional accounts](docs/user-accounts.md)
- [Managed networks](docs/managed-networks.md) · [P2P](docs/p2p.md) · [Games and LAN discovery](docs/game-compatibility.md)
- [Platform support](docs/compatibility-matrix.md) · [Security boundaries](docs/security-review.md)
