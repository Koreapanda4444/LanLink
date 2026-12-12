<img src="assets/branding/lanlink.png" width="80" alt="LanLink">

# LanLink

Windows·Linux·macOS PC를 가상 IPv4 네트워크로 연결하는 프로그램이다. 같은 네트워크에 참여한 PC끼리 LanLink IP로 접속해 LAN 멀티플레이 게임이나 일반 애플리케이션을 사용한다. 게임 서버의 가상 IP가 `10.77.0.2`이고 포트가 `8211`이라면 `10.77.0.2:8211`로 접속한다.

[최신 공식 릴리즈](https://github.com/Koreapanda4444/LanLink/releases/latest) · [설치 안내](release/INSTALL.md) · [서버 등록과 초대](docs/server-onboarding.md)

## 주요 기능

- 여러 서버 프로필을 저장하고 연결·전환·해제한다. 서버별 기기 ID·인증 정보·신뢰 지문을 분리한다.
- 운영자가 발급한 일회용 코드로 기기를 등록한다. 일반 사용자는 서버의 관리용 토큰을 받을 필요가 없다.
- 네트워크 생성·가입·승인·초대·멤버 관리와 가상 IP 복사를 제공한다.
- Direct P2P, QUIC/UDP Relay, TLS/TCP fallback을 사용하며 패킷은 클라이언트 사이에서 종단 간 암호화한다.
- 관리형 네트워크의 역할·허용/차단 정책·허브/스포크와 승인된 사설 경로를 관리한다.
- 서비스가 연결과 가상 어댑터를 유지하고, 한국어·영어 데스크톱 UI에서 연결 상태와 멤버·통신 경로를 확인한다.

## 설치하고 연결하기

1. [릴리즈](https://github.com/Koreapanda4444/LanLink/releases/latest)에서 운영체제에 맞는 패키지를 받는다. Windows는 `LanLink-Setup-1.0.0-windows-x64.exe`로 설치한다.
2. 앱의 **서버 → 서버 추가**에서 운영자가 알려 준 서버를 저장하거나 `lanlink://` 초대를 연다.
3. **기기** 탭에서 일회용 코드로 등록한 뒤 **연결**을 누른다. 자체 서명 인증서를 쓰는 서버는 운영자에게 확인한 공개키 지문을 등록한다.
4. **네트워크** 메뉴에서 네트워크를 만들거나 ID·비밀번호·초대로 가입한다. 승인이 필요한 네트워크는 운영자의 승인을 기다린다.
5. 표시된 가상 IPv4로 상대 PC에 접속한다. 게임의 LAN 목록 표시와 직접 IP 접속은 게임별로 동작이 다를 수 있다.

설치 중에는 서버 주소나 인증 정보를 입력하지 않는다. 등록한 서버가 없어도 앱과 서비스는 실행되며, 사용자 데이터 위치는 자동으로 관리한다. Windows Setup은 같은 EXE에서 수정·복구·제거를 제공한다. 일반 재설치와 복구는 설정을 보존하고, 데이터 삭제는 제거 과정에서 별도로 선택한다.

| 구성 | 지원 기준 |
|---|---|
| Windows 클라이언트 | Windows 10 이상 x64, Wintun, Win32/DirectX 11 |
| Linux 클라이언트 | Ubuntu 24.04 x64, systemd, SDL3/OpenGL |
| macOS 클라이언트 | macOS 14 이상 Apple Silicon, utun |
| 자체 호스팅 Relay | Linux x64, glibc 2.34 이상, systemd |

Linux·macOS 설치와 제거는 [클라이언트 안내](docs/clients-posix.md)를 따른다. Relay는 Oracle Cloud, 다른 VPS나 자체 서버에서 운영할 수 있으며 같은 Linux 호스트에 클라이언트와 함께 설치할 수 있다.

## 서버 운영

공식 공용 서버나 별도의 클라우드 계정을 요구하지 않는다. 직접 Relay를 운영하거나 다른 운영자의 서버에 초대받아 연결한다. Linux Relay 패키지의 빠른 설정 도구로 서버 인증서·관리 비밀을 준비하고 일회용 기기 등록 초대를 발급할 수 있다. 관리 비밀과 TLS 개인 키는 서버에 보관한다.

설정과 기기 승인·철회 명령은 [자체 호스팅 안내](docs/self-hosting.md)와 [서버 등록·초대 안내](docs/server-onboarding.md)에 설명한다.

## 기능 안내

- [네트워크 비밀번호](docs/password-joining.md) · [초대](docs/invitations.md) · [기기 계정](docs/user-accounts.md)
- [관리형 네트워크](docs/managed-networks.md) · [P2P 연결](docs/p2p.md) · [게임 및 LAN 검색](docs/game-compatibility.md)
- [지원 환경](docs/compatibility-matrix.md) · [보안과 신뢰 경계](docs/security-review.md)

## 소스 빌드

C++20 컴파일러와 CMake 3.24 이상, `vcpkg.json`의 baseline에 맞는 vcpkg가 필요하다.

```sh
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```

Windows는 서비스와 데스크톱 UI를 함께 빌드한다. Linux·macOS 데스크톱은 `-DLANLINK_BUILD_DESKTOP=ON`으로 활성화한다. 플랫폼별 프리셋과 패키지 생성은 [빌드 안내](docs/building.md)를 참고한다.
