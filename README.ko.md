<img src="assets/branding/lanlink.png" width="80" alt="LanLink">

# LanLink

[English](README.md) · [한국어](README.ko.md)

## 소개

LanLink는 Windows·Linux·macOS PC를 암호화된 가상 IPv4 네트워크로 연결하는 프로그램이다. 같은 네트워크에 참여한 PC끼리 LanLink IP로 접속해 LAN 멀티플레이 게임이나 일반 애플리케이션을 사용한다. 게임 서버의 가상 IP가 `10.77.0.2`이고 포트가 `8211`이라면 `10.77.0.2:8211`로 접속한다.

직접 Relay를 운영하거나 신뢰하는 운영자의 서버에 참여한다. 공식 공용 서버·공용 Directory·클라우드 계정을 요구하지 않는다. 백그라운드 서비스가 연결과 가상 어댑터를 유지하고, 데스크톱 앱에서 서버·기기·네트워크를 관리한다.

[최신 공식 릴리즈](https://github.com/Koreapanda4444/LanLink/releases/latest) · [설치 안내](release/INSTALL.md) · [서버 등록과 초대](docs/server-onboarding.md)

## 주요 기능

- 여러 서버 프로필을 저장하고 연결·전환·해제한다. 활성 서버는 하나이며 서버별 기기 ID·인증 정보·신뢰 지문을 분리한다.
- 운영자가 발급한 일회용 코드로 기기를 등록한다. 일반 사용자는 서버의 관리용 토큰을 받을 필요가 없다.
- 네트워크 ID·비밀번호·초대로 생성·가입하고, 필요한 경우 관리자의 승인을 받는다.
- 네트워크 멤버·가상 IP·연결 상태·Direct/Relay 경로를 확인하고 IP를 복사한다.
- Direct P2P, QUIC/UDP Relay, TLS/TCP fallback과 종단 간 패킷 암호화를 사용한다.
- 관리형 네트워크의 역할·허용/차단 정책·허브/스포크와 승인된 사설 경로를 관리한다.
- 한국어·영어 데스크톱 UI를 제공한다. 기본 창은 500×750이며 검정·남색 바탕과 파란색 포인트를 사용한다.

## 시작하기

1. [릴리즈](https://github.com/Koreapanda4444/LanLink/releases/latest)에서 운영체제에 맞는 패키지를 받는다. Windows는 `LanLink-Setup-1.3.0-windows-x64.exe`로 설치한다.
2. 앱의 **서버 → 서버 추가**에서 운영자가 알려 준 주소·포트를 저장하거나 `lanlink://` 초대를 연다.
3. 서버 설정의 **기기** 탭에서 일회용 코드로 등록한 뒤 **연결**을 누른다. 자체 서명 인증서를 쓰는 서버는 운영자에게 별도로 확인한 SPKI SHA-256 공개키 지문을 등록한다.
4. **네트워크** 메뉴에서 네트워크를 만들거나 ID·비밀번호·초대로 가입한다. 승인이 필요한 네트워크는 운영자의 승인을 기다린다.
5. 표시된 가상 IPv4로 상대 PC에 접속한다. 게임의 LAN 목록 표시와 직접 IP 접속은 게임별로 동작이 다를 수 있다.

설치 중에는 서버 주소나 인증 정보를 입력하지 않는다. 등록한 서버가 없어도 앱과 서비스는 실행되며, 사용자 데이터 위치는 자동으로 관리한다.

현재 소스 버전은 **1.3.0**이며 정식 배포를 준비 중이다. 최신 공식 배포는 **[LanLink 1.2.0](https://github.com/Koreapanda4444/LanLink/releases/tag/v1.2.0)**, 태그는 **v1.2.0**이다. 패키지의 소스 커밋은 `build-info.json`과 `release-manifest.json`에서 확인한다.

| 구성 | 지원 기준 |
|---|---|
| Windows 클라이언트 | Windows 10 이상 x64, Wintun, Win32/DirectX 11 |
| Linux 클라이언트 | Ubuntu 24.04 x64, systemd, SDL3/OpenGL |
| macOS 클라이언트 | macOS 14 이상 Apple Silicon, utun |
| 자체 호스팅 Relay | Linux x64, glibc 2.34 이상, systemd |

Windows Setup은 같은 EXE에서 **수정·복구·제거**를 제공한다. 수정은 선택적 CLI와 바로가기를 변경한다. 일반 재설치와 복구는 설정·서버 프로필·기기 인증 정보를 보존한다. 제거도 데이터 보존이 기본이며, 삭제는 별도로 선택한다.

Linux·macOS 설치와 서비스 접근·제거는 [클라이언트 안내](docs/clients-posix.md)를 따른다. 클라이언트와 Relay는 경로·서비스가 분리되어 같은 Linux 호스트에 함께 설치할 수 있다.

Setup은 제품 버전과 순서가 있는 빌드 번호를 비교한다. 새 빌드는 설치 옵션과 데이터를 유지하며 업데이트하고, 오래된 Setup의 수정·복구는 차단한다. 유지보수 파일이나 설치 정보가 손상되면 같은 빌드 또는 더 새로운 원본 Setup으로 복구한다.

Windows에서 창 닫기는 기본적으로 트레이 숨김이며 연결은 유지된다. 트레이의 **UI 종료**도 서비스나 연결을 종료하지 않는다. 연결 해제는 별도 명령이다. 일반 실행과 초대는 기존 창으로 전달한다. Windows 로그인 시 UI 실행, 서비스 자동 실행, 서비스 시작 시 서버 연결은 각각 설정한다.

프로필 오류가 있어도 로컬 제어는 실행된다. **프로필 복구**에서 다시 읽기·정상 백업 복원·명시적 목록 초기화를 선택한다. 원본 인덱스와 기기 파일은 보존한다. 확인된 동일 서버 주소 이전은 등록 상태를 유지하며, 공개키 교체는 별도 신뢰 승인, 다른 서버 교체는 새 등록을 요구한다. 지문 고정 서버도 검증된 QUIC 우선·TLS 대체·QUIC 복귀 정책을 사용한다.

## 서버 설정

클라이언트 패키지는 PC를 서버에 연결하는 프로그램이며, 별도 Linux Relay 패키지가 서버를 운영한다. VPS나 자체 Linux 호스트를 사용할 수 있다. Relay 패키지를 압축 해제한 뒤 빠른 설정 도구를 실행한다.

```sh
sudo python3 setup-relay.py vpn.example.com --port 4433
```

호스트명은 클라이언트가 접속할 공인 호스트명이나 IP로 바꾼다. 도구가 서버 인증서·관리 비밀을 생성하고 Relay를 설치한 뒤 만료되는 초대를 발급한다. 선택한 TCP/UDP 포트는 호스트와 제공자 방화벽에서 허용한다. 초대는 비공개로 공유하고, 관리 토큰과 TLS 개인 키는 서버에 보관한다.

일회용 코드·기기 목록·접속 철회는 [서버 등록·초대 안내](docs/server-onboarding.md)를 참고한다. [자체 호스팅 안내](docs/self-hosting.md)는 고급 다중 지역 배포와 선택적 Directory 운영도 설명한다.

## 사용 방법

서버 기기 등록은 Relay 접속 권한이고 네트워크 가입 권한은 별개다. 초대는 서버·신뢰 정보·대상 네트워크를 확인한 뒤 승인해야 연결·서버 전환을 진행한다.

네트워크를 선택하면 본인의 가상 IP와 멤버를 표시한다. **네트워크 관리**에서 정책·가입 승인을 다루고, **도구**에서 표시 언어·선택적 계정·진단을 연다. 사설 경로 수신은 기기에서 직접 허용하며, 게이트웨이 전달은 Windows 백엔드가 지원한다.

## 1.3.0 변경 사항

**1.3.0**은 네트워크별 연결·해제와 다중 네트워크 목록, 유효기간·횟수를 지정하는 초대 발급·조회·개별 철회, 기존 진단 창의 상대별 연결 문제 해결을 추가한다. 네트워크 연결 해제는 멤버십을 유지하며 다른 활성 네트워크에 영향을 주지 않는다. 1.2.0의 기기 이름과 공식 업데이트 확인도 유지한다. [네트워크 연결·진단](docs/network-controls.md), [초대 관리](docs/invitations.md), [기기 이름·업데이트](docs/device-names-and-updates.md)를 참고한다. 새 제어에는 업데이트된 Relay가 필요하며 구형 상대의 기존 동작을 유지한다.

## 빌드

C++20 컴파일러와 CMake 3.24 이상, `vcpkg.json`의 baseline에 맞는 vcpkg가 필요하다.

```sh
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```

Windows는 서비스와 데스크톱 UI를 함께 빌드한다. Linux·macOS 데스크톱은 `-DLANLINK_BUILD_DESKTOP=ON`으로 활성화한다. 플랫폼별 프리셋·의존성·패키지 생성·검증은 [빌드 안내](docs/building.md)를 참고한다.

## 문서

- [설치·유지관리](release/INSTALL.md) · [Linux·macOS 클라이언트](docs/clients-posix.md)
- [서버 등록·초대](docs/server-onboarding.md) · [자체 호스팅](docs/self-hosting.md)
- [네트워크 비밀번호](docs/password-joining.md) · [초대](docs/invitations.md) · [선택적 계정](docs/user-accounts.md)
- [관리형 네트워크](docs/managed-networks.md) · [P2P 연결](docs/p2p.md) · [게임 및 LAN 검색](docs/game-compatibility.md)
- [지원 환경](docs/compatibility-matrix.md) · [보안과 신뢰 경계](docs/security-review.md)
