# 지원 환경

| 구성 | 지원 기준 |
|---|---|
| Windows 클라이언트 | Windows x64, Wintun, Win32/DirectX 11 |
| Linux 클라이언트 | Ubuntu 24.04 x64, systemd, SDL3/OpenGL |
| macOS 클라이언트 | macOS 14+, 패키지 아키텍처 확인, utun |
| Linux Relay | x64, glibc 2.34+, systemd |

기본 패킷 경로는 IPv4와 종단 간 암호화를 사용한다. Direct P2P, Relay QUIC 및 TLS/TCP fallback을 지원한다. 현재 `main`은 공개키 고정 Relay도 검증된 QUIC 우선, UDP 불가 시 TLS 1.3/TCP 대체와 QUIC 복귀를 지원한다. 인증서·호스트·지문 검증 실패는 다른 전송으로 우회하지 않는다. Linux L2와 Windows Gateway는 별도 선택 기능이다.

CI는 플랫폼별 컴파일·패키징·의존성·무결성, Windows 설치 유지관리와 Linux/macOS 설치·데이터 보존·미설정 서비스 시작/종료를 확인한다. Linux에서는 별도 Relay와 클라이언트 서비스로 기기 등록·서버 전환·네트워크 초대·재시작 복원을 검사한다. 실제 공유기 NAT, 혼합 OS의 실시간 연결과 특정 게임의 장시간 실행은 운영 환경에서 별도 확인해야 한다.
