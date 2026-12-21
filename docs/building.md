# 제품 빌드

C++20, CMake 3.24 이상, 저장소 vcpkg baseline과 일치하는 vcpkg가 필요하다. `VCPKG_ROOT`를 지정한 뒤 사용한다.

Linux 클라이언트 배포물은 지원 기준인 Ubuntu 24.04 러너에서 빌드한다. 최신 러너로 자동 전환해 더 새로운 glibc 심볼을 요구하지 않도록 빌드 OS를 고정한다. Relay는 별도로 Oracle Linux 9에서 glibc 2.34 기준으로 빌드한다.

| 플랫폼 | 구성 | 빌드 |
|---|---|---|
| Windows x64 | `cmake --preset windows-client` | `cmake --build --preset windows-client` |
| Linux Relay | `cmake --preset linux-relay` | `cmake --build --preset linux-relay` |
| macOS 14+ | `cmake --preset macos-client` | `cmake --build --preset macos-client` |

Windows는 Visual Studio 개발자 명령 프롬프트에서 구성한다. EXE/ZIP 패키지에는 `LANLINK_PACKAGE_WINDOWS_CLIENT=ON`과 공식 Wintun DLL·라이선스 경로가 필요하다. Linux 데스크톱은 `LANLINK_BUILD_DESKTOP=ON`으로 구성한다. Linux Relay 패키지는 `bash deploy/linux/build-relay.sh`로 생성한다. Linux/macOS 클라이언트 패키지는 `lanlink_client_archive` 빌드 대상을 사용한다.

## 내부 소스 구성

Relay QUIC 서버와 클라이언트 구현은 `src/transport/quic_server.cpp`와 `quic_client.cpp`에 있으며, 송신 버퍼와 공통 연결 처리는 내부 전용 `quic_common.hpp/.cpp`를 공유한다. 공개 인터페이스는 `include/lanlink/transport/quic.hpp`를 유지한다.

`src/storage/sqlite.hpp/.cpp`는 내부 SQLite statement·transaction 처리를 담당한다. 스키마와 Relay 레코드 저장 로직, 트랜잭션 경계는 `relay_store.cpp`에 유지한다. 데스크톱 UI는 `desktop_view.cpp`의 화면 구성, `desktop_state.cpp`의 상태 갱신, `desktop_network.cpp`의 네트워크 화면, `desktop_dialogs.cpp`의 대화상자, `desktop_style.cpp`의 스타일로 나뉜다. Windows와 SDL 데스크톱 대상은 CMake의 `LANLINK_DESKTOP_SOURCES` 목록을 공유하며 빌드 명령은 동일하다.

## 패키지 확인

CI는 Windows·Linux·macOS 제품과 Linux Relay 패키지를 생성하고 소스 정보·의존성 provenance·무결성·체크섬을 확인한다. Windows에서는 실제 Setup EXE의 설치·수정·복구·제거와 단조 증가하는 진행률, 미설정 서비스 시작, 누락된 실행 파일 복원, 선택적 CLI 제거를 실행 확인한다. 설정·기기 파일의 바이트가 유지관리·기본 제거·재설치 후 보존되는지 확인하고, 명시적 데이터 삭제도 별도로 검사한다.

Linux·macOS의 설치·재설치·데이터 보존·제거·명시적 데이터 삭제와 미설정 서비스는 다음 명령으로 확인한다. 검사는 임시 설치 루트와 전용 로컬 제어 소켓을 사용하며 호스트의 상주 서비스를 설치하거나 변경하지 않는다.

```sh
python3 release/check_client_install.py build/portable-client
# macOS
python3 release/check_client_install.py build/macos-client/portable-client
```

Linux CI는 같은 미설정 서비스에 실제 GUI를 연결해 영어·한국어 기본 화면을 캡처한다. Xvfb·소프트웨어 OpenGL·Noto CJK 글꼴을 사용하며 결과는 `LanLink-desktop-review` artifact에 보관한다. 로컬에서 같은 확인을 실행하려면 다음 명령을 사용한다.

```sh
python3 release/check_client_install.py build/portable-client --desktop-dir build/desktop-review
```

이 캡처는 기본 500×750 화면 확인이다. Windows의 각 DPI 배율과 macOS Retina 실화면 검증을 대신하지 않는다.

Linux의 독립 Relay 두 개와 실제 클라이언트 서비스 흐름은 격리된 빌드 러너에서 검사한다. TUN 권한이 필요하므로 CI에서는 다음 명령을 사용한다.

```sh
sudo python3 release/check_client_flow.py build/lanlink-relay build/portable-client/bin/lanlink-service build/portable-client/bin/lanlink-ui-cli
```

이 검사는 일회용 기기 등록·서버별 설정 분리·연결 전환·초대 승인·네트워크 가입·비정상 종료 후 복원을 확인한다. 물리 공유기 NAT·혼합 OS의 실시간 통신·실제 게임 플레이를 대신하지 않으며, `release/readiness.json`의 해당 상태는 실제 증거가 있을 때만 갱신한다.

## 패키지 빌드 식별과 네이티브 검사

배포용 빌드는 전체 Git 이력을 체크아웃한다. `build-info.json`의 `version`과 정수 `build_number`(첫 부모 이력 수)를 함께 비교하고 `source_commit`은 출처만 식별한다. 얕은 복제나 출처 없는 소스에서 빌드 번호를 임의로 추정하지 않는다. CI는 0이거나 출처가 불일치하는 패키지를 거부하며 Windows 설치기도 순서가 없는 패키지를 설치하지 않는다.

`-DLANLINK_BUILD_RELEASE_CHECKS=ON`은 설치하지 않는 작은 네이티브 연결 검사 실행 파일을 빌드한다. `python3 release/check_pinned_transport.py PATH_TO_CHECK`는 임시 로컬 서버에서 지문 QUIC, TLS 대체·QUIC 복귀, 잘못된 지문·호스트·인증서 용도·유효 기간 거부를 검사한다. Windows에서는 검사 전용 인증서를 현재 사용자 My 저장소에 넣고 검사 후 개인 키와 함께 제거한다. 실제 제품의 기기 승인 정책·OS 신뢰 저장소를 끄지 않는다. 설치·프로필·트레이 검사는 기존 네이티브 CI 안에서 수행하고 패키지에는 검사 실행 파일을 넣지 않는다. 실물 공유기 NAT·혼합 OS 실시간 게임 시험은 이 검사와 별개다.

호환되는 기능 추가는 minor, 호환되는 수정은 patch 버전을 올린다. 네트워크별 연결 제어·초대 관리·상대 진단을 추가한 현재 소스 버전은 1.3.0이며 프로토콜 버전은 5를 유지한다.

제품 버전의 공통 정의는 `vcpkg.json`의 `version-string`이다. CMake의 실행 파일·리소스·앱·패키지 버전과 Python 패키지 검사는 이 값을 사용하고, Windows Setup은 실제 패키지의 `build-info.json`에서 버전과 빌드 번호를 전달받는다.

## 정식 발행

버전·릴리즈 노트·패키징 변경을 먼저 `main`에 커밋하고 전체 `build` workflow의 성공을 확인한다. 이후 `release/stable.json`에 `schema: 1`, 제품 `version`, `tag`, 정확한 40자리 `source_commit`, 성공한 빌드의 정수 `run_id`, `owner_approved: true`, 출시 범위 `scope`, 후속으로 남길 `deferred_checks` 목록을 기록해 별도 커밋한다. 이 파일의 변경만으로 소스 패키지를 다시 빌드하지 않는다.

`publish-release.yml`은 지정한 소스 커밋을 체크아웃하고 해당 실행의 검증된 bundle을 받는다. `release/publish.py`는 필수 플랫폼 작업·출처·버전·빌드 번호·구성·릴리즈 노트·체크섬을 확인한 뒤 같은 파일을 업로드하고, 업로드된 초안을 내려받아 다시 검사한 후 정식 공개한다. 이미 존재하는 다른 소스의 태그·공개 자산을 덮어쓰지 않는다.

1.1.0은 사용자 승인에 따라 `physical_nat`, `mixed_os_realtime`, `game_host_guest`를 후속 실사용 검증으로 남긴다. 원래 `release/readiness.json`의 `pending`과 근거는 그대로 보존한다. 해당 버전의 명시적인 출시 결정이 없으면 미검증 항목이 있는 정식 발행은 거부한다. 빌드·패키지 검증은 항상 필요하다.
