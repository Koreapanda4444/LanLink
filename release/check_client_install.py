"""Check a native client package using private staging paths and an isolated service."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def run(arguments, **kwargs):
    return subprocess.run(list(map(str, arguments)), check=True, text=True,
                          capture_output=True, timeout=20, **kwargs).stdout


def check(package, service_check=True, desktop_directory=None):
    metadata = json.loads((package / 'build-info.json').read_text())
    mac = sys.platform == 'darwin'
    if desktop_directory is not None and (mac or not service_check):
        raise ValueError('Desktop capture requires the Linux service check and Xvfb')
    if metadata['system'] != ('Darwin' if mac else 'Linux'):
        raise RuntimeError('The package must be checked on its native operating system')
    service, cli = (package / 'bin' / name for name in ('lanlink-service', 'lanlink-ui-cli'))
    if run([service, '--version']).strip() != metadata['version']:
        raise RuntimeError('Packaged service version differs from its build metadata')
    with tempfile.TemporaryDirectory(prefix='ll-check-', dir='/tmp') as temporary:
        base = Path(temporary)
        root = base / 'root'
        install = [sys.executable, package / 'install-client.py', '--root', root, '--no-start']
        uninstall = [sys.executable, package / 'uninstall-client.py', '--root', root]
        run(install)
        prefix = root / ('Library/Application Support/LanLink' if mac else 'opt/lanlink-client')
        config = root / ('Library/Preferences/LanLink/client.conf' if mac else 'etc/lanlink-client/client.conf')
        state = root / ('Library/Application Support/LanLinkData' if mac else 'var/lib/lanlink-client')
        config.write_bytes(config.read_bytes() + b'\n# retained user settings\n')
        marker = state / 'retained.fixture'
        marker.write_bytes(b'retained device state')
        saved = config.read_bytes()
        run(install)
        if config.read_bytes() != saved or marker.read_bytes() != b'retained device state':
            raise RuntimeError('Reinstall replaced user configuration or device state')
        run(uninstall)
        if prefix.exists() or config.read_bytes() != saved or not marker.exists():
            raise RuntimeError('Default uninstall did not preserve user data')
        run(install)
        run([*uninstall, '--purge'])
        if prefix.exists() or state.exists() or config.exists():
            raise RuntimeError('Explicit purge left managed client data behind')
        if service_check:
            control = base / 'control.sock'
            config = base / 'client.conf'
            config.write_text(f'device_identity_file={base}/device.identity\nauth_token_file={base}/missing.token\nlog_directory={base}/logs\n')
            environment = dict(os.environ, LANLINK_CONTROL_SOCKET=str(control))
            with (base / 'service.log').open('w+') as log:
                process = subprocess.Popen([str(service), '--console', str(config)], env=environment, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 15
                    while not control.exists():
                        if process.poll() is not None or time.monotonic() > deadline:
                            log.seek(0)
                            raise RuntimeError('Unconfigured service did not become ready: ' + log.read()[-4000:])
                        time.sleep(.05)
                    def request(*arguments):
                        return run([cli, *arguments], env=environment)
                    if 'server configuration: unconfigured' not in request('diagnostics'):
                        raise RuntimeError('Missing server was reported as a connection error')
                    if desktop_directory is not None:
                        desktop_directory.mkdir(parents=True, exist_ok=True)
                        for language in ('en', 'ko'):
                            capture = desktop_directory / f'desktop-{language}.png'
                            run(['xvfb-run', '-a', package / 'bin/lanlink-ui', '--language', language,
                                 '--screenshot', capture],
                                env=dict(environment, LIBGL_ALWAYS_SOFTWARE='1'))
                            if not capture.is_file() or capture.stat().st_size < 1000:
                                raise RuntimeError('Native desktop did not produce a capture')
                        print('Native Linux desktop: English and Korean frames captured with an unconfigured service')
                    request('server-add', 'Isolated fixture', '127.0.0.1', '4433')
                    listing = request('server-list')
                    if '\nselected: \n' not in listing or 'Isolated fixture' not in listing:
                        raise RuntimeError('Saving a server unexpectedly connected it')
                    request('stop')
                    if process.wait(timeout=10) != 0:
                        raise RuntimeError('Unconfigured service did not stop normally')
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)
    print('Native client: staged install/reinstall/uninstall/purge passed; ' +
          ('isolated service checks passed' if service_check else 'service check skipped'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('package', type=Path)
    parser.add_argument('--skip-service', action='store_true', help='Check only staged installation when local sockets are unavailable')
    parser.add_argument('--desktop-dir', type=Path, help='Capture English and Korean Linux desktops using Xvfb')
    args = parser.parse_args()
    check(args.package.resolve(), not args.skip_service,
          args.desktop_dir.resolve() if args.desktop_dir else None)
