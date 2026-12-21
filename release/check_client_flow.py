"""Exercise two private relays and a native client service on an isolated Linux runner."""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


def run(arguments, environment=None, success=True):
    try:
        result = subprocess.run(list(map(str, arguments)), env=environment, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25)
    except subprocess.TimeoutExpired:
        raise RuntimeError('Isolated client command timed out') from None
    if (result.returncode == 0) != success:
        raise RuntimeError('Unexpected command result: ' + result.stdout[-3000:])
    return result.stdout.strip()


def wait(ready, reason, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = ready()
            if value:
                return value
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
        time.sleep(.1)
    raise RuntimeError(reason)


def field(text, name):
    match = re.search(r'^' + re.escape(name) + r': (.*)$', text, re.M)
    if not match:
        raise RuntimeError('Missing client response field: ' + name)
    return match[1]


def check(relay, service, cli):
    if os.geteuid() != 0 or not Path('/dev/net/tun').exists():
        raise RuntimeError('The native service fixture requires an isolated Linux runner with TUN privileges')
    with tempfile.TemporaryDirectory(prefix='ll-flow-', dir='/tmp') as temporary:
        root = Path(temporary)
        processes, logs = [], []
        def spawn(arguments, environment=None):
            log = (root / f'process-{len(logs)}.log').open('w+')
            logs.append(log)
            process = subprocess.Popen(list(map(str, arguments)), env=environment, stdout=log, stderr=log)
            processes.append(process)
            return process
        def stop(process, crash=False):
            if process.poll() is None:
                process.kill() if crash else process.terminate()
                process.wait(timeout=15)
        try:
            servers = []
            for name in ('a', 'b'):
                folder = root / name
                folder.mkdir()
                port = 0
                for _ in range(20):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as lease, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                        lease.bind(('127.0.0.1', 0))
                        candidate = lease.getsockname()[1]
                        try:
                            udp.bind(('127.0.0.1', candidate))
                        except OSError:
                            continue
                        port = candidate
                        break
                if not port:
                    raise RuntimeError('Could not reserve a private TCP/UDP relay port')
                run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=LanLink fixture', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost', '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth', '-keyout', folder/'key.pem', '-out', folder/'cert.pem'])
                (folder/'master.token').write_text('isolated-server-administrator-secret-' + name + '\n')
                (folder/'master.token').chmod(0o600)
                config = folder/'relay.conf'
                config.write_text(f'listen_host=127.0.0.1\nrelay_port={port}\ntls_certificate_file={folder}/cert.pem\ntls_private_key_file={folder}/key.pem\nauth_token_file={folder}/master.token\nrelay_database_file={folder}/relay.db\nlog_directory={folder}/logs\nrelay_require_device_registration=true\n')
                server = spawn([relay, config])
                def listening():
                    with socket.create_connection(('127.0.0.1', port), timeout=.5):
                        return True
                wait(listening, 'Relay did not start')
                servers.append((config, port, run([relay, '--certificate-pin', folder/'cert.pem']), server))
            endpoint = root/'control.sock'
            environment = dict(os.environ, LANLINK_CONTROL_SOCKET=str(endpoint))
            def control(*arguments, success=True):
                return run([cli, *arguments], environment, success)
            def start_client(folder):
                folder.mkdir(exist_ok=True)
                config = folder/'client.conf'
                config.write_text(f'auth_token_file={folder}/unused.token\ndevice_identity_file={folder}/device.identity\nlog_directory={folder}/logs\nreconnect_initial_delay_ms=100\nreconnect_max_delay_ms=300\n')
                process = spawn([service, '--console', config], environment)
                wait(lambda: 'epoch:' in control('server-list'), 'Unconfigured service IPC did not start')
                return process
            def connected():
                return 'authenticated: 1' in control('diagnostics')
            owner = root/'owner'
            client = start_client(owner)
            if 'server configuration: unconfigured' not in control('diagnostics'):
                raise RuntimeError('Missing server was reported as an error')
            ids = []
            for index, (config, port, pin, _) in enumerate(servers):
                identity = field(control('server-add', f'Server {index}', '127.0.0.1', str(port), pin), 'result')
                ids.append(identity)
                code = run([relay, '--device-code', config])
                control('server-enroll', identity, code, f'Owner {index}')
                control('server-enroll', identity, code, f'Owner {index}', success=False)
            first, second = ids
            control('server-connect', first)
            wait(connected, 'Server A did not authenticate')
            if 'Owner 0' not in control('device-name'):
                raise RuntimeError('Registered device name was not delivered')
            control('device-name', '작업용 PC / 이름 변경')
            if '작업용 PC / 이름 변경' not in control('device-name'):
                raise RuntimeError('Unicode device rename did not synchronize')
            network = re.findall(r'\b[0-9a-f]{32}\b', control('create', 'Private fixture network'))[-1]
            if '작업용 PC / 이름 변경' not in control('member-names', network):
                raise RuntimeError('Network member directory omitted the renamed device')
            wait(lambda: network in control('list'), 'Created network was not restored to the client')
            other_network = re.findall(r'\b[0-9a-f]{32}\b', control('create', 'Independent network'))[-1]
            def network_line(identifier):
                return next((line for line in control('network-usage').splitlines() if line.startswith(identifier+' ')), '')
            def active(identifier):
                return 'status=Network connected ' in network_line(identifier)
            wait(lambda: active(network) and active(other_network), 'Joined networks did not both activate')
            original_ip = re.search(r'address=([0-9.]+)', network_line(network))[1]
            other_ip = re.search(r'address=([0-9.]+)', network_line(other_network))[1]
            def configured(address):
                return bool(re.search(r'\binet '+re.escape(address)+r'/', run(['ip', '-o', '-4', 'addr', 'show'])))
            wait(lambda: configured(original_ip) and configured(other_ip), 'TUN addresses were not configured')
            control('network-off', network)
            wait(lambda: not configured(original_ip), 'Disabled network retained its TUN address')
            route = str(ipaddress.ip_network(original_ip+'/24', strict=False))
            if route in run(['ip', '-4', 'route', 'show', 'table', 'main']):
                raise RuntimeError('Disabled network retained its route')
            if not connected() or not configured(other_ip) or network not in control('list'):
                raise RuntimeError('Disabling one network disconnected the Relay, another network or membership')
            if 'online=0 active=0' not in control('member-activity', network):
                raise RuntimeError('Disabled member still appeared online in that network')
            control('network-on', network)
            wait(lambda: active(network) and configured(original_ip), 'Network reactivation did not restore the same IP')
            control('network-auto', network, 'off')
            if not configured(original_ip):
                raise RuntimeError('Changing automatic activation disconnected the current network')
            control('network-off', other_network)
            before = field(control('server-list'), 'epoch')
            control('server-edit', first, 'Renamed server', '127.0.0.1', str(servers[0][1]), servers[0][2])
            if field(control('server-list'), 'epoch') != before:
                raise RuntimeError('Renaming a profile restarted its connection')
            def device_files(folder):
                return {path: hashlib.sha256(path.read_bytes()).digest()
                        for path in (folder/'profiles').rglob('*')
                        if path.suffix in ('.identity', '.credential')}
            retained = device_files(owner)
            for host in ('localhost', '127.0.0.1'):
                control('server-edit', first, 'Renamed server', host, str(servers[0][1]), '--same-server')
                wait(connected, 'Verified address move did not reconnect')
                wait(lambda: network in control('list'), 'Verified address move lost membership')
                if device_files(owner) != retained:
                    raise RuntimeError('Verified address move changed individual device files')
            control('server-edit', first, 'Renamed server', 'localhost', str(servers[0][1]), success=False)
            control('server-edit', first, 'Renamed server', '127.0.0.1', str(servers[0][1]), '1'*64, '--same-server', success=False)
            control('server-autoconnect', 'off')
            control('stop')
            if client.wait(timeout=15) != 0:
                raise RuntimeError('Client did not stop for startup preference check')
            client = start_client(owner)
            if connected() or field(control('server-list'), 'selected'):
                raise RuntimeError('Disabled startup connection was ignored')
            control('server-connect', first)
            wait(connected, 'Explicit connection was blocked by startup preference')
            wait(lambda: 'status=Network disconnected ' in network_line(network) and 'status=Network disconnected ' in network_line(other_network), 'Network activation preferences were lost after restart')
            if configured(original_ip) or configured(other_ip):
                raise RuntimeError('A disabled or nonautomatic network regained an address after restart')
            control('network-auto', network, 'on')
            control('network-on', network)
            wait(lambda: active(network) and configured(original_ip), 'Manual activation after restart failed')
            control('stop')
            client.wait(timeout=15)
            index = owner/'profiles'/'servers.state'
            broken = b'isolated corrupt profile fixture'
            index.write_bytes(broken)
            client = start_client(owner)
            if 'server configuration: profile store error' not in control('diagnostics'):
                raise RuntimeError('Broken profile store was confused with an unconfigured service')
            if connected() or 'profile store error:' not in control('server-list'):
                raise RuntimeError('Profile error did not remain controllable and disconnected')
            control('server-add', 'Blocked write', '127.0.0.1', '4433', success=False)
            control('server-restore', success=False)
            control('server-restore', '--confirm')
            if not any(path.read_bytes() == broken for path in index.parent.glob('servers.state.saved-*')):
                raise RuntimeError('Recovery did not retain the original damaged index')
            if device_files(owner) != retained:
                raise RuntimeError('Recovery changed device identities or credentials')
            control('server-reset', success=False)
            control('server-reset', '--confirm')
            if field(control('server-list'), 'selected') or device_files(owner) != retained:
                raise RuntimeError('Explicit profile reset removed device files or connected automatically')
            control('server-restore', '--confirm')
            control('server-connect', first)
            wait(connected, 'Recovered profile did not authenticate')
            wait(lambda: network in control('list'), 'Recovery removed server-side ownership or membership')
            # Renew the certificate with the same key, then explicitly rotate the key.
            config_a, port_a, pin_a, process_a = servers[0]
            folder_a = config_a.parent
            for rotate in (False, True):
                stop(process_a)
                wait(lambda: not connected(), 'Stopped relay retained an authenticated connection')
                key_arguments = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', folder_a/'key.pem'] if rotate else ['-key', folder_a/'key.pem']
                run(['openssl', 'req', '-x509', *key_arguments, '-days', '1', '-subj', '/CN=LanLink renewed fixture',
                     '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost', '-addext', 'basicConstraints=critical,CA:FALSE',
                     '-addext', 'extendedKeyUsage=serverAuth', '-out', folder_a/'cert.pem'])
                process_a = spawn([relay, config_a])
                next_pin = run([relay, '--certificate-pin', folder_a/'cert.pem'])
                if rotate:
                    wait(lambda: 'certificate' in control('diagnostics').lower(), 'Unexpected public key was not blocked')
                    control('server-edit', first, 'Renamed server', '127.0.0.1', str(port_a), next_pin, '--rotate-key', success=False)
                    control('server-edit', first, 'Renamed server', '127.0.0.1', str(port_a), next_pin, '--rotate-key', '--confirm-trust')
                elif next_pin != pin_a:
                    raise RuntimeError('Same-key certificate renewal unexpectedly changed SPKI')
                wait(connected, 'Certificate renewal/trust rotation did not authenticate')
                wait(lambda: network in control('list'), 'Certificate renewal/trust rotation lost network ownership')
                if device_files(owner) != retained:
                    raise RuntimeError('Same-server certificate maintenance changed device files')
                pin_a = next_pin
            servers[0] = (config_a, port_a, pin_a, process_a)
            control('server-edit', first, 'Different authority', '127.0.0.1', str(servers[1][1]), servers[1][2], '--replace-server')
            listing = control('server-list')
            if not re.search('^'+first+r' .*registered=0 ', listing, re.M):
                raise RuntimeError('Server replacement reused old device authorization')
            control('server-restore', '--confirm')
            control('server-connect', first)
            wait(connected, 'Restored original server registration did not authenticate')
            wait(lambda: network in control('list'), 'Server replacement removed original server membership')
            for path, digest in retained.items():
                if hashlib.sha256(path.read_bytes()).digest() != digest:
                    raise RuntimeError('Server replacement/recovery changed the original device file')
            control('server-connect', second)
            wait(connected, 'Server B did not authenticate')
            if network in control('list'):
                raise RuntimeError('Server A network leaked into server B')
            if 'Owner 1' not in control('device-name') or '작업용 PC / 이름 변경' in control('device-name'):
                raise RuntimeError('Device name leaked across server profiles')
            control('server-connect', first)
            wait(connected, 'Server A did not reconnect')
            wait(lambda: network in control('list'), 'Membership was not restored after switching servers')
            if '작업용 PC / 이름 변경' not in control('device-name'):
                raise RuntimeError('Device name was lost after a server switch')
            wait(lambda: 'status=Network disconnected ' in network_line(other_network), 'Server switching lost the explicit network disable')
            private_link = field(control('invite-link', network, '300', '2'), 'Invitation link')
            issued = control('invite-list', network)
            record = next((line for line in issued.splitlines() if 'maximum=2 remaining=2 revoked=0' in line), '')
            if not record or private_link.split('/')[-1] in issued:
                raise RuntimeError('Configurable invitation history was missing or exposed its secret')
            control('revoke-invite', network, record.split()[0])
            if not any(line.startswith(record.split()[0]) and 'revoked=1' in line for line in control('invite-list', network).splitlines()):
                raise RuntimeError('Individual invitation revocation was not retained')
            link = field(control('invite-link', network), 'Invitation link')
            invitation = run([relay, '--device-invite', servers[0][0], '127.0.0.1', str(servers[0][1]), link])
            control('stop')
            if client.wait(timeout=15) != 0:
                raise RuntimeError('Client did not stop normally')
            invited = root/'invited'
            client = start_client(invited)
            control('server-accept', invitation, success=False)
            if field(control('server-list'), 'selected'):
                raise RuntimeError('Unconfirmed invitation selected a server')
            control('server-accept', invitation, '--confirm-switch', '--trust-pin')
            wait(connected, 'Invited device did not authenticate')
            wait(lambda: network in control('list'), 'Server invitation did not continue to network joining')
            credential = next((invited/'profiles').rglob('*.credential'))
            digest = hashlib.sha256(credential.read_bytes()).digest()
            stop(client, crash=True)
            endpoint.unlink(missing_ok=True)
            client = start_client(invited)
            wait(connected, 'Saved server selection did not recover after a crash')
            if hashlib.sha256(credential.read_bytes()).digest() != digest:
                raise RuntimeError('Restart replaced the individual device credential')
            control('server-disconnect')
            wait(lambda: not connected(), 'Disconnect retained the previous connection')
            if field(control('server-list'), 'selected'):
                raise RuntimeError('Disconnect retained the active server selection')
            control('stop')
            if client.wait(timeout=15) != 0:
                raise RuntimeError('Client did not finish shutdown')
            print('Native Linux service: enrollment, verified address moves, certificate renewal/key rotation/replacement, separate startup preference, corrupt profile IPC/recovery, preserved device files, isolated server switching, invitation consent, native TUN routes, per-network activation/persistence, scoped invitation management and crash recovery passed')
        except BaseException:
            for log in logs:
                log.flush()
                log.seek(0)
                print(re.sub(r'[0-9a-f]{40,64}', '<fixture identifier>', log.read()[-2000:]))
            raise
        finally:
            for process in reversed(processes):
                stop(process)
            for log in logs:
                log.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('relay', type=Path)
    parser.add_argument('service', type=Path)
    parser.add_argument('cli', type=Path)
    args = parser.parse_args()
    check(*(path.resolve() for path in (args.relay, args.service, args.cli)))
