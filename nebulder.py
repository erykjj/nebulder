#!/usr/bin/env python3

"""
  File:           nebulder.py

  Description:    Generate Nebula configs based on a network outline

  MIT License:    Copyright (c) 2026 Eryk J.

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
"""

APP = 'nebulder'
VERSION = 'v3.2.0'


import argparse, ipaddress, json, re, secrets, shutil, string, time, yaml
from copy import deepcopy
from pathlib import Path
from subprocess import run, PIPE
from zipfile import ZipFile, ZIP_DEFLATED


def cprint(text, color='white', bold=False):
    colors = {
        'black': '\033[30m',
        'red': '\033[31m',
        'green': '\033[32m',
        'yellow': '\033[33m',
        'blue': '\033[34m',
        'magenta': '\033[35m',
        'cyan': '\033[36m',
        'white': '\033[37m',
        'reset': '\033[0m',
        'bold': '\033[1m'
    }
    color_code = colors.get(color, colors['white'])
    bold_code = colors['bold'] if bold else ''
    print(f"{bold_code}{color_code}{text}{colors['reset']}")

def get_version(path):
    version_file = path / 'version.txt'
    if not version_file.exists():
        return 'v1.0.0'
    current = version_file.read_text().strip()
    match = re.match(r'v?(\d+)\.(\d+)\.(\d+)', current)
    if not match:
        return 'v1.0.0'
    major, minor, patch = map(int, match.groups())
    patch += 1
    return f'v{major}.{minor}.{patch}'

def cert_date(cert_path):
    arguments = ['nebula-cert', 'print', '-json', '-path', str(cert_path)]
    cert = run(arguments, stdout=PIPE, check=True)
    cert_data = ''
    try:
        cert_data = json.loads(cert.stdout)[0]
    except:
        cert_data = json.loads(cert.stdout)
    not_after = cert_data['details']['notAfter']
    return not_after

def rule_name(value):
    if not value:
        return 'Required'
    if not re.match(r'^[a-zA-Z0-9_\-]+$', value):
        return 'Only letters, numbers, hyphens, underscores'
    return None

def rule_ip(value):
    if not value:
        return 'Required'
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError as e:
        return f'Invalid IPv4 address ({e})'
    if not (ip.is_private or
            (ipaddress.IPv4Address('100.64.0.0') <= ip <= ipaddress.IPv4Address('100.127.255.255'))):
        return 'Must be private (10/8, 100.64/10, 172.16/12, 192.168/16)'
    last = int(value.split('.')[-1])
    if last == 0 or last == 255:
        return 'Avoid .0 or .255 as last octet'
    return None


def rule_tun_device(value):
    RESERVED_PREFIXES = ('tun', 'tap', 'ppp', 'wg', 'vpn', 'utun', 'ipsec', 'gre', 'sit')
    if not value:
        return 'Required'
    if not re.match(r'^[a-zA-Z0-9_\-]+$', value):
        return 'Only letters, numbers, hyphens, underscores'
    if value.startswith('-') or value.endswith('-'):
        return 'Cannot start or end with hyphen'
    low = value.lower()
    for p in RESERVED_PREFIXES:
        if low == p or (low.startswith(p) and low[len(p):].isdigit()):
            return f"'{value}' is a generic tunnel/VPN device name - use a distinctive name (e.g. 'nebula1')"
    if len(value) > 15:  # Linux IFNAMSIZ - 1
        return 'Max 15 characters (Linux interface name limit)'
    return None

def rule_port(value):
    if value == '' or value is None:
        return None
    if not str(value).isdigit():
        return 'Must be numeric'
    p = int(value)
    if p < 1 or p > 65535:
        return 'Must be 1-65535'
    return None

def rule_public_ip(value):
    lines = [ln.strip() for ln in value.splitlines() if ln.strip()]
    if not lines:
        return 'At least one address required'
    for ln in lines:
        try:
            ipaddress.ip_address(ln)
            continue
        except ValueError:
            pass
        if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$', ln):
            return f'Invalid address or hostname: {ln}'
    return None

def rule_groups(value):
    parts = [g.strip() for g in value.split(',') if g.strip()]
    for g in parts:
        if not re.match(r'^[a-zA-Z0-9_\-]+$', g):
            return f'Invalid group name: {g}'
    return None

def rule_preferred_ranges(value):
    parts = [r.strip() for r in value.split(',') if r.strip()]
    for r in parts:
        try:
            ipaddress.ip_network(r, strict=False)
        except ValueError:
            return f'Invalid CIDR: {r}'
    return None

def rule_advertise_addrs(value):
    if not value:
        return None
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        pass
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$', value):
        return 'Invalid address or hostname'
    return None

def rule_github_repo(value):
    if not value:
        return None
    if not re.match(r'^[^/]+/[^/]+$', value):
        return "Must be 'owner/repo'"
    return None

def rule_update_primary(value, has_server, has_github):
    if not value:
        if has_server and has_github:
            return 'Required when both sources are set'
        return None
    if value not in ('server', 'github'):
        return "Must be 'server' or 'github'"
    if value == 'server' and not has_server:
        return "UPDATE_PRIMARY is 'server' but UPDATE_SERVER is not set"
    if value == 'github' and not has_github:
        return "UPDATE_PRIMARY is 'github' but GITHUB_REPO is not set"
    return None

def rule_ntfy_channel(value):
    if not value:
        return None
    if re.search(r'\s', value) or '/' in value:
        return 'Must not contain whitespace or "/"'
    return None

def generate_certificate_authority(conf_path, mesh):
    ca_crt = conf_path / f"{mesh['tun_device']}_ca.crt"
    ca_key = conf_path / f"{mesh['tun_device']}_ca.private.key"
    cprint(f"Certificate authority for '{mesh['tun_device']}'", color='magenta', bold=True)
    if ca_crt.exists() and ca_key.exists():
        cprint(f'   Key already exists - expires: {cert_date(ca_crt)}', color='green')
        print(f'   Skipping key generation')
        return False
    else:
        run(['nebula-cert', 'ca', '-name', mesh['tun_device'],
             '-out-crt', str(ca_crt),
             '-out-key', str(ca_key)], check=True)
        ca_qr = conf_path / f"{mesh['tun_device']}_ca.qr"
        run(['nebula-cert', 'print', '-path', str(ca_crt),
             '-out-qr', str(ca_qr)], stdout=PIPE, check=True)
        cprint(f'   Certificate expires: {cert_date(ca_crt)}', color='green')
        return True

def copy_files(dest_path, device, op_sys, conf_path, mesh, scripts, is_new, lighthouse=False):
    if lighthouse:
        cprint(f"\nDevice: lighthouse '{device['name']}' ({op_sys})", color='yellow', bold=True)
    else:
        cprint(f"\nDevice: node '{device['name']}' ({op_sys})", color='blue', bold=True)
    dest_path.mkdir(exist_ok=True)
    update_conf = conf_path / 'update.conf'
    if update_conf.exists() and op_sys not in ['android', 'ios']:
        password = device.get('update_password')
        if not password:
            cprint(f"*** ERROR: Device '{device['name']}' missing update_password!", color='red')
            exit(1)
        lines = []
        with open(update_conf, 'r') as f:
            for line in f:
                if re.match(r'^\s*GITHUB_TOKEN\s*=', line):
                    continue
                lines.append(line.rstrip('\n'))
        content = '\n'.join(lines).rstrip()
        content += f'\nUPDATE_PASS="{password}"\n'
        dest_update_conf = dest_path / 'update.conf'
        with open(dest_update_conf, 'w') as f:
            f.write(content)
    if op_sys == 'linux':
        for script_name in ['deploy.sh', 'remove.sh', 'update.sh']:
            script_path = dest_path / script_name
            script_path.write_text(scripts[script_name])
        for service in ['nebula.service', 'nebula-update.service', 'nebula-update.timer']:
            renamed = re.sub('nebula', f"nebula_{mesh['tun_device']}", service)
            service_path = dest_path / renamed
            service_path.write_text(scripts[service])
    elif op_sys == 'android' or op_sys == 'ios':
        pass
    elif op_sys == 'macos':
        for script_name in ['deploy-mac.sh', 'remove-mac.sh', 'update-mac.sh']:
            renamed = re.sub('-mac', '', script_name)
            script_path = dest_path / renamed
            script_path.write_text(scripts[script_name])
        for service in ['nebula.plist', 'nebula-update.plist']:
            renamed = re.sub('nebula', f"nebula_{mesh['tun_device']}", service)
            service_path = dest_path / renamed
            service_path.write_text(scripts[service])
    else:
        for script_name in ['update.bat', 'deploy.ps1', 'update.ps1', 'remove.ps1']:
            script_path = dest_path / script_name
            script_path.write_text(scripts[script_name])
    ca_crt_src = conf_path / f"{mesh['tun_device']}_ca.crt"
    ca_crt_dest = dest_path / 'ca.crt'
    shutil.copy(str(ca_crt_src), str(ca_crt_dest))
    host_crt = dest_path / 'host.crt'
    host_key = dest_path / 'host.key'
    if host_crt.exists() or host_key.exists():
        if is_new:
            host_crt.unlink(missing_ok=True)
            host_key.unlink(missing_ok=True)
        else:
            print(f'   Certificate already exists\n   Skipping key generation\n   Added config.yaml, etc.')
            return
    ca_crt_path = conf_path / f"{mesh['tun_device']}_ca.crt"
    ca_key_path = conf_path / f"{mesh['tun_device']}_ca.private.key"
    arguments = ['nebula-cert', 'sign', '-name', device['name'],
                 '-out-crt', str(host_crt), '-out-key', str(host_key),
                 '-ca-crt', str(ca_crt_path), '-ca-key', str(ca_key_path),
                 '-ip', f"{device['nebula_ip']}/24"]
    if 'groups' in device:
        arguments.extend(['-groups', ','.join(device['groups'])])
    run(arguments, check=True)
    if op_sys in ['linux', 'windows', 'macos']:
        run(['nebula-cert', 'print', '-path', str(host_crt)], stdout=PIPE, check=True)
    print('   Added config.yaml and key files')
    cprint(f'   Certificate expires: {cert_date(host_crt)}', color='green')

def zip_package(archive_name, password, root_path, version, zip_flag):

    def encrypt_file(input_path, output_path, password):
        import subprocess
        cmd = ['openssl', 'enc', '-aes-256-cbc', '-salt', '-pbkdf2', '-iter', '100000', '-in', str(input_path), '-out', str(output_path),'-pass', f'pass:{password}']
        subprocess.run(cmd, check=True)

    package_path = root_path / archive_name
    version_file = package_path / 'version'
    version_file.write_text(version + '\n')
    if not zip_flag:
        return
    temp_zip = root_path / f"{archive_name}_{version}.zip"
    with ZipFile(temp_zip, 'w', compression=ZIP_DEFLATED) as zip_file:
        for file_path in package_path.rglob('*'):
            if file_path.is_file():
                arcname = file_path.relative_to(package_path)
                zip_file.write(str(file_path), str(arcname))
    zip_path = f'{temp_zip}.enc'
    encrypt_file(temp_zip, zip_path, password)
    temp_zip.unlink()

def process_firewall(firewall_rules):
    processed = []
    for rules in firewall_rules:
        for rule, hosts in rules.items():
            res = re.search(r'(\d+)(?:/([a-zA-Z]+))?', rule)
            if not res:
                continue
            if hosts == 'any':
                groups = 'any'
            elif isinstance(hosts, list):
                if not hosts:
                    cprint(f"*** ERROR: empty group list in firewall rule '{rule}'", color='red')
                    exit(1)
                groups = hosts
            else:
                groups = [hosts]
            if groups != 'any':
                for g in groups:
                    if not isinstance(g, str) or not re.match(r'^[a-zA-Z0-9_\-]+$', g):
                        cprint(f"*** ERROR: invalid firewall group {g!r} in rule '{rule}'", color='red')
                        exit(1)
            inbound = {'port': int(res.group(1))}
            inbound['proto'] = res.group(2) if res.group(2) else 'any'
            if groups == 'any':
                inbound['host'] = 'any'
            elif len(groups) == 1:
                inbound['group'] = groups[0]
            else:
                inbound['groups'] = groups
            processed.append(inbound)
    return processed

def add_common_config(node, base_config, mesh):
    if node.get('os') == 'windows':
        p = r'C:\\nebula\\' + mesh['tun_device'] + r'\\'
    elif node.get('os') == 'macos':
        p = f"/usr/local/etc/nebula/{mesh['tun_device']}/"
    else:
        p = f"/etc/nebula/{mesh['tun_device']}/"
    base_config['pki'] = {
        'ca': p + 'ca.crt',
        'cert': p + 'host.crt',
        'key': p + 'host.key'
    }
    base_config['tun'] = {'dev': mesh['tun_device']}
    if 'preferred_ranges' in node:
        base_config['preferred_ranges'] = node['preferred_ranges']
    if 'inbound_firewall' in node:
        inbound_rules = process_firewall(node['inbound_firewall'])
        base_config['firewall']['inbound'] += inbound_rules
    return base_config

def create_device_config(dest_path, device_type, device_name, op_sys, device_ip, config_data, mesh, version):

    def multi_line(dumper, string):
        if string.count('\n') > 0:
            return dumper.represent_scalar('tag:yaml.org,2002:str', string, style='|')
        return dumper.represent_scalar('tag:yaml.org,2002:str', string)

    config_file = dest_path / 'config.yaml'
    if device_type == 'lighthouse':
        description = f"lighthouse '{device_name}'"
    else:
        description = f"node '{device_name}'"
    header = f"# Nebula config for {op_sys} {description} (IP {device_ip}) on mesh network '{mesh['tun_device']}' [{version}]\n\n"
    config_file.write_text(header)
    if op_sys in ['android', 'ios']:
        for t in [('ca.crt', 'ca'), ('host.crt', 'cert'), ('host.key', 'key')]:
            with open(dest_path / t[0]) as f:
                config_data['pki'][t[1]] = f.read()
            Path(dest_path / t[0]).unlink()
    yaml.add_representer(str, multi_line)
    yaml.representer.SafeRepresenter.add_representer(str, multi_line)
    with config_file.open('a') as f:
        yaml.dump(config_data, f, indent=2, sort_keys=False)

def process_lighthouses(mesh, root_path, conf_path, scripts, base_config, relays, lighthouse_ips, is_new, version, zip_flag):
    if 'lighthouses' not in mesh:
        cprint('*** ERROR: No lighthouse defined!\n', color='red')
        exit()
    for i, lighthouse in enumerate(mesh['lighthouses']):
        if 'name' not in lighthouse:
            cprint(f"*** ERROR: Lighthouse {i+1} missing 'name' field!\n", color='red')
            exit()
        if 'nebula_ip' not in lighthouse:
            cprint(f"*** ERROR: Lighthouse '{lighthouse['name']}' missing 'nebula_ip' field!\n", color='red')
            exit()
        if 'public_ip' not in lighthouse:
            cprint(f"*** ERROR: Lighthouse '{lighthouse['name']}' missing 'public_ip' field!\n", color='red')
            exit()
        if 'listen_port' not in lighthouse:
            cprint(f"*** ERROR: Lighthouse '{lighthouse['name']}' missing 'listen_port' field!\n", color='red')
            exit()
    for lighthouse in mesh['lighthouses']:
        host_map = []
        for ip in lighthouse['public_ip']:
            if ':' not in ip:
                ip += f":{lighthouse['listen_port']}"
            host_map.append(ip)
        relays[lighthouse['nebula_ip']] = host_map
    for lighthouse in mesh['lighthouses']:
        path = root_path / f"lighthouse_{lighthouse['name']}"
        op_sys = lighthouse.get('os', 'linux')
        copy_files(path, lighthouse, op_sys, conf_path, mesh, scripts, is_new, True)
        lighthouse_ips.append(lighthouse['nebula_ip'])
        conf = deepcopy(base_config)
        conf = add_common_config(lighthouse, conf, mesh)
        conf['listen'] = {'port': lighthouse['listen_port']}
        conf['lighthouse'] = {'am_lighthouse': True}
        conf['relay'] = {'am_relay': True, 'use_relays': False}
        conf['static_host_map'] = {}
        for host in relays:
            if host == lighthouse['nebula_ip']:
                continue
            conf['static_host_map'][host] = list(relays[host])
        create_device_config(
            path, 'lighthouse', lighthouse['name'], op_sys, lighthouse['nebula_ip'], conf, mesh, version
        )
        if op_sys not in ['android', 'ios']:
            node_file = path / 'node'
            node_file.write_text(f"lighthouse_{lighthouse['name']}")
            zip_package(f"lighthouse_{lighthouse['name']}", lighthouse['update_password'], root_path, version, zip_flag)

def process_nodes(mesh, root_path, conf_path, scripts, base_config, relays, lighthouse_ips, is_new, version, zip_flag):
    if 'nodes' not in mesh:
        cprint('*** No standard nodes defined! ***', color='red')
        return
    for i, node in enumerate(mesh['nodes']):
        if 'name' not in node:
            cprint(f"*** ERROR: Node {i+1} missing 'name' field!\n", color='red')
            exit()
        if 'nebula_ip' not in node:
            cprint(f"*** ERROR: Node '{node['name']}' missing 'nebula_ip' field!\n", color='red')
            exit()
    for node in mesh['nodes']:
        path = root_path / f"node_{node['name']}"
        op_sys = node.get('os', 'linux')
        copy_files(path, node, op_sys, conf_path, mesh, scripts, is_new)
        conf = deepcopy(base_config)
        conf = add_common_config(node, conf, mesh)
        conf['static_host_map'] = {}
        for host in relays:
            conf['static_host_map'][host] = list(relays[host])
        conf['lighthouse'] = {'hosts': list(lighthouse_ips)}
        if 'advertise_addrs' in node:
            conf['lighthouse']['advertise_addrs'] = f"{node['advertise_addrs']}:0"
        conf['relay'] = {'relays': lighthouse_ips}
        create_device_config(
            path, 'node', node['name'], op_sys, node['nebula_ip'], conf, mesh, version
        )
        if op_sys not in ['android', 'ios']:
            node_file = path / 'node'
            node_file.write_text(f"node_{node['name']}")
            zip_package(f"node_{node['name']}", node['update_password'], root_path, version, zip_flag)


def publish_release(version, update_conf, root_path):
    repo = update_conf.get('GITHUB_REPO')
    token = update_conf.get('GITHUB_TOKEN')
    if not repo or not token:
        return False

    api_base = f"https://api.github.com/repos/{repo}"

    def curl(args_list, capture=False):
        cmd = ['curl', '-s', '-H', f'Authorization: Bearer {token}',
               '-H', 'Accept: application/vnd.github+json'] + args_list
        result = run(cmd, stdout=PIPE, stderr=PIPE)
        if capture:
            return result.stdout.decode('utf-8', errors='replace')
        return result.returncode

    cprint(f"\nPublishing release '{version}' to {repo}", color='magenta', bold=True)

    release_json = curl(['-w', '\n%{http_code}', f'{api_base}/releases/tags/{version}'], capture=True)
    lines = release_json.rsplit('\n', 1)
    if len(lines) != 2:
        cprint('*** ERROR: could not parse release lookup response', color='red')
        return False
    body, status = lines[0], lines[1].strip()
    release_id = None

    if status == '200':
        print(f'   Release already exists')
        release_id = json.loads(body)['id']
    elif status == '404':
        create_body = json.dumps({'tag_name': version, 'name': version})
        create_out = curl(['-X', 'POST', '-w', '\n%{http_code}',
                           '-H', 'Content-Type: application/json',
                           '-d', create_body,
                           f'{api_base}/releases'], capture=True)
        c_lines = create_out.rsplit('\n', 1)
        if len(c_lines) != 2 or c_lines[1].strip() != '201':
            cprint(f'*** ERROR: failed to create release (HTTP {c_lines[1].strip() if len(c_lines)==2 else "?"})', color='red')
            return False
        release_id = json.loads(c_lines[0])['id']
    else:
        cprint(f'*** ERROR: release lookup returned HTTP {status}', color='red')
        return False

    existing = {}
    assets_json = curl([f'{api_base}/releases/{release_id}/assets?per_page=100'], capture=True)
    try:
        for asset in json.loads(assets_json):
            existing[asset['name']] = asset['id']
    except Exception:
        pass

    uploaded = 0
    replaced = 0
    failed = 0
    for pkg in sorted(root_path.glob(f'*_{version}.zip.enc')):
        name = pkg.name
        if name in existing:
            curl(['-X', 'DELETE', f'{api_base}/releases/assets/{existing[name]}'])
            replaced += 1
            action = 'Replaced'
        else:
            uploaded += 1
            action = 'Uploaded'

        max_attempts = 3
        status = '?'
        success = False
        for attempt in range(1, max_attempts + 1):
            upload_out = curl(['-X', 'POST',
                               '-H', 'Content-Type: application/octet-stream',
                               '--data-binary', f'@{pkg}',
                               '-w', '\n%{http_code}',
                               f'https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={name}'],
                              capture=True)
            u_lines = upload_out.rsplit('\n', 1)
            status = u_lines[1].strip() if len(u_lines) == 2 else '?'

            if status == '201':
                success = True
                break

            if status in ('502', '503', '504') and attempt < max_attempts:
                print(f'   Retry {attempt}/{max_attempts - 1} ({status}): {name}')
                assets_check = curl([f'{api_base}/releases/{release_id}/assets?per_page=100'], capture=True)
                try:
                    for a in json.loads(assets_check):
                        if a['name'] == name:
                            curl(['-X', 'DELETE', f"{api_base}/releases/assets/{a['id']}"])
                except Exception:
                    pass
                time.sleep(5 * attempt)
                continue

            break

        if success:
            print(f'   {action}: {name}')
        else:
            cprint(f'   FAILED ({status}): {name}', color='red')
            failed += 1

    summary = f'   {uploaded} uploaded, {replaced} replaced'
    if failed:
        summary += f', {failed} failed'
    print(summary)
    return failed == 0


def load_resources():
    res_path = Path(__file__).resolve().parent / 'res'
    base_config_path = res_path / 'config.yaml'
    with base_config_path.open() as f:
        base_config = yaml.load(f, Loader=yaml.loader.SafeLoader)
    scripts_dict = {}
    scripts_dir = res_path / 'scripts'
    for script_file in scripts_dir.iterdir():
        with script_file.open() as f:
            scripts_dict[script_file.name] = f.read()
    return base_config, scripts_dict

def validate_names_and_ips(mesh):

    def process_device(device, device_type, index):
        device_name = device.get('name')
        err = rule_name(device_name)
        if err:
            cprint(f"*** ERROR: {device_type} {index}: {err} ('{device_name}')", color='red')
            exit(1)
        if device_name in used_names:
            cprint(f"*** ERROR: Duplicate name '{device_name}'!", color='red')
            print('   All device names must be unique')
            exit(1)
        used_names.add(device_name)

        nebula_ip = device.get('nebula_ip')
        err = rule_ip(nebula_ip)
        if err:
            cprint(f"*** ERROR: {device_type} '{device_name}': {err} ('{nebula_ip}')", color='red')
            if err.startswith('Must be private'):
                print('   Must be in ranges: 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, or 192.168.0.0/16')
            elif err.startswith('Avoid'):
                print('   Avoid .0 or .255 as last octet for /24 networks')
            exit(1)

        return device_name, nebula_ip, ipaddress.IPv4Network(f'{nebula_ip}/24', strict=False)

    tun_device = mesh.get('tun_device')
    err = rule_tun_device(tun_device)
    if err:
        cprint(f"*** ERROR: tun_device: {err} ('{tun_device}')", color='red')
        exit(1)

    used_names = set()
    all_ips = []
    networks = []

    if 'lighthouses' not in mesh or not mesh['lighthouses']:
        cprint('*** ERROR: At least one lighthouse is required!', color='red')
        exit(1)

    for i, lighthouse in enumerate(mesh['lighthouses']):
        _, ip, network = process_device(lighthouse, 'Lighthouse', i+1)
        all_ips.append(ip)
        networks.append(network)

    if 'nodes' in mesh:
        for i, node in enumerate(mesh['nodes']):
            _, ip, network = process_device(node, 'Node', i+1)
            all_ips.append(ip)
            networks.append(network)

    if len(set(all_ips)) != len(all_ips):
        cprint('*** ERROR: Duplicate IP addresses found!', color='red')
        print('   All devices must have unique IP addresses')
        exit(1)

    network_base = networks[0] if networks else None
    for i, network in enumerate(networks):
        if network != network_base:
            device_type = 'Lighthouse' if i < len(mesh['lighthouses']) else 'Node'
            index = i+1 if i < len(mesh['lighthouses']) else i - len(mesh['lighthouses']) + 1
            cprint(f"*** ERROR: {device_type} {index} IP is not in the same /24 network!", color='red')
            print(f'   All devices must be in {network_base} network')
            exit(1)

    return tun_device, network_base, all_ips

def validate_update_conf(output_dir):

    def parse_conf(conf_path):
        values = {}
        with open(conf_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                values[key] = value
        return values

    conf_path = Path(output_dir) / 'update.conf'
    if not conf_path.exists():
        print('Update config: none (auto-update disabled)\n')
        return {}

    values = parse_conf(conf_path)
    if not values:
        cprint('*** ERROR: update.conf is empty!', color='red')
        print('   Either populate it or remove it to skip auto-update')
        exit(1)

    errors = []

    server = values.get('UPDATE_SERVER')
    github = values.get('GITHUB_REPO')
    primary = values.get('UPDATE_PRIMARY')

    if not server and not github:
        errors.append("At least one of UPDATE_SERVER or GITHUB_REPO is required")

    if server:
        if not values.get('AUTH_USER'):
            errors.append("AUTH_USER required when UPDATE_SERVER is set")
        if not values.get('AUTH_PASS'):
            errors.append("AUTH_PASS required when UPDATE_SERVER is set")

    if github:
        err = rule_github_repo(github)
        if err:
            errors.append(f"GITHUB_REPO: {err}")
        if not values.get('GITHUB_TOKEN'):
            errors.append("GITHUB_TOKEN required when GITHUB_REPO is set")
        if not values.get('UPDATE_TOKEN'):
            errors.append("UPDATE_TOKEN required when GITHUB_REPO is set")
        if values.get('GITHUB_TOKEN') and values.get('GITHUB_TOKEN') == values.get('UPDATE_TOKEN'):
            cprint('*** WARNING: GITHUB_TOKEN and UPDATE_TOKEN are identical', color='yellow')
            print('   The read-write token will be shipped to nodes')

    err = rule_update_primary(primary, bool(server), bool(github))
    if err:
        errors.append(f"UPDATE_PRIMARY: {err}")

    if 'UPDATE_PASS' in values:
        errors.append("UPDATE_PASS must not be set in update.conf (added automatically per device)")

    err = rule_ntfy_channel(values.get('NTFY_CHANNEL'))
    if err:
        cprint(f'*** WARNING: NTFY_CHANNEL: {err}', color='yellow')

    if errors:
        cprint('*** ERROR: invalid update.conf', color='red')
        for e in errors:
            print(f'   - {e}')
        exit(1)

    sources = []
    if server:
        sources.append('server')
    if github:
        sources.append('github')
    primary_label = primary if primary else sources[0]
    print(f'Update config OK (sources: {", ".join(sources)}, primary: {primary_label})\n')

    return values

def process_config(config_path, output_dir, zip_packages=False, version=None):

    def load_passwords(mesh_name, outline_dir):
        password_file = Path(outline_dir) / f'{mesh_name}_passwords.conf'
        passwords = {}
        if password_file.exists():
            with open(password_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        key, value = line.split('=', 1)
                        key = key.strip()
                        value = value.strip()
                        if key and value:
                            passwords[key] = value
        return passwords, password_file

    def save_passwords(password_file, passwords):
        with open(password_file, 'w') as f:
            for device_name, password in sorted(passwords.items()):
                f.write(f'{device_name}={password}\n')

    def generate_password(length=16):
        alphabet = string.ascii_letters + string.digits
        return ''.join(secrets.choice(alphabet) for _ in range(length))

    def add_update_passwords(mesh, config_path):
        passwords, password_file = load_passwords(mesh['tun_device'], Path(config_path).parent)
        updated = False
        for device_type in ['lighthouses', 'nodes']:
            if device_type not in mesh:
                continue
            for device in mesh[device_type]:
                device_name = device['name']
                if device.get('os', 'linux') in ['android', 'ios']:
                    continue
                if device_name not in passwords:
                    passwords[device_name] = generate_password()
                    updated = True
                device['update_password'] = passwords[device_name]
        if updated:
            save_passwords(password_file, passwords)

    with open(config_path) as f:
        mesh = yaml.load(f, Loader=yaml.loader.SafeLoader)
    tun_device, network_base, all_ips = validate_names_and_ips(mesh)
    root_path = Path(output_dir) / mesh['tun_device']
    conf_path = Path(output_dir)
    root_path.mkdir(exist_ok=True)
    print()
    print('='*75)
    cprint('nebulder - a builder script for deploying Nebula mesh networks', color='green', bold=True)
    print('='*75)
    print(f'\nMesh network: {tun_device}')
    print(f'IP network: {network_base}')
    print(f'Total devices: {len(all_ips)}\n')
    update_conf = validate_update_conf(output_dir)
    if not version:
        version = get_version(root_path)
    version_file = root_path / 'version.txt'
    version_file.write_text(version + '\n')
    base_config, scripts_dict = load_resources()
    for script_name in scripts_dict:
        scripts_dict[script_name] = scripts_dict[script_name].replace('@@tun_device@@', mesh['tun_device'])
    scripts = scripts_dict
    is_new = generate_certificate_authority(conf_path, mesh)
    add_update_passwords(mesh, config_path)
    relays = {}
    lighthouse_ips = []
    process_lighthouses(mesh, root_path, conf_path, scripts, base_config, relays, lighthouse_ips, is_new, version, zip_packages)
    process_nodes(mesh, root_path, conf_path, scripts, base_config, relays, lighthouse_ips, is_new, version, zip_packages)
    published = False
    if zip_packages and update_conf.get('GITHUB_REPO'):
        published = publish_release(version, update_conf, root_path)
    cprint('\nCompleted successfully', color='green')
    print(f'   Deployment packages in {root_path}\n')
    print('='*75)
    print()

    return {
        'output_path': root_path,
        'tun_device': mesh['tun_device'],
        'version': version,
        'published': published,
    }


def main():
    parser = argparse.ArgumentParser(description='Generate Nebula configs based on a network outline')
    parser.add_argument('-v', '--version', action='version', version=f'{APP} {VERSION}')
    parser.add_argument('outline', help='Network outline (YAML format)')
    parser.add_argument('-o', metavar='directory', help='Output directory (defaults to dir where outline is located)')
    parser.add_argument('-Z', action='store_true', help='Zip and encrypt packages, and upload to GitHub if configured (for auto-update)')
    parser.add_argument('-V', metavar='id', help='Config version number or id (optional)')
    parsed = vars(parser.parse_args())
    if parsed['o']:
        output_path = Path(parsed['o'].rstrip('/'))
    else:
        output_path = Path(parsed['outline']).resolve().parent
    process_config(
        parsed['outline'],
        output_path,
        zip_packages=parsed['Z'],
        version=parsed['V'],
    )

if __name__ == "__main__":
    main()