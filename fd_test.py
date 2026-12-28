"""Unprivileged smoke test. Feed complete IPv4 packets to Zeptun's FD device."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from probe import dns_query, dns_answer

src = socket.inet_aton('172.19.0.1')
dst = socket.inet_aton('127.0.0.1')


def packet(port, data):
    udp = struct.pack('!4H', 34567, port, 8 + len(data), 0) + data
    ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst)
    total = sum(struct.unpack('!10H', ip))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ip[:10] + struct.pack('!H', total ^ 65535) + ip[12:] + udp


def receive(dev, port):
    raw = dev.recv(65535)
    assert raw[9] == 17 and raw[12:20] == dst + src, raw[:24]
    assert struct.unpack_from('!HH', raw, 20) == (port, 34567)
    return raw[28:]


def check(binary, directory, dev, fd, echo):
    config = json.loads(Path('box.json').read_text())
    device = json.loads(Path('lab.json').read_text())
    device['tun'] = {'fd': fd, 'configure': False, 'offload': False, 'mtu': 1500}
    device['io'].update(backend='epoll', monitor_network=False)
    device['handler'].pop('direct')
    path = Path(directory, 'fd.json')
    path.write_text(json.dumps(device))
    config['inbounds'][0]['zeptun_config'] = str(path)
    config['outbounds'][0].pop('bind_interface')
    config['outbounds'].pop()
    config['route']['rules'] = config['route']['rules'][:1]
    config['route']['rules'][0]['inbound'] = 'r1'
    config_path = Path(directory, 'client.json')
    config_path.write_text(json.dumps(config))
    proc = subprocess.Popen([binary, 'run', '-c', config_path], pass_fds=(fd,))
    try:
        dev.settimeout(4)
        echo.settimeout(4)
        pending = {i: 1 if i % 2 else 28 for i in range(1, 17)}
        for ident, typ in pending.items():
            dev.send(packet(53, dns_query(ident, typ)))
        while pending:
            dns_answer(receive(dev, 53), pending)
        port = echo.getsockname()[1]
        data = os.urandom(1350)
        dev.send(packet(port, data))
        request, peer = echo.recvfrom(2048)
        assert request == data
        echo.sendto(request, peer)
        assert receive(dev, port) == data
    finally:
        proc.terminate()
        try:
            status = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
    assert status == 0
    print('PASS R1 FD: 16 DNS A/AAAA requests and direct UDP echo')


if __name__ == '__main__':
    dev, engine = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with dev, engine, tempfile.TemporaryDirectory() as directory, socket.socket(type=socket.SOCK_DGRAM) as echo:
        echo.bind(('127.0.0.1', 0))
        check(sys.argv[1], directory, dev, engine.fileno(), echo)
