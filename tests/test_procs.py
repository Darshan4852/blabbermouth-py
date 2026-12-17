from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from blabbermouth.procs import (ProcessResolver, base_name, is_go_binary, parse_lsof, parse_netstat, parse_ps, parse_ss,
                                resolve_executable)


def test_macos_netstat_output():
    output = "\n".join([
        "Active Internet connections (including servers)",
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs",
        "tcp4       0      0  127.0.0.1.52852        127.0.0.1.8899         ESTABLISHED         1624          323  407808  146988             curl:60946  00102 00000000 00000000018bbaaa 00000080 04000900      2      0 000000",
        "tcp4       0      0  127.0.0.1.8899         127.0.0.1.52852        ESTABLISHED          906          682  408192  146988             node:89156  00102 0000000c 00000000018bbaab 00000080 01000800      2      0 000000",
        "tcp4       0      0  127.0.0.1.52900        127.0.0.1.8899         ESTABLISHED            0            0  407808  146988   Google Chrome H:777    00102 00000000 00000000018bbaac 00000080 04000900      2      0 000000",
        "tcp4       0      0  192.168.0.106.52857    192.168.0.1.445        ESTABLISHED          670          281  131648  131768      kernel_task:0      00082 00000008 00000000018bbbb0 00000002 04100900      3      0 000000",
        "tcp6       0      0  ::1.52901              ::1.8899               ESTABLISHED            0            0  407808  146988           python3.13:4242  00102 00000000 00000000018bbaad 00000080 04000900      2      0 000000",
    ])
    assert list(parse_netstat(output, 8899).items()) == [
        (52852, {"pid": 60946, "name": "curl"}), (52900, {"pid": 777, "name": "Google Chrome H"}), (52901, {"pid": 4242, "name": "python3.13"})]


def test_linux_ss_output():
    output = "\n".join([
        'ESTAB 0 0 127.0.0.1:41000 127.0.0.1:8899 users:(("curl",pid=1234,fd=5))',
        'ESTAB 0 0 127.0.0.1:8899 127.0.0.1:41000 users:(("node",pid=99,fd=21))',
        'ESTAB 0 0 [::ffff:127.0.0.1]:41002 [::ffff:127.0.0.1]:8899 users:(("python3",pid=1300,fd=3),("python3",pid=1301,fd=3))',
        'ESTAB 0 0 10.0.0.5:55000 93.184.216.34:443 users:(("wget",pid=1,fd=3))',
        "ESTAB 0 0 127.0.0.1:41004 127.0.0.1:8899",
    ])
    assert list(parse_ss(output, 8899).items()) == [(41000, {"pid": 1234, "name": "curl"}), (41002, {"pid": 1300, "name": "python3"})]


def test_lsof_field_output():
    output = "\n".join(["p60946", "ccurl", "n127.0.0.1:52852->127.0.0.1:8899", "p89156", "cnode", "n127.0.0.1:8899->127.0.0.1:52852",
                        "n*:8899", "p4242", "cpython3.13", "n[::1]:52901->[::1]:8899"])
    assert list(parse_lsof(output, 8899).items()) == [(52852, {"pid": 60946, "name": "curl"}), (52901, {"pid": 4242, "name": "python3.13"})]


def test_ps_output_and_names():
    table = parse_ps("    1     0 /sbin/launchd\n  501   400 -zsh\n 8985   501 /Applications/Visual Studio Code.app/Contents/MacOS/Electron\n"
                     " 9000  8985 npm view left-pad version\n")
    assert table[9000] == {"ppid": 8985, "comm": "npm view left-pad version"}
    assert base_name("-zsh") == "zsh"
    assert base_name("/Applications/Visual Studio Code.app/Contents/MacOS/Electron") == "Electron"
    assert base_name("npm view left-pad version") == "npm"
    assert base_name("/opt/homebrew/bin/gh") == "gh"


def test_bare_names_resolve_through_path(tmp_path):
    tool = tmp_path / "mytool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    assert resolve_executable("mytool", f"/nonexistent{os.pathsep}{tmp_path}") == str(tool)
    assert resolve_executable("mytool --flag", str(tmp_path)) == str(tool)
    assert resolve_executable("/abs/path/tool", str(tmp_path)) == "/abs/path/tool"
    assert resolve_executable("missing", str(tmp_path)) == ""


def test_go_binaries_by_build_info_marker(tmp_path):
    marker = b"\xff Go buildinf:"
    go = tmp_path / "go-like"
    go.write_bytes(b"A" * (1024 * 1024 - 5) + marker + b"B" * 4096)
    not_go = tmp_path / "not-go"
    not_go.write_bytes(b"C" * (3 * 1024 * 1024))
    assert is_go_binary(str(go)) is True
    assert is_go_binary(str(not_go)) is False
    assert is_go_binary(str(tmp_path / "missing")) is False


@pytest.mark.skipif(not (sys.platform == "darwin" or sys.platform.startswith("linux")), reason="needs ss or netstat")
def test_live_connection_traced_to_its_process():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]
    code = (f"import socket,sys,time; s=socket.create_connection(('127.0.0.1',{port})); "
            "print(s.getsockname()[1], flush=True); time.sleep(30)")
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    try:
        client_port = int(child.stdout.readline())
        resolver = ProcessResolver(proxy_port=port, root_pid=child.pid)
        client = resolver.lookup(client_port)
        if client is None and not (os.path.exists("/usr/bin/ss") or os.path.exists("/bin/ss") or sys.platform == "darwin"):
            pytest.skip("ss is not installed")
        assert client, "the connection owner was found"
        assert client["pid"] == child.pid
        assert client["root"] is True
        assert client["go"] is False
        assert client["chain"] == [client["name"]]
        assert resolver.lookup(client_port) == client
        assert resolver.lookup(1) is None
    finally:
        child.kill()
        child.wait()
        server.close()
