import asyncio
import sys

from ssh_probe import probe_shell

host = sys.argv[1]
port = int(sys.argv[2])
username = sys.argv[3] if len(sys.argv) > 3 else "root"
password = sys.argv[4] if len(sys.argv) > 4 else "pass"

commands = ['whoami', 'wc -l /etc/passwd', 'ps aux', 'history', 'ifconfig']


async def main():
    async with probe_shell(host, port, username, password) as sh:
        banner = await sh.drain(0.5)
        print("BANNER:")
        print(repr(banner))
        print("")
        for cmd in commands:
            sh.send((cmd + "\r").encode())
            out = await sh.drain(0.6)
            print("CMD:", cmd)
            print("RAW OUTPUT:")
            print(repr(out))
            print("-" * 60)


asyncio.run(main())
