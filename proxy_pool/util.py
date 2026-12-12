import ipaddress
import time


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def ip_literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def close(writer):
    if writer is not None:
        try:
            writer.close()
        except Exception:
            pass
